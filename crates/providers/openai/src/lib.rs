//! OpenAI / OpenAI-compatible inference provider. Speaks the pivot dialect natively, so its request
//! transform is just model-mapping + optional `max_completion_tokens` swap, and response parsing is the
//! identity. Vendor-specific headers (e.g. a token-type header required in front of an OpenAI endpoint)
//! are supplied generically via `extra_headers` — the provider carries no vendor flags.

use async_trait::async_trait;
use bytes::Bytes;
use malgra_plugin_api::{
    BackendProvider, Dialect, PivotRequest, ProviderConfig, ProviderRegistration, ProviderRegistry, SseTranslator,
    UpstreamRequest,
};
use serde_json::Value;
use std::collections::HashMap;

/// Re-emits SSE frames unchanged (OpenAI is the pivot dialect). The host layers PII detok separately.
pub struct PassThroughSse;
impl SseTranslator for PassThroughSse {
    fn push(&mut self, frame: &str) -> Vec<Bytes> {
        vec![Bytes::from(frame.to_string())]
    }
    fn finish(&mut self) -> Vec<Bytes> {
        vec![]
    }
}

pub struct OpenAiProvider {
    pub base_url: String,
    pub api_key: Option<String>,
    pub default_model: String,
    pub model_map: HashMap<String, String>,
    pub use_max_completion_tokens: bool,
    pub upstream_host: Option<String>,
    pub extra_headers: Vec<(String, String)>,
}

impl OpenAiProvider {
    pub fn from_config(cfg: &ProviderConfig) -> Self {
        let base_url = cfg
            .get("base_url")
            .and_then(|v| v.as_str())
            .unwrap_or("https://api.openai.com/v1")
            .trim_end_matches('/')
            .to_string();
        let api_key = cfg.get("api_key").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).map(String::from);
        Self {
            base_url,
            api_key,
            default_model: cfg.get("default_model").and_then(|v| v.as_str()).unwrap_or("gpt-4o").to_string(),
            model_map: HashMap::new(),
            use_max_completion_tokens: cfg.get("use_max_completion_tokens").and_then(|v| v.as_bool()).unwrap_or(false),
            upstream_host: None,
            extra_headers: vec![],
        }
    }

    fn headers(&self) -> Vec<(String, String)> {
        let mut h = vec![];
        if let Some(ref k) = self.api_key {
            h.push(("Authorization".into(), format!("Bearer {k}")));
        }
        if let Some(ref host) = self.upstream_host {
            h.push(("Host".into(), host.clone()));
        }
        h.extend(self.extra_headers.iter().cloned());
        h
    }
}

#[async_trait]
impl BackendProvider for OpenAiProvider {
    fn name(&self) -> &str {
        "openai"
    }
    fn upstream_dialect(&self) -> Dialect {
        Dialect::OpenAiChat
    }
    fn map_model(&self, model: &str, user_map: &HashMap<String, String>) -> String {
        user_map.get(model).or_else(|| self.model_map.get(model)).cloned().unwrap_or_else(|| model.to_string())
    }
    fn default_model(&self) -> &str {
        &self.default_model
    }
    fn base_url(&self) -> &str {
        &self.base_url
    }
    fn upstream_headers(&self) -> Vec<(String, String)> {
        self.headers()
    }
    fn build_request(
        &self,
        req: &PivotRequest,
        _base_url: &str,
        user_map: &HashMap<String, String>,
    ) -> Result<UpstreamRequest, String> {
        let pivot_bytes = serde_json::to_vec(&req.pivot).map_err(|e| e.to_string())?;
        let mapped = self.map_model(&req.model, user_map);
        let (body, _) = malgra_convert::transform_pivot(&pivot_bytes, &mapped, self.use_max_completion_tokens, &[]);
        Ok(UpstreamRequest {
            url: format!("{}{}", self.base_url, req.path),
            body: Bytes::from(body),
            headers: self.headers(),
            accept_sse: req.is_streaming,
        })
    }
    fn parse_response(&self, upstream: Value) -> Value {
        upstream
    }
    fn stream_translator(&self) -> Box<dyn SseTranslator> {
        Box::new(PassThroughSse)
    }
}

/// Register the OpenAI provider as the registry default (the floor for any unrecognized backend type).
pub fn register(reg: &mut ProviderRegistry) {
    reg.register(ProviderRegistration {
        name: "openai",
        factory: Box::new(|cfg| Box::new(OpenAiProvider::from_config(cfg))),
        matches: Box::new(|ctx| ctx.config_type == "openai"),
        priority: 10,
        available: Box::new(|| true),
        is_default: true,
    });
}
