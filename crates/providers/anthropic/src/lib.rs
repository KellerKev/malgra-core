//! Anthropic Messages API provider. Speaks the Anthropic dialect upstream: it converts the OpenAI pivot
//! request into a `/v1/messages` body and parses the native Anthropic response back into the pivot. The
//! streaming SSE translator (Anthropic events → OpenAI deltas) is filled in during the SSE step; until
//! then a passthrough placeholder is used (the hot path still uses the core inline translator).

use async_trait::async_trait;
use bytes::Bytes;
use malgra_plugin_api::{
    BackendProvider, Dialect, PivotRequest, ProviderConfig, ProviderRegistration, ProviderRegistry, SseTranslator,
    UpstreamRequest,
};
use serde_json::Value;
use std::collections::HashMap;

struct PassThroughSse;
impl SseTranslator for PassThroughSse {
    fn push(&mut self, frame: &str) -> Vec<Bytes> {
        vec![Bytes::from(frame.to_string())]
    }
    fn finish(&mut self) -> Vec<Bytes> {
        vec![]
    }
}

pub struct AnthropicProvider {
    pub base_url: String,
    pub api_key: Option<String>,
    pub anthropic_version: String,
    pub default_model: String,
    pub model_map: HashMap<String, String>,
    pub upstream_host: Option<String>,
    pub extra_headers: Vec<(String, String)>,
}

impl AnthropicProvider {
    pub fn from_config(cfg: &ProviderConfig) -> Self {
        let base_url = cfg
            .get("base_url")
            .and_then(|v| v.as_str())
            .unwrap_or("https://api.anthropic.com")
            .trim_end_matches('/')
            .to_string();
        let api_key = cfg.get("api_key").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).map(String::from);
        let anthropic_version =
            cfg.get("anthropic_version").and_then(|v| v.as_str()).unwrap_or("2023-06-01").to_string();
        Self {
            base_url,
            api_key,
            anthropic_version,
            default_model: cfg.get("default_model").and_then(|v| v.as_str()).unwrap_or("claude-sonnet-4-20250514").to_string(),
            model_map: HashMap::new(),
            upstream_host: None,
            extra_headers: vec![],
        }
    }

    fn headers(&self) -> Vec<(String, String)> {
        let mut h = vec![("anthropic-version".into(), self.anthropic_version.clone())];
        if let Some(ref k) = self.api_key {
            h.push(("x-api-key".into(), k.clone()));
        }
        if let Some(ref host) = self.upstream_host {
            h.push(("Host".into(), host.clone()));
        }
        h.extend(self.extra_headers.iter().cloned());
        h
    }
}

#[async_trait]
impl BackendProvider for AnthropicProvider {
    fn name(&self) -> &str {
        "anthropic"
    }
    fn upstream_dialect(&self) -> Dialect {
        Dialect::Anthropic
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
        let (anthropic_req, _) = malgra_convert::openai_to_anthropic_request(&pivot_bytes, &mapped)?;
        let body = serde_json::to_vec(&anthropic_req).map_err(|e| e.to_string())?;
        Ok(UpstreamRequest {
            // Anthropic always targets /v1/messages regardless of the inbound path.
            url: format!("{}/v1/messages", self.base_url),
            body: Bytes::from(body),
            headers: self.headers(),
            accept_sse: req.is_streaming,
        })
    }
    fn parse_response(&self, upstream: Value) -> Value {
        malgra_convert::anthropic_response_to_openai(&upstream)
    }
    fn stream_translator(&self) -> Box<dyn SseTranslator> {
        Box::new(PassThroughSse)
    }
}

pub fn register(reg: &mut ProviderRegistry) {
    reg.register(ProviderRegistration {
        name: "anthropic",
        factory: Box::new(|cfg| Box::new(AnthropicProvider::from_config(cfg))),
        matches: Box::new(|ctx| ctx.config_type == "anthropic"),
        priority: 10,
        available: Box::new(|| true),
        is_default: false,
    });
}
