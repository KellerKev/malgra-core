//! LiteLLM backend provider. [LiteLLM](https://docs.litellm.ai) is an OpenAI-compatible AI gateway in front
//! of 100+ model providers (with its own routing, fallbacks, cost tracking, and virtual keys). malgra sits
//! *in front of* LiteLLM — `agent → malgra (identity / policy / PII / vending / audit) → litellm → model` —
//! adding governance depth LiteLLM doesn't have.
//!
//! Because LiteLLM speaks the OpenAI wire protocol, this provider is a thin wrapper over
//! [`malgra_provider_openai::OpenAiProvider`] with a LiteLLM-appropriate default base URL (the LiteLLM proxy
//! defaults to `:4000`). Auth is the LiteLLM virtual key as a bearer token (`api_key`); arbitrary upstream
//! headers go through `extra_headers`. Future LiteLLM-specific behavior (model discovery, budget headers)
//! hangs off this type without touching the openai provider.

use async_trait::async_trait;
use malgra_plugin_api::{
    BackendProvider, Dialect, PivotRequest, ProviderConfig, ProviderRegistration, ProviderRegistry, SseTranslator,
    UpstreamRequest,
};
use malgra_provider_openai::OpenAiProvider;
use serde_json::Value;
use std::collections::HashMap;

pub struct LiteLlmProvider {
    pub inner: OpenAiProvider,
}

impl LiteLlmProvider {
    pub fn from_config(cfg: &ProviderConfig) -> Self {
        let mut inner = OpenAiProvider::from_config(cfg);
        // LiteLLM's proxy listens on :4000 by default; use it when no base_url is configured.
        if cfg.get("base_url").and_then(|v| v.as_str()).is_none() {
            inner.base_url = "http://localhost:4000/v1".to_string();
        }
        Self { inner }
    }
}

#[async_trait]
impl BackendProvider for LiteLlmProvider {
    fn name(&self) -> &str {
        "litellm"
    }
    fn upstream_dialect(&self) -> Dialect {
        self.inner.upstream_dialect()
    }
    fn map_model(&self, model: &str, user_map: &HashMap<String, String>) -> String {
        // LiteLLM routes by its own model name/alias; pass through (user model_map still wins).
        self.inner.map_model(model, user_map)
    }
    fn default_model(&self) -> &str {
        self.inner.default_model()
    }
    fn base_url(&self) -> &str {
        self.inner.base_url()
    }
    fn upstream_headers(&self) -> Vec<(String, String)> {
        self.inner.upstream_headers()
    }
    fn build_request(
        &self,
        req: &PivotRequest,
        base_url: &str,
        user_map: &HashMap<String, String>,
    ) -> Result<UpstreamRequest, String> {
        self.inner.build_request(req, base_url, user_map)
    }
    fn parse_response(&self, upstream: Value) -> Value {
        self.inner.parse_response(upstream)
    }
    fn stream_translator(&self) -> Box<dyn SseTranslator> {
        self.inner.stream_translator()
    }
}

/// Register the LiteLLM provider under `type = "litellm"`.
pub fn register(reg: &mut ProviderRegistry) {
    reg.register(ProviderRegistration {
        name: "litellm",
        factory: Box::new(|cfg| Box::new(LiteLlmProvider::from_config(cfg))),
        matches: Box::new(|ctx| ctx.config_type == "litellm"),
        priority: 10,
        available: Box::new(|| true),
        is_default: false,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn defaults_to_litellm_proxy_port_and_is_openai_compatible() {
        let p = LiteLlmProvider::from_config(&json!({"api_key": "sk-litellm"}));
        assert_eq!(p.name(), "litellm");
        assert_eq!(p.base_url(), "http://localhost:4000/v1");
        assert_eq!(p.upstream_dialect(), Dialect::OpenAiChat);
        // build_request must match the openai provider exactly (LiteLLM is OpenAI-compatible).
        let body = json!({"model":"gpt-4o","max_tokens":16,"messages":[{"role":"user","content":"hi"}]});
        let req = PivotRequest { pivot: body.clone(), is_streaming: false, model: "gpt-4o".into(), path: "/chat/completions".into() };
        let got = p.build_request(&req, "", &HashMap::new()).unwrap();
        assert_eq!(got.url, "http://localhost:4000/v1/chat/completions");
        assert_eq!(got.headers, vec![("Authorization".to_string(), "Bearer sk-litellm".to_string())]);
    }

    #[test]
    fn honors_explicit_base_url() {
        let p = LiteLlmProvider::from_config(&json!({"base_url": "http://litellm:9000/v1"}));
        assert_eq!(p.base_url(), "http://litellm:9000/v1");
    }
}
