//! Forwarding to the model: the upstream backends (provider plug-ins holding the provider keys)
//! and the credential each call carries. Only Core builds an upstream request with a provider key.

use malgra_plugin_api::{BackendProvider, Dialect, PivotRequest, UpstreamRequest};
use serde::Deserialize;
use serde_json::Value;
use std::net::ToSocketAddrs;
use std::sync::Arc;

#[derive(Deserialize, Clone)]
pub struct BackendConfig {
    /// Backend provider type, e.g. `"openai"`, `"anthropic"`, or `"ollama"`. Additional types can be
    /// supplied by out-of-tree providers that the embedding gateway registers.
    #[serde(rename = "type", default = "default_backend_type")]
    pub backend_type: String,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub api_key: Option<String>,
    #[serde(default = "default_anthropic_version")]
    pub anthropic_version: String,
    #[serde(default)]
    pub default_model: Option<String>,
    #[serde(default)]
    pub extra_headers: std::collections::HashMap<String, String>,
    #[serde(default)]
    pub use_max_completion_tokens: bool,
    /// Upstream credential mode: `"replace"` (default — the configured `api_key` / dynamically
    /// polled token is sent upstream) or `"passthrough"` (reverse-proxy deployments: each
    /// client's own `Authorization` / `x-api-key` is forwarded upstream, so per-caller
    /// budgets and entitlements at the upstream stay intact while this instance applies
    /// policy/PII/audit in the middle). A configured dynamic token still wins.
    #[serde(default = "default_backend_auth")]
    pub auth: String,
}

pub fn default_backend_type() -> String { "openai".to_string() }

pub fn default_backend_auth() -> String { "replace".to_string() }

pub fn default_anthropic_version() -> String { "2023-06-01".to_string() }

#[cfg(any(test, feature = "test-util"))]
impl BackendConfig {
    pub fn default_for_test() -> Self {
        BackendConfig {
            backend_type: "openai".to_string(),
            base_url: Some("http://localhost:11434/v1".to_string()),
            api_key: None,
            anthropic_version: default_anthropic_version(),
            default_model: Some("qwen3.6:35b-a3b".to_string()),
            extra_headers: std::collections::HashMap::new(),
            use_max_completion_tokens: false,
            auth: default_backend_auth(),
        }
    }
}

/// One upstream model endpoint (format, URL, auth, model mapping). malgra holds a `frontier` Backend
/// and, when local-first routing is enabled, an optional `local` Backend; a request is forwarded to
/// whichever the router picks.
/// A selected backend: a thin handle over the chosen [`BackendProvider`] plugin. The provider owns all
/// dialect/auth/transform specifics; the gateway only asks it to build upstream requests and parse responses.
#[derive(Clone)]
pub struct Backend {
    pub provider: Arc<dyn BackendProvider>,
}

impl Backend {
    pub fn dialect(&self) -> Dialect {
        self.provider.upstream_dialect()
    }
    pub fn default_model(&self) -> &str {
        self.provider.default_model()
    }
    /// Build the upstream request (url + body + headers) from an OpenAI-pivot value.
    pub fn build(&self, pivot: Value, is_streaming: bool, model: &str, path: &str) -> Result<UpstreamRequest, String> {
        self.provider.build_request(
            &PivotRequest { pivot, is_streaming, model: model.to_string(), path: path.to_string() },
            "",
            &std::collections::HashMap::new(),
        )
    }
    pub fn parse_response(&self, v: Value) -> Value {
        self.provider.parse_response(v)
    }
    /// Apply the provider's upstream headers to a request builder.
    pub fn apply_headers(&self, builder: reqwest::RequestBuilder, headers: &[(String, String)]) -> reqwest::RequestBuilder {
        let mut b = builder;
        for (k, v) in headers {
            b = b.header(k, v);
        }
        b
    }
}

/// Decide the upstream credential for a call.
/// Precedence: dynamically polled token (managed sidecars) > the caller's own credential when
/// `[backend] auth = "passthrough"` (reverse-proxy deployments — per-caller budgets stay intact
/// at the upstream) > the provider's configured static credential.
/// Providers emit either `Authorization: Bearer …` (OpenAI dialect) or `x-api-key: …` (Anthropic
/// dialect); whichever form applies is the one replaced. All other headers (e.g. static
/// `[backend.extra_headers]`) pass through.
pub fn override_auth(
    dynamic_token: Option<&str>,
    passthrough_auth: bool,
    headers: &[(String, String)],
    inbound_cred: Option<&(String, String)>,
) -> Vec<(String, String)> {
    if let Some(tok) = dynamic_token {
        return replace_auth_headers(headers, tok);
    }
    if passthrough_auth {
        if let Some((name, value)) = inbound_cred {
            let mut out: Vec<(String, String)> = headers
                .iter()
                .filter(|(k, _)| {
                    !k.eq_ignore_ascii_case("authorization") && !k.eq_ignore_ascii_case("x-api-key")
                })
                .cloned()
                .collect();
            out.push((name.clone(), value.clone()));
            return out;
        }
    }
    headers.to_vec()
}

/// The caller's own credential header, for `[backend] auth = "passthrough"`. Keeps the
/// header NAME so the upstream sees the same dialect the client used.
pub fn inbound_credential(headers: &reqwest::header::HeaderMap) -> Option<(String, String)> {
    for name in ["authorization", "x-api-key"] {
        if let Some(v) = headers.get(name).and_then(|v| v.to_str().ok()) {
            return Some((name.to_string(), v.to_string()));
        }
    }
    None
}

pub fn replace_auth_headers(headers: &[(String, String)], tok: &str) -> Vec<(String, String)> {
    let uses_api_key = headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("x-api-key"));
    let mut out: Vec<(String, String)> = headers
        .iter()
        .filter(|(k, _)| !k.eq_ignore_ascii_case("authorization") && !k.eq_ignore_ascii_case("x-api-key"))
        .cloned()
        .collect();
    if uses_api_key {
        out.push(("x-api-key".to_string(), tok.to_string()));
    } else {
        out.push(("Authorization".to_string(), format!("Bearer {}", tok)));
    }
    out
}

/// Resolve a base URL to `(resolved_url, upstream_host_override)`. Underscore hostnames are
/// IDNA-incompatible for reqwest, so they're resolved to an IP with the original host kept as a `Host`
/// header override. Non-underscore hosts pass through unchanged.
pub fn resolve_base_url(base_url_str: &str) -> (String, Option<String>) {
    let is_https = base_url_str.starts_with("https://");
    let without_scheme = base_url_str.trim_start_matches("https://").trim_start_matches("http://");
    let host = without_scheme.split('/').next().unwrap_or("localhost");
    let host_no_port = host.split(':').next().unwrap_or(host);
    if !host_no_port.contains('_') {
        return (base_url_str.to_string(), None);
    }
    let port: u16 = host.split(':').nth(1).and_then(|p| p.parse().ok()).unwrap_or(if is_https { 443 } else { 80 });
    match format!("{}:{}", host_no_port, port).to_socket_addrs().ok().and_then(|mut a| a.next()) {
        Some(addr) => {
            eprintln!("📡 Hostname has underscores (IDNA-incompatible), resolved {} -> {}", host_no_port, addr.ip());
            let ip_host = if addr.ip().is_ipv6() { format!("[{}]", addr.ip()) } else { addr.ip().to_string() };
            (base_url_str.replace(host_no_port, &ip_host), Some(host_no_port.to_string()))
        }
        None => {
            eprintln!("⚠️  Failed to resolve {}, using as-is", host_no_port);
            (base_url_str.to_string(), None)
        }
    }
}

/// Build a [`Backend`] from a `[backend]`-shaped config (used for the local-first `[routing.local]`).
pub fn default_base_for(provider_type: &str) -> String {
    match provider_type {
        "anthropic" => "https://api.anthropic.com",
        "ollama" => "http://localhost:11434/v1",
        "litellm" => "http://localhost:4000/v1",
        _ => "https://api.openai.com/v1",
    }
    .to_string()
}

pub fn default_model_for(provider_type: &str) -> String {
    match provider_type {
        "ollama" => "llama3.1",
        "anthropic" => "claude-sonnet-4-20250514",
        _ => "gpt-4o",
    }
    .to_string()
}

/// Construct the right [`BackendProvider`] plugin for a built-in backend `type`. Types provided by
/// out-of-tree providers are handled in [`build_frontier`] before this; anything else fails cleanly here.
#[allow(clippy::too_many_arguments)]
pub fn build_provider(
    provider_type: &str,
    base_url: String,
    api_key: Option<String>,
    default_model: String,
    anthropic_version: String,
    model_map: std::collections::HashMap<String, String>,
    extra_headers: std::collections::HashMap<String, String>,
    use_max_completion_tokens: bool,
) -> Result<Arc<dyn BackendProvider>, String> {
    let (base, host) = resolve_base_url(base_url.trim_end_matches('/'));
    let extra: Vec<(String, String)> = extra_headers.into_iter().collect();
    let api_key = api_key.filter(|k| !k.is_empty());
    match provider_type {
        "openai" => Ok(Arc::new(malgra_provider_openai::OpenAiProvider {
            base_url: base,
            api_key,
            default_model,
            model_map,
            use_max_completion_tokens,
            upstream_host: host,
            extra_headers: extra,
        })),
        "ollama" => Ok(Arc::new(malgra_provider_ollama::OllamaProvider {
            base_url: base,
            api_key,
            default_model,
            model_map,
            upstream_host: host,
            extra_headers: extra,
        })),
        "anthropic" => Ok(Arc::new(malgra_provider_anthropic::AnthropicProvider {
            base_url: base,
            api_key,
            anthropic_version,
            default_model,
            model_map,
            upstream_host: host,
            extra_headers: extra,
        })),
        // LiteLLM is OpenAI-compatible (an AI gateway in front of 100+ models). Wrap the OpenAI provider.
        "litellm" => Ok(Arc::new(malgra_provider_litellm::LiteLlmProvider {
            inner: malgra_provider_openai::OpenAiProvider {
                base_url: base,
                api_key,
                default_model,
                model_map,
                use_max_completion_tokens,
                upstream_host: host,
                extra_headers: extra,
            },
        })),
        other => Err(format!(
            "backend type '{other}' is not available in this build. Built-in types are openai, anthropic, \
             ollama, and litellm; other types require an out-of-tree provider registered by the gateway."
        )),
    }
}

/// Select the frontier provider: consult the injected out-of-tree builders first, then fall back to the
/// built-in providers. An out-of-tree provider receives a [`malgra_plugin_api::BackendSpec`] carrying the global model map +
/// extra headers and the opaque `[provider_config]` table, so core needs no knowledge of it.
pub fn build_frontier(
    externals: &[malgra_plugin_api::ExternalProvider],
    backend_type: &str,
    backend_cfg: Option<&BackendConfig>,
    model_map: &std::collections::HashMap<String, String>,
    provider_table: Option<&toml::Value>,
) -> Result<Arc<dyn BackendProvider>, String> {
    let extra_headers: Vec<(String, String)> =
        backend_cfg.map(|b| b.extra_headers.clone().into_iter().collect()).unwrap_or_default();
    let raw_table = provider_table.and_then(|t| serde_json::to_value(t).ok()).unwrap_or(Value::Null);
    let spec = malgra_plugin_api::BackendSpec {
        backend_type: backend_type.to_string(),
        model_map: model_map.clone(),
        extra_headers,
        raw_table,
    };
    for ext in externals {
        if let Some(p) = ext(&spec) {
            return Ok(p);
        }
    }
    build_provider(
        backend_type,
        backend_cfg.and_then(|b| b.base_url.clone()).unwrap_or_else(|| default_base_for(backend_type)),
        backend_cfg.and_then(|b| b.api_key.clone()),
        backend_cfg.and_then(|b| b.default_model.clone()).unwrap_or_else(|| default_model_for(backend_type)),
        backend_cfg.map(|b| b.anthropic_version.clone()).unwrap_or_else(default_anthropic_version),
        model_map.clone(),
        backend_cfg.map(|b| b.extra_headers.clone()).unwrap_or_default(),
        backend_cfg.map(|b| b.use_max_completion_tokens).unwrap_or(false),
    )
}

/// Build a [`Backend`] from a `[backend]`-shaped config (used for the local-first `[routing.local]`).
pub fn backend_from_config(cfg: &BackendConfig, model_map: std::collections::HashMap<String, String>) -> Result<Backend, String> {
    let base = cfg.base_url.clone().unwrap_or_else(|| default_base_for(&cfg.backend_type));
    let default_model = cfg.default_model.clone().unwrap_or_else(|| default_model_for(&cfg.backend_type));
    let provider = build_provider(
        &cfg.backend_type,
        base,
        cfg.api_key.clone(),
        default_model,
        cfg.anthropic_version.clone(),
        model_map,
        cfg.extra_headers.clone(),
        cfg.use_max_completion_tokens,
    )?;
    Ok(Backend { provider })
}

#[cfg(test)]
mod token_poller_tests {
    use super::*;

    #[test]
    fn replaces_bearer_authorization() {
        let headers = vec![
            ("Authorization".to_string(), "Bearer sk-static".to_string()),
            ("X-Agent-Key".to_string(), "gate".to_string()),
        ];
        let out = replace_auth_headers(&headers, "sk-polled");
        assert!(out.contains(&("Authorization".to_string(), "Bearer sk-polled".to_string())));
        assert!(out.contains(&("X-Agent-Key".to_string(), "gate".to_string())));
        assert_eq!(out.iter().filter(|(k, _)| k.eq_ignore_ascii_case("authorization")).count(), 1);
    }

    #[test]
    fn replaces_anthropic_api_key_in_place_of_bearer() {
        let headers = vec![
            ("x-api-key".to_string(), "sk-ant-static".to_string()),
            ("anthropic-version".to_string(), "2023-06-01".to_string()),
        ];
        let out = replace_auth_headers(&headers, "sk-polled");
        assert!(out.contains(&("x-api-key".to_string(), "sk-polled".to_string())));
        assert!(!out.iter().any(|(k, _)| k.eq_ignore_ascii_case("authorization")));
        assert!(out.contains(&("anthropic-version".to_string(), "2023-06-01".to_string())));
    }

    #[test]
    fn injects_bearer_when_no_credential_present() {
        let out = replace_auth_headers(&[], "sk-polled");
        assert_eq!(out, vec![("Authorization".to_string(), "Bearer sk-polled".to_string())]);
    }
}
