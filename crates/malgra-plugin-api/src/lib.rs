//! Plugin API for malgra — the stable trait surface that inference providers (and, later, guardrails)
//! implement. It lets the OSS providers (openai/anthropic/ollama) and out-of-tree providers (e.g. the
//! out-of-tree provider crates, which can live in a separate repo) plug into the gateway
//! without the core depending on any of them.
//!
//! The **pivot format is the OpenAI chat-completions JSON** (`serde_json::Value`). Inbound client
//! requests are converted to the pivot by a [`FrontendAdapter`]; a [`BackendProvider`] turns the pivot
//! into an upstream HTTP request and parses the response back into the pivot; streaming is translated
//! frame-by-frame by [`SseTranslator`]s. The host owns the `reqwest::Client`, timeouts, host-header/IDNA
//! resolution, the PII layer, and the byte-buffering SSE loop — providers only describe *what* to send
//! and *how* to translate frames.
//!
//! ## Stability
//! This crate is the public contract out-of-tree providers compile against. From `1.0.0` it follows
//! semantic versioning: breaking changes to the traits/types below bump the major version. See
//! `CHANGELOG.md`.

use bytes::Bytes;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;

pub mod registry;
pub use registry::{ProviderRegistration, ProviderRegistry, RouteContext};

/// The wire dialect a backend speaks upstream. Drives the pivot↔Anthropic special case without the core
/// ever matching on a concrete provider type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dialect {
    /// OpenAI `/chat/completions` shape (the pivot itself) — openai, ollama, …
    OpenAiChat,
    /// Anthropic `/v1/messages` shape — the provider converts pivot↔anthropic at its edge.
    Anthropic,
}

/// The config the host hands to an out-of-tree provider builder so it can construct its provider for the
/// selected backend `type`. Carries the global model map + extra headers plus the provider's own config
/// section as JSON (the `[provider_config]` table).
pub struct BackendSpec {
    pub backend_type: String,
    pub model_map: HashMap<String, String>,
    pub extra_headers: Vec<(String, String)>,
    pub raw_table: Value,
}

/// An out-of-tree provider builder. The host calls each registered builder with a [`BackendSpec`]; a
/// builder returns `Some(provider)` if it handles `spec.backend_type`, else `None`. This is how a
/// combiner binary injects an out-of-tree provider into a host that otherwise has no knowledge of it.
pub type ExternalProvider = Box<dyn Fn(&BackendSpec) -> Option<Arc<dyn BackendProvider>> + Send + Sync>;

/// Per-provider configuration, passed opaquely as the provider's TOML table rendered to a JSON value.
/// This is the hook that lets a provider carry arbitrary fields (e.g. a custom `pat`/`base_url`)
/// with **zero** dedicated struct fields in the core config.
pub type ProviderConfig = Value;

/// A client request normalized to the OpenAI-chat pivot, plus the routing facts the host extracted once.
#[derive(Clone, Debug)]
pub struct PivotRequest {
    /// OpenAI chat-completions JSON. Providers own/mutate this when building the upstream body.
    pub pivot: Value,
    pub is_streaming: bool,
    /// Client-supplied model name (the provider maps it via [`BackendProvider::map_model`]).
    pub model: String,
    /// Request path (e.g. `/chat/completions`) for wildcard passthrough providers.
    pub path: String,
}

/// What a provider hands back describing the upstream call. The host performs the actual send so that
/// connection pooling, timeouts, and host-header resolution stay centralized.
#[derive(Clone, Debug)]
pub struct UpstreamRequest {
    pub url: String,
    /// The fully provider-transformed request body.
    pub body: Bytes,
    /// Auth + any custom headers (e.g. `anthropic-version`, vendor token-type headers).
    pub headers: Vec<(String, String)>,
    pub accept_sse: bool,
}

/// Translates one upstream SSE frame into zero-or-more pivot SSE frames (or, for a [`FrontendAdapter`],
/// one pivot frame into client frames). Stateful translators keep per-stream state (tool-index tracking,
/// content-block bookkeeping). The host drives the frame-splitting loop and layers PII detokenization in
/// between the provider and frontend translators.
pub trait SseTranslator: Send {
    /// Feed one complete upstream SSE frame; return the frames to emit downstream.
    fn push(&mut self, frame: &str) -> Vec<Bytes>;
    /// End of stream — flush any buffered state (final delta, `[DONE]`, etc.).
    fn finish(&mut self) -> Vec<Bytes>;
}

/// An upstream inference provider (the "back" plugin). Operates on the OpenAI-chat pivot.
#[async_trait::async_trait]
pub trait BackendProvider: Send + Sync {
    /// Stable id, e.g. `"openai"`, `"anthropic"`, `"ollama"`.
    fn name(&self) -> &str;

    /// The wire dialect this provider speaks upstream.
    fn upstream_dialect(&self) -> Dialect;

    /// Map a client model name to the upstream model (user `model_map` overrides take precedence).
    fn map_model(&self, model: &str, user_map: &HashMap<String, String>) -> String;

    /// The provider's configured default/upstream model (used to force the model id on trusted local
    /// routes and for logging).
    fn default_model(&self) -> &str;

    /// The resolved upstream base URL (for passthrough / non-chat requests the host forwards directly).
    fn base_url(&self) -> &str;

    /// The upstream auth/vendor headers this provider attaches (for passthrough / non-chat forwards).
    fn upstream_headers(&self) -> Vec<(String, String)>;

    /// Turn the OpenAI-pivot request into an upstream body + url + headers. Providers own field-stripping,
    /// `max_tokens`↔`max_completion_tokens`, auth, custom headers, and any pivot↔anthropic conversion.
    fn build_request(
        &self,
        req: &PivotRequest,
        base_url: &str,
        user_map: &HashMap<String, String>,
    ) -> Result<UpstreamRequest, String>;

    /// Parse a non-streaming upstream response back into the OpenAI-chat pivot shape.
    fn parse_response(&self, upstream: Value) -> Value;

    /// A fresh, per-stream translator from upstream SSE frames into pivot SSE frames.
    fn stream_translator(&self) -> Box<dyn SseTranslator>;
}

/// A client API dialect (the "front" plugin): converts the client wire format ↔ the OpenAI-chat pivot.
#[async_trait::async_trait]
pub trait FrontendAdapter: Send + Sync {
    fn name(&self) -> &str;

    /// HTTP routes this adapter owns (e.g. `["/v1/messages"]`). A catch-all adapter returns `["/*"]`.
    fn routes(&self) -> &'static [&'static str];

    /// Inbound: raw client body → OpenAI-chat pivot.
    fn to_pivot(&self, body: &[u8], default_model: &str) -> Result<PivotRequest, String>;

    /// Outbound non-streaming: pivot response → client body JSON.
    fn from_pivot(&self, pivot_response: Value, model: &str, req_id: u128) -> Value;

    /// Outbound streaming: a fresh translator from pivot SSE frames → client SSE frames.
    fn stream_translator(&self, model: &str, req_id: u128) -> Box<dyn SseTranslator>;

    /// Render a policy-block response in this client's dialect.
    fn policy_block(&self, rule: &str, reason: &str, severity: &str, streaming: bool, model: &str) -> Bytes;
}

/// Forward-looking guardrail slot (the seam the PII gate + policy judge become later). Not yet wired
/// into the core hot path; defined here so the API is stable when guardrails are pluginized.
#[derive(Clone, Debug)]
pub enum Verdict {
    Allow,
    Block { rule: String, reason: String, severity: String },
    Rewrite(Value),
}

/// A pre/post hook over the pivot. Default impls allow; implementors override what they need.
#[async_trait::async_trait]
pub trait Guardrail: Send + Sync {
    fn name(&self) -> &str;
    /// Inspect/rewrite the inbound pivot before it reaches the backend.
    async fn pre(&self, _pivot: &mut Value) -> Verdict {
        Verdict::Allow
    }
    /// Inspect/rewrite the (non-streaming) pivot response after the backend.
    async fn post(&self, _pivot_response: &mut Value) -> Verdict {
        Verdict::Allow
    }
}
