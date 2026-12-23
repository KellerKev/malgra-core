//! **The forward operation**: the only way a request reaches a model. Core masks personal data
//! (frontier route), adds the system notes, builds the upstream request with the provider's key,
//! records what it did and sends it. The gateway in front hands Core a [`ForwardSpec`]: the
//! request as the gateway prepared it, the route its policy chose, the masking its policy asks for
//! and the context the ledger records are stamped with. It gets the upstream response back, the
//! masking summary and the restore vault.
//!
//! What Core states about a request in its receipt (the model addressed, what was masked, the
//! route) is what this operation did, not what the front says it did.

use crate::audit::{self, AuditLog};
use crate::forward::Backend;
use crate::pii::{self, NoteShape, PiiGate, Vault};
use bytes::Bytes;
use futures::stream::BoxStream;
use futures::StreamExt;
use malgra_plugin_api::{PivotRequest, UpstreamRequest};
use reqwest::header::HeaderMap;
use reqwest::{Client, Method, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;

/// What is sent upstream.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Payload {
    /// An OpenAI-chat-shaped pivot the backend's provider turns into its own request (URL, body and
    /// headers). `model` is the client's model name, mapped by the provider.
    Build { pivot: Value, streaming: bool, model: String, path: String },
    /// A JSON body sent as it is to `<backend base>/<path>` with the provider's headers (an
    /// Anthropic Messages request to an Anthropic backend).
    Json { path: String, body: Value },
    /// A body that is not a JSON object (an audio upload, a GET), sent to `<backend base><path>`.
    /// A body that still parses as JSON is masked like the others.
    Raw {
        path: String,
        #[serde(with = "crate::proto::b64opt", default)]
        body: Option<Vec<u8>>,
    },
}

/// Which HTTP client and time budget the call uses.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Budget {
    /// The model call itself (`[proxy] timeout_secs`).
    Inference,
    /// The policy judge's classifier call (`[policy] judge_timeout_ms`).
    Judge,
}

/// Masking for this request (the policy's `pii`, frontier route only).
#[derive(Clone)]
pub struct MaskSpec {
    pub gate: Arc<PiiGate>,
    /// (kind, value) entities the front's own checks found (the tenant's guard): masked together
    /// with the detectors' matches. They can only add masking, never remove any.
    pub extra: Vec<(String, String)>,
}

/// How the ledger records Core writes about this request are stamped. Asserted by the front: who
/// the caller is and which profile and tenant apply is the front's statement.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Stamp {
    pub agent: String,
    pub profile: String,
    pub tenant: Option<String>,
    pub caller: Option<String>,
    /// The request id its records carry (`req`).
    pub request: Option<String>,
    /// The profile records `pii_tokenized` / `pii_blocked`.
    pub audit_governance: bool,
    /// The profile records `inference_allowed` for every request that passed.
    pub audit_passes: bool,
    /// The policy tier was on (`policy=on` in `inference_allowed`).
    pub policy_on: bool,
    /// A short id for log lines.
    pub log_id: u64,
}

impl Stamp {
    pub fn stamp(&self, e: audit::Entry) -> audit::Entry {
        let mut e = e;
        if !self.profile.is_empty() {
            e = e.profile(&self.profile);
        }
        if let Some(t) = &self.tenant {
            e = e.tenant(t);
        }
        if let Some(c) = &self.caller {
            e = e.caller(c);
        }
        if let Some(r) = &self.request {
            e = e.request(r);
        }
        e
    }
}

/// Whether and how the request is recorded as passed (`inference_allowed`).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Pass {
    /// Not a model request (a GET, a model list): no record.
    None,
    /// A model request: recorded with what was masked.
    Inference,
    /// A body nothing could scan (an audio upload): recorded as `pii=not_scanned`.
    NotScanned,
}

/// One forward.
pub struct ForwardSpec {
    /// `frontier` or `local`: the backend the front's policy chose.
    pub route: String,
    pub method: Method,
    pub payload: Payload,
    pub budget: Budget,
    /// Request headers set before the provider's (content type, accept, ...). Never credentials.
    pub headers: Vec<(String, String)>,
    /// The caller's own credential, for `[backend] auth = "passthrough"`.
    pub inbound_cred: Option<(String, String)>,
    /// Masking (frontier only); `None`: the request is sent as it is.
    pub mask: Option<MaskSpec>,
    /// Where the placeholder and front notes go in this request's dialect, if anywhere.
    pub note_shape: Option<NoteShape>,
    /// System notes from the front, added after masking (e.g. that untrusted parts were withheld).
    pub notes: Vec<String>,
    pub stamp: Stamp,
    pub pass: Pass,
    /// Sign the built body for the upstream (`x-malgra-attestation`): a sidecar without its own
    /// instance key. Only in a single process.
    pub sign_outbound: Option<fn(&[u8]) -> Option<String>>,
    /// The policy document the front's governance applied to this request: its hash goes into the
    /// receipt (`policy_hash`). With `"require_attested_requests": true` Core forwards only a
    /// request whose attestation it verified itself.
    pub policy: Option<Value>,
    /// What Core checks about the caller itself (see `crate::caller`).
    pub caller: crate::caller::Evidence,
}

/// Why a forward did not reach the model.
#[derive(Debug)]
pub enum ForwardError {
    /// The policy's masking refuses this request (PII action `block`): the refusal reason, and what
    /// Core observed (OAA 1.4: the policy, the detectors that ran, how the caller was
    /// identified; over the socket only the ticket for them).
    Blocked(String, Box<Observed>),
    /// The provider could not build the request.
    Build(String),
    /// Sending failed (connection, timeout).
    Send(String),
    /// Core refused the request under the policy: `(rule, reason)`, and what Core observed.
    Refused(String, String, Box<Observed>),
}

impl std::fmt::Display for ForwardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ForwardError::Blocked(m, _) | ForwardError::Build(m) | ForwardError::Send(m) | ForwardError::Refused(_, m, _) => f.write_str(m),
        }
    }
}

/// An error while reading the upstream response body.
#[derive(Debug, Clone)]
pub struct BodyError(pub String);

impl std::fmt::Display for BodyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BodyError {}

enum Body {
    Http(reqwest::Response),
    Stream(BoxStream<'static, Result<Bytes, BodyError>>),
}

/// The upstream's answer, read like a `reqwest::Response`, in one process or from Core's socket.
pub struct UpstreamResponse {
    status: StatusCode,
    headers: HeaderMap,
    body: Body,
}

impl UpstreamResponse {
    pub fn from_parts(status: StatusCode, headers: HeaderMap, body: BoxStream<'static, Result<Bytes, BodyError>>) -> Self {
        UpstreamResponse { status, headers, body: Body::Stream(body) }
    }
    pub fn status(&self) -> StatusCode {
        self.status
    }
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }
    pub fn bytes_stream(self) -> BoxStream<'static, Result<Bytes, BodyError>> {
        match self.body {
            Body::Http(r) => r.bytes_stream().map(|c| c.map_err(|e| BodyError(e.to_string()))).boxed(),
            Body::Stream(s) => s,
        }
    }
    pub async fn bytes(self) -> Result<Bytes, BodyError> {
        match self.body {
            Body::Http(r) => r.bytes().await.map_err(|e| BodyError(e.to_string())),
            Body::Stream(mut s) => {
                let mut buf = Vec::new();
                while let Some(c) = s.next().await {
                    buf.extend_from_slice(&c?);
                }
                Ok(Bytes::from(buf))
            }
        }
    }
    pub async fn text(self) -> Result<String, BodyError> {
        match self.body {
            Body::Http(r) => r.text().await.map_err(|e| BodyError(e.to_string())),
            other => {
                let b = UpstreamResponse { status: self.status, headers: self.headers, body: other }.bytes().await?;
                Ok(String::from_utf8_lossy(&b).into_owned())
            }
        }
    }
    pub async fn json<T: serde::de::DeserializeOwned>(self) -> Result<T, BodyError> {
        match self.body {
            Body::Http(r) => r.json().await.map_err(|e| BodyError(e.to_string())),
            other => {
                let b = UpstreamResponse { status: self.status, headers: self.headers, body: other }.bytes().await?;
                serde_json::from_slice(&b).map_err(|e| BodyError(format!("error decoding response body: {e}")))
            }
        }
    }
}

/// What the forward did, and the upstream's answer.
pub struct Forwarded {
    pub response: UpstreamResponse,
    /// The masking summary (`X-Malgra-PII`), when anything was found.
    pub pii: Option<String>,
    /// The vault that restores the masked values in the answer, when anything was tokenized.
    pub vault: Option<Arc<Vault>>,
    /// The model the request addressed upstream (what the receipt names).
    pub model: Option<String>,
    /// What Core observed, for the receipt.
    pub facts: Observed,
}

/// What Core itself observed about one forward: the receipt states these, not the front's claims.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Observed {
    pub route: String,
    pub model: Option<String>,
    /// The masking summary; `not_scanned` for a body nothing could read.
    pub pii: Option<String>,
    /// The detectors the masking ran (none when nothing was masked by policy).
    pub detectors: Option<Vec<Value>>,
    /// `canonical_sha256` of the policy document.
    pub policy_hash: Option<String>,
    /// SHA-256 (hex) of the exact body Core sent upstream.
    pub sent_sha256: Option<String>,
    pub caller: Option<crate::caller::Identified>,
    /// Core's handle on these facts when it runs in its own process: the front hands it back to
    /// have the receipt signed, and Core states the facts it kept, not the front's copy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<u64>,
}

/// Where a forward runs: the backend the route names, the clients, the upstream credential.
pub struct Ctx<'a> {
    pub backend: &'a Backend,
    pub client: &'a Client,
    pub judge_client: &'a Client,
    /// The polled upstream token, which wins over every other credential.
    pub dynamic_token: Option<&'a str>,
    pub passthrough_auth: bool,
    pub ledger: Option<&'a Arc<AuditLog>>,
    /// Print the masking log line (`[pii] log = true` and the gateway logs at info).
    pub log_info: bool,
}

/// Mask `v` with `m`: the ledger records (profile opt-in, counts and kinds only, never values) and
/// the placeholder note. `Err` is the refusal reason when the masking blocks the request.
async fn mask(ctx: &Ctx<'_>, spec: &ForwardSpec, m: &MaskSpec, v: &mut Value) -> Result<(Option<Arc<Vault>>, Option<String>), String> {
    let scan = m.gate.scan_and_tokenize_with(v, &m.extra).await;
    let st = &spec.stamp;
    if scan.found_any() && m.gate.log && ctx.log_info {
        println!("[{:06}] PII {} agent={}", st.log_id, scan.header_value(), st.agent);
    }
    if scan.found_any() && st.audit_governance {
        let mut detail = format!("redactions={} kinds={}", scan.redactions, scan.kinds.join(","));
        if scan.action() == "mixed" {
            if let Some(a) = scan.actions_value() {
                detail.push_str(" actions=");
                detail.push_str(&a);
            }
        }
        let entry = if scan.blocked {
            audit::Entry::new("pii_blocked", "deny").agent(&st.agent).decision(if scan.action() == "mixed" { "mixed" } else { "block" }).detail(&detail)
        } else {
            audit::Entry::new("pii_tokenized", "ok").agent(&st.agent).decision(scan.action()).detail(&detail)
        };
        audit::record(&ctx.ledger.cloned(), st.stamp(entry));
    }
    if scan.blocked {
        let which = scan.actions.iter().filter(|(_, a)| *a == "block").map(|(k, _)| k.as_str()).collect::<Vec<_>>().join(",");
        return Err(if which.is_empty() {
            "Request blocked: detected sensitive data (PII action=block)".to_string()
        } else {
            format!("Request blocked: detected sensitive data (PII action=block for {which})")
        });
    }
    let header = if scan.found_any() { Some(scan.header_value()) } else { None };
    let vault = if scan.vault.is_empty() { None } else { Some(Arc::new(scan.vault)) };
    if vault.is_some() {
        if let Some(shape) = spec.note_shape {
            pii::add_placeholder_note(v, shape);
        }
    }
    Ok((vault, header))
}

/// The ledger record for a request about to be forwarded (profile opt-in `audit_passes`).
fn record_pass(ctx: &Ctx<'_>, spec: &ForwardSpec, pii: &Option<String>, model: &Option<String>) {
    let st = &spec.stamp;
    if !st.audit_passes || spec.pass == Pass::None {
        return;
    }
    let pii = if spec.pass == Pass::NotScanned { "not_scanned".to_string() } else { pii.as_deref().unwrap_or("none").replace("; ", ",").replace(' ', "") };
    let policy = if st.policy_on { "on" } else { "off" };
    audit::record(
        &ctx.ledger.cloned(),
        st.stamp(
            audit::Entry::new("inference_allowed", "ok")
                .agent(&st.agent)
                .decision("allow")
                // one key=value per field: the PII summary's own separators become commas. The
                // model is the one the receipt names (as the gateway addressed it), as one token.
                .detail(&format!("policy={policy} pii={pii} route={}{}", spec.route,
                                 model.as_ref().map(|m| format!(" model={}", audit::detail_token(m))).unwrap_or_default())),
        ),
    );
}

/// The detectors a masking runs: the gate's, and the values the front's own checks handed in.
fn ran(m: &MaskSpec) -> Vec<Value> {
    let mut d = m.gate.detectors();
    if !m.extra.is_empty() {
        d.push(json!({"name": "front", "count": m.extra.len()}));
    }
    d
}

/// The masking refused the request: the reason, and what Core observed (OAA 1.4: a refusal
/// names its policy, the detectors that ran and how the caller was identified).
fn blocked(reason: String, m: &MaskSpec, policy_hash: &Option<String>, caller: &crate::caller::Identified) -> ForwardError {
    let seen = Observed { route: "none".into(), policy_hash: policy_hash.clone(), detectors: Some(ran(m)), caller: Some(caller.clone()), ..Default::default() };
    ForwardError::Blocked(reason, Box::new(seen))
}

/// Forward one request (see the module documentation).
pub async fn forward(ctx: &Ctx<'_>, mut spec: ForwardSpec) -> Result<Forwarded, ForwardError> {
    let be = ctx.backend;
    let caller = crate::caller::identify(&spec.caller);
    let policy_hash = spec.policy.as_ref().map(crate::policy::policy_hash);
    // a policy that is switched off requires nothing; its document is still named (OAA 1.5)
    let require_attested = spec.policy.as_ref().filter(|p| p.get("enabled") != Some(&Value::Bool(false)))
        .and_then(|p| p.get("require_attested_requests")).and_then(|v| v.as_bool()).unwrap_or(false);
    if require_attested && !caller.attested() {
        let st = &spec.stamp;
        audit::record(&ctx.ledger.cloned(), st.stamp(
            audit::Entry::new("attestation_rejected", "deny").agent(&st.agent).decision("attestation_required")
                .detail("by=core require_attested_requests: Core did not verify an attestation of this request")));
        let seen = Observed { route: "none".into(), policy_hash: policy_hash.clone(), caller: Some(caller), ..Default::default() };
        return Err(ForwardError::Refused("attestation_required".into(),
            "this policy requires requests the gateway's Core verified as attested by the caller".into(), Box::new(seen)));
    }
    let local = spec.route == "local";
    let mask_spec = if local { None } else { spec.mask.clone() };
    let mut vault = None;
    let mut pii_header = None;
    // mask, force the local model, add the front's notes: in the order the gateway always used
    let mut payload = std::mem::replace(&mut spec.payload, Payload::Raw { path: String::new(), body: None });
    match &mut payload {
        Payload::Build { pivot: v, .. } | Payload::Json { body: v, .. } => {
            if let Some(m) = &mask_spec {
                let (vt, h) = mask(ctx, &spec, m, v).await.map_err(|r| blocked(r, m, &policy_hash, &caller))?;
                vault = vt;
                pii_header = h;
            } else if local {
                v["model"] = json!(be.default_model());
            }
            if let Some(shape) = spec.note_shape {
                for n in &spec.notes {
                    pii::add_system_note(v, shape, n);
                }
            }
        }
        Payload::Raw { body: Some(b), .. } => {
            if let Ok(mut v) = serde_json::from_slice::<Value>(b) {
                if let Some(m) = &mask_spec {
                    let (vt, h) = mask(ctx, &spec, m, &mut v).await.map_err(|r| blocked(r, m, &policy_hash, &caller))?;
                    vault = vt;
                    pii_header = h;
                } else if local && v.is_object() {
                    v["model"] = json!(be.default_model());
                }
                *b = serde_json::to_vec(&v).unwrap_or_else(|_| b.clone());
            }
        }
        Payload::Raw { body: None, .. } => {}
    }
    let client = match spec.budget {
        Budget::Inference => ctx.client,
        Budget::Judge => ctx.judge_client,
    };
    // The provider names the model when it builds the request, and would name the one the caller
    // asked for. On the local route that is the frontier's model, which the local server does not
    // have: there the model is the local one, in the request and so in the receipt.
    if local {
        if let Payload::Build { model, .. } = &mut payload {
            *model = be.default_model().to_string();
        }
    }
    // the request with the provider's headers and the credential this call carries
    let (url, body, provider_headers, model) = match payload {
        Payload::Build { pivot, streaming, model, path } => {
            let noted = be.provider.map_model(&model, &std::collections::HashMap::new());
            let u: UpstreamRequest = be
                .provider
                .build_request(&PivotRequest { pivot, is_streaming: streaming, model, path }, "", &std::collections::HashMap::new())
                .map_err(ForwardError::Build)?;
            (u.url, Some(u.body), u.headers, Some(noted))
        }
        Payload::Json { path, body } => {
            let model = body.get("model").and_then(|m| m.as_str()).map(String::from);
            let bytes = serde_json::to_vec(&body).map_err(|e| ForwardError::Build(e.to_string()))?;
            (format!("{}{}", be.provider.base_url(), path), Some(Bytes::from(bytes)), be.provider.upstream_headers(), model)
        }
        Payload::Raw { path, body } => (format!("{}{}", be.provider.base_url(), path), body.map(Bytes::from), be.provider.upstream_headers(), None),
    };
    let auth = crate::forward::override_auth(ctx.dynamic_token, ctx.passthrough_auth, &provider_headers, spec.inbound_cred.as_ref());
    let mut b = client.request(spec.method.clone(), &url);
    for (k, v) in &spec.headers {
        if !(k.eq_ignore_ascii_case("authorization") || k.eq_ignore_ascii_case("x-api-key") || k.eq_ignore_ascii_case("host")) {
            b = b.header(k.as_str(), v.as_str());
        }
    }
    b = be.apply_headers(b, &auth);
    let carries_body = spec.method != Method::GET && spec.method != Method::HEAD;
    let mut sent_sha256 = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(b""));
    if carries_body {
        if let Some(body) = body.filter(|b| !b.is_empty()) {
            sent_sha256 = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&body));
            if let Some(sign) = spec.sign_outbound {
                if let Some(att) = sign(&body).and_then(|a| reqwest::header::HeaderValue::from_str(&a).ok()) {
                    // under both names (OAA specs/00 §2.1): the receiver may read only the earlier one
                    b = b.header("oaa-attestation", att.clone()).header("x-malgra-attestation", att);
                }
            }
            b = b.body(body);
        }
    }
    record_pass(ctx, &spec, &pii_header, &model);
    let facts = Observed {
        route: spec.route.clone(),
        model: model.clone(),
        pii: if spec.pass == Pass::NotScanned { Some("not_scanned".into()) } else { pii_header.clone() },
        detectors: mask_spec.as_ref().map(ran),
        policy_hash,
        sent_sha256: Some(sent_sha256),
        caller: Some(caller),
        ticket: None,
    };
    let resp = b.send().await.map_err(|e| ForwardError::Send(e.to_string()))?;
    Ok(Forwarded {
        response: UpstreamResponse { status: resp.status(), headers: resp.headers().clone(), body: Body::Http(resp) },
        pii: pii_header,
        vault,
        model,
        facts,
    })
}
