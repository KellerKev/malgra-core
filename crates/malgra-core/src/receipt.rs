//! The per-request **signed governance receipt** (OAA specs/03): the compact, offline-verifiable
//! statement of how one request was governed. Format: `v1.<base64url(canonical json)>.<hex ed25519
//! sig over the canonical json>`, signed with the instance key, which only Core holds.
//!
//! The body carries `{ts, instance, ver, agent, route, pii, sandbox, policy, config_hash,
//! ledger_seq, ledger_hash, request_sha256, req, records, model}` (plus `profile` when a per-caller
//! governance profile applied, `tenant` with `tenant_seq` / `tenant_hash` when the caller belongs to
//! one, and `rule` on a refusal). Never request content.
//!
//! - `ledger_seq` / `ledger_hash`: the head record when the response was governed, this request's
//!   own records included. A record at or before it that was altered, removed or re-signed no
//!   longer matches, and a ledger that ends earlier was cut short.
//! - `records` (OAA 1.1, specs/14 §1): how many records of this request (`req`) the ledger holds up
//!   to `ledger_seq`.
//! - A refused request gets a receipt too: `policy: "block"`, the reason code in `rule`,
//!   `route: "none"`.
//!
//! OAA 1.4: a refusal names the policy it was decided under (`policy_hash`). Whoever
//! refused hands over the policy document ([`Claims::refusal_policy`]) and Core hashes it; a hash
//! is never taken from a front. A refusal Core made itself also names what Core observed: the
//! `detectors` that ran (`pii_block`) and how the caller was identified (`caller_id`,
//! `caller_key`). A refusal never names bytes sent.
//!
//! OAA 1.2 adds what Core itself observed while it forwarded the request (left out when it did
//! not forward it):
//! - `caller_id`: how the caller was identified: `attested` (Core verified the request
//!   attestation over the body it was given; `caller_key` says whether the key was `pinned` in
//!   configuration or came from the `resolver`), `token` (the front checked an agent token) or
//!   `asserted` (the front's word).
//! - `policy_hash`: `canonical_sha256` of the policy document the request was governed by.
//! - `detectors`: each PII detector the masking ran, with its version, or the hash of its
//!   patterns or prompt.
//! - `sent_sha256`: SHA-256 of the bytes Core sent to the model provider.

use crate::attest::InstanceKey;
use crate::audit::AuditLog;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// How the request ended.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Outcome {
    /// Governed and answered: where it ran, what was masked, the verified sandbox, the profile and
    /// tenant it ran under.
    Allowed { route: String, pii: Option<String>, sandbox: Option<String>, profile: Option<String>, tenant: Option<String> },
    /// Refused, with its reason code.
    Refused { rule: String, sandbox: Option<String>, profile: Option<String>, tenant: Option<String> },
}

/// What one receipt states.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Claims {
    pub ts: u64,
    /// The id the control plane assigned to this gateway, if any.
    pub instance: Option<String>,
    /// The gateway's version.
    pub ver: String,
    pub agent: Option<String>,
    /// The hash of the running configuration, read together with `head` (see `head`).
    pub config_hash: Option<String>,
    /// The ledger's NEXT seq and the hash of its last record, read with `config_hash` so the hash is
    /// the one the ledger last named before this head.
    pub head: Option<(u64, String)>,
    pub request_sha256: Option<String>,
    pub req: Option<String>,
    pub model: Option<String>,
    /// A body nothing could read for PII (an audio upload): `pii` says `not_scanned`, never `none`.
    pub pii_not_scanned: bool,
    pub outcome: Outcome,
    /// What Core observed while forwarding the request; never the front's word. A front that asks
    /// Core over its socket sends only the ticket Core gave it with the forward's answer.
    #[serde(default)]
    pub observed: Option<crate::upstream::Observed>,
    /// OAA 1.4, on a refusal: the policy document the request was refused under. The
    /// receipt names its hash (`policy_hash`), which Core computes from this document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal_policy: Option<Value>,
}

/// The unsigned receipt body for `claims`. `ledger` supplies the request's record count and the
/// tenant's own head.
pub fn body(claims: &Claims, ledger: Option<&AuditLog>) -> Value {
    let (ledger_seq, ledger_hash) = match &claims.head {
        Some((next, hash)) if *next > 0 => (Some(next - 1), Some(hash.clone())),
        _ => (None, None),
    };
    let mut body = json!({
        "ts": claims.ts,
        "instance": claims.instance,
        "ver": claims.ver,
        "agent": claims.agent,
        "config_hash": claims.config_hash,
        "ledger_seq": ledger_seq,
        "ledger_hash": ledger_hash,
        "request_sha256": claims.request_sha256,
        "req": claims.req,
    });
    let (profile, tenant) = match &claims.outcome {
        Outcome::Allowed { route, pii, sandbox, profile, tenant } => {
            body["route"] = json!(route);
            let unscanned = if claims.pii_not_scanned { "not_scanned" } else { "none" };
            body["pii"] = json!(pii.as_deref().unwrap_or(unscanned));
            body["sandbox"] = json!(sandbox.as_deref().unwrap_or("none"));
            body["policy"] = json!("allow"); // a governed (non-blocked) response: policy passed or was disabled
            body["model"] = json!(claims.model);
            if let Some(o) = &claims.observed {
                observed(&mut body, o);
            }
            (profile.clone(), tenant.clone())
        }
        Outcome::Refused { rule, sandbox, profile, tenant } => {
            body["route"] = json!("none");
            body["pii"] = json!("none");
            body["sandbox"] = json!(sandbox.as_deref().unwrap_or("none"));
            body["policy"] = json!("block");
            body["rule"] = json!(rule);
            // OAA 1.4 (specs/03 §1): the policy the refusal was decided under, hashed here
            // from the document; the detectors of a refusal the masking made. Never bytes sent.
            let observed = claims.observed.as_ref();
            if let Some(h) = claims.refusal_policy.as_ref().map(crate::policy::policy_hash).or_else(|| observed.and_then(|o| o.policy_hash.clone())) {
                body["policy_hash"] = json!(h);
            }
            if let Some(d) = observed.and_then(|o| o.detectors.as_ref()) {
                body["detectors"] = json!(d);
            }
            // how the caller was identified, when Core identified it before refusing
            if let Some(c) = observed.and_then(|o| o.caller.as_ref()) {
                body["caller_id"] = json!(c.caller_id);
                if let Some(k) = &c.caller_key {
                    body["caller_key"] = json!(k);
                }
            }
            (profile.clone(), tenant.clone())
        }
    };
    // How many of this request's records the head it pins holds (OAA 1.1, specs/14 §1): a
    // request served without a record shows as `records: 0` under the gateway's own signature.
    if let (Some(seq), Some(req), Some(a)) = (ledger_seq, claims.req.as_deref(), ledger) {
        body["records"] = json!(a.take_req_records(req, seq));
    }
    // Left out entirely, not null, when they do not apply.
    if let Some(p) = profile.filter(|p| !p.is_empty()) {
        body["profile"] = json!(p);
    }
    if let Some(t) = tenant.filter(|t| !t.is_empty()) {
        if let Some((tseq, thash)) = ledger.and_then(|a| a.tenant_head(&t)) {
            body["tenant_seq"] = json!(tseq);
            body["tenant_hash"] = json!(thash);
        }
        body["tenant"] = json!(t);
    }
    body
}

/// The OAA 1.2 fields: what Core observed (see the module documentation). Left out, not null,
/// when they do not apply.
fn observed(body: &mut Value, o: &crate::upstream::Observed) {
    if let Some(c) = &o.caller {
        body["caller_id"] = json!(c.caller_id);
        if let Some(k) = &c.caller_key {
            body["caller_key"] = json!(k);
        }
    }
    if let Some(h) = &o.policy_hash {
        body["policy_hash"] = json!(h);
    }
    if let Some(d) = &o.detectors {
        body["detectors"] = json!(d);
    }
    if let Some(s) = &o.sent_sha256 {
        body["sent_sha256"] = json!(s);
    }
}

/// The receipt fields only Core may state: a front that asks Core to sign a receipt cannot set
/// them, Core adds them from what it observed itself.
pub const CORE_OBSERVED: &[&str] = &["caller_id", "caller_key", "policy_hash", "detectors", "sent_sha256"];

/// The signed receipt for `claims`. A front without the key asks Core, which reads its own
/// ledger head and states what it observed: `None` when Core could not be asked.
pub fn sign(key: &InstanceKey, claims: &Claims, ledger: Option<&AuditLog>) -> Option<String> {
    if let Some(r) = key.remote_signer() {
        let mut c = claims.clone();
        // only the ticket crosses: what Core observed is Core's to state
        c.observed = claims.observed.as_ref().and_then(|o| o.ticket).map(|t| crate::upstream::Observed { ticket: Some(t), ..Default::default() });
        return match r.receipt(serde_json::to_value(&c).ok()?) {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("🚨 [core] receipt not signed: {e}");
                None
            }
        };
    }
    Some(key.receipt(&body(claims, ledger)))
}
