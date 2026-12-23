//! **How the caller was identified**, as Core states it in a receipt (OAA 1.2).
//!
//! The gateway in front authenticates callers (API keys, agent tokens, its resolver) and tells Core
//! who the caller is: that is its assertion. Core checks for itself what it can: a request
//! attestation (OAA specs/04) is a signature over the canonical hash of the request body, so Core
//! verifies the signature and that the body it was given is the one the caller attested. A front
//! that changed the body, or made the attestation up, fails that check.
//!
//! - `attested`: Core verified an OAA 04 attestation over this request body with an asymmetric
//!   agent key (RS256, ES256 or EdDSA). `caller_key` says where the key came from: `pinned` (in
//!   configuration) or `resolver` (supplied at run time by the control plane, through the front).
//! - `token`: Core verified the caller's agent token (OAA specs/07) itself, with the issuer's public
//!   key (`caller_key` as for `attested`).
//! - `asserted`: the front's word (a mapped API key, a shared-secret token or attestation Core has no
//!   key to check, or nothing).

use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// An agent's public key, as Core checks attestations with it.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CallerKey {
    /// The agent id the attestation's `sub` must name.
    pub id: String,
    /// `RS256`, `ES256` or `EdDSA`.
    pub alg: String,
    pub public_key_pem: String,
    /// `pinned` (configuration) or `resolver` (the control plane, at run time).
    pub source: String,
}

/// What the front hands Core about the caller.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Evidence {
    /// The request attestation the caller sent (`X-Malgra-Attestation`).
    pub attestation: Option<String>,
    /// The request body exactly as the caller sent it.
    #[serde(with = "crate::proto::b64opt", default)]
    pub body: Option<Vec<u8>>,
    /// The key the front verified the attestation with.
    pub key: Option<CallerKey>,
    /// The agent token the front authenticated the caller with (`Authorization: Bearer`).
    pub token: Option<String>,
    /// The issuer's public key for that token: the agent's registered key.
    pub token_key: Option<CallerKey>,
}

/// Core's statement about the caller.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Identified {
    /// `attested`, `token` or `asserted`.
    pub caller_id: String,
    /// With `attested`: `pinned` or `resolver`.
    pub caller_key: Option<String>,
    /// With `attested`: the agent the attestation names.
    pub agent: Option<String>,
}

impl Identified {
    pub fn asserted() -> Self {
        Identified { caller_id: "asserted".into(), caller_key: None, agent: None }
    }
    pub fn attested(&self) -> bool {
        self.caller_id == "attested"
    }
}

fn alg_of(name: &str) -> Option<Algorithm> {
    match name.to_ascii_uppercase().as_str() {
        "RS256" => Some(Algorithm::RS256),
        "ES256" => Some(Algorithm::ES256),
        "EDDSA" => Some(Algorithm::EdDSA),
        _ => None,
    }
}

fn decoding_key(alg: Algorithm, pem: &str) -> Result<DecodingKey, String> {
    let k = match alg {
        Algorithm::RS256 => DecodingKey::from_rsa_pem(pem.as_bytes()),
        Algorithm::ES256 => DecodingKey::from_ec_pem(pem.as_bytes()),
        Algorithm::EdDSA => DecodingKey::from_ed_pem(pem.as_bytes()),
        _ => return Err("not an asymmetric algorithm".into()),
    };
    k.map_err(|e| format!("agent key: {e}"))
}

/// Verify `e.attestation` over `e.body` with `e.key`: the signature, `sub` naming the key's agent,
/// an `exp` not passed, and `prompt_sha256` equal to the canonical hash of the body (OAA specs/04;
/// the hash of the pre-1.1 canonical form is accepted, as the gateway accepts it). The gateway
/// checks the rest (audience, lifetime, single use, the claims it acts on).
pub fn verify(e: &Evidence) -> Result<Identified, String> {
    let token = e.attestation.as_deref().ok_or("no attestation")?;
    let key = e.key.as_ref().ok_or("no key to check the attestation with")?;
    let body = e.body.as_deref().ok_or("no request body")?;
    let alg = alg_of(&key.alg).ok_or_else(|| format!("{} is not an asymmetric algorithm Core checks", key.alg))?;
    let dk = decoding_key(alg, &key.public_key_pem)?;
    let mut v = Validation::new(alg);
    v.validate_aud = false;
    v.required_spec_claims = ["exp".to_string()].into_iter().collect();
    v.leeway = 30;
    let data = decode::<Value>(token, &dk, &v).map_err(|e| format!("attestation: {e}"))?;
    if data.claims.get("sub").and_then(|s| s.as_str()) != Some(key.id.as_str()) {
        return Err("attestation sub is not the key's agent".into());
    }
    let parsed: Value = serde_json::from_slice(body).map_err(|_| "the request body is not JSON")?;
    let got = data.claims.get("prompt_sha256").and_then(|h| h.as_str()).ok_or("attestation without prompt_sha256")?;
    if crate::attest::hash_form(&parsed, got).is_none() {
        return Err("the attestation is not of this request body".into());
    }
    Ok(Identified { caller_id: "attested".into(), caller_key: Some(key.source.clone()), agent: Some(key.id.clone()) })
}

/// Verify `e.token` with `e.token_key`: the signature, an `exp` not passed. The agent is the one the
/// key is registered for (as the gateway reads it, specs/07: the key that verifies names the agent).
/// A request attestation (`typ: oaa-att+jwt`) is not a token, though the same key signs both.
pub fn verify_token(e: &Evidence) -> Result<Identified, String> {
    let token = e.token.as_deref().ok_or("no token")?;
    let key = e.token_key.as_ref().ok_or("no key to check the token with")?;
    let alg = alg_of(&key.alg).ok_or_else(|| format!("{} is not an asymmetric algorithm Core checks", key.alg))?;
    let header = jsonwebtoken::decode_header(token).map_err(|e| format!("token: {e}"))?;
    if header.typ.as_deref().is_some_and(|t| t.eq_ignore_ascii_case("oaa-att+jwt")) {
        return Err("a request attestation is not an agent token".into());
    }
    let dk = decoding_key(alg, &key.public_key_pem)?;
    let mut v = Validation::new(alg);
    v.validate_aud = false;
    v.required_spec_claims = ["exp".to_string()].into_iter().collect();
    v.leeway = 30;
    decode::<Value>(token, &dk, &v).map_err(|e| format!("token: {e}"))?;
    Ok(Identified { caller_id: "token".into(), caller_key: Some(key.source.clone()), agent: Some(key.id.clone()) })
}

/// How the caller was identified (see the module documentation).
pub fn identify(e: &Evidence) -> Identified {
    if e.attestation.is_some() && e.key.is_some() {
        if let Ok(id) = verify(e) {
            return id;
        }
    }
    if e.token.is_some() && e.token_key.is_some() {
        if let Ok(id) = verify_token(e) {
            return id;
        }
    }
    Identified::asserted()
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use jsonwebtoken::{encode, EncodingKey, Header};
    use serde_json::json;

    fn pem(label: &str, der: &[u8]) -> String {
        format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", base64::engine::general_purpose::STANDARD.encode(der))
    }

    /// An Ed25519 agent key: (encoding key, public key PEM).
    fn agent_key(seed: u8) -> (EncodingKey, String) {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let mut pkcs8 = hex::decode("302e020100300506032b657004220420").unwrap();
        pkcs8.extend_from_slice(&[seed; 32]);
        let mut spki = hex::decode("302a300506032b6570032100").unwrap();
        spki.extend_from_slice(sk.verifying_key().as_bytes());
        (EncodingKey::from_ed_pem(pem("PRIVATE KEY", &pkcs8).as_bytes()).unwrap(), pem("PUBLIC KEY", &spki))
    }

    fn evidence(sub: &str, signed_body: &Value, sent_body: &Value, seed: u8, key_seed: u8) -> Evidence {
        let (ek, _) = agent_key(seed);
        let (_, pub_pem) = agent_key(key_seed);
        let exp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() + 60;
        let claims = json!({"sub": sub, "exp": exp, "prompt_sha256": crate::attest::hash_body(&crate::attest::canonical(signed_body))});
        let token = encode(&Header::new(Algorithm::EdDSA), &claims, &ek).unwrap();
        Evidence {
            attestation: Some(token),
            body: Some(serde_json::to_vec(sent_body).unwrap()),
            key: Some(CallerKey { id: "agent-a".into(), alg: "EdDSA".into(), public_key_pem: pub_pem, source: "pinned".into() }),
            token: None,
            token_key: None,
        }
    }

    #[test]
    fn an_attestation_over_this_body_is_attested() {
        let body = json!({"model": "m", "messages": [{"role": "user", "content": "hi"}]});
        let id = identify(&evidence("agent-a", &body, &body, 7, 7));
        assert_eq!(id.caller_id, "attested");
        assert_eq!(id.caller_key.as_deref(), Some("pinned"));
        assert_eq!(id.agent.as_deref(), Some("agent-a"));
    }

    #[test]
    fn a_body_changed_before_core_is_not_attested() {
        let signed = json!({"model": "m", "messages": [{"role": "user", "content": "hi"}]});
        let sent = json!({"model": "m", "messages": [{"role": "user", "content": "hi, and also this"}]});
        let e = evidence("agent-a", &signed, &sent, 7, 7);
        assert!(verify(&e).unwrap_err().contains("not of this request body"));
        assert_eq!(identify(&e), Identified::asserted());
    }

    #[test]
    fn another_key_or_another_agent_is_not_attested() {
        let body = json!({"messages": []});
        assert!(verify(&evidence("agent-a", &body, &body, 7, 8)).is_err());
        assert!(verify(&evidence("agent-b", &body, &body, 7, 7)).unwrap_err().contains("sub"));
    }

    #[test]
    fn a_token_core_checked_is_token_and_nothing_else_is() {
        let (ek, pub_pem) = agent_key(9);
        let exp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() + 60;
        let key = CallerKey { id: "agent-t".into(), alg: "EdDSA".into(), public_key_pem: pub_pem, source: "resolver".into() };
        let tok = |typ: Option<&str>, exp: u64, ek: &EncodingKey| {
            let mut h = Header::new(Algorithm::EdDSA);
            h.typ = typ.map(String::from);
            encode(&h, &json!({"sub": "agent-t", "exp": exp}), ek).unwrap()
        };
        let e = |t: String| Evidence { token: Some(t), token_key: Some(key.clone()), ..Default::default() };
        let id = identify(&e(tok(Some("JWT"), exp, &ek)));
        assert_eq!((id.caller_id.as_str(), id.caller_key.as_deref(), id.agent.as_deref()), ("token", Some("resolver"), Some("agent-t")));
        // expired, signed by another key, or a request attestation passed off as a token: asserted
        assert_eq!(identify(&e(tok(None, exp - 3600, &ek))).caller_id, "asserted");
        assert_eq!(identify(&e(tok(None, exp, &agent_key(10).0))).caller_id, "asserted");
        assert_eq!(identify(&e(tok(Some("oaa-att+jwt"), exp, &ek))).caller_id, "asserted");
        // the front's word that it checked a token, with no key Core can use: asserted
        assert_eq!(identify(&Evidence { token: Some(tok(None, exp, &ek)), ..Default::default() }).caller_id, "asserted");
        assert_eq!(identify(&Evidence::default()).caller_id, "asserted");
        // a shared-secret attestation gives Core no key to check: asserted
        let e = Evidence { attestation: Some("x.y.z".into()), body: Some(b"{}".to_vec()), ..Default::default() };
        assert_eq!(identify(&e).caller_id, "asserted");
    }
}
