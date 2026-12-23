//! **Offline checks of what Core signs** (OAA specs/02 §2, specs/03 §2): a receipt with its OAA 1.2
//! fields, and a posture attestation with the build it names. The same checks as the specification's
//! Python verifier (`oaa_verify.py receipt` and `attestation`), tested against the same vectors.

use crate::attest::{canonical, hash_body, verify_sig};
use base64::Engine;
use serde_json::Value;
use sha2::{Digest, Sha256};

fn hex64(v: &Value) -> bool {
    v.as_str().is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

/// The OAA 1.2 fields of a receipt body (specs/03 §2 step 6), where present; with the holder's
/// policy document and the bytes sent to the provider, the hashes that name them.
pub fn check_receipt_12(facts: &Value, policy: Option<&Value>, sent: Option<&[u8]>) -> Result<(), String> {
    // OAA 1.4 (specs/03 §2 step 7): a refusal may name its policy and its detectors, checked
    // below as an answer's; it never names bytes sent
    if facts.get("route").and_then(|r| r.as_str()) == Some("none") && facts.get("sent_sha256").is_some() {
        return Err("sent_sha256 on a refusal: a refused request sends nothing to a provider".into());
    }
    let cid = facts.get("caller_id");
    if let Some(c) = cid {
        if !matches!(c.as_str(), Some("attested" | "token" | "asserted")) {
            return Err(format!("caller_id {c} is not attested, token or asserted"));
        }
    }
    let keyed = matches!(cid.and_then(|c| c.as_str()), Some("attested" | "token"));
    match facts.get("caller_key") {
        Some(_) if !keyed => return Err("caller_key on a receipt whose caller_id is not attested or token".into()),
        Some(k) if !matches!(k.as_str(), Some("pinned" | "resolver")) => return Err(format!("caller_key {k} is not pinned or resolver")),
        None if keyed => return Err("caller_id attested or token without caller_key".into()),
        _ => {}
    }
    for f in ["policy_hash", "sent_sha256"] {
        if facts.get(f).is_some_and(|v| !hex64(v)) {
            return Err(format!("{f} is not 64 lowercase hex characters"));
        }
    }
    if let Some(d) = facts.get("detectors") {
        let ok = d.as_array().is_some_and(|a| a.iter().all(|x| x.get("name").is_some_and(|n| n.is_string())));
        if !ok {
            return Err("detectors is not an array of objects with a name".into());
        }
    }
    if let Some(p) = policy {
        let named = facts.get("policy_hash").and_then(|h| h.as_str()).ok_or("the receipt names no policy_hash to check the policy against")?;
        if named != hash_body(&canonical(p)) {
            return Err("the receipt's policy_hash is not of this policy document".into());
        }
    }
    if let Some(b) = sent {
        let named = facts.get("sent_sha256").and_then(|h| h.as_str()).ok_or("the receipt names no sent_sha256 to check the sent bytes against")?;
        if named != hex::encode(Sha256::digest(b)) {
            return Err("the receipt's sent_sha256 is not of these bytes".into());
        }
    }
    Ok(())
}

/// Verify an `X-Malgra-Receipt` (specs/03 §2) with the pinned instance key; return its body.
pub fn verify_receipt(receipt: &str, pubkey_hex: &str, request: Option<&Value>, policy: Option<&Value>, sent: Option<&[u8]>) -> Result<Value, String> {
    let parts: Vec<&str> = receipt.trim().split('.').collect();
    if parts.len() != 3 {
        return Err("receipt is not <version>.<body>.<sig>".into());
    }
    if parts[0] != "v1" {
        return Err(format!("unknown receipt version '{}'", parts[0]));
    }
    let canon = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[1].trim_end_matches('='))
        .map_err(|e| format!("receipt body is not base64url: {e}"))?;
    if !verify_sig(pubkey_hex, &canon, parts[2]) {
        return Err("receipt signature invalid".into());
    }
    let facts: Value = serde_json::from_slice(&canon).map_err(|_| "receipt body is not JSON")?;
    if !facts.is_object() || canonical(&facts).as_bytes() != canon.as_slice() {
        return Err("receipt body is not canonical JSON".into());
    }
    if facts.get("route").is_none() || facts.get("policy").is_none() {
        return Err("not a receipt: the signed body has no route and policy".into());
    }
    if let Some(r) = request {
        if facts.get("request_sha256").and_then(|h| h.as_str()) != Some(hash_body(&canonical(r)).as_str()) {
            return Err("the receipt is not for this request (request_sha256)".into());
        }
    }
    check_receipt_12(&facts, policy, sent)?;
    Ok(facts)
}

/// Verify a posture attestation (specs/02 §2 steps 1 to 3, and the shape of `build`); return its body.
/// With the binary the verifier trusts, step 7: `build.sha256` is its hash.
pub fn verify_posture(doc: &Value, pinned_hex: &str, binary: Option<&[u8]>) -> Result<Value, String> {
    let doc = doc.get("document").filter(|_| doc.get("attestation").is_none()).unwrap_or(doc);
    let body = doc.get("attestation").ok_or("document must carry attestation, sig and pubkey")?;
    let sig = doc.get("sig").and_then(|s| s.as_str()).ok_or("document must carry attestation, sig and pubkey")?;
    let pubkey = doc.get("pubkey").and_then(|s| s.as_str()).ok_or("document must carry attestation, sig and pubkey")?;
    if !pubkey.eq_ignore_ascii_case(pinned_hex) {
        return Err("attestation is signed by a different key than the pinned one".into());
    }
    if body.get("ledger").is_none() || body.get("config_hash").is_none() {
        return Err("not a posture attestation: the signed body has no ledger and config_hash".into());
    }
    if body.get("pubkey").is_some_and(|p| p.as_str() != Some(pubkey)) {
        return Err("attestation body names a different key than its envelope".into());
    }
    if !verify_sig(pubkey, canonical(body).as_bytes(), sig) {
        return Err("attestation signature invalid".into());
    }
    for f in ["build", "front_build"] {
        if let Some(b) = body.get(f) {
            let sha_ok = b.get("sha256").map(|s| s.is_null() || hex64(s)).unwrap_or(true);
            if !b.is_object() || !sha_ok {
                return Err(format!("{f} is not an object with a 64-hex sha256"));
            }
        }
    }
    if let Some(bin) = binary {
        let named = body.pointer("/build/sha256").and_then(|s| s.as_str()).ok_or("the posture names no build to check the binary against")?;
        if named != hex::encode(Sha256::digest(bin)) {
            return Err("the posture's build.sha256 is not of this binary".into());
        }
    }
    Ok(body.clone())
}

/// Verify a governance statement (OAA specs/02 §5) with the pinned instance key; return its body.
/// OAA 1.5: the policy it names is checked too ([`statement_policy`]).
pub fn verify_statement(doc: &Value, pinned_hex: &str) -> Result<Value, String> {
    let doc = doc.get("document").filter(|_| doc.get("statement").is_none()).unwrap_or(doc);
    let body = doc.get("statement").ok_or("document must carry statement, sig and pubkey")?;
    let sig = doc.get("sig").and_then(|s| s.as_str()).ok_or("document must carry statement, sig and pubkey")?;
    let pubkey = doc.get("pubkey").and_then(|s| s.as_str()).ok_or("document must carry statement, sig and pubkey")?;
    if !pubkey.eq_ignore_ascii_case(pinned_hex) {
        return Err("statement is signed by a different key than the pinned one".into());
    }
    if body.get("kind").and_then(|k| k.as_str()) != Some("governance") {
        return Err("not a governance statement: kind is not governance".into());
    }
    if !verify_sig(pubkey, canonical(body).as_bytes(), sig) {
        return Err("statement signature invalid".into());
    }
    statement_policy(body)?;
    Ok(body.clone())
}

/// `(policy.hash, policy.document)` a statement names for its caller, each `None` when left out
/// (OAA 1.5, specs/02 §5): the hash is 64 lowercase hex, the document an object whose
/// `canonical_sha256` is the hash, and a document never comes without the hash.
pub fn statement_policy(statement: &Value) -> Result<(Option<String>, Option<Value>), String> {
    let Some(pol) = statement.get("policy").and_then(|p| p.as_object()) else {
        return Ok((None, None));
    };
    if !pol.contains_key("hash") && !pol.contains_key("document") {
        return Ok((None, None));
    }
    let h = pol.get("hash").filter(|h| hex64(h)).and_then(|h| h.as_str())
        .ok_or("the statement's policy.hash is missing or not 64 lowercase hex")?;
    let Some(doc) = pol.get("document") else {
        return Ok((Some(h.to_string()), None));
    };
    if !doc.is_object() {
        return Err("the statement's policy.document is not an object".into());
    }
    if hash_body(&canonical(doc)) != h {
        return Err("the statement's policy.document is not the document policy.hash is of".into());
    }
    Ok((Some(h.to_string()), Some(doc.clone())))
}

/// A verified receipt's `policy_hash` against the verified statement for the same caller (OAA 1.5,
/// specs/02 §5, specs/03 §2 step 6): `matches`; `not compared` (one of them names no policy);
/// `statement older` (signed before the receipt: ask for a fresh one and compare again); `another
/// configuration` or `another version` (the `config_hash` or the gateway's `ver` differs: nothing
/// to compare). An error when a statement signed at or after the receipt names another policy
/// under the same configuration and version.
pub fn receipt_against_statement(receipt: &Value, statement: &Value) -> Result<&'static str, String> {
    let (stated, _) = statement_policy(statement)?;
    let (Some(stated), Some(named)) = (stated, receipt.get("policy_hash").and_then(|h| h.as_str())) else {
        return Ok("not compared");
    };
    if named == stated {
        return Ok("matches");
    }
    let older = match (statement.get("ts").and_then(|t| t.as_u64()), receipt.get("ts").and_then(|t| t.as_u64())) {
        (Some(s), Some(r)) => s < r,
        _ => true,
    };
    if older {
        return Ok("statement older");
    }
    if receipt.get("config_hash") != statement.get("config_hash") {
        return Ok("another configuration");
    }
    if receipt.get("ver") != statement.get("ver") {
        return Ok("another version");
    }
    Err("the receipt names another policy than the statement under the same configuration and version".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{check_front_entry, Entry};
    use std::path::Path;

    fn load(name: &str) -> Value {
        let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/oaa").join(name);
        serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
    }
    fn s<'a>(v: &'a Value, k: &str) -> &'a str {
        v[k].as_str().unwrap()
    }

    /// OAA 1.5: every statement of the vector verifies and names its policy, every
    /// rejected one is refused for its reason, and each receipt of the same caller compares as
    /// the vector says.
    #[test]
    fn governance_statement_15_vector() {
        let v = load("governance-statement-1.5.json");
        let pk = s(&v, "instance_pubkey");
        let hash = s(&v, "policy_hash");
        assert_eq!(hash_body(&canonical(&v["policy"])), hash);
        for (name, case) in v["cases"].as_object().unwrap() {
            let st = verify_statement(case, pk).unwrap_or_else(|e| panic!("{name}: {e}"));
            let (h, doc) = statement_policy(&st).unwrap();
            match name.as_str() {
                "hash only" => assert_eq!((h.as_deref(), doc), (Some(hash), None)),
                "hash and document" => assert_eq!((h.as_deref(), doc.as_ref()), (Some(hash), Some(&v["policy"]))),
                _ => assert_eq!((h, doc), (None, None), "{name}"),
            }
        }
        for c in v["reject"].as_array().unwrap() {
            let e = verify_statement(&c["document"], pk).unwrap_err();
            assert!(e.contains(s(c, "error")), "{}: {e}", s(c, "reason"));
        }
        let stated = verify_statement(&v["cases"]["hash only"], pk).unwrap();
        for c in v["receipts"].as_array().unwrap() {
            let body = verify_receipt(s(c, "receipt"), pk, None, None, None).unwrap();
            match (c.get("result").and_then(|r| r.as_str()), receipt_against_statement(&body, &stated)) {
                (Some(want), Ok(got)) => assert_eq!(got, want, "{}", s(c, "reason")),
                (None, Err(e)) => assert!(e.contains(s(c, "error")), "{}: {e}", s(c, "reason")),
                (want, got) => panic!("{}: wanted {want:?}, got {got:?}", s(c, "reason")),
            }
        }
        // the policy object Core states has every field of the vector's, and only those
        let core = crate::http::policy_document(None, None);
        let keys = |d: &Value| d.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
        assert_eq!(keys(&core), keys(&v["policy"]));
        assert_eq!(keys(&core["sandbox"]), keys(&v["policy"]["sandbox"]));
    }

    #[test]
    fn receipt_12_vector() {
        let r = load("receipt-1.2.json");
        let pk = s(&r, "instance_pubkey");
        let sent = hex::decode(s(&r, "sent_hex")).unwrap();
        let f = verify_receipt(s(&r, "receipt"), pk, Some(&r["request"]), Some(&r["policy"]), Some(&sent)).unwrap();
        assert_eq!(f, r["body"]);
        assert_eq!(canonical(&f), s(&r, "canonical"));
        assert!(verify_receipt(s(&r, "asserted"), pk, None, None, None).is_ok());
        assert_eq!(verify_receipt(s(&r, "token"), pk, None, None, None).unwrap()["caller_id"], "token");
        assert!(verify_receipt(s(&r, "receipt"), pk, None, Some(&r["wrong_policy"]), None).unwrap_err().contains("policy_hash"));
        assert!(verify_receipt(s(&r, "receipt"), pk, None, None, Some(b"other")).unwrap_err().contains("sent_sha256"));
        for c in r["reject"].as_array().unwrap() {
            assert!(verify_receipt(s(c, "receipt"), pk, None, None, None).is_err(), "{}", s(c, "reason"));
        }
        // a 1.1 receipt still verifies, and names nothing to check a policy against
        let old = load("receipt.json");
        assert!(verify_receipt(s(&old, "receipt"), s(&old, "instance_pubkey"), None, None, None).is_ok());
        assert!(verify_receipt(s(&old, "receipt"), s(&old, "instance_pubkey"), None, Some(&r["policy"]), None).is_err());
    }

    /// OAA 1.4: refusals that name their policy verify and are checked against the
    /// document; one that names bytes sent is rejected; the body Core signs for a refusal is the
    /// vector's body, byte for byte.
    #[test]
    fn receipt_14_refusal_vector() {
        let r = load("receipt-1.4.json");
        let pk = s(&r, "instance_pubkey");
        let f = verify_receipt(s(&r, "refusal"), pk, Some(&r["request"]), Some(&r["policy"]), None).unwrap();
        assert_eq!(f, r["body"]);
        assert!(verify_receipt(s(&r, "refusal"), pk, None, Some(&r["wrong_policy"]), None).unwrap_err().contains("policy_hash"));
        let p = verify_receipt(s(&r, "pii_refusal"), pk, Some(&r["pii_request"]), Some(&r["policy"]), None).unwrap();
        assert_eq!((p["rule"].as_str(), p["detectors"].as_array().map(|d| d.len())), (Some("pii_block"), Some(2)));
        let c = verify_receipt(s(&r, "caller_refusal"), pk, Some(&r["request"]), Some(&r["policy"]), None).unwrap();
        assert_eq!((c["route"].as_str(), c["caller_id"].as_str(), c["caller_key"].as_str()), (Some("none"), Some("token"), Some("pinned")));
        let none = verify_receipt(s(&r, "no_policy"), pk, None, None, None).unwrap();
        assert!(none.get("policy_hash").is_none());
        assert!(verify_receipt(s(&r, "no_policy"), pk, None, Some(&r["policy"]), None).is_err());
        for c in r["reject"].as_array().unwrap() {
            assert!(verify_receipt(s(c, "receipt"), pk, None, None, None).is_err(), "{}", s(c, "reason"));
        }
        let b = &r["body"];
        let claims = crate::receipt::Claims {
            ts: b["ts"].as_u64().unwrap(),
            instance: b["instance"].as_str().map(String::from),
            ver: s(b, "ver").into(),
            agent: b["agent"].as_str().map(String::from),
            config_hash: b["config_hash"].as_str().map(String::from),
            head: Some((b["ledger_seq"].as_u64().unwrap() + 1, s(b, "ledger_hash").into())),
            request_sha256: b["request_sha256"].as_str().map(String::from),
            req: b["req"].as_str().map(String::from),
            model: None,
            pii_not_scanned: false,
            outcome: crate::receipt::Outcome::Refused {
                rule: s(b, "rule").into(),
                sandbox: None,
                profile: b["profile"].as_str().map(String::from),
                tenant: b["tenant"].as_str().map(String::from),
            },
            observed: None,
            refusal_policy: Some(r["policy"].clone()),
        };
        assert_eq!(canonical(&crate::receipt::body(&claims, None)), s(&r, "canonical"));
    }

    #[test]
    fn core_writes_the_12_receipt_of_the_vector() {
        // the body Core signs for the vector's claims is the vector's body, byte for byte
        let r = load("receipt-1.2.json");
        let b = &r["body"];
        let claims = crate::receipt::Claims {
            ts: b["ts"].as_u64().unwrap(),
            instance: b["instance"].as_str().map(String::from),
            ver: s(b, "ver").into(),
            agent: b["agent"].as_str().map(String::from),
            config_hash: b["config_hash"].as_str().map(String::from),
            head: Some((b["ledger_seq"].as_u64().unwrap() + 1, s(b, "ledger_hash").into())),
            request_sha256: b["request_sha256"].as_str().map(String::from),
            req: b["req"].as_str().map(String::from),
            model: b["model"].as_str().map(String::from),
            pii_not_scanned: false,
            outcome: crate::receipt::Outcome::Allowed {
                route: s(b, "route").into(),
                pii: b["pii"].as_str().map(String::from),
                sandbox: b["sandbox"].as_str().map(String::from),
                profile: b["profile"].as_str().map(String::from),
                tenant: b["tenant"].as_str().map(String::from),
            },
            observed: Some(crate::upstream::Observed {
                route: s(b, "route").into(),
                model: b["model"].as_str().map(String::from),
                pii: None,
                detectors: b["detectors"].as_array().cloned(),
                policy_hash: Some(crate::policy::policy_hash(&r["policy"])),
                sent_sha256: Some(hex::encode(Sha256::digest(hex::decode(s(&r, "sent_hex")).unwrap()))),
                caller: Some(crate::caller::Identified { caller_id: "attested".into(), caller_key: Some("pinned".into()), agent: None }),
                ticket: None,
            }),
            refusal_policy: None,
        };
        let mut got = crate::receipt::body(&claims, None);
        // the vector's tenant head comes from its ledger, which this check does not hold
        for k in ["tenant_seq", "tenant_hash"] {
            got.as_object_mut().unwrap().remove(k);
        }
        assert_eq!(canonical(&got), s(&r, "canonical"));
    }

    #[test]
    fn posture_build_vector() {
        let p = load("posture-build.json");
        let pk = s(&load("receipt-1.2.json"), "instance_pubkey").to_string();
        let bin = hex::decode(s(&p, "binary_hex")).unwrap();
        let front = hex::decode(s(&p, "front_binary_hex")).unwrap();
        assert!(verify_posture(&p, &pk, Some(&bin)).is_ok());
        assert!(verify_posture(&p, &pk, Some(&front)).unwrap_err().contains("build.sha256"));
        assert!(verify_posture(&load("posture-attestation.json"), &pk, Some(&bin)).unwrap_err().contains("no build"));
    }

    #[test]
    fn split_signer_vector() {
        let v = load("split-signer.json");
        for d in v["documents"]["sign"].as_array().unwrap() {
            assert!(crate::attest::check_front_document(s(d, "field"), &d["body"]).is_ok(), "{d}");
        }
        for d in v["documents"]["refuse"].as_array().unwrap() {
            assert!(crate::attest::check_front_document(s(d, "field"), &d["body"]).is_err(), "{d}");
        }
        for m in v["messages"]["sign_hex"].as_array().unwrap() {
            assert!(crate::attest::check_front_message(&hex::decode(m.as_str().unwrap()).unwrap()).is_ok());
        }
        for m in v["messages"]["refuse_hex"].as_array().unwrap() {
            assert!(crate::attest::check_front_message(&hex::decode(m.as_str().unwrap()).unwrap()).is_err());
        }
        for a in v["records"]["write"].as_array().unwrap() {
            assert!(check_front_entry(&Entry::new(a.as_str().unwrap(), "ok")).is_ok(), "{a}");
        }
        for a in v["records"]["refuse"].as_array().unwrap() {
            assert!(check_front_entry(&Entry::new(a.as_str().unwrap(), "ok")).is_err(), "{a}");
        }
    }

    /// OAA 1.3 (specs/15 §2, §3): what a signer apart from the gateway refuses from its front on
    /// top of the 1.2 vector: a key's statement of possession, statements about the instance's
    /// keys, the note text of a tree checkpoint, a COSE Sig_structure, and commitment records.
    #[test]
    fn split_signer_13_vector() {
        let v = load("split-signer-1.3.json");
        let refused = v["documents"]["refuse"].as_array().unwrap();
        assert!(refused.len() >= 3);
        for d in refused {
            assert!(crate::attest::check_front_document(s(d, "field"), &d["body"]).is_err(), "{d}");
        }
        let msgs = v["messages"]["refuse_hex"].as_array().unwrap();
        assert!(msgs.len() >= 2);
        for m in msgs {
            assert!(crate::attest::check_front_message(&hex::decode(m.as_str().unwrap()).unwrap()).is_err());
        }
        for a in v["records"]["refuse"].as_array().unwrap() {
            assert!(check_front_entry(&Entry::new(a.as_str().unwrap(), "ok")).is_err(), "{a}");
        }
        assert!(check_front_entry(&Entry::new(crate::attest::KEY_COMMITTED, "ok")).is_err());
    }
}
