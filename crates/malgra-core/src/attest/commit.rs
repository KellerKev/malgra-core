//! **A key committed in advance** (OAA 1.3, specs/01 §7.4 and §7.5).
//!
//! A gateway can fix its next key before it needs it: a `key_committed` record states the SHA-256
//! of the next public key, and from then on the key in use rotates only to that key, in a rotation
//! record the new key signs too (`possession`). Whoever holds the current key alone can then not
//! move the ledger to a key of their choosing. A rotation that fulfils a commitment made in
//! advance may also report the old key as compromised and say which records the operator vouches
//! for.
//!
//! This module holds what the ledger's writer and its verifier share: the messages, the reading
//! of one record on its own, and the rules that bind rotations to commitments.

use super::{canonical, hash_body, is_key_hex, verify_sig, Rotation, KEY_ROTATED};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// The ledger action of a commitment record (OAA specs/01 §7.4).
pub const KEY_COMMITTED: &str = "key_committed";

/// Not a ledger record: what a key document states for its current key (`next_pubkey_sha256`),
/// among the records read from it ([`key_records`]). A commitment stated this way is one the
/// verifier pinned from the operator's document.
pub const COMMITMENT_STATED: &str = "commitment stated by a key document";

/// What a gateway commits to before it rotates: hex SHA-256 of the next public key's 32 bytes.
pub fn key_commitment(pubkey_hex: &str) -> Option<String> {
    let raw = hex::decode(pubkey_hex).ok().filter(|b| b.len() == 32)?;
    Some(hex::encode(Sha256::digest(raw)))
}

/// What the NEW key signs in a rotation record's `possession`: the whole record it takes part in,
/// without `possession`, `hash` and `sig`. Both keys therefore sign the same statement: where the
/// rotation stands in the ledger, the commitment for the key after it and what is said about a
/// compromise.
pub fn possession_message(rec: &Map<String, Value>) -> Vec<u8> {
    let mut body = rec.clone();
    for k in ["possession", "hash", "sig"] {
        body.remove(k);
    }
    canonical(&json!({"kind": "key_possession", "record": Value::Object(body)})).into_bytes()
}

/// Read one `key_committed` record on its own: `(seq, the key that committed, the hash it
/// committed to)`. Its hash must be the hash of its body and its signature must verify with the
/// `pubkey` it names.
pub fn commitment_of(rec: &Value) -> Result<(u64, String, String), String> {
    let obj = rec.as_object().ok_or("a commitment record is a JSON object")?;
    if obj.get("action").and_then(|v| v.as_str()) != Some(KEY_COMMITTED) {
        return Err("not a key_committed record".to_string());
    }
    let seq = obj.get("seq").and_then(|v| v.as_u64()).ok_or("commitment record without seq")?;
    let field = |k: &str| obj.get(k).and_then(|v| v.as_str()).map(|s| s.to_ascii_lowercase());
    let (key, next) = match (field("pubkey"), field("next_pubkey_sha256")) {
        (Some(k), Some(n)) if is_key_hex(&k) && is_key_hex(&n) => (k, n),
        _ => return Err(format!("commitment record at seq {seq} names no pubkey / next_pubkey_sha256")),
    };
    let hash = obj.get("hash").and_then(|v| v.as_str()).ok_or("commitment record without hash")?;
    let sig = obj.get("sig").and_then(|v| v.as_str()).ok_or("commitment record without sig")?;
    let mut body = obj.clone();
    body.remove("hash");
    body.remove("sig");
    if hash_body(&canonical(&Value::Object(body))) != hash.to_ascii_lowercase() {
        return Err(format!("commitment record at seq {seq}: hash mismatch"));
    }
    if !verify_sig(&key, hash.as_bytes(), sig) {
        return Err(format!("commitment record at seq {seq} is not signed with the key it names"));
    }
    Ok((seq, key, next))
}

/// specs/01 §7.4 rule 2: a rotation of a key under `commitment` goes to the committed key and
/// carries that key's own signature.
pub fn fulfils(r: &Rotation, commitment: &str) -> Result<(), String> {
    if key_commitment(&r.new).as_deref() != Some(commitment) {
        return Err(format!("rotation at seq {} goes to another key than the one committed to in advance", r.seq));
    }
    if !r.possessed {
        return Err(format!("rotation at seq {} fulfils a commitment without the new key's own signature (possession)", r.seq));
    }
    Ok(())
}

/// What a verifier knows of an instance's commitments: for each key the hash of the successor it
/// is committed to, and the `seq` at which that was first stated (`-1` for one the verifier pinned
/// from a key document: before every record).
#[derive(Default, Clone, Debug)]
pub struct Commitments {
    pub of: BTreeMap<String, String>,
    pub since: BTreeMap<String, i64>,
}

impl Commitments {
    /// A rotation record commits the key it introduces (`next_pubkey_sha256`).
    pub fn from_rotations(rots: &[Rotation]) -> Commitments {
        let mut c = Commitments::default();
        for r in rots {
            if let Some(h) = &r.commits {
                c.of.insert(r.new.clone(), h.clone());
                c.since.insert(r.new.clone(), r.seq as i64);
            }
        }
        c
    }

    /// The first statement of a commitment for a key stands: `Ok(false)` when `key` is already
    /// under another one.
    fn state(&mut self, key: &str, hash: &str) -> bool {
        self.of.entry(key.to_string()).or_insert_with(|| hash.to_string()) == hash
    }

    /// A `key_committed` record met in the ledger at `seq`, signed by `key` (the key in force there).
    pub fn committed_at(&mut self, key: &str, hash: &str, seq: u64) -> Result<(), String> {
        if !self.state(key, hash) {
            return Err(format!("seq {seq}: a second, different commitment under one key (the first one stands)"));
        }
        let s = self.since.entry(key.to_string()).or_insert(seq as i64);
        *s = (*s).min(seq as i64);
        Ok(())
    }

    /// A `ledger_pruned` record at `seq` carries the commitment in force past the record that made it.
    pub fn carried_at(&mut self, key: &str, hash: &str, seq: u64) -> Result<(), String> {
        if !self.state(key, hash) {
            return Err(format!("seq {seq}: the deletion states another commitment than the one the key is under"));
        }
        self.since.entry(key.to_string()).or_insert(seq as i64);
        Ok(())
    }

    /// Records given apart from a ledger (a key document's, a slice's): `key_committed` records
    /// and what a key document states for its current key. `keys` and `rots` are the key history.
    pub fn add_records(&mut self, keys: &[String], rots: &[Rotation], records: &[Value]) -> Result<(), String> {
        for rec in records {
            match rec.get("action").and_then(|a| a.as_str()) {
                Some(COMMITMENT_STATED) => {
                    let get = |k: &str| rec.get(k).and_then(|v| v.as_str()).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                    let (key, hash) = (get("pubkey"), get("next_pubkey_sha256"));
                    if !is_key_hex(&key) || !is_key_hex(&hash) {
                        return Err("the key document's next_pubkey_sha256 is not a hash".into());
                    }
                    if keys.contains(&key) {
                        if !self.state(&key, &hash) {
                            return Err("the key document states another commitment for its current key than the records do".into());
                        }
                        self.since.insert(key, -1);
                    }
                }
                Some(KEY_COMMITTED) => {
                    let (seq, key, hash) = commitment_of(rec)?;
                    let epoch = rots.iter().filter(|r| r.seq < seq).count();
                    if keys.get(epoch) != Some(&key) {
                        return Err(format!("commitment record at seq {seq} is not of the key in use there"));
                    }
                    if !self.state(&key, &hash) {
                        return Err(format!("commitment record at seq {seq} commits the key to a second, different successor"));
                    }
                    let s = self.since.entry(key).or_insert(seq as i64);
                    *s = (*s).min(seq as i64);
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// specs/01 §7.4 rule 2, for every rotation known, wherever its record and the commitment came
    /// from (the ledger, a document, a pin): a committed key rotates only to what it committed to.
    pub fn check(&self, rots: &[Rotation]) -> Result<(), String> {
        for r in rots {
            if let Some(c) = self.of.get(&r.old) {
                fulfils(r, c)?;
            }
        }
        Ok(())
    }

    /// specs/01 §7.5: the reports of a compromise that count (the rotations that make them), and
    /// notes on the ones that do not. A report counts when the rotation fulfils a commitment that
    /// was stated at or before the last record it vouches for, or that the verifier pinned: a
    /// commitment made among the records the report disowns may be the thief's own.
    pub fn compromise_reports(&self, rots: &[Rotation]) -> (Vec<Rotation>, Vec<String>) {
        let (mut honoured, mut notes) = (vec![], vec![]);
        for r in rots {
            let Some(vouched) = r.vouched else { continue };
            let since = self.since.get(&r.old).copied().unwrap_or(r.seq as i64);
            if !self.of.contains_key(&r.old) {
                notes.push(format!(
                    "the rotation at seq {} reports its old key as compromised, but that key was under no commitment: \
                     the report proves nothing about who wrote it (specs/01 §7.3)", r.seq));
            } else if since > vouched {
                notes.push(format!(
                    "the rotation at seq {} reports its old key as compromised and vouches for the records through seq {vouched}, \
                     but the commitment it fulfils was made after that (seq {since}), by whoever held the key then: \
                     the report proves nothing about who wrote it (specs/01 §7.5)", r.seq));
            } else {
                honoured.push(r.clone());
            }
        }
        (honoured, notes)
    }
}

/// The key records a file holds: the document of `GET /v1/instance-keys` (or the operator's
/// published one for one instance), a JSON array, or one record per line. From a document also its
/// `key_committed` records and the commitment it states for its current key: give the document you
/// pin from, because that commitment is taken on its word (specs/01 §7.4).
pub fn key_records(text: &str) -> Vec<Value> {
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(doc)) if doc.contains_key("rotations") => {
            let list = |k: &str| doc.get(k).and_then(|r| r.as_array()).cloned().unwrap_or_default();
            let mut out = list("rotations");
            out.extend(list("commitments"));
            if let Some(h) = doc.get("next_pubkey_sha256").filter(|h| !h.is_null()) {
                out.push(json!({"action": COMMITMENT_STATED, "pubkey": doc.get("current"), "next_pubkey_sha256": h}));
            }
            out
        }
        Ok(Value::Array(a)) => a,
        Ok(v @ Value::Object(_)) => vec![v],
        _ => text.lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()).collect(),
    }
}

/// Is `rec` a key record a verifier is given with evidence (a rotation or a commitment)?
pub fn is_key_record(rec: &Value) -> bool {
    matches!(rec.get("action").and_then(|a| a.as_str()), Some(KEY_ROTATED) | Some(KEY_COMMITTED) | Some(COMMITMENT_STATED))
}

/// The key history and the commitments that the records given with a piece of evidence describe
/// (`key_rotated` and `key_committed` records, and what a key document states): `(keys, rotations
/// in order, index of the pinned key, commitments)`. Every rotation must fulfil the commitment
/// its old key is under.
pub fn key_state(pinned: &str, records: &[Value]) -> Result<(Vec<String>, Vec<Rotation>, usize, Commitments), String> {
    let mut found = vec![];
    for rec in records {
        if rec.get("action").and_then(|a| a.as_str()) == Some(KEY_ROTATED) {
            found.push(super::rotation_of(rec)?);
        }
    }
    let (keys, rots, at) = super::key_history(pinned, &found)?;
    let mut commits = Commitments::from_rotations(&rots);
    commits.add_records(&keys, &rots, records)?;
    commits.check(&rots)?;
    Ok((keys, rots, at, commits))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attest::verify_ledger_with;
    use std::path::PathBuf;

    fn dir() -> PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/oaa/key-commitment")
    }

    fn read(name: &str) -> String {
        std::fs::read_to_string(dir().join(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
    }

    /// OAA `vectors/key-commitment`: every ledger and every set of records, with the outcome the
    /// reference verifier states for it.
    #[test]
    fn the_reference_vectors() {
        let e: Value = serde_json::from_str(&read("expected.json")).unwrap();
        let pin = |c: &Value| e["keys"][c["pin"].as_str().unwrap()].as_str().unwrap().to_string();
        let mut seen = 0;
        for (name, case) in e["ledger_cases"].as_object().unwrap() {
            let file = case["file"].as_str().unwrap_or(name.split(' ').next().unwrap());
            let extra = case["rotations"].as_str().map(|f| key_records(&read(f))).unwrap_or_default();
            let r = verify_ledger_with(dir().join(file).to_str().unwrap(), Some(&pin(case)), false, None, &extra);
            assert_eq!(r.ok, case["ok"].as_bool().unwrap(), "{name}: {:?}", r.error);
            if r.ok {
                assert_eq!(Some(r.entries), case["entries"].as_u64(), "{name}");
                assert_eq!(Some(r.keys.len() as u64), case["keys"].as_u64(), "{name}");
                if let Some(c) = case["commitment"].as_str() {
                    assert_eq!(r.commitment.as_deref(), Some(c), "{name}");
                }
                if let Some(nv) = case["not_vouched"].as_array() {
                    let want: Vec<(u64, u64, u64)> = nv.iter().map(|x| (x[0].as_u64().unwrap(), x[1].as_u64().unwrap(), x[2].as_u64().unwrap())).collect();
                    assert_eq!(r.not_vouched, want, "{name}");
                }
                if let Some(n) = case["note"].as_str() {
                    assert!(r.notes.iter().any(|x| x.contains(n)), "{name}: {:?}", r.notes);
                }
            } else {
                let (got, want) = (r.error.unwrap_or_default(), case["error"].as_str().unwrap());
                assert!(got.contains(want), "{name}: {got:?} does not say {want:?}");
            }
            seen += 1;
        }
        for (name, case) in e["records"].as_object().unwrap() {
            let records: Vec<Value> = case["records"].as_array().unwrap().iter().flat_map(|f| key_records(&read(f.as_str().unwrap()))).collect();
            match key_state(&pin(case), &records) {
                Ok((keys, _, _, _)) => {
                    assert!(case["ok"].as_bool().unwrap(), "{name}: accepted");
                    assert_eq!(Some(keys.len() as u64), case["keys"].as_u64(), "{name}");
                }
                Err(got) => {
                    assert!(!case["ok"].as_bool().unwrap(), "{name}: {got}");
                    let want = case["error"].as_str().unwrap();
                    assert!(got.contains(want), "{name}: {got:?} does not say {want:?}");
                }
            }
            seen += 1;
        }
        assert!(seen >= 19, "{seen} cases");
        assert_eq!(key_commitment(e["keys"]["fourth"].as_str().unwrap()).as_deref(), e["commitment_of_fourth"].as_str());
    }
}
