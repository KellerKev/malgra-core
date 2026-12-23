//! **The COSE envelope** (OAA 1.3, specs/17): a receipt, or a decision record, inside a
//! `COSE_Sign1` (RFC 9052) with the header of a SCITT Signed Statement (RFC 9943 §6).
//!
//! The payload is the canonical JSON that specs/03 and specs/01 define, byte for byte: the bytes
//! inside `v1.<body>.<signature>`, or the record as the ledger holds it. Only the signature around
//! it is COSE's. The envelope is a second signature over evidence the gateway has already signed;
//! it adds no fact.
//!
//! The CBOR an envelope needs is small and fixed (unsigned and negative integers, byte and text
//! strings, arrays, maps, one tag), so it is written out here: the encoder gives the deterministic
//! encoding of RFC 8949 §4.2.1, and the decoder reads strictly (definite lengths, shortest heads,
//! no repeated map key, nothing after the value).
//!
//! What the instance key signs here is a `Sig_structure`: CBOR, not valid UTF-8, so it cannot be
//! read as a receipt, a record hash, a checkpoint or any other message the key signs. Core never
//! signs one for a gateway in front of it; it makes the envelope itself, and only of a receipt it
//! signed ([`receipt_envelope`]).

use crate::attest::{canonical, hash_body, verify_sig, InstanceKey};
use base64::Engine;
use serde_json::Value;
use std::collections::BTreeMap;

pub const RECEIPT_TYPE: &str = "application/oaa-receipt+json";
pub const RECORD_TYPE: &str = "application/oaa-record+json";
/// Ed25519 (RFC 9864), what a gateway writes; and EdDSA (RFC 9053), which a verifier also accepts.
pub const ALG_ED25519: i64 = -19;
pub const ALG_EDDSA: i64 = -8;
const TAG_SIGN1: u64 = 18;

/// The CBOR values an envelope is made of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cbor {
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    /// Integer keys only: every map of an envelope has them.
    Map(BTreeMap<i64, Cbor>),
    Tag(u64, Box<Cbor>),
}

fn head(major: u8, n: u64, out: &mut Vec<u8>) {
    let m = major << 5;
    match n {
        0..=23 => out.push(m | n as u8),
        24..=0xff => out.extend_from_slice(&[m | 24, n as u8]),
        0x100..=0xffff => {
            out.push(m | 25);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(m | 26);
            out.extend_from_slice(&(n as u32).to_be_bytes());
        }
        _ => {
            out.push(m | 27);
            out.extend_from_slice(&n.to_be_bytes());
        }
    }
}

impl Cbor {
    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Cbor::Int(n) if *n >= 0 => head(0, *n as u64, out),
            Cbor::Int(n) => head(1, (-1 - *n) as u64, out),
            Cbor::Bytes(b) => {
                head(2, b.len() as u64, out);
                out.extend_from_slice(b);
            }
            Cbor::Text(t) => {
                head(3, t.len() as u64, out);
                out.extend_from_slice(t.as_bytes());
            }
            Cbor::Array(a) => {
                head(4, a.len() as u64, out);
                a.iter().for_each(|x| x.write(out));
            }
            Cbor::Map(m) => {
                head(5, m.len() as u64, out);
                // RFC 8949 §4.2.1: keys in the bytewise order of their encodings
                let mut entries: Vec<(Vec<u8>, &Cbor)> = m.iter().map(|(k, v)| (Cbor::Int(*k).encode(), v)).collect();
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                for (k, v) in entries {
                    out.extend_from_slice(&k);
                    v.write(out);
                }
            }
            Cbor::Tag(t, v) => {
                head(6, *t, out);
                v.write(out);
            }
        }
    }

    /// The deterministic encoding (RFC 8949 §4.2.1).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write(&mut out);
        out
    }

    /// The one value `data` holds, read strictly: definite lengths, shortest heads, no repeated map
    /// key, integer map keys, nothing after the value.
    pub fn decode(data: &[u8]) -> Result<Cbor, String> {
        let (v, end) = Self::item(data, 0, 0)?;
        if end != data.len() {
            return Err("CBOR: bytes after the value".into());
        }
        Ok(v)
    }

    fn item(data: &[u8], mut i: usize, depth: usize) -> Result<(Cbor, usize), String> {
        if depth > 16 || i >= data.len() {
            return Err("CBOR: truncated or nested too deep".into());
        }
        let (major, info) = (data[i] >> 5, data[i] & 31);
        i += 1;
        let n: u64 = match info {
            0..=23 => info as u64,
            24..=27 => {
                let size = 1usize << (info - 24);
                if i + size > data.len() {
                    return Err("CBOR: truncated".into());
                }
                let n = data[i..i + size].iter().fold(0u64, |a, b| (a << 8) | *b as u64);
                i += size;
                if n < 24 || (size > 1 && n < 1u64 << (8 * (size / 2))) {
                    return Err("CBOR: a length or number is not in its shortest form".into());
                }
                n
            }
            _ => return Err("CBOR: indefinite lengths and reserved heads are not allowed".into()),
        };
        let too_big = || "CBOR: a number is too large".to_string();
        match major {
            0 => Ok((Cbor::Int(i64::try_from(n).map_err(|_| too_big())?), i)),
            1 => Ok((Cbor::Int(-1 - i64::try_from(n).map_err(|_| too_big())?), i)),
            2 | 3 => {
                let len = usize::try_from(n).ok().filter(|l| i.checked_add(*l).is_some_and(|e| e <= data.len())).ok_or("CBOR: truncated string")?;
                let raw = data[i..i + len].to_vec();
                if major == 2 {
                    Ok((Cbor::Bytes(raw), i + len))
                } else {
                    Ok((Cbor::Text(String::from_utf8(raw).map_err(|_| "CBOR: a text string is not UTF-8")?), i + len))
                }
            }
            4 => {
                let mut out = Vec::new();
                for _ in 0..n {
                    let (x, next) = Self::item(data, i, depth + 1)?;
                    out.push(x);
                    i = next;
                }
                Ok((Cbor::Array(out), i))
            }
            5 => {
                let mut out = BTreeMap::new();
                for _ in 0..n {
                    let (k, next) = Self::item(data, i, depth + 1)?;
                    let Cbor::Int(k) = k else { return Err("CBOR: a map key is not a number".into()) };
                    let (v, next) = Self::item(data, next, depth + 1)?;
                    if out.insert(k, v).is_some() {
                        return Err("CBOR: a map key is repeated".into());
                    }
                    i = next;
                }
                Ok((Cbor::Map(out), i))
            }
            6 => {
                let (x, next) = Self::item(data, i, depth + 1)?;
                Ok((Cbor::Tag(n, Box::new(x)), next))
            }
            _ => Err("CBOR: simple values and floats are not allowed".into()),
        }
    }
}

/// The protected header of an OAA envelope (specs/17 §2), encoded: algorithm, content type, the
/// instance public key as key id, and the CWT claims issuer (the log name) and subject.
pub fn protected_header(pubkey: &[u8; 32], content_type: &str, iss: &str, sub: &str, alg: i64) -> Vec<u8> {
    let cwt = BTreeMap::from([(1, Cbor::Text(iss.into())), (2, Cbor::Text(sub.into()))]);
    Cbor::Map(BTreeMap::from([
        (1, Cbor::Int(alg)),
        (3, Cbor::Text(content_type.into())),
        (4, Cbor::Bytes(pubkey.to_vec())),
        (15, Cbor::Map(cwt)),
    ])).encode()
}

/// What a `COSE_Sign1` signature is over (RFC 9052 §4.4), with no external data.
pub fn sig_structure(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    Cbor::Array(vec![Cbor::Text("Signature1".into()), Cbor::Bytes(protected.to_vec()), Cbor::Bytes(vec![]), Cbor::Bytes(payload.to_vec())]).encode()
}

/// Whom an envelope is about: the payload's request, or the gateway itself (the log name) when it
/// belongs to none.
pub fn subject<'a>(body: &'a Value, log: &'a str) -> &'a str {
    body.get("req").and_then(|r| r.as_str()).filter(|r| !r.is_empty()).unwrap_or(log)
}

/// The tagged `COSE_Sign1` over `payload` (canonical JSON, attached), signed with the instance key
/// as Ed25519 (`alg` -19). `None` for a key held elsewhere: only the holder makes envelopes.
pub fn envelope(key: &InstanceKey, content_type: &str, log: &str, payload: &[u8]) -> Option<Vec<u8>> {
    use ed25519_dalek::Signer;
    let signing = key.signing_key()?;
    let body: Value = serde_json::from_slice(payload).ok()?;
    let public = signing.verifying_key().to_bytes();
    let protected = protected_header(&public, content_type, log, subject(&body, log), ALG_ED25519);
    let sig = signing.sign(&sig_structure(&protected, payload)).to_bytes();
    Some(Cbor::Tag(TAG_SIGN1, Box::new(Cbor::Array(vec![
        Cbor::Bytes(protected),
        Cbor::Map(BTreeMap::new()),
        Cbor::Bytes(payload.to_vec()),
        Cbor::Bytes(sig.to_vec()),
    ]))).encode())
}

/// The envelope of a receipt this key signed (`v1.<body>.<signature>`), in base64url without
/// padding: what `OAA-Receipt-COSE` carries (specs/17 §4). Both state the same body.
///
/// The receipt's own signature is checked first: Core makes an envelope only of a receipt it
/// signed, so a gateway in front of it cannot have other bytes signed this way.
pub fn receipt_envelope(key: &InstanceKey, log: &str, receipt: &str) -> Result<String, String> {
    if !crate::tree::note_name_ok(log) {
        return Err("an envelope names the ledger's log as its issuer: set [witness] log".into());
    }
    let parts: Vec<&str> = receipt.trim().split('.').collect();
    if parts.len() != 3 || parts[0] != "v1" {
        return Err("not a v1 receipt".into());
    }
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(parts[1]).map_err(|_| "the receipt body is not base64url")?;
    if !verify_sig(&key.public_hex(), &payload, parts[2]) {
        return Err("not a receipt this instance key signed".into());
    }
    let cose = envelope(key, RECEIPT_TYPE, log, &payload).ok_or("only the holder of the instance key makes an envelope")?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(cose))
}

/// A verified envelope.
#[derive(Debug, Clone)]
pub struct Verified {
    /// `receipt` or `record`.
    pub kind: &'static str,
    pub iss: String,
    pub sub: String,
    /// The key that signed the envelope (hex).
    pub pubkey: String,
    pub body: Value,
}

/// Verify an OAA envelope (specs/17 §3) with the pinned instance key, or a later key that the key
/// records given lead to (`key_rotated` and `key_committed` records, a key document's statement).
/// The payload is checked as what its content type says. For a receipt, `request`, `policy` and
/// `sent` are checked as [`crate::verify::verify_receipt`] checks them.
pub fn verify(data: &[u8], pinned: &str, log: Option<&str>, key_records: &[Value], request: Option<&Value>,
              policy: Option<&Value>, sent: Option<&[u8]>) -> Result<Verified, String> {
    let doc = match Cbor::decode(data)? {
        Cbor::Tag(TAG_SIGN1, inner) => *inner,
        Cbor::Tag(t, _) => return Err(format!("not a COSE_Sign1: CBOR tag {t}")),
        other => other,
    };
    let Cbor::Array(parts) = doc else { return Err("not a COSE_Sign1 with an attached payload".into()) };
    let [Cbor::Bytes(protected), Cbor::Map(_), Cbor::Bytes(payload), Cbor::Bytes(sig)] = parts.as_slice() else {
        return Err("not a COSE_Sign1 with an attached payload".into());
    };
    let Ok(Cbor::Map(head)) = Cbor::decode(protected) else {
        return Err("the protected header is not a deterministically encoded map".into());
    };
    if Cbor::Map(head.clone()).encode() != *protected {
        return Err("the protected header is not a deterministically encoded map".into());
    }
    if !matches!(head.get(&1), Some(Cbor::Int(ALG_ED25519)) | Some(Cbor::Int(ALG_EDDSA))) {
        return Err("an OAA envelope is signed with Ed25519 (algorithm -19, or -8)".into());
    }
    let ctype = match head.get(&3) {
        Some(Cbor::Text(t)) if t == RECEIPT_TYPE || t == RECORD_TYPE => t.as_str(),
        _ => return Err("the content type is not an OAA receipt or record".into()),
    };
    let kid = match head.get(&4) {
        Some(Cbor::Bytes(k)) if k.len() == 32 => hex::encode(k),
        _ => return Err("the key id is not an instance key's 32 bytes".into()),
    };
    let (iss, sub) = match head.get(&15) {
        Some(Cbor::Map(c)) => match (c.get(&1), c.get(&2)) {
            (Some(Cbor::Text(i)), Some(Cbor::Text(s))) => (i.clone(), s.clone()),
            _ => return Err("the protected header names no issuer and subject (CWT claims 1 and 2)".into()),
        },
        _ => return Err("the protected header names no issuer and subject (CWT claims 1 and 2)".into()),
    };
    if head.contains_key(&2) {
        return Err("the envelope marks header parameters as critical that this verifier does not know".into());
    }
    let (keys, rots, at, commits) = crate::attest::commit::key_state(pinned, key_records)?;
    // rotation records lead forward from the pinned key, never back
    let Some(kid_at) = keys.iter().position(|k| *k == kid).filter(|p| *p >= at) else {
        return Err("the envelope is signed with a key that is not the pinned one, and no rotation record given leads to it".into());
    };
    let reported = commits.compromise_reports(&rots).0;
    let reported_at = |key: &str| reported.iter().find(|r| r.old == key).map(|r| r.seq);
    if let Some(seq) = reported_at(&kid) {
        return Err(format!("the envelope is signed with a key that was reported compromised (rotation at seq {seq}): on its own it \
                            proves nothing. Check the record's place in the ledger, or in a checkpoint cosigned before that rotation \
                            (specs/01 §7.5)"));
    }
    if !verify_sig(&kid, &sig_structure(protected, payload), &hex::encode(sig)) {
        return Err("envelope signature invalid".into());
    }
    if let Some(l) = log.filter(|l| *l != iss) {
        return Err(format!("the envelope is of {iss:?}, not of {l:?}"));
    }
    if crate::attest::has_duplicate_keys(payload) {
        return Err("the payload is not canonical JSON".into());
    }
    let body: Value = serde_json::from_slice(payload).map_err(|_| "the payload is not JSON")?;
    if !body.is_object() || canonical(&body).as_bytes() != payload.as_slice() {
        return Err("the payload is not canonical JSON".into());
    }
    if sub != subject(&body, &iss) {
        return Err("the subject is not the payload's request (or, without one, the issuer)".into());
    }
    let kind = if ctype == RECEIPT_TYPE {
        if body.get("route").is_none() || body.get("policy").is_none() {
            return Err("not a receipt: the payload has no route and policy".into());
        }
        // a receipt is issued, and enveloped, under the key in force after the head it pins
        if let Some(seq) = body.get("ledger_seq").and_then(|s| s.as_u64()) {
            let (a, b) = (rots.iter().filter(|r| r.seq < seq).count(), rots.iter().filter(|r| r.seq <= seq).count());
            if kid_at != a && kid_at != b {
                return Err(format!("the envelope's key was not the instance key in force at the head the receipt pins (seq {seq})"));
            }
        }
        if let Some(r) = request {
            if body.get("request_sha256").and_then(|h| h.as_str()) != Some(hash_body(&canonical(r)).as_str()) {
                return Err("the receipt is not for this request (request_sha256)".into());
            }
        }
        crate::verify::check_receipt_12(&body, policy, sent)?;
        "receipt"
    } else {
        let obj = body.as_object().ok_or("not a decision record")?;
        let (seq, hash) = match (obj.get("seq").and_then(|s| s.as_u64()), obj.get("hash").and_then(|h| h.as_str())) {
            (Some(s), Some(h)) => (s, h.to_string()),
            _ => return Err("not a decision record: no seq, or its hash is not the hash of its body".into()),
        };
        let mut bare = obj.clone();
        bare.remove("hash");
        bare.remove("sig");
        if hash_body(&canonical(&Value::Object(bare))) != hash.to_ascii_lowercase() {
            return Err("not a decision record: no seq, or its hash is not the hash of its body".into());
        }
        // the record's own signature is by the key in force at its seq: the envelope's key, or an
        // earlier one, from the pinned key on, when the gateway rotated since
        let epoch = rots.iter().filter(|r| r.seq < seq).count();
        if epoch < at {
            return Err(format!("the record at seq {seq} is from before the pinned key came into use: rotation records do not lead back to it"));
        }
        if kid_at < epoch {
            return Err("the envelope's key was replaced before the record inside was written".into());
        }
        if !obj.get("sig").and_then(|s| s.as_str()).is_some_and(|s| verify_sig(&keys[epoch], hash.as_bytes(), s)) {
            return Err(format!("the record inside is not signed with the instance key in force at seq {seq}"));
        }
        if let Some(at) = reported_at(&keys[epoch]) {
            return Err(format!("the record inside is signed with a key that was reported compromised (rotation at seq {at}): \
                                on its own it proves nothing (specs/01 §7.5)"));
        }
        "record"
    };
    Ok(Verified { kind, iss, sub, pubkey: kid, body })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64(s: &str) -> Vec<u8> {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s).unwrap()
    }

    fn vector() -> Value {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/oaa/cose.json");
        serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
    }

    /// The encodings RFC 8949 Appendix A gives: values this code did not make.
    #[test]
    fn rfc_8949_known_encodings() {
        let cases: Vec<(Cbor, &str)> = vec![
            (Cbor::Int(0), "00"), (Cbor::Int(1), "01"), (Cbor::Int(10), "0a"), (Cbor::Int(23), "17"), (Cbor::Int(24), "1818"),
            (Cbor::Int(25), "1819"), (Cbor::Int(100), "1864"), (Cbor::Int(1000), "1903e8"), (Cbor::Int(1_000_000), "1a000f4240"),
            (Cbor::Int(1_000_000_000_000), "1b000000e8d4a51000"),
            (Cbor::Int(-1), "20"), (Cbor::Int(-10), "29"), (Cbor::Int(-100), "3863"), (Cbor::Int(-1000), "3903e7"),
            (Cbor::Bytes(vec![]), "40"), (Cbor::Bytes(vec![1, 2, 3, 4]), "4401020304"),
            (Cbor::Text("".into()), "60"), (Cbor::Text("a".into()), "6161"), (Cbor::Text("IETF".into()), "6449455446"),
            (Cbor::Text("\u{fc}".into()), "62c3bc"), (Cbor::Text("\u{6c34}".into()), "63e6b0b4"),
            (Cbor::Array(vec![]), "80"), (Cbor::Array(vec![Cbor::Int(1), Cbor::Int(2), Cbor::Int(3)]), "83010203"),
            (Cbor::Array(vec![Cbor::Int(1), Cbor::Array(vec![Cbor::Int(2), Cbor::Int(3)]), Cbor::Array(vec![Cbor::Int(4), Cbor::Int(5)])]), "8301820203820405"),
            (Cbor::Array((1..=25).map(Cbor::Int).collect()), "98190102030405060708090a0b0c0d0e0f101112131415161718181819"),
            (Cbor::Map(BTreeMap::new()), "a0"),
            (Cbor::Map(BTreeMap::from([(1, Cbor::Int(2)), (3, Cbor::Int(4))])), "a201020304"),
            (Cbor::Tag(1, Box::new(Cbor::Int(1363896240))), "c11a514b67b0"),
            (Cbor::Tag(32, Box::new(Cbor::Text("http://www.example.com".into()))), "d82076687474703a2f2f7777772e6578616d706c652e636f6d"),
        ];
        for (v, want) in cases {
            assert_eq!(hex::encode(v.encode()), want, "{v:?}");
            assert_eq!(Cbor::decode(&hex::decode(want).unwrap()).unwrap(), v, "{want}");
        }
        // a map's keys go in the bytewise order of their encodings: 10 (0a) before 100 (1864) before -1 (20)
        let m = Cbor::Map(BTreeMap::from([(-1, Cbor::Int(0)), (100, Cbor::Int(0)), (10, Cbor::Int(0))]));
        assert_eq!(hex::encode(m.encode()), "a30a001864002000");
        // a long byte string: four length bytes
        let long = Cbor::Bytes(vec![7; 70_000]).encode();
        assert_eq!(&long[..5], &[0x5a, 0x00, 0x01, 0x11, 0x70]);
        assert_eq!(Cbor::decode(&long).unwrap(), Cbor::Bytes(vec![7; 70_000]));
    }

    #[test]
    fn the_decoder_is_strict() {
        for (bad, why) in [
            ("1817", "not the shortest form"), ("190017", "not the shortest form"), ("1a0000ffff", "not the shortest form"),
            ("5f4101ff", "indefinite length"), ("9f01ff", "indefinite length"), ("bf0102ff", "indefinite length"),
            ("a201020103", "a repeated key"), ("a1616101", "a text key"), ("f5", "a simple value"), ("fb3ff0000000000000", "a float"),
            ("0000", "bytes after the value"), ("44010203", "truncated"), ("62c328", "not UTF-8"), ("", "nothing"),
            ("1bffffffffffffffff", "a number too large"), ("5b7fffffffffffffff", "a length past the data"),
        ] {
            assert!(Cbor::decode(&hex::decode(bad).unwrap()).is_err(), "{bad}: {why}");
        }
        let deep = [vec![0x81u8; 20], vec![0x00]].concat();
        assert!(Cbor::decode(&deep).is_err(), "nested too deep");
    }

    #[test]
    fn this_code_makes_the_reference_envelopes_byte_for_byte() {
        let v = vector();
        let pubkey = v["instance_pubkey"].as_str().unwrap();
        let log = v["log"].as_str().unwrap();
        use sha2::Digest;
        let key = InstanceKey::from_seed(sha2::Sha256::digest(b"malgra-spec test vector: instance key").into());
        assert_eq!(key.public_hex(), pubkey, "the vectors publish their key's seed");
        // the header and the Sig_structure, from their parts
        let body = &v["receipt"]["body"];
        let payload = canonical(body);
        let pk: [u8; 32] = hex::decode(pubkey).unwrap().try_into().unwrap();
        let protected = protected_header(&pk, RECEIPT_TYPE, log, subject(body, log), ALG_ED25519);
        assert_eq!(hex::encode(&protected), v["receipt"]["protected_hex"].as_str().unwrap());
        assert_eq!(hex::encode(sig_structure(&protected, payload.as_bytes())), v["receipt"]["sig_structure_hex"].as_str().unwrap());
        assert_eq!(v["receipt"]["sub"], subject(body, log));
        let rec = &v["record"];
        let rp = protected_header(&pk, RECORD_TYPE, log, subject(&rec["record"], log), ALG_ED25519);
        assert_eq!(hex::encode(&rp), rec["protected_hex"].as_str().unwrap());
        assert_eq!(subject(&v["gateway_record"]["record"], log), log, "a record of no request is about the gateway");
        // with the vectors' key (its seed is published), the whole envelope: Ed25519 is deterministic
        let made = receipt_envelope(&key, log, v["receipt"]["v1"].as_str().unwrap()).unwrap();
        assert_eq!(made, v["receipt"]["cose"].as_str().unwrap());
        for name in ["record", "gateway_record"] {
            let made = envelope(&key, RECORD_TYPE, log, canonical(&v[name]["record"]).as_bytes()).unwrap();
            assert_eq!(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(made), v[name]["cose"].as_str().unwrap(), "{name}");
        }
    }

    #[test]
    fn the_reference_envelopes_verify_and_the_refused_ones_do_not() {
        let v = vector();
        let (pubkey, log) = (v["instance_pubkey"].as_str().unwrap(), v["log"].as_str().unwrap());
        let r = verify(&b64(v["receipt"]["cose"].as_str().unwrap()), pubkey, Some(log), &[], None, None, None).unwrap();
        assert_eq!((r.kind, r.iss.as_str(), r.sub.as_str(), r.pubkey.as_str()), ("receipt", log, v["receipt"]["sub"].as_str().unwrap(), pubkey));
        assert_eq!(r.body, v["receipt"]["body"]);
        // the same body as the v1 receipt states
        assert_eq!(crate::verify::verify_receipt(v["receipt"]["v1"].as_str().unwrap(), pubkey, None, None, None).unwrap(), r.body);
        for name in ["record", "gateway_record"] {
            let r = verify(&b64(v[name]["cose"].as_str().unwrap()), pubkey, Some(log), &[], None, None, None).unwrap();
            assert_eq!((r.kind, r.sub.as_str()), ("record", v[name]["sub"].as_str().unwrap()), "{name}");
            assert_eq!(r.body, v[name]["record"]);
        }
        for (name, c) in v["accepted"].as_object().unwrap() {
            assert!(verify(&b64(c.as_str().unwrap()), pubkey, Some(log), &[], None, None, None).is_ok(), "{name}");
        }
        let refused = v["refused"].as_object().unwrap();
        assert!(refused.len() >= 9);
        for (name, c) in refused {
            let e = verify(&b64(c["cose"].as_str().unwrap()), pubkey, Some(log), &[], None, None, None).expect_err(name);
            let want = c["error"].as_str().unwrap();
            assert!(e.contains(want), "{name}: {e:?} does not say {want:?}");
        }
        // without a log name to compare, another issuer's envelope still has to be consistent
        assert!(verify(&b64(v["receipt"]["cose"].as_str().unwrap()), pubkey, None, &[], None, None, None).is_ok());
        assert!(verify(&b64(v["receipt"]["cose"].as_str().unwrap()), &"11".repeat(32), Some(log), &[], None, None, None).is_err());
    }

    #[test]
    fn an_envelope_is_made_only_of_a_receipt_this_key_signed() {
        let key = InstanceKey::from_seed([5; 32]);
        let other = InstanceKey::from_seed([6; 32]);
        let body = serde_json::json!({"route": "frontier", "policy": "allow", "req": "r1", "ts": 1});
        let receipt = key.receipt(&body);
        let cose = receipt_envelope(&key, "gw.example/1", &receipt).unwrap();
        let v = verify(&b64(&cose), &key.public_hex(), Some("gw.example/1"), &[], None, None, None).unwrap();
        assert_eq!((v.kind, v.sub.as_str(), &v.body), ("receipt", "r1", &body));
        // the tag is written (RFC 9943: a Signed Statement is the tagged COSE_Sign1)
        assert_eq!(b64(&cose)[0], 0xd2);
        // not of another key's receipt, not of bytes that are no receipt, not without a log name
        assert!(receipt_envelope(&key, "gw.example/1", &other.receipt(&body)).is_err());
        assert!(receipt_envelope(&key, "gw.example/1", "v1.e30.00").is_err());
        assert!(receipt_envelope(&key, "", &receipt).is_err());
        // what is signed cannot be asked of Core as a message
        let payload = canonical(&body);
        let protected = protected_header(&[0; 32], RECEIPT_TYPE, "gw.example/1", "r1", ALG_ED25519);
        assert!(crate::attest::check_front_message(&sig_structure(&protected, payload.as_bytes())).is_err());
    }

    #[test]
    fn a_receipt_envelope_is_of_the_key_in_force_at_its_head() {
        // rotation at seq 5: a receipt that pins seq 3 was issued under the first key
        let (k1, k2) = (InstanceKey::from_seed([1; 32]), InstanceKey::from_seed([2; 32]));
        let mut rot = serde_json::json!({"action": "key_rotated", "seq": 5, "ts": 10, "old_pubkey": k1.public_hex(), "new_pubkey": k2.public_hex()});
        let hash = hash_body(&canonical(&rot));
        rot["hash"] = serde_json::json!(hash);
        rot["sig"] = serde_json::json!(k1.sign_hex(hash.as_bytes()));
        let receipt = |key: &InstanceKey, seq: u64| key.receipt(&serde_json::json!({"route": "frontier", "policy": "allow", "req": "r", "ledger_seq": seq}));
        let env = |key: &InstanceKey, seq: u64| b64(&receipt_envelope(key, "gw.example/1", &receipt(key, seq)).unwrap());
        let rots = [rot];
        assert!(verify(&env(&k1, 3), &k1.public_hex(), None, &rots, None, None, None).is_ok());
        assert!(verify(&env(&k2, 7), &k1.public_hex(), None, &rots, None, None, None).is_ok(), "the pinned key leads to the new one");
        assert!(verify(&env(&k1, 5), &k1.public_hex(), None, &rots, None, None, None).is_ok(), "at the rotation record either key");
        assert!(verify(&env(&k2, 5), &k1.public_hex(), None, &rots, None, None, None).is_ok());
        let e = verify(&env(&k2, 3), &k1.public_hex(), None, &rots, None, None, None).unwrap_err();
        assert!(e.contains("in force at the head"), "{e}");
        assert!(verify(&env(&k1, 7), &k1.public_hex(), None, &rots, None, None, None).is_err(), "the retired key after the rotation");
        assert!(verify(&env(&k1, 3), &k2.public_hex(), None, &rots, None, None, None).is_err(), "rotation records do not lead back");
        assert!(verify(&env(&k2, 7), &k1.public_hex(), None, &[], None, None, None).is_err(), "no record leads to that key");
    }
}
