//! Verifiable-trust primitives: a per-instance **ed25519 identity key** that signs the tamper-evident
//! audit ledger and the security-posture attestation. A relying party verifies both **offline** with only
//! the instance's published public key — turning "trust us" into "verify it yourself".
//!
//! - **Ledger**: each audit record carries `seq`, `prev` (previous record's hash), `hash` (SHA-256 of the
//!   canonical record incl. `prev`, so the chain is tamper-evident), and `sig` (ed25519 over the hash, so a
//!   forger who rewrites the file can't recompute valid signatures). `verify_ledger` re-derives the chain.
//! - **Attestation**: a signed snapshot of the instance's posture + effective config hash + ledger head.

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::Path;

pub mod commit;
pub use commit::{commitment_of, key_commitment, key_records, possession_message, Commitments, COMMITMENT_STATED, KEY_COMMITTED};

#[derive(Deserialize, Clone)]
pub struct AttestationConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Path to the ed25519 key seed (hex). Generated at 0600 if missing so the public key is stable;
    /// when empty, an ephemeral key is used (warned at startup).
    #[serde(default)]
    pub key_file: String,
}

/// 64 hex zeros — the `prev` of the first (genesis) ledger record.
pub fn genesis_prev() -> String {
    "0".repeat(64)
}

/// Canonical JSON for hashing/signing: the JSON Canonicalization Scheme of RFC 8785 (OAA
/// specs/00 §3). Keys sorted by UTF-16 code units, compact, strings as UTF-8, numbers as ECMAScript
/// writes them (`1.0` → `1`). Everything this gateway signs (ledger records, receipts, the posture
/// attestation) and every hash it checks is made over this form.
pub fn canonical(v: &Value) -> String {
    malgra_jcs::canonical(v)
}

/// The form used before RFC 8785: serde_json's own (keys in byte order, floats as Rust writes
/// them, so `1.0` stays `1.0`). Kept for fingerprints whose stored values must not move (tool
/// pins, the definitions fingerprint, the config hash) and to recognise hashes from clients that
/// have not moved to RFC 8785 yet ([`hash_form`]).
pub fn canonical_legacy(v: &Value) -> String {
    serde_json::to_string(v).unwrap_or_default()
}

/// Which canonical form a hash made by another party (an agent, a customer guard) was computed
/// over: `"jcs"` (RFC 8785) or `"legacy"` (still accepted during the transition); `None` when it
/// is not a hash of `v` at all. Both forms are functions of the parsed value, so either binds the
/// hash to this value just as tightly.
/// The canonical form only (RFC 8785): for signers that never used the earlier form, such as a
/// customer guard, there is no transition to allow.
pub fn hash_is_jcs(v: &Value, got: &str) -> bool {
    got.eq_ignore_ascii_case(&hash_body(&canonical(v)))
}

pub fn hash_form(v: &Value, got: &str) -> Option<&'static str> {
    let jcs = canonical(v);
    if got.eq_ignore_ascii_case(&hash_body(&jcs)) {
        return Some("jcs");
    }
    let legacy = canonical_legacy(v);
    if legacy != jcs && got.eq_ignore_ascii_case(&hash_body(&legacy)) {
        return Some("legacy");
    }
    None
}

/// True when a JSON text holds an object with the same key twice (OAA specs/00 §3): such a text
/// has no single reading, so a hash over it binds nothing.
pub fn has_duplicate_keys(text: &[u8]) -> bool {
    malgra_jcs::has_duplicate_keys(text)
}

/// Hex SHA-256 of a canonical body string.
pub fn hash_body(body: &str) -> String {
    let mut h = Sha256::new();
    h.update(body.as_bytes());
    hex::encode(h.finalize())
}

/// Signing done by Core for a front that does not hold the instance key (Malgra talking to Core
/// over its socket). Core signs only what [`check_front_document`] and [`check_front_message`]
/// allow.
pub trait RemoteSigner: Send + Sync {
    /// A signed posture (`attestation`) or governance statement (`statement`).
    fn sign_document(&self, field: &str, body: Value) -> Result<Value, String>;
    /// A signature over a tagged message (a guard request, a channel handshake).
    fn sign_message(&self, msg: &[u8]) -> Result<String, String>;
    /// A receipt for the claims (`malgra_core::receipt::Claims`): Core adds what it observed.
    fn receipt(&self, _claims: Value) -> Result<String, String> {
        Err("this signer does not sign receipts".into())
    }
    /// The COSE envelope (OAA specs/17) of a receipt this signer made, base64url. The signer is
    /// handed the receipt, never bytes to sign: it checks that the receipt is its own and names
    /// the issuer itself.
    fn cose_receipt(&self, _receipt: &str) -> Result<String, String> {
        Err("this signer makes no envelopes".into())
    }
}

/// The instance's long-term ed25519 signing identity. Held by Core; a front that talks to Core
/// over its socket holds only the public key and asks Core to sign ([`RemoteSigner`]).
pub struct InstanceKey {
    signing: Option<SigningKey>,
    public: [u8; 32],
    remote: Option<std::sync::Arc<dyn RemoteSigner>>,
}

/// Fields that make a JSON body a receipt (OAA specs/03), a ledger record (specs/01) or a
/// checkpoint or cosignature (specs/14). Core never signs a posture or statement for a front whose
/// body has one of them at the top level: every one of these documents is signed over its bare
/// canonical body, so such a body could be shown as another kind of document.
pub const FRONT_DOCUMENT_FORBIDDEN: &[&str] = &[
    "request_sha256", "ledger_seq", "ledger_hash", "req", "route", "records", "rule",
    "seq", "prev", "prev_ts", "hash", "sig", "action", "tseq", "tprev",
    "checkpoint", "cosignature", "witness", "log",
    // OAA 1.3 (specs/15 §3): what makes a body a statement about the instance's keys
    "old_pubkey", "new_pubkey", "next_pubkey_sha256",
];

/// May Core sign `body` as a `field` document for a front? Only a posture (`attestation`) or a
/// governance statement (`statement`) that cannot be read as another kind of signed document.
pub fn check_front_document(field: &str, body: &Value) -> Result<(), String> {
    if field != "attestation" && field != "statement" {
        return Err(format!("Core does not sign {field:?} documents for the gateway"));
    }
    let obj = body.as_object().ok_or("a signed document is a JSON object")?;
    if let Some(k) = FRONT_DOCUMENT_FORBIDDEN.iter().find(|k| obj.contains_key(**k)) {
        return Err(format!("a {field} cannot carry {k:?}: it could be read as another signed document"));
    }
    if let Some(kind) = obj.get("kind") {
        if field != "statement" || kind.as_str().map(|k| k == "checkpoint" || k == "cosignature" || k == "key_possession").unwrap_or(true) {
            return Err(format!("a {field} cannot carry this kind"));
        }
    }
    Ok(())
}

/// The prefixes of the messages Core signs for a front: a guard request (`oaa-guard-request-v1`),
/// a secure channel handshake (`oaa-channel-2`, `oaa-channel-3`), for channel version 1 the
/// handshake's PEM public key, and an SMCP 4.0 handshake, the node's (`smcp-4 server`) and, to a
/// backend, the gateway's proof (`smcp-4 client`). None can be a record hash, a canonical JSON
/// document or a receipt.
pub const FRONT_MESSAGE_PREFIXES: &[&str] = &[
    "oaa-guard-request-v1\n", "oaa-channel-2\n", "oaa-channel-3\n", "-----BEGIN PUBLIC KEY-----",
    "smcp-4 server\n", "smcp-4 client\n",
];

/// May Core sign `msg` for a front? Only a message with one of [`FRONT_MESSAGE_PREFIXES`].
pub fn check_front_message(msg: &[u8]) -> Result<(), String> {
    if FRONT_MESSAGE_PREFIXES.iter().any(|p| msg.starts_with(p.as_bytes())) {
        Ok(())
    } else {
        Err("Core signs only tagged guard requests and channel and SMCP handshakes for the gateway".to_string())
    }
}

impl InstanceKey {
    /// Load the key from `key_file` (hex of the 32-byte seed), or generate one. When `key_file` is set and
    /// missing, the generated key is persisted there at 0600 so the public key is stable across restarts;
    /// when unset, an **ephemeral** key is used (public key changes on restart) and a warning is emitted.
    pub fn load_or_generate(key_file: &str) -> Result<InstanceKey, String> {
        if !key_file.is_empty() && Path::new(key_file).exists() {
            let raw = std::fs::read_to_string(key_file).map_err(|e| format!("read attestation key: {e}"))?;
            let bytes = hex::decode(raw.trim()).map_err(|e| format!("attestation key not hex: {e}"))?;
            let seed: [u8; 32] = bytes.try_into().map_err(|_| "attestation key must be 32 bytes".to_string())?;
            let key = InstanceKey::local(SigningKey::from_bytes(&seed));
            println!("🔑 Attestation: loaded instance key (pubkey {}…)", &key.public_hex()[..16]);
            Ok(key)
        } else {
            let key = InstanceKey::local(SigningKey::generate(&mut rand::rngs::OsRng));
            if key_file.is_empty() {
                eprintln!(
                    "⚠️  [attestation] no key_file set — generated an EPHEMERAL signing key (the public key \
                     changes on restart, so verifiers must re-pin). Set [attestation] key_file to persist it."
                );
            } else {
                std::fs::write(key_file, hex::encode(key.seed_bytes()?))
                    .map_err(|e| format!("write attestation key: {e}"))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(key_file, std::fs::Permissions::from_mode(0o600));
                }
                println!("🔑 Attestation: generated instance key → {key_file} (pubkey {}…)", &key.public_hex()[..16]);
            }
            Ok(key)
        }
    }

    fn local(signing: SigningKey) -> InstanceKey {
        let public = signing.verifying_key().to_bytes();
        InstanceKey { signing: Some(signing), public, remote: None }
    }

    /// The instance key held by Core, for a front talking to Core over its socket: `pubkey` (hex)
    /// is Core's, and every signature is Core's ([`RemoteSigner`]).
    pub fn remote(pubkey_hex: &str, signer: std::sync::Arc<dyn RemoteSigner>) -> Result<InstanceKey, String> {
        let public: [u8; 32] = hex::decode(pubkey_hex).ok().and_then(|b| b.try_into().ok()).ok_or("Core's public key is not 32 bytes of hex")?;
        Ok(InstanceKey { signing: None, public, remote: Some(signer) })
    }

    /// True when Core signs for this key (the gateway holds the public key only).
    pub fn is_remote(&self) -> bool {
        self.signing.is_none()
    }

    /// The signer in Core's process, for a front that does not hold the key.
    pub fn remote_signer(&self) -> Option<&std::sync::Arc<dyn RemoteSigner>> {
        self.remote.as_ref()
    }

    fn seed_bytes(&self) -> Result<[u8; 32], String> {
        self.signing.as_ref().map(|s| s.to_bytes()).ok_or_else(|| "the instance key is held by Core".to_string())
    }

    /// Hex ed25519 signature (64 bytes) over `msg`. A front's key asks Core, which signs only
    /// tagged messages ([`check_front_message`]); a refusal gives an empty signature, which no
    /// verifier accepts.
    pub fn sign_hex(&self, msg: &[u8]) -> String {
        match (&self.signing, &self.remote) {
            (Some(k), _) => hex::encode(k.sign(msg).to_bytes()),
            (None, Some(r)) => r.sign_message(msg).unwrap_or_else(|e| {
                eprintln!("🚨 [core] signature refused: {e}");
                String::new()
            }),
            (None, None) => String::new(),
        }
    }

    /// The COSE envelope of a receipt this key signed (OAA specs/17 §4), base64url without
    /// padding, with the ledger's `log` name as issuer. A key Core holds is asked over its socket,
    /// and Core uses its own log name.
    pub fn cose_receipt(&self, log: &str, receipt: &str) -> Result<String, String> {
        match (&self.signing, &self.remote) {
            (None, Some(r)) => r.cose_receipt(receipt),
            _ => crate::cose::receipt_envelope(self, log, receipt),
        }
    }

    /// The Ed25519 key itself. `None` when Core holds it.
    pub fn signing_key(&self) -> Option<&SigningKey> {
        self.signing.as_ref()
    }

    /// Hex of the 32-byte public key (published so anyone can verify our ledger/attestations).
    pub fn public_hex(&self) -> String {
        hex::encode(self.public)
    }

    /// A receipt (OAA specs/03 §1): `v1.<base64url of the canonical body>.<hex signature over it>`.
    pub fn receipt(&self, body: &Value) -> String {
        use base64::Engine;
        debug_assert!(!self.is_remote(), "a receipt is built and signed by Core (malgra_core::receipt)");
        let canon = canonical(body);
        let sig = self.sign_hex(canon.as_bytes());
        format!("v1.{}.{sig}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(canon.as_bytes()))
    }

    /// A signed document (OAA specs/02): `{ <field>: body, "sig": <hex over the canonical body>,
    /// "pubkey": <this key> }` — the posture attestation (`attestation`) and the governance
    /// statement (`statement`).
    pub fn signed_document(&self, field: &str, body: Value) -> Value {
        if let (None, Some(r)) = (&self.signing, &self.remote) {
            return r.sign_document(field, body.clone()).unwrap_or_else(|e| {
                eprintln!("🚨 [core] {field} not signed: {e}");
                serde_json::json!({ field: body, "sig": null, "pubkey": self.public_hex() })
            });
        }
        let sig = self.sign_hex(canonical(&body).as_bytes());
        let mut doc = serde_json::Map::new();
        doc.insert(field.to_string(), body);
        doc.insert("sig".to_string(), Value::String(sig));
        doc.insert("pubkey".to_string(), Value::String(self.public_hex()));
        Value::Object(doc)
    }
}

impl InstanceKey {
    /// The key with this 32-byte seed (the OAA test vectors publish theirs).
    #[cfg(any(test, feature = "test-util"))]
    pub fn from_seed(seed: [u8; 32]) -> InstanceKey {
        InstanceKey::local(SigningKey::from_bytes(&seed))
    }

    /// A fresh key, held in memory only.
    pub fn generate() -> InstanceKey {
        InstanceKey::local(SigningKey::generate(&mut rand::rngs::OsRng))
    }

    /// Load a key that must exist (hex of the 32-byte seed).
    pub fn from_file(key_file: &str) -> Result<InstanceKey, String> {
        let raw = std::fs::read_to_string(key_file).map_err(|e| format!("read instance key {key_file}: {e}"))?;
        let bytes = hex::decode(raw.trim()).map_err(|e| format!("instance key not hex: {e}"))?;
        let seed: [u8; 32] = bytes.try_into().map_err(|_| "instance key must be 32 bytes".to_string())?;
        Ok(InstanceKey::local(SigningKey::from_bytes(&seed)))
    }

    /// Write the key to a file that must not exist yet, owner-only from the first byte.
    pub fn write_new(&self, path: &str) -> Result<(), String> {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(path).map_err(|e| format!("write instance key {path}: {e}"))?;
        f.write_all(hex::encode(self.seed_bytes()?).as_bytes()).map_err(|e| format!("write instance key {path}: {e}"))?;
        f.sync_all().map_err(|e| format!("write instance key {path}: {e}"))
    }
}

/// The ledger action of a key rotation record (OAA specs/01 §7).
pub const KEY_ROTATED: &str = "key_rotated";

/// One step in an instance's key history: the record at `seq`, signed with `old`, says that every
/// record after it is signed with `new`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rotation {
    pub seq: u64,
    pub old: String,
    pub new: String,
    /// OAA 1.3 (specs/01 §7.4): the commitment the record states for the key it introduces
    /// (`next_pubkey_sha256`).
    pub commits: Option<String>,
    /// The record carries the new key's own signature (`possession`); it was checked.
    pub possessed: bool,
    /// specs/01 §7.5: the `vouched_through_seq` of a record that reports the old key compromised.
    pub vouched: Option<i64>,
    /// The record's `ts`.
    pub ts: Option<u64>,
}

pub(crate) fn is_key_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Read one `key_rotated` record on its own: it must carry `seq`, `old_pubkey` and `new_pubkey`,
/// its `hash` must be the hash of its body, and its `sig` must verify with the **old** key it
/// names. That makes the record self-contained evidence: whoever trusts the old key can follow it
/// to the new one without the rest of the ledger.
pub fn rotation_of(rec: &Value) -> Result<Rotation, String> {
    let obj = rec.as_object().ok_or("a rotation record is a JSON object")?;
    if obj.get("action").and_then(|v| v.as_str()) != Some(KEY_ROTATED) {
        return Err("not a key_rotated record".to_string());
    }
    let seq = obj.get("seq").and_then(|v| v.as_u64()).ok_or("rotation record without seq")?;
    let field = |k: &str| obj.get(k).and_then(|v| v.as_str()).map(|s| s.to_ascii_lowercase());
    let (old, new) = match (field("old_pubkey"), field("new_pubkey")) {
        (Some(o), Some(n)) if is_key_hex(&o) && is_key_hex(&n) => (o, n),
        _ => return Err(format!("rotation record at seq {seq} names no old_pubkey / new_pubkey")),
    };
    if old == new {
        return Err(format!("rotation record at seq {seq} rotates a key to itself"));
    }
    let hash = obj.get("hash").and_then(|v| v.as_str()).ok_or("rotation record without hash")?;
    let sig = obj.get("sig").and_then(|v| v.as_str()).ok_or("rotation record without sig")?;
    let mut body = obj.clone();
    body.remove("hash");
    body.remove("sig");
    if hash_body(&canonical(&Value::Object(body))) != hash.to_ascii_lowercase() {
        return Err(format!("rotation record at seq {seq}: hash mismatch"));
    }
    if !verify_sig(&old, hash.as_bytes(), sig) {
        return Err(format!("rotation record at seq {seq} is not signed with the old key it names"));
    }
    // OAA 1.3 (specs/01 §7.4, §7.5): the new key's own signature, the commitment to the key after
    // it, and what the operator vouches for after a compromise
    let commits = match obj.get("next_pubkey_sha256") {
        None | Some(Value::Null) => None,
        Some(v) => match v.as_str().map(|s| s.to_ascii_lowercase()) {
            Some(h) if is_key_hex(&h) => Some(h),
            _ => return Err(format!("rotation record at seq {seq}: next_pubkey_sha256 is not a hash")),
        },
    };
    let possessed = match obj.get("possession") {
        None | Some(Value::Null) => false,
        Some(v) => {
            if !v.as_str().is_some_and(|p| verify_sig(&new, &possession_message(obj), p)) {
                return Err(format!("rotation record at seq {seq}: the new key did not sign for itself (possession invalid)"));
            }
            true
        }
    };
    let vouched = if obj.get("compromised") == Some(&Value::Bool(true)) {
        match obj.get("vouched_through_seq").and_then(|v| v.as_i64()) {
            Some(v) if v >= -1 && v < seq as i64 => Some(v),
            _ => return Err(format!("rotation record at seq {seq} reports a compromise without a vouched_through_seq before it")),
        }
    } else if obj.contains_key("compromised") || obj.contains_key("vouched_through_seq") {
        return Err(format!("rotation record at seq {seq}: compromised is `true` with a vouched_through_seq, or both are absent"));
    } else {
        None
    };
    Ok(Rotation { seq, old, new, commits, possessed, vouched, ts: obj.get("ts").and_then(|v| v.as_u64()) })
}

/// The key history that `rotations` (any order, duplicates by `seq` allowed) describe, and where
/// the pinned key stands in it: `keys[i]` signs the records up to and including rotation `i`,
/// `keys[i + 1]` the ones after. Each rotation must start from the key the one before it ended
/// on, no key may come back, and the pinned key must be one of them.
pub fn key_history(pinned: &str, rotations: &[Rotation]) -> Result<(Vec<String>, Vec<Rotation>, usize), String> {
    let pinned = pinned.to_ascii_lowercase();
    let mut rots: Vec<Rotation> = rotations.to_vec();
    rots.sort_by_key(|r| r.seq);
    rots.dedup();
    for w in rots.windows(2) {
        if w[0].seq == w[1].seq {
            return Err(format!("two different rotation records claim seq {}", w[0].seq));
        }
    }
    let mut keys: Vec<String> = match rots.first() {
        Some(r) => vec![r.old.clone()],
        None => vec![pinned.clone()],
    };
    for r in &rots {
        if keys.last() != Some(&r.old) {
            return Err(format!("rotation at seq {} does not start from the key in use before it", r.seq));
        }
        if keys.contains(&r.new) {
            return Err(format!("rotation at seq {} returns to a key that was used before", r.seq));
        }
        keys.push(r.new.clone());
    }
    // specs/01 §7.4: a rotation that commits the key it introduces binds the next one
    for w in rots.windows(2) {
        if let Some(c) = &w[0].commits {
            commit::fulfils(&w[1], c)?;
        }
    }
    match keys.iter().position(|k| *k == pinned) {
        Some(p) => Ok((keys, rots, p)),
        None => Err("the pinned key is not in this ledger's key history".to_string()),
    }
}

/// Verify a hex ed25519 signature over `msg` with a hex public key. Used by `verify_ledger` and external
/// verifiers (the same logic a third party runs).
pub fn verify_sig(pubkey_hex: &str, msg: &[u8], sig_hex: &str) -> bool {
    let pk = match hex::decode(pubkey_hex).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()) {
        Some(a) => match VerifyingKey::from_bytes(&a) {
            Ok(k) => k,
            Err(_) => return false,
        },
        None => return false,
    };
    let sig = match hex::decode(sig_hex).ok().and_then(|b| <[u8; 64]>::try_from(b).ok()) {
        Some(a) => ed25519_dalek::Signature::from_bytes(&a),
        None => return false,
    };
    pk.verify_strict(msg, &sig).is_ok()
}

/// Result of replaying + verifying an audit ledger file.
pub struct LedgerReport {
    pub ok: bool,
    pub entries: u64,
    pub head_seq: Option<u64>,
    pub head_hash: Option<String>,
    pub error: Option<String>,
    /// In tenant mode: the first and last `tseq` of the tenant's chain in the file. Every record
    /// of that tenant between the two is present.
    pub tenant_range: Option<(u64, u64)>,
    /// The instance's key history as far as the file and the given rotation records show it
    /// (one key when it never rotated). Empty when no key was given.
    pub keys: Vec<String>,
    /// The `seq` of the first record in the file (OAA specs/12: above 0 after a deletion).
    pub first_seq: Option<u64>,
    /// The deletion the file starts after: `(ts of the deletion, retention_days)` (specs/12 §5.1,
    /// or §5.2 for a tenant's slice).
    pub pruned: Option<(u64, u64)>,
    /// What a reader must know besides "ok" (specs/12 §3.1: whose completeness rests on the
    /// gateway's check of the older part).
    pub notes: Vec<String>,
    /// OAA 1.3 (specs/01 §7.4): the commitment the key at the head is under, when it is under one.
    pub commitment: Option<String>,
    /// specs/01 §7.5: the records a reported compromise leaves not vouched for, as
    /// `(first seq, last seq, seq of the rotation that reports it)`.
    pub not_vouched: Vec<(u64, u64, u64)>,
}

/// One `ledger_pruned` record as the verifier needs it (OAA specs/12 §4).
struct PrunedRec {
    seq: u64,
    ts: Option<u64>,
    through_seq: Option<u64>,
    through_hash: Option<String>,
    cut_ts: Option<u64>,
    retention_days: Option<u64>,
    older_part_end: Option<Value>,
}

/// One `tenant_pruned` record.
struct TenantPrunedRec {
    tenant: String,
    ts: Option<u64>,
    through_tseq: Option<u64>,
    through_seq: Option<u64>,
    retention_days: Option<u64>,
    older_part: bool,
}

/// A tenant's first record in the file: `(tseq, seq, tprev_seq, tprev_ts)`, the last two as found
/// (absent on records written before the fields existed).
type TenantFirst = (u64, u64, Option<Value>, Option<Value>);

/// specs/12 §5.1 step 4 (and §5.2) for one tenant whose first record `r` has `tseq > 0`. `None`
/// when it holds; a note is pushed when it holds only on the gateway's check (§3.1).
fn tenant_start(t: &str, r: &TenantFirst, q: Option<&TenantPrunedRec>, older_part_end: Option<u64>, tenant_mode: bool, notes: &mut Vec<String>) -> Option<String> {
    let (j, seq, pseq, pts) = r;
    let q = match q {
        Some(q) => q,
        None => return Some(format!("tenant {t}: chain starts at tseq {j} and no tenant_pruned record states a deletion through {}", j - 1)),
    };
    if pseq.is_none() && pts.is_none() {
        let in_older = q.older_part && (tenant_mode || older_part_end.is_some_and(|b| *seq < b));
        if !in_older {
            return Some(format!("tenant {t}: its first record (tseq {j}) lacks tprev_seq/tprev_ts: completeness cannot be established"));
        }
        notes.push(format!("tenant {t}: its first record was written before tprev_seq/tprev_ts existed; that the records \
                            deleted before it were older than the period rests on the gateway's check (specs/12 §3.1)"));
        return None;
    }
    let (Some(pseq), Some(pts)) = (pseq.as_ref().and_then(|v| v.as_u64()), pts.as_ref().and_then(|v| v.as_u64())) else {
        return Some(format!("tenant {t}: its first record (tseq {j}) has malformed tprev_seq/tprev_ts"));
    };
    let (Some(qs), Some(qd), Some(qts)) = (q.through_seq, q.retention_days, q.ts) else {
        return Some(format!("tenant {t}: its tenant_pruned record is malformed"));
    };
    if pseq > qs {
        return Some(format!("tenant {t}: the record before tseq {j} sat at seq {pseq}, after the deletion's cut ({qs}): a record that should remain is missing"));
    }
    if qts.saturating_sub(pts) < qd.saturating_mul(86_400) || qts < pts {
        return Some(format!("tenant {t}: the record before tseq {j} was younger than the period of {qd} days when it was deleted"));
    }
    None
}

/// Replay a JSONL audit ledger: check each record's `seq`, that `prev` links the previous `hash`, that
/// `hash` == SHA-256(canonical(record without hash/sig)), and (when a pubkey is given) that `sig` verifies.
/// Returns the verified head, or the first break. This is exactly what an external auditor runs.
///
/// `allow_gaps = false` is the full-ledger mode: `seq` must be consecutive from 0 and every `prev` must
/// link the previous record. `allow_gaps = true` is the **slice** mode for a filtered export (e.g. one
/// tenant's records from `GET /admin/audit`): `seq` must be strictly increasing, and `prev` is checked
/// only between records whose seqs are adjacent (`n` and `n+1`) — a slice is not a contiguous chain, so
/// a link across a gap cannot be checked. Each record's own `hash` and `sig` are always checked, so a
/// forged or altered record is caught in either mode; what slice mode cannot detect is a record that
/// was silently omitted from the slice (compare against the full ledger's head for that).
#[cfg(any(test, feature = "test-util"))]
pub fn verify_ledger(path: &str, pubkey_hex: Option<&str>, allow_gaps: bool) -> LedgerReport {
    verify_ledger_tenant(path, pubkey_hex, allow_gaps, None)
}

/// `verify_ledger` with the **tenant chains** checked (OAA specs/01 §5.3). Every record that
/// names a tenant carries `tseq` and `tprev`; this replays each tenant's chain:
///
/// - full ledger (`allow_gaps = false`): every tenant's chain must start at `tseq` 0 and run
///   without a gap;
/// - slice (`allow_gaps = true`): `tprev` is checked between adjacent `tseq`s, a gap is accepted
///   (the slice may be filtered by more than the tenant);
/// - `tenant = Some(id)`: the file is meant to be **everything** the ledger holds for that tenant
///   from its first chained record on. Every record must be that tenant's, `tseq` must run without
///   a gap and every `tprev` must link. A record left out of the slice is caught here. Records
///   written before tenant chains existed carry no `tseq`; they are verified one by one as before,
///   and completeness is established from the first chained record (`tenant_range`).
pub fn verify_ledger_tenant(path: &str, pubkey_hex: Option<&str>, allow_gaps: bool, tenant: Option<&str>) -> LedgerReport {
    verify_ledger_with(path, pubkey_hex, allow_gaps, tenant, &[])
}

/// [`verify_ledger_tenant`], following **key rotations** (OAA specs/01 §7). `pubkey_hex` is the key
/// the verifier pinned, at whatever time; it need not be the first or the current one.
///
/// A `key_rotated` record is signed with the key in use until then and names the key that signs
/// everything after it. The rotation records are taken from the file itself and from
/// `extra_rotations` (for a slice that does not contain them: the gateway serves them at
/// `GET /v1/instance-keys`). Each record is then checked against the key in force at its `seq`.
///
/// What makes the other keys trustworthy from the pinned one: later keys are authorised by the
/// rotation records, each signed by the key before it, starting at the pinned key. Earlier keys
/// are covered by the hash chain: a record signed with the pinned key (or a later one) fixes
/// everything before it, so earlier records are accepted only where the file is contiguous up to
/// such a record, that is in a full ledger or in a tenant's complete slice.
pub fn verify_ledger_with(
    path: &str,
    pubkey_hex: Option<&str>,
    allow_gaps: bool,
    tenant: Option<&str>,
    extra_rotations: &[Value],
) -> LedgerReport {
    let contiguous = !allow_gaps || tenant.is_some();
    let allow_gaps = allow_gaps || tenant.is_some();
    // a ledger file, or a directory, read with its closed segments (specs/12, segments)
    let fail_read = |e: String| LedgerReport {
        ok: false, entries: 0, head_seq: None, head_hash: None, error: Some(e), tenant_range: None, keys: vec![],
        first_seq: None, pruned: None, notes: vec![], commitment: None, not_vouched: vec![],
    };
    let active = match crate::audit::segments::resolve(path) {
        Ok(a) => a,
        Err(e) => return fail_read(e),
    };
    let content = match crate::audit::segments::read_all(&active) {
        Ok(c) => c,
        Err(e) => return fail_read(format!("read {path}: {e}")),
    };
    // the keys file next to a ledger holds the rotations whose segment was deleted (specs/12 §6)
    // and the commitments file the `key_committed` records (specs/01 §7.4)
    let keys_file: Vec<Value> = if pubkey_hex.is_some() {
        [crate::audit::segments::keys_path(&active), crate::audit::segments::commitments_path(&active)].iter()
            .flat_map(|p| std::fs::read_to_string(p).unwrap_or_default()
                .lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()).collect::<Vec<_>>())
            .collect()
    } else {
        vec![]
    };
    let extra_rotations: Vec<Value> = extra_rotations.iter().cloned().chain(keys_file).collect();
    let extra_rotations = extra_rotations.as_slice();
    // specs/12 §5.1: a full ledger whose first record is not seq 0 starts after a deletion
    let first_in_file = content.lines().find(|l| !l.trim().is_empty())
        .and_then(|l| serde_json::from_str::<Value>(l).ok()).and_then(|v| v.get("seq").and_then(|s| s.as_u64()));
    let pruned_mode = !allow_gaps && first_in_file.is_some_and(|s| s > 0);
    // step 1 before the replay (as the reference verifier does): without a ledger_pruned record
    // through first-1, the file is not what a deletion left, whatever else it holds
    if pruned_mode {
        let s = first_in_file.unwrap_or(0);
        let stated = content.lines().filter(|l| l.contains(crate::audit::LEDGER_PRUNED))
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .any(|r| r.get("action").and_then(|a| a.as_str()) == Some(crate::audit::LEDGER_PRUNED)
                && r.get("through_seq").and_then(|t| t.as_u64()) == Some(s - 1));
        if !stated {
            return LedgerReport {
                ok: false, entries: 0, head_seq: None, head_hash: None, tenant_range: None, keys: vec![],
                error: Some(format!("the file starts at seq {s} and no ledger_pruned record states a deletion through {}: \
                                     more was removed than was recorded", s - 1)),
                first_seq: Some(s), pruned: None, notes: vec![], commitment: None, not_vouched: vec![],
            };
        }
    }
    let mut pruned_recs: Vec<PrunedRec> = Vec::new();
    let mut tenant_pruned: Vec<TenantPrunedRec> = Vec::new();
    let mut tenant_firsts: std::collections::BTreeMap<String, TenantFirst> = std::collections::BTreeMap::new();
    let mut fieldless: Vec<u64> = Vec::new();
    // prev_ts (OAA specs/01 §5.1 step 6): records without it, the first with it, the last ts seen
    let mut no_prev_ts: Vec<u64> = Vec::new();
    let mut first_prev_ts: Option<u64> = None;
    let mut first_has_prev_ts: Option<bool> = None;
    let mut last_ts: Option<u64> = None;
    // ledger_restored records (specs/01 §3.1): (seq, ts, restored_through_seq, lost_through_seq)
    let mut restores: Vec<(u64, Option<u64>, u64, Option<u64>)> = Vec::new();
    let mut first_rec: Option<(Option<String>, Option<u64>)> = None; // (prev, ts) of the first record
    // The key history, when a key was pinned: rotation records in the file and the ones given.
    let (keys, rotations, pinned_at): (Vec<String>, Vec<Rotation>, usize) = match pubkey_hex {
        None => (vec![], vec![], 0),
        Some(pk) => {
            let mut found: Vec<Rotation> = Vec::new();
            let in_file = content.lines().filter(|l| l.contains(KEY_ROTATED)).filter_map(|l| serde_json::from_str::<Value>(l).ok());
            for rec in in_file.chain(extra_rotations.iter().cloned()) {
                if rec.get("action").and_then(|v| v.as_str()) != Some(KEY_ROTATED) {
                    continue;
                }
                match rotation_of(&rec) {
                    Ok(r) => found.push(r),
                    Err(e) => return break_at(0, 0, &format!("key rotation: {e}")),
                }
            }
            match key_history(pk, &found) {
                Ok(h) => h,
                Err(e) => return break_at(0, 0, &format!("key rotation: {e}")),
            }
        }
    };
    // OAA 1.3 (specs/01 §7.4): what the rotation records and the records given with the file say
    // of commitments; the file's own records add to it as they are replayed
    let mut commits = Commitments::from_rotations(&rotations);
    if pubkey_hex.is_some() {
        if let Err(e) = commits.add_records(&keys, &rotations, extra_rotations).and_then(|_| commits.check(&rotations)) {
            return break_at(0, 0, &format!("key rotation: {e}"));
        }
    }
    let mut earlier_seen: Option<u64> = None; // first seq signed with a key older than the pinned one
    let mut anchored = false; // a record signed with the pinned key or a later one was seen
    // Per tenant: `(tseq, hash)` of its last chained record seen, and the first `tseq` seen.
    // (with its `seq` and `ts`, which the tenant's next record names as `tprev_seq` and `tprev_ts`)
    let mut chains: std::collections::HashMap<String, (u64, String, u64, Option<u64>)> = std::collections::HashMap::new();
    let mut first_tseq: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    // The last verified record `(seq, hash)`; `None` before the first one.
    let mut last: Option<(u64, String)> = None;
    let mut count: u64 = 0;
    for (lineno, line) in content.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        if has_duplicate_keys(line.as_bytes()) {
            return break_at(lineno, count, &format!("line {} repeats a key inside one object", lineno + 1));
        }
        let mut obj: serde_json::Map<String, Value> = match serde_json::from_str(line) {
            Ok(Value::Object(m)) => m,
            _ => return break_at(lineno, count, &format!("line {} is not a JSON object", lineno + 1)),
        };
        let hash = match obj.get("hash").and_then(|v| v.as_str()).map(String::from) {
            Some(h) => h,
            None => return break_at(lineno, count, "missing `hash`"),
        };
        let sig = obj.get("sig").and_then(|v| v.as_str()).map(String::from);
        let prev = obj.get("prev").and_then(|v| v.as_str()).map(String::from);
        let seq = match obj.get("seq").and_then(|v| v.as_u64()) {
            Some(s) => s,
            None => return break_at(lineno, count, &format!("line {} has no numeric `seq`", lineno + 1)),
        };
        // Sequence: consecutive (full ledger) or strictly increasing (slice).
        let expected_next = last.as_ref().map(|(s, _)| s + 1).unwrap_or(if pruned_mode { first_in_file.unwrap_or(0) } else { 0 });
        if !allow_gaps && seq != expected_next {
            return break_at(lineno, count, &format!("seq {seq} != expected {expected_next}"));
        }
        if allow_gaps {
            if let Some((prev_seq, _)) = &last {
                if seq <= *prev_seq {
                    return break_at(lineno, count, &format!("seq {seq} is not greater than the previous seq {prev_seq}"));
                }
            }
        }
        // Chain link: always in full mode; in slice mode only when this record directly follows the
        // previous one (adjacent seqs), or is the genesis record.
        let link_expected: Option<String> = match &last {
            Some((prev_seq, prev_hash)) if seq == prev_seq + 1 => Some(prev_hash.clone()),
            None if seq == 0 => Some(genesis_prev()),
            _ => None, // only reachable in slice mode (across a gap): nothing to link against
        };
        if let Some(want) = link_expected {
            if prev.as_deref() != Some(want.as_str()) {
                return break_at(lineno, count, &format!("prev does not chain at seq {seq}"));
            }
        }
        // Recompute the body the writer hashed: the record without `hash`/`sig`.
        obj.remove("hash");
        obj.remove("sig");
        let rec_tenant = obj.get("tenant").and_then(|v| v.as_str()).map(String::from);
        let rec_tseq = obj.get("tseq").and_then(|v| v.as_u64());
        let rec_tprev = obj.get("tprev").and_then(|v| v.as_str()).map(String::from);
        // `tprev_seq` / `tprev_ts`: the seq and ts of the tenant's previous record. Absent on
        // records written before the fields existed (accepted); present, they must be right.
        let rec_tprev_seq = obj.get("tprev_seq").cloned();
        let rec_tprev_ts = obj.get("tprev_ts").cloned();
        let rec_ts = obj.get("ts").and_then(|v| v.as_u64());
        let rec_prev_ts = obj.get("prev_ts").cloned();
        let rec_action = obj.get("action").and_then(|v| v.as_str()).map(String::from);
        let rec_restore = (obj.get("restored_through_seq").cloned(), obj.get("lost_through_seq").cloned(), obj.get("lost_through_hash").cloned());
        // what specs/12 needs of this record
        if first_rec.is_none() {
            first_rec = Some((prev.clone(), rec_ts));
        }
        let u = |k: &str| obj.get(k).and_then(|v| v.as_u64());
        match obj.get("action").and_then(|v| v.as_str()) {
            Some("ledger_pruned") => pruned_recs.push(PrunedRec {
                seq, ts: rec_ts, through_seq: u("through_seq"),
                through_hash: obj.get("through_hash").and_then(|v| v.as_str()).map(String::from),
                cut_ts: u("cut_ts"), retention_days: u("retention_days"), older_part_end: obj.get("older_part_end").cloned(),
            }),
            Some("tenant_pruned") => {
                if let Some(t) = obj.get("tenant").and_then(|v| v.as_str()) {
                    tenant_pruned.push(TenantPrunedRec {
                        tenant: t.to_string(), ts: rec_ts, through_tseq: u("through_tseq"), through_seq: u("through_seq"),
                        retention_days: u("retention_days"), older_part: obj.get("older_part") == Some(&Value::Bool(true)),
                    });
                }
            }
            _ => {}
        }
        if obj.get("tseq").is_some() && rec_tprev_seq.is_none() && rec_tprev_ts.is_none() {
            fieldless.push(seq);
        }
        let key_field = |k: &str| obj.get(k).filter(|v| !v.is_null()).map(|v| v.as_str().map(|s| s.to_ascii_lowercase()).unwrap_or_default());
        let (rec_pubkey, rec_next) = (key_field("pubkey"), key_field("next_pubkey_sha256"));
        let body = canonical(&Value::Object(obj));
        if hash_body(&body) != hash {
            return break_at(lineno, count, &format!("hash mismatch at seq {seq} (tampered)"));
        }
        if pubkey_hex.is_some() {
            // The key in force at this seq: one step further for every rotation before it.
            let epoch = rotations.iter().filter(|r| r.seq < seq).count();
            match &sig {
                Some(s) if verify_sig(&keys[epoch], hash.as_bytes(), s) => {}
                _ if rotations.is_empty() && allow_gaps => {
                    return break_at(lineno, count, &format!(
                        "signature invalid/absent at seq {seq} (if the gateway rotated its key, give its rotation records: --rotations)"))
                }
                _ => return break_at(lineno, count, &format!("signature invalid/absent at seq {seq}")),
            }
            if epoch < pinned_at {
                if !contiguous {
                    return break_at(lineno, count, &format!(
                        "seq {seq} was signed before the pinned key came into use: verify the full ledger, or pin the earlier key"));
                }
                earlier_seen.get_or_insert(seq);
            } else {
                anchored = true;
            }
        }
        // Time (OAA specs/01 §5.1 step 6): from the first record that carries prev_ts on, each names
        // the ts of the one before it, and its own ts is not earlier. A ts set back fails here, at a
        // record that remains, also after the records before it were deleted (round-9 audit B1).
        first_has_prev_ts.get_or_insert(rec_prev_ts.is_some());
        match &rec_prev_ts {
            Some(pv) => {
                let pts = match pv {
                    Value::Null if seq == 0 => None,
                    Value::Null => return break_at(lineno, count, &format!("seq {seq}: prev_ts is null")),
                    v if seq == 0 => { let _ = v; return break_at(lineno, count, "seq 0: prev_ts is not null") }
                    v => match v.as_u64() {
                        Some(x) => Some(x),
                        None => return break_at(lineno, count, &format!("seq {seq}: `prev_ts` is not a number")),
                    },
                };
                let Some(ts) = rec_ts else {
                    return break_at(lineno, count, &format!("seq {seq}: a record with prev_ts has no numeric `ts`"));
                };
                if pts.is_some_and(|p| p > ts) {
                    return break_at(lineno, count, &format!("ts steps back at seq {seq}: the record before it was written at {}, this one says {ts}", pts.unwrap_or(0)));
                }
                if let Some((ls, _)) = &last {
                    if seq == ls + 1 && pts != last_ts {
                        return break_at(lineno, count, &format!("seq {seq}: prev_ts does not name the ts of seq {}", seq - 1));
                    }
                }
                first_prev_ts.get_or_insert(seq);
            }
            None => {
                if first_prev_ts.is_some() {
                    return break_at(lineno, count, &format!("seq {seq} lacks prev_ts after records that carry it"));
                }
                no_prev_ts.push(seq);
            }
        }
        if matches!(rec_action.as_deref(), Some("ledger_pruned") | Some("ledger_restored") | Some(KEY_COMMITTED)) && rec_tenant_is_some(&rec_tenant) {
            return break_at(lineno, count, &format!("seq {seq}: a {} record names a tenant", rec_action.as_deref().unwrap_or("")));
        }
        if pubkey_hex.is_some() {
            // specs/01 §7.4: one commitment per key (the first one stands); a deletion carries the
            // commitment in force past the record that made it; a committed key rotates only to
            // the key it committed to
            let key = keys[rotations.iter().filter(|r| r.seq < seq).count()].clone();
            let step = match rec_action.as_deref() {
                Some(KEY_COMMITTED) => {
                    if rec_pubkey.as_deref() != Some(key.as_str()) {
                        Err(format!("seq {seq}: the key_committed record does not name the key that signs it"))
                    } else {
                        match rec_next.as_deref().filter(|h| is_key_hex(h)) {
                            Some(h) => commits.committed_at(&key, h, seq),
                            None => Err(format!("seq {seq}: the key_committed record's next_pubkey_sha256 is not a hash")),
                        }
                    }
                }
                Some("ledger_pruned") => match rec_next.as_deref() {
                    None => Ok(()),
                    Some(h) if is_key_hex(h) => commits.carried_at(&key, h, seq),
                    Some(_) => Err(format!("seq {seq}: the ledger_pruned record's next_pubkey_sha256 is not a hash")),
                },
                Some(KEY_ROTATED) => match (commits.of.get(&key), rotations.iter().find(|r| r.seq == seq)) {
                    (Some(c), Some(r)) => commit::fulfils(r, c),
                    _ => Ok(()),
                },
                _ => Ok(()),
            };
            if let Err(e) = step {
                return break_at(lineno, count, &e);
            }
        }
        if rec_action.as_deref() == Some(crate::audit::LEDGER_RESTORED) {
            let rt = rec_restore.0.as_ref().and_then(|v| v.as_u64());
            if rt != seq.checked_sub(1) || rt.is_none() {
                return break_at(lineno, count, &format!("seq {seq}: the ledger_restored record does not name the record before it as restored_through_seq"));
            }
            let lt = match &rec_restore.1 {
                None | Some(Value::Null) => None,
                Some(v) => match v.as_u64() {
                    Some(x) if x >= rt.unwrap_or(0) => Some(x),
                    _ => return break_at(lineno, count, &format!("seq {seq}: the ledger_restored record's lost_through_seq is before the restored part")),
                },
            };
            if let Some(h) = &rec_restore.2 {
                if !h.is_null() && h.as_str().map(|s| s.len() != 64).unwrap_or(true) {
                    return break_at(lineno, count, &format!("seq {seq}: the ledger_restored record's lost_through_hash is not a hash"));
                }
            }
            restores.push((seq, rec_ts, rt.unwrap_or(0), lt));
        }
        // The tenant's own chain.
        if let Some(want) = tenant {
            if rec_tenant.as_deref() != Some(want) {
                return break_at(lineno, count, &format!("seq {seq} is not a record of tenant {want}"));
            }
        }
        if let Some(t) = rec_tenant {
            let tseq = rec_tseq;
            let tprev = rec_tprev.as_deref();
            // what the record says about its predecessor, checked on its own first
            if let Some(n) = tseq {
                for (name, v) in [("tprev_seq", &rec_tprev_seq), ("tprev_ts", &rec_tprev_ts)] {
                    match v {
                        None => {} // an older record
                        Some(Value::Null) if n == 0 => {}
                        Some(Value::Null) => return break_at(lineno, count, &format!("{name} is null at tseq {n} of tenant {t} (seq {seq})")),
                        Some(_) if n == 0 => return break_at(lineno, count, &format!("{name} of tenant {t}'s first record is not null (seq {seq})")),
                        Some(x) if x.as_u64().is_none() => return break_at(lineno, count, &format!("{name} is not a number at tseq {n} of tenant {t} (seq {seq})")),
                        Some(_) => {}
                    }
                }
                if rec_tprev_seq.as_ref().and_then(|v| v.as_u64()).is_some_and(|p| p >= seq) {
                    return break_at(lineno, count, &format!("tprev_seq is not before seq {seq} (tenant {t})"));
                }
                if let (Some(p), Some(ts)) = (rec_tprev_ts.as_ref().and_then(|v| v.as_u64()), rec_ts) {
                    if p > ts {
                        return break_at(lineno, count, &format!("seq {seq}: tprev_ts is later than the record's own ts (tenant {t})"));
                    }
                }
            }
            match (tseq, chains.get(&t)) {
                (Some(n), Some((last_n, last_hash, last_seq, last_ts))) => {
                    if n == last_n + 1 {
                        if tprev != Some(last_hash.as_str()) {
                            return break_at(lineno, count, &format!("tprev does not chain at tseq {n} of tenant {t} (seq {seq})"));
                        }
                        // the previous record of the tenant is in the file: what this one says
                        // about it must be true
                        if rec_tprev_seq.as_ref().is_some_and(|v| v.as_u64() != Some(*last_seq)) {
                            return break_at(lineno, count, &format!("tprev_seq does not name seq {last_seq} at tseq {n} of tenant {t} (seq {seq})"));
                        }
                        if rec_tprev_ts.as_ref().is_some_and(|v| v.as_u64() != *last_ts) {
                            return break_at(lineno, count, &format!("tprev_ts does not name the ts of seq {last_seq} at tseq {n} of tenant {t} (seq {seq})"));
                        }
                    } else if n <= *last_n {
                        return break_at(lineno, count, &format!("tseq {n} of tenant {t} is not greater than the previous tseq {last_n}"));
                    } else if !allow_gaps || tenant.is_some() {
                        return break_at(lineno, count, &format!("tenant {t}: tseq {} to {} missing before seq {seq} (a record was left out)", last_n + 1, n - 1));
                    }
                }
                (Some(n), None) => {
                    if n == 0 {
                        if tprev != Some(genesis_prev().as_str()) {
                            return break_at(lineno, count, &format!("tprev of tenant {t}'s first record is not the genesis value (seq {seq})"));
                        }
                    } else if !allow_gaps && !pruned_mode {
                        return break_at(lineno, count, &format!("tenant {t}: chain starts at tseq {n}, the records before it are missing (seq {seq})"));
                    }
                    first_tseq.insert(t.clone(), n);
                    tenant_firsts.insert(t.clone(), (n, seq, rec_tprev_seq.clone(), rec_tprev_ts.clone()));
                }
                (None, Some(_)) => {
                    return break_at(lineno, count, &format!("seq {seq}: a record of tenant {t} without tseq after its chain began"));
                }
                (None, None) => {} // written before tenant chains existed
            }
            if let Some(n) = tseq {
                chains.insert(t, (n, hash.clone(), seq, rec_ts));
            }
        }
        last = Some((seq, hash));
        last_ts = rec_ts;
        count += 1;
    }
    let (head_seq, head_hash) = match last {
        Some((s, h)) => (Some(s), Some(h)),
        None => (None, None),
    };
    if earlier_seen.is_some() && !anchored {
        return LedgerReport {
            ok: false, entries: count, head_seq, head_hash: None, tenant_range: None, keys,
            error: Some("no record in this file is signed with the pinned key or a later one: nothing ties the earlier records to it".to_string()),
            first_seq: first_in_file, pruned: None, notes: vec![], commitment: None, not_vouched: vec![],
        };
    }
    // commitments learned in the file bind rotations given with it too
    if let Err(e) = commits.check(&rotations) {
        return LedgerReport {
            ok: false, entries: count, head_seq, head_hash: None, tenant_range: None, keys,
            error: Some(format!("key rotation: {e}")), first_seq: first_in_file, pruned: None, notes: vec![], commitment: None, not_vouched: vec![],
        };
    }
    // OAA specs/12 §5.1: a full ledger that starts after a deletion
    let mut notes: Vec<String> = Vec::new();
    // specs/01 §7.5: what a reported compromise leaves not vouched for
    let mut not_vouched: Vec<(u64, u64, u64)> = Vec::new();
    let (honoured, report_notes) = commits.compromise_reports(&rotations);
    notes.extend(report_notes);
    for r in &honoured {
        let v = r.vouched.unwrap_or(-1);
        let open = v + 1 < r.seq as i64;
        if open {
            not_vouched.push(((v + 1) as u64, r.seq - 1, r.seq));
        }
        notes.push(format!("the key in use until seq {} was reported compromised: the operator vouches for the records through seq {v}{}",
                           r.seq, if open { format!("; seq {} to {} are not vouched for", v + 1, r.seq - 1) } else { String::new() }));
    }
    if !commits.of.is_empty() && keys.last().is_some_and(|k| !commits.of.contains_key(k)) {
        notes.push("the key in use at the head is under no commitment to its successor (specs/01 §7.4)".to_string());
    }
    let commitment = keys.last().and_then(|k| commits.of.get(k).cloned());
    let mut pruned: Option<(u64, u64)> = None;
    for (rs, rts, rt, lt) in &restores {
        let lost = match lt {
            Some(l) => format!("seq {} to {l}", rt + 1),
            None => "an unknown number of records".to_string(),
        };
        notes.push(format!("the ledger was restored from a backup (seq {rs}, ts {}): {lost} written before the restore were lost; \
                            receipts that pinned them are judged by specs/01 §5.4", rts.map(|t| t.to_string()).unwrap_or_else(|| "?".into())));
    }
    if !allow_gaps && first_in_file == Some(0) {
        // nothing was deleted yet: every ledger_pruned record states a deletion not yet carried out
        for r in &pruned_recs {
            notes.push(format!("the ledger_pruned record at seq {} states a deletion through seq {} that was not yet carried out \
                                (the gateway completes it at its next start)", r.seq, r.through_seq.unwrap_or(0)));
        }
    }
    if pruned_mode {
        let s = first_in_file.unwrap_or(0);
        let fail = |e: String| LedgerReport {
            ok: false, entries: count, head_seq, head_hash: None, tenant_range: None, keys: vec![], error: Some(e),
            first_seq: Some(s), pruned: None, notes: vec![], commitment: None, not_vouched: vec![],
        };
        // step 1: the deletion the file starts after
        if pruned_recs.iter().any(|r| r.through_seq.is_none()) {
            return fail("a ledger_pruned record has no through_seq".to_string());
        }
        // a deletion recorded but not yet carried out (the gateway stopped in between, §4)
        for r in pruned_recs.iter().filter(|r| r.through_seq.unwrap_or(0) >= s) {
            notes.push(format!("the ledger_pruned record at seq {} states a deletion through seq {} that was not yet carried out \
                                (the gateway completes it at its next start)", r.seq, r.through_seq.unwrap_or(0)));
        }
        let p = match pruned_recs.iter().rev().find(|r| r.through_seq == Some(s - 1)) {
            Some(p) => p,
            None => return fail(format!("the file starts at seq {s} and no ledger_pruned record states a deletion through {}: more was removed than was recorded", s - 1)),
        };
        // steps 2 and 3
        let (first_prev, first_ts) = first_rec.clone().unwrap_or((None, None));
        if first_prev.is_none() || first_prev != p.through_hash || first_ts.is_none() || first_ts != p.cut_ts {
            return fail("the first record is not the record the deletion names as its cut".to_string());
        }
        match (p.retention_days, p.ts, p.cut_ts) {
            (Some(d), Some(pts), Some(cts)) if pts >= cts && pts - cts >= d.saturating_mul(86_400) => pruned = Some((pts, d)),
            _ => return fail("the record at the cut was younger than the period when the deletion was recorded".to_string()),
        }
        // step 6: the older part (specs/12 §3.1)
        let ends: Vec<&Value> = pruned_recs.iter().filter_map(|r| r.older_part_end.as_ref()).collect();
        let mut b: Option<u64> = None;
        if !ends.is_empty() {
            let firsts = ends[0];
            if ends.iter().any(|e| *e != firsts) || firsts.as_u64().is_none() {
                return fail("the ledger_pruned records name different ends of the older part".to_string());
            }
            let end = firsts.as_u64().unwrap();
            let mut spent = false;
            for r in &pruned_recs {
                let named = r.older_part_end.is_some();
                if named && (spent || end >= r.seq) {
                    return fail(format!("ledger_pruned at seq {} names an older part after it was spent, or one that ends after the record itself", r.seq));
                }
                if !named && r.through_seq.unwrap_or(0) < end {
                    return fail(format!("ledger_pruned at seq {} removed records of the older part and does not say so", r.seq));
                }
                spent = spent || !named;
            }
            if let Some(x) = fieldless.iter().find(|x| **x >= end) {
                return fail(format!("seq {x} lies after the older part and lacks tprev_seq/tprev_ts"));
            }
            if let Some(x) = no_prev_ts.iter().find(|x| **x >= end) {
                return fail(format!("seq {x} lies after the older part and lacks prev_ts"));
            }
            // the older part still in the file shows where it ends: the first record with prev_ts
            if first_has_prev_ts == Some(false) && first_prev_ts.is_some_and(|f| f != end) {
                return fail(format!("the ledger_pruned records name seq {end} as the end of the older part, but the first record \
                                     with prev_ts is seq {}", first_prev_ts.unwrap_or(0)));
            }
            b = Some(end);
        }
        // step 4: every tenant's first record
        for (t, r) in &tenant_firsts {
            if r.0 == 0 {
                continue; // genesis tprev was checked above
            }
            let q = tenant_pruned.iter().find(|q| q.tenant == *t && q.through_tseq == Some(r.0 - 1));
            if let Some(q) = q {
                if q.through_seq.is_some_and(|qs| qs > p.through_seq.unwrap_or(0)) {
                    return fail(format!("tenant {t}: its tenant_pruned record reaches past the ledger's deletion"));
                }
            }
            if let Some(e) = tenant_start(t, r, q, b, false, &mut notes) {
                return fail(e);
            }
        }
    }
    // specs/12 §5.2: a tenant's slice that starts after a deletion of that tenant's records
    if let Some(t) = tenant {
        if let Some(r) = tenant_firsts.get(t).filter(|r| r.0 > 0) {
            if let Some(q) = tenant_pruned.iter().find(|q| q.tenant == t && q.through_tseq == Some(r.0 - 1)) {
                if let Some(e) = tenant_start(t, r, Some(q), None, true, &mut notes) {
                    return LedgerReport {
                        ok: false, entries: count, head_seq, head_hash: None, tenant_range: None, keys: vec![], error: Some(e),
                        first_seq: first_in_file, pruned: None, notes: vec![], commitment: None, not_vouched: vec![],
                    };
                }
                if let (Some(ts), Some(d)) = (q.ts, q.retention_days) {
                    pruned = Some((ts, d));
                }
            }
        }
    }
    let tenant_range = match tenant {
        Some(t) => match (first_tseq.get(t), chains.get(t)) {
            (Some(first), Some((last_n, _, _, _))) => Some((*first, *last_n)),
            _ => {
                return LedgerReport {
                    ok: false, entries: count, head_seq, head_hash: None, tenant_range: None, keys,
                    error: Some(format!("no record in this file is on tenant {t}'s chain (no tseq): completeness cannot be established")),
                    first_seq: first_in_file, pruned: None, notes: vec![], commitment: None, not_vouched: vec![],
                }
            }
        },
        None => None,
    };
    LedgerReport { ok: true, entries: count, head_seq, head_hash, error: None, tenant_range, keys, first_seq: first_in_file, pruned, notes, commitment, not_vouched }
}

fn rec_tenant_is_some(t: &Option<String>) -> bool {
    t.is_some()
}

fn break_at(_lineno: usize, count: u64, msg: &str) -> LedgerReport {
    LedgerReport {
        ok: false, entries: count, head_seq: count.checked_sub(1), head_hash: None, error: Some(msg.to_string()), tenant_range: None, keys: vec![],
        first_seq: None, pruned: None, notes: vec![], commitment: None, not_vouched: vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A hash from another party is recognised in the RFC 8785 form and, during the transition,
    /// in the earlier form; the two differ only where the forms do (here: `1.0`).
    #[test]
    fn hash_form_names_the_canonical_form() {
        let v: Value = serde_json::from_str(r#"{"temperature":1.0,"messages":[{"role":"user","content":"hi"}]}"#).unwrap();
        assert_eq!(canonical(&v), r#"{"messages":[{"content":"hi","role":"user"}],"temperature":1}"#);
        assert_eq!(canonical_legacy(&v), r#"{"messages":[{"content":"hi","role":"user"}],"temperature":1.0}"#);
        assert_eq!(hash_form(&v, &hash_body(&canonical(&v))), Some("jcs"));
        assert_eq!(hash_form(&v, &hash_body(&canonical_legacy(&v)).to_uppercase()), Some("legacy"));
        assert_eq!(hash_form(&v, &hash_body("{}")), None);
        // Where both forms give the same bytes the hash is simply the RFC 8785 one.
        let plain = json!({"a": 1, "b": "x"});
        assert_eq!(hash_form(&plain, &hash_body(&canonical_legacy(&plain))), Some("jcs"));
    }

    #[test]
    fn sign_verify_round_trip() {
        let k = InstanceKey::load_or_generate("").unwrap();
        let sig = k.sign_hex(b"hello");
        assert!(verify_sig(&k.public_hex(), b"hello", &sig));
        assert!(!verify_sig(&k.public_hex(), b"tampered", &sig));
    }

    /// Build a tiny 2-record ledger in memory the way `AuditLog` does, then verify + tamper.
    fn write_ledger(path: &str, key: &InstanceKey) {
        let mut prev = genesis_prev();
        let mut lines = String::new();
        for (seq, action) in [(0u64, "a"), (1, "b")] {
            let mut rec = serde_json::Map::new();
            rec.insert("ts".into(), json!(1700000000u64 + seq));
            rec.insert("seq".into(), json!(seq));
            rec.insert("action".into(), json!(action));
            rec.insert("prev".into(), json!(prev));
            let body = canonical(&Value::Object(rec.clone()));
            let hash = hash_body(&body);
            rec.insert("hash".into(), json!(hash));
            rec.insert("sig".into(), json!(key.sign_hex(hash.as_bytes())));
            lines.push_str(&Value::Object(rec).to_string());
            lines.push('\n');
            prev = hash;
        }
        std::fs::write(path, lines).unwrap();
    }

    #[test]
    fn ledger_verifies_and_detects_tamper() {
        let key = InstanceKey::load_or_generate("").unwrap();
        let dir = std::env::temp_dir();
        let path = dir.join(format!("malgra_ledger_test_{}.jsonl", std::process::id()));
        let p = path.to_str().unwrap();
        write_ledger(p, &key);

        let r = verify_ledger(p, Some(&key.public_hex()), false);
        assert!(r.ok, "expected valid ledger: {:?}", r.error);
        assert_eq!(r.entries, 2);
        assert_eq!(r.head_seq, Some(1));

        // Tamper: flip the action of the first record → hash mismatch.
        let content = std::fs::read_to_string(p).unwrap();
        std::fs::write(p, content.replacen("\"a\"", "\"X\"", 1)).unwrap();
        let bad = verify_ledger(p, Some(&key.public_hex()), false);
        assert!(!bad.ok);
        assert!(bad.error.as_deref().unwrap().contains("hash mismatch"));
        // Slice mode still catches a tampered record (hash + sig are always checked).
        assert!(!verify_ledger(p, Some(&key.public_hex()), true).ok);

        // Wrong pubkey → signature check fails even on an untampered chain.
        write_ledger(p, &key);
        let other = InstanceKey::load_or_generate("").unwrap();
        assert!(!verify_ledger(p, Some(&other.public_hex()), false).ok);
        let _ = std::fs::remove_file(p);
    }

    /// A tenant-filtered slice of a real `AuditLog` ledger (gaps where other tenants' records were)
    /// verifies in slice mode and is rejected in full mode; reordering or tampering fails both.
    #[test]
    fn filtered_slice_verifies_only_with_gaps_allowed() {
        use crate::audit::{AuditConfig, AuditLog, Entry};
        let key = std::sync::Arc::new(InstanceKey::load_or_generate("").unwrap());
        let dir = std::env::temp_dir();
        let full = dir.join(format!("malgra_slice_full_{}.jsonl", std::process::id()));
        let slice = dir.join(format!("malgra_slice_part_{}.jsonl", std::process::id()));
        let (fp, sp) = (full.to_str().unwrap().to_string(), slice.to_str().unwrap().to_string());
        let _ = std::fs::remove_file(&fp);
        let log = AuditLog::from_config(&AuditConfig { enabled: true, file: fp.clone(), stdout: false, ..Default::default() }, Some(key.clone())).unwrap();
        // seq 0..=5: tenant A at 0, 1, 3, 5 (1→3 and 3→5 are gaps; 0→1 is adjacent).
        for (i, tenant) in ["A", "A", "B", "A", "B", "A"].iter().enumerate() {
            log.record(Entry::new("pii_tokenized", "ok").tenant(tenant).detail(&format!("n={i}")));
        }
        let all = std::fs::read_to_string(&fp).unwrap();
        let a_lines: Vec<&str> = all.lines().filter(|l| l.contains("\"tenant\":\"A\"")).collect();
        assert_eq!(a_lines.len(), 4);
        std::fs::write(&sp, format!("{}\n", a_lines.join("\n"))).unwrap();

        let pk = key.public_hex();
        let full_ok = verify_ledger(&fp, Some(&pk), false);
        assert!(full_ok.ok, "full ledger: {:?}", full_ok.error);
        let ok = verify_ledger(&sp, Some(&pk), true);
        assert!(ok.ok, "slice with gaps allowed: {:?}", ok.error);
        assert_eq!(ok.entries, 4);
        assert_eq!(ok.head_seq, Some(5));
        let strict = verify_ledger(&sp, Some(&pk), false);
        assert!(!strict.ok, "a slice is not a contiguous chain");
        assert!(strict.error.as_deref().unwrap().contains("seq 3 != expected 2"));

        // A slice that does not start at genesis is fine in slice mode (seq 1 onward).
        std::fs::write(&sp, format!("{}\n", a_lines[1..].join("\n"))).unwrap();
        assert!(verify_ledger(&sp, Some(&pk), true).ok);
        assert!(!verify_ledger(&sp, Some(&pk), false).ok);

        // Reordered slice → not strictly increasing.
        std::fs::write(&sp, format!("{}\n{}\n", a_lines[1], a_lines[0])).unwrap();
        let re = verify_ledger(&sp, Some(&pk), true);
        assert!(!re.ok);
        assert!(re.error.as_deref().unwrap().contains("not greater"));

        // Adjacent records inside a slice must still chain: a properly re-signed seq 1 whose `prev`
        // does not link seq 0 (a forgery by someone holding the key) is caught by the link check.
        let forged = {
            let mut rec = serde_json::Map::new();
            rec.insert("seq".into(), json!(1u64));
            rec.insert("action".into(), json!("pii_tokenized"));
            rec.insert("tenant".into(), json!("A"));
            rec.insert("prev".into(), json!("f".repeat(64)));
            let h = hash_body(&canonical(&Value::Object(rec.clone())));
            rec.insert("hash".into(), json!(h));
            rec.insert("sig".into(), json!(key.sign_hex(h.as_bytes())));
            Value::Object(rec).to_string()
        };
        std::fs::write(&sp, format!("{}\n{}\n", a_lines[0], forged)).unwrap();
        let br = verify_ledger(&sp, Some(&pk), true);
        assert!(!br.ok);
        assert!(br.error.as_deref().unwrap().contains("prev does not chain at seq 1"));
        // Across a gap the link is deliberately not checked: genuine seq 0 followed by genuine seq 3.
        std::fs::write(&sp, format!("{}\n{}\n", a_lines[0], a_lines[2])).unwrap();
        assert!(verify_ledger(&sp, Some(&pk), true).ok);
        // Tampered record in a slice → hash mismatch even with gaps allowed.
        std::fs::write(&sp, format!("{}\n", a_lines[3].replacen("n=5", "n=9", 1))).unwrap();
        assert!(!verify_ledger(&sp, Some(&pk), true).ok);
        let _ = std::fs::remove_file(&fp);
        let _ = std::fs::remove_file(&sp);
    }

    /// Tenant chains (OAA specs/01 §5.3): every record that names a tenant carries `tseq` and
    /// `tprev`; a tenant's slice is complete exactly when that chain runs without a gap. The
    /// chains continue across a restart.
    #[test]
    fn tenant_chains_make_an_omitted_record_visible() {
        use crate::audit::{AuditConfig, AuditLog, Entry};
        let key = std::sync::Arc::new(InstanceKey::load_or_generate("").unwrap());
        let dir = std::env::temp_dir();
        let full = dir.join(format!("malgra_tchain_full_{}.jsonl", std::process::id()));
        let part = dir.join(format!("malgra_tchain_part_{}.jsonl", std::process::id()));
        let (fp, sp) = (full.to_str().unwrap().to_string(), part.to_str().unwrap().to_string());
        let _ = std::fs::remove_file(&fp);
        let cfg = AuditConfig { enabled: true, file: fp.clone(), stdout: false, ..Default::default() };
        let pk = key.public_hex();
        let write = |log: &AuditLog, tenants: &[Option<&str>]| {
            for t in tenants {
                let e = Entry::new("pii_tokenized", "ok");
                log.record(match t {
                    Some(t) => e.tenant(t),
                    None => e,
                });
            }
        };
        {
            let log = AuditLog::from_config(&cfg, Some(key.clone())).unwrap();
            assert_eq!(log.tenant_head("A"), None);
            write(&log, &[Some("A"), None, Some("B"), Some("A")]);
            assert_eq!(log.tenant_head("A").unwrap().0, 1);
        }
        // a restart: the heads come back from the file
        let log = AuditLog::from_config(&cfg, Some(key.clone())).unwrap();
        assert_eq!(log.head().0, 4);
        assert_eq!(log.tenant_head("A").unwrap().0, 1);
        assert_eq!(log.tenant_head("B").unwrap().0, 0);
        write(&log, &[Some("A"), Some("B"), None, Some("A")]);

        let all = std::fs::read_to_string(&fp).unwrap();
        let recs: Vec<Value> = all.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        let of = |t: &str| -> Vec<&Value> { recs.iter().filter(|r| r["tenant"] == t).collect() };
        let a = of("A");
        assert_eq!(a.iter().map(|r| r["tseq"].as_u64().unwrap()).collect::<Vec<_>>(), vec![0, 1, 2, 3]);
        assert_eq!(a[0]["tprev"], json!(genesis_prev()));
        for w in a.windows(2) {
            assert_eq!(w[1]["tprev"], w[0]["hash"], "each record links the tenant's previous one");
        }
        assert_eq!(log.tenant_head("A"), Some((3, a[3]["hash"].as_str().unwrap().to_string())));
        assert!(recs.iter().filter(|r| r["tenant"].is_null()).all(|r| r.get("tseq").is_none() && r.get("tprev").is_none()));

        // The full ledger verifies, tenant chains included.
        let r = verify_ledger(&fp, Some(&pk), false);
        assert!(r.ok, "{:?}", r.error);

        // Tenant A's slice is complete ...
        let a_lines: Vec<&str> = all.lines().filter(|l| l.contains("\"tenant\":\"A\"")).collect();
        std::fs::write(&sp, format!("{}\n", a_lines.join("\n"))).unwrap();
        let r = verify_ledger_tenant(&sp, Some(&pk), true, Some("A"));
        assert!(r.ok, "{:?}", r.error);
        assert_eq!(r.tenant_range, Some((0, 3)));
        // ... and with one record left out it is not, although every record that is there is
        // genuine and the plain slice check passes.
        std::fs::write(&sp, format!("{}\n{}\n{}\n", a_lines[0], a_lines[1], a_lines[3])).unwrap();
        assert!(verify_ledger(&sp, Some(&pk), true).ok);
        let r = verify_ledger_tenant(&sp, Some(&pk), true, Some("A"));
        assert!(!r.ok);
        assert!(r.error.as_deref().unwrap().contains("tseq 2 to 2 missing"), "{:?}", r.error);
        // A slice cut at the end verifies as far as it goes: its range says where it stops, and a
        // receipt's tenant_seq says where it should.
        std::fs::write(&sp, format!("{}\n{}\n", a_lines[0], a_lines[1])).unwrap();
        assert_eq!(verify_ledger_tenant(&sp, Some(&pk), true, Some("A")).tenant_range, Some((0, 1)));
        // An export that starts later (since_seq) is complete from its first record on.
        std::fs::write(&sp, format!("{}\n{}\n", a_lines[2], a_lines[3])).unwrap();
        assert_eq!(verify_ledger_tenant(&sp, Some(&pk), true, Some("A")).tenant_range, Some((2, 3)));
        // Another tenant's record does not belong in the slice.
        let b_line = all.lines().find(|l| l.contains("\"tenant\":\"B\"")).unwrap();
        std::fs::write(&sp, format!("{}\n{}\n", a_lines[0], b_line)).unwrap();
        let r = verify_ledger_tenant(&sp, Some(&pk), true, Some("A"));
        assert!(r.error.as_deref().unwrap().contains("not a record of tenant A"), "{:?}", r.error);

        // A full ledger with a tenant record removed breaks twice over; one that is re-sequenced
        // by someone holding the key still breaks the tenant's chain.
        let forged = {
            let mut prev = genesis_prev();
            let mut out = String::new();
            for (seq, rec) in recs.iter().filter(|r| !(r["tenant"] == "A" && r["tseq"] == 1)).enumerate() {
                let mut m = rec.as_object().unwrap().clone();
                m.remove("hash");
                m.remove("sig");
                m.insert("seq".into(), json!(seq as u64));
                m.insert("prev".into(), json!(prev));
                let h = hash_body(&canonical(&Value::Object(m.clone())));
                m.insert("hash".into(), json!(h));
                m.insert("sig".into(), json!(key.sign_hex(h.as_bytes())));
                out.push_str(&Value::Object(m).to_string());
                out.push('\n');
                prev = h;
            }
            out
        };
        std::fs::write(&sp, forged).unwrap();
        let r = verify_ledger(&sp, Some(&pk), false);
        assert!(!r.ok, "a re-signed ledger without one tenant record must not verify");
        assert!(r.error.as_deref().unwrap().contains("tenant A"), "{:?}", r.error);

        // Records from before tenant chains existed carry no tseq: they verify as before, and the
        // chain is established from the first record that has one.
        let old_style = |seq: u64, prev: &str| {
            let mut m = serde_json::Map::new();
            m.insert("seq".into(), json!(seq));
            m.insert("action".into(), json!("pii_tokenized"));
            m.insert("tenant".into(), json!("A"));
            m.insert("prev".into(), json!(prev));
            let h = hash_body(&canonical(&Value::Object(m.clone())));
            m.insert("hash".into(), json!(h.clone()));
            m.insert("sig".into(), json!(key.sign_hex(h.as_bytes())));
            (Value::Object(m).to_string(), h)
        };
        let (l0, h0) = old_style(0, &genesis_prev());
        let (l1, _) = old_style(1, &h0);
        std::fs::write(&sp, format!("{l0}\n{l1}\n")).unwrap();
        assert!(verify_ledger(&sp, Some(&pk), false).ok);
        let r = verify_ledger_tenant(&sp, Some(&pk), true, Some("A"));
        assert!(!r.ok, "without tseq, completeness cannot be established");
        assert!(r.error.as_deref().unwrap().contains("completeness cannot be established"), "{:?}", r.error);
        let _ = std::fs::remove_file(&fp);
        let _ = std::fs::remove_file(&sp);
    }

    /// Key rotation (OAA specs/01 §7): the ledger carries its own key history. Whichever of the
    /// keys a verifier pinned, the whole ledger verifies from it; a key that is not in the history,
    /// a forged rotation and a slice that cannot be tied to the pinned key do not.
    /// OAA specs/01 §7: the next key exists before the rotation, so it can be published and given to
    /// whoever pins the gateway first. A rotation uses it; without one it is refused unless forced.
    #[test]
    fn a_rotation_uses_the_key_prepared_for_it() {
        use crate::audit::{self, AuditConfig, AuditLog, Entry};
        let dir = std::env::temp_dir().join(format!("malgra_prepared_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let key_file = dir.join("instance.key").to_str().unwrap().to_string();
        let ledger = dir.join("audit.jsonl").to_str().unwrap().to_string();
        let key = std::sync::Arc::new(InstanceKey::load_or_generate(&key_file).unwrap());
        let log = AuditLog::from_config(&AuditConfig { enabled: true, file: ledger.clone(), stdout: false, ..Default::default() }, Some(key.clone())).unwrap();
        log.record(Entry::new("pii_tokenized", "ok"));
        drop(log);
        let err = audit::rotate_instance_key(&key_file, &ledger, false).unwrap_err();
        assert!(err.contains("no prepared key"), "{err}");
        let (next, made) = audit::prepare_instance_key(&key_file).unwrap();
        assert!(made && next != key.public_hex());
        assert_eq!(audit::prepare_instance_key(&key_file).unwrap(), (next.clone(), false), "prepared once, kept");
        let (old, new, _) = audit::rotate_instance_key(&key_file, &ledger, false).unwrap();
        assert_eq!((old, new.clone()), (key.public_hex(), next.clone()), "the published key is the one rotated to");
        assert!(!std::path::Path::new(&format!("{key_file}.prepared")).exists());
        assert_eq!(InstanceKey::from_file(&key_file).unwrap().public_hex(), next);
        assert!(verify_ledger(&ledger, Some(&key.public_hex()), false).ok);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_ledger_verifies_across_key_rotations_from_any_pinned_key() {
        use crate::audit::{self, AuditConfig, AuditLog, Entry};
        let dir = std::env::temp_dir().join(format!("malgra_rotation_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let key_file = dir.join("instance.key").to_str().unwrap().to_string();
        let ledger = dir.join("audit.jsonl").to_str().unwrap().to_string();
        let part = dir.join("part.jsonl").to_str().unwrap().to_string();
        let cfg = AuditConfig { enabled: true, file: ledger.clone(), stdout: false, ..Default::default() };
        // one "run" of the gateway: load the key from its file, write some records
        let run = |tenants: &[Option<&str>]| -> String {
            let key = std::sync::Arc::new(InstanceKey::load_or_generate(&key_file).unwrap());
            let log = AuditLog::from_config(&cfg, Some(key.clone())).unwrap();
            for t in tenants {
                let e = Entry::new("pii_tokenized", "ok");
                log.record(match t {
                    Some(t) => e.tenant(t),
                    None => e,
                });
            }
            key.public_hex()
        };
        let k0 = run(&[Some("A"), None, Some("A")]); // seq 0..2
        let (old, k1, seq) = audit::rotate_instance_key(&key_file, &ledger, true).unwrap(); // seq 3
        assert_eq!((old.as_str(), seq), (k0.as_str(), 3));
        assert_ne!(k0, k1);
        assert!(!std::path::Path::new(&format!("{key_file}.next")).exists());
        assert_eq!(run(&[Some("A"), Some("B")]), k1, "the gateway starts with the new key"); // seq 4, 5
        let (_, k2, seq2) = audit::rotate_instance_key(&key_file, &ledger, true).unwrap(); // seq 6
        assert_eq!(seq2, 6);
        assert_eq!(run(&[Some("A")]), k2); // seq 7

        let all = std::fs::read_to_string(&ledger).unwrap();
        let recs: Vec<Value> = all.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        assert_eq!(recs.len(), 8);
        let rot = &recs[3];
        assert_eq!(rot["action"], KEY_ROTATED);
        assert_eq!((rot["old_pubkey"].as_str(), rot["new_pubkey"].as_str()), (Some(k0.as_str()), Some(k1.as_str())));
        assert!(rot["tenant"].is_null(), "a rotation belongs to no tenant");
        assert!(verify_sig(&k0, rot["hash"].as_str().unwrap().as_bytes(), rot["sig"].as_str().unwrap()), "signed with the OLD key");
        assert!(verify_sig(&k1, recs[4]["hash"].as_str().unwrap().as_bytes(), recs[4]["sig"].as_str().unwrap()));
        assert_eq!(rotation_of(rot).unwrap(), Rotation { seq: 3, old: k0.clone(), new: k1.clone(), ts: rot["ts"].as_u64(), possessed: true, ..Default::default() });
        // OAA 1.3: the new key signed the whole record too, and a changed record loses that signature
        assert!(verify_sig(&k1, &possession_message(rot.as_object().unwrap()), rot["possession"].as_str().unwrap()));

        // The full ledger verifies from every key of its history, and names the history.
        for (i, k) in [&k0, &k1, &k2].iter().enumerate() {
            let r = verify_ledger(&ledger, Some(k.as_str()), false);
            assert!(r.ok, "pinned key {i}: {:?}", r.error);
            assert_eq!(r.keys, vec![k0.clone(), k1.clone(), k2.clone()]);
            assert_eq!(r.entries, 8);
        }
        // A key that never was this instance's.
        let stranger = InstanceKey::generate();
        let r = verify_ledger(&ledger, Some(&stranger.public_hex()), false);
        assert!(r.error.as_deref().unwrap().contains("not in this ledger's key history"), "{:?}", r.error);

        // A rotation the old key did not sign: someone who can write the file appoints a key.
        let forge = |signer: &InstanceKey, new: &str| -> String {
            let mut m = rot.as_object().unwrap().clone();
            m.remove("hash");
            m.remove("sig");
            m.insert("new_pubkey".into(), json!(new));
            let h = hash_body(&canonical(&Value::Object(m.clone())));
            m.insert("hash".into(), json!(h));
            m.insert("sig".into(), json!(signer.sign_hex(h.as_bytes())));
            Value::Object(m).to_string()
        };
        let lines: Vec<&str> = all.lines().collect();
        let forged = forge(&stranger, &stranger.public_hex());
        std::fs::write(&part, format!("{}\n{}\n{}\n{}\n", lines[0], lines[1], lines[2], forged)).unwrap();
        let r = verify_ledger(&part, Some(&k0), false);
        assert!(r.error.as_deref().unwrap().contains("not signed with the old key"), "{:?}", r.error);

        // The ledger ends with the rotation: a verifier that pinned only the NEW key has nothing
        // signed with it, so nothing ties the history to its pin. One that pinned the old key is fine.
        std::fs::write(&part, format!("{}\n", lines[..4].join("\n"))).unwrap();
        assert!(verify_ledger(&part, Some(&k0), false).ok);
        let r = verify_ledger(&part, Some(&k1), false);
        assert!(r.error.as_deref().unwrap().contains("nothing ties the earlier records"), "{:?}", r.error);

        // Tenant A's complete slice spans both rotations but holds neither rotation record.
        let a_lines: Vec<&str> = all.lines().filter(|l| l.contains("\"tenant\":\"A\"")).collect();
        assert_eq!(a_lines.len(), 4);
        std::fs::write(&part, format!("{}\n", a_lines.join("\n"))).unwrap();
        let alone = verify_ledger_tenant(&part, Some(&k0), true, Some("A"));
        assert!(alone.error.as_deref().unwrap().contains("--rotations"), "{:?}", alone.error);
        let rotations = vec![recs[3].clone(), recs[6].clone()];
        for k in [&k0, &k1, &k2] {
            let r = verify_ledger_with(&part, Some(k.as_str()), true, Some("A"), &rotations);
            assert!(r.ok, "{:?}", r.error);
            assert_eq!(r.tenant_range, Some((0, 3)));
        }
        // An arbitrary slice (gaps) cannot vouch for records older than the pinned key ...
        let r = verify_ledger_with(&part, Some(&k2), true, None, &rotations);
        assert!(r.error.as_deref().unwrap().contains("before the pinned key came into use"), "{:?}", r.error);
        // ... but verifies forward from an earlier pin.
        assert!(verify_ledger_with(&part, Some(&k0), true, None, &rotations).ok);
        // Rotation records that skip a step, or return to an old key, are not a history.
        let r = verify_ledger_with(&part, Some(&k0), true, Some("A"), &[recs[6].clone()]);
        assert!(!r.ok, "a history with a rotation missing must not verify");
        let back = serde_json::from_str::<Value>(&forge(&InstanceKey::from_file(&key_file).unwrap(), &k0)).unwrap();
        assert!(key_history(&k0, &[rotation_of(&recs[3]).unwrap(), rotation_of(&recs[6]).unwrap(),
                                   Rotation { seq: 9, old: k2.clone(), new: k0.clone(), ..Default::default() }]).unwrap_err().contains("used before"));
        let _ = back;

        // An interrupted rotation: the record is in the ledger, the key file was not replaced yet.
        let next = format!("{key_file}.next");
        let pending = InstanceKey::generate();
        pending.write_new(&next).unwrap();
        audit::finish_interrupted_rotation(&key_file, &ledger);
        assert!(!std::path::Path::new(&next).exists(), "a key the ledger does not name never became the key");
        assert_eq!(InstanceKey::from_file(&key_file).unwrap().public_hex(), k2);
        // now for real: write the record by hand as rotate does, then "crash" before the rename
        let old_key = std::sync::Arc::new(InstanceKey::from_file(&key_file).unwrap());
        pending.write_new(&next).unwrap();
        let log = AuditLog::from_config(&cfg, Some(old_key.clone())).unwrap();
        log.record(Entry::new(KEY_ROTATED, "ok").field("old_pubkey", json!(old_key.public_hex())).field("new_pubkey", json!(pending.public_hex())));
        drop(log);
        audit::finish_interrupted_rotation(&key_file, &ledger);
        assert_eq!(InstanceKey::from_file(&key_file).unwrap().public_hex(), pending.public_hex());
        assert!(verify_ledger(&ledger, Some(&k0), false).ok);
        assert_eq!(verify_ledger(&ledger, Some(&pending.public_hex()), false).error.as_deref(),
                   Some("no record in this file is signed with the pinned key or a later one: nothing ties the earlier records to it"));
        // An extra field cannot replace a standard one or the chain fields.
        let log = AuditLog::from_config(&cfg, Some(std::sync::Arc::new(InstanceKey::from_file(&key_file).unwrap()))).unwrap();
        log.record(Entry::new("pii_tokenized", "ok").field("action", json!("spoofed")).field("seq", json!(0)).field("note", json!("kept")));
        let last: Value = serde_json::from_str(std::fs::read_to_string(&ledger).unwrap().lines().last().unwrap()).unwrap();
        assert_eq!((last["action"].as_str(), last["seq"].as_u64(), last["note"].as_str()), (Some("pii_tokenized"), Some(9), Some("kept")));
        assert!(verify_ledger(&ledger, Some(&pending.public_hex()), false).ok);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod round_153_ledger_tests {
    #[test]
    fn a_ledger_line_that_repeats_a_key_breaks_verification() {
        let dir = std::env::temp_dir().join(format!("malgra-dupledger-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("audit.jsonl");
        std::fs::write(&f, "{\"seq\":0,\"seq\":1,\"hash\":\"aa\"}\n").unwrap();
        let rep = super::verify_ledger(f.to_str().unwrap(), None, true);
        assert!(!rep.ok && rep.error.unwrap_or_default().contains("repeats a key"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_guard_hash_takes_the_canonical_form_only() {
        let v = serde_json::json!({"b": 1500.0, "a": 1});   // 1500.0 vs 1500: the two forms differ
        assert!(super::hash_is_jcs(&v, &super::hash_body(&super::canonical(&v))));
        assert!(!super::hash_is_jcs(&v, &super::hash_body(&super::canonical_legacy(&v))));
    }
}

#[cfg(test)]
mod round8_tprev_tests {
    use super::*;
    use serde_json::json;
    use crate::audit::{AuditConfig, AuditLog, Entry};

    fn write(path: &str, recs: &[Value]) {
        std::fs::write(path, recs.iter().map(|r| r.to_string() + "\n").collect::<String>()).unwrap();
    }

    /// The record with `change` applied and its hash made right again (an unsigned ledger), so
    /// that only the verifier's own check of the changed field can catch it.
    fn rehashed(rec: &Value, change: impl FnOnce(&mut serde_json::Map<String, Value>)) -> Value {
        let mut m = rec.as_object().unwrap().clone();
        m.remove("hash");
        m.remove("sig");
        change(&mut m);
        let h = hash_body(&canonical(&Value::Object(m.clone())));
        m.insert("hash".into(), json!(h));
        Value::Object(m)
    }

    /// OAA specs/01 §2: `tprev_seq` and `tprev_ts` name the seq and ts of the tenant's previous
    /// record. Where that record is in the file, the verifier holds them to it; records without
    /// the fields (older ledgers) are accepted.
    #[test]
    fn the_verifier_holds_tprev_seq_and_tprev_ts_to_the_record_before() {
        let dir = std::env::temp_dir().join(format!("malgra-tprev-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.jsonl");
        let p = path.to_str().unwrap();
        let log = AuditLog::from_config(&AuditConfig { enabled: true, file: p.to_string(), stdout: false, ..Default::default() }, None).unwrap();
        log.record(Entry::new("inference_allowed", "ok").tenant("a"));
        log.record(Entry::new("inference_allowed", "ok").tenant("b"));
        log.record(Entry::new("inference_allowed", "ok").tenant("a"));
        drop(log);
        let recs: Vec<Value> = std::fs::read_to_string(p).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        assert!(verify_ledger(p, None, false).ok);
        assert_eq!(recs[2]["tprev_seq"], json!(0));
        assert_eq!(recs[2]["tprev_ts"], recs[0]["ts"]);

        let variant = |change: &dyn Fn(&mut serde_json::Map<String, Value>)| {
            write(p, &[recs[0].clone(), recs[1].clone(), rehashed(&recs[2], |m| change(m))]);
            verify_ledger(p, None, false)
        };
        let r = variant(&|m| { m.insert("tprev_seq".into(), json!(1)); });
        assert!(!r.ok && r.error.as_deref().unwrap().contains("tprev_seq does not name seq 0"), "{:?}", r.error);
        let r = variant(&|m| { m.insert("tprev_ts".into(), json!(1)); });
        assert!(!r.ok && r.error.as_deref().unwrap().contains("tprev_ts does not name"), "{:?}", r.error);
        let r = variant(&|m| { m.insert("tprev_seq".into(), Value::Null); });
        assert!(!r.ok && r.error.as_deref().unwrap().contains("tprev_seq is null at tseq 1"), "{:?}", r.error);
        let r = variant(&|m| { m.insert("tprev_seq".into(), json!(2)); });
        assert!(!r.ok && r.error.as_deref().unwrap().contains("tprev_seq is not before seq 2"), "{:?}", r.error);
        let r = variant(&|m| { m.insert("tprev_ts".into(), json!("soon")); });
        assert!(!r.ok && r.error.as_deref().unwrap().contains("tprev_ts is not a number"), "{:?}", r.error);
        // a record written before the fields existed
        let r = variant(&|m| { m.remove("tprev_seq"); m.remove("tprev_ts"); });
        assert!(r.ok, "{:?}", r.error);
        // a tenant's first record names no predecessor
        write(p, &[rehashed(&recs[0], |m| { m.insert("tprev_seq".into(), json!(0)); })]);
        let r = verify_ledger(p, None, false);
        assert!(!r.ok && r.error.as_deref().unwrap().contains("first record is not null"), "{:?}", r.error);
        // a slice without the tenant's previous record: nothing to hold the fields to, accepted
        write(p, &[recs[1].clone(), recs[2].clone()]);
        assert!(verify_ledger(p, None, true).ok);
        // a ts set back fails at the record where it steps back: it names the ts of the one before
        // it (prev_ts, OAA specs/01 §5.1 step 6; round-9 audit B1)
        write(p, &[recs[0].clone(), rehashed(&recs[1], |m| { m.insert("ts".into(), json!(1)); })]);
        let r = verify_ledger(p, None, false);
        assert!(!r.ok && r.error.as_deref().unwrap().contains("ts steps back at seq 1"), "{:?}", r.error);
        // a record from before prev_ts existed carries none, and is not judged by it
        let r0 = rehashed(&recs[0], |m| { m.remove("prev_ts"); });
        let r1 = rehashed(&recs[1], |m| { m.insert("ts".into(), json!(1)); m.remove("prev_ts"); m.insert("prev".into(), r0["hash"].clone()); });
        write(p, &[r0, r1]);
        let r = verify_ledger(p, None, false);
        assert!(r.ok, "{:?}", r.error);
        // a prev_ts that is not the ts of the record before, and one dropped after records with it
        write(p, &[recs[0].clone(), rehashed(&recs[1], |m| { m.insert("prev_ts".into(), json!(1)); })]);
        let r = verify_ledger(p, None, false);
        assert!(!r.ok && r.error.as_deref().unwrap().contains("prev_ts does not name"), "{:?}", r.error);
        write(p, &[recs[0].clone(), rehashed(&recs[1], |m| { m.remove("prev_ts"); })]);
        let r = verify_ledger(p, None, false);
        assert!(!r.ok && r.error.as_deref().unwrap().contains("lacks prev_ts"), "{:?}", r.error);
        // tprev_ts later than the record itself
        let r = variant(&|m| { let t = m["ts"].as_u64().unwrap(); m.insert("tprev_ts".into(), json!(t + 5)); });
        assert!(!r.ok, "{:?}", r.error);
        std::fs::remove_dir_all(&dir).ok();
    }
}
