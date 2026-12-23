//! **Witnesses** (OAA 1.1, specs/14 §2 to §4): the gateway regularly signs a checkpoint of
//! its ledger head (`{"kind": "checkpoint", "log", "seq", "hash", "ts"}`) and sends it to
//! independent witnesses, which countersign it with their own clock and refuse to go back. A ledger
//! shown later must agree with every countersigned checkpoint, so a rewrite or a split view is
//! provable by anyone who holds a cosignature, not only by those who kept receipts. A checkpoint
//! holds a position and a hash: no record content leaves the gateway.
//!
//! `[witness]` names the log and the witnesses. Without witnesses the gateway still serves its
//! signed checkpoint at `GET /v1/checkpoint`, to anyone, so whoever collects them holds the
//! gateway's commitment to its head.
//!
//! The cosignatures it receives are kept next to the ledger in `<stem>.cosignatures.ndjson` (not
//! `.jsonl`, so nothing takes the file for a segment of the ledger).
//!
//! Core signs the checkpoints and sends them: the instance key never leaves it. The gateway only
//! serves [`Witnessing::current`] at `GET /v1/checkpoint`.

use crate::attest::{canonical, verify_sig, InstanceKey};
use crate::audit::AuditLog;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

pub const WITNESS_REFUSED: &str = "witness_refused";

fn d_interval() -> u64 { 300 }
fn d_idle() -> u64 { 86_400 }
fn d_timeout() -> u64 { 10 }

/// `[witness]`.
#[derive(Deserialize, Serialize, Clone, Debug)]
pub struct WitnessConfig {
    /// The ledger's name (specs/14 §2): the same across key rotations. It SHOULD start with a
    /// domain the operator controls, e.g. `gateway.example.org/gw-1`. Empty: no checkpoints.
    #[serde(default)]
    pub log: String,
    /// The witnesses checkpoints are sent to. None: checkpoints are only served.
    #[serde(default)]
    pub witnesses: Vec<WitnessPeer>,
    /// A checkpoint at most this often while the ledger grows (specs/14 §4: at least every 300 s).
    #[serde(default = "d_interval")]
    pub interval_secs: u64,
    /// And at least this often while it does not (specs/14 §4: at least once a day).
    #[serde(default = "d_idle")]
    pub idle_secs: u64,
    /// How long one witness may take to answer.
    #[serde(default = "d_timeout")]
    pub timeout_secs: u64,
    /// OAA 1.3 (specs/16 §3): the tree witnesses, each a C2SP tlog-witness with its verifier key.
    /// They need the ledger's tree (`[audit] tree = true`); `log` is then the tree's log name too
    /// and must hold a domain and a path. None: tree checkpoints are signed and served only.
    #[serde(default)]
    pub tree_witnesses: Vec<crate::treelog::TreeWitnessPeer>,
}

impl Default for WitnessConfig {
    fn default() -> Self {
        WitnessConfig { log: String::new(), witnesses: vec![], interval_secs: d_interval(), idle_secs: d_idle(), timeout_secs: d_timeout(), tree_witnesses: vec![] }
    }
}

/// One witness: its name (as relying parties trust it), where checkpoints go (`POST`, the full
/// URL, e.g. `https://witness.example.net/v1/witness`) and its public key, pinned here.
#[derive(Deserialize, Serialize, Clone, Debug)]
pub struct WitnessPeer {
    pub name: String,
    pub url: String,
    pub pubkey: String,
}

impl WitnessConfig {
    pub fn check(&self) -> Result<(), String> {
        let log = self.log.trim();
        crate::treelog::check_peers(&self.tree_witnesses)?;
        if log.is_empty() {
            return if self.witnesses.is_empty() && self.tree_witnesses.is_empty() { Ok(()) } else { Err("[witness] witnesses need a log name".into()) };
        }
        // one key is one witness, and never the same key for a position and a tree witness
        // (their cosignatures are different statements, specs/16 §3)
        if !self.tree_witnesses.is_empty() && !crate::tree::log_name_ok(log) {
            return Err("[witness] tree_witnesses need a log name with a domain and a path, without '+' (OAA specs/16 §2)".into());
        }
        if log.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err("[witness] log must not contain spaces".into());
        }
        if self.interval_secs < 30 || self.interval_secs > 300 {
            return Err("[witness] interval_secs must be between 30 and 300 (OAA specs/14 §4)".into());
        }
        if self.idle_secs < self.interval_secs || self.idle_secs > 86_400 {
            return Err("[witness] idle_secs must be between interval_secs and 86400 (OAA specs/14 §4)".into());
        }
        let mut names = std::collections::BTreeSet::new();
        for p in &self.witnesses {
            if p.name.trim().is_empty() || !names.insert(p.name.as_str()) {
                return Err(format!("[witness] each witness needs its own name ({:?})", p.name));
            }
            if p.pubkey.len() != 64 || hex::decode(&p.pubkey).is_err() {
                return Err(format!("[witness] witness {} needs a 64-hex public key", p.name));
            }
            let local = p.url.starts_with("http://127.0.0.1") || p.url.starts_with("http://localhost") || p.url.starts_with("http://[::1]");
            if !(p.url.starts_with("https://") || local) {
                return Err(format!("[witness] witness {} must be reached over https", p.name));
            }
        }
        Ok(())
    }
}

#[derive(Default, Clone, Debug, Serialize)]
pub struct PeerStatus {
    /// The last time this witness countersigned.
    pub ok_ts: Option<u64>,
    /// The last refusal or failure, while it lasts.
    pub error: Option<String>,
    #[serde(skip)]
    refused_code: Option<String>,
}

#[derive(Default)]
struct Store {
    /// The last checkpoint sent to the witnesses, and when.
    sent: Option<(Value, u64)>,
    /// The cosignatures received for it.
    cosignatures: Vec<Value>,
    status: BTreeMap<String, PeerStatus>,
    /// A checkpoint signed for `GET /v1/checkpoint` when the head moved since the last one sent:
    /// (head seq, document, signed at).
    fresh: Option<(u64, Value, u64)>,
}

pub struct Witnessing {
    pub cfg: WitnessConfig,
    store: Mutex<Store>,
    cosig_path: Option<PathBuf>,
    /// Core sends the checkpoints in another process: their status and the current checkpoint are
    /// asked of it.
    remote: Option<Arc<dyn crate::audit::RemoteLedger>>,
}

impl Witnessing {
    /// `None` when no log is named. `ledger` is the ledger's active file.
    pub fn from_config(cfg: &WitnessConfig, ledger: Option<&str>) -> Result<Option<Arc<Witnessing>>, String> {
        cfg.check()?;
        if cfg.log.trim().is_empty() {
            return Ok(None);
        }
        let mut cfg = cfg.clone();
        cfg.log = cfg.log.trim().to_string();
        for p in cfg.witnesses.iter_mut() {
            p.pubkey = p.pubkey.to_lowercase();
        }
        let cosig_path = ledger.map(|l| {
            let p = std::path::Path::new(l);
            let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("audit").to_string();
            p.with_file_name(format!("{stem}.cosignatures.ndjson"))
        });
        Ok(Some(Arc::new(Witnessing { cfg, store: Mutex::new(Store::default()), cosig_path, remote: None })))
    }

    /// The witnessing Core does in its own process, for a gateway that talks to Core.
    pub fn remote(cfg: WitnessConfig, r: Arc<dyn crate::audit::RemoteLedger>) -> Arc<Witnessing> {
        Arc::new(Witnessing { cfg, store: Mutex::new(Store::default()), cosig_path: None, remote: Some(r) })
    }

    /// True when Core does the witnessing in its own process.
    pub fn is_remote(&self) -> bool {
        self.remote.is_some()
    }

    /// The witnesses as the posture attestation lists them (specs/14 §4): names and keys.
    pub fn posture(&self) -> Value {
        json!(self.cfg.witnesses.iter().map(|p| json!({"name": p.name, "pubkey": p.pubkey})).collect::<Vec<_>>())
    }

    pub fn status(&self) -> Value {
        if let Some(r) = &self.remote {
            return r.call(json!({"op": "witness.status"})).unwrap_or_else(|e| json!({"log": self.cfg.log, "error": e}));
        }
        let s = self.store.lock().unwrap_or_else(|e| e.into_inner());
        json!({
            "log": self.cfg.log,
            "sent_seq": s.sent.as_ref().and_then(|(d, _)| d.pointer("/checkpoint/seq").cloned()),
            "sent_ts": s.sent.as_ref().map(|(_, t)| *t),
            "cosignatures": s.cosignatures.len(),
            "witnesses": s.status,
        })
    }

    fn keep(&self, cosignature: &Value) {
        use std::io::Write;
        let Some(path) = &self.cosig_path else { return };
        let res = std::fs::OpenOptions::new().create(true).append(true).open(path)
            .and_then(|mut f| writeln!(f, "{}", cosignature));
        if let Err(e) = res {
            eprintln!("⚠️  [witness] cannot keep a cosignature in {} ({e})", path.display());
        }
    }
}

/// The signed checkpoint of the head at `seq` (specs/14 §2).
pub fn checkpoint(key: &InstanceKey, log: &str, seq: u64, hash: &str, ts: u64) -> Value {
    key.signed_document("checkpoint", json!({"kind": "checkpoint", "log": log, "seq": seq, "hash": hash, "ts": ts}))
}

/// A witness's answer must be its cosignature of exactly the checkpoint sent (specs/14 §3), signed
/// with the key pinned for it.
pub fn check_cosignature(doc: &Value, peer: &WitnessPeer, sent: &Value) -> Result<(), String> {
    let body = doc.get("cosignature").filter(|b| b.is_object()).ok_or("not a cosignature")?;
    if body["kind"] != "cosignature" {
        return Err("kind is not cosignature".into());
    }
    if body["witness"].as_str() != Some(peer.name.as_str()) {
        return Err(format!("signed as {:?}, expected {:?}", body["witness"], peer.name));
    }
    if let Some(k) = doc["pubkey"].as_str() {
        if k.to_lowercase() != peer.pubkey {
            return Err("signed with another key than the one pinned for this witness".into());
        }
    }
    if !body["ts"].is_u64() {
        return Err("no ts".into());
    }
    if !verify_sig(&peer.pubkey, canonical(body).as_bytes(), doc["sig"].as_str().unwrap_or("")) {
        return Err("signature invalid".into());
    }
    if body["checkpoint"] != sent["checkpoint"] || body["checkpoint_sig"] != sent["sig"] || body["checkpoint_pubkey"] != sent["pubkey"] {
        return Err("it countersigned another checkpoint than the one sent".into());
    }
    Ok(())
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Send the head to every witness when it is due (specs/14 §4). Runs for the life of the gateway.
pub async fn run(w: Arc<Witnessing>, key: Arc<InstanceKey>, audit: Arc<AuditLog>) {
    if w.cfg.witnesses.is_empty() {
        return;
    }
    let client = match reqwest::Client::builder().timeout(std::time::Duration::from_secs(w.cfg.timeout_secs)).build() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("🚨 [witness] no HTTP client ({e}); checkpoints are not sent");
            return;
        }
    };
    println!("👁️  Witnesses: {} for log {} (every {} s while the ledger grows)",
             w.cfg.witnesses.iter().map(|p| p.name.as_str()).collect::<Vec<_>>().join(", "), w.cfg.log, w.cfg.interval_secs);
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(15));
    loop {
        tick.tick().await;
        let (next, hash) = audit.head();
        if next == 0 {
            continue;
        }
        let t = now();
        let due = {
            let s = w.store.lock().unwrap_or_else(|e| e.into_inner());
            match &s.sent {
                None => true,
                Some((doc, at)) => {
                    let moved = doc.pointer("/checkpoint/seq").and_then(|v| v.as_u64()) != Some(next - 1);
                    // no witness countersigned the last one: again after the interval, not the idle period
                    let unanswered = s.cosignatures.is_empty();
                    ((moved || unanswered) && t.saturating_sub(*at) >= w.cfg.interval_secs) || t.saturating_sub(*at) >= w.cfg.idle_secs
                }
            }
        };
        if !due {
            continue;
        }
        let doc = checkpoint(&key, &w.cfg.log, next - 1, &hash, t);
        let mut body = doc.clone();
        body["rotations"] = json!(audit.rotations());   // so a witness can follow the key from the one it pinned
        let sends = w.cfg.witnesses.iter().map(|p| {
            let (client, body) = (client.clone(), body.clone());
            async move {
                let res = client.post(&p.url).json(&body).send().await;
                (p, match res {
                    Ok(r) => {
                        let code = r.status();
                        match r.json::<Value>().await {
                            Ok(v) if code.is_success() => Ok(v),
                            Ok(v) => Err((v["error"].as_str().map(String::from), format!("HTTP {code}: {}",
                                          v["message"].as_str().or(v["error"].as_str()).unwrap_or("")))),
                            Err(e) => Err((None, format!("HTTP {code}: {e}"))),
                        }
                    }
                    Err(e) => Err((None, e.to_string())),
                })
            }
        });
        let results = futures::future::join_all(sends).await;
        let mut s = w.store.lock().unwrap_or_else(|e| e.into_inner());
        let mut cosigs = vec![];
        for (peer, res) in results {
            let st = s.status.entry(peer.name.clone()).or_default();
            match res.map_err(|(c, m)| (c, m)).and_then(|v| check_cosignature(&v, peer, &doc).map(|_| v).map_err(|m| (None, m))) {
                Ok(v) => {
                    w.keep(&v);
                    st.ok_ts = Some(t);
                    st.error = None;
                    st.refused_code = None;
                    cosigs.push(v);
                }
                Err((code, msg)) => {
                    eprintln!("⚠️  [witness] {}: checkpoint seq {} not countersigned: {msg}", peer.name, next - 1);
                    // A refusal (stale, conflict, ...) is on the ledger, once while it lasts: it says
                    // a witness holds a different history of this log, or the gateway went back.
                    if let Some(c) = code.filter(|c| st.refused_code.as_deref() != Some(c.as_str())) {
                        audit.record(crate::audit::Entry::new(WITNESS_REFUSED, "warn").agent("gateway")
                            .decision(&c)
                            .detail(&format!("witness={} seq={}", crate::audit::detail_token(&peer.name), next - 1)));
                        st.refused_code = Some(c);
                    }
                    st.error = Some(msg);
                }
            }
        }
        s.sent = Some((doc, t));
        s.cosignatures = cosigs;
    }
}

impl Witnessing {
    /// What `GET /v1/checkpoint` (specs/14 §4) serves: the latest checkpoint sent to the witnesses
    /// and their cosignatures of it. When the head has moved since, a checkpoint of the current head
    /// comes first, signed at most once a minute, with the witnessed one under `witnessed`. Public,
    /// like `/v1/instance-keys`: it is a position and a hash. `Err` is a 404 with its reason.
    pub fn current(&self, key: &InstanceKey, audit: &AuditLog) -> Result<Value, &'static str> {
        if let Some(r) = &self.remote {
            return r.call(json!({"op": "witness.checkpoint"})).ok().filter(|v| v.is_object()).ok_or("the ledger is empty");
        }
        let (next, hash) = audit.head();
        if next == 0 {
            return Err("the ledger is empty");
        }
        let head = next - 1;
        let t = now();
        let mut s = self.store.lock().unwrap_or_else(|e| e.into_inner());
        let witnessed = s.sent.as_ref().map(|(d, _)| json!({"checkpoint": d, "cosignatures": s.cosignatures}));
        if let Some((d, _)) = &s.sent {
            if d.pointer("/checkpoint/seq").and_then(|v| v.as_u64()) == Some(head) {
                return Ok(json!({"log": self.cfg.log, "checkpoint": d, "cosignatures": s.cosignatures}));
            }
        }
        let fresh = match &s.fresh {
            Some((seq, d, at)) if *seq == head && t.saturating_sub(*at) < 60 => d.clone(),
            _ => {
                let d = checkpoint(key, &self.cfg.log, head, &hash, t);
                s.fresh = Some((head, d.clone(), t));
                d
            }
        };
        Ok(json!({"log": self.cfg.log, "checkpoint": fresh, "cosignatures": [], "witnessed": witnessed}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn peer(sk: &SigningKey, name: &str) -> WitnessPeer {
        WitnessPeer { name: name.into(), url: "https://w.example/v1/witness".into(), pubkey: hex::encode(sk.verifying_key().to_bytes()) }
    }

    fn cosign(sk: &SigningKey, name: &str, sent: &Value, ts: u64) -> Value {
        let body = json!({"kind": "cosignature", "witness": name, "ts": ts, "checkpoint": sent["checkpoint"],
                          "checkpoint_sig": sent["sig"], "checkpoint_pubkey": sent["pubkey"]});
        json!({"cosignature": body, "sig": hex::encode(sk.sign(canonical(&body).as_bytes()).to_bytes()),
               "pubkey": hex::encode(sk.verifying_key().to_bytes())})
    }

    #[test]
    fn a_cosignature_must_be_of_the_checkpoint_sent_by_the_pinned_witness() {
        let key = InstanceKey::from_seed([7; 32]);
        let w = SigningKey::from_bytes(&[9; 32]);
        let sent = checkpoint(&key, "gw.example/1", 41, &"ab".repeat(32), 1_767_225_600);
        assert!(verify_sig(&key.public_hex(), canonical(&sent["checkpoint"]).as_bytes(), sent["sig"].as_str().unwrap()));
        let good = cosign(&w, "w1", &sent, 1_767_225_601);
        check_cosignature(&good, &peer(&w, "w1"), &sent).unwrap();
        assert!(check_cosignature(&good, &peer(&w, "w2"), &sent).is_err(), "another name");
        assert!(check_cosignature(&good, &peer(&SigningKey::from_bytes(&[8; 32]), "w1"), &sent).is_err(), "another key");
        let other = checkpoint(&key, "gw.example/1", 42, &"cd".repeat(32), 1_767_225_660);
        assert!(check_cosignature(&cosign(&w, "w1", &other, 1_767_225_661), &peer(&w, "w1"), &sent).is_err(), "another checkpoint");
        let mut edited = good.clone();
        edited["cosignature"]["ts"] = json!(1);
        assert!(check_cosignature(&edited, &peer(&w, "w1"), &sent).is_err(), "edited");
    }

    #[test]
    fn config_rules() {
        let ok = |c: WitnessConfig| c.check().is_ok();
        assert!(ok(WitnessConfig::default()));
        let p = WitnessPeer { name: "w".into(), url: "https://w.example/v1/witness".into(), pubkey: "11".repeat(32) };
        assert!(!ok(WitnessConfig { witnesses: vec![p.clone()], ..Default::default() }), "witnesses need a log");
        assert!(ok(WitnessConfig { log: "gw.example/1".into(), witnesses: vec![p.clone()], ..Default::default() }));
        assert!(!ok(WitnessConfig { log: "gw.example/1".into(), interval_secs: 900, ..Default::default() }));
        assert!(!ok(WitnessConfig { log: "gw.example/1".into(), witnesses: vec![WitnessPeer { url: "http://w.example".into(), ..p.clone() }], ..Default::default() }));
        assert!(!ok(WitnessConfig { log: "gw.example/1".into(), witnesses: vec![p.clone(), p], ..Default::default() }), "names unique");
    }
}
