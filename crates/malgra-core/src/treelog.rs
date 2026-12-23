//! **Tree checkpoints and tree witnesses** (OAA 1.3, specs/16 §2, §3 and §5).
//!
//! With `[audit] tree = true` the ledger keeps its Merkle tree ([`crate::tree`]). This module signs
//! the tree's checkpoints with the instance key, sends each to the tree witnesses
//! (`[witness] tree_witnesses`, the protocol of c2sp.org/tlog-witness) with the proof that it
//! extends the tree that witness cosigned before, and answers what a gateway serves to anyone:
//! the latest checkpoint with its cosignatures, and inclusion and consistency proofs.
//!
//! Every checkpoint signed is kept, with the cosignatures received for it, in
//! `<stem>.checkpoints.txt` next to the ledger, before it is shown to anyone. A gateway never
//! signs two trees under one log name that do not extend one another: if the ledger no longer
//! agrees with the last checkpoint kept for its name (it was restored from a backup), nothing
//! more is signed under that name until the operator gives the ledger a new one (specs/16 §8).
//!
//! Core signs the checkpoints: the instance key never leaves it. A gateway in front of Core asks
//! for the current note and for proofs over the socket; it cannot have a note of its own choosing
//! signed.

use crate::attest::InstanceKey;
use crate::audit::{AuditLog, Entry, RemoteLedger};
use crate::tree::{self, Hash};
use crate::witness::{WitnessConfig, WITNESS_REFUSED};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// One tree witness in `[witness] tree_witnesses`: where it is reached (`POST <url>/add-checkpoint`)
/// and its verifier key, `<name>+<key id>+<base64(0x04 || ed25519 key)>`, pinned here.
#[derive(Deserialize, Serialize, Clone, Debug)]
pub struct TreeWitnessPeer {
    pub url: String,
    pub vkey: String,
}

/// A witness as used: its name and ed25519 key (hex) from the verifier key.
#[derive(Clone, Debug)]
struct Peer {
    name: String,
    url: String,
    pubkey: String,
    vkey: String,
}

/// `[witness] tree_witnesses`, checked: every verifier key is an ed25519 cosignature key
/// (signature type `0x04`), no key and no name twice, reached over https.
pub fn check_peers(peers: &[TreeWitnessPeer]) -> Result<(), String> {
    parse_peers(peers).map(|_| ())
}

fn parse_peers(peers: &[TreeWitnessPeer]) -> Result<Vec<Peer>, String> {
    let mut out: Vec<Peer> = vec![];
    for p in peers {
        let (name, sig_type, key) = tree::parse_vkey(&p.vkey).map_err(|e| format!("[witness] tree_witnesses: {e}"))?;
        if sig_type != tree::NOTE_COSIGNATURE_ED25519 {
            return Err(format!("[witness] tree witness {name}: its verifier key is not an ed25519 cosignature key (type 0x04); \
                                OAA 1.3 counts those only (specs/16 §3)"));
        }
        let pubkey = hex::encode(&key);
        if out.iter().any(|o| o.name == name || o.pubkey == pubkey) {
            return Err(format!("[witness] tree witness {name}: one key is one witness, under one name"));
        }
        let url = p.url.trim().trim_end_matches('/').to_string();
        let local = url.starts_with("http://127.0.0.1") || url.starts_with("http://localhost") || url.starts_with("http://[::1]");
        if !(url.starts_with("https://") || local) {
            return Err(format!("[witness] tree witness {name} must be reached over https"));
        }
        out.push(Peer { name, url, pubkey, vkey: p.vkey.trim().to_string() });
    }
    Ok(out)
}

#[derive(Default, Clone, Debug, Serialize)]
pub struct TreePeerStatus {
    /// The last time this witness cosigned, and the size of that tree.
    pub ok_ts: Option<u64>,
    pub size: Option<u64>,
    /// The last refusal or failure, while it lasts.
    pub error: Option<String>,
    #[serde(skip)]
    refused: Option<String>,
}

/// The latest checkpoint signed: its note text, the gateway's signature line and the cosignature
/// lines received for it.
#[derive(Clone, Debug)]
struct Latest {
    size: u64,
    root: Hash,
    text: String,
    lines: Vec<String>,
    /// How many of the lines are cosignatures of this gateway's witnesses.
    cosigned: usize,
    at: u64,
}

impl Latest {
    fn note(&self) -> String {
        format!("{}\n{}", self.text, self.lines.concat())
    }
}

#[derive(Default)]
struct Store {
    latest: Option<Latest>,
    /// Per witness: the size of the tree it cosigned last, as far as this gateway knows.
    sizes: BTreeMap<String, u64>,
    status: BTreeMap<String, TreePeerStatus>,
    /// The ledger does not extend the last checkpoint signed under this log name: why. Nothing is
    /// signed while this is set.
    forked: Option<String>,
}

pub struct TreeLog {
    pub log: String,
    peers: Vec<Peer>,
    interval_secs: u64,
    idle_secs: u64,
    timeout_secs: u64,
    store: Mutex<Store>,
    path: Option<PathBuf>,
    remote: Option<Arc<dyn RemoteLedger>>,
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The signed notes of a file that holds one or several, one after the other (empty lines between
/// them are allowed). A note ends with its last signature line.
pub fn split_notes(text: &str) -> Vec<String> {
    let (mut notes, mut cur, mut sigs): (Vec<String>, Vec<&str>, bool) = (vec![], vec![], false);
    for ln in text.split('\n') {
        let is_sig = ln.starts_with("\u{2014} ");
        if sigs && !is_sig {
            notes.push(cur.join("\n") + "\n");
            cur.clear();
            sigs = false;
        }
        if cur.is_empty() && ln.is_empty() {
            continue;
        }
        cur.push(ln);
        if is_sig && cur.contains(&"") {
            sigs = true;
        }
    }
    if cur.iter().any(|l| !l.is_empty()) {
        notes.push(cur.join("\n") + "\n");
    }
    notes
}

/// The query of `GET /v1/tree/inclusion?seq=<n>&size=<m>` (specs/16 §5), as text: a parameter
/// given twice is refused by the framework, one that is not a plain number by [`query_number`].
#[derive(Deserialize, Default, Debug)]
pub struct InclusionQuery {
    pub seq: Option<String>,
    pub size: Option<String>,
}

/// The query of `GET /v1/tree/consistency?old=<m>&new=<n>`.
#[derive(Deserialize, Default, Debug)]
pub struct ConsistencyQuery {
    pub old: Option<String>,
    pub new: Option<String>,
}

/// A size or sequence number of a query: decimal digits, no sign, no leading zero.
fn query_number(name: &str, v: Option<&str>) -> Result<Option<u64>, (u16, String)> {
    let Some(v) = v else { return Ok(None) };
    let plain = !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) && (v == "0" || !v.starts_with('0'));
    match v.parse::<u64>() {
        Ok(n) if plain => Ok(Some(n)),
        _ => Err((400, format!("{name} is not a number"))),
    }
}

/// What one witness answered to `add-checkpoint`.
enum Answer {
    /// Its cosignature line for the checkpoint sent, checked.
    Cosigned(String),
    /// 409: the size of the tree it cosigned last.
    Holds(u64),
    /// A refusal, with the HTTP status the ledger records.
    Refused(String, String),
    /// It could not be reached, or answered something else.
    Failed(String),
}

impl TreeLog {
    /// `None` when the ledger keeps no tree. `Err` when it does and `[witness] log` is not a log
    /// name (specs/16 §2), or when tree witnesses are configured without a tree.
    pub fn from_config(cfg: Option<&WitnessConfig>, audit: Option<&Arc<AuditLog>>) -> Result<Option<Arc<TreeLog>>, String> {
        let default = WitnessConfig::default();
        let cfg = cfg.unwrap_or(&default);
        let peers = parse_peers(&cfg.tree_witnesses)?;
        let Some(audit) = audit.filter(|a| a.has_tree()) else {
            return if peers.is_empty() { Ok(None) } else { Err("[witness] tree_witnesses need the ledger's tree: set [audit] tree = true".into()) };
        };
        let log = cfg.log.trim().to_string();
        if !tree::log_name_ok(&log) {
            return Err(format!("[audit] tree = true needs [witness] log: a name with a domain and a path, without spaces or '+', \
                                such as gateway.example.org/gw-1 (OAA specs/16 §2); got {log:?}"));
        }
        let path = audit.path.as_deref().map(|l| crate::audit::segments::checkpoints_path(std::path::Path::new(l)));
        let mut store = Store::default();
        // what was signed and cosigned under this name before this start
        let kept = path.as_ref().and_then(|p| std::fs::read_to_string(p).ok()).unwrap_or_default();
        for note in split_notes(&kept) {
            let Ok(cp) = tree::parse_checkpoint(&note) else { continue };
            if cp.origin != log {
                continue;
            }
            let lines: Vec<String> = note[cp.text.len() + 1..].split_inclusive('\n').map(String::from).collect();
            let mut cosigned = 0;
            for p in &peers {
                if let Ok(Some(_)) = tree::cosignature_time(&cp.text, &cp.signatures, &p.name, &p.pubkey) {
                    cosigned += 1;
                    let s = store.sizes.entry(p.name.clone()).or_insert(0);
                    *s = (*s).max(cp.size);
                }
            }
            if store.latest.as_ref().is_none_or(|l| cp.size >= l.size) {
                store.latest = Some(Latest { size: cp.size, root: cp.root, text: cp.text.clone(), lines, cosigned, at: 0 });
            }
        }
        let t = TreeLog {
            log, peers, interval_secs: cfg.interval_secs, idle_secs: cfg.idle_secs, timeout_secs: cfg.timeout_secs,
            store: Mutex::new(store), path, remote: None,
        };
        t.check_extends(audit);
        Ok(Some(Arc::new(t)))
    }

    /// The tree log Core keeps in its own process, for a gateway that talks to Core.
    pub fn remote(log: &str, r: Arc<dyn RemoteLedger>) -> Arc<TreeLog> {
        Arc::new(TreeLog {
            log: log.to_string(), peers: vec![], interval_secs: 300, idle_secs: 86_400, timeout_secs: 10,
            store: Mutex::new(Store::default()), path: None, remote: Some(r),
        })
    }

    pub fn is_remote(&self) -> bool {
        self.remote.is_some()
    }

    /// The witnesses' verifier keys, as the posture may list them (specs/16 §3).
    pub fn witness_vkeys(&self) -> Vec<String> {
        self.peers.iter().map(|p| p.vkey.clone()).collect()
    }

    /// The ledger's own verifier key for the instance key `pubkey` (hex): what a witness and a
    /// verifier are configured with.
    pub fn vkey(&self, pubkey: &str) -> Option<String> {
        tree::vkey(&self.log, &tree::hash_from_hex(pubkey)?, tree::NOTE_ED25519).ok()
    }

    /// The ledger must extend the last checkpoint signed under this log name. When it does not,
    /// the reason is kept and nothing more is signed.
    fn check_extends(&self, audit: &AuditLog) -> bool {
        let mut s = self.store.lock().unwrap_or_else(|e| e.into_inner());
        if s.forked.is_some() {
            return false;
        }
        let Some(l) = &s.latest else { return true };
        let why = match audit.tree_head() {
            Ok((size, _)) if size < l.size => Some(format!("the ledger has {size} records, fewer than the {} of the last checkpoint", l.size)),
            Ok(_) => match audit.tree_root(l.size) {
                Ok(r) if r == l.root => None,
                Ok(_) => Some(format!("the ledger's first {} records are not the ones the last checkpoint commits to", l.size)),
                Err(e) => Some(e),
            },
            Err(e) => Some(e),
        };
        if let Some(why) = why {
            eprintln!("🚨 [tree] {why}, signed under the log name {}. The ledger went back (a restore from a backup?): \
                       no checkpoint is signed under this name any more. Give the ledger a new [witness] log name and tell \
                       its witnesses (OAA specs/16 §8)", self.log);
            s.forked = Some(why);
            return false;
        }
        true
    }

    fn keep(&self, note: &str) -> bool {
        use std::io::Write;
        let Some(path) = &self.path else { return true };
        let res = std::fs::OpenOptions::new().create(true).append(true).open(path)
            .and_then(|mut f| { write!(f, "{note}\n")?; f.sync_all() });
        if let Err(e) = &res {
            eprintln!("⚠️  [tree] cannot keep a checkpoint in {} ({e})", path.display());
        }
        res.is_ok()
    }

    /// What `GET /v1/tree/checkpoint` serves: the latest checkpoint as a signed note, with the
    /// gateway's signature line and every cosignature held for it. `Err` is a 404 with its reason.
    pub fn current(&self) -> Result<String, String> {
        if let Some(r) = &self.remote {
            return r.call(json!({"op": "tree.checkpoint"}))?.as_str().map(String::from).ok_or_else(|| "no checkpoint yet".to_string());
        }
        let s = self.store.lock().unwrap_or_else(|e| e.into_inner());
        s.latest.as_ref().map(|l| l.note()).ok_or_else(|| "no checkpoint yet".to_string())
    }

    fn latest_size(&self) -> Option<u64> {
        self.store.lock().unwrap_or_else(|e| e.into_inner()).latest.as_ref().map(|l| l.size)
    }

    /// `GET /v1/tree/inclusion?seq=&size=`: the hash of the record at `seq` and the proof that it
    /// is leaf `seq` of the tree of `size` records (the latest checkpoint's when not given).
    pub fn inclusion(&self, audit: &AuditLog, seq: u64, size: Option<u64>) -> Result<Value, String> {
        if let Some(r) = &self.remote {
            return r.call(json!({"op": "tree.inclusion", "seq": seq, "size": size}));
        }
        let size = size.or_else(|| self.latest_size()).ok_or("no checkpoint yet: name a size")?;
        let (hash, proof) = audit.tree_inclusion(seq, size)?;
        Ok(json!({"log": self.log, "seq": seq, "size": size, "hash": hex::encode(hash),
                  "proof": proof.iter().map(hex::encode).collect::<Vec<_>>()}))
    }

    /// `GET /v1/tree/consistency?old=&new=`: the proof that the tree of `new` records (the latest
    /// checkpoint's when not given) has the tree of `old` records as its first leaves.
    pub fn consistency(&self, audit: &AuditLog, old: u64, new: Option<u64>) -> Result<Value, String> {
        if let Some(r) = &self.remote {
            return r.call(json!({"op": "tree.consistency", "old": old, "new": new}));
        }
        let new = new.or_else(|| self.latest_size()).ok_or("no checkpoint yet: name a size")?;
        let proof = audit.tree_consistency(old, new)?;
        Ok(json!({"log": self.log, "old": old, "new": new, "proof": proof.iter().map(hex::encode).collect::<Vec<_>>()}))
    }

    /// What `GET /v1/tree/inclusion` answers to a query as it arrived. `Err` is the HTTP status
    /// and its reason: 400 for what is asked wrongly, 404 for what the tree does not hold.
    pub fn answer_inclusion(&self, audit: &AuditLog, q: &InclusionQuery) -> Result<Value, (u16, String)> {
        let seq = query_number("seq", q.seq.as_deref())?.ok_or((400, "seq is required".to_string()))?;
        let size = query_number("size", q.size.as_deref())?;
        self.inclusion(audit, seq, size).map_err(|e| (404, e))
    }

    /// What `GET /v1/tree/consistency` answers to a query as it arrived (see [`TreeLog::answer_inclusion`]).
    pub fn answer_consistency(&self, audit: &AuditLog, q: &ConsistencyQuery) -> Result<Value, (u16, String)> {
        let old = query_number("old", q.old.as_deref())?.ok_or((400, "old is required".to_string()))?;
        let new = query_number("new", q.new.as_deref())?;
        self.consistency(audit, old, new).map_err(|e| (404, e))
    }

    pub fn status(&self) -> Value {
        if let Some(r) = &self.remote {
            return r.call(json!({"op": "tree.status"})).unwrap_or_else(|e| json!({"log": self.log, "error": e}));
        }
        let s = self.store.lock().unwrap_or_else(|e| e.into_inner());
        json!({
            "log": self.log,
            "size": s.latest.as_ref().map(|l| l.size),
            "signed_ts": s.latest.as_ref().map(|l| l.at).filter(|t| *t > 0),
            "cosignatures": s.latest.as_ref().map(|l| l.cosigned),
            "witnesses": s.status,
            "stopped": s.forked,
        })
    }

    /// The body of `POST <witness>/add-checkpoint` (c2sp.org/tlog-witness): the size the witness
    /// cosigned last, the consistency proof from it, an empty line, the checkpoint.
    pub fn submission(old: u64, proof: &[Hash], note: &str) -> String {
        use base64::Engine;
        let mut body = format!("old {old}\n");
        for h in proof {
            body.push_str(&base64::engine::general_purpose::STANDARD.encode(h));
            body.push('\n');
        }
        body.push('\n');
        body.push_str(note);
        body
    }

    /// A witness's answer, read: its cosignature must be of exactly the note text sent, made with
    /// the key pinned for it, at a time within 300 seconds of this clock (specs/16 §3).
    fn read_answer(peer: &Peer, text: &str, status: u16, content_type: &str, body: &str, t: u64) -> Answer {
        match status {
            200 => {
                let lines = match tree::parse_signature_lines(body) {
                    Ok(l) => l,
                    Err(e) => return Answer::Failed(format!("its answer is not signature lines: {e}")),
                };
                match tree::cosignature_time(text, &lines, &peer.name, &peer.pubkey) {
                    Ok(Some(ts)) if ts.abs_diff(t) <= tree::WITNESS_LEEWAY_SECS => {
                        // the line of the pinned key only: what was checked is what is kept
                        let kid = tree::hash_from_hex(&peer.pubkey).map(|k| tree::note_key_id(&peer.name, tree::NOTE_COSIGNATURE_ED25519, &k));
                        match lines.iter().find(|(n, k, _)| *n == peer.name && Some(*k) == kid) {
                            Some((n, k, sig)) => Answer::Cosigned(tree::signature_line(n, k, sig)),
                            None => Answer::Failed("no cosignature of the key pinned for it".into()),
                        }
                    }
                    Ok(Some(ts)) => Answer::Failed(format!("its cosignature is dated {ts}, more than {} s from this clock ({t})", tree::WITNESS_LEEWAY_SECS)),
                    Ok(None) => Answer::Failed("its answer holds no cosignature of the key pinned for it".into()),
                    Err(e) => Answer::Failed(e),
                }
            }
            409 if content_type.starts_with("text/x.tlog.size") => match body.trim_end_matches('\n').parse::<u64>() {
                Ok(n) => Answer::Holds(n),
                Err(_) => Answer::Refused("409".into(), "HTTP 409 without the size it holds".into()),
            },
            400 | 403 | 404 | 409 | 422 => Answer::Refused(status.to_string(), format!("HTTP {status}: {}", body.trim().chars().take(200).collect::<String>())),
            other => Answer::Failed(format!("HTTP {other}")),
        }
    }

    /// Ask one witness for its cosignature of `note` (text `text`, size `size`). A witness that
    /// holds another size than this gateway thought says which (409); the proof is then made from
    /// that size, once.
    async fn ask(&self, client: &reqwest::Client, audit: &AuditLog, peer: &Peer, size: u64, text: &str, note: &str, mut old: u64, t: u64) -> Answer {
        for attempt in 0..2 {
            if old > size {
                return Answer::Refused("409".into(), format!("it holds a tree of {old} records, larger than this ledger's {size}"));
            }
            let proof = match audit.tree_consistency(old, size) {
                Ok(p) => p,
                Err(e) => return Answer::Failed(e),
            };
            let res = client.post(format!("{}/add-checkpoint", peer.url))
                .header("content-type", "text/plain; charset=utf-8")
                .body(Self::submission(old, &proof, note)).send().await;
            let r = match res {
                Ok(r) => r,
                Err(e) => return Answer::Failed(e.to_string()),
            };
            let status = r.status().as_u16();
            let ctype = r.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
            let body = match r.text().await {
                Ok(b) => b,
                Err(e) => return Answer::Failed(format!("HTTP {status}: {e}")),
            };
            match Self::read_answer(peer, text, status, &ctype, &body, t) {
                Answer::Holds(n) if attempt == 0 && n != old => old = n,
                Answer::Holds(n) => return Answer::Refused("409".into(), format!("HTTP 409: it holds size {n}")),
                other => return other,
            }
        }
        Answer::Failed("no answer".into())
    }

    /// One round, when it is due: sign the checkpoint of the tree as it is, keep it, ask every
    /// witness for its cosignature. Returns whether a checkpoint was signed.
    pub async fn round(&self, key: &InstanceKey, audit: &AuditLog, client: &reqwest::Client) -> bool {
        let Ok((size, root)) = audit.tree_head() else { return false };
        if size == 0 || !self.check_extends(audit) {
            return false;
        }
        let t = now();
        let (due, olds) = {
            let s = self.store.lock().unwrap_or_else(|e| e.into_inner());
            let due = match &s.latest {
                None => true,
                Some(l) => {
                    let moved = l.size != size;
                    // no witness cosigned the last one: again after the interval, not the idle period
                    let unanswered = !self.peers.is_empty() && l.cosigned == 0;
                    ((moved || unanswered) && t.saturating_sub(l.at) >= self.interval_secs) || t.saturating_sub(l.at) >= self.idle_secs
                }
            };
            (due, s.sizes.clone())
        };
        if !due {
            return false;
        }
        let note = match tree::sign_checkpoint(key, &self.log, size, &root) {
            Ok(n) => n,
            Err(e) => {
                eprintln!("🚨 [tree] no checkpoint signed: {e}");
                return false;
            }
        };
        let text = tree::checkpoint_text(&self.log, size, &root);
        let own = note[text.len() + 1..].to_string();
        {
            // signed means kept: on disk before it is shown or sent to anyone
            let mut s = self.store.lock().unwrap_or_else(|e| e.into_inner());
            let moved = s.latest.as_ref().is_none_or(|l| l.size != size);
            if moved && !self.keep(&note) {
                return false;
            }
            if moved {
                s.latest = Some(Latest { size, root, text: text.clone(), lines: vec![own.clone()], cosigned: 0, at: t });
            } else if let Some(l) = s.latest.as_mut() {
                l.at = t;
            }
        }
        if self.peers.is_empty() {
            return true;
        }
        let asks = self.peers.iter().map(|p| {
            let old = olds.get(&p.name).copied().unwrap_or(0);
            let (text, note) = (&text, &note);
            async move { (p, self.ask(client, audit, p, size, text, note, old, t).await) }
        });
        let answers = futures::future::join_all(asks).await;
        let mut cosigs: Vec<String> = vec![];
        let mut refusals: Vec<(String, String)> = vec![];
        {
            let mut s = self.store.lock().unwrap_or_else(|e| e.into_inner());
            for (peer, a) in answers {
                let st = s.status.entry(peer.name.clone()).or_default();
                match a {
                    Answer::Cosigned(line) => {
                        st.ok_ts = Some(t);
                        st.size = Some(size);
                        st.error = None;
                        st.refused = None;
                        cosigs.push(line);
                        s.sizes.insert(peer.name.clone(), size);
                    }
                    Answer::Refused(code, msg) => {
                        eprintln!("⚠️  [tree] {}: checkpoint of {size} records not cosigned: {msg}", peer.name);
                        // a refusal is on the ledger, once while it lasts: it says a witness holds
                        // another history of this log, or does not know it
                        if st.refused.as_deref() != Some(code.as_str()) {
                            refusals.push((peer.name.clone(), code.clone()));
                            st.refused = Some(code);
                        }
                        st.error = Some(msg);
                    }
                    Answer::Holds(_) => {}
                    Answer::Failed(msg) => {
                        eprintln!("⚠️  [tree] {}: checkpoint of {size} records not cosigned: {msg}", peer.name);
                        st.error = Some(msg);
                    }
                }
            }
            if let Some(l) = s.latest.as_mut().filter(|l| l.size == size && l.root == root) {
                if !cosigs.is_empty() {
                    l.lines = std::iter::once(own.clone()).chain(cosigs.iter().cloned()).collect();
                    l.cosigned = cosigs.len();
                }
            }
        }
        if !cosigs.is_empty() {
            // the checkpoint with its cosignatures; the bare one kept above stays in the file
            self.keep(&format!("{text}\n{own}{}", cosigs.concat()));
        }
        for (name, code) in refusals {
            audit.record(Entry::new(WITNESS_REFUSED, "warn").agent("gateway").decision(&code)
                .detail(&format!("witness={} tree_size={size}", crate::audit::detail_token(&name))));
        }
        true
    }
}

/// Sign and send checkpoints for the life of the gateway (specs/16 §3: at least every 300 seconds
/// while the ledger grows, at least once a day while it does not).
pub async fn run(t: Arc<TreeLog>, key: Arc<InstanceKey>, audit: Arc<AuditLog>) {
    if t.is_remote() {
        return;
    }
    let client = match reqwest::Client::builder().timeout(std::time::Duration::from_secs(t.timeout_secs))
        .redirect(reqwest::redirect::Policy::none()).build() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("🚨 [tree] no HTTP client ({e}); checkpoints are signed and not sent");
            reqwest::Client::new()
        }
    };
    match t.peers.len() {
        0 => println!("🌳 Tree: checkpoints of log {} are signed and served; no tree witness is configured", t.log),
        _ => println!("🌳 Tree witnesses: {} for log {} (every {} s while the ledger grows)",
                      t.peers.iter().map(|p| p.name.as_str()).collect::<Vec<_>>().join(", "), t.log, t.interval_secs),
    }
    if let Some(v) = t.vkey(&key.public_hex()) {
        println!("🌳 Tree: this ledger's verifier key, for witnesses and verifiers: {v}");
    }
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(15));
    loop {
        tick.tick().await;
        t.round(&key, &audit, &client).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::AuditConfig;
    use ed25519_dalek::{Signer, SigningKey};

    fn rig(name: &str) -> (std::path::PathBuf, Arc<InstanceKey>, AuditConfig) {
        let d = std::env::temp_dir().join(format!("malgra-treelog-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let cfg = AuditConfig { enabled: true, file: d.join("audit.jsonl").to_str().unwrap().to_string(), stdout: false, fsync: false, tree: true, ..Default::default() };
        (d, Arc::new(InstanceKey::from_seed([3; 32])), cfg)
    }

    fn wcfg(log: &str, peers: Vec<TreeWitnessPeer>) -> WitnessConfig {
        WitnessConfig { log: log.into(), tree_witnesses: peers, ..Default::default() }
    }

    /// A witness as c2sp.org/tlog-witness describes it, in a few lines: what the gateway's side is
    /// tested against here (the reference witness of OAA is tested against it over HTTP).
    struct TestWitness {
        name: String,
        sk: SigningKey,
        size: u64,
        root: Hash,
        log_key: String,
    }

    impl TestWitness {
        fn new(name: &str, seed: u8, log_key: &str) -> TestWitness {
            TestWitness { name: name.into(), sk: SigningKey::from_bytes(&[seed; 32]), size: 0, root: tree::empty_root(), log_key: log_key.into() }
        }
        fn peer(&self) -> TreeWitnessPeer {
            TreeWitnessPeer { url: "https://w.example".into(), vkey: tree::vkey(&self.name, &self.sk.verifying_key().to_bytes(), tree::NOTE_COSIGNATURE_ED25519).unwrap() }
        }
        /// (status, content type, body)
        fn add_checkpoint(&mut self, body: &str, t: u64) -> (u16, &'static str, String) {
            use base64::Engine;
            let (head, note) = body.split_once("\n\n").unwrap();
            let mut lines = head.split('\n');
            let old: u64 = lines.next().unwrap().strip_prefix("old ").unwrap().parse().unwrap();
            let proof: Vec<Hash> = lines.map(|l| base64::engine::general_purpose::STANDARD.decode(l).unwrap().try_into().unwrap()).collect();
            let cp = tree::parse_checkpoint(note).unwrap();
            if tree::checkpoint_log_key(&cp, &[self.log_key.clone()]).is_err() {
                return (403, "text/plain", "not signed by the log\n".into());
            }
            if old > cp.size {
                return (400, "text/plain", "old is larger\n".into());
            }
            if old != self.size {
                return (409, "text/x.tlog.size", format!("{}\n", self.size));
            }
            if !tree::verify_consistency(old, cp.size, &self.root, &cp.root, &proof) {
                return (422, "text/plain", "does not extend\n".into());
            }
            (self.size, self.root) = (cp.size, cp.root);
            let mut sig = t.to_be_bytes().to_vec();
            sig.extend_from_slice(&self.sk.sign(&tree::cosignature_message(t, &cp.text)).to_bytes());
            let kid = tree::note_key_id(&self.name, tree::NOTE_COSIGNATURE_ED25519, &self.sk.verifying_key().to_bytes());
            (200, "text/plain", tree::signature_line(&self.name, &kid, &sig))
        }
    }

    fn peer_of(t: &TreeLog, i: usize) -> Peer {
        t.peers[i].clone()
    }

    #[test]
    fn config_rules() {
        let w = TestWitness::new("w1.example/witness", 9, "");
        let (d, key, acfg) = rig("config");
        let log = AuditLog::from_config(&acfg, Some(key.clone())).unwrap();
        let plain = AuditLog::from_config(&AuditConfig { tree: false, file: d.join("other.jsonl").to_str().unwrap().into(), ..acfg.clone() }, Some(key.clone())).unwrap();
        assert!(TreeLog::from_config(None, Some(&plain)).unwrap().is_none(), "no tree, no tree log");
        assert!(TreeLog::from_config(Some(&wcfg("gw.example/1", vec![w.peer()])), Some(&plain)).is_err(), "witnesses need the tree");
        assert!(TreeLog::from_config(None, Some(&log)).is_err(), "a tree needs a log name");
        for bad in ["gw", "gw.example", "gw/1", "gw.example/a b", "gw.example/a+b"] {
            assert!(TreeLog::from_config(Some(&wcfg(bad, vec![])), Some(&log)).is_err(), "{bad}");
        }
        let t = TreeLog::from_config(Some(&wcfg("gw.example/1", vec![w.peer()])), Some(&log)).unwrap().unwrap();
        assert_eq!(t.witness_vkeys(), vec![w.peer().vkey]);
        assert_eq!(t.vkey(&key.public_hex()).unwrap(), tree::vkey("gw.example/1", &tree::hash_from_hex(&key.public_hex()).unwrap(), tree::NOTE_ED25519).unwrap());
        // one key is one witness; a witness key is a cosignature key; https
        let again = TreeWitnessPeer { url: "https://other.example".into(), vkey: w.peer().vkey };
        assert!(check_peers(&[w.peer(), again]).is_err());
        let as_log_key = TreeWitnessPeer { url: "https://w.example".into(), vkey: tree::vkey("w.example/x", &[7; 32], tree::NOTE_ED25519).unwrap() };
        assert!(check_peers(&[as_log_key]).unwrap_err().contains("0x04"));
        assert!(check_peers(&[TreeWitnessPeer { url: "http://w.example".into(), ..w.peer() }]).is_err());
        assert!(check_peers(&[TreeWitnessPeer { url: "http://127.0.0.1:9/".into(), ..w.peer() }]).is_ok());
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn a_file_of_notes_is_split_as_the_reference_does() {
        let text = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/oaa/tree/checkpoints.txt")).unwrap();
        let notes = split_notes(&text);
        assert_eq!(notes.len(), 3);
        let sizes: Vec<u64> = notes.iter().map(|n| tree::parse_checkpoint(n).unwrap().size).collect();
        assert_eq!(sizes, vec![5, 8, 13]);
        assert_eq!(split_notes(&notes.concat()).len(), 3, "also without empty lines between them");
    }

    /// The whole exchange, without the network: the submission the gateway would post is given to
    /// a witness, and the witness's answer to the code that reads it.
    #[tokio::test]
    async fn checkpoints_are_signed_kept_and_cosigned() {
        let (d, key, acfg) = rig("round");
        let log = AuditLog::from_config(&acfg, Some(key.clone())).unwrap();
        for _ in 0..5 {
            log.record(Entry::new("x", "ok"));
        }
        let mut w = TestWitness::new("w1.example/witness", 9, &key.public_hex());
        let t = TreeLog::from_config(Some(&wcfg("gw.example/1", vec![w.peer()])), Some(&log)).unwrap().unwrap();
        assert!(t.current().is_err(), "nothing signed yet");
        // a round signs and keeps the checkpoint (the witness cannot be reached here)
        let client = reqwest::Client::builder().timeout(std::time::Duration::from_millis(200)).build().unwrap();
        assert!(t.round(&key, &log, &client).await);
        let note = t.current().unwrap();
        let cp = tree::parse_checkpoint(&note).unwrap();
        tree::check_oaa_checkpoint(&cp).unwrap();
        assert_eq!((cp.size, cp.root, cp.origin.as_str()), (5, log.tree_root(5).unwrap(), "gw.example/1"));
        assert_eq!(tree::checkpoint_log_key(&cp, &[key.public_hex()]).unwrap(), key.public_hex());
        let kept = std::fs::read_to_string(d.join("audit.checkpoints.txt")).unwrap();
        assert_eq!(split_notes(&kept), vec![note.clone()]);
        assert!(!t.round(&key, &log, &client).await, "not due again at once");
        // the witness's side of it
        let p = peer_of(&t, 0);
        let now = now();
        let body = TreeLog::submission(0, &log.tree_consistency(0, 5).unwrap(), &note);
        let (status, ctype, answer) = w.add_checkpoint(&body, now);
        let line = match TreeLog::read_answer(&p, &cp.text, status, ctype, &answer, now) {
            Answer::Cosigned(l) => l,
            _ => panic!("not cosigned: {status} {answer}"),
        };
        assert_eq!(line, answer);
        let both = tree::parse_checkpoint(&format!("{note}{line}")).unwrap();
        assert_eq!(tree::cosignature_time(&both.text, &both.signatures, &p.name, &p.pubkey).unwrap(), Some(now));
        // a cosignature of another checkpoint, of another key, or dated far from this clock is not kept
        let other = tree::checkpoint_text("gw.example/1", 4, &log.tree_root(4).unwrap());
        assert!(matches!(TreeLog::read_answer(&p, &other, 200, "text/plain", &answer, now), Answer::Failed(_)));
        let stranger = Peer { pubkey: "11".repeat(32), ..p.clone() };
        assert!(matches!(TreeLog::read_answer(&stranger, &cp.text, 200, "text/plain", &answer, now), Answer::Failed(_)));
        assert!(matches!(TreeLog::read_answer(&p, &cp.text, 200, "text/plain", &answer, now + 301), Answer::Failed(_)));
        assert!(matches!(TreeLog::read_answer(&p, &cp.text, 200, "text/plain", "junk", now), Answer::Failed(_)));
        // the ledger grows: the witness is told the size it holds, and refuses a stale or wrong one
        for _ in 0..4 {
            log.record(Entry::new("x", "ok"));
        }
        let note9 = tree::sign_checkpoint(&key, "gw.example/1", 9, &log.tree_root(9).unwrap()).unwrap();
        let stale = TreeLog::submission(0, &[], &note9);
        let (status, ctype, answer) = w.add_checkpoint(&stale, now);
        assert!(matches!(TreeLog::read_answer(&p, "", status, ctype, &answer, now), Answer::Holds(5)));
        let good = TreeLog::submission(5, &log.tree_consistency(5, 9).unwrap(), &note9);
        let wrong = TreeLog::submission(5, &log.tree_consistency(4, 9).unwrap(), &note9);
        let (status, ctype, answer) = w.add_checkpoint(&wrong, now);
        assert!(matches!(TreeLog::read_answer(&p, "", status, ctype, &answer, now), Answer::Refused(c, _) if c == "422"));
        assert_eq!(w.add_checkpoint(&good, now).0, 200);
        // signed with another key: 403, a refusal the ledger records
        let forged = tree::sign_checkpoint(&InstanceKey::from_seed([4; 32]), "gw.example/1", 9, &log.tree_root(9).unwrap()).unwrap();
        let (status, ctype, answer) = w.add_checkpoint(&TreeLog::submission(9, &[], &forged), now);
        assert!(matches!(TreeLog::read_answer(&p, "", status, ctype, &answer, now), Answer::Refused(c, _) if c == "403"));
        assert!(matches!(TreeLog::read_answer(&p, "", 503, "text/plain", "", now), Answer::Failed(_)));
        // what a gateway serves
        let inc = t.inclusion(&log, 3, None).unwrap();
        assert_eq!((inc["log"].as_str(), inc["seq"].as_u64(), inc["size"].as_u64()), (Some("gw.example/1"), Some(3), Some(5)));
        let proof: Vec<Hash> = inc["proof"].as_array().unwrap().iter().map(|h| tree::hash_from_hex(h.as_str().unwrap()).unwrap()).collect();
        assert!(tree::verify_inclusion(&tree::hash_from_hex(inc["hash"].as_str().unwrap()).unwrap(), 3, 5, &proof, &cp.root));
        let con = t.consistency(&log, 5, Some(9)).unwrap();
        assert_eq!((con["old"].as_u64(), con["new"].as_u64(), con["proof"].as_array().map(|a| a.len() > 0)), (Some(5), Some(9), Some(true)));
        assert!(t.inclusion(&log, 9, Some(9)).is_err() && t.inclusion(&log, 0, Some(10)).is_err() && t.consistency(&log, 6, Some(5)).is_err());
        drop(t);
        // a restart reads what was kept: the latest checkpoint is served again
        let t = TreeLog::from_config(Some(&wcfg("gw.example/1", vec![w.peer()])), Some(&log)).unwrap().unwrap();
        assert_eq!(t.current().unwrap(), note);
        assert!(t.status()["stopped"].is_null());
        std::fs::remove_dir_all(&d).ok();
    }

    #[tokio::test]
    async fn a_ledger_that_went_back_signs_nothing_under_its_old_name() {
        let (d, key, acfg) = rig("restore");
        let client = reqwest::Client::new();
        let log = AuditLog::from_config(&acfg, Some(key.clone())).unwrap();
        for _ in 0..4 {
            log.record(Entry::new("x", "ok"));
        }
        let backup = std::fs::read_to_string(&acfg.file).unwrap();
        for _ in 0..3 {
            log.record(Entry::new("x", "ok"));
        }
        let t = TreeLog::from_config(Some(&wcfg("gw.example/1", vec![])), Some(&log)).unwrap().unwrap();
        assert!(t.round(&key, &log, &client).await);
        let signed = t.current().unwrap();
        assert_eq!(tree::parse_checkpoint(&signed).unwrap().size, 7);
        drop((t, log));
        // the ledger is restored from the backup and goes on differently
        std::fs::write(&acfg.file, backup).unwrap();
        let log = AuditLog::from_config(&acfg, Some(key.clone())).unwrap();
        for _ in 0..6 {
            log.record(Entry::new("y", "ok"));
        }
        assert_eq!(log.tree_head().unwrap().0, 10);
        let t = TreeLog::from_config(Some(&wcfg("gw.example/1", vec![])), Some(&log)).unwrap().unwrap();
        assert!(!t.round(&key, &log, &client).await, "a second history under one name is never signed");
        assert!(t.status()["stopped"].is_string());
        assert_eq!(t.current().unwrap(), signed, "what was signed stays served");
        // under a new name it is an ordinary ledger, from its first record
        let t2 = TreeLog::from_config(Some(&wcfg("gw.example/1-r1", vec![])), Some(&log)).unwrap().unwrap();
        assert!(t2.round(&key, &log, &client).await);
        let cp = tree::parse_checkpoint(&t2.current().unwrap()).unwrap();
        assert_eq!((cp.origin.as_str(), cp.size), ("gw.example/1-r1", 10));
        // both names' checkpoints are in the file
        assert_eq!(split_notes(&std::fs::read_to_string(d.join("audit.checkpoints.txt")).unwrap()).len(), 2);
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn a_front_gets_no_signature_over_a_note_it_chooses() {
        // what a front can ask Core for: none of it takes a note, a size or a root to sign
        let msg = tree::checkpoint_text("gw.example/1", 3, &[1; 32]);
        assert!(crate::attest::check_front_message(msg.as_bytes()).is_err());
        assert!(crate::attest::check_front_message(&tree::cosignature_message(1, &msg)).is_err());
        assert!(crate::attest::check_front_document("statement", &json!({"kind": "checkpoint", "origin": "gw.example/1"})).is_err());
    }
}
