//! Structured audit log (roadmap Pillar E). Append-only JSONL to a file (and stdout), recording the
//! who/what/why of sensitive actions — credential vending especially — across
//! human + agent + purpose + target. **Never records secret or credential values**, only handles and
//! metadata.

pub mod segments;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Deserialize, Clone)]
pub struct AuditConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Path to the JSONL audit file. Empty → stdout only.
    #[serde(default)]
    pub file: String,
    /// Also echo entries to stdout.
    #[serde(default = "default_true")]
    pub stdout: bool,
    /// Force each record to disk (fsync) before the chain advances, so a receipt never pins a
    /// record a host crash could still lose (OAA specs/01 §3: "written" means on stable storage).
    /// On by default; switch it off only on a test rig.
    #[serde(default = "default_true")]
    pub fsync: bool,
    /// What a governed request meets while the ledger cannot be written: `serve` (the request is
    /// served and the lost records are counted) or `refuse` (503 `audit_unavailable` until the
    /// ledger writes again). Either way the first record after the gap is `ledger_recovered`.
    #[serde(default = "default_on_failure")]
    pub on_failure: String,
    /// The operator's stated retention period in days. A statement for the signed posture
    /// (`audit.retention_days`): the gateway deletes nothing.
    #[serde(default)]
    pub retention_days: Option<u64>,
    /// The operator's statement of the reference time source the host clock follows, for the
    /// signed posture (`audit.time_source`).
    #[serde(default)]
    pub time_source: Option<String>,
    /// Delete records older than `retention_days` (OAA specs/12): whole closed monthly segments,
    /// recorded first (`ledger_pruned`, `tenant_pruned`). Off by default: then `retention_days` is
    /// only a statement.
    #[serde(default)]
    pub prune: bool,
    /// While true nothing is deleted (an investigation, a dispute, an authority's request).
    #[serde(default)]
    pub retention_hold: bool,
    /// TEST RIGS ONLY: shift the ledger's clock by this many seconds (conformance runs a month or a
    /// year in minutes). Configuration like any other (config_hash follows it) and shown in the
    /// signed posture whenever it is set, so a ledger written under it cannot pass as a real one.
    #[serde(default)]
    pub test_clock_offset_secs: Option<i64>,
    /// Keep the ledger's Merkle tree (OAA 1.3, specs/16): every record's hash in `<stem>.tree`
    /// next to the ledger, kept when records are deleted, so the gateway can sign tree checkpoints
    /// and prove that a record is in the ledger and that the ledger only grew. Off by default.
    #[serde(default)]
    pub tree: bool,
}

fn default_true() -> bool {
    true
}

fn default_on_failure() -> String {
    "serve".to_string()
}

impl Default for AuditConfig {
    fn default() -> Self {
        AuditConfig {
            enabled: false, file: String::new(), stdout: true, fsync: true, on_failure: default_on_failure(),
            retention_days: None, time_source: None, prune: false, retention_hold: false, test_clock_offset_secs: None, tree: false,
        }
    }
}

impl AuditConfig {
    /// `on_failure` is `serve` or `refuse`; anything else is a typo that must not start a gateway.
    pub fn check(&self) -> Result<(), String> {
        match self.on_failure.as_str() {
            "serve" | "refuse" => {}
            other => return Err(format!("[audit] on_failure = \"{other}\": use \"serve\" or \"refuse\"")),
        }
        if self.prune {
            if self.retention_days.unwrap_or(0) == 0 {
                return Err("[audit] prune = true needs retention_days (at least 1): the period records are kept".to_string());
            }
            if self.file.is_empty() {
                return Err("[audit] prune = true needs a ledger file".to_string());
            }
        }
        if self.tree && self.enabled && self.file.is_empty() {
            return Err("[audit] tree = true needs a ledger file".to_string());
        }
        Ok(())
    }
}

/// One audit record. Builder-style; fields default to null/empty and are filled as relevant.
#[derive(Default, Serialize, Deserialize, Clone, Debug)]
pub struct Entry {
    pub action: String,
    pub agent_id: Option<String>,
    pub on_behalf_of: Option<String>,
    pub purpose: Option<String>,
    pub target: Option<String>,
    pub role: Option<String>,
    pub handle: Option<String>,
    pub decision: Option<String>,
    pub result: String,
    pub detail: Option<String>,
    /// Tenant the caller belongs to (from the profile resolver), for multi-tenant ledgers.
    pub tenant: Option<String>,
    /// Governance profile the request ran under (absent = the global governance).
    pub profile: Option<String>,
    /// Caller tag `sha256:<16 hex>` — a short prefix of the credential hash, never the credential.
    pub caller: Option<String>,
    /// Correlation id shared by every record one request produces, so a reader can group
    /// "this prompt was tokenized AND then blocked" without guessing from timestamps.
    pub request: Option<String>,
    /// Further named fields of a record type that has them (a key rotation names two keys).
    pub extra: Vec<(String, Value)>,
}

impl Entry {
    pub fn new(action: &str, result: &str) -> Self {
        // OAA specs/01 §2: results are ok, warn, deny, error (and withheld, specs/10 §7). Older
        // call sites said success / blocked / denied / warning (written as such before 1.52); since 1.58
        // none does, and the mapping stays for any that would.
        let result = match result {
            "success" => "ok",
            "blocked" | "denied" => "deny",
            "warning" => "warn",
            r => r,
        };
        Entry { action: action.to_string(), result: result.to_string(), ..Default::default() }
    }
    pub fn agent(mut self, v: &str) -> Self {
        self.agent_id = Some(v.to_string());
        self
    }
    pub fn request(mut self, v: &str) -> Self {
        self.request = Some(v.to_string());
        self
    }
    pub fn on_behalf_of(mut self, v: &str) -> Self {
        self.on_behalf_of = Some(v.to_string());
        self
    }
    pub fn purpose(mut self, v: &str) -> Self {
        self.purpose = Some(v.to_string());
        self
    }
    pub fn target(mut self, v: &str) -> Self {
        self.target = Some(v.to_string());
        self
    }
    pub fn role(mut self, v: &str) -> Self {
        self.role = Some(v.to_string());
        self
    }
    pub fn handle(mut self, v: &str) -> Self {
        self.handle = Some(v.to_string());
        self
    }
    pub fn decision(mut self, v: &str) -> Self {
        self.decision = Some(v.to_string());
        self
    }
    pub fn detail(mut self, v: &str) -> Self {
        self.detail = Some(v.to_string());
        self
    }
    pub fn tenant(mut self, v: &str) -> Self {
        self.tenant = Some(v.to_string());
        self
    }
    pub fn profile(mut self, v: &str) -> Self {
        self.profile = Some(v.to_string());
        self
    }
    pub fn caller(mut self, v: &str) -> Self {
        self.caller = Some(v.to_string());
        self
    }
    /// A further named field. It cannot replace one of the standard fields.
    pub fn field(mut self, name: &str, v: Value) -> Self {
        self.extra.push((name.to_string(), v));
        self
    }

    fn to_json(&self, ts: u64) -> Value {
        let mut rec = self.standard_json(ts);
        if let Some(obj) = rec.as_object_mut() {
            for (k, v) in &self.extra {
                if !obj.contains_key(k) && !matches!(k.as_str(), "seq" | "prev" | "prev_ts" | "hash" | "sig" | "tseq" | "tprev" | "tprev_seq" | "tprev_ts") {
                    obj.insert(k.clone(), v.clone());
                }
            }
        }
        rec
    }

    fn standard_json(&self, ts: u64) -> Value {
        json!({
            "ts": ts,
            "action": self.action,
            "agent_id": self.agent_id,
            "on_behalf_of": self.on_behalf_of,
            "purpose": self.purpose,
            "target": self.target,
            "role": self.role,
            "handle": self.handle,
            "decision": self.decision,
            "result": self.result,
            "detail": self.detail,
            "tenant": self.tenant,
            "profile": self.profile,
            "caller": self.caller,
            "req": self.request,
        })
    }
}

pub struct AuditLog {
    file: Option<Mutex<std::fs::File>>,
    /// On-disk ledger path (`None` = stdout only); the export endpoint reads the file independently.
    pub path: Option<String>,
    stdout: bool,
    /// fsync each record before the chain advances (AuditConfig::fsync).
    fsync: bool,
    /// Instance signing key — when present, each record is ed25519-signed (tamper-proof + third-party
    /// verifiable). When absent, records are still hash-chained (tamper-evident).
    key: Option<Arc<crate::attest::InstanceKey>>,
    /// The chain heads. Continue across restarts from the file.
    head: Mutex<Head>,
    /// `[audit] on_failure = "refuse"`: governed requests are refused while the ledger cannot be written.
    refuse: bool,
    /// How the ledger ended before this start: `first` (empty), `clean` (its last record is
    /// `gateway_stopped`) or `unclean`. Named by the `gateway_started` record.
    prior: &'static str,
    /// Rate limits for `auth_failed` records, so refusals cannot flood the ledger.
    auth_fail: Mutex<AuthFailLimiter>,
    /// Exports counted but not yet recorded (`audit_exported` is written once per day and filter).
    exports: Mutex<ExportTally>,
    /// `[audit] prune`: the period in days when the gateway deletes, `None` when it only states one.
    prune_days: Option<u64>,
    /// `[audit] retention_hold`: nothing is deleted while set.
    hold: bool,
    /// When deletion was last considered; held while a deletion runs, so two never overlap.
    prune_checked: Mutex<u64>,
    /// The ledger is Core's, in another process: records and the head go over its socket. The
    /// file (`path`) is read here for exports, never written.
    remote: Option<Arc<dyn RemoteLedger>>,
    /// `[audit] tree`: the hashes of every record, as a Merkle tree (OAA specs/16). Locked after
    /// the head, never before it.
    tree: Option<Mutex<crate::tree::TreeStore>>,
    /// `[audit] tree` is set (the tree itself may have failed to open: then nothing is deleted).
    tree_wanted: bool,
    /// The key a rotation record is being written for: it signs the record too (`possession`,
    /// OAA specs/01 §7.4). Set only while [`rotate_instance_key_with`] writes that record.
    possessor: Mutex<Option<Arc<crate::attest::InstanceKey>>>,
}

/// The ledger kept by Core in another process (see `malgra_core::client`): one JSON operation in,
/// its answer out.
pub trait RemoteLedger: Send + Sync {
    fn call(&self, op: Value) -> Result<Value, String>;
}

/// What a gateway needs to know of Core's ledger.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct RemoteLedgerInfo {
    /// The ledger file, read for exports (Core writes it).
    pub path: Option<String>,
    pub prior: String,
    pub on_failure: String,
    pub fsync: bool,
}

/// Actions only Core writes. A gateway that hands Core its records cannot write them: key
/// rotations teach verifiers a new key, deletions and restores explain gaps, and
/// `inference_allowed` states what Core forwarded.
pub const CORE_ONLY_ACTIONS: &[&str] = &[
    crate::attest::KEY_ROTATED, crate::attest::KEY_COMMITTED, LEDGER_PRUNED, TENANT_PRUNED, LEDGER_RESTORED, LEDGER_RECOVERED,
    "witness_refused", "inference_allowed", CORE_STARTED, CORE_STOPPED,
];

/// Core started and stopped in a process of its own ([`crate::server::serve`]).
pub const CORE_STARTED: &str = "core_started";
pub const CORE_STOPPED: &str = "core_stopped";

/// How the ledger ended: `clean_stop` after `gateway_stopped`, and after Core's own `core_stopped`
/// unless a gateway in front of it had not stopped (it writes `gateway_stopped` before Core
/// stops). Key rotations and Core's start leave it as it was; any other record means work was
/// going on.
fn note_lifecycle(head: &mut Head, action: &str) {
    match action {
        GATEWAY_STARTED => {
            head.gateway_running = true;
            head.clean_stop = false;
        }
        GATEWAY_STOPPED => {
            head.gateway_running = false;
            head.clean_stop = true;
        }
        CORE_STOPPED => head.clean_stop = !head.gateway_running,
        crate::attest::KEY_ROTATED | crate::attest::KEY_COMMITTED | CORE_STARTED => {}
        _ => head.clean_stop = false,
    }
}

/// May Core write `entry` for a gateway? Not one of [`CORE_ONLY_ACTIONS`].
pub fn check_front_entry(entry: &Entry) -> Result<(), String> {
    if CORE_ONLY_ACTIONS.contains(&entry.action.as_str()) {
        return Err(format!("only Core writes {} records", entry.action));
    }
    Ok(())
}

/// How often deletion is considered (and once right after start).
pub const PRUNE_CHECK_SECS: u64 = 86_400;
pub const LEDGER_PRUNED: &str = "ledger_pruned";
pub const TENANT_PRUNED: &str = "tenant_pruned";
/// OAA specs/01 §3.1: the first record after a restore from a backup.
pub const LEDGER_RESTORED: &str = "ledger_restored";

/// What one deletion did.
#[derive(Debug, Clone)]
pub struct PruneDone {
    /// The first record held now (the cut).
    pub cut: u64,
    pub records: u64,
    pub segments: usize,
    pub tenants: usize,
    pub older_part: bool,
}

/// The heads of the ledger's chains, kept under one lock so that file order, `seq` order and every
/// tenant's `tseq` order agree.
struct Head {
    next_seq: u64,
    last_hash: String,
    /// Per tenant: `(next tseq, hash of that tenant's last record)`. Every record that names a
    /// tenant carries `tseq` (its position among that tenant's records) and `tprev` (the hash of
    /// the tenant's previous record), so one tenant's records form a chain of their own: a slice
    /// with a record left out no longer verifies (OAA specs/01 §5.3).
    /// The third and fourth values are the global `seq` and the `ts` of that record: the next
    /// record of the tenant names them as `tprev_seq` and `tprev_ts`, so that a ledger whose older
    /// records were deleted can still show that nothing of a tenant is missing after the cut
    /// (`None` before the tenant's first record).
    tenants: HashMap<String, (u64, String, Option<u64>, Option<u64>)>,
    /// The `ts` of the last record written: a record's `ts` never goes back along the ledger,
    /// also when the host clock steps back.
    last_ts: u64,
    /// The `ts` of the last record exactly as written: the next record names it as `prev_ts`
    /// (OAA specs/01 §2). In an older ledger `ts` may have stepped back, so this is not `last_ts`.
    last_rec_ts: Option<u64>,
    /// The ledger's `key_rotated` records, in order: the instance's key history. A rotation
    /// happens while the gateway is stopped, so what was read at start is all of it.
    rotations: Vec<Value>,
    /// Records that could not be written since the ledger last wrote one, and when the first of
    /// them failed. While `lost > 0` the ledger is unhealthy; the next record that can be
    /// written is preceded by `ledger_recovered`.
    lost: u64,
    lost_since: u64,
    /// The ledger, as far as read and written, ends with a clean stop ([`note_lifecycle`]).
    clean_stop: bool,
    /// A gateway started and has not stopped since.
    gateway_running: bool,
    /// The `seq` of the first record held: 0 until something was deleted (specs/12 §7).
    first_seq: u64,
    /// The active segment's first record: its `seq` and the month of its `ts` (segments::month_index).
    /// `None` while the active file holds no record.
    active: Option<(u64, u64)>,
    /// specs/12 §3.1: the `seq` of the first record written under specs/12 §3 (the first that
    /// carries `prev_ts`), when records written before it are (or were) in the ledger; or what the
    /// deletions that reached into the older part name as `older_part_end`.
    older_part_end: Option<u64>,
    /// A record with `prev_ts` was seen (the older part ends at the first one).
    prev_ts_seen: bool,
    /// The highest `seq` of a tenant record held that lacks `tprev_seq`/`tprev_ts`.
    fieldless_max: Option<u64>,
    /// The highest `seq` of a record held that lacks `prev_ts` (specs/12 §3).
    no_prev_ts_max: Option<u64>,
    /// The last `audit_exported` record per (caller, tenant filter, action filter) and its `ts`:
    /// the 24 hours of OAA specs/01 §4.1 go on across a restart (round-9 audit N2).
    exports_seen: Vec<((String, String, String), u64)>,
    /// The newest `ledger_pruned` record held: `(its seq, through_seq)`.
    last_pruned: Option<(u64, u64)>,
    /// The key rotation records as their lines, for `<stem>.keys.jsonl`.
    rotation_lines: Vec<(u64, String)>,
    /// Per request id (`req`): the `seq`s of its records written so far, so its receipt can count
    /// them (OAA 1.1, specs/14 §1). The newest [`REQS_KEPT`] request ids, oldest first in `req_order`.
    reqs: HashMap<String, Vec<u64>>,
    req_order: std::collections::VecDeque<String>,
    /// The ledger's `key_committed` records (OAA specs/01 §7.4), in order, and as their lines for
    /// `<stem>.commitments.jsonl`.
    commitments: Vec<Value>,
    commitment_lines: Vec<(u64, String)>,
    /// The commitment the newest `ledger_pruned` record held carries: `(its seq, next_pubkey_sha256)`.
    pruned_commitment: Option<(u64, String)>,
    /// Read at start for the tree (`[audit] tree`) and handed to it: the hashes of the records
    /// held, whether their `seq`s run without a gap, and the `tree_peaks` the deletions state
    /// (`through_seq`, peaks).
    hashes: Vec<crate::tree::Hash>,
    hash_gap: bool,
    peaks: Vec<(u64, Vec<crate::tree::Hash>)>,
}

/// How many request ids the ledger remembers the records of (a receipt is built right after its
/// request's records, so only the most recent matter).
const REQS_KEPT: usize = 20_000;

impl Head {
    fn at(next_seq: u64, last_hash: String) -> Head {
        Head {
            next_seq, last_hash, tenants: HashMap::new(), last_ts: 0, last_rec_ts: None, rotations: Vec::new(), lost: 0,
            lost_since: 0, clean_stop: false, gateway_running: false, first_seq: 0, active: None, older_part_end: None, prev_ts_seen: false,
            fieldless_max: None, no_prev_ts_max: None, exports_seen: Vec::new(), last_pruned: None, rotation_lines: Vec::new(),
            reqs: HashMap::new(), req_order: std::collections::VecDeque::new(),
            commitments: Vec::new(), commitment_lines: Vec::new(), pruned_commitment: None,
            hashes: Vec::new(), hash_gap: false, peaks: Vec::new(),
        }
    }

    /// The commitment `key` (the key in use) is under (OAA specs/01 §7.4): what the rotation
    /// record that introduced it states, else the first `key_committed` record it signed, else
    /// what a deletion carried on from a commitment record that is gone.
    fn commitment_of(&self, key: &str) -> Option<String> {
        let text = |v: &Value, k: &str| v.get(k).and_then(|x| x.as_str()).map(|x| x.to_ascii_lowercase());
        let last = self.rotations.last();
        if let Some(r) = last.filter(|r| text(r, "new_pubkey").as_deref() == Some(key)) {
            if let Some(h) = text(r, "next_pubkey_sha256") {
                return Some(h);
            }
        }
        let after = last.and_then(|r| r.get("seq").and_then(|s| s.as_u64()));
        self.commitments.iter().find(|c| text(c, "pubkey").as_deref() == Some(key)).and_then(|c| text(c, "next_pubkey_sha256"))
            .or_else(|| self.pruned_commitment.as_ref().filter(|(s, _)| after.is_none_or(|a| *s > a)).map(|(_, h)| h.clone()))
    }
}

impl AuditLog {
    pub fn from_config(cfg: &AuditConfig, key: Option<Arc<crate::attest::InstanceKey>>) -> Option<Arc<AuditLog>> {
        if !cfg.enabled {
            return None;
        }
        let file = if cfg.file.is_empty() {
            None
        } else {
            if let Err(e) = repair_tail(&cfg.file) {
                eprintln!("⚠️  [audit] cannot repair the end of {}: {e}", cfg.file);
            }
            match std::fs::OpenOptions::new().create(true).append(true).open(&cfg.file) {
                Ok(f) => Some(Mutex::new(f)),
                Err(e) => {
                    eprintln!("⚠️  [audit] cannot open {}: {e}", cfg.file);
                    None
                }
            }
        };
        set_clock_offset(cfg.test_clock_offset_secs.unwrap_or(0));
        let mut head = init_head_with(&cfg.file, cfg.tree);
        if !cfg.file.is_empty() {
            let active = std::path::Path::new(&cfg.file);
            sync_keys_file(&segments::keys_path(active), &head.rotation_lines);
            sync_keys_file(&segments::commitments_path(active), &head.commitment_lines);
        }
        let tree = if cfg.tree && file.is_some() { open_tree(&cfg.file, &mut head) } else { None };
        println!(
            "📒 Audit: enabled ({}{}{}{})",
            if cfg.file.is_empty() { "stdout" } else { &cfg.file },
            if key.is_some() { ", signed ledger" } else { ", hash-chained" },
            cfg.retention_days.map(|d| format!(", stated retention {d} days")).unwrap_or_default(),
            cfg.time_source.as_ref().map(|t| format!(", stated time source: {t}")).unwrap_or_default(),
        );
        let path = if cfg.file.is_empty() { None } else { Some(cfg.file.clone()) };
        let prior = if head.next_seq == 0 { "first" } else if head.clean_stop { "clean" } else { "unclean" };
        let mut tally = ExportTally::default();
        for (k, ts) in &head.exports_seen {
            if tally.seen.len() < EXPORT_MAX_KEYS {
                tally.seen.insert(k.clone(), (*ts, ExportCount::default()));
            }
        }
        let log = AuditLog {
            file, path, stdout: cfg.stdout, fsync: cfg.fsync, key, head: Mutex::new(head),
            refuse: cfg.on_failure == "refuse", prior,
            auth_fail: Mutex::new(AuthFailLimiter::default()), exports: Mutex::new(tally),
            prune_days: if cfg.prune { cfg.retention_days } else { None },
            hold: cfg.retention_hold,
            prune_checked: Mutex::new(0),
            remote: None,
            tree, tree_wanted: cfg.tree, possessor: Mutex::new(None),
        };
        // the operator restored the ledger from a backup (--mark-restored): that is the first
        // record written on it (OAA specs/01 §3.1)
        log.record_restore();
        // a deletion that was recorded but not finished (the process stopped in between) is
        // finished before the gateway serves (specs/12 §4), unless a hold or prune off stops it
        log.complete_interrupted_prune();
        if cfg.prune {
            println!("🗑️  Audit: deletes records older than {} days{}", cfg.retention_days.unwrap_or(0),
                     if cfg.retention_hold { " — ON HOLD: nothing is deleted while retention_hold is set" } else { "" });
        }
        if let Some(o) = cfg.test_clock_offset_secs.filter(|o| *o != 0) {
            eprintln!("⚠️  [audit] test_clock_offset_secs = {o}: the ledger's clock is shifted (test rigs only; the posture says so)");
        }
        Some(Arc::new(log))
    }

    /// `--mark-restored` left `<stem>.restored.json`: write `ledger_restored` (OAA specs/01 §3.1)
    /// naming the restored ledger's last record and what the operator knows of the lost head, then
    /// remove the marker. Nothing else is written before it.
    fn record_restore(&self) {
        let Some(path) = self.path.clone() else { return };
        let marker = segments::restored_marker_path(std::path::Path::new(&path));
        let Ok(text) = std::fs::read_to_string(&marker) else { return };
        let m: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        let mut head = self.head.lock().unwrap();
        if head.next_seq == 0 {
            eprintln!("⚠️  [audit] {} names a restore, but the ledger is empty: nothing to record", marker.display());
            let _ = std::fs::remove_file(&marker);
            return;
        }
        let through = head.next_seq - 1;
        let e = Entry::new(LEDGER_RESTORED, "warn").agent("operator")
            .detail("the ledger was restored from a backup: records written after it were lost")
            .field("restored_through_seq", json!(through))
            .field("lost_through_seq", m.get("lost_through_seq").cloned().unwrap_or(Value::Null))
            .field("lost_through_hash", m.get("lost_through_hash").cloned().unwrap_or(Value::Null));
        if self.write_locked(&mut head, &e, now_secs(), false) && (self.file.is_none() || self.sync()) {
            let _ = std::fs::remove_file(&marker);
            let _ = segments::sync_dir(std::path::Path::new(&path));
            println!("📒 Audit: recorded the restore from a backup (restored through seq {through})");
        } else {
            eprintln!("🚨 [audit] the ledger_restored record could not be written; {} stays for the next start", marker.display());
        }
    }

    #[cfg(test)]
    fn for_test(file: Option<std::fs::File>, fsync: bool, head: Head) -> AuditLog {
        AuditLog {
            file: file.map(Mutex::new), path: None, stdout: false, fsync, key: None, head: Mutex::new(head),
            refuse: false, prior: "first",
            auth_fail: Mutex::new(AuthFailLimiter::default()), exports: Mutex::new(ExportTally::default()),
            prune_days: None, hold: false, prune_checked: Mutex::new(0), remote: None,
            tree: None, tree_wanted: false, possessor: Mutex::new(None),
        }
    }

    /// The ledger Core keeps in its own process, for a gateway that talks to Core.
    pub fn remote(r: Arc<dyn RemoteLedger>, info: &RemoteLedgerInfo) -> Arc<AuditLog> {
        let prior = match info.prior.as_str() {
            "clean" => "clean",
            "unclean" => "unclean",
            _ => "first",
        };
        Arc::new(AuditLog {
            file: None, path: info.path.clone(), stdout: false, fsync: info.fsync, key: None,
            head: Mutex::new(Head::at(0, crate::attest::genesis_prev())),
            refuse: info.on_failure == "refuse", prior,
            auth_fail: Mutex::new(AuthFailLimiter::default()), exports: Mutex::new(ExportTally::default()),
            prune_days: None, hold: false, prune_checked: Mutex::new(0), remote: Some(r),
            tree: None, tree_wanted: false, possessor: Mutex::new(None),
        })
    }

    /// True when Core keeps this ledger in another process.
    pub fn is_remote(&self) -> bool {
        self.remote.is_some()
    }

    fn rcall(&self, op: Value) -> Option<Value> {
        let r = self.remote.as_ref()?;
        match r.call(op) {
            Ok(v) => Some(v),
            Err(e) => {
                eprintln!("🚨 [core] ledger: {e}");
                None
            }
        }
    }

    /// How the ledger ended before this start: `first`, `clean` or `unclean`.
    pub fn prior(&self) -> &'static str {
        self.prior
    }

    /// How the ledger ends now, for a gateway starting now in front of a Core that keeps running:
    /// `clean` when the gateway before it stopped cleanly.
    pub fn prior_now(&self) -> &'static str {
        if self.is_remote() {
            return self.prior;
        }
        let h = self.head.lock().unwrap_or_else(|e| e.into_inner());
        if h.next_seq == 0 { "first" } else if h.clean_stop { "clean" } else { "unclean" }
    }

    /// `serve` or `refuse` (`[audit] on_failure`).
    pub fn on_failure(&self) -> &'static str {
        if self.refuse { "refuse" } else { "serve" }
    }

    pub fn fsync(&self) -> bool {
        self.fsync
    }

    fn unopened(&self) -> bool {
        self.path.is_some() && self.file.is_none()
    }

    /// The ledger wrote its last record (and, with a file configured, has it open).
    pub fn healthy(&self) -> bool {
        if self.is_remote() {
            return self.rcall(json!({"op": "ledger.healthy"})).and_then(|v| v.as_bool()).unwrap_or(false);
        }
        !self.unopened() && self.head.lock().unwrap().lost == 0
    }

    /// With `on_failure = "refuse"`: may a governed request go ahead? True while the ledger is
    /// healthy. While it is not, this tries to write the `ledger_recovered` record; the request
    /// goes ahead only if that record is on disk. Always true with `on_failure = "serve"`.
    pub fn ensure_writable(&self) -> bool {
        if self.is_remote() {
            return self.rcall(json!({"op": "ledger.ensure_writable"})).and_then(|v| v.as_bool()).unwrap_or(!self.refuse);
        }
        if !self.refuse {
            return true;
        }
        if self.unopened() {
            return false;
        }
        let mut head = self.head.lock().unwrap();
        head.lost == 0 || self.recover_locked(&mut head, now_secs())
    }

    /// Current chain head `(next_seq, head_hash)` — surfaced in the signed attestation.
    pub fn head(&self) -> (u64, String) {
        if self.is_remote() {
            return self.rcall(json!({"op": "ledger.head"}))
                .and_then(|v| Some((v["next"].as_u64()?, v["hash"].as_str()?.to_string())))
                .unwrap_or_else(|| (0, crate::attest::genesis_prev()));
        }
        let h = self.head.lock().unwrap();
        (h.next_seq, h.last_hash.clone())
    }

    /// The `seq` of the first record the ledger still holds: 0 until something was deleted.
    pub fn first_seq(&self) -> u64 {
        if self.is_remote() {
            return self.rcall(json!({"op": "ledger.first_seq"})).and_then(|v| v.as_u64()).unwrap_or(0);
        }
        self.head.lock().unwrap().first_seq
    }

    /// The key rotation records of this ledger, oldest first (served at `GET /v1/instance-keys`).
    pub fn rotations(&self) -> Vec<Value> {
        if self.is_remote() {
            return self.rcall(json!({"op": "ledger.rotations"})).and_then(|v| v.as_array().cloned()).unwrap_or_default();
        }
        self.head.lock().unwrap().rotations.clone()
    }

    /// The `key_committed` records of this ledger, oldest first (OAA specs/01 §7.4; served with
    /// the rotation records at `GET /v1/instance-keys`).
    pub fn commitments(&self) -> Vec<Value> {
        if self.is_remote() {
            return self.rcall(json!({"op": "ledger.commitments"})).and_then(|v| v.as_array().cloned()).unwrap_or_default();
        }
        self.head.lock().unwrap().commitments.clone()
    }

    /// The commitment the key in use is under: hex SHA-256 of the next public key, `None` when it
    /// is under none.
    pub fn commitment(&self) -> Option<String> {
        if self.is_remote() {
            return self.rcall(json!({"op": "ledger.commitment"})).and_then(|v| v.as_str().map(String::from));
        }
        let key = self.key.as_ref()?.public_hex();
        self.head.lock().unwrap().commitment_of(&key)
    }

    /// `[audit] tree`: this ledger keeps its Merkle tree (OAA specs/16). Always false for a
    /// gateway in front of Core: the tree is Core's ([`crate::treelog`]).
    pub fn has_tree(&self) -> bool {
        self.tree.is_some()
    }

    fn with_tree<T>(&self, f: impl FnOnce(&crate::tree::TreeStore) -> Result<T, String>) -> Result<T, String> {
        let t = self.tree.as_ref().ok_or("this ledger keeps no tree ([audit] tree)")?;
        f(&t.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// The tree's size (the `seq` after the last record in it) and its root.
    pub fn tree_head(&self) -> Result<(u64, crate::tree::Hash), String> {
        self.with_tree(|t| Ok((t.size(), t.root_at(t.size())?)))
    }

    /// The root of the tree of the first `size` records.
    pub fn tree_root(&self, size: u64) -> Result<crate::tree::Hash, String> {
        self.with_tree(|t| t.root_at(size))
    }

    /// The hash of the record at `seq` and its inclusion proof in the tree of `size` records.
    pub fn tree_inclusion(&self, seq: u64, size: u64) -> Result<(crate::tree::Hash, Vec<crate::tree::Hash>), String> {
        self.with_tree(|t| {
            if seq >= size {
                return Err(format!("seq {seq} is not in a tree of {size} records"));
            }
            Ok((t.entry(seq)?, t.inclusion(seq, size)?))
        })
    }

    /// The proof that the tree of `new` records extends the tree of `old`.
    pub fn tree_consistency(&self, old: u64, new: u64) -> Result<Vec<crate::tree::Hash>, String> {
        self.with_tree(|t| t.consistency(old, new))
    }

    /// Flush what was written to disk (a rotation must be on disk before the key file changes).
    pub fn sync(&self) -> bool {
        if self.is_remote() {
            return self.rcall(json!({"op": "ledger.sync"})).and_then(|v| v.as_bool()).unwrap_or(false);
        }
        match &self.file {
            Some(f) => f.lock().map(|f| f.sync_all().is_ok()).unwrap_or(false),
            None => false,
        }
    }

    /// A tenant's chain head: the `tseq` and `hash` of the last record written for it; `None`
    /// when the tenant has no record on its chain yet. Receipts pin it.
    pub fn tenant_head(&self, tenant: &str) -> Option<(u64, String)> {
        if self.is_remote() {
            return self.rcall(json!({"op": "ledger.tenant_head", "tenant": tenant}))
                .and_then(|v| Some((v["tseq"].as_u64()?, v["hash"].as_str()?.to_string())));
        }
        let h = self.head.lock().unwrap();
        h.tenants.get(tenant).filter(|t| t.0 > 0).map(|t| (t.0 - 1, t.1.clone()))
    }

    /// How many records of request `req` the ledger holds up to and including `upto`, and forget
    /// the request (OAA 1.1, specs/14 §1: the receipt's `records`). Counted as written, on
    /// stable storage; a record that could not be written is not counted.
    pub fn take_req_records(&self, req: &str, upto: u64) -> u64 {
        if self.is_remote() {
            return self.rcall(json!({"op": "ledger.take_req_records", "req": req, "upto": upto})).and_then(|v| v.as_u64()).unwrap_or(0);
        }
        let mut h = self.head.lock().unwrap();
        let n = h.reqs.get(req).map(|v| v.iter().filter(|s| **s <= upto).count() as u64).unwrap_or(0);
        h.reqs.remove(req);
        n
    }

    /// Records that could not be written to the ledger file since start (shown on `/health`).
    pub fn write_failures() -> u64 {
        LEDGER_WRITE_FAILURES.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// [`record`](Self::record), returning the record as written to the ledger (signed when the
    /// ledger has a key): `None` when it could not be written, and then it counts as lost exactly
    /// as with `record`. For a caller that hands the signed record on, such as the seal of an
    /// evidence pack (`POST /admin/evidence`).
    pub fn record_signed(&self, entry: Entry) -> Option<Value> {
        if self.is_remote() {
            return self.rcall(json!({"op": "ledger.record", "entry": entry, "signed": true})).filter(|v| v.is_object());
        }
        let ts = now_secs();
        let mut head = self.head.lock().unwrap();
        if head.lost > 0 && !self.recover_locked(&mut head, ts) {
            head.lost += 1;
            LEDGER_WRITE_FAILURES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return None;
        }
        match self.write_locked_line(&mut head, &entry, ts, false) {
            Some(line) => serde_json::from_str(&line).ok(),
            None => {
                if head.lost == 0 {
                    head.lost_since = ts.max(head.last_ts);
                }
                head.lost += 1;
                None
            }
        }
    }

    pub fn record(&self, entry: Entry) {
        if self.is_remote() {
            if self.rcall(json!({"op": "ledger.record", "entry": entry, "signed": false})).is_none() {
                LEDGER_WRITE_FAILURES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            return;
        }
        let ts = now_secs();
        // Hold the head lock across the write so file order == seq order (the chain is linear).
        let mut head = self.head.lock().unwrap();
        // After a gap the ledger says so itself: the first record that can be written again is
        // `ledger_recovered` (how many records were lost, and since when), then this one. While
        // that record cannot be written either, this one is lost with the others.
        if head.lost > 0 && !self.recover_locked(&mut head, ts) {
            head.lost += 1;
            LEDGER_WRITE_FAILURES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return;
        }
        if !self.write_locked(&mut head, &entry, ts, false) {
            if head.lost == 0 {
                head.lost_since = ts.max(head.last_ts);
            }
            head.lost += 1;
        }
    }

    /// Write `ledger_recovered` for the records lost so far. On success the ledger is healthy again.
    fn recover_locked(&self, head: &mut Head, ts: u64) -> bool {
        let entry = Entry::new(LEDGER_RECOVERED, "warn")
            .agent("gateway")
            .detail(&format!("lost={} since_ts={}", head.lost, head.lost_since));
        if self.write_locked(head, &entry, ts, true) {
            head.lost = 0;
            head.lost_since = 0;
            true
        } else {
            false
        }
    }

    /// One record onto the chain, under the head lock: true when it is written ([`Self::write_locked_line`]).
    fn write_locked(&self, head: &mut Head, entry: &Entry, ts: u64, probe: bool) -> bool {
        self.write_locked_line(head, entry, ts, probe).is_some()
    }

    /// One record onto the chain, under the head lock. True when it is written (on disk, with a
    /// file) and the chain advanced. `probe`: a recovery attempt, which is neither echoed nor
    /// counted as a lost record when it fails.
    fn write_locked_line(&self, head: &mut Head, entry: &Entry, ts: u64, probe: bool) -> Option<String> {
        // never earlier than the record before it: the order of the ledger is also its order in
        // time, whatever the host clock does
        let ts = ts.max(head.last_ts);
        let (seq, prev) = (head.next_seq, head.last_hash.clone());
        let mut rec = match entry.to_json(ts) {
            Value::Object(m) => m,
            _ => return None,
        };
        rec.insert("seq".to_string(), json!(seq));
        rec.insert("prev".to_string(), json!(prev));
        // when the record before this one was written, inside the signed body (OAA specs/01 §2):
        // a verifier sees a ts that steps back at the record where it does, also after a deletion
        let prev_ts = if seq == 0 { None } else { Some(head.last_rec_ts.unwrap_or(head.last_ts)) };
        rec.insert("prev_ts".to_string(), json!(prev_ts));
        // The tenant's own chain: its position among that tenant's records, the hash of the
        // tenant's previous one and that record's `seq` and `ts`. All inside the hashed and signed body.
        let tenant = rec.get("tenant").and_then(|t| t.as_str()).map(String::from);
        let tseq = tenant.as_ref().map(|t| {
            let (tseq, tprev, tprev_seq, tprev_ts) = head.tenants.get(t).cloned().unwrap_or((0, crate::attest::genesis_prev(), None, None));
            rec.insert("tseq".to_string(), json!(tseq));
            rec.insert("tprev".to_string(), json!(tprev));
            rec.insert("tprev_seq".to_string(), json!(tprev_seq));
            rec.insert("tprev_ts".to_string(), json!(tprev_ts));
            tseq
        });
        // OAA specs/01 §7.4: the key a rotation introduces signs the whole record too, as it
        // stands in the ledger, before the old key signs its hash
        if entry.action == crate::attest::KEY_ROTATED {
            if let Some(k) = self.possessor.lock().ok().and_then(|p| p.clone()) {
                rec.insert("possession".to_string(), json!(k.sign_hex(&crate::attest::possession_message(&rec))));
            }
        }
        // hash = SHA-256 of the canonical record (incl. prev ⇒ chained); sign the hash when we have a key.
        let body = crate::attest::canonical(&Value::Object(rec.clone()));
        let hash = crate::attest::hash_body(&body);
        rec.insert("hash".to_string(), json!(hash));
        if let Some(k) = &self.key {
            rec.insert("sig".to_string(), json!(k.sign_hex(hash.as_bytes())));
        }
        let line = Value::Object(rec).to_string();
        if self.stdout && !probe {
            println!("AUDIT {line}");
        }
        // The chain advances only when the record is on disk (OAA specs/01 §3): a record that could
        // not be written must not be the head a receipt pins, nor the `prev` of the next one. A
        // partly written line is cut off again, so the next record starts on a line of its own.
        // A new UTC month begins a new segment: the active file is closed (renamed after its first
        // record) and a new one begun, before this record is written (specs/12, plan step 1).
        self.roll_if_new_month(head, ts);
        if self.unopened() {
            // the ledger file could not be opened at start: nothing is written, so nothing advances
            // (OAA specs/01 §3, fifth audit S4)
            if !probe {
                LEDGER_WRITE_FAILURES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                eprintln!("🚨 [audit] ledger not open: record seq {seq} not written, the chain stays at seq {}", seq.wrapping_sub(1));
            }
            return None;
        }
        if let Some(f) = &self.file {
            let written = match f.lock() {
                Ok(mut f) => {
                    let before = f.metadata().map(|m| m.len()).ok();
                    // on stable storage before the chain advances (OAA specs/01 §3): a record a
                    // crash could still lose must not be the head a receipt pins
                    let ok = writeln!(f, "{line}")
                        .and_then(|_| f.flush())
                        .and_then(|_| if self.fsync { f.sync_data() } else { Ok(()) })
                        .is_ok();
                    if !ok {
                        if let Some(len) = before {
                            let _ = f.set_len(len);
                        }
                    }
                    ok
                }
                Err(_) => false,
            };
            if !written {
                if !probe {
                    LEDGER_WRITE_FAILURES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    eprintln!("🚨 [audit] ledger write failed: record seq {seq} not written, the chain stays at seq {}", seq.wrapping_sub(1));
                }
                return None;
            }
        }
        if self.stdout && probe {
            println!("AUDIT {line}");
        }
        if let (Some(t), Some(n)) = (tenant, tseq) {
            head.tenants.insert(t, (n + 1, hash.clone(), Some(seq), Some(ts)));
        }
        if self.file.is_some() && head.active.is_none() {
            head.active = Some((seq, segments::month_index(ts)));
        }
        if seq == 0 {
            head.first_seq = 0;
        }
        // specs/12 §3.1: the records before the first one with prev_ts were written without it;
        // the older part ends here (none when the ledger begins with it)
        if !head.prev_ts_seen {
            head.prev_ts_seen = true;
            if head.older_part_end.is_none() && seq > head.first_seq {
                head.older_part_end = Some(seq);
            }
        }
        note_lifecycle(head, &entry.action);
        match entry.action.as_str() {
            crate::attest::KEY_ROTATED => {
                if let Ok(v) = serde_json::from_str::<Value>(&line) {
                    head.rotations.push(v);
                }
                head.rotation_lines.push((seq, line.clone()));
                if let Some(p) = &self.path {
                    append_keys_file(&segments::keys_path(std::path::Path::new(p)), &line);
                }
            }
            crate::attest::KEY_COMMITTED => {
                if let Ok(v) = serde_json::from_str::<Value>(&line) {
                    head.commitments.push(v);
                }
                head.commitment_lines.push((seq, line.clone()));
                if let Some(p) = &self.path {
                    append_keys_file(&segments::commitments_path(std::path::Path::new(p)), &line);
                }
            }
            LEDGER_PRUNED => {
                if let Some(h) = entry.extra.iter().find(|(k, _)| k == "next_pubkey_sha256").and_then(|(_, v)| v.as_str()) {
                    head.pruned_commitment = Some((seq, h.to_string()));
                }
            }
            _ => {}
        }
        // the record is in the ledger: its hash is the tree's next leaf (OAA specs/16 §1)
        if let (Some(t), Some(h)) = (&self.tree, crate::tree::hash_from_hex(&hash)) {
            t.lock().unwrap_or_else(|e| e.into_inner()).append(&h);
        }
        if let Some(r) = entry.request.as_deref().filter(|r| !r.is_empty()) {
            match head.reqs.get_mut(r) {
                Some(v) => v.push(seq),
                None => {
                    head.reqs.insert(r.to_string(), vec![seq]);
                    head.req_order.push_back(r.to_string());
                    while head.req_order.len() > REQS_KEPT {
                        if let Some(old) = head.req_order.pop_front() {
                            head.reqs.remove(&old);
                        }
                    }
                }
            }
        }
        head.last_ts = ts;
        head.last_rec_ts = Some(ts);
        head.next_seq = seq + 1;
        head.last_hash = hash;
        Some(line)
    }

    /// Close the active segment when `ts` falls in a later UTC month than its first record.
    fn roll_if_new_month(&self, head: &mut Head, ts: u64) {
        let (Some(path), Some(file), Some((first, month))) = (&self.path, &self.file, head.active) else { return };
        if segments::month_index(ts) == month {
            return;
        }
        let active = std::path::Path::new(path);
        let closed = segments::closed_path(active, first);
        let mut f = match file.lock() {
            Ok(f) => f,
            Err(_) => return,
        };
        if closed.exists() {
            eprintln!("🚨 [audit] cannot close the segment: {} exists already; the active file goes on", closed.display());
            return;
        }
        let _ = f.sync_all();
        if let Err(e) = std::fs::rename(active, &closed) {
            eprintln!("🚨 [audit] cannot close the segment ({e}); the active file goes on");
            return;
        }
        match std::fs::OpenOptions::new().create(true).append(true).open(active) {
            Ok(new) => {
                *f = new;
                let _ = segments::sync_dir(active);
                head.active = None;
                println!("📒 Audit: segment closed: {}", closed.display());
            }
            Err(e) => {
                // a closed segment never changes: put it back and go on in it
                let _ = std::fs::rename(&closed, active);
                eprintln!("🚨 [audit] cannot begin a new segment ({e}); the active file goes on");
            }
        }
    }

    /// A caller was refused because of its credential. Recorded as `auth_failed`, at most once
    /// per (caller, reason) a minute and at most [`AUTH_FAILED_PER_WINDOW`] records a minute in
    /// all; what is left out is counted and reported (`suppressed=`, or one `flood` record).
    pub fn auth_failed(&self, caller: Option<&str>, reason: &str) {
        let entries = self.auth_fail.lock().unwrap().note(caller, reason, now_secs());
        for e in entries {
            self.record(e);
        }
    }

    /// Periodic housekeeping (the gateway calls it every few seconds): reports refusals a rate
    /// limit left out once their window has passed, so the counts do not wait for the next refusal.
    pub fn tick(&self) {
        let entries = self.auth_fail.lock().unwrap().tick(now_secs());
        for e in entries {
            self.record(e);
        }
        if self.prune_days.is_some() {
            match self.prune_if_due(false) {
                Ok(Some(d)) => println!(
                    "🗑️  Audit: deleted {} records in {} segment(s) before seq {} ({} tenant statement(s){})",
                    d.records, d.segments, d.cut, d.tenants, if d.older_part { ", older part" } else { "" }),
                Ok(None) => {}
                Err(e) => eprintln!("🚨 [audit] deletion not done: {e}"),
            }
        }
    }

    /// A ledger export was served (`GET /admin/audit`). Recorded as `audit_exported`, at most
    /// once in 24 hours per (caller, tenant filter, action filter); the exports in between are
    /// counted into the next record.
    pub fn exported(&self, caller: Option<&str>, tenant: Option<&str>, action: Option<&str>, records: u64, range: Option<(u64, u64)>) {
        let entry = self.exports.lock().unwrap().note(caller, tenant, action, records, range, now_secs());
        if let Some(e) = entry {
            self.record(e);
        }
    }

    /// At a graceful stop: the refusals and exports counted but not yet recorded.
    pub fn flush_pending(&self) {
        let mut entries = self.auth_fail.lock().unwrap().flush();
        entries.extend(self.exports.lock().unwrap().flush());
        for e in entries {
            self.record(e);
        }
    }
}

impl AuditLog {
    /// Delete what the period allows, at most once per [`PRUNE_CHECK_SECS`] unless `force`
    /// (OAA specs/12 §2–§4 and §3.1). Returns what was deleted, `None` when nothing was due.
    ///
    /// Only whole closed segments go, oldest first, and only a prefix: segment i goes when the
    /// first record after it (the record at the cut) is older than the period, and, in the older
    /// part, when every record of it is. Before anything is removed, one `ledger_pruned` record
    /// and one `tenant_pruned` record per tenant that loses records are written and on stable
    /// storage; then the segments are unlinked and the directory synced.
    pub fn prune_if_due(&self, force: bool) -> Result<Option<PruneDone>, String> {
        let days = match self.prune_days {
            Some(d) if d > 0 => d,
            _ => return Ok(None),
        };
        let mut checked = self.prune_checked.lock().unwrap();
        let now = now_secs();
        if !force && *checked != 0 && now.saturating_sub(*checked) < PRUNE_CHECK_SECS {
            return Ok(None);
        }
        *checked = now.max(1);
        if self.hold {
            return Ok(None);
        }
        let Some(path) = self.path.clone() else { return Ok(None) };
        let active = std::path::PathBuf::from(&path);
        let limit = now.saturating_sub(days.saturating_mul(86_400));
        let (first_held, b, fieldless_max, no_prev_ts_max, seen) = {
            let h = self.head.lock().unwrap();
            (h.first_seq, h.older_part_end, h.fieldless_max, h.no_prev_ts_max, h.prev_ts_seen)
        };
        if !seen {
            // not a record with prev_ts yet: the older part has no end to name (the gateway writes
            // gateway_started before it first considers a deletion)
            return Ok(None);
        }
        let older_active = b.is_some_and(|b| first_held < b);
        let segs = segments::closed_segments(&active);
        let mut gone: Vec<(std::path::PathBuf, Vec<RecInfo>)> = Vec::new();
        let mut cut_rec: Option<RecInfo> = None;
        for (i, (_, p)) in segs.iter().enumerate() {
            let next_path = segs.get(i + 1).map(|s| s.1.clone()).unwrap_or_else(|| active.clone());
            let next = match first_record(&next_path) {
                Some(r) => r,
                None => break, // no record after this segment yet: there is no cut to keep
            };
            if next.ts > limit {
                break;
            }
            let recs = scan_file(p).map_err(|e| format!("read {}: {e}", p.display()))?;
            if older_active {
                let b = b.unwrap_or(0);
                if recs.iter().any(|r| r.seq < b && r.ts > limit) {
                    break; // specs/12 §3.1: in the older part every record is checked
                }
            }
            gone.push((p.clone(), recs));
            cut_rec = Some(next);
        }
        let (Some(cut_rec), false) = (cut_rec, gone.is_empty()) else { return Ok(None) };
        let cut = cut_rec.seq;
        // specs/12 §3: every record from the cut on carries the fields, except in the older part
        if let Some(x) = fieldless_max.filter(|x| *x >= cut) {
            if !b.is_some_and(|b| x < b) {
                return Err(format!("seq {x} is a tenant record without tprev_seq/tprev_ts at or after the cut {cut}: \
                                    a cut must lie where every record carries them (specs/12 §3)"));
            }
        }
        if let Some(x) = no_prev_ts_max.filter(|x| *x >= cut) {
            if !b.is_some_and(|b| x < b) {
                return Err(format!("seq {x} lacks prev_ts at or after the cut {cut}: a cut must lie where every record \
                                    carries it (specs/12 §3)"));
            }
        }
        let last_gone = gone.last().and_then(|(_, r)| r.last()).ok_or("an empty segment")?;
        if cut_rec.prev.as_deref() != Some(last_gone.hash.as_str()) || last_gone.seq + 1 != cut {
            return Err(format!("the record at the cut (seq {cut}) does not follow the last record deleted: the segments do not chain"));
        }
        let mut lost: std::collections::BTreeMap<String, (u64, u64)> = std::collections::BTreeMap::new();
        let mut records = 0u64;
        for (_, recs) in &gone {
            for r in recs {
                records += 1;
                if let (Some(t), Some(n)) = (&r.tenant, r.tseq) {
                    let e = lost.entry(t.clone()).or_insert((0, n));
                    e.0 += 1;
                    e.1 = e.1.max(n);
                }
            }
        }
        let older = older_active;
        let through_seq = cut - 1;
        // OAA specs/16 §6: what stands for the deleted leaves, on every deletion of a ledger that
        // keeps a tree. While the tree is wanted and not there, nothing is deleted: a deletion
        // without its tree hashes would end the tree for good.
        let tree_peaks: Option<Vec<String>> = match &self.tree {
            Some(t) => Some(t.lock().unwrap_or_else(|e| e.into_inner()).peaks(cut)
                .map_err(|e| format!("the tree cannot state the hashes of the part to delete ({e}); nothing was deleted"))?
                .iter().map(hex::encode).collect()),
            None if self.tree_wanted => return Err("[audit] tree is set and the tree is not available; nothing is deleted".to_string()),
            None => None,
        };
        // specs/12 §6: every key rotation in the part that goes is in the keys file first
        let segs_gone: Vec<std::path::PathBuf> = gone.iter().map(|(p, _)| p.clone()).collect();
        keep_rotations(&path, &segs_gone)?;
        // the records of the deletion, under the head lock, each on stable storage
        {
            let mut head = self.head.lock().unwrap();
            if head.first_seq != first_held {
                return Err("the ledger changed under the deletion".to_string());
            }
            // records were lost: ledger_recovered comes first (specs/01 §3, specs/12 §4)
            if head.lost > 0 && !self.recover_locked(&mut head, now) {
                return Err("records were lost and ledger_recovered could not be written; nothing was deleted".to_string());
            }
            let mut p = Entry::new(LEDGER_PRUNED, "ok").agent("gateway")
                .field("through_seq", json!(through_seq))
                .field("through_hash", json!(last_gone.hash))
                .field("cut_ts", json!(cut_rec.ts))
                .field("retention_days", json!(days))
                .field("records", json!(records));
            if older {
                p = p.field("older_part_end", json!(b));
            }
            if let Some(peaks) = &tree_peaks {
                p = p.field("tree_peaks", json!(peaks));
            }
            // specs/01 §7.4 rule 4: the commitment in force, on every deletion
            if let Some(c) = self.key.as_ref().and_then(|k| head.commitment_of(&k.public_hex())) {
                p = p.field("next_pubkey_sha256", json!(c));
            }
            if !self.write_locked(&mut head, &p, now, false) {
                return Err("the ledger_pruned record could not be written; nothing was deleted".to_string());
            }
            head.last_pruned = Some((head.next_seq - 1, through_seq));
            for (t, (n, through_tseq)) in &lost {
                let mut q = Entry::new(TENANT_PRUNED, "ok").agent("gateway").tenant(t)
                    .field("through_tseq", json!(through_tseq))
                    .field("through_seq", json!(through_seq))
                    .field("retention_days", json!(days))
                    .field("records", json!(n));
                if older {
                    q = q.field("older_part", json!(true));
                }
                if !self.write_locked(&mut head, &q, now, false) {
                    return Err(format!("the tenant_pruned record of tenant {t} could not be written; nothing was deleted \
                                        (the next start or check completes the deletion)"));
                }
            }
            if !self.sync() {
                return Err("the deletion's records could not be synced; nothing was deleted".to_string());
            }
        }
        // only now are the records removed
        for (p, _) in &gone {
            std::fs::remove_file(p).map_err(|e| format!("unlink {}: {e} (the next start completes the deletion)", p.display()))?;
        }
        let _ = segments::sync_dir(&active);
        self.head.lock().unwrap().first_seq = cut;
        Ok(Some(PruneDone { cut, records, segments: gone.len(), tenants: lost.len(), older_part: older }))
    }

    /// At start: a `ledger_pruned` record whose `through_seq` is not below the first record held
    /// was written, but its segments were not all removed. The `tenant_pruned` records it lacks are
    /// written, then the segments wholly at or before `through_seq` are unlinked (specs/12 §4).
    fn complete_interrupted_prune(&self) {
        let Some(path) = self.path.clone() else { return };
        let (first, last) = {
            let h = self.head.lock().unwrap();
            (h.first_seq, h.last_pruned)
        };
        let Some((p_seq, through)) = last else { return };
        if through < first {
            return;
        }
        // a hold, or prune off, stops the completion too: the deletion stays pending, on record
        // (OAA specs/12 §1; round-9 audit S1)
        if self.hold || self.prune_days.is_none() {
            println!("🗑️  Audit: a deletion through seq {through} is recorded (seq {p_seq}) and pending; not completed while {}",
                     if self.hold { "retention_hold is set" } else { "prune is off" });
            return;
        }
        let active = std::path::PathBuf::from(&path);
        let segs = segments::closed_segments(&active);
        let mut gone: Vec<(std::path::PathBuf, Vec<RecInfo>)> = Vec::new();
        for (i, (_, p)) in segs.iter().enumerate() {
            let next_first = segs.get(i + 1).map(|s| s.0).or_else(|| first_record(&active).map(|r| r.seq));
            if next_first.is_some_and(|n| n <= through + 1) {
                match scan_file(p) {
                    Ok(r) => gone.push((p.clone(), r)),
                    Err(e) => {
                        eprintln!("🚨 [audit] cannot complete the deletion through seq {through}: {e}");
                        return;
                    }
                }
            }
        }
        if gone.is_empty() {
            return;
        }
        let segs_gone: Vec<std::path::PathBuf> = gone.iter().map(|(p, _)| p.clone()).collect();
        if let Err(e) = keep_rotations(&path, &segs_gone) {
            eprintln!("🚨 [audit] cannot complete the deletion through seq {through}: {e}");
            return;
        }
        // the statements already written for this deletion, and the period it named
        let held = scan_all(&active);
        let p = held.iter().find(|r| r.seq == p_seq);
        let days = p.and_then(|r| r.retention_days).unwrap_or(0);
        let older = p.is_some_and(|r| r.older_part_end.is_some());
        let stated: std::collections::HashSet<String> = held.iter()
            .filter(|r| r.seq > p_seq && r.action == TENANT_PRUNED && r.through_seq == Some(through))
            .filter_map(|r| r.tenant.clone()).collect();
        let mut lost: std::collections::BTreeMap<String, (u64, u64)> = std::collections::BTreeMap::new();
        for (_, recs) in &gone {
            for r in recs {
                if let (Some(t), Some(n)) = (&r.tenant, r.tseq) {
                    let e = lost.entry(t.clone()).or_insert((0, n));
                    e.0 += 1;
                    e.1 = e.1.max(n);
                }
            }
        }
        {
            let mut head = self.head.lock().unwrap();
            if head.lost > 0 && !self.recover_locked(&mut head, now_secs()) {
                eprintln!("🚨 [audit] cannot complete the deletion through seq {through}: ledger_recovered could not be written");
                return;
            }
            for (t, (n, through_tseq)) in lost.iter().filter(|(t, _)| !stated.contains(*t)) {
                let mut q = Entry::new(TENANT_PRUNED, "ok").agent("gateway").tenant(t)
                    .field("through_tseq", json!(through_tseq))
                    .field("through_seq", json!(through))
                    .field("retention_days", json!(days))
                    .field("records", json!(n));
                if older {
                    q = q.field("older_part", json!(true));
                }
                if !self.write_locked(&mut head, &q, now_secs(), false) {
                    eprintln!("🚨 [audit] cannot complete the deletion through seq {through}: a tenant_pruned record could not be written");
                    return;
                }
            }
        }
        if !self.sync() && self.file.is_some() {
            eprintln!("🚨 [audit] cannot complete the deletion through seq {through}: sync failed");
            return;
        }
        for (p, _) in &gone {
            if let Err(e) = std::fs::remove_file(p) {
                eprintln!("🚨 [audit] cannot complete the deletion: unlink {}: {e}", p.display());
                return;
            }
        }
        let _ = segments::sync_dir(&active);
        self.head.lock().unwrap().first_seq = through + 1;
        println!("🗑️  Audit: completed an interrupted deletion through seq {through} ({} segment(s))", gone.len());
    }
}

/// What deletion needs to know of one record.
#[derive(Debug, Clone)]
struct RecInfo {
    seq: u64,
    ts: u64,
    hash: String,
    prev: Option<String>,
    action: String,
    tenant: Option<String>,
    tseq: Option<u64>,
    through_seq: Option<u64>,
    retention_days: Option<u64>,
    older_part_end: Option<u64>,
}

fn rec_info(line: &str) -> Option<RecInfo> {
    let v: Value = serde_json::from_str(line).ok()?;
    Some(RecInfo {
        seq: v.get("seq")?.as_u64()?,
        ts: v.get("ts").and_then(|x| x.as_u64()).unwrap_or(0),
        hash: v.get("hash")?.as_str()?.to_string(),
        prev: v.get("prev").and_then(|x| x.as_str()).map(String::from),
        action: v.get("action").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        tenant: v.get("tenant").and_then(|x| x.as_str()).map(String::from),
        tseq: v.get("tseq").and_then(|x| x.as_u64()),
        through_seq: v.get("through_seq").and_then(|x| x.as_u64()),
        retention_days: v.get("retention_days").and_then(|x| x.as_u64()),
        older_part_end: v.get("older_part_end").and_then(|x| x.as_u64()),
    })
}

fn scan_file(p: &std::path::Path) -> std::io::Result<Vec<RecInfo>> {
    Ok(std::fs::read_to_string(p)?.lines().filter_map(rec_info).collect())
}

fn scan_all(active: &std::path::Path) -> Vec<RecInfo> {
    segments::read_all(active).map(|c| c.lines().filter_map(rec_info).collect()).unwrap_or_default()
}

fn first_record(p: &std::path::Path) -> Option<RecInfo> {
    use std::io::BufRead;
    let f = std::fs::File::open(p).ok()?;
    std::io::BufReader::new(f).lines().map_while(Result::ok).find_map(|l| rec_info(&l))
}

/// `<stem>.keys.jsonl` holds every `key_rotated` record of the ledger, byte for byte, and
/// `<stem>.commitments.jsonl` every `key_committed` record. Each is filled in from the ledger when
/// it lacks one (a ledger from before the file existed); the records it holds that the ledger no
/// longer does (their segment was deleted) stay.
fn sync_keys_file(path: &std::path::Path, held: &[(u64, String)]) {
    let existing = std::fs::read_to_string(path).unwrap_or_default();
    let mut lines: std::collections::BTreeMap<u64, String> = existing.lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok().and_then(|v| v.get("seq").and_then(|s| s.as_u64())).map(|s| (s, l.to_string())))
        .collect();
    let before = lines.len();
    for (s, l) in held {
        lines.entry(*s).or_insert_with(|| l.clone());
    }
    if lines.len() == before {
        return;
    }
    let mut text = String::new();
    for l in lines.values() {
        text.push_str(l);
        text.push('\n');
    }
    let _ = std::fs::remove_file(path.with_extension(format!("{}.tmp", std::process::id())));
    if let Err(e) = segments::write_new(path, text.as_bytes()) {
        eprintln!("⚠️  [audit] cannot write {}: {e}", path.display());
    }
}

fn append_keys_file(path: &std::path::Path, line: &str) {
    use std::io::Write;
    let res = std::fs::OpenOptions::new().create(true).append(true).open(path)
        .and_then(|mut f| { writeln!(f, "{line}")?; f.sync_all() });
    if let Err(e) = res {
        eprintln!("⚠️  [audit] cannot append to {} ({e}); the next start fills it in from the ledger", path.display());
    }
}

/// specs/12 §6 (round-9 audit S3) and specs/01 §7.4: before segments are deleted, every
/// `key_rotated` and every `key_committed` record in them must be in its file on stable storage,
/// byte for byte. Missing ones are appended and synced; if a file then still lacks one, the
/// deletion is refused.
fn keep_rotations(ledger: &str, segs: &[std::path::PathBuf]) -> Result<(), String> {
    let active = std::path::Path::new(ledger);
    keep_records(ledger, segs, crate::attest::KEY_ROTATED, &segments::keys_path(active), "key rotation")?;
    keep_records(ledger, segs, crate::attest::KEY_COMMITTED, &segments::commitments_path(active), "key commitment")
}

fn keep_records(ledger: &str, segs: &[std::path::PathBuf], action: &str, kp: &std::path::Path, what: &str) -> Result<(), String> {
    let mut needed: Vec<String> = Vec::new();
    for p in segs {
        let text = std::fs::read_to_string(p).map_err(|e| format!("read {}: {e}", p.display()))?;
        for l in text.lines().filter(|l| l.contains(action)) {
            let is_it = serde_json::from_str::<Value>(l).ok()
                .and_then(|v| v.get("action").and_then(|a| a.as_str()).map(|a| a == action))
                .unwrap_or(false);
            if is_it {
                needed.push(l.to_string());
            }
        }
    }
    if needed.is_empty() {
        return Ok(());
    }
    let have = |kp: &std::path::Path| -> std::collections::HashSet<String> {
        std::fs::read_to_string(kp).unwrap_or_default().lines().map(String::from).collect()
    };
    let held = have(kp);
    let missing: Vec<&String> = needed.iter().filter(|l| !held.contains(*l)).collect();
    if !missing.is_empty() {
        use std::io::Write;
        let res = std::fs::OpenOptions::new().create(true).append(true).open(kp).and_then(|mut f| {
            for l in &missing {
                writeln!(f, "{l}")?;
            }
            f.sync_all()
        });
        if let Err(e) = res {
            return Err(format!("the {what}s in the part to delete are not in {} and cannot be written there ({e}); \
                                nothing was deleted", kp.display()));
        }
        let _ = segments::sync_dir(std::path::Path::new(ledger));
    }
    let held = have(kp);
    if let Some(l) = needed.iter().find(|l| !held.contains(*l)) {
        return Err(format!("{} lacks a {what} of the part to delete ({}…); nothing was deleted", kp.display(), &l[..l.len().min(40)]));
    }
    Ok(())
}

/// The records a keys file holds (key rotations, or commitments), with their `seq`.
fn lines_of_keys_file(path: &std::path::Path) -> Vec<(u64, String)> {
    std::fs::read_to_string(path).unwrap_or_default().lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok().and_then(|v| v.get("seq").and_then(|s| s.as_u64())).map(|s| (s, l.to_string())))
        .collect()
}

/// Open the ledger's tree (`[audit] tree`) from what [`init_head_with`] read: the file next to
/// the ledger when it agrees with the ledger, built anew when it does not. `None`, with the
/// reason on stderr, when this ledger cannot have one.
fn open_tree(ledger: &str, head: &mut Head) -> Option<Mutex<crate::tree::TreeStore>> {
    let started = std::time::Instant::now();
    let hashes = std::mem::take(&mut head.hashes);
    let peaks = std::mem::take(&mut head.peaks);
    if head.hash_gap {
        eprintln!("🚨 [audit] tree: the ledger's records do not run without a gap; no tree is kept");
        return None;
    }
    let stated = head.first_seq.checked_sub(1).and_then(|t| peaks.iter().rev().find(|(through, _)| *through == t)).map(|(_, p)| p.as_slice());
    let path = segments::tree_path(std::path::Path::new(ledger));
    match crate::tree::TreeStore::open(&path, head.first_seq, &hashes, stated) {
        Ok((t, how)) => {
            let ms = started.elapsed().as_millis();
            match how {
                crate::tree::Opened::Kept { added } => println!("🌳 Audit: tree of {} records ({}; {added} added since the last stop, {ms} ms)", t.size(), path.display()),
                crate::tree::Opened::Rebuilt(why) => println!("🌳 Audit: tree of {} records built from the ledger ({}; {why}; {ms} ms)", t.size(), path.display()),
            }
            Some(Mutex::new(t))
        }
        Err(e) => {
            eprintln!("🚨 [audit] tree: {e}");
            None
        }
    }
}

/// TEST RIGS ONLY (`[audit] test_clock_offset_secs`): seconds added to the ledger's clock.
static CLOCK_OFFSET: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

fn set_clock_offset(secs: i64) {
    CLOCK_OFFSET.store(secs, std::sync::atomic::Ordering::Relaxed);
}

fn now_secs() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) as i64;
    (now + CLOCK_OFFSET.load(std::sync::atomic::Ordering::Relaxed)).max(0) as u64
}

pub const LEDGER_RECOVERED: &str = "ledger_recovered";
pub const GATEWAY_STARTED: &str = "gateway_started";
pub const GATEWAY_STOPPED: &str = "gateway_stopped";
/// The running configuration changed (OAA specs/01 §4.1): the new `config_hash`, the one before
/// and what changed it, so every hash a posture states is on the ledger.
pub const CONFIG_CHANGED: &str = "config_changed";
pub const AUTH_FAILED: &str = "auth_failed";
pub const AUDIT_EXPORTED: &str = "audit_exported";

/// One `auth_failed` record per (caller, reason) in this many seconds.
pub const AUTH_FAILED_WINDOW_SECS: u64 = 60;
/// At most this many `auth_failed` records in one window, whoever the callers are.
pub const AUTH_FAILED_PER_WINDOW: u32 = 30;
/// (caller, reason) pairs remembered at once; refusals beyond that count as flood.
const AUTH_FAILED_MAX_KEYS: usize = 4096;
/// Distinct callers counted in one flood record.
const AUTH_FAILED_MAX_FLOOD_CALLERS: usize = 1000;
/// One `audit_exported` record per (caller, tenant filter, action filter) in this many seconds.
pub const EXPORT_WINDOW_SECS: u64 = 86_400;
const EXPORT_MAX_KEYS: usize = 1024;

/// `sha256:<first 16 hex of SHA-256(credential)>`: the `caller` tag of a record.
pub fn caller_tag(credential: &str) -> String {
    use sha2::{Digest, Sha256};
    format!("sha256:{}", &hex::encode(Sha256::digest(credential.as_bytes()))[..16])
}

/// A value as one token of a `detail` (`key=value` pairs separated by spaces): whitespace and
/// control characters become `_`, and it is cut at 128 characters.
pub fn detail_token(v: &str) -> String {
    v.chars().take(128).map(|c| if c.is_whitespace() || c.is_control() { '_' } else { c }).collect()
}

/// The rate limits of `auth_failed`. Pure: it returns the entries to record.
///
/// The total number of refusals for a (caller, reason) is the number of its records plus the sum
/// of their `suppressed`; refusals left out because of the per-window cap are in the `flood`
/// record (`refused`), which belongs to no caller.
#[derive(Default)]
struct AuthFailLimiter {
    /// Start of the current window of the overall cap.
    window_start: u64,
    /// `auth_failed` records written in this window.
    written: u32,
    /// Refusals left out in this window because the cap was reached, and their callers.
    flood_refused: u64,
    flood_callers: std::collections::HashSet<String>,
    /// Per (caller, reason): when its last record was written, and the refusals since.
    seen: HashMap<(String, String), (u64, u64)>,
}

impl AuthFailLimiter {
    fn entry(caller: &str, reason: &str, suppressed: u64) -> Entry {
        let e = Entry::new(AUTH_FAILED, "deny").decision(reason).detail(&format!("suppressed={suppressed}"));
        if caller.is_empty() { e } else { e.caller(caller) }
    }

    /// Start a new window when the current one is over; the flood of the old one becomes one record.
    fn roll(&mut self, now: u64, out: &mut Vec<Entry>) {
        if now.saturating_sub(self.window_start) < AUTH_FAILED_WINDOW_SECS {
            return;
        }
        self.window_start = now;
        self.written = 0;
        if self.flood_refused > 0 {
            out.push(Entry::new(AUTH_FAILED, "deny").decision("flood").detail(&format!(
                "refused={} callers={}", self.flood_refused, self.flood_callers.len())));
            self.written = 1;
            self.flood_refused = 0;
            self.flood_callers.clear();
        }
    }

    fn flooded(&mut self, caller: &str, n: u64) {
        self.flood_refused += n;
        if self.flood_callers.len() < AUTH_FAILED_MAX_FLOOD_CALLERS {
            self.flood_callers.insert(caller.to_string());
        }
    }

    fn note(&mut self, caller: Option<&str>, reason: &str, now: u64) -> Vec<Entry> {
        let mut out = Vec::new();
        self.roll(now, &mut out);
        let caller = caller.unwrap_or("");
        let key = (caller.to_string(), reason.to_string());
        let suppressed = match self.seen.get_mut(&key) {
            Some((last, n)) if now.saturating_sub(*last) < AUTH_FAILED_WINDOW_SECS => {
                *n += 1;
                return out;
            }
            Some((_, n)) => *n,
            None => 0,
        };
        if self.written >= AUTH_FAILED_PER_WINDOW || (!self.seen.contains_key(&key) && self.seen.len() >= AUTH_FAILED_MAX_KEYS) {
            // over the cap: this refusal, and what was pending for the caller, go into the flood count
            self.seen.remove(&key);
            self.flooded(caller, 1 + suppressed);
            return out;
        }
        self.written += 1;
        self.seen.insert(key, (now, 0));
        out.push(Self::entry(caller, reason, suppressed));
        out
    }

    /// Report what a past window left out: the flood record, and for a (caller, reason) that
    /// did not come back, one record standing for its suppressed refusals.
    fn tick(&mut self, now: u64) -> Vec<Entry> {
        let mut out = Vec::new();
        self.roll(now, &mut out);
        let due: Vec<(String, String)> = self.seen.iter()
            .filter(|(_, (last, _))| now.saturating_sub(*last) >= AUTH_FAILED_WINDOW_SECS)
            .map(|(k, _)| k.clone())
            .collect();
        for key in due {
            let (_, n) = self.seen.remove(&key).unwrap_or((0, 0));
            if n == 0 {
                continue;
            }
            if self.written >= AUTH_FAILED_PER_WINDOW {
                self.flooded(&key.0, n);
            } else {
                self.written += 1;
                // the record stands for one of the suppressed refusals itself
                out.push(Self::entry(&key.0, &key.1, n - 1));
            }
        }
        out
    }

    /// Everything still counted, without regard to windows or the cap (a graceful stop).
    fn flush(&mut self) -> Vec<Entry> {
        let mut out = Vec::new();
        for ((caller, reason), (_, n)) in self.seen.drain() {
            if n > 0 {
                out.push(Self::entry(&caller, &reason, n - 1));
            }
        }
        if self.flood_refused > 0 {
            out.push(Entry::new(AUTH_FAILED, "deny").decision("flood").detail(&format!(
                "refused={} callers={}", self.flood_refused, self.flood_callers.len())));
            self.flood_refused = 0;
            self.flood_callers.clear();
        }
        out
    }
}

/// Exports counted per (caller, tenant filter, action filter). Pure: it returns the entry to record.
#[derive(Default)]
struct ExportTally {
    /// When the key's last record was written, and the exports since.
    seen: HashMap<(String, String, String), (u64, ExportCount)>,
}

#[derive(Default, Clone)]
struct ExportCount {
    exports: u64,
    records: u64,
    range: Option<(u64, u64)>,
}

impl ExportCount {
    fn add(&mut self, records: u64, range: Option<(u64, u64)>) {
        self.exports += 1;
        self.records += records;
        self.range = match (self.range, range) {
            (Some((a, b)), Some((c, d))) => Some((a.min(c), b.max(d))),
            (r, None) | (None, r) => r,
        };
    }

    fn entry(&self, key: &(String, String, String)) -> Entry {
        let range = self.range.map(|(a, b)| format!("{a}-{b}")).unwrap_or_else(|| "-".to_string());
        let e = Entry::new(AUDIT_EXPORTED, "ok").agent("admin").detail(&format!(
            "tenant={} action={} seq={range} records={} exports={}", key.1, key.2, self.records, self.exports));
        if key.0.is_empty() { e } else { e.caller(&key.0) }
    }
}

impl ExportTally {
    fn note(&mut self, caller: Option<&str>, tenant: Option<&str>, action: Option<&str>, records: u64, range: Option<(u64, u64)>, now: u64) -> Option<Entry> {
        let star = |v: Option<&str>| v.map(detail_token).unwrap_or_else(|| "*".to_string());
        let key = (caller.unwrap_or("").to_string(), star(tenant), star(action));
        if let Some((last, count)) = self.seen.get_mut(&key) {
            if now.saturating_sub(*last) < EXPORT_WINDOW_SECS {
                count.add(records, range);
                return None;
            }
        }
        // the first export of a window is recorded at once, with those counted since the last record
        let mut count = self.seen.remove(&key).map(|(_, c)| c).unwrap_or_default();
        count.add(records, range);
        if self.seen.len() >= EXPORT_MAX_KEYS {
            self.seen.retain(|_, (last, c)| c.exports > 0 || now.saturating_sub(*last) < EXPORT_WINDOW_SECS);
        }
        if self.seen.len() < EXPORT_MAX_KEYS {
            self.seen.insert(key.clone(), (now, ExportCount::default()));
        }
        Some(count.entry(&key))
    }

    fn flush(&mut self) -> Vec<Entry> {
        let mut out = Vec::new();
        for (key, (_, count)) in self.seen.iter_mut() {
            if count.exports > 0 {
                out.push(count.entry(key));
                *count = ExportCount::default();
            }
        }
        out
    }
}

/// Initialize the chain heads from an existing ledger file, so the chain and every tenant's chain
/// continue across restarts. One pass over the file: the last well-formed record is the head, and
/// the last record of each tenant that carries `tseq` is that tenant's head. A line that is not a
/// record (a partial trailing write) is skipped. A fresh, empty or stdout-only ledger starts at
/// genesis; a tenant whose records predate tenant chains starts its chain at `tseq` 0.
/// A ledger that does not end in a newline was cut off mid-write (a crash, a full disk) by an
/// earlier process. OAA specs/01 §3: the partly written line is removed, so the next record starts
/// on a line of its own and the chain goes on from the last whole record. A last line that is a
/// whole record and only lacks its newline gets the newline instead.
pub fn repair_tail(path: &str) -> std::io::Result<()> {
    use std::io::{Seek, SeekFrom, Write};
    let content = match std::fs::read(path) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if content.is_empty() || content.ends_with(b"\n") {
        return Ok(());
    }
    let start = content.iter().rposition(|b| *b == b'\n').map(|i| i + 1).unwrap_or(0);
    let tail = &content[start..];
    let whole = serde_json::from_slice::<Value>(tail)
        .ok()
        .map(|v| v.get("seq").is_some() && v.get("hash").is_some())
        .unwrap_or(false);
    let mut f = std::fs::OpenOptions::new().write(true).open(path)?;
    if whole {
        f.seek(SeekFrom::End(0))?;
        f.write_all(b"\n")?;
        eprintln!("⚠️  [audit] {path}: the last record lacked its line end; added");
    } else {
        f.set_len(start as u64)?;
        eprintln!("⚠️  [audit] {path}: removed a partly written last line ({} bytes)", tail.len());
    }
    f.sync_all()
}

static LEDGER_WRITE_FAILURES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The heads as the ledger's files give them. `for_tree`: also every record's hash and the
/// `tree_peaks` the deletions state (`[audit] tree`).
fn init_head_with(path: &str, for_tree: bool) -> Head {
    let mut head = Head::at(0, crate::attest::genesis_prev());
    if path.is_empty() {
        return head;
    }
    let active = std::path::Path::new(path);
    let content = match segments::read_all(active) {
        Ok(c) => c,
        Err(_) => return head,
    };
    // the active file's first record names the segment's month
    if let Some(r) = first_record(active) {
        head.active = Some((r.seq, segments::month_index(r.ts)));
    }
    let mut first: Option<u64> = None;
    let mut named_end: Option<u64> = None;
    let mut first_prev_ts: Option<u64> = None;
    let mut exports: HashMap<(String, String, String), u64> = HashMap::new();
    for line in content.lines() {
        let m = match serde_json::from_str::<Value>(line) {
            Ok(Value::Object(m)) => m,
            _ => continue,
        };
        let (seq, hash) = match (m.get("seq").and_then(|v| v.as_u64()), m.get("hash").and_then(|v| v.as_str())) {
            (Some(s), Some(h)) => (s, h),
            _ => continue,
        };
        if for_tree {
            match crate::tree::hash_from_hex(hash) {
                Some(h) if first.is_none() || seq == head.next_seq => head.hashes.push(h),
                _ => head.hash_gap = true,
            }
        }
        head.next_seq = seq + 1;
        head.last_hash = hash.to_string();
        first.get_or_insert(seq);
        if m.contains_key("prev_ts") {
            first_prev_ts.get_or_insert(seq);
        } else {
            head.no_prev_ts_max = Some(seq);
        }
        head.last_rec_ts = m.get("ts").and_then(|v| v.as_u64());
        match m.get("action").and_then(|v| v.as_str()) {
            Some(AUDIT_EXPORTED) => {
                let d = m.get("detail").and_then(|v| v.as_str()).unwrap_or("");
                let get = |k: &str| d.split_whitespace().find_map(|p| p.strip_prefix(k)).unwrap_or("*").to_string();
                let caller = m.get("caller").and_then(|v| v.as_str()).unwrap_or("").to_string();
                if let Some(ts) = m.get("ts").and_then(|v| v.as_u64()) {
                    exports.insert((caller, get("tenant="), get("action=")), ts);
                }
            }
            Some(LEDGER_PRUNED) => {
                if let Some(t) = m.get("through_seq").and_then(|v| v.as_u64()) {
                    head.last_pruned = Some((seq, t));
                }
                if let Some(e) = m.get("older_part_end").and_then(|v| v.as_u64()) {
                    named_end = Some(e);
                }
                if let Some(h) = m.get("next_pubkey_sha256").and_then(|v| v.as_str()) {
                    head.pruned_commitment = Some((seq, h.to_ascii_lowercase()));
                }
                if for_tree {
                    let peaks: Option<Vec<crate::tree::Hash>> = m.get("tree_peaks").and_then(|v| v.as_array())
                        .and_then(|a| a.iter().map(|h| h.as_str().and_then(crate::tree::hash_from_hex)).collect());
                    if let (Some(t), Some(p)) = (m.get("through_seq").and_then(|v| v.as_u64()), peaks) {
                        head.peaks.push((t, p));
                    }
                }
            }
            _ => {}
        }
        if m.get("tseq").is_some() && !m.contains_key("tprev_seq") && !m.contains_key("tprev_ts") {
            head.fieldless_max = Some(seq);
        }
        if let (Some(t), Some(tseq)) = (m.get("tenant").and_then(|v| v.as_str()), m.get("tseq").and_then(|v| v.as_u64())) {
            // the record's own seq and ts: what the tenant's next record names as `tprev_seq`
            // and `tprev_ts`, also for records written before those fields existed
            head.tenants.insert(t.to_string(), (tseq + 1, hash.to_string(), Some(seq), m.get("ts").and_then(|v| v.as_u64())));
        }
        if let Some(ts) = m.get("ts").and_then(|v| v.as_u64()) {
            head.last_ts = head.last_ts.max(ts);
        }
        note_lifecycle(&mut head, m.get("action").and_then(|v| v.as_str()).unwrap_or(""));
        match m.get("action").and_then(|v| v.as_str()) {
            Some(crate::attest::KEY_ROTATED) => {
                head.rotation_lines.push((seq, line.to_string()));
                head.rotations.push(Value::Object(m));
            }
            Some(crate::attest::KEY_COMMITTED) => {
                head.commitment_lines.push((seq, line.to_string()));
                head.commitments.push(Value::Object(m));
            }
            _ => {}
        }
    }
    head.first_seq = first.unwrap_or(head.next_seq);
    head.prev_ts_seen = first_prev_ts.is_some();
    head.exports_seen = exports.into_iter().collect();
    // specs/12 §3.1: where the older part ends, if the ledger has (or had) one: the first record
    // with prev_ts, when records before it are held (or what an earlier deletion named)
    head.older_part_end = named_end.or(match first_prev_ts {
        Some(g) if g > head.first_seq => Some(g),
        _ => None,
    });
    // rotations whose segment was deleted are still in the keys file (specs/12 §6)
    let held: std::collections::HashSet<u64> = head.rotation_lines.iter().map(|(s, _)| *s).collect();
    let mut earlier: Vec<(u64, String)> = lines_of_keys_file(&segments::keys_path(active)).into_iter().filter(|(s, _)| !held.contains(s) && *s < head.first_seq).collect();
    if !earlier.is_empty() {
        earlier.sort_by_key(|(s, _)| *s);
        let mut recs: Vec<Value> = earlier.iter().filter_map(|(_, l)| serde_json::from_str(l).ok()).collect();
        recs.append(&mut head.rotations);
        head.rotations = recs;
        earlier.append(&mut head.rotation_lines);
        head.rotation_lines = earlier;
    }
    // and so are the commitments (specs/01 §7.4 rule 4)
    let held: std::collections::HashSet<u64> = head.commitment_lines.iter().map(|(s, _)| *s).collect();
    let mut earlier: Vec<(u64, String)> = lines_of_keys_file(&segments::commitments_path(active)).into_iter().filter(|(s, _)| !held.contains(s) && *s < head.first_seq).collect();
    if !earlier.is_empty() {
        earlier.sort_by_key(|(s, _)| *s);
        let mut recs: Vec<Value> = earlier.iter().filter_map(|(_, l)| serde_json::from_str(l).ok()).collect();
        recs.append(&mut head.commitments);
        head.commitments = recs;
        earlier.append(&mut head.commitment_lines);
        head.commitment_lines = earlier;
    }
    head
}

/// Rotate the instance key (OAA specs/01 §7). **The gateway must be stopped**: this appends to
/// the ledger and replaces the key file.
///
/// 1. a fresh key is written next to the key file, as `<key_file>.next`;
/// 2. a `key_rotated` record, signed with the old key and naming both keys, goes into the ledger
///    and onto disk;
/// 3. `<key_file>.next` takes the key file's place. The old private key is gone with that.
///
/// Returns `(old public key, new public key, seq of the rotation record)`. If the process dies
/// between 2 and 3, the next start (or the next rotation) finishes the job, see
/// [`finish_interrupted_rotation`].
/// OAA specs/01 §7: the next key is made BEFORE the rotation, so the operator can publish it (§1)
/// and give it to everyone who pins the gateway's key (customer guards, tool servers) first. Writes
/// `<key_file>.prepared` (0600) or, when one is already there, returns that one: (public key hex,
/// whether it was made now).
pub fn prepare_instance_key(key_file: &str) -> Result<(String, bool), String> {
    use crate::attest::InstanceKey;
    if key_file.is_empty() {
        return Err("preparing a key needs [attestation] key_file".to_string());
    }
    let prepared = format!("{key_file}.prepared");
    if std::path::Path::new(&prepared).exists() {
        return Ok((InstanceKey::from_file(&prepared)?.public_hex(), false));
    }
    let key = InstanceKey::generate();
    key.write_new(&prepared)?;
    Ok((key.public_hex(), true))
}

/// Rotate to the prepared key (`prepare_instance_key`). Without one the rotation is refused unless
/// `allow_unprepared` (an emergency: a key nobody was given in advance, announced afterwards as
/// specs/01 §7.3 says).
pub fn rotate_instance_key(key_file: &str, ledger: &str, allow_unprepared: bool) -> Result<(String, String, u64), String> {
    let r = rotate_instance_key_with(key_file, ledger, &RotateOptions { allow_unprepared, ..Default::default() })?;
    Ok((r.old, r.new, r.seq))
}

/// The key document a gateway serves at `GET /v1/instance-keys` (OAA specs/01 §7.1): the key in
/// use and the rotation records, oldest first. From OAA 1.3 also the `key_committed` records and
/// the commitment the current key is under, when there are any (§7.4); without them the document
/// is the one of OAA 1.2.
pub fn key_document(current: &str, ledger: Option<&AuditLog>) -> Value {
    let mut doc = json!({"current": current, "rotations": ledger.map(|l| l.rotations()).unwrap_or_default()});
    let commitments = ledger.map(|l| l.commitments()).unwrap_or_default();
    if !commitments.is_empty() {
        doc["commitments"] = json!(commitments);
    }
    if let Some(c) = ledger.and_then(|l| l.commitment()) {
        doc["next_pubkey_sha256"] = json!(c);
    }
    doc
}

/// How a rotation is made (OAA specs/01 §7, and §7.4 and §7.5 from OAA 1.3).
#[derive(Default, Clone, Debug)]
pub struct RotateOptions {
    /// Rotate without a prepared key (an emergency). Never possible for a key that is under a
    /// commitment: that key rotates only to the key it committed to.
    pub allow_unprepared: bool,
    /// Commit the new key to the key after it. `None`: when the old key was under a commitment
    /// (the chain of commitments is not left, §7.4 rule 3).
    pub commit_next: Option<bool>,
    /// The public key after the new one (hex), when its private half is kept somewhere else: it is
    /// committed to, and no key is made here.
    pub next_pubkey: Option<String>,
    /// §7.5: report the old key as compromised and vouch for the records through this `seq`
    /// (`-1`: for none).
    pub vouched_through_seq: Option<i64>,
}

/// What a rotation did.
#[derive(Clone, Debug)]
pub struct Rotated {
    pub old: String,
    pub new: String,
    pub seq: u64,
    /// The old key was under a commitment, and the rotation fulfils it.
    pub fulfilled: bool,
    /// The commitment the record states for the new key (`next_pubkey_sha256`).
    pub next_commitment: Option<String>,
    /// The file that holds the key after the new one, when it was made here (`<key_file>.prepared`).
    pub next_key_file: Option<String>,
    /// What the operator should know (a compromise reported for a key that was under no commitment).
    pub warnings: Vec<String>,
}

/// [`rotate_instance_key`] with the choices of OAA 1.3. The rotation record always carries the new
/// key's own signature over the whole record (`possession`).
pub fn rotate_instance_key_with(key_file: &str, ledger: &str, opts: &RotateOptions) -> Result<Rotated, String> {
    use crate::attest::{key_commitment, InstanceKey};
    if key_file.is_empty() || ledger.is_empty() {
        return Err("a rotation needs [attestation] key_file and [audit] file".to_string());
    }
    finish_interrupted_rotation(key_file, ledger);
    let old = Arc::new(InstanceKey::from_file(key_file)?);
    let log = match AuditLog::from_config(&AuditConfig { enabled: true, file: ledger.to_string(), stdout: false, ..Default::default() }, Some(old.clone())) {
        Some(l) if l.file.is_some() => l,
        _ => return Err(format!("cannot open the ledger {ledger} for appending")),
    };
    let committed = log.commitment();
    let prepared = format!("{key_file}.prepared");
    let new = if std::path::Path::new(&prepared).exists() {
        let k = InstanceKey::from_file(&prepared)?;
        if k.public_hex() == old.public_hex() {
            return Err(format!("{prepared} holds the key in use; remove it and prepare a new one"));
        }
        k
    } else if let Some(c) = &committed {
        return Err(format!("the key in use is committed to its successor (SHA-256 {c}): put that key's file at {prepared}, then rotate. \
                            A committed key rotates only to the key it committed to (OAA specs/01 §7.4)"));
    } else if opts.allow_unprepared {
        InstanceKey::generate()
    } else {
        return Err("no prepared key: run --prepare-instance-key first, publish the key it prints and give it to \
                    every guard and tool server that pins the gateway (OAA specs/01 §7), then rotate; \
                    in an emergency add --unprepared".to_string());
    };
    let new = Arc::new(new);
    let new_hex = new.public_hex();
    if let Some(c) = &committed {
        if key_commitment(&new_hex).as_deref() != Some(c.as_str()) {
            return Err(format!("{prepared} holds another key than the one committed to in advance (SHA-256 {c}): \
                                a committed key rotates only to that key (OAA specs/01 §7.4)"));
        }
    }
    if log.rotations().iter().any(|r| r.get("old_pubkey").and_then(|v| v.as_str()) == Some(new_hex.as_str())) {
        return Err("that key signed this ledger before: a gateway never returns to an earlier key (OAA specs/01 §7); prepare a new one".to_string());
    }
    let seq = log.head().0;
    let mut warnings = vec![];
    if let Some(v) = opts.vouched_through_seq {
        if v < -1 || v >= seq as i64 {
            return Err(format!("vouched_through_seq must be -1 (no record) or the seq of a record before the rotation (seq {seq})"));
        }
        if committed.is_none() {
            warnings.push("the old key was under no commitment: a verifier reads this report of a compromise as proving nothing \
                           about who wrote it (OAA specs/01 §7.5). Announce the new key as §7.3 says".to_string());
        }
    }
    // the key after the new one: committed to in the rotation record itself
    let after = format!("{key_file}.after");
    let mut made_after = false;
    let next_commitment = if let Some(pk) = opts.next_pubkey.as_deref() {
        let pk = pk.trim().to_ascii_lowercase();
        if pk == new_hex || pk == old.public_hex() {
            return Err("the key after the new one must be a third key".to_string());
        }
        Some(key_commitment(&pk).ok_or("the next public key must be 64 hex characters")?)
    } else if opts.commit_next.unwrap_or(committed.is_some()) {
        let k = if std::path::Path::new(&after).exists() {
            InstanceKey::from_file(&after)?
        } else {
            let k = InstanceKey::generate();
            k.write_new(&after)?;
            made_after = true;
            k
        };
        key_commitment(&k.public_hex())
    } else {
        None
    };
    let undo = |next: Option<&str>| {
        if let Some(n) = next {
            let _ = std::fs::remove_file(n);
        }
        if made_after {
            let _ = std::fs::remove_file(&after);
        }
    };
    let next = format!("{key_file}.next");
    if let Err(e) = new.write_new(&next) {
        undo(None);
        return Err(e);
    }
    let mut entry = Entry::new(crate::attest::KEY_ROTATED, "ok")
        .agent("operator")
        .decision("rotate")
        .detail("the instance key was rotated: records after this one are signed with new_pubkey")
        .field("old_pubkey", json!(old.public_hex()))
        .field("new_pubkey", json!(new_hex));
    if let Some(c) = &next_commitment {
        entry = entry.field("next_pubkey_sha256", json!(c));
    }
    if let Some(v) = opts.vouched_through_seq {
        entry = entry.field("compromised", json!(true)).field("vouched_through_seq", json!(v));
    }
    // the new key signs the record too (possession), then the old key signs its hash
    *log.possessor.lock().unwrap_or_else(|e| e.into_inner()) = Some(new.clone());
    log.record(entry);
    *log.possessor.lock().unwrap_or_else(|e| e.into_inner()) = None;
    if !log.sync() || log.head().0 != seq + 1 {
        undo(Some(&next));
        return Err("the rotation record could not be written to the ledger".to_string());
    }
    std::fs::rename(&next, key_file).map_err(|e| format!("replace {key_file}: {e} (the new key is in {next}; start the gateway to finish)"))?;
    let _ = std::fs::remove_file(&prepared);      // it is the key now
    let mut next_key_file = None;
    if std::path::Path::new(&after).exists() && opts.next_pubkey.is_none() && next_commitment.is_some() {
        std::fs::rename(&after, &prepared).map_err(|e| format!("keep the next key: {e} (it is in {after}; start the gateway to finish)"))?;
        next_key_file = Some(prepared);
    }
    Ok(Rotated { old: old.public_hex(), new: new_hex, seq, fulfilled: committed.is_some(), next_commitment, next_key_file, warnings })
}

/// What [`commit_instance_key`] did.
#[derive(Clone, Debug)]
pub struct Committed {
    /// The key in use, which signed the commitment.
    pub pubkey: String,
    /// The next public key and its SHA-256, which the ledger now states.
    pub next_pubkey: String,
    pub commitment: String,
    /// The `seq` of the `key_committed` record; `None` when the key was already under this commitment.
    pub seq: Option<u64>,
    /// The file that holds the next key, when it was made or found here (`<key_file>.prepared`).
    pub next_key_file: Option<String>,
}

/// Commit the key in use to its successor (OAA 1.3, specs/01 §7.4): a `key_committed` record,
/// signed with the key in use, states the SHA-256 of the next public key. From then on this key
/// rotates only to that key. **The gateway must be stopped**: this appends to the ledger.
///
/// The next key is `next_pubkey` (hex) when its private half is kept somewhere else, as the
/// specification advises; otherwise the prepared key (`<key_file>.prepared`), made now when there
/// is none. A key has one commitment: a second, different one is refused.
pub fn commit_instance_key(key_file: &str, ledger: &str, next_pubkey: Option<&str>) -> Result<Committed, String> {
    use crate::attest::{key_commitment, InstanceKey};
    if key_file.is_empty() || ledger.is_empty() {
        return Err("a commitment needs [attestation] key_file and [audit] file".to_string());
    }
    finish_interrupted_rotation(key_file, ledger);
    let key = Arc::new(InstanceKey::from_file(key_file)?);
    let log = match AuditLog::from_config(&AuditConfig { enabled: true, file: ledger.to_string(), stdout: false, ..Default::default() }, Some(key.clone())) {
        Some(l) if l.file.is_some() => l,
        _ => return Err(format!("cannot open the ledger {ledger} for appending")),
    };
    check_signer(ledger, &key.public_hex())?;
    let held = log.commitment();
    let (next, next_key_file) = match next_pubkey {
        Some(pk) => (pk.trim().to_ascii_lowercase(), None),
        None => {
            // a key already committed to and kept elsewhere is not replaced by a new one made here
            if let Some(c) = held.as_ref().filter(|_| !std::path::Path::new(&format!("{key_file}.prepared")).exists()) {
                return Err(format!("the key in use is already committed (SHA-256 {c}); a key has one commitment (OAA specs/01 §7.4)"));
            }
            (prepare_instance_key(key_file)?.0, Some(format!("{key_file}.prepared")))
        }
    };
    let commitment = key_commitment(&next).ok_or("the next public key must be 64 hex characters")?;
    if next == key.public_hex() {
        return Err("the next key must be another key than the one in use".to_string());
    }
    if log.rotations().iter().any(|r| r.get("old_pubkey").and_then(|v| v.as_str()) == Some(next.as_str())) {
        return Err("that key signed this ledger before: a gateway never returns to an earlier key (OAA specs/01 §7)".to_string());
    }
    let done = |seq| Committed { pubkey: key.public_hex(), next_pubkey: next.clone(), commitment: commitment.clone(), seq, next_key_file: next_key_file.clone() };
    match held {
        Some(c) if c == commitment => return Ok(done(None)),
        Some(c) => return Err(format!("the key in use is already committed to another key (SHA-256 {c}): a key has one commitment, \
                                       and the first one stands (OAA specs/01 §7.4)")),
        None => {}
    }
    let seq = log.head().0;
    log.record(
        Entry::new(crate::attest::KEY_COMMITTED, "ok")
            .agent("operator")
            .decision("commit")
            .detail("the instance key was committed to its successor: it rotates only to the key with this SHA-256")
            .field("pubkey", json!(key.public_hex()))
            .field("next_pubkey_sha256", json!(commitment)),
    );
    if !log.sync() || log.head().0 != seq + 1 {
        return Err("the commitment record could not be written to the ledger".to_string());
    }
    Ok(done(Some(seq)))
}

/// After a ledger was restored from a backup (OAA specs/01 §3.1): check that the restored ledger
/// verifies as a chain and leave `<stem>.restored.json`, so the next start writes `ledger_restored`
/// naming the restored head and what the operator knows of the lost one. `lost_seq` is the last
/// seq the lost ledger is known to have reached, `lost_hash` that record's hash (64 hex). Returns
/// the restored ledger's last seq. The process that keeps the ledger must be stopped.
pub fn mark_restored(ledger: &str, lost_seq: Option<u64>, lost_hash: Option<&str>) -> Result<u64, String> {
    if ledger.is_empty() {
        return Err("[audit] must be enabled with a file".to_string());
    }
    if lost_hash.is_some_and(|h| h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit())) {
        return Err("the lost head's hash must be 64 hex characters".to_string());
    }
    if lost_hash.is_some() && lost_seq.is_none() {
        return Err("the lost head's hash needs its seq".to_string());
    }
    let rep = crate::attest::verify_ledger_with(ledger, None, false, None, &[]);
    if !rep.ok {
        return Err(format!("the restored ledger {ledger} does not verify as a chain: {}", rep.error.unwrap_or_default()));
    }
    let head = rep.head_seq.ok_or_else(|| "the restored ledger is empty".to_string())?;
    if lost_seq.is_some_and(|l| l < head) {
        return Err(format!("the lost head (seq {}) is before the restored ledger's last record (seq {head})", lost_seq.unwrap_or(0)));
    }
    let marker = segments::restored_marker_path(std::path::Path::new(ledger));
    let body = json!({ "lost_through_seq": lost_seq, "lost_through_hash": lost_hash });
    let _ = std::fs::remove_file(&marker);
    segments::write_new(&marker, body.to_string().as_bytes()).map_err(|e| format!("cannot write {}: {e}", marker.display()))?;
    Ok(head)
}

/// A rotation that stopped between writing its ledger record and replacing the key file left
/// `<key_file>.next` behind. If the ledger's last rotation record names exactly that key, the
/// rotation happened and the file takes the key file's place; otherwise it never happened and the
/// file is removed. The same for `<key_file>.after`, the key after the new one (OAA specs/01
/// §7.4): when that rotation record commits to it, it becomes the prepared key; otherwise nothing
/// names it and it is removed. Called at start, before the key is loaded.
pub fn finish_interrupted_rotation(key_file: &str, ledger: &str) {
    use crate::attest::InstanceKey;
    let (next, after, prepared) = (format!("{key_file}.next"), format!("{key_file}.after"), format!("{key_file}.prepared"));
    let exists = |p: &str| std::path::Path::new(p).exists();
    if key_file.is_empty() || !(exists(&next) || exists(&after)) {
        return;
    }
    let last = segments::read_all(std::path::Path::new(ledger)).ok().and_then(|content| {
        content
            .lines()
            .rev()
            .filter(|l| l.contains(crate::attest::KEY_ROTATED))
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .find(|r| r.get("action").and_then(|v| v.as_str()) == Some(crate::attest::KEY_ROTATED))
    });
    let named = |k: &str| last.as_ref().and_then(|r| r.get(k).and_then(|v| v.as_str()).map(String::from));
    if exists(&next) {
        match (InstanceKey::from_file(&next), named("new_pubkey")) {
            (Ok(k), Some(n)) if k.public_hex() == n => {
                if std::fs::rename(&next, key_file).is_ok() {
                    println!("🔑 Attestation: finished an interrupted key rotation (new pubkey {}…)", &n[..16]);
                }
            }
            _ => {
                let _ = std::fs::remove_file(&next);
            }
        }
    }
    if exists(&after) {
        let current = InstanceKey::from_file(key_file).ok().map(|k| k.public_hex());
        let committed = match (InstanceKey::from_file(&after), named("next_pubkey_sha256"), named("new_pubkey")) {
            // the last rotation led to the key in use and commits it to this one
            (Ok(k), Some(h), Some(n)) => crate::attest::key_commitment(&k.public_hex()).as_deref() == Some(h.as_str()) && current.as_deref() == Some(n.as_str()),
            _ => false,
        };
        if !committed {
            let _ = std::fs::remove_file(&after);
            return;
        }
        // the prepared file may still hold the key that is in use now
        if exists(&prepared) && InstanceKey::from_file(&prepared).ok().map(|k| k.public_hex()) == current {
            let _ = std::fs::remove_file(&prepared);
        }
        if exists(&prepared) {
            eprintln!("⚠️  [attestation] {after} holds the key the last rotation committed to, and {prepared} another one: \
                       put the committed key at {prepared} before the next rotation");
        } else if std::fs::rename(&after, &prepared).is_ok() {
            println!("🔑 Attestation: kept the key the last rotation committed to as {prepared}");
        }
    }
}

/// OAA specs/01 §7: a gateway signs with one key until a `key_rotated` record names the next, and
/// never returns to an earlier one. At start, the key in use must be the one that signed the
/// ledger's last record, or the `new_pubkey` of that record when it is a rotation. Otherwise a lost
/// or mistyped key file, or a restored old one, would silently continue the chain with a key
/// nobody can follow (fifth audit S2), so the gateway refuses to start. An empty ledger, or one
/// whose last record is unsigned, accepts any key.
pub fn check_signer(path: &str, pubkey_hex: &str) -> Result<(), String> {
    if path.is_empty() {
        return Ok(());
    }
    let content = match segments::read_all(std::path::Path::new(path)) {
        Ok(c) => c,
        Err(_) => return Ok(()),
    };
    let last = content
        .lines()
        .rev()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(|r| r.get("seq").is_some() && r.get("hash").is_some());
    let last = match last {
        Some(r) => r,
        None => return Ok(()),
    };
    let (hash, sig) = match (last.get("hash").and_then(|v| v.as_str()), last.get("sig").and_then(|v| v.as_str())) {
        (Some(h), Some(s)) => (h, s),
        _ => return Ok(()),
    };
    // after a rotation only the NEW key may continue: the rotation record is signed with the old
    // one, so "did it sign the last record" would let a restored old key file back in (01 §7:
    // never return to a key used before; sixth audit SF1)
    if last.get("action").and_then(|v| v.as_str()) == Some(crate::attest::KEY_ROTATED) {
        if last.get("new_pubkey").and_then(|v| v.as_str()) == Some(pubkey_hex) {
            return Ok(());
        }
    } else if crate::attest::verify_sig(pubkey_hex, hash.as_bytes(), sig) {
        return Ok(());
    }
    Err(format!(
        "the instance key (pubkey {}…) did not sign the last record of {path} and no key_rotated record names it. \
         Restore the key file that signed the ledger, or rotate with --rotate-instance-key (OAA specs/01 §7); \
         a gateway never continues its ledger with an unannounced key",
        &pubkey_hex[..16.min(pubkey_hex.len())]
    ))
}

/// Convenience: record on an optional audit log (no-op when audit is disabled).
pub fn record(audit: &Option<Arc<AuditLog>>, entry: Entry) {
    if let Some(a) = audit {
        a.record(entry);
    }
}

/// Selection criteria for a ledger export (`GET /admin/audit`). `None` = no constraint.
#[derive(Default, Debug, Clone)]
pub struct AuditFilter {
    /// Only records whose `tenant` equals this value.
    pub tenant: Option<String>,
    /// Only records with `seq >= since_seq`.
    pub since_seq: u64,
    /// Only records whose `action` equals this value.
    pub action: Option<String>,
    /// Only records with `ts >= since_ts` (Unix seconds, inclusive).
    pub since_ts: Option<u64>,
    /// Only records with `ts <= until_ts` (Unix seconds, inclusive).
    pub until_ts: Option<u64>,
    /// Only the records of one request (`req`).
    pub req: Option<String>,
}

/// `(seq, matches)` for a well-formed ledger record: every record the export reads, so that it can
/// tell where the ledger it read is contiguous (round-9 audit S2). `None` for a line that is not a
/// record (a partial trailing write).
pub fn ledger_line_seq_match(line: &str, f: &AuditFilter) -> Option<(u64, bool)> {
    let t = line.trim();
    if t.is_empty() {
        return None;
    }
    let seq = match serde_json::from_str::<Value>(t) {
        Ok(Value::Object(m)) => m.get("seq").and_then(|v| v.as_u64())?,
        _ => return None,
    };
    Some((seq, ledger_line_matches(t, f).is_some()))
}

/// The pure export filter: the record's `seq` when `line` is a well-formed ledger record (a JSON
/// object with a numeric `seq`) that satisfies every constraint in `f`; `None` otherwise — including
/// for unparseable lines such as a partial trailing write, which are skipped rather than an error.
pub fn ledger_line_matches(line: &str, f: &AuditFilter) -> Option<u64> {
    let line = line.trim();
    if line.is_empty() {
        return None;
    }
    let obj = match serde_json::from_str::<Value>(line) {
        Ok(Value::Object(m)) => m,
        _ => return None,
    };
    let seq = obj.get("seq").and_then(|v| v.as_u64())?;
    if seq < f.since_seq {
        return None;
    }
    let field_is = |key: &str, want: &Option<String>| match want {
        None => true,
        Some(w) => obj.get(key).and_then(|v| v.as_str()) == Some(w.as_str()),
    };
    if f.since_ts.is_some() || f.until_ts.is_some() {
        // a record without a numeric `ts` matches no time window
        let ts = obj.get("ts").and_then(|v| v.as_u64())?;
        if f.since_ts.is_some_and(|t| ts < t) || f.until_ts.is_some_and(|t| ts > t) {
            return None;
        }
    }
    if field_is("tenant", &f.tenant) && field_is("action", &f.action) && field_is("req", &f.req) {
        Some(seq)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_partly_written_last_line_is_removed_at_start() {
        let dir = std::env::temp_dir().join(format!("malgra-tail-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("audit.jsonl");
        let ps = p.to_str().unwrap();
        std::fs::write(&p, b"{\"seq\":0,\"hash\":\"aa\"}\n{\"seq\":1,\"ha").unwrap();
        repair_tail(ps).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"{\"seq\":0,\"hash\":\"aa\"}\n");
        // a whole record without its newline keeps the record and gets the newline
        std::fs::write(&p, b"{\"seq\":0,\"hash\":\"aa\"}").unwrap();
        repair_tail(ps).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"{\"seq\":0,\"hash\":\"aa\"}\n");
        repair_tail(ps).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"{\"seq\":0,\"hash\":\"aa\"}\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    use super::*;

    /// A record that cannot be written leaves the chain where it was (OAA specs/01 §3).
    #[test]
    fn a_failed_write_does_not_advance_the_chain() {
        let full = match std::fs::OpenOptions::new().write(true).open("/dev/full") {
            Ok(f) => f,
            Err(_) => return, // not on Linux
        };
        let head = Head::at(7, "ab".repeat(32));
        let log = AuditLog::for_test(Some(full), true, head);
        let before = AuditLog::write_failures();
        log.record(Entry::new("inference_allowed", "ok").tenant("4"));
        assert_eq!(log.head(), (7, "ab".repeat(32)));
        assert!(log.tenant_head("4").is_none());
        assert!(AuditLog::write_failures() > before);
    }

    /// A record that reached the file but not stable storage does not advance the chain either:
    /// fsync on /dev/null fails (EINVAL), so with fsync on nothing advances, and with it off the
    /// same write counts.
    #[test]
    fn a_record_not_on_stable_storage_does_not_advance_the_chain() {
        let open = || std::fs::OpenOptions::new().write(true).open("/dev/null").ok();
        let (Some(a), Some(b)) = (open(), open()) else { return };
        let head = || Head::at(3, "cd".repeat(32));
        if a.sync_data().is_ok() {
            return; // this platform syncs /dev/null: nothing to show
        }
        let synced = AuditLog::for_test(Some(a), true, head());
        synced.record(Entry::new("inference_allowed", "ok"));
        assert_eq!(synced.head(), (3, "cd".repeat(32)));
        let unsynced = AuditLog::for_test(Some(b), false, head());
        unsynced.record(Entry::new("inference_allowed", "ok"));
        assert_eq!(unsynced.head().0, 4);
    }

    #[test]
    fn audit_config_syncs_unless_told_not_to() {
        let on: AuditConfig = toml::from_str("enabled = true").unwrap();
        assert!(on.fsync);
        let off: AuditConfig = toml::from_str("enabled = true\nfsync = false").unwrap();
        assert!(!off.fsync);
    }

    #[test]
    fn entry_has_no_secret_fields_and_serializes() {
        let e = Entry::new("cred_vend", "ok")
            .agent("coder")
            .on_behalf_of("alice")
            .purpose("summarize orders")
            .target("sampleapp")
            .role("analyst")
            .handle("grant-123")
            .decision("allowed");
        let v = e.to_json(1700000000);
        assert_eq!(v["action"], "cred_vend");
        assert_eq!(v["on_behalf_of"], "alice");
        assert_eq!(v["handle"], "grant-123");
        // No field should ever carry a credential/secret.
        let s = v.to_string();
        assert!(!s.contains("password") && !s.contains("secret") && !s.contains("token"));
    }

    #[test]
    fn ledger_filter_selects_by_seq_tenant_and_action() {
        let line = |seq: u64, tenant: Option<&str>, action: &str| {
            json!({"seq": seq, "action": action, "tenant": tenant, "hash": "h"}).to_string()
        };
        let none = AuditFilter::default();
        assert_eq!(ledger_line_matches(&line(0, None, "a"), &none), Some(0));
        assert_eq!(ledger_line_matches(&line(7, Some("t1"), "a"), &none), Some(7));

        let since = AuditFilter { since_seq: 5, ..Default::default() };
        assert_eq!(ledger_line_matches(&line(4, None, "a"), &since), None);
        assert_eq!(ledger_line_matches(&line(5, None, "a"), &since), Some(5));

        let tenant = AuditFilter { tenant: Some("t1".into()), ..Default::default() };
        assert_eq!(ledger_line_matches(&line(1, Some("t1"), "a"), &tenant), Some(1));
        assert_eq!(ledger_line_matches(&line(2, Some("t2"), "a"), &tenant), None);
        assert_eq!(ledger_line_matches(&line(3, None, "a"), &tenant), None, "null tenant never matches a tenant filter");
        // Non-string tenant values never match either.
        assert_eq!(ledger_line_matches(r#"{"seq":9,"tenant":1,"action":"a"}"#, &tenant), None);

        let both = AuditFilter { tenant: Some("t1".into()), since_seq: 2, action: Some("pii_tokenized".into()), ..Default::default() };
        assert_eq!(ledger_line_matches(&line(2, Some("t1"), "pii_tokenized"), &both), Some(2));
        assert_eq!(ledger_line_matches(&line(2, Some("t1"), "policy_block"), &both), None);
        assert_eq!(ledger_line_matches(&line(1, Some("t1"), "pii_tokenized"), &both), None);

        // Unparseable / malformed lines are skipped, never an error.
        assert_eq!(ledger_line_matches("", &none), None);
        assert_eq!(ledger_line_matches("{\"seq\": 3, \"action\": \"a\"", &none), None, "partial trailing write");
        assert_eq!(ledger_line_matches("[1,2]", &none), None);
        assert_eq!(ledger_line_matches(r#"{"action":"a"}"#, &none), None, "no seq");
        assert_eq!(ledger_line_matches(r#"{"seq":"3","action":"a"}"#, &none), None, "seq must be numeric");
        assert_eq!(ledger_line_matches("not json", &none), None);
    }
}

#[cfg(test)]
mod round8_tests {
    use super::*;
    use std::path::Path;

    fn tmp(name: &str) -> String {
        let p = std::env::temp_dir().join(format!("malgra-r8-{}-{name}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&p);
        p.to_str().unwrap().to_string()
    }

    /// The whole ledger: closed segments in seq order, then the active file.
    fn lines(path: &str) -> Vec<Value> {
        segments::read_all(Path::new(path)).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect()
    }

    /// Remove a test ledger with its closed segments and keys file.
    fn remove(path: &str) {
        let p = Path::new(path);
        for (_, seg) in segments::closed_segments(p) {
            let _ = std::fs::remove_file(seg);
        }
        let _ = std::fs::remove_file(segments::keys_path(p));
        let _ = std::fs::remove_file(p);
    }

    fn open(path: &str) -> Arc<AuditLog> {
        AuditLog::from_config(&AuditConfig { enabled: true, file: path.to_string(), stdout: false, ..Default::default() }, None).unwrap()
    }

    #[test]
    fn on_failure_is_serve_or_refuse() {
        let c: AuditConfig = toml::from_str("enabled = true").unwrap();
        assert_eq!(c.on_failure, "serve");
        assert!(c.check().is_ok() && c.retention_days.is_none() && c.time_source.is_none());
        let c: AuditConfig = toml::from_str("enabled = true\non_failure = \"refuse\"\nretention_days = 365\ntime_source = \"ntp: time.example\"").unwrap();
        assert!(c.check().is_ok());
        assert_eq!((c.retention_days, c.time_source.as_deref()), (Some(365), Some("ntp: time.example")));
        let c: AuditConfig = toml::from_str("enabled = true\non_failure = \"drop\"").unwrap();
        assert!(c.check().is_err());
    }

    /// Every tenant record names the seq and the ts of the tenant's previous record; the first
    /// one names neither. A restart continues from what the file holds, also for records
    /// written before the fields existed.
    #[test]
    fn tenant_records_name_the_seq_and_ts_of_the_one_before() {
        let path = tmp("tprev");
        let log = open(&path);
        log.record(Entry::new("inference_allowed", "ok").tenant("a"));
        log.record(Entry::new("profiles_updated", "ok"));
        log.record(Entry::new("inference_allowed", "ok").tenant("b"));
        log.record(Entry::new("inference_allowed", "ok").tenant("a"));
        drop(log);
        let r = lines(&path);
        assert_eq!((r[0]["tseq"].as_u64(), &r[0]["tprev_seq"], &r[0]["tprev_ts"]), (Some(0), &Value::Null, &Value::Null));
        assert!(r[1].get("tprev_seq").is_none() && r[1].get("tprev_ts").is_none(), "no tenant, no tenant fields");
        assert_eq!((&r[2]["tprev_seq"], &r[2]["tprev_ts"]), (&Value::Null, &Value::Null));
        assert_eq!((r[3]["tseq"].as_u64(), r[3]["tprev_seq"].as_u64(), &r[3]["tprev_ts"]), (Some(1), Some(0), &r[0]["ts"]));
        // an older ledger: the tenant's last record has no tprev_seq; the scan takes its seq and ts
        let old = tmp("tprev-old");
        std::fs::write(&old, format!("{}\n", json!({"seq": 41, "ts": 1700000000u64, "action": "x", "tenant": "a", "tseq": 5, "tprev": "00", "hash": "ab".repeat(32)}))).unwrap();
        let log = open(&old);
        log.record(Entry::new("inference_allowed", "ok").tenant("a"));
        drop(log);
        let r = lines(&old);
        assert_eq!((r[1]["seq"].as_u64(), r[1]["tseq"].as_u64(), r[1]["tprev_seq"].as_u64(), r[1]["tprev_ts"].as_u64()), (Some(42), Some(6), Some(41), Some(1700000000)));
        remove(&path);
        remove(&old);
    }

    /// A record's `ts` is never earlier than the record before it, also when the host clock
    /// stepped back: the head keeps the last ts, and a restart reads it from the file.
    #[test]
    fn a_record_is_never_dated_before_the_one_before_it() {
        let path = tmp("ts");
        let ahead = now_secs() + 100_000;
        std::fs::write(&path, format!("{}\n", json!({"seq": 0, "ts": ahead, "action": "x", "tenant": "a", "tseq": 0, "tprev": "00", "hash": "ab".repeat(32)}))).unwrap();
        let log = open(&path);
        log.record(Entry::new("inference_allowed", "ok").tenant("a"));
        log.record(Entry::new("profiles_updated", "ok"));
        drop(log);
        let r = lines(&path);
        assert_eq!((r[1]["ts"].as_u64(), r[2]["ts"].as_u64()), (Some(ahead), Some(ahead)));
        assert_eq!(r[1]["tprev_ts"].as_u64(), Some(ahead));
        let _ = std::fs::remove_file(&path);
    }

    /// After records were lost, the first record that can be written again is `ledger_recovered`
    /// with their number and the time of the first; then the record that found the ledger back.
    #[test]
    fn the_ledger_says_what_it_lost() {
        let path = tmp("lost");
        let good = || std::fs::OpenOptions::new().create(true).append(true).open(&path).unwrap();
        std::fs::write(&path, "").unwrap();
        let read_only = std::fs::File::open(&path).unwrap(); // every write to it fails
        let mut log = AuditLog::for_test(Some(read_only), true, Head::at(0, crate::attest::genesis_prev()));
        assert!(log.healthy() && log.ensure_writable());
        log.record(Entry::new("inference_allowed", "ok").tenant("a"));
        log.record(Entry::new("inference_allowed", "ok").tenant("a"));
        assert!(!log.healthy());
        assert!(log.ensure_writable(), "serve: a request goes ahead whatever the ledger does");
        assert_eq!(log.head().0, 0, "nothing advanced");
        log.refuse = true;
        assert!(!log.ensure_writable(), "refuse: not while the ledger cannot be written");
        assert_eq!(log.head().0, 0, "a failed recovery attempt writes nothing");
        *log.file.as_ref().unwrap().lock().unwrap() = good();
        assert!(log.ensure_writable(), "the recovery record could be written");
        assert!(log.healthy());
        log.record(Entry::new("inference_allowed", "ok").tenant("a"));
        let r = lines(&path);
        assert_eq!(r.len(), 2);
        assert_eq!((r[0]["action"].as_str(), r[0]["result"].as_str(), r[0]["seq"].as_u64(), &r[0]["tenant"]), (Some(LEDGER_RECOVERED), Some("warn"), Some(0), &Value::Null));
        let detail = r[0]["detail"].as_str().unwrap();
        assert!(detail.starts_with("lost=2 since_ts=") && detail["lost=2 since_ts=".len()..].parse::<u64>().unwrap() > 0, "{detail}");
        assert_eq!((r[1]["action"].as_str(), r[1]["seq"].as_u64(), r[1]["tseq"].as_u64()), (Some("inference_allowed"), Some(1), Some(0)));
        // serve mode: the next record that can be written brings the recovery record with it
        *log.file.as_ref().unwrap().lock().unwrap() = std::fs::File::open(&path).unwrap();
        log.refuse = false;
        log.record(Entry::new("policy_block", "deny"));
        *log.file.as_ref().unwrap().lock().unwrap() = good();
        log.record(Entry::new("policy_block", "deny"));
        let r = lines(&path);
        assert_eq!(r.iter().map(|x| x["action"].as_str().unwrap()).collect::<Vec<_>>(), ["ledger_recovered", "inference_allowed", "ledger_recovered", "policy_block"]);
        assert!(r[2]["detail"].as_str().unwrap().starts_with("lost=1 since_ts="));
        let _ = std::fs::remove_file(&path);
    }

    /// `prior`: how the ledger ended before this start.
    #[test]
    fn a_start_knows_how_the_gateway_stopped() {
        let path = tmp("prior");
        let log = open(&path);
        assert_eq!(log.prior(), "first");
        log.record(Entry::new(GATEWAY_STARTED, "ok"));
        drop(log);
        assert_eq!(open(&path).prior(), "unclean");
        let log = open(&path);
        log.record(Entry::new(GATEWAY_STOPPED, "ok"));
        drop(log);
        assert_eq!(open(&path).prior(), "clean");
        // a key rotation is made while the gateway is stopped: still a clean stop
        let log = open(&path);
        log.record(Entry::new(crate::attest::KEY_ROTATED, "ok"));
        drop(log);
        assert_eq!(open(&path).prior(), "clean");
        let log = open(&path);
        log.record(Entry::new("inference_allowed", "ok"));
        drop(log);
        assert_eq!(open(&path).prior(), "unclean");
        let _ = std::fs::remove_file(&path);
    }

    /// With Core in a process of its own, Core's stop comes after the gateway's: still a clean
    /// stop. Core's stop while its gateway was still running is not, and a gateway starting in
    /// front of a running Core learns how the gateway before it stopped (prior_now).
    #[test]
    fn cores_own_stop_is_clean_only_after_the_gateways() {
        let path = tmp("prior-core");
        let log = open(&path);
        for a in [CORE_STARTED, GATEWAY_STARTED, "inference_allowed", GATEWAY_STOPPED, CORE_STOPPED] {
            log.record(Entry::new(a, "ok"));
        }
        drop(log);
        assert_eq!(open(&path).prior(), "clean", "gateway_stopped, then core_stopped");
        let log = open(&path);
        for a in [CORE_STARTED, GATEWAY_STARTED, "inference_allowed", CORE_STOPPED] {
            log.record(Entry::new(a, "ok"));
        }
        drop(log);
        assert_eq!(open(&path).prior(), "unclean", "Core stopped while its gateway had not");
        let log = open(&path);
        log.record(Entry::new(CORE_STARTED, "ok"));
        assert_eq!(log.prior_now(), "unclean");
        log.record(Entry::new(GATEWAY_STARTED, "ok"));
        log.record(Entry::new(GATEWAY_STOPPED, "ok"));
        assert_eq!(log.prior_now(), "clean", "a gateway restarting in front of a running Core");
        log.record(Entry::new(GATEWAY_STARTED, "ok"));
        log.record(Entry::new("inference_allowed", "ok"));
        assert_eq!(log.prior_now(), "unclean", "that gateway did not stop");
        drop(log);
        // Core on its own (with [http] it writes gateway_started and gateway_stopped itself)
        let log = open(&path);
        log.record(Entry::new(GATEWAY_STOPPED, "ok"));
        log.record(Entry::new(CORE_STOPPED, "ok"));
        drop(log);
        assert_eq!(open(&path).prior(), "clean");
        let _ = std::fs::remove_file(&path);
    }

    fn shape(e: &Entry) -> (String, Option<String>, Option<String>, Option<String>) {
        (e.action.clone(), e.decision.clone(), e.caller.clone(), e.detail.clone())
    }

    #[test]
    fn auth_failed_once_a_minute_per_caller_and_reason() {
        let mut l = AuthFailLimiter::default();
        let t = 1_000_000;
        let first = l.note(Some("sha256:aa"), "unknown_credential", t);
        assert_eq!(first.len(), 1);
        assert_eq!(shape(&first[0]), (AUTH_FAILED.into(), Some("unknown_credential".into()), Some("sha256:aa".into()), Some("suppressed=0".into())));
        assert_eq!(first[0].result, "deny");
        assert!(first[0].tenant.is_none());
        assert!(l.note(Some("sha256:aa"), "unknown_credential", t + 1).is_empty());
        assert!(l.note(Some("sha256:aa"), "unknown_credential", t + 59).is_empty());
        // another reason, another caller, no credential at all: each its own record
        assert_eq!(l.note(Some("sha256:aa"), "admin_credential", t + 2).len(), 1);
        assert_eq!(l.note(Some("sha256:bb"), "unknown_credential", t + 2).len(), 1);
        let none = l.note(None, "missing_credential", t + 2);
        assert!(none.len() == 1 && none[0].caller.is_none());
        // the next record of the caller says what was left out
        let next = l.note(Some("sha256:aa"), "unknown_credential", t + 60);
        assert_eq!(next[0].detail.as_deref(), Some("suppressed=2"));
        // a caller that does not come back: the tick writes one record standing for its
        // suppressed refusals (records + sum of suppressed = refusals)
        assert!(l.note(Some("sha256:bb"), "unknown_credential", t + 3).is_empty());
        assert!(l.note(Some("sha256:bb"), "unknown_credential", t + 4).is_empty());
        assert!(l.tick(t + 30).is_empty());
        let late = l.tick(t + 62);
        assert_eq!(late.len(), 1);
        assert_eq!(shape(&late[0]), (AUTH_FAILED.into(), Some("unknown_credential".into()), Some("sha256:bb".into()), Some("suppressed=1".into())));
        assert!(l.tick(t + 200).is_empty());
        assert!(l.seen.is_empty(), "nothing is remembered once its window has passed");
    }

    #[test]
    fn auth_failed_cannot_flood_the_ledger() {
        let mut l = AuthFailLimiter::default();
        let t = 2_000_000;
        let mut written = 0;
        for i in 0..100 {
            written += l.note(Some(&format!("sha256:{i:04}")), "unknown_credential", t + 1).len();
        }
        assert_eq!(written, AUTH_FAILED_PER_WINDOW as usize);
        assert!(l.tick(t + 30).is_empty(), "the window is not over");
        // the next window opens with ONE record for everything the cap left out
        let next = l.note(Some("sha256:late"), "unknown_credential", t + 61);
        assert_eq!(next.len(), 2);
        assert_eq!(shape(&next[0]), (AUTH_FAILED.into(), Some("flood".into()), None, Some("refused=70 callers=70".into())));
        assert_eq!(next[1].caller.as_deref(), Some("sha256:late"));
        // or the tick writes it, when nobody is refused any more
        let mut l = AuthFailLimiter::default();
        for i in 0..40 {
            l.note(Some(&format!("sha256:{i:04}")), "unknown_credential", t + 1);
        }
        let ticked = l.tick(t + 61);
        assert_eq!(ticked.len(), 1);
        assert_eq!(ticked[0].detail.as_deref(), Some("refused=10 callers=10"));
        // memory is bounded: past the cap on remembered callers a refusal is counted as flood
        let mut l = AuthFailLimiter::default();
        for i in 0..(AUTH_FAILED_MAX_KEYS + 50) {
            l.note(Some(&format!("sha256:{i:06}")), "unknown_credential", t + (i as u64 / 20) * 60);
            assert!(l.seen.len() <= AUTH_FAILED_MAX_KEYS);
        }
        // a graceful stop reports what is still counted
        let mut l = AuthFailLimiter::default();
        l.note(Some("sha256:aa"), "unknown_credential", t);
        l.note(Some("sha256:aa"), "unknown_credential", t + 1);
        l.note(Some("sha256:aa"), "unknown_credential", t + 2);
        let flushed = l.flush();
        assert_eq!(flushed.len(), 1);
        assert_eq!(flushed[0].detail.as_deref(), Some("suppressed=1"));
        assert!(l.flush().is_empty());
    }

    #[test]
    fn exports_are_recorded_once_a_day_per_filter() {
        let mut x = ExportTally::default();
        let t = 3_000_000;
        let first = x.note(Some("sha256:ad"), Some("7"), None, 3, Some((10, 14)), t).unwrap();
        assert_eq!(shape(&first), (AUDIT_EXPORTED.into(), None, Some("sha256:ad".into()), Some("tenant=7 action=* seq=10-14 records=3 exports=1".into())));
        assert!(first.tenant.is_none(), "never on a tenant's chain");
        assert_eq!(first.result, "ok");
        // the same filter within the 24 hours is counted, another filter is its own record
        assert!(x.note(Some("sha256:ad"), Some("7"), None, 2, Some((15, 16)), t + 60).is_none());
        assert!(x.note(Some("sha256:ad"), Some("7"), None, 0, None, t + 120).is_none());
        let other = x.note(Some("sha256:ad"), None, Some("policy_block"), 0, None, t + 60).unwrap();
        assert_eq!(other.detail.as_deref(), Some("tenant=* action=policy_block seq=- records=0 exports=1"));
        // an hour later, and a second short of the 24 hours, it is still counted
        assert!(x.note(Some("sha256:ad"), Some("7"), None, 0, None, t + 3600).is_none());
        assert!(x.note(Some("sha256:ad"), Some("7"), None, 0, None, t + EXPORT_WINDOW_SECS - 1).is_none());
        // the first export of the next 24 hours carries those counted in between
        assert_eq!(EXPORT_WINDOW_SECS, 86_400);
        let next = x.note(Some("sha256:ad"), Some("7"), None, 1, Some((17, 17)), t + EXPORT_WINDOW_SECS).unwrap();
        assert_eq!(next.detail.as_deref(), Some("tenant=7 action=* seq=15-17 records=3 exports=5"));
        // a stop writes what is still counted, once
        assert!(x.note(Some("sha256:ad"), Some("7"), None, 4, Some((18, 30)), t + EXPORT_WINDOW_SECS + 100).is_none());
        let flushed = x.flush();
        assert_eq!(flushed.len(), 1);
        assert_eq!(flushed[0].detail.as_deref(), Some("tenant=7 action=* seq=18-30 records=4 exports=1"));
        assert!(x.flush().is_empty());
        // a filter value is one token of the detail, whatever it holds
        let odd = x.note(None, Some("a b\nc"), None, 0, None, t).unwrap();
        assert!(odd.detail.as_deref().unwrap().starts_with("tenant=a_b_c action=* "));
        assert!(odd.caller.is_none());
    }

    #[test]
    fn export_filters_by_time_and_request() {
        let line = |seq: u64, ts: u64, req: Option<&str>| json!({"seq": seq, "ts": ts, "action": "a", "req": req, "hash": "h"}).to_string();
        let window = AuditFilter { since_ts: Some(100), until_ts: Some(200), ..Default::default() };
        assert_eq!(ledger_line_matches(&line(1, 99, None), &window), None);
        assert_eq!(ledger_line_matches(&line(2, 100, None), &window), Some(2), "since_ts is inclusive");
        assert_eq!(ledger_line_matches(&line(3, 200, None), &window), Some(3), "until_ts is inclusive");
        assert_eq!(ledger_line_matches(&line(4, 201, None), &window), None);
        assert_eq!(ledger_line_matches(r#"{"seq":5,"action":"a"}"#, &window), None, "no ts, no window");
        let since = AuditFilter { since_ts: Some(150), ..Default::default() };
        assert_eq!(ledger_line_matches(&line(6, 149, None), &since), None);
        assert_eq!(ledger_line_matches(&line(7, 9999, None), &since), Some(7));
        let req = AuditFilter { req: Some("abcd".into()), ..Default::default() };
        assert_eq!(ledger_line_matches(&line(8, 1, Some("abcd")), &req), Some(8));
        assert_eq!(ledger_line_matches(&line(9, 1, Some("ffff")), &req), None);
        assert_eq!(ledger_line_matches(&line(10, 1, None), &req), None);
    }

    #[test]
    fn a_detail_token_is_one_token() {
        assert_eq!(detail_token("gpt-4o"), "gpt-4o");
        assert_eq!(detail_token("x route=local\nmodel=y"), "x_route=local_model=y");
        assert_eq!(detail_token(&"m".repeat(500)).len(), 128);
        assert_eq!(caller_tag("sk-nobody").len(), "sha256:".len() + 16);
    }
}

#[cfg(test)]
mod vocabulary_tests {
    use super::*;

    #[test]
    fn old_result_words_are_recorded_as_the_spec_names_them() {
        assert_eq!(Entry::new("mcp_tool_call", "success").result, "ok");
        assert_eq!(Entry::new("mcp_tool_call", "blocked").result, "deny");
        assert_eq!(Entry::new("x", "denied").result, "deny");
        assert_eq!(Entry::new("policy_block", "withheld").result, "withheld");
        assert_eq!(Entry::new("x", "warn").result, "warn");
    }
}

#[cfg(test)]
mod rotation_round_tests {
    #[test]
    fn a_rotation_never_returns_to_an_earlier_key() {
        use crate::attest::InstanceKey;
        let dir = std::env::temp_dir().join(format!("malgra-rot-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key = dir.join("instance.key"); let ledger = dir.join("audit.jsonl"); let saved = dir.join("a.key");
        let (key, ledger, saved) = (key.to_str().unwrap(), ledger.to_str().unwrap(), saved.to_str().unwrap());
        let a = InstanceKey::generate();
        a.write_new(key).unwrap();
        a.write_new(saved).unwrap();
        InstanceKey::generate().write_new(&format!("{key}.prepared")).unwrap();
        super::rotate_instance_key(key, ledger, false).expect("A to B");
        std::fs::copy(saved, format!("{key}.prepared")).unwrap();
        let e = super::rotate_instance_key(key, ledger, false).err().expect("B back to A is refused");
        assert!(e.contains("earlier key"), "{e}");
        std::fs::remove_dir_all(&dir).ok();
    }
}

#[cfg(test)]
mod retention_tests {
    //! Segments and deletion (OAA specs/12; plan steps 1–3). The ledgers are built by hand with
    //! old timestamps, so the tests need no shifted clock (that knob is process-wide).
    use super::*;
    use std::path::{Path, PathBuf};

    const JAN_2024: u64 = 1_704_844_800; // 2024-01-10
    const FEB_2024: u64 = 1_707_523_200; // 2024-02-10
    const MAR_2024: u64 = 1_710_028_800; // 2024-03-10

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("malgra-ret-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// A chained ledger of `(ts, action, tenant)`, with tenant chains and their tprev_seq/tprev_ts,
    /// split into monthly segments the way the gateway closes them.
    fn build(active: &Path, recs: &[(u64, &str, Option<&str>)]) {
        // records before the first gateway_started (when it is not the first record) are an older
        // gateway's: no prev_ts; from it on every record names the ts of the one before (specs/01 §2)
        let started = recs.iter().position(|r| r.1 == GATEWAY_STARTED).unwrap_or(0);
        let mut prev_ts: Option<u64> = None;
        let mut prev = crate::attest::genesis_prev();
        let mut tenants: HashMap<String, (u64, String, Option<u64>, Option<u64>)> = HashMap::new();
        let mut text = String::new();
        for (seq, (ts, action, tenant)) in recs.iter().enumerate() {
            let mut m = serde_json::Map::new();
            m.insert("ts".into(), json!(ts));
            m.insert("seq".into(), json!(seq));
            m.insert("action".into(), json!(action));
            m.insert("result".into(), json!("ok"));
            m.insert("tenant".into(), json!(tenant));
            m.insert("prev".into(), json!(prev));
            if seq >= started {
                m.insert("prev_ts".into(), json!(prev_ts));
            }
            prev_ts = Some(*ts);
            if *action == crate::attest::KEY_ROTATED {
                m.insert("detail".into(), json!("a rotation kept for the test"));
            }
            if let Some(t) = tenant {
                let (n, tprev, ps, pt) = tenants.get(*t).cloned().unwrap_or((0, crate::attest::genesis_prev(), None, None));
                m.insert("tseq".into(), json!(n));
                m.insert("tprev".into(), json!(tprev));
                m.insert("tprev_seq".into(), json!(ps));
                m.insert("tprev_ts".into(), json!(pt));
            }
            let hash = crate::attest::hash_body(&crate::attest::canonical(&Value::Object(m.clone())));
            if let Some(t) = tenant {
                let n = tenants.get(*t).map(|x| x.0).unwrap_or(0);
                tenants.insert(t.to_string(), (n + 1, hash.clone(), Some(seq as u64), Some(*ts)));
            }
            m.insert("hash".into(), json!(hash));
            prev = hash;
            text.push_str(&Value::Object(m).to_string());
            text.push('\n');
        }
        std::fs::write(active, &text).unwrap();
        segments::split(active).unwrap();
        std::fs::remove_file(active.with_extension("jsonl.pre-split")).ok();
        assert_eq!(segments::read_all(active).unwrap(), text, "the split keeps every byte");
    }

    /// Jan 2024: started, a, b | Feb 2024: a, key_rotated | Mar 2024: a | now: a (active).
    fn sample(active: &Path) {
        let now = now_secs();
        build(active, &[
            (JAN_2024, GATEWAY_STARTED, None), (JAN_2024 + 1, "x", Some("a")), (JAN_2024 + 2, "x", Some("b")),
            (FEB_2024, "x", Some("a")), (FEB_2024 + 1, crate::attest::KEY_ROTATED, None),
            (MAR_2024, "x", Some("a")),
            (now, "x", Some("a")),
        ]);
    }

    fn open(active: &Path, prune: bool, hold: bool) -> Arc<AuditLog> {
        AuditLog::from_config(&AuditConfig {
            enabled: true, file: active.to_str().unwrap().to_string(), stdout: false,
            prune, retention_hold: hold, retention_days: Some(365), ..Default::default()
        }, None).unwrap()
    }

    fn records(active: &Path) -> Vec<Value> {
        segments::read_all(active).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect()
    }

    #[test]
    fn a_new_month_closes_the_active_segment() {
        let d = dir("roll");
        let active = d.join("audit.jsonl");
        build(&active, &[(JAN_2024, GATEWAY_STARTED, None), (JAN_2024 + 5, "x", None)]);
        assert!(segments::closed_segments(&active).is_empty(), "one month: the active file only");
        let log = open(&active, false, false);
        log.record(Entry::new("x", "ok"));
        drop(log);
        let segs = segments::closed_segments(&active);
        assert_eq!(segs.len(), 1);
        assert_eq!(segs[0].1, d.join("audit.000000000000.jsonl"), "named after its first seq");
        let act: Vec<Value> = std::fs::read_to_string(&active).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        assert_eq!((act.len(), act[0]["seq"].as_u64()), (1, Some(2)), "the new month's record begins the new file");
        let r = crate::attest::verify_ledger(d.to_str().unwrap(), None, false);
        assert!(r.ok && r.entries == 3, "a directory verifies as one ledger: {:?}", r.error);
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn a_deletion_is_recorded_before_anything_goes_and_the_ledger_verifies() {
        let d = dir("prune");
        let active = d.join("audit.jsonl");
        sample(&active);
        assert_eq!(segments::closed_segments(&active).len(), 3);
        let log = open(&active, true, false);
        let done = log.prune_if_due(true).unwrap().expect("two months are past the period");
        assert_eq!((done.cut, done.records, done.segments, done.tenants, done.older_part), (5, 5, 2, 2, false));
        assert_eq!(log.first_seq(), 5);
        assert_eq!(log.prune_if_due(true).unwrap().map(|d| d.cut), None, "nothing more is due");
        drop(log);
        let segs: Vec<u64> = segments::closed_segments(&active).iter().map(|s| s.0).collect();
        assert_eq!(segs, vec![5], "January and February are gone, March stays (its successor is young)");
        let r = records(&active);
        assert_eq!(r[0]["seq"].as_u64(), Some(5));
        let p = r.iter().find(|x| x["action"] == LEDGER_PRUNED).unwrap();
        assert_eq!((p["through_seq"].as_u64(), p["cut_ts"].as_u64(), p["records"].as_u64(), p["retention_days"].as_u64()),
                   (Some(4), Some(MAR_2024), Some(5), Some(365)));
        assert!(p.get("older_part_end").is_none() && p["tenant"].is_null() && p["agent_id"] == "gateway");
        let q: Vec<&Value> = r.iter().filter(|x| x["action"] == TENANT_PRUNED).collect();
        assert_eq!(q.len(), 2);
        assert!(q.iter().all(|x| x["seq"].as_u64() > p["seq"].as_u64() && x["through_seq"] == 4 && x.get("older_part").is_none()));
        let qa = q.iter().find(|x| x["tenant"] == "a").unwrap();
        assert_eq!((qa["through_tseq"].as_u64(), qa["records"].as_u64()), (Some(1), Some(2)));
        let v = crate::attest::verify_ledger(d.to_str().unwrap(), None, false);
        assert!(v.ok, "{:?}", v.error);
        assert_eq!((v.first_seq, v.pruned.map(|x| x.1)), (Some(5), Some(365)));
        // each tenant's slice: complete since the deletion (specs/12 §5.2), b's is only its statement
        let text = segments::read_all(&active).unwrap();
        for t in ["a", "b"] {
            let slice = d.join(format!("tenant-{t}.jsonl"));
            let mine: String = text.lines().filter(|l| serde_json::from_str::<Value>(l).unwrap()["tenant"] == t)
                .map(|l| format!("{l}\n")).collect();
            std::fs::write(&slice, mine).unwrap();
            let s = crate::attest::verify_ledger_tenant(slice.to_str().unwrap(), None, true, Some(t));
            assert!(s.ok && s.pruned.is_some(), "tenant {t}: {:?}", s.error);
        }
        // the key rotation's segment is gone; the keys file keeps it and a restart still serves it
        let keys = std::fs::read_to_string(segments::keys_path(&active)).unwrap();
        assert_eq!(keys.lines().count(), 1);
        let log = open(&active, true, false);
        assert_eq!(log.rotations().len(), 1, "/v1/instance-keys still has the rotation");
        assert_eq!(log.first_seq(), 5);
        drop(log);
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn without_prune_or_on_hold_nothing_is_deleted() {
        for (name, prune, hold) in [("off", false, false), ("hold", true, true)] {
            let d = dir(name);
            let active = d.join("audit.jsonl");
            sample(&active);
            let before = segments::read_all(&active).unwrap();
            let log = open(&active, prune, hold);
            assert_eq!((log.prune_days.is_some(), log.hold), (prune, hold));
            assert!(log.prune_if_due(true).unwrap().is_none(), "{name}: nothing deleted");
            log.tick();
            drop(log);
            assert_eq!(segments::closed_segments(&active).len(), 3, "{name}: every segment stays");
            assert_eq!(segments::read_all(&active).unwrap(), before, "{name}: not a byte written");
            std::fs::remove_dir_all(&d).ok();
        }
    }

    #[test]
    fn an_interrupted_deletion_is_completed_at_start() {
        let d = dir("resume");
        let active = d.join("audit.jsonl");
        sample(&active);
        let saved: Vec<(PathBuf, Vec<u8>)> = segments::closed_segments(&active).into_iter()
            .map(|(_, p)| { let b = std::fs::read(&p).unwrap(); (p, b) }).collect();
        let log = open(&active, true, false);
        log.prune_if_due(true).unwrap().unwrap();
        drop(log);
        // as if the process had stopped after ledger_pruned and tenant a's record: b's record and
        // the unlinking never happened
        for (p, b) in &saved {
            if !p.exists() {
                std::fs::write(p, b).unwrap();
            }
        }
        let text = std::fs::read_to_string(&active).unwrap();
        let kept: Vec<&str> = text.lines().filter(|l| !(l.contains(TENANT_PRUNED) && l.contains("\"tenant\":\"b\""))).collect();
        assert_eq!(kept.len() + 1, text.lines().count());
        std::fs::write(&active, kept.join("\n") + "\n").unwrap();
        let mid = crate::attest::verify_ledger(d.to_str().unwrap(), None, false);
        assert!(mid.ok && mid.notes.iter().any(|n| n.contains("not yet carried out")), "{:?} {:?}", mid.error, mid.notes);
        let log = open(&active, true, false);
        assert_eq!(log.first_seq(), 5, "completed before serving");
        drop(log);
        assert_eq!(segments::closed_segments(&active).len(), 1);
        let r = records(&active);
        assert_eq!(r.iter().filter(|x| x["action"] == TENANT_PRUNED).count(), 2, "b's statement written at start");
        let v = crate::attest::verify_ledger(d.to_str().unwrap(), None, false);
        assert!(v.ok && v.first_seq == Some(5), "{:?}", v.error);
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn the_older_part_is_deleted_record_by_record() {
        // records before the first gateway_started (seq 2) lack the tenant fields: B = 2
        let d = dir("older");
        let active = d.join("audit.jsonl");
        let now = now_secs();
        build(&active, &[(JAN_2024, "x", None), (FEB_2024, "x", None), (FEB_2024 + 1, GATEWAY_STARTED, None),
                         (MAR_2024, "x", None), (now, "x", None)]);
        let log = open(&active, true, false);
        let done = log.prune_if_due(true).unwrap().unwrap();
        assert!(done.older_part && done.cut == 3, "{done:?}");
        drop(log);
        let r = records(&active);
        let p = r.iter().find(|x| x["action"] == LEDGER_PRUNED).unwrap();
        assert_eq!(p["older_part_end"].as_u64(), Some(2));
        let v = crate::attest::verify_ledger(d.to_str().unwrap(), None, false);
        assert!(v.ok, "{:?}", v.error);
        std::fs::remove_dir_all(&d).ok();
    }

    /// A 1.59 ledger (tenant fields, no prev_ts) under 1.60: its records are the older part, which
    /// ends at the first record the new gateway writes (specs/12 §3.1).
    #[test]
    fn a_ledger_without_prev_ts_has_its_older_part_end_at_the_first_record_with_it() {
        let d = dir("upgrade");
        let active = d.join("audit.jsonl");
        build(&active, &[(JAN_2024, "x", Some("a")), (FEB_2024, "x", Some("a")), (MAR_2024, "x", Some("a")),
                         (now_secs(), GATEWAY_STARTED, None)]);
        // strip prev_ts from every record (as 1.57-1.59 wrote them) and chain them again
        let text = segments::read_all(&active).unwrap();
        for (_, p) in segments::closed_segments(&active) { std::fs::remove_file(p).unwrap(); }
        let mut prev = crate::attest::genesis_prev();
        let mut out = String::new();
        let mut heads: HashMap<String, String> = HashMap::new();
        for l in text.lines() {
            let mut m: serde_json::Map<String, Value> = serde_json::from_str(l).unwrap();
            m.remove("hash"); m.remove("prev_ts");
            m.insert("prev".into(), json!(prev));
            if let Some(t) = m.get("tenant").and_then(|v| v.as_str()).map(String::from) {
                if let Some(h) = heads.get(&t) { m.insert("tprev".into(), json!(h)); }
            }
            let h = crate::attest::hash_body(&crate::attest::canonical(&Value::Object(m.clone())));
            if let Some(t) = m.get("tenant").and_then(|v| v.as_str()) { heads.insert(t.to_string(), h.clone()); }
            m.insert("hash".into(), json!(h));
            prev = h;
            out.push_str(&Value::Object(m).to_string()); out.push('\n');
        }
        std::fs::write(&active, &out).unwrap();
        segments::split(&active).unwrap();
        std::fs::remove_file(active.with_extension("jsonl.pre-split")).ok();
        let log = open(&active, true, false);
        assert!(log.prune_if_due(true).unwrap().is_none(), "nothing written under specs/12 §3 yet: no deletion");
        log.record(Entry::new(GATEWAY_STARTED, "ok"));
        let done = log.prune_if_due(true).unwrap().expect("January and February are past the period");
        assert!(done.older_part, "{done:?}");
        drop(log);
        let r = records(&active);
        let p = r.iter().find(|x| x["action"] == LEDGER_PRUNED).unwrap();
        assert_eq!(p["older_part_end"].as_u64(), Some(4), "the first record with prev_ts");
        assert_eq!(r.iter().find(|x| x["seq"] == 4).unwrap()["prev_ts"].as_u64(), r.iter().find(|x| x["seq"] == 3).unwrap()["ts"].as_u64());
        let v = crate::attest::verify_ledger(d.to_str().unwrap(), None, false);
        assert!(v.ok, "{:?}", v.error);
        std::fs::remove_dir_all(&d).ok();
    }

    /// specs/12 §1 (round-9 audit S1): a hold, or prune off, leaves a recorded deletion pending.
    #[test]
    fn a_hold_or_prune_off_leaves_an_interrupted_deletion_pending() {
        for (name, prune, hold) in [("pend-off", false, false), ("pend-hold", true, true)] {
            let d = dir(name);
            let active = d.join("audit.jsonl");
            sample(&active);
            let saved: Vec<(PathBuf, Vec<u8>)> = segments::closed_segments(&active).into_iter()
                .map(|(_, p)| { let b = std::fs::read(&p).unwrap(); (p, b) }).collect();
            let log = open(&active, true, false);
            log.prune_if_due(true).unwrap().unwrap();
            drop(log);
            for (p, b) in &saved {
                if !p.exists() { std::fs::write(p, b).unwrap(); }
            }
            let before = segments::read_all(&active).unwrap();
            let log = open(&active, prune, hold);
            assert_eq!(log.first_seq(), 0, "{name}: not completed");
            drop(log);
            assert_eq!(segments::closed_segments(&active).len(), 3, "{name}: every segment stays");
            assert_eq!(segments::read_all(&active).unwrap(), before, "{name}: not a byte written");
            let v = crate::attest::verify_ledger(d.to_str().unwrap(), None, false);
            assert!(v.ok && v.notes.iter().any(|n| n.contains("not yet carried out")), "{name}: {:?}", v.notes);
            std::fs::remove_dir_all(&d).ok();
        }
    }

    /// specs/12 §6 (round-9 audit S3): the rotation in a segment that goes is in the keys file
    /// first; when it cannot be written there, nothing is deleted.
    #[test]
    fn a_rotation_reaches_the_keys_file_before_its_segment_goes() {
        let d = dir("keys");
        let active = d.join("audit.jsonl");
        sample(&active);
        let kp = segments::keys_path(&active);
        let log = open(&active, true, false);
        std::fs::remove_file(&kp).unwrap();            // lost after the start wrote it
        log.prune_if_due(true).unwrap().unwrap();
        drop(log);
        let keys = std::fs::read_to_string(&kp).unwrap();
        assert_eq!(keys.lines().count(), 1, "written back before the deletion");
        assert!(keys.contains(crate::attest::KEY_ROTATED));
        std::fs::remove_dir_all(&d).ok();

        let d = dir("keys-refused");
        let active = d.join("audit.jsonl");
        sample(&active);
        let kp = segments::keys_path(&active);
        let log = open(&active, true, false);
        std::fs::remove_file(&kp).unwrap();
        std::fs::create_dir(&kp).unwrap();             // cannot be written
        let e = log.prune_if_due(true).err().expect("refused");
        assert!(e.contains("nothing was deleted"), "{e}");
        drop(log);
        assert_eq!(segments::closed_segments(&active).len(), 3);
        assert!(!records(&active).iter().any(|x| x["action"] == LEDGER_PRUNED), "no deletion recorded either");
        std::fs::remove_dir_all(&d).ok();
    }

    /// specs/12 §4 (round-9 audit N4): records lost before a deletion are on record before it.
    #[test]
    fn lost_records_are_recorded_before_a_deletion() {
        let d = dir("lost");
        let active = d.join("audit.jsonl");
        sample(&active);
        let log = open(&active, true, false);
        {
            let mut h = log.head.lock().unwrap();
            h.lost = 2;
            h.lost_since = MAR_2024;
        }
        log.prune_if_due(true).unwrap().unwrap();
        drop(log);
        let r = records(&active);
        let rec = r.iter().position(|x| x["action"] == LEDGER_RECOVERED).expect("ledger_recovered");
        let pr = r.iter().position(|x| x["action"] == LEDGER_PRUNED).unwrap();
        assert!(rec < pr && r[rec]["detail"] == format!("lost=2 since_ts={MAR_2024}"));
        std::fs::remove_dir_all(&d).ok();
    }

    /// specs/01 §4.1 (round-9 audit N2): the 24 hours of audit_exported go on across a restart.
    #[test]
    fn the_export_window_goes_on_across_a_restart() {
        let d = dir("exports");
        let active = d.join("audit.jsonl");
        build(&active, &[(now_secs(), GATEWAY_STARTED, None)]);
        let log = open(&active, false, false);
        log.exported(Some("sha256:ab"), Some("7"), None, 3, Some((0, 2)));
        drop(log);
        let log = open(&active, false, false);
        log.exported(Some("sha256:ab"), Some("7"), None, 1, Some((3, 3)));   // counted, not written
        log.exported(Some("sha256:ab"), Some("8"), None, 1, Some((3, 3)));   // another filter: written
        drop(log);
        let r = records(&active);
        let ex: Vec<&Value> = r.iter().filter(|x| x["action"] == AUDIT_EXPORTED).collect();
        assert_eq!(ex.len(), 2, "{ex:?}");
        assert!(ex[1]["detail"].as_str().unwrap().starts_with("tenant=8 "));
        std::fs::remove_dir_all(&d).ok();
    }

    /// specs/01 §3.1: after --mark-restored, the first record is ledger_restored.
    #[test]
    fn a_restore_is_the_first_record_after_the_marker() {
        let d = dir("restored");
        let active = d.join("audit.jsonl");
        sample(&active);
        let last = records(&active).last().unwrap()["seq"].as_u64().unwrap();
        let hash = "ab".repeat(32);
        std::fs::write(segments::restored_marker_path(&active),
                       json!({"lost_through_seq": last + 9, "lost_through_hash": hash}).to_string()).unwrap();
        let log = open(&active, false, false);
        log.record(Entry::new(GATEWAY_STARTED, "ok"));
        drop(log);
        assert!(!segments::restored_marker_path(&active).exists(), "the marker is gone");
        let r = records(&active);
        let x = &r[last as usize + 1];
        assert_eq!((x["action"].as_str(), x["restored_through_seq"].as_u64(), x["lost_through_seq"].as_u64(), x["lost_through_hash"].as_str()),
                   (Some(LEDGER_RESTORED), Some(last), Some(last + 9), Some(hash.as_str())));
        assert!(x["tenant"].is_null() && x["result"] == "warn");
        assert_eq!(r[last as usize + 2]["action"], GATEWAY_STARTED);
        let v = crate::attest::verify_ledger(d.to_str().unwrap(), None, false);
        assert!(v.ok && v.notes.iter().any(|n| n.contains("restored from a backup")), "{:?} {:?}", v.error, v.notes);
        std::fs::remove_dir_all(&d).ok();
    }
    /// The operator's side (`malgra-core mark-restored`, `malgra --mark-restored`): the marker is
    /// written only for a restored ledger that verifies, and with a lost head that is not before it.
    #[test]
    fn mark_restored_checks_the_restored_ledger_and_the_lost_head() {
        let d = dir("mark-restored");
        let active = d.join("audit.jsonl");
        let f = active.to_str().unwrap();
        assert!(mark_restored(f, None, None).is_err(), "no ledger: nothing restored");
        sample(&active);
        let last = records(&active).last().unwrap()["seq"].as_u64().unwrap();
        let marker = segments::restored_marker_path(&active);
        assert!(mark_restored(f, Some(last + 1), Some("xyz")).unwrap_err().contains("64 hex"));
        assert!(mark_restored(f, None, Some(&"ab".repeat(32))).unwrap_err().contains("needs its seq"));
        if last > 0 {
            assert!(mark_restored(f, Some(last - 1), None).unwrap_err().contains("before the restored"));
        }
        assert!(!marker.exists(), "a refusal leaves no marker");
        assert_eq!(mark_restored(f, Some(last + 4), None), Ok(last));
        let m: Value = serde_json::from_str(&std::fs::read_to_string(&marker).unwrap()).unwrap();
        assert_eq!((m["lost_through_seq"].as_u64(), m["lost_through_hash"].is_null()), (Some(last + 4), true));
        let log = open(&active, false, false);
        drop(log);
        assert_eq!(records(&active)[last as usize + 1]["action"], LEDGER_RESTORED);
        // a ledger whose chain is broken is not marked
        let text = std::fs::read_to_string(&active).unwrap();
        assert!(text.contains("records written after it were lost"));
        std::fs::write(&active, text.replace("records written after it were lost", "records written after it were kept")).unwrap();
        assert!(mark_restored(f, None, None).unwrap_err().contains("does not verify"));
        std::fs::remove_dir_all(&d).ok();
    }
    // ---- OAA 1.3 (specs/16): the ledger's Merkle tree

    fn open_tree(active: &Path, prune: bool) -> Arc<AuditLog> {
        AuditLog::from_config(&AuditConfig {
            enabled: true, file: active.to_str().unwrap().to_string(), stdout: false,
            prune, retention_days: Some(365), tree: true, ..Default::default()
        }, None).unwrap()
    }

    fn hashes(active: &Path) -> Vec<crate::tree::Hash> {
        records(active).iter().map(|r| crate::tree::hash_from_hex(r["hash"].as_str().unwrap()).unwrap()).collect()
    }

    fn compact(h: &[crate::tree::Hash]) -> crate::tree::Compact {
        let mut c = crate::tree::Compact::new();
        h.iter().for_each(|x| c.add(x));
        c
    }

    /// Not part of the suite: opens a COPY of a real ledger with the tree switched on, to see how
    /// long the first build takes and that the next start finds the tree again. It writes
    /// `<stem>.tree` next to the copy and no record.
    ///
    /// `MALGRA_CORE_LEDGER_COPY=<the copy's active file> cargo test --release -p malgra-core first_tree_build -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn first_tree_build_of_a_ledger_copy() {
        let Ok(path) = std::env::var("MALGRA_CORE_LEDGER_COPY") else {
            println!("set MALGRA_CORE_LEDGER_COPY to the active file of a copy of a ledger");
            return;
        };
        let active = Path::new(&path);
        let _ = std::fs::remove_file(segments::tree_path(active));
        let started = std::time::Instant::now();
        let log = open_tree(active, false);
        let (size, root) = log.tree_head().expect("the ledger has a tree");
        println!("first start: tree of {size} records, root {}, {} ms", hex::encode(root), started.elapsed().as_millis());
        drop(log);
        let started = std::time::Instant::now();
        let log = open_tree(active, false);
        assert_eq!(log.tree_head().unwrap(), (size, root), "the same tree from the kept file");
        println!("next start: {} ms", started.elapsed().as_millis());
        let started = std::time::Instant::now();
        for seq in [0, size / 3, size / 2, size - 1] {
            let (leaf, proof) = log.tree_inclusion(seq, size).unwrap();
            assert!(crate::tree::verify_inclusion(&leaf, seq, size, &proof, &root), "seq {seq}");
        }
        let old = size / 2;
        assert!(crate::tree::verify_consistency(old, size, &log.tree_root(old).unwrap(), &root, &log.tree_consistency(old, size).unwrap()));
        println!("four inclusion proofs and one consistency proof: {} ms", started.elapsed().as_millis());
    }

    #[test]
    fn the_tree_follows_the_ledger_across_a_deletion_and_a_restart() {
        use crate::tree::{verify_consistency, verify_inclusion};
        let d = dir("tree");
        let active = d.join("audit.jsonl");
        sample(&active);
        // switched on for a ledger that exists: built from its first record
        let log = open_tree(&active, true);
        assert!(log.has_tree());
        let mut all = hashes(&active);
        assert_eq!(log.tree_head().unwrap(), (7, compact(&all).root()));
        // every record written is the next leaf
        log.record(Entry::new("x", "ok"));
        all = hashes(&active);
        assert_eq!(log.tree_head().unwrap(), (8, compact(&all).root()));
        // a deletion states the peaks of what goes, and leaves the tree as it was
        let done = log.prune_if_due(true).unwrap().expect("two months are past the period");
        assert_eq!(done.cut, 5);
        let held = records(&active);
        let p = held.iter().find(|x| x["action"] == LEDGER_PRUNED).unwrap();
        let peaks: Vec<String> = compact(&all[..5]).peaks().iter().map(hex::encode).collect();
        assert_eq!(p["tree_peaks"], json!(peaks), "one peak for each 1-bit of through_seq + 1");
        assert_eq!(peaks.len(), 2);
        all.truncate(5);
        all.extend(hashes(&active));
        let (size, root) = log.tree_head().unwrap();
        assert_eq!((size, root), (all.len() as u64, compact(&all).root()), "the deletion's own records are leaves");
        // a deleted record is still in the tree, and the tree before the deletion is a prefix of it
        let (h, proof) = log.tree_inclusion(1, size).unwrap();
        assert!(h == all[1] && verify_inclusion(&h, 1, size, &proof, &root));
        assert!(verify_consistency(5, size, &log.tree_root(5).unwrap(), &root, &log.tree_consistency(5, size).unwrap()));
        assert!(log.tree_inclusion(size, size).is_err() && log.tree_root(size + 1).is_err());
        drop(log);
        // a restart keeps the file: the deleted part is checked against the peaks the ledger states
        let log = open_tree(&active, true);
        assert_eq!(log.tree_head().unwrap(), (size, root));
        assert!(log.tree_inclusion(1, size).is_ok());
        drop(log);
        // records written while the tree was off are added at the next start with it
        let plain = open(&active, false, false);
        plain.record(Entry::new("x", "ok"));
        assert!(!plain.has_tree() && plain.tree_head().is_err());
        drop(plain);
        all.push(*hashes(&active).last().unwrap());
        let log = open_tree(&active, true);
        let (size, root) = log.tree_head().unwrap();
        assert_eq!((size, root), (all.len() as u64, compact(&all).root()));
        drop(log);
        // the file is lost: the tree starts from the peaks; the records held are provable, the
        // deleted ones no longer
        std::fs::remove_file(segments::tree_path(&active)).unwrap();
        let log = open_tree(&active, true);
        assert_eq!(log.tree_head().unwrap(), (size, root));
        assert!(log.tree_inclusion(1, size).is_err());
        let (h, proof) = log.tree_inclusion(6, size).unwrap();
        assert!(verify_inclusion(&h, 6, size, &proof, &root));
        assert!(verify_consistency(5, size, &log.tree_root(5).unwrap(), &root, &log.tree_consistency(5, size).unwrap()));
        drop(log);
        // a file that disagrees with the ledger is built anew
        {
            use std::os::unix::fs::FileExt;
            let f = std::fs::OpenOptions::new().write(true).open(segments::tree_path(&active)).unwrap();
            f.write_all_at(&[0x5a; 32], 16 + 32).unwrap();
        }
        let log = open_tree(&active, true);
        assert_eq!(log.tree_head().unwrap(), (size, root));
        drop(log);
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn a_ledger_deleted_without_its_tree_hashes_cannot_have_a_tree() {
        let d = dir("tree-late");
        let active = d.join("audit.jsonl");
        sample(&active);
        let log = open(&active, true, false);
        log.prune_if_due(true).unwrap().expect("deleted under OAA 1.2: no tree_peaks");
        drop(log);
        assert!(records(&active).iter().all(|r| r.get("tree_peaks").is_none()));
        let log = open_tree(&active, true);
        assert!(!log.has_tree(), "specs/16 §6: its history cannot be hashed any more");
        assert!(log.tree_head().unwrap_err().contains("no tree"));
        drop(log);
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn nothing_is_deleted_while_the_tree_is_wanted_and_missing() {
        let d = dir("tree-missing");
        let active = d.join("audit.jsonl");
        sample(&active);
        // the tree file cannot be made: a directory is in its place
        std::fs::create_dir(segments::tree_path(&active)).unwrap();
        let log = open_tree(&active, true);
        assert!(!log.has_tree());
        let e = log.prune_if_due(true).unwrap_err();
        assert!(e.contains("nothing is deleted"), "{e}");
        assert_eq!(segments::closed_segments(&active).len(), 3);
        assert!(records(&active).iter().all(|r| r["action"] != LEDGER_PRUNED));
        drop(log);
        std::fs::remove_dir_all(&d).ok();
    }
}

#[cfg(test)]
mod commitment_tests {
    //! OAA 1.3 (specs/01 §7.4, §7.5): a key committed in advance, possession, a reported compromise.
    use super::*;
    use crate::attest::{key_commitment, verify_ledger_with, InstanceKey};

    struct Rig {
        dir: std::path::PathBuf,
        key: String,
        ledger: String,
    }

    impl Rig {
        fn new(name: &str) -> (Rig, String) {
            let dir = std::env::temp_dir().join(format!("malgra-commit-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let rig = Rig { key: dir.join("instance.key").to_str().unwrap().to_string(), ledger: dir.join("audit.jsonl").to_str().unwrap().to_string(), dir };
            let a = InstanceKey::generate();
            a.write_new(&rig.key).unwrap();
            (rig, a.public_hex())
        }
        fn file(&self, ext: &str) -> String {
            format!("{}.{ext}", self.key)
        }
        fn pub_of(&self, ext: &str) -> Option<String> {
            let p = if ext.is_empty() { self.key.clone() } else { self.file(ext) };
            InstanceKey::from_file(&p).ok().map(|k| k.public_hex())
        }
        fn records(&self) -> Vec<Value> {
            std::fs::read_to_string(&self.ledger).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect()
        }
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn a_committed_key_rotates_only_to_the_key_it_committed_to() {
        let (rig, first) = Rig::new("only");
        let (key, ledger) = (rig.key.as_str(), rig.ledger.as_str());
        // the commitment: the next key is made here, and the ledger states its hash
        let c = commit_instance_key(key, ledger, None).unwrap();
        assert_eq!((c.seq, c.pubkey.as_str()), (Some(0), first.as_str()));
        assert_eq!(key_commitment(&c.next_pubkey).as_deref(), Some(c.commitment.as_str()));
        assert_eq!(rig.pub_of("prepared").as_deref(), Some(c.next_pubkey.as_str()));
        let rec = &rig.records()[0];
        assert_eq!((rec["action"].as_str(), rec["pubkey"].as_str(), rec["next_pubkey_sha256"].as_str()),
                   (Some("key_committed"), Some(first.as_str()), Some(c.commitment.as_str())));
        assert!(rec["tenant"].is_null());
        assert_eq!(commit_instance_key(key, ledger, None).unwrap().seq, None, "the same commitment again writes nothing");
        assert_eq!(rig.records().len(), 1);
        // another key in the committed one's place: refused, in an emergency too
        let saved = rig.file("saved");
        std::fs::rename(rig.file("prepared"), &saved).unwrap();
        let e = rotate_instance_key(key, ledger, true).unwrap_err();
        assert!(e.contains("committed to its successor"), "{e}");
        InstanceKey::generate().write_new(&rig.file("prepared")).unwrap();
        let e = rotate_instance_key(key, ledger, true).unwrap_err();
        assert!(e.contains("another key than the one committed"), "{e}");
        // and a key has one commitment
        let e = commit_instance_key(key, ledger, None).unwrap_err();
        assert!(e.contains("already committed to another key"), "{e}");
        let e = commit_instance_key(key, ledger, Some(&InstanceKey::generate().public_hex())).unwrap_err();
        assert!(e.contains("already committed to another key"), "{e}");
        assert_eq!(rig.records().len(), 1, "nothing was written by any refused step");
        assert_eq!(rig.pub_of("").as_deref(), Some(first.as_str()));
        // the committed key: the rotation fulfils the commitment and commits the key after it
        std::fs::remove_file(rig.file("prepared")).unwrap();
        std::fs::rename(&saved, rig.file("prepared")).unwrap();
        let r = rotate_instance_key_with(key, ledger, &RotateOptions::default()).unwrap();
        assert!(r.fulfilled && r.new == c.next_pubkey && r.seq == 1);
        assert_eq!(rig.pub_of("").as_deref(), Some(r.new.as_str()));
        let after = rig.pub_of("prepared").expect("the key after is the prepared key now");
        assert_eq!(key_commitment(&after), r.next_commitment);
        assert!(!std::path::Path::new(&rig.file("next")).exists() && !std::path::Path::new(&rig.file("after")).exists());
        let rot = &rig.records()[1];
        assert!(crate::attest::verify_sig(&r.new, &crate::attest::possession_message(rot.as_object().unwrap()), rot["possession"].as_str().unwrap()));
        assert_eq!(rot["next_pubkey_sha256"].as_str(), r.next_commitment.as_deref());
        let v = verify_ledger_with(ledger, Some(&first), false, None, &[]);
        assert!(v.ok, "{:?}", v.error);
        assert_eq!((v.keys.len(), v.commitment.clone()), (2, r.next_commitment.clone()));
        // a record edited after the fact loses the new key's signature
        let mut forged = rot.clone();
        forged["next_pubkey_sha256"] = json!("00".repeat(32));
        assert!(!crate::attest::verify_sig(&r.new, &crate::attest::possession_message(forged.as_object().unwrap()), rot["possession"].as_str().unwrap()));
        // a running ledger knows the commitment in force, and serves the commitment records
        let log = AuditLog::from_config(&AuditConfig { enabled: true, file: ledger.to_string(), stdout: false, ..Default::default() },
                                        Some(Arc::new(InstanceKey::from_file(key).unwrap()))).unwrap();
        assert_eq!(log.commitment(), r.next_commitment);
        assert_eq!(log.commitments().len(), 1);
        log.record(Entry::new("x", "ok"));
        drop(log);
        assert_eq!(std::fs::read_to_string(segments::commitments_path(std::path::Path::new(ledger))).unwrap().lines().count(), 1);
        // the next rotation reports a compromise and vouches for the records through seq 1
        assert!(rotate_instance_key_with(key, ledger, &RotateOptions { vouched_through_seq: Some(3), ..Default::default() }).is_err(), "not before the rotation");
        assert!(rotate_instance_key_with(key, ledger, &RotateOptions { vouched_through_seq: Some(-2), ..Default::default() }).is_err());
        let r2 = rotate_instance_key_with(key, ledger, &RotateOptions { vouched_through_seq: Some(1), ..Default::default() }).unwrap();
        assert!(r2.fulfilled && r2.warnings.is_empty() && r2.new == after && r2.seq == 3);
        let v = verify_ledger_with(ledger, Some(&first), false, None, &[]);
        assert!(v.ok, "{:?}", v.error);
        assert_eq!(v.not_vouched, vec![(2, 2, 3)]);
        assert!(v.notes.iter().any(|n| n.contains("reported compromised")), "{:?}", v.notes);
        // leaving the chain of commitments is the operator's choice, and a verifier notes it
        let r3 = rotate_instance_key_with(key, ledger, &RotateOptions { commit_next: Some(false), ..Default::default() }).unwrap();
        assert!(r3.fulfilled && r3.next_commitment.is_none() && r3.next_key_file.is_none());
        assert!(rig.pub_of("prepared").is_none());
        let v = verify_ledger_with(ledger, Some(&first), false, None, &[]);
        assert!(v.ok && v.keys.len() == 4 && v.commitment.is_none(), "{:?}", v.error);
        assert!(v.notes.iter().any(|n| n.contains("under no commitment")));
        // an uncommitted key rotates as before; a report of a compromise is written with a warning
        InstanceKey::generate().write_new(&rig.file("prepared")).unwrap();
        let r4 = rotate_instance_key_with(key, ledger, &RotateOptions { vouched_through_seq: Some(-1), ..Default::default() }).unwrap();
        assert!(!r4.fulfilled && r4.warnings.len() == 1 && r4.next_commitment.is_none());
        let v = verify_ledger_with(ledger, Some(&first), false, None, &[]);
        assert!(v.ok && v.notes.iter().any(|n| n.contains("proves nothing")), "{:?} {:?}", v.error, v.notes);
    }

    #[test]
    fn a_next_key_kept_elsewhere_is_committed_by_its_public_key() {
        let (rig, first) = Rig::new("elsewhere");
        let (key, ledger) = (rig.key.as_str(), rig.ledger.as_str());
        let (b, c3) = (InstanceKey::generate(), InstanceKey::generate());
        let c = commit_instance_key(key, ledger, Some(&b.public_hex().to_uppercase())).unwrap();
        assert!(c.next_key_file.is_none() && rig.pub_of("prepared").is_none(), "no private key is made here");
        assert!(commit_instance_key(key, ledger, Some(&first)).is_err(), "not the key in use");
        assert!(commit_instance_key(key, ledger, Some("abc")).is_err());
        // the operator brings the key for the rotation, and names the one after by its public key
        b.write_new(&rig.file("prepared")).unwrap();
        let r = rotate_instance_key_with(key, ledger, &RotateOptions { next_pubkey: Some(c3.public_hex()), ..Default::default() }).unwrap();
        assert_eq!(r.next_commitment, key_commitment(&c3.public_hex()));
        assert!(r.next_key_file.is_none() && rig.pub_of("prepared").is_none() && rig.pub_of("after").is_none());
        let v = verify_ledger_with(ledger, Some(&first), false, None, &[]);
        assert!(v.ok && v.commitment == r.next_commitment, "{:?}", v.error);
    }

    #[test]
    fn an_interrupted_rotation_keeps_the_key_it_committed_to() {
        let (rig, first) = Rig::new("interrupted");
        let (key, ledger) = (rig.key.as_str(), rig.ledger.as_str());
        std::fs::copy(key, rig.file("old")).unwrap();
        commit_instance_key(key, ledger, None).unwrap();
        let r = rotate_instance_key_with(key, ledger, &RotateOptions::default()).unwrap();
        // back to where a stop between the ledger record and the files would have left it: the old
        // key in place, the new one as .next and .prepared, the key after as .after
        std::fs::copy(key, rig.file("next")).unwrap();
        std::fs::rename(rig.file("prepared"), rig.file("after")).unwrap();
        std::fs::copy(key, rig.file("prepared")).unwrap();
        std::fs::copy(rig.file("old"), key).unwrap();
        assert_eq!(rig.pub_of("").as_deref(), Some(first.as_str()));
        finish_interrupted_rotation(key, ledger);
        assert_eq!(rig.pub_of("").as_deref(), Some(r.new.as_str()));
        assert_eq!(rig.pub_of("prepared").and_then(|k| key_commitment(&k)), r.next_commitment);
        assert!(rig.pub_of("next").is_none() && rig.pub_of("after").is_none());
        // stopped later, after the key file was replaced: only the key after is still to be kept
        std::fs::rename(rig.file("prepared"), rig.file("after")).unwrap();
        std::fs::copy(key, rig.file("prepared")).unwrap();
        finish_interrupted_rotation(key, ledger);
        assert_eq!(rig.pub_of("prepared").and_then(|k| key_commitment(&k)), r.next_commitment);
        assert!(rig.pub_of("after").is_none());
        // files of a rotation that never reached the ledger are removed; the prepared key stays
        InstanceKey::generate().write_new(&rig.file("next")).unwrap();
        InstanceKey::generate().write_new(&rig.file("after")).unwrap();
        finish_interrupted_rotation(key, ledger);
        assert!(rig.pub_of("next").is_none() && rig.pub_of("after").is_none());
        assert_eq!(rig.pub_of("prepared").and_then(|k| key_commitment(&k)), r.next_commitment);
        assert_eq!(rig.pub_of("").as_deref(), Some(r.new.as_str()));
    }

    #[test]
    fn a_deletion_carries_the_commitment_and_keeps_its_record() {
        // the head knows the commitment from the record, from the keys file and from the deletion
        let mut head = Head::at(10, crate::attest::genesis_prev());
        let (a, b) = ("aa".repeat(32), "bb".repeat(32));
        assert_eq!(head.commitment_of(&a), None);
        head.pruned_commitment = Some((7, "11".repeat(32)));
        assert_eq!(head.commitment_of(&a), Some("11".repeat(32)), "carried by a ledger_pruned record");
        head.commitments.push(json!({"seq": 2, "pubkey": a, "next_pubkey_sha256": "22".repeat(32)}));
        assert_eq!(head.commitment_of(&a), Some("22".repeat(32)), "the record itself comes first");
        head.rotations.push(json!({"seq": 8, "old_pubkey": a, "new_pubkey": b}));
        assert_eq!(head.commitment_of(&b), None, "a deletion before the rotation spoke of the old key");
        head.rotations[0]["next_pubkey_sha256"] = json!("33".repeat(32));
        assert_eq!(head.commitment_of(&b), Some("33".repeat(32)));
    }
}
