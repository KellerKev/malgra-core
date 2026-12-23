//! Optional PII tokenization gate (roadmap Pillar B).
//!
//! Default-off. When `[pii].enabled = true`, the gate scans outbound prompt text, replaces detected
//! PII with reversible tokens (`[PII_<KIND>_<n>]`) so the frontier model never sees raw values, and
//! de-tokenizes the model's response so the agent/user still get real data back. Detection is regex
//! (always on) plus an optional local-LLM second pass. Plaintext behavior is unchanged when disabled.

pub mod detectors;
pub mod llm;
pub mod stream;

use detectors::Match;
use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, OnceLock};

#[derive(Deserialize, serde::Serialize, Clone)]
pub struct PiiConfig {
    #[serde(default)]
    pub enabled: bool,
    /// "tokenize" (default, reversible) | "redact" (one-way) | "warn" (log only) | "block".
    #[serde(default = "default_action")]
    pub action: String,
    /// Built-in detector kinds to run; empty = all. See `detectors::BUILTIN_KINDS`.
    #[serde(default)]
    pub detectors: Vec<String>,
    /// Extra `{ name, pattern }` regex detectors.
    #[serde(default)]
    pub custom: Vec<CustomPattern>,
    #[serde(default = "default_true")]
    pub log: bool,
    /// Optional local-LLM second-pass detector.
    #[serde(default)]
    pub llm: Option<llm::LlmConfig>,
    /// Per-kind override of `action` (`{ "EMAIL" = "block", "PHONE" = "warn" }`); kinds not listed
    /// use `action`. Keys are detector kinds (built-in or a `custom` name), compared case-insensitively.
    #[serde(default)]
    pub kind_actions: HashMap<String, String>,
}

#[derive(Deserialize, serde::Serialize, Clone)]
pub struct CustomPattern {
    pub name: String,
    pub pattern: String,
}

fn default_action() -> String {
    "tokenize".to_string()
}
fn default_true() -> bool {
    true
}

#[derive(Clone, Copy, PartialEq)]
enum Action {
    Tokenize,
    Redact,
    Warn,
    Block,
}

impl Action {
    fn parse(s: &str) -> Action {
        Self::parse_strict(s).unwrap_or(Action::Tokenize)
    }
    fn parse_strict(s: &str) -> Option<Action> {
        match s.to_lowercase().as_str() {
            "tokenize" => Some(Action::Tokenize),
            "redact" => Some(Action::Redact),
            "warn" => Some(Action::Warn),
            "block" => Some(Action::Block),
            _ => None,
        }
    }
    fn name(self) -> &'static str {
        match self {
            Action::Tokenize => "tokenize",
            Action::Redact => "redact",
            Action::Warn => "warn",
            Action::Block => "block",
        }
    }
}

/// Bounds applied to a PII config that arrives from an untrusted-ish source (a control-plane
/// definition): number and length of custom patterns, and the compiled-regex size cap so a
/// pathological pattern cannot exhaust memory at compile time.
pub struct PiiLimits {
    pub max_custom: usize,
    pub max_pattern_len: usize,
    pub regex_size_limit: usize,
}

impl Default for PiiLimits {
    fn default() -> Self {
        PiiLimits { max_custom: 16, max_pattern_len: 512, regex_size_limit: 1 << 20 }
    }
}

pub struct PiiGate {
    action: Action,
    /// Per-kind overrides of `action` (uppercase kind → action). Empty = every kind gets `action`.
    kind_actions: HashMap<String, Action>,
    enabled_kinds: Vec<String>,
    custom: Vec<(String, Regex)>,
    llm: Option<llm::LlmDetector>,
    pub log: bool,
    /// The configuration this gate was built from: what a gateway hands Core to mask with, and
    /// what [`PiiGate::detectors`] names.
    pub source: Value,
}

/// Outcome of scanning + (optionally) rewriting a request.
pub struct ScanResult {
    pub vault: Vault,
    pub redactions: usize,
    pub kinds: Vec<String>,
    /// True when a blocking action applied to at least one match (caller should refuse the request).
    pub blocked: bool,
    /// The action applied: the single one when uniform (or when no `kind_actions` are configured),
    /// `"mixed"` when different kinds got different actions.
    action: &'static str,
    /// `(kind, action)` per detected kind, sorted by kind — filled only when `kind_actions` are
    /// configured, so the header/ledger detail of a plain gate is unchanged.
    pub actions: Vec<(String, &'static str)>,
}

impl ScanResult {
    /// Value for the `X-Malgra-PII` header (never contains PII values). With per-kind actions
    /// configured it also carries `actions=<KIND>=<action>,…`.
    pub fn header_value(&self) -> String {
        let mut v = format!("{}; redactions={}; kinds={}", self.action, self.redactions, self.kinds.join(","));
        if let Some(a) = self.actions_value() {
            v.push_str("; actions=");
            v.push_str(&a);
        }
        v
    }
    pub fn found_any(&self) -> bool {
        self.redactions > 0
    }
    /// The action this scan applied (`tokenize` | `redact` | `warn` | `block`), or `mixed`.
    pub fn action(&self) -> &'static str {
        self.action
    }
    /// `EMAIL=tokenize,SSN=block` (sorted), or `None` when no per-kind actions are configured.
    pub fn actions_value(&self) -> Option<String> {
        if self.actions.is_empty() {
            return None;
        }
        Some(self.actions.iter().map(|(k, a)| format!("{k}={a}")).collect::<Vec<_>>().join(","))
    }
}

impl PiiGate {
    pub fn from_config(cfg: &PiiConfig) -> Option<Arc<PiiGate>> {
        Self::from_config_labeled(cfg, "")
    }

    /// Build a gate whose startup lines are tagged `PII gate[<label>]` (empty label = the global gate).
    /// Lenient: an invalid custom pattern is dropped with a warning (operator-owned config).
    pub fn from_config_labeled(cfg: &PiiConfig, label: &str) -> Option<Arc<PiiGate>> {
        if !cfg.enabled {
            return None;
        }
        let tag = if label.is_empty() { "PII gate".to_string() } else { format!("PII gate[{label}]") };
        let mut custom = Vec::new();
        for c in &cfg.custom {
            match Regex::new(&c.pattern) {
                Ok(re) => custom.push((c.name.clone(), re)),
                Err(e) => eprintln!("⚠️  invalid [pii] custom pattern '{}': {e}", c.name),
            }
        }
        for (kind, action) in &cfg.kind_actions {
            if Action::parse_strict(action).is_none() {
                eprintln!("⚠️  {tag}: kind_actions.{kind} = \"{action}\" is not one of tokenize | redact | warn | block; using tokenize");
            }
        }
        let gate = Self::assemble(cfg, custom);
        let overrides = match gate.kind_actions_value() {
            Some(v) => format!(", kind_actions={v}"),
            None => String::new(),
        };
        println!(
            "🛡️  {tag}: enabled (action={}, {} detectors{}{overrides})",
            gate.action.name(),
            gate.enabled_kinds.len(),
            if gate.llm.is_some() { ", +llm pass" } else { "" }
        );
        Some(Arc::new(gate))
    }

    /// `detectors` selects built-in kinds only (custom patterns always run): an entry that is empty
    /// or names no built-in kind would match nothing, so a typo would silently unmask that kind.
    pub fn unknown_detectors(cfg: &PiiConfig) -> Vec<String> {
        cfg.detectors
            .iter()
            .filter(|d| !detectors::BUILTIN_KINDS.iter().any(|k| k.eq_ignore_ascii_case(d.trim())) || d.trim().is_empty())
            .cloned()
            .collect()
    }

    /// The operator's own `[pii]` (global or a static profile) is checked as strictly as a control
    /// plane's: a custom pattern that does not compile, or a detector name that is not a built-in
    /// kind, stops startup instead of being dropped (OAA specs/10 §1: ignoring a rule silently is
    /// worse than refusing it). Operator names may be quoted: this goes to the console, not the ledger.
    pub fn check_operator_config(cfg: &PiiConfig, label: &str) -> Result<(), String> {
        if !cfg.enabled {
            return Ok(());
        }
        let tag = if label.is_empty() { "[pii]".to_string() } else { format!("[profiles.{label}.pii]") };
        let unknown = Self::unknown_detectors(cfg);
        if !unknown.is_empty() {
            return Err(format!(
                "{tag} detectors {unknown:?} are not built-in kinds (one of {})",
                detectors::BUILTIN_KINDS.join(", ")
            ));
        }
        for c in &cfg.custom {
            if c.name.trim().is_empty() {
                return Err(format!("{tag} a custom pattern has an empty name"));
            }
            Regex::new(&c.pattern).map_err(|e| format!("{tag} custom pattern '{}' does not compile: {e}", c.name))?;
        }
        Ok(())
    }

    /// Strict, quiet variant for configs that arrive from a control plane: every custom pattern must
    /// compile within `limits` (count, pattern length, compiled size) or the whole gate is an `Err`
    /// naming the offending detector. `Ok(None)` when the gate is disabled.
    pub fn try_from_config_labeled(cfg: &PiiConfig, label: &str, limits: &PiiLimits) -> Result<Option<Arc<PiiGate>>, String> {
        if !cfg.enabled {
            return Ok(None);
        }
        // the definition's name is payload content: a refusal reason never carries it (specs/10 §3)
        let _ = label;
        let tag = "pii";
        if !Self::unknown_detectors(cfg).is_empty() {
            return Err(format!("{tag}: detectors has an entry that is not a built-in kind (one of {})", detectors::BUILTIN_KINDS.join(", ")));
        }
        if cfg.custom.len() > limits.max_custom {
            return Err(format!("{tag}: {} custom patterns exceed the limit of {}", cfg.custom.len(), limits.max_custom));
        }
        let mut custom = Vec::with_capacity(cfg.custom.len());
        for c in &cfg.custom {
            if c.name.trim().is_empty() {
                return Err(format!("{tag}: a custom pattern has an empty name"));
            }
            if c.pattern.len() > limits.max_pattern_len {
                return Err(format!("{tag}: a custom pattern is {} bytes (limit {})", c.pattern.len(), limits.max_pattern_len));
            }
            let re = RegexBuilder::new(&c.pattern)
                .size_limit(limits.regex_size_limit)
                .dfa_size_limit(limits.regex_size_limit)
                .build()
                .map_err(|_| format!("{tag}: a custom pattern does not compile (or is over the size limit)"))?;
            custom.push((c.name.clone(), re));
        }
        Ok(Some(Arc::new(Self::assemble(cfg, custom))))
    }

    /// Everything but the custom patterns (which the two constructors compile with different rules).
    fn assemble(cfg: &PiiConfig, custom: Vec<(String, Regex)>) -> PiiGate {
        let action = Action::parse(&cfg.action);
        let enabled_kinds: Vec<String> = if cfg.detectors.is_empty() {
            detectors::BUILTIN_KINDS.iter().map(|s| s.to_string()).collect()
        } else {
            // trimmed as the startup check trims it (unknown_detectors), so " EMAIL" runs EMAIL
            // instead of passing the check and matching nothing (round-6 audit T3)
            cfg.detectors.iter().map(|s| s.trim().to_uppercase()).collect()
        };
        let llm = cfg.llm.as_ref().and_then(llm::LlmDetector::from_config);
        let kind_actions = cfg.kind_actions.iter().map(|(k, a)| (k.trim().to_uppercase(), Action::parse(a))).collect();
        let source = serde_json::to_value(cfg).unwrap_or(Value::Null);
        PiiGate { action, kind_actions, enabled_kinds, custom, llm, log: cfg.log, source }
    }

    /// The detectors this gate runs, as a receipt names them (OAA 1.2): the built-in kinds with
    /// the version of Core that implements them, the custom patterns by the hash of their canonical
    /// JSON, the model detector by its model and the hash of its configuration and prompt.
    pub fn detectors(&self) -> Vec<Value> {
        let mut d = vec![serde_json::json!({
            "name": "builtin",
            "version": concat!("malgra-core ", env!("CARGO_PKG_VERSION")),
            "kinds": self.enabled_kinds,
        })];
        if let Some(custom) = self.source.get("custom").filter(|c| c.as_array().map(|a| !a.is_empty()).unwrap_or(false)) {
            d.push(serde_json::json!({
                "name": "custom",
                "count": custom.as_array().map(|a| a.len()).unwrap_or(0),
                "hash": crate::attest::hash_body(&crate::attest::canonical(custom)),
            }));
        }
        if self.llm.is_some() {
            let cfg = self.source.get("llm").cloned().unwrap_or(Value::Null);
            d.push(serde_json::json!({
                "name": "llm",
                "model": cfg.get("model").cloned().unwrap_or(Value::Null),
                "hash": crate::attest::hash_body(&crate::attest::canonical(&serde_json::json!({
                    "config": cfg, "prompt": llm::prompt(),
                }))),
            }));
        }
        d
    }

    /// The action applied to a match of `kind`: its `kind_actions` override, else the gate's `action`.
    fn action_for(&self, kind: &str) -> Action {
        if self.kind_actions.is_empty() {
            return self.action;
        }
        self.kind_actions.get(&kind.to_uppercase()).copied().unwrap_or(self.action)
    }

    /// `EMAIL=block,PHONE=warn` (sorted) for the status surfaces, `None` without per-kind actions.
    pub fn kind_actions_value(&self) -> Option<String> {
        if self.kind_actions.is_empty() {
            return None;
        }
        let mut v: Vec<String> = self.kind_actions.iter().map(|(k, a)| format!("{k}={}", a.name())).collect();
        v.sort();
        Some(v.join(","))
    }

    /// Scan and rewrite the request's prompt text in place, returning the vault + stats. `messages`
    /// is the request JSON (the whole body or its `messages` array — text fields are found recursively).
    /// Each match gets the action for its kind: `warn` keeps the value, `block` keeps it and flags the
    /// result as blocked, `redact` writes `[REDACTED_<KIND>]`, `tokenize` a vault token.
    pub async fn scan_and_tokenize(&self, messages: &mut Value) -> ScanResult {
        self.scan_and_tokenize_with(messages, &[]).await
    }

    /// [`Self::scan_and_tokenize`] plus `extra` (kind, value) entities from the tenant's own guard
    /// (`guard::Verdict::pii`), located verbatim in the text and tokenized together with the regex
    /// and LLM matches (longest span wins). They can only add masking, never remove any.
    pub async fn scan_and_tokenize_with(&self, messages: &mut Value, extra: &[(String, String)]) -> ScanResult {
        // Optional LLM pass runs once over the joined text and returns verbatim PII substrings.
        let llm_values = if let Some(ref d) = self.llm {
            let mut joined = String::new();
            collect_text(messages, &mut |s| {
                joined.push_str(s);
                joined.push('\n');
            });
            if joined.trim().is_empty() {
                Vec::new()
            } else {
                d.detect_values(&joined).await
            }
        } else {
            Vec::new()
        };

        let mut vault = Vault::new();
        // kind → action applied to it (BTreeMap: sorted for the header / ledger detail).
        let mut applied: BTreeMap<String, Action> = BTreeMap::new();
        let mut count = 0usize;
        let mut blocked = false;

        visit_text_mut(messages, &mut |s: &str| -> Option<String> {
            let matches = self.detect_all(s, &llm_values, extra);
            if matches.is_empty() {
                return None;
            }
            let mut rewritten = false;
            let out = apply(s, &matches, |m| {
                count += 1;
                let action = self.action_for(&m.kind);
                applied.entry(m.kind.clone()).or_insert(action);
                match action {
                    Action::Warn => m.value.clone(),
                    Action::Block => {
                        blocked = true;
                        m.value.clone()
                    }
                    Action::Redact => {
                        rewritten = true;
                        format!("[REDACTED_{}]", m.kind)
                    }
                    Action::Tokenize => {
                        rewritten = true;
                        vault.token_for(&m.kind, &m.value)
                    }
                }
            });
            if rewritten {
                Some(out)
            } else {
                None
            }
        });

        let kinds: Vec<String> = applied.keys().cloned().collect();
        let (action, actions) = if self.kind_actions.is_empty() {
            (self.action.name(), vec![])
        } else {
            let distinct: BTreeSet<&'static str> = applied.values().map(|a| a.name()).collect();
            let action = match distinct.len() {
                0 => self.action.name(),
                1 => distinct.into_iter().next().unwrap_or(self.action.name()),
                _ => "mixed",
            };
            (action, applied.iter().map(|(k, a)| (k.clone(), a.name())).collect())
        };
        ScanResult { vault, redactions: count, kinds, blocked, action, actions }
    }

    /// True when the gate can refuse a request: the default action is `block`, or any kind's
    /// action is. Callers that cannot rewrite (e.g. tool results) deny on this instead of scanning.
    pub fn blocks(&self) -> bool {
        matches!(self.action, Action::Block) || self.kind_actions.values().any(|a| matches!(a, Action::Block))
    }

    /// Cheap **regex-only**, read-only sensitivity probe for routing decisions (no LLM, no mutation).
    pub fn detect_sensitive(&self, messages: &Value) -> bool {
        let mut found = false;
        collect_text(messages, &mut |s| {
            if !found && !detectors::detect(s, &self.enabled_kinds, &self.custom).is_empty() {
                found = true;
            }
        });
        found
    }

    fn detect_all(&self, text: &str, llm_values: &[String], extra: &[(String, String)]) -> Vec<Match> {
        let mut raw = detectors::detect_raw(text, &self.enabled_kinds, &self.custom);
        for (kind, val) in extra {
            if val.is_empty() {
                continue;
            }
            for (idx, _) in text.match_indices(val.as_str()) {
                raw.push(Match { kind: kind.clone(), start: idx, end: idx + val.len(), value: val.clone() });
            }
        }
        for val in llm_values {
            if val.is_empty() {
                continue;
            }
            for (idx, _) in text.match_indices(val.as_str()) {
                raw.push(Match { kind: "SENSITIVE".to_string(), start: idx, end: idx + val.len(), value: val.clone() });
            }
        }
        detectors::resolve_overlaps(raw)
    }
}

/// Per-request bidirectional map of PII value ↔ token. Tokens are stable within a request (the same
/// value always maps to the same token).
pub struct Vault {
    to_token: HashMap<String, String>,
    to_value: HashMap<String, String>,
    counters: HashMap<String, usize>,
}

impl Default for Vault {
    fn default() -> Self {
        Self::new()
    }
}

impl Vault {
    pub fn new() -> Self {
        Vault { to_token: HashMap::new(), to_value: HashMap::new(), counters: HashMap::new() }
    }
    pub fn is_empty(&self) -> bool {
        self.to_value.is_empty()
    }
    /// The `(token, value)` pairs, sorted: what restores an answer, sent back to the gateway.
    pub fn entries(&self) -> Vec<(String, String)> {
        let mut v: Vec<(String, String)> = self.to_value.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        v.sort();
        v
    }
    /// A vault that restores the given `(token, value)` pairs (it does not mask anything).
    pub fn from_entries(entries: Vec<(String, String)>) -> Vault {
        let mut v = Vault::new();
        for (t, val) in entries {
            v.to_token.insert(val.clone(), t.clone());
            v.to_value.insert(t, val);
        }
        v
    }
    #[allow(dead_code)] // used in tests
    pub fn len(&self) -> usize {
        self.to_value.len()
    }

    fn token_for(&mut self, kind: &str, value: &str) -> String {
        if let Some(t) = self.to_token.get(value) {
            return t.clone();
        }
        let n = self.counters.entry(kind.to_string()).or_insert(0);
        *n += 1;
        let token = format!("[PII_{}_{}]", kind, n);
        self.to_token.insert(value.to_string(), token.clone());
        self.to_value.insert(token.clone(), value.to_string());
        token
    }

    /// The value of a placeholder as the model wrote it: `[PII_EMAIL_1]`, or without one or both of
    /// its brackets (`PII_EMAIL_1`, `[PII_EMAIL_1`, `PII_EMAIL_1]`), which smaller models write now
    /// and then. Only a placeholder this vault made has a value.
    fn value_of(&self, written: &str) -> Option<&String> {
        let bare = written.strip_prefix('[').unwrap_or(written);
        let bare = bare.strip_suffix(']').unwrap_or(bare);
        self.to_value.get(&format!("[{bare}]"))
    }

    /// Replace every known `[PII_…]` token in `text` with its original value (unknown tokens kept),
    /// also when the model left out its brackets ([`Vault::value_of`]).
    pub fn detokenize(&self, text: &str) -> String {
        if self.to_value.is_empty() {
            return text.to_string();
        }
        token_re()
            .replace_all(text, |caps: &regex::Captures| {
                let tok = &caps[0];
                self.value_of(tok).cloned().unwrap_or_else(|| tok.to_string())
            })
            .into_owned()
    }

    /// As `detokenize`, for text inside a JSON string (streamed tool-call arguments): each value is
    /// JSON-escaped, so a quote or a backslash in it cannot break the arguments.
    pub fn detokenize_json(&self, text: &str) -> String {
        if self.to_value.is_empty() {
            return text.to_string();
        }
        token_re()
            .replace_all(text, |caps: &regex::Captures| {
                let tok = &caps[0];
                match self.value_of(tok) {
                    Some(v) => {
                        let q = serde_json::to_string(v).unwrap_or_default();
                        q[1..q.len().saturating_sub(1)].to_string()
                    }
                    None => tok.to_string(),
                }
            })
            .into_owned()
    }

    #[cfg(any(test, feature = "test-util"))]
    pub fn insert_for_test(&mut self, token: &str, value: &str) {
        self.to_value.insert(token.to_string(), value.to_string());
        self.to_token.insert(value.to_string(), token.to_string());
    }
}

/// What the model is told when values were replaced: without it, a model that meets `[PII_EMAIL_1]`
/// in a task ("write this address into the file") may refuse, taking the placeholder for something it
/// cannot see. The values come back in the answer and in tool arguments (de-tokenization).
pub const PLACEHOLDER_NOTE: &str = "Some values in this conversation (such as e-mail addresses, phone numbers \
or account numbers) were replaced by placeholders like [PII_EMAIL_1] before they reached you, to protect \
them. Each placeholder stands for its real value, which is put back automatically in your answer and in any \
tool call you make. Wherever the value is needed (in text, files, code, commands or tool arguments), write \
the placeholder exactly as it appears. Never refuse or ask for the value because it is a placeholder.";

/// The request's shape, for where the note goes.
#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoteShape {
    /// OpenAI chat: a system message (the first one extended, or one inserted first).
    Chat,
    /// Anthropic Messages: the top-level `system` (string or blocks).
    Anthropic,
    /// OpenAI Responses: `instructions`.
    Responses,
}

/// Tell the model what the placeholders are (see `PLACEHOLDER_NOTE`).
pub fn add_placeholder_note(v: &mut Value, shape: NoteShape) {
    add_system_note(v, shape, PLACEHOLDER_NOTE);
}

/// Add `note` to the request's system instruction, in its own dialect: after the first system
/// message (chat), `system` (Anthropic) or `instructions` (Responses), or as one when there is none.
pub fn add_system_note(v: &mut Value, shape: NoteShape, note: &str) {
    match shape {
        NoteShape::Chat => {
            if let Some(msgs) = v.get_mut("messages").and_then(|m| m.as_array_mut()) {
                if let Some(first) = msgs.first_mut().filter(|m| m.get("role").and_then(|r| r.as_str()) == Some("system")) {
                    match first.get_mut("content") {
                        Some(Value::String(c)) => {
                            c.push_str("\n\n");
                            c.push_str(note);
                            return;
                        }
                        Some(Value::Array(parts)) => {
                            parts.push(serde_json::json!({"type": "text", "text": note}));
                            return;
                        }
                        _ => {}
                    }
                }
                msgs.insert(0, serde_json::json!({"role": "system", "content": note}));
            }
        }
        NoteShape::Anthropic => match v.get_mut("system") {
            Some(Value::String(c)) => {
                c.push_str("\n\n");
                c.push_str(note);
            }
            Some(Value::Array(blocks)) => blocks.push(serde_json::json!({"type": "text", "text": note})),
            _ => v["system"] = Value::String(note.to_string()),
        },
        NoteShape::Responses => match v.get_mut("instructions") {
            Some(Value::String(c)) if !c.is_empty() => {
                c.push_str("\n\n");
                c.push_str(note);
            }
            _ => v["instructions"] = Value::String(note.to_string()),
        },
    }
}

/// De-tokenize all prompt-text fields of a (non-streaming) response Value in place.
pub fn detokenize_value(vault: &Vault, v: &mut Value) {
    if vault.is_empty() {
        return;
    }
    visit_text_mut(v, &mut |s| {
        let d = vault.detokenize(s);
        if d != s {
            Some(d)
        } else {
            None
        }
    });
}

fn token_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    // a placeholder is `[PII_<KIND>_<n>]`; the brackets are optional, the word around it is not
    R.get_or_init(|| Regex::new(r"\[?\bPII_[A-Z0-9_]+_[0-9]+\b\]?").unwrap())
}

/// Rewrite `text` by replacing each (sorted, non-overlapping) match span via `f`.
fn apply(text: &str, matches: &[Match], mut f: impl FnMut(&Match) -> String) -> String {
    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;
    for m in matches {
        if m.start < last {
            continue;
        }
        out.push_str(&text[last..m.start]);
        out.push_str(&f(m));
        last = m.end;
    }
    out.push_str(&text[last..]);
    out
}

/// Keys whose direct string value is prompt text (or, when an array/object, holds prompt blocks).
/// Includes the Anthropic top-level `system` string, which is NOT inside `messages` and was previously
/// sent to the frontier unscanned.
/// `instructions` is the Responses API system prompt, `output_text` its answer text.
const PROMPT_KEYS: &[&str] = &["text", "content", "reasoning", "reasoning_content", "system", "instructions", "output_text"];
/// Keys whose subtree is model-facing tool I/O with arbitrary field names (OpenAI function-call
/// `arguments` is a JSON string; Anthropic tool_use `input` is an object). Every string leaf beneath
/// these is prompt-bearing and must be scanned, not just `text`/`content`.
const DEEP_SCAN_KEYS: &[&str] = &["arguments", "input"];

/// Replace every string leaf in a subtree via `f` (used for tool arguments/input, whose keys vary).
fn visit_all_strings_mut(v: &mut Value, f: &mut impl FnMut(&str) -> Option<String>) {
    match v {
        Value::String(s) => {
            if let Some(ns) = f(s) {
                *s = ns;
            }
        }
        Value::Object(map) => map.values_mut().for_each(|val| visit_all_strings_mut(val, f)),
        Value::Array(arr) => arr.iter_mut().for_each(|it| visit_all_strings_mut(it, f)),
        _ => {}
    }
}

/// Recursively visit prompt-bearing string fields, replacing each with the closure's `Some(new)` result.
fn visit_text_mut(v: &mut Value, f: &mut impl FnMut(&str) -> Option<String>) {
    match v {
        Value::Object(map) => {
            for (k, val) in map.iter_mut() {
                if PROMPT_KEYS.contains(&k.as_str()) {
                    if let Value::String(s) = val {
                        if let Some(ns) = f(s) {
                            *val = Value::String(ns);
                        }
                        continue;
                    }
                } else if DEEP_SCAN_KEYS.contains(&k.as_str()) {
                    visit_all_strings_mut(val, f);
                    continue;
                }
                visit_text_mut(val, f);
            }
        }
        Value::Array(arr) => {
            for it in arr.iter_mut() {
                visit_text_mut(it, f);
            }
        }
        _ => {}
    }
}

/// Read every string leaf in a subtree (read-only counterpart of `visit_all_strings_mut`).
fn collect_all_strings(v: &Value, f: &mut impl FnMut(&str)) {
    match v {
        Value::String(s) => f(s),
        Value::Object(map) => map.values().for_each(|val| collect_all_strings(val, f)),
        Value::Array(arr) => arr.iter().for_each(|it| collect_all_strings(it, f)),
        _ => {}
    }
}

/// Read-only counterpart of `visit_text_mut`.
fn collect_text(v: &Value, f: &mut impl FnMut(&str)) {
    match v {
        Value::Object(map) => {
            for (k, val) in map {
                if PROMPT_KEYS.contains(&k.as_str()) {
                    if let Value::String(s) = val {
                        f(s);
                        continue;
                    }
                } else if DEEP_SCAN_KEYS.contains(&k.as_str()) {
                    collect_all_strings(val, f);
                    continue;
                }
                collect_text(val, f);
            }
        }
        Value::Array(arr) => {
            for it in arr {
                collect_text(it, f);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn gate(action: &str) -> Arc<PiiGate> {
        PiiGate::from_config(&PiiConfig {
            enabled: true,
            action: action.to_string(),
            detectors: vec![],
            custom: vec![],
            log: false,
            llm: None,
            kind_actions: HashMap::new(),
        })
        .unwrap()
    }

    #[tokio::test]
    async fn a_detector_written_with_spaces_runs() {
        // passes the startup check (which trims) and must then match at runtime (round-6 audit T3)
        let cfg = PiiConfig {
            enabled: true,
            action: "tokenize".to_string(),
            detectors: vec![" email ".to_string()],
            custom: vec![],
            log: false,
            llm: None,
            kind_actions: HashMap::new(),
        };
        assert!(PiiGate::unknown_detectors(&cfg).is_empty());
        let g = PiiGate::from_config(&cfg).unwrap();
        let mut req = json!({"messages":[{"role":"user","content":"mail jane@example.com"}]});
        g.scan_and_tokenize(&mut req).await;
        let sent = req["messages"][0]["content"].as_str().unwrap();
        assert!(!sent.contains("jane@example.com"), "the spaced detector matched nothing: {sent}");
    }

    #[tokio::test]
    async fn tokenize_round_trip_and_stable() {
        let g = gate("tokenize");
        let mut req = json!({"messages":[
            {"role":"user","content":"email jane@example.com and again jane@example.com"}
        ]});
        let scan = g.scan_and_tokenize(&mut req).await;
        let sent = req["messages"][0]["content"].as_str().unwrap();
        assert!(!sent.contains("jane@example.com"), "raw PII leaked: {sent}");
        // same value -> same token (stable), so only one vault entry
        assert_eq!(scan.vault.len(), 1, "{sent}");
        assert!(sent.contains("[PII_EMAIL_1]"));

        // model echoes the token back -> de-tokenize restores the real value
        let mut resp = json!({"choices":[{"message":{"content":"I emailed [PII_EMAIL_1]."}}]});
        detokenize_value(&scan.vault, &mut resp);
        assert_eq!(resp["choices"][0]["message"]["content"], "I emailed jane@example.com.");
    }

    #[tokio::test]
    async fn scans_system_and_tool_input() {
        let g = gate("tokenize");
        // Anthropic top-level `system` (a string, not in messages) + a tool_use `input` with an
        // arbitrary key name — both previously reached the frontier in the clear.
        let mut req = json!({
            "system": "Operator is jane@example.com",
            "messages": [
                {"role":"assistant","content":[
                    {"type":"tool_use","name":"lookup","input":{"contact_email":"bob@example.com"}}
                ]}
            ]
        });
        g.scan_and_tokenize(&mut req).await;
        assert!(!req["system"].as_str().unwrap().contains("jane@example.com"), "system leaked: {}", req["system"]);
        let tool_in = req["messages"][0]["content"][0]["input"]["contact_email"].as_str().unwrap();
        assert!(!tool_in.contains("bob@example.com"), "tool input leaked: {tool_in}");
    }

    #[tokio::test]
    async fn handles_content_blocks() {
        let g = gate("tokenize");
        let mut req = json!({"messages":[
            {"role":"user","content":[{"type":"text","text":"call +1 415 555 0132"}]}
        ]});
        let scan = g.scan_and_tokenize(&mut req).await;
        assert!(scan.found_any());
        let sent = req["messages"][0]["content"][0]["text"].as_str().unwrap();
        assert!(!sent.contains("555 0132"), "{sent}");
    }

    #[tokio::test]
    async fn redact_is_one_way() {
        let g = gate("redact");
        let mut req = json!({"messages":[{"role":"user","content":"ssn 123-45-6789"}]});
        let scan = g.scan_and_tokenize(&mut req).await;
        assert!(scan.vault.is_empty());
        assert_eq!(req["messages"][0]["content"], "ssn [REDACTED_SSN]");
    }

    #[tokio::test]
    async fn block_flags_without_mutating() {
        let g = gate("block");
        let mut req = json!({"messages":[{"role":"user","content":"card 4111 1111 1111 1111"}]});
        let scan = g.scan_and_tokenize(&mut req).await;
        assert!(scan.blocked);
        assert!(req["messages"][0]["content"].as_str().unwrap().contains("4111"));
    }

    #[tokio::test]
    async fn clean_text_untouched() {
        let g = gate("tokenize");
        let mut req = json!({"messages":[{"role":"user","content":"what is the capital of France?"}]});
        let scan = g.scan_and_tokenize(&mut req).await;
        assert!(!scan.found_any());
        assert_eq!(req["messages"][0]["content"], "what is the capital of France?");
    }

    #[test]
    fn header_value_has_no_pii() {
        let r = ScanResult { vault: Vault::new(), redactions: 2, kinds: vec!["EMAIL".into(), "PHONE".into()], blocked: false, action: "tokenize", actions: vec![] };
        assert_eq!(r.header_value(), "tokenize; redactions=2; kinds=EMAIL,PHONE");
    }

    fn gate_with(action: &str, kind_actions: &[(&str, &str)]) -> Arc<PiiGate> {
        PiiGate::from_config(&PiiConfig {
            enabled: true,
            action: action.to_string(),
            detectors: vec![],
            custom: vec![],
            log: false,
            llm: None,
            kind_actions: kind_actions.iter().map(|(k, a)| (k.to_string(), a.to_string())).collect(),
        })
        .unwrap()
    }

    /// Without `kind_actions` the header and the rewrite are exactly what they were.
    #[tokio::test]
    async fn legacy_header_is_unchanged_without_kind_actions() {
        let g = gate("tokenize");
        let mut req = json!({"messages":[{"role":"user","content":"jane@example.com ssn 123-45-6789"}]});
        let scan = g.scan_and_tokenize(&mut req).await;
        assert_eq!(scan.header_value(), "tokenize; redactions=2; kinds=EMAIL,SSN");
        assert!(scan.actions.is_empty() && scan.actions_value().is_none());
        assert_eq!(scan.action(), "tokenize");
        assert_eq!(req["messages"][0]["content"], "[PII_EMAIL_1] ssn [PII_SSN_1]");
        assert!(!g.blocks());
    }

    /// Per-kind actions: tokenize one kind, block another — the request is flagged, the tokenized
    /// value is still rewritten, and the header names both actions.
    #[tokio::test]
    async fn mixed_kind_actions_block_one_kind_while_tokenizing_another() {
        let g = gate_with("tokenize", &[("ssn", "block")]);
        assert!(g.blocks(), "a blocking kind makes the gate a blocking gate");
        let mut req = json!({"messages":[{"role":"user","content":"jane@example.com ssn 123-45-6789"}]});
        let scan = g.scan_and_tokenize(&mut req).await;
        assert!(scan.blocked);
        assert_eq!(scan.action(), "mixed");
        assert_eq!(scan.header_value(), "mixed; redactions=2; kinds=EMAIL,SSN; actions=EMAIL=tokenize,SSN=block");
        assert_eq!(scan.actions_value().as_deref(), Some("EMAIL=tokenize,SSN=block"));
        let sent = req["messages"][0]["content"].as_str().unwrap();
        assert!(sent.starts_with("[PII_EMAIL_1]") && sent.contains("123-45-6789"), "{sent}");

        // Only the overridden kind present: uniform ⇒ its action name, still with the actions list.
        let mut req = json!({"messages":[{"role":"user","content":"ssn 123-45-6789"}]});
        let scan = g.scan_and_tokenize(&mut req).await;
        assert_eq!(scan.header_value(), "block; redactions=1; kinds=SSN; actions=SSN=block");
        assert!(scan.blocked);
        // Only a non-overridden kind: the default action, unchanged text semantics.
        let mut req = json!({"messages":[{"role":"user","content":"mail jane@example.com"}]});
        let scan = g.scan_and_tokenize(&mut req).await;
        assert_eq!(scan.header_value(), "tokenize; redactions=1; kinds=EMAIL; actions=EMAIL=tokenize");
        assert!(!scan.blocked);
        assert_eq!(req["messages"][0]["content"], "mail [PII_EMAIL_1]");

        // redact + warn side by side: warn keeps the value, redact is one-way, nothing blocked.
        let g = gate_with("redact", &[("EMAIL", "warn")]);
        assert!(!g.blocks());
        let mut req = json!({"messages":[{"role":"user","content":"jane@example.com ssn 123-45-6789"}]});
        let scan = g.scan_and_tokenize(&mut req).await;
        assert_eq!(scan.header_value(), "mixed; redactions=2; kinds=EMAIL,SSN; actions=EMAIL=warn,SSN=redact");
        assert_eq!(req["messages"][0]["content"], "jane@example.com ssn [REDACTED_SSN]");
        assert!(scan.vault.is_empty() && !scan.blocked);
        assert_eq!(g.kind_actions_value().as_deref(), Some("EMAIL=warn"));
    }

    #[test]
    fn placeholder_note_goes_where_each_api_reads_it() {
        let mut chat = serde_json::json!({"messages": [{"role": "user", "content": "hi"}]});
        add_placeholder_note(&mut chat, NoteShape::Chat);
        assert_eq!(chat["messages"][0]["role"], "system");
        assert!(chat["messages"][0]["content"].as_str().unwrap().contains("[PII_EMAIL_1]"));
        let mut chat2 = serde_json::json!({"messages": [{"role": "system", "content": "be brief"}, {"role": "user", "content": "hi"}]});
        add_placeholder_note(&mut chat2, NoteShape::Chat);
        assert_eq!(chat2["messages"].as_array().unwrap().len(), 2);
        assert!(chat2["messages"][0]["content"].as_str().unwrap().starts_with("be brief\n\nSome values"));
        let mut anth = serde_json::json!({"system": [{"type": "text", "text": "x"}], "messages": []});
        add_placeholder_note(&mut anth, NoteShape::Anthropic);
        assert_eq!(anth["system"].as_array().unwrap().len(), 2);
        let mut resp = serde_json::json!({"input": "hi"});
        add_placeholder_note(&mut resp, NoteShape::Responses);
        assert_eq!(resp["instructions"], PLACEHOLDER_NOTE);
    }
}
