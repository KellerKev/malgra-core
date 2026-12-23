//! Streaming-safe de-tokenization. A token like `[PII_EMAIL_1]` may be split across two SSE chunks
//! (`[PII_EMA` then `IL_1]`); naively de-tokenizing per chunk would leak the fragment. `StreamDetokenizer`
//! holds back any trailing fragment that could be the start of a token until it completes.

use super::Vault;
use regex::Regex;
use std::sync::{Arc, OnceLock};

pub struct StreamDetokenizer {
    vault: Arc<Vault>,
    carry: String,
    json: bool,
}

impl StreamDetokenizer {
    pub fn new(vault: Arc<Vault>) -> Self {
        Self { vault, carry: String::new(), json: false }
    }

    /// For text inside a JSON string (streamed tool-call arguments): restored values are JSON-escaped.
    pub fn new_json(vault: Arc<Vault>) -> Self {
        Self { vault, carry: String::new(), json: true }
    }

    fn restore(&self, s: &str) -> String {
        if self.json { self.vault.detokenize_json(s) } else { self.vault.detokenize(s) }
    }

    /// Feed the next text chunk; returns text safe to emit now (with complete tokens restored).
    pub fn push(&mut self, chunk: &str) -> String {
        self.carry.push_str(chunk);
        let hold_from = partial_token_start(&self.carry);
        let emit: String = self.carry[..hold_from].to_string();
        let keep: String = self.carry[hold_from..].to_string();
        self.carry = keep;
        self.restore(&emit)
    }

    /// Emit whatever remains (call once the upstream stream ends).
    pub fn flush(&mut self) -> String {
        let out = self.restore(&self.carry);
        self.carry.clear();
        out
    }
}

/// Byte index from which the tail should be held back because it could be an in-progress `[PII_…]`
/// token, or one the model writes without its brackets (`PII_…`); returns `s.len()` when nothing
/// needs holding.
fn partial_token_start(s: &str) -> usize {
    let mut hold = s.len();
    if let Some(i) = s.rfind('[') {
        let tail = &s[i..];
        // a closed bracket is a complete token, which detokenize() handles
        if !tail.contains(']') && is_partial_token(tail) {
            hold = i;
        }
    }
    // the last word: "P", "PI", "PII", or "PII_…" may still become a placeholder without brackets
    let b = s.as_bytes();
    let mut j = s.len();
    while j > 0 && (b[j - 1].is_ascii_alphanumeric() || b[j - 1] == b'_') {
        j -= 1;
    }
    if j < s.len() && is_partial_bare(&s[j..]) {
        hold = hold.min(j);
    }
    hold
}

/// True if `word` is a prefix of a `PII_<KIND>_<n>` token written without brackets.
fn is_partial_bare(word: &str) -> bool {
    if "PII_".starts_with(word) {
        return true; // "P", "PI", "PII", "PII_"
    }
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^PII_[A-Z0-9_]*$").unwrap()).is_match(word)
}

/// True if `tail` (which has no closing `]`) is a plausible prefix of a `[PII_<KIND>_<n>]` token.
fn is_partial_token(tail: &str) -> bool {
    if "[PII_".starts_with(tail) {
        return true; // "[", "[P", "[PI", "[PII", "[PII_"
    }
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\[PII_[A-Z0-9_]*$").unwrap()).is_match(tail)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vault_with(token: &str, value: &str) -> Arc<Vault> {
        let mut v = Vault::new();
        v.insert_for_test(token, value);
        Arc::new(v)
    }

    #[test]
    fn reassembles_token_split_across_chunks() {
        let vault = vault_with("[PII_EMAIL_1]", "jane@example.com");
        let mut d = StreamDetokenizer::new(vault);
        let mut out = String::new();
        out.push_str(&d.push("mail to [PII_EM"));
        out.push_str(&d.push("AIL_1] now"));
        out.push_str(&d.flush());
        assert_eq!(out, "mail to jane@example.com now");
    }

    #[test]
    fn passes_through_plain_brackets() {
        let vault = vault_with("[PII_EMAIL_1]", "x@y.com");
        let mut d = StreamDetokenizer::new(vault);
        let mut out = String::new();
        out.push_str(&d.push("see [link](url) and "));
        out.push_str(&d.push("done"));
        out.push_str(&d.flush());
        assert_eq!(out, "see [link](url) and done");
    }

    #[test]
    fn token_in_single_chunk() {
        let vault = vault_with("[PII_PHONE_1]", "+1 415 555 0132");
        let mut d = StreamDetokenizer::new(vault);
        let mut out = d.push("call [PII_PHONE_1] please");
        out.push_str(&d.flush());
        assert_eq!(out, "call +1 415 555 0132 please");
    }

    #[test]
    fn unknown_token_left_intact() {
        let vault = vault_with("[PII_EMAIL_1]", "x@y.com");
        let mut d = StreamDetokenizer::new(vault);
        let mut out = d.push("[PII_OTHER_9] stays");
        out.push_str(&d.flush());
        assert_eq!(out, "[PII_OTHER_9] stays");
    }

    fn streamed(vault: Arc<Vault>, pieces: &[&str]) -> String {
        let mut d = StreamDetokenizer::new(vault);
        let mut out: String = pieces.iter().map(|p| d.push(p)).collect();
        out.push_str(&d.flush());
        out
    }

    #[test]
    fn a_token_without_brackets_is_restored_across_chunks() {
        let v = vault_with("[PII_EMPLOYEE_ID_1]", "EMP-123456");
        // as a 1.5B model streamed it
        assert_eq!(streamed(v.clone(), &["My number is ", "PI", "I", "_EMP", "LOYEE", "_ID", "_1", "."]), "My number is EMP-123456.");
        assert_eq!(streamed(v.clone(), &["PII_EMPLOYEE_ID_1"]), "EMP-123456", "held to the end, then restored");
        assert_eq!(streamed(v.clone(), &["see [PII_EMPLOYEE_ID_1 and", " PII_EMPLOYEE_ID_1] too"]), "see EMP-123456 and EMP-123456 too");
        assert_eq!(streamed(v, &["[link](url) PII_EMP", "LOYEE_ID_1"]), "[link](url) EMP-123456", "a closed bracket before it");
    }

    #[test]
    fn words_that_only_start_like_a_token_pass() {
        let v = vault_with("[PII_EMAIL_1]", "x@y.com");
        assert_eq!(streamed(v.clone(), &["P", "lease, ", "Py", "thon and PI", "PE"]), "Please, Python and PIPE");
        assert_eq!(streamed(v.clone(), &["PII_EMAIL_10 PII_EMAIL_1x XPII_EMAIL_1 PII_OTHER_1"]), "PII_EMAIL_10 PII_EMAIL_1x XPII_EMAIL_1 PII_OTHER_1");
        assert_eq!(streamed(v.clone(), &["ends with P"]), "ends with P");
        assert_eq!(streamed(v, &["reply AS", "AP"]), "reply ASAP");
    }

    #[test]
    fn the_longest_token_wins() {
        let mut v = Vault::new();
        v.insert_for_test("[PII_EMAIL_1]", "one@example.org");
        v.insert_for_test("[PII_EMAIL_10]", "ten@example.org");
        let v = Arc::new(v);
        assert_eq!(v.detokenize("PII_EMAIL_10 and PII_EMAIL_1, [PII_EMAIL_10]"), "ten@example.org and one@example.org, ten@example.org");
        assert_eq!(streamed(v, &["to PII_EMAIL_1", "0 and PII_EMAIL_", "1."]), "to ten@example.org and one@example.org.");
    }

    #[test]
    fn without_a_vault_nothing_changes() {
        let v = Arc::new(Vault::new());
        assert_eq!(v.detokenize("PII_EMAIL_1 [PII_EMAIL_1]"), "PII_EMAIL_1 [PII_EMAIL_1]");
        assert_eq!(streamed(v, &["PI", "I_EMAIL_1 [PII_EM", "AIL_1]"]), "PII_EMAIL_1 [PII_EMAIL_1]");
    }

    #[test]
    fn json_mode_escapes_restored_values_across_chunks() {
        let v = vault_with("[PII_NAME_1]", "Jan \"JD\" de Vries");
        let mut d = StreamDetokenizer::new_json(v);
        let mut out = d.push("{\"to\":\"[PII_NA");
        out.push_str(&d.push("ME_1]\"}"));
        out.push_str(&d.flush());
        let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["to"], "Jan \"JD\" de Vries");
        let mut d = StreamDetokenizer::new_json(vault_with("[PII_NAME_1]", "Jan \"JD\" de Vries"));
        let mut out = d.push("{\"to\":\"PII_NA");
        out.push_str(&d.push("ME_1\"}"));
        out.push_str(&d.flush());
        let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["to"], "Jan \"JD\" de Vries", "without brackets too");
    }
}
