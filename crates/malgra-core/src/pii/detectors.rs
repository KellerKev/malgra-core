//! Regex-based PII detectors (the always-on fast path). Built-in patterns are compiled once; custom
//! patterns come from config. Overlapping matches are resolved longest-first so a 16-digit card isn't
//! also reported as a phone number.

use regex::Regex;
use std::sync::OnceLock;

/// A detected span of PII within a single text string.
#[derive(Debug, Clone, PartialEq)]
pub struct Match {
    pub kind: String,
    pub start: usize,
    pub end: usize,
    pub value: String,
}

struct Builtin {
    kind: &'static str,
    re: Regex,
}

/// All built-in detector kinds, in a stable order.
pub const BUILTIN_KINDS: &[&str] = &[
    "EMAIL", "CREDIT_CARD", "SSN", "IBAN", "PHONE", "IPV6", "IPV4", "API_KEY",
];

fn builtins() -> &'static Vec<Builtin> {
    static B: OnceLock<Vec<Builtin>> = OnceLock::new();
    B.get_or_init(|| {
        // Note: regex crate has no lookarounds; `\b` word boundaries are supported.
        let p: &[(&str, &str)] = &[
            ("EMAIL", r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"),
            ("CREDIT_CARD", r"\b(?:\d[ \-]?){13,18}\b"),
            ("SSN", r"\b\d{3}-\d{2}-\d{4}\b"),
            // IBANs as written: run together, or in the printed groups of four with single
            // spaces ("NL91 ABNA 0417 1643 00"). The looser shape is kept honest by the ISO 13616
            // mod-97 checksum in detect_raw, so a random code that merely looks like one is not
            // tokenized.
            ("IBAN", r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b"),
            ("PHONE", r"\+?\d{1,3}[ .\-]?\(?\d{2,4}\)?[ .\-]?\d{3,4}[ .\-]?\d{3,4}\b"),
            // Numbers written in small groups after a country code or a trunk 0: "+31 6 4827 1935",
            // "+33 6 12 34 56 78", "06 12 34 56 78". Kept honest by the digit count (9 to 15, as
            // E.164 allows) checked in detect_raw, so a date or a short code is not a phone number.
            ("PHONE", r"(?:\+\d{1,3}|\b0)[ .\-]?\(?\d{1,4}\)?(?:[ .\-]?\d{2,4}){2,5}\b"),
            ("IPV6", r"\b(?:[A-Fa-f0-9]{1,4}:){2,7}[A-Fa-f0-9]{1,4}\b"),
            ("IPV4", r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
            (
                "API_KEY",
                r"\b(?:sk|pk|rk)-[A-Za-z0-9]{16,}\b|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bxox[baprs]-[A-Za-z0-9\-]{10,}\b",
            ),
            // Keys as providers issue them today: OpenAI project and service keys, Anthropic,
            // OpenRouter ("sk-proj-…", "sk-ant-api03-…"), Stripe, GitHub fine-grained tokens,
            // GitLab, Google, Hugging Face; then JSON Web Tokens and private key blocks.
            ("API_KEY", r"\bsk-(?:proj|ant|svcacct|admin|or)-[A-Za-z0-9_\-]{16,}"),
            ("API_KEY", r"\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}|\bglpat-[A-Za-z0-9_\-]{20,}"),
            ("API_KEY", r"\bAIza[0-9A-Za-z_\-]{35}|\bhf_[A-Za-z0-9]{30,}\b"),
            ("API_KEY", r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"),
            ("API_KEY", r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----"),
        ];
        p.iter()
            .map(|(k, re)| Builtin { kind: k, re: Regex::new(re).expect("builtin pii regex") })
            .collect()
    })
}

/// Detect PII in `text`. `enabled` selects which built-in kinds run (uppercase names); `custom` is a
/// list of `(kind, compiled regex)` from config. Returns non-overlapping matches sorted by position.
#[allow(dead_code)] // convenience wrapper exercised by tests; gate uses detect_raw + resolve_overlaps
pub fn detect(text: &str, enabled: &[String], custom: &[(String, Regex)]) -> Vec<Match> {
    resolve_overlaps(detect_raw(text, enabled, custom))
}

/// Raw (unresolved, possibly-overlapping) regex matches. Callers that also add detector spans from
/// another source (e.g. the LLM pass) should merge then call [`resolve_overlaps`].
pub fn detect_raw(text: &str, enabled: &[String], custom: &[(String, Regex)]) -> Vec<Match> {
    let mut raw: Vec<Match> = Vec::new();
    for b in builtins() {
        if !enabled.iter().any(|e| e.eq_ignore_ascii_case(b.kind)) {
            continue;
        }
        for m in b.re.find_iter(text) {
            if b.kind == "IBAN" {
                // the longest prefix (whole space-separated groups) that passes the checksum, so
                // a word or number written right after an IBAN does not make it unrecognisable
                if let Some(end) = iban_valid_prefix(m.as_str()) {
                    let v = &m.as_str()[..end];
                    raw.push(Match { kind: b.kind.to_string(), start: m.start(), end: m.start() + end, value: v.to_string() });
                }
                continue;
            }
            if b.kind == "PHONE" && !(9..=15).contains(&m.as_str().chars().filter(|c| c.is_ascii_digit()).count()) {
                continue;
            }
            raw.push(Match { kind: b.kind.to_string(), start: m.start(), end: m.end(), value: m.as_str().to_string() });
        }
    }
    for (kind, re) in custom {
        for m in re.find_iter(text) {
            raw.push(Match { kind: kind.to_uppercase(), start: m.start(), end: m.end(), value: m.as_str().to_string() });
        }
    }
    raw
}

/// ISO 13616 IBAN checksum: letters and digits only, 15..=34 long, mod 97 == 1 after moving the
/// first four characters to the end and reading letters as 10..=35.
pub fn iban_checksum_ok(candidate: &str) -> bool {
    let s: Vec<char> = candidate.chars().filter(|c| !c.is_whitespace()).collect();
    if s.len() < 15 || s.len() > 34 || !s.iter().all(|c| c.is_ascii_alphanumeric()) {
        return false;
    }
    let mut rem: u32 = 0;
    for c in s[4..].iter().chain(s[..4].iter()) {
        let d = c.to_ascii_uppercase();
        let v = if d.is_ascii_digit() { d as u32 - '0' as u32 } else { d as u32 - 'A' as u32 + 10 };
        rem = if v >= 10 { (rem * 100 + v) % 97 } else { (rem * 10 + v) % 97 };
    }
    rem == 1
}

/// Byte length of the longest prefix of `m` that is a valid IBAN, cutting only at the spaces
/// between groups; None when no prefix is.
fn iban_valid_prefix(m: &str) -> Option<usize> {
    let mut end = m.len();
    loop {
        if iban_checksum_ok(&m[..end]) {
            return Some(end);
        }
        match m[..end].rfind(' ') {
            Some(i) if i > 4 => end = i,
            _ => return None,
        }
    }
}

/// Keep non-overlapping matches, preferring longer spans (so CREDIT_CARD wins over a PHONE sub-match).
pub fn resolve_overlaps(mut matches: Vec<Match>) -> Vec<Match> {
    // Longest first; ties broken by earlier start for determinism.
    matches.sort_by(|a, b| (b.end - b.start).cmp(&(a.end - a.start)).then(a.start.cmp(&b.start)));
    let mut kept: Vec<Match> = Vec::new();
    for m in matches {
        if kept.iter().any(|k| m.start < k.end && k.start < m.end) {
            continue; // overlaps an already-kept (longer) match
        }
        kept.push(m);
    }
    kept.sort_by_key(|m| m.start);
    kept
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> Vec<String> {
        BUILTIN_KINDS.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn detects_email_and_phone() {
        let t = "reach me at jane.doe@example.com or +1 415 555 0132 tomorrow";
        let m = detect(t, &all(), &[]);
        let kinds: Vec<&str> = m.iter().map(|x| x.kind.as_str()).collect();
        assert!(kinds.contains(&"EMAIL"), "{kinds:?}");
        assert!(kinds.contains(&"PHONE"), "{kinds:?}");
        assert_eq!(m.iter().find(|x| x.kind == "EMAIL").unwrap().value, "jane.doe@example.com");
    }

    #[test]
    fn detects_ssn_and_card_and_ip() {
        let t = "ssn 123-45-6789, card 4111 1111 1111 1111, host 10.0.0.42";
        let kinds: Vec<String> = detect(t, &all(), &[]).into_iter().map(|m| m.kind).collect();
        assert!(kinds.contains(&"SSN".to_string()), "{kinds:?}");
        assert!(kinds.contains(&"CREDIT_CARD".to_string()), "{kinds:?}");
        assert!(kinds.contains(&"IPV4".to_string()), "{kinds:?}");
    }

    #[test]
    fn card_not_double_reported_as_phone() {
        let t = "4111 1111 1111 1111";
        let m = detect(t, &all(), &[]);
        assert_eq!(m.len(), 1, "{m:?}");
        assert_eq!(m[0].kind, "CREDIT_CARD");
    }

    #[test]
    fn iban_in_printed_groups_is_detected() {
        let t = "Payments go to IBAN NL91 ABNA 0417 1643 00 in the name of Testbedrijf B.V.";
        let m = detect(t, &all(), &[]);
        let iban = m.iter().find(|x| x.kind == "IBAN").expect("IBAN found");
        assert_eq!(iban.value, "NL91 ABNA 0417 1643 00");
        assert_eq!(m.iter().filter(|x| x.kind == "PHONE").count(), 0, "{m:?}");
    }

    #[test]
    fn iban_run_together_and_german_are_detected() {
        for (t, want) in [
            ("pay NL91ABNA0417164300 now", "NL91ABNA0417164300"),
            ("Konto DE89 3704 0044 0532 0130 00.", "DE89 3704 0044 0532 0130 00"),
            ("GB29 NWBK 6016 1331 9268 19", "GB29 NWBK 6016 1331 9268 19"),
        ] {
            let m = detect(t, &all(), &[]);
            assert_eq!(m.iter().find(|x| x.kind == "IBAN").map(|x| x.value.as_str()), Some(want), "{t}: {m:?}");
        }
    }

    #[test]
    fn iban_shaped_code_with_a_bad_checksum_is_not_an_iban() {
        let m = detect("order AB12 CDEF GHIJ KLMN shipped", &all(), &[]);
        assert!(m.iter().all(|x| x.kind != "IBAN"), "{m:?}");
        assert!(!iban_checksum_ok("NL92ABNA0417164300"));
    }

    #[test]
    fn iban_followed_by_another_group_keeps_the_valid_part() {
        let t = "IBAN NL91 ABNA 0417 1643 00 REF1 2345";
        let m = detect(t, &all(), &[]);
        assert_eq!(m.iter().find(|x| x.kind == "IBAN").map(|x| x.value.as_str()), Some("NL91 ABNA 0417 1643 00"), "{m:?}");
    }

    #[test]
    fn disabled_kinds_are_skipped() {
        let t = "jane@example.com";
        assert!(detect(t, &["PHONE".to_string()], &[]).is_empty());
    }

    #[test]
    fn custom_pattern_matches() {
        let re = Regex::new(r"EMP-\d{6}").unwrap();
        let m = detect("employee EMP-004217 ok", &[], &[("emp_id".to_string(), re)]);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].kind, "EMP_ID");
        assert_eq!(m[0].value, "EMP-004217");
    }

    #[test]
    fn api_keys() {
        let kinds: Vec<String> = detect("token sk-abcdefghijklmnopqrstuvwx and AKIAIOSFODNN7EXAMPLE", &all(), &[])
            .into_iter().map(|m| m.kind).collect();
        assert_eq!(kinds.iter().filter(|k| *k == "API_KEY").count(), 2, "{kinds:?}");
    }

    #[test]
    fn phones_as_people_write_them() {
        for t in ["+31 6 4827 1935", "+31 6 48271935", "06 48271935", "+33 6 12 34 56 78", "06 12 34 56 78",
                  "+49 151 23456789", "0151 23456789", "+44 20 7946 0958", "+1 415 555 0132", "020 123 4567"] {
            let m = detect(&format!("call {t} today"), &all(), &[]);
            let p = m.iter().find(|x| x.kind == "PHONE").unwrap_or_else(|| panic!("{t}: {m:?}"));
            assert!(p.value.ends_with(&t[t.len() - 4..]) && p.value.len() + 1 >= t.len(), "{t}: {m:?}");
        }
    }

    #[test]
    fn dates_versions_and_short_codes_are_not_phones() {
        for t in ["on 05.12.2026 at 09:30", "version 0.17.6", "room 0 12 34", "invoice 2026-118", "ticket 01 02 2026"] {
            let m = detect(t, &all(), &[]);
            assert!(m.iter().all(|x| x.kind != "PHONE"), "{t}: {m:?}");
        }
    }

    #[test]
    fn api_keys_as_providers_issue_them() {
        for k in ["sk-proj-Q7vT3mXk9LpR2sWd8YhN4bFc6JzA1eGu", "sk-ant-api03-AbCdEf1234567890xyzQwErTy",
                  "sk_live_51HAbCdEf1234567890abcdefgh", "github_pat_11ABCDEFG0123456789_abcdefghijklmnopqrstuv",
                  "glpat-AbCdEf1234567890xyz1", "AIzaSyA1234567890abcdefghijklmnopqrstuv", "hf_AbCdEfGhIjKlMnOpQrStUvWxYz012345",
                  "ASIA4XK7Q2M9TJ5RWB3N", "gho_AbCdEf1234567890AbCdEf12",
                  "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk"] {
            let m = detect(&format!("key = {k}\n"), &all(), &[]);
            assert_eq!(m.iter().find(|x| x.kind == "API_KEY").map(|x| x.value.as_str()), Some(k), "{k}: {m:?}");
        }
        let pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----";
        let m = detect(&format!("here:\n{pem}\nthanks"), &all(), &[]);
        assert_eq!(m.iter().find(|x| x.kind == "API_KEY").map(|x| x.value.as_str()), Some(pem), "{m:?}");
        let m = detect("use scikit-learn and the sk-learn alias, pk-sorting too", &all(), &[]);
        assert!(m.iter().all(|x| x.kind != "API_KEY"), "{m:?}");
    }
}
