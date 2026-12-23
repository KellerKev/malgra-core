//! The policy decision Core makes on a model call, and the hash that names the policy.
//!
//! The gateway in front of Core picks the policy for a caller (profiles, tenant rules, the control
//! plane) and hands it to Core. Core applies the parts a receipt makes a claim about, and names the
//! policy by [`policy_hash`] in every receipt. A tenant who knows the policy they set computes the
//! same hash, so a swapped or weakened policy shows up in their own receipts.
//!
//! This module holds the pattern tier: a rule refuses a prompt that contains one of its examples.

use serde::{Deserialize, Serialize};
use serde_json::Value;

fn default_true() -> bool {
    true
}

fn default_severity() -> String {
    "medium".to_string()
}

/// One named policy rule.
#[derive(Deserialize, Serialize, Clone, Debug)]
pub struct PolicyRule {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_severity")]
    pub severity: String,
    #[serde(default)]
    pub description: String,
    /// Phrases that refuse a prompt that contains them (case-insensitive).
    #[serde(default)]
    pub examples: Vec<String>,
}

/// The text the rules read: the last user and system turns (at most three parts), oldest first.
pub fn extract_user_prompt(messages: &[Value]) -> String {
    let mut parts = vec![];
    for msg in messages.iter().rev() {
        let role = msg.get("role").and_then(|r| r.as_str()).unwrap_or("");
        if role == "user" || role == "system" {
            match msg.get("content") {
                Some(Value::String(s)) => parts.push(s.clone()),
                Some(Value::Array(blocks)) => {
                    for block in blocks {
                        if let Some(text) = block.get("text").and_then(|t| t.as_str()) {
                            parts.push(text.to_string());
                        }
                    }
                }
                _ => {}
            }
        }
        if parts.len() >= 3 {
            break;
        }
    }
    parts.reverse();
    parts.join("\n")
}

/// The first enabled rule one of whose examples `prompt` contains: `(rule name, reason, severity)`.
pub fn check_patterns(prompt: &str, rules: &[(String, PolicyRule)]) -> Option<(String, String, String)> {
    let prompt_lower = prompt.to_lowercase();
    for (name, rule) in rules {
        if !rule.enabled {
            continue;
        }
        for example in &rule.examples {
            if prompt_lower.contains(&example.to_lowercase()) {
                return Some((name.clone(), format!("Prompt matches known pattern: {}", example), rule.severity.clone()));
            }
        }
    }
    None
}

/// `canonical_sha256` (OAA specs/00) of a policy document: hex SHA-256 of its canonical JSON.
pub fn policy_hash(doc: &Value) -> String {
    crate::attest::hash_body(&crate::attest::canonical(doc))
}
