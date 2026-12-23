//! Optional second-pass PII detector backed by a local, self-hosted model (Ollama / any
//! OpenAI-compatible `/chat/completions`). It returns the *verbatim PII substrings* it finds; the gate
//! locates those substrings in the text and tokenizes them alongside the regex matches.
//!
//! Privacy + robustness: this calls a **local** endpoint only, and **fails open to regex-only** on any
//! error or timeout (logs a warning, never blocks the request).

use serde::Deserialize;
use std::time::Duration;

#[derive(Deserialize, serde::Serialize, Clone)]
pub struct LlmConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_base_url")]
    pub base_url: String,
    #[serde(default = "default_model")]
    pub model: String,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_base_url() -> String {
    "http://localhost:11434/v1".to_string()
}
fn default_model() -> String {
    "llama3.1".to_string()
}
fn default_timeout_ms() -> u64 {
    4000
}

pub struct LlmDetector {
    client: reqwest::Client,
    base_url: String,
    model: String,
}

/// The instruction the model detector runs with (named, by its hash, in receipts).
pub fn prompt() -> &'static str {
    SYSTEM
}

const SYSTEM: &str = "You are a PII detector. Given a user text, return ONLY a JSON array of the exact \
substrings that are personally identifiable or sensitive information (names, emails, phone numbers, \
addresses, government IDs, card numbers, secrets, etc.) copied verbatim from the text. No commentary. \
If none, return []. Example: [\"Jane Doe\",\"jane@acme.com\"]";

impl LlmDetector {
    pub fn from_config(cfg: &LlmConfig) -> Option<Self> {
        if !cfg.enabled {
            return None;
        }
        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(cfg.timeout_ms))
            .build()
            .ok()?;
        println!("🔎 PII LLM pass: enabled ({} @ {})", cfg.model, cfg.base_url);
        Some(LlmDetector {
            client,
            base_url: cfg.base_url.trim_end_matches('/').to_string(),
            model: cfg.model.clone(),
        })
    }

    /// Return verbatim PII substrings the model found. Fails open (empty vec) on any error.
    pub async fn detect_values(&self, text: &str) -> Vec<String> {
        match self.try_detect(text).await {
            Ok(v) => v,
            Err(e) => {
                eprintln!("⚠️  PII LLM pass failed, falling back to regex only: {e}");
                Vec::new()
            }
        }
    }

    async fn try_detect(&self, text: &str) -> Result<Vec<String>, String> {
        let body = serde_json::json!({
            "model": self.model,
            "stream": false,
            "temperature": 0,
            "messages": [
                { "role": "system", "content": SYSTEM },
                { "role": "user", "content": text },
            ],
        });
        let resp = self
            .client
            .post(format!("{}/chat/completions", self.base_url))
            .json(&body)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let v: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
        let content = v["choices"][0]["message"]["content"]
            .as_str()
            .ok_or("no content in LLM response")?;
        Ok(parse_values(content))
    }
}

/// Pull a JSON string array out of the model's reply, tolerating extra prose around it.
fn parse_values(content: &str) -> Vec<String> {
    let slice = match (content.find('['), content.rfind(']')) {
        (Some(a), Some(b)) if b > a => &content[a..=b],
        _ => return Vec::new(),
    };
    match serde_json::from_str::<Vec<String>>(slice) {
        Ok(vals) => vals.into_iter().filter(|s| !s.trim().is_empty()).collect(),
        Err(_) => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_clean_array() {
        assert_eq!(parse_values(r#"["Jane Doe","x@y.com"]"#), vec!["Jane Doe", "x@y.com"]);
    }

    #[test]
    fn parses_array_with_surrounding_prose() {
        assert_eq!(parse_values("Here you go:\n[\"a@b.com\"]\nDone"), vec!["a@b.com"]);
    }

    #[test]
    fn empty_on_garbage() {
        assert!(parse_values("no json here").is_empty());
        assert!(parse_values("[]").is_empty());
    }
}
