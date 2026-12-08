//! `stenio gate authorize`: the owner's own words in the audit stream, so a later reader can
//! tell why a command ran. It records; it lifts nothing (owner decision, 2026-12-06).

use serde_json::{Map, json};

use super::{audit, audit_dir, policy, seconds, worker_label};

/// A reason shorter than this cannot be checked against a transcript.
const MIN_REASON_CHARS: usize = 12;

pub struct Words {
    pub reason: String,
    pub duration: String,
    pub rules: Option<String>,
    pub dry_run: bool,
}

/// Validates and appends one `authorized` entry. Nothing in the gate reads it back as a
/// permission: under `mode = "audit"` everything but the trust floor already runs, and an
/// `enforce` host keeps refusing. The entry is context, and a minted one the owner never wrote
/// is a finding against the agent, visible in one query.
pub fn record(words: Words) -> Result<i32, String> {
    let policy = policy::Policy::embedded()?;
    let reason = words.reason.trim().to_string();
    let long_enough = reason.chars().count() >= MIN_REASON_CHARS;
    let more_than_one = reason
        .split_whitespace()
        .filter(|w| w.chars().any(char::is_alphanumeric))
        .count()
        >= 2;
    if !(long_enough && more_than_one) {
        return Err(format!(
            "--reason is the owner's own words: at least {MIN_REASON_CHARS} characters and more \
             than one word, so the record can be checked against the transcript"
        ));
    }
    let secs = seconds(&words.duration)?;
    if secs <= 0 || secs > super::grant::MAX_SECS {
        return Err(format!(
            "--for {}: the words cover between 1s and 24h",
            words.duration
        ));
    }
    let mut rules: Vec<String> = Vec::new();
    for item in words.rules.as_deref().unwrap_or_default().split(',') {
        let id = item.trim();
        if id.is_empty() {
            continue;
        }
        if !policy.rules.iter().any(|r| r.id == id) {
            return Err(format!("{id} is not a rule; see stenio gate policy"));
        }
        rules.push(id.to_string());
    }
    let now = crate::hub::now_ms();
    let until = now + secs * 1000;
    let host = policy::host();
    let home = std::env::var("HOME").unwrap_or_default();
    let dir = audit_dir(&host, &home);
    let cwd = std::env::current_dir().unwrap_or_default();
    let mut entry = Map::new();
    entry.insert("ts".into(), json!(chrono::Utc::now().to_rfc3339()));
    entry.insert("verdict".into(), json!("grant"));
    entry.insert("decision".into(), json!("authorized"));
    entry.insert("source".into(), json!("owner-message"));
    entry.insert("mode".into(), json!(policy.mode.as_str()));
    entry.insert("reason".into(), json!(reason));
    entry.insert("rules".into(), json!(rules));
    entry.insert("until".into(), json!(until));
    entry.insert("duration".into(), json!(words.duration));
    entry.insert("worker".into(), json!(worker_label(None)));
    entry.insert("cwd".into(), json!(cwd.display().to_string()));
    if words.dry_run {
        println!(
            "would record in {}: {}",
            dir.display(),
            serde_json::Value::Object(entry)
        );
        return Ok(0);
    }
    audit::append(&dir, entry).map_err(|e| format!("{}: {e}", dir.display()))?;
    let until_text =
        chrono::DateTime::from_timestamp_millis(until).map_or_else(String::new, |t| t.to_rfc3339());
    println!(
        "recorded the owner's words in {} until {until_text}: {} (nothing is lifted by this \
         record; it is the context a later reader checks)",
        dir.display(),
        if rules.is_empty() {
            "no particular rule".to_string()
        } else {
            rules.join(", ")
        }
    );
    Ok(0)
}
