//! The owner's override: recorded at a terminal, limited to one rule, expiring, logged.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

use crate::hub::grant::{Doc, GATE, GATE_MAX_SECS, NEVER_GRANTABLE};
use crate::hub::signers::{Loaded, Proof, Trust, When};
use crate::hub::{HubError, HubResult, now_ms};

pub const MAX_SECS: i64 = 24 * 3600;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Grant {
    pub rule: String,
    /// Milliseconds since the epoch; 0 revokes.
    pub until: i64,
    pub reason: String,
    /// When set, only actions whose text contains it are covered.
    #[serde(default)]
    pub matching: Option<String>,
    pub at: i64,
}

pub fn file(state: &Path) -> PathBuf {
    state.join("overrides.jsonl")
}

/// An override that covers the action. A signed grant is verified again every time. A record
/// typed at a terminal counts only while this host does not require signed grants.
pub fn covering(trust: &Trust, state: &Path, rule: &str, subject: &str, now: i64) -> Option<Grant> {
    let typed = (!required(trust, state, now))
        .then(|| typed_covering(state, rule, subject, now))
        .flatten();
    typed.or_else(|| signed_covering(trust, state, rule, subject, now))
}

fn records(state: &Path, rule: &str) -> Vec<Grant> {
    let text = std::fs::read_to_string(file(state)).unwrap_or_default();
    text.lines()
        .filter_map(|l| serde_json::from_str::<Grant>(l).ok())
        .filter(|g| g.rule == rule)
        .collect()
}

/// The latest record of each rule decides; an unreadable file grants nothing.
fn typed_covering(state: &Path, rule: &str, subject: &str, now: i64) -> Option<Grant> {
    let latest = records(state, rule).pop()?;
    let in_time = latest.until > now && latest.until - latest.at <= MAX_SECS * 1000;
    let covers = latest
        .matching
        .as_deref()
        .is_none_or(|m| subject.contains(m));
    (in_time && covers).then_some(latest)
}

/// Whether this host needs signed grants. As in the ledger: the signer file decides, and once it
/// did, a file that goes missing or unusable does not bring the typed override back.
pub fn required(trust: &Trust, state: &Path, now: i64) -> bool {
    let latch = state.join("grants-required");
    match trust.load() {
        Loaded::Found(s) if s.enforce && s.any_active(now) => {
            if !latch.exists()
                && let Err(e) = std::fs::create_dir_all(state)
                    .and_then(|()| std::fs::write(&latch, "signed grants are required\n"))
            {
                eprintln!("stenio gate: cannot record that grants are required: {e}");
            }
            true
        }
        Loaded::Found(s) if !s.enforce => {
            if latch.exists()
                && let Err(e) = std::fs::remove_file(&latch)
            {
                eprintln!("stenio gate: cannot clear the grant requirement: {e}");
                return true;
            }
            false
        }
        Loaded::Bad(why) => {
            eprintln!("stenio gate: unusable signer file, nothing in it is believed: {why}");
            latch.exists()
        }
        _ => latch.exists(),
    }
}

/// A signed gate override as stored on the host: the signed bytes and the signature.
#[derive(Debug, Serialize, Deserialize)]
struct Signed {
    doc: String,
    proof: Proof,
}

fn signed_file(state: &Path) -> PathBuf {
    state.join("signed-overrides.jsonl")
}

/// The document, when its signature, host, rule and time all hold now.
fn verify(trust: &Trust, signed: &Signed, now: i64) -> Result<Doc, String> {
    let Loaded::Found(signers) = trust.load() else {
        return Err("this host has no usable owner signer file".to_string());
    };
    signers.verify(signed.doc.as_bytes(), &signed.proof, When::Now(now))?;
    let doc = Doc::parse(&signed.doc)?;
    if doc.act != GATE {
        return Err(format!(
            "it is a grant for {}, not a gate override",
            doc.act
        ));
    }
    if doc.text("host") != super::audit::host_name() {
        return Err(format!("it was signed for host {}", doc.text("host")));
    }
    if NEVER_GRANTABLE.contains(&doc.text("rule")) || doc.text("match").chars().count() < 4 {
        return Err("no grant covers that".to_string());
    }
    if doc.until(GATE_MAX_SECS)? <= now {
        return Err("it is over".to_string());
    }
    Ok(doc)
}

fn signed_covering(
    trust: &Trust,
    state: &Path,
    rule: &str,
    subject: &str,
    now: i64,
) -> Option<Grant> {
    let text = std::fs::read_to_string(signed_file(state)).ok()?;
    let revoked = records(state, rule);
    text.lines()
        .rev()
        .filter_map(|l| serde_json::from_str::<Signed>(l).ok())
        .filter_map(|s| verify(trust, &s, now).ok())
        .find_map(|doc| {
            let at = Doc::instant(&doc.created).ok()?;
            // A revocation (`--for 0`) made after the request ends it.
            let withdrawn = revoked.iter().any(|g| g.until == 0 && g.at >= at);
            let covers = doc.text("rule") == rule && subject.contains(doc.text("match"));
            (covers && !withdrawn).then(|| Grant {
                rule: rule.to_string(),
                until: doc.until(GATE_MAX_SECS).unwrap_or_default(),
                reason: format!("signed grant {}: {}", doc.id, doc.reason),
                matching: Some(doc.text("match").to_string()),
                at,
            })
        })
}

/// A signed override that was verified and is ready to be stored.
#[derive(Debug)]
pub struct Prepared {
    state: PathBuf,
    line: String,
    summary: String,
}

pub fn prepare(trust: &Trust, state: &Path, bundle: &Value) -> HubResult<Prepared> {
    let refused = |why: String| {
        HubError::refused(
            "bad_signature",
            why,
            "install it on the host it names, with that host's signer file",
        )
    };
    let signed: Signed =
        serde_json::from_value(json!({"doc": bundle["doc"], "proof": bundle["proof"]}))
            .map_err(|e| refused(e.to_string()))?;
    let doc = verify(trust, &signed, now_ms()).map_err(refused)?;
    Ok(Prepared {
        state: state.to_path_buf(),
        line: serde_json::to_string(&signed).map_err(|e| refused(e.to_string()))?,
        summary: doc.summary(),
    })
}

impl Prepared {
    pub fn write(&self) -> HubResult<Value> {
        std::fs::create_dir_all(&self.state)
            .and_then(|()| {
                std::fs::OpenOptions::new()
                    .append(true)
                    .create(true)
                    .open(signed_file(&self.state))
            })
            .and_then(|mut f| writeln!(f, "{}", self.line))
            .map_err(|e| HubError::Store(format!("cannot store the override: {e}")))?;
        Ok(json!({"ok": true, "installed": self.summary}))
    }
}

pub fn store(state: &Path, grant: &Grant) -> std::io::Result<()> {
    std::fs::create_dir_all(state)?;
    let line = serde_json::to_string(grant).map_err(std::io::Error::other)?;
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(file(state))?;
    writeln!(file, "{line}")
}

/// Only a person at a terminal passes: no pipe, no harness session, and the rule typed back.
pub fn confirm_owner(rule: &str, session_vars: &[String]) -> Result<(), String> {
    if let Some(var) = session_vars.iter().find(|v| std::env::var_os(v).is_some()) {
        return Err(format!(
            "an override is the owner's decision; this shell belongs to an agent session ({var})"
        ));
    }
    if !(std::io::stdin().is_terminal() && std::io::stdout().is_terminal()) {
        return Err(
            "an override is the owner's decision and needs an interactive terminal".to_string(),
        );
    }
    print!("Type {rule} to confirm: ");
    std::io::stdout().flush().map_err(|e| e.to_string())?;
    let mut typed = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut typed)
        .map_err(|e| e.to_string())?;
    if typed.trim() == rule {
        Ok(())
    } else {
        Err("not confirmed; nothing recorded".to_string())
    }
}
