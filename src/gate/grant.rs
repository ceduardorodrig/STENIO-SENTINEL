//! The owner's override: recorded at a terminal, limited to one rule, expiring, logged.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

use crate::hub::grant::{self, BATCH, Doc, GATE, GATE_MAX_SECS, GATE_SESSION, NEVER_GRANTABLE};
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

/// Files no grant may ever cover: the signer file, the engine binary, the gate engine and the
/// grant, signer, owner, merge, hook and guard modules. Matched on path components, so a copied
/// checkout of the engine is protected too.
pub fn is_trust_anchor(path: &Path) -> bool {
    let names: Vec<String> = path
        .components()
        .filter_map(|c| c.as_os_str().to_str())
        .map(str::to_ascii_lowercase)
        .collect();
    let Some(last) = names.last() else {
        return false;
    };
    if last == "owner-signers.toml" {
        return true;
    }
    if last == "stenio"
        && names.len() >= 2
        && ["bin", "sbin"].contains(&names[names.len() - 2].as_str())
    {
        return true;
    }
    if names.windows(2).any(|w| w[0] == "src" && w[1] == "gate") {
        return true;
    }
    if names.windows(2).any(|w| w[0] == "src" && w[1] == "hub")
        && [
            "grant.rs",
            "signers.rs",
            "owner.rs",
            "merge.rs",
            "hooks.rs",
            "guard.rs",
        ]
        .contains(&last.as_str())
    {
        return true;
    }
    false
}

/// An override that covers the action. A signed grant is verified again every time. A record
/// typed at a terminal counts only while this host does not require signed grants.
#[cfg(test)]
pub fn covering(trust: &Trust, state: &Path, rule: &str, subject: &str, now: i64) -> Option<Grant> {
    covering_session(trust, state, rule, subject, None, now)
}

/// The same, for an action of one harness session: only a `gate.session` grant signed for that
/// session covers it.
pub fn covering_session(
    trust: &Trust,
    state: &Path,
    rule: &str,
    subject: &str,
    session: Option<&str>,
    now: i64,
) -> Option<Grant> {
    let typed = (!required(trust, state, now))
        .then(|| typed_covering(state, rule, subject, now))
        .flatten();
    typed.or_else(|| signed_covering(trust, state, rule, subject, session, now))
}

fn records(state: &Path, rule: &str) -> Vec<Grant> {
    let text = std::fs::read_to_string(file(state)).unwrap_or_default();
    text.lines()
        .filter_map(|l| serde_json::from_str::<Grant>(l).ok())
        .filter(|g| g.rule == rule)
        .collect()
}

/// Scans in reverse: stops at any revocation (`until == 0`) or unscoped record (`matching.is_none()`),
/// so multiple scoped overrides don't clobber each other.
fn typed_covering(state: &Path, rule: &str, subject: &str, now: i64) -> Option<Grant> {
    for g in records(state, rule).into_iter().rev() {
        if g.until == 0 {
            return None;
        }
        let in_time = g.until > now && g.until - g.at <= MAX_SECS * 1000;
        let covers = g.matching.as_deref().is_none_or(|m| subject.contains(m));
        if in_time && covers {
            return Some(g);
        }
        if g.matching.is_none() {
            return None;
        }
    }
    None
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    batch_doc: Option<String>,
}

fn signed_file(state: &Path) -> PathBuf {
    state.join("signed-overrides.jsonl")
}

/// The document, when its signature, host, rule and time all hold now.
fn verify(trust: &Trust, signed: &Signed, now: i64) -> Result<Doc, String> {
    let Loaded::Found(signers) = trust.load() else {
        return Err("this host has no usable owner signer file".to_string());
    };
    let doc = Doc::parse(&signed.doc)?;
    match &signed.batch_doc {
        Some(batch_bytes) => {
            signers.verify(batch_bytes.as_bytes(), &signed.proof, When::Now(now))?;
            let batch_doc = Doc::parse(batch_bytes)?;
            let item_sha = grant::digest(&signed.doc);
            let covered = batch_doc.act == BATCH
                && doc.batch.as_deref() == Some(batch_doc.id.as_str())
                && batch_doc
                    .batch_items()
                    .iter()
                    .any(|e| e.id == doc.id && e.doc_sha256 == item_sha);
            if !covered {
                return Err(format!(
                    "grant {} is not covered by signed batch {}",
                    doc.id, batch_doc.id
                ));
            }
        }
        None => {
            signers.verify(signed.doc.as_bytes(), &signed.proof, When::Now(now))?;
        }
    }
    if doc.act != GATE && doc.act != GATE_SESSION {
        return Err(format!(
            "it is a grant for {}, not a gate override",
            doc.act
        ));
    }
    if doc.text("host") != super::audit::host_name() {
        return Err(format!("it was signed for host {}", doc.text("host")));
    }
    if doc.text("rule").is_empty() || !super::is_rule(doc.text("rule")) {
        return Err(format!("{} is not a gate rule", doc.text("rule")));
    }
    if NEVER_GRANTABLE.contains(&doc.text("rule")) || doc.text("match").chars().count() < 4 {
        return Err("no grant covers that".to_string());
    }
    if doc.act == GATE_SESSION && doc.text("session").trim().is_empty() {
        return Err("a session grant names no session".to_string());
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
    session: Option<&str>,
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
            let in_session = match doc.act.as_str() {
                GATE => true,
                GATE_SESSION => session == Some(doc.text("session")),
                _ => false,
            };
            let covers =
                in_session && doc.text("rule") == rule && subject.contains(doc.text("match"));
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
    let signed: Signed = serde_json::from_value(json!({
        "doc": bundle["doc"],
        "proof": bundle["proof"],
        "batch_doc": bundle.get("batch_doc").cloned().unwrap_or(Value::Null),
    }))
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

/// How often the gate asks the ledger for approved grants. A denial is rare; the wait keeps a
/// hook that runs on every tool call from becoming a ledger poll.
const SYNC_EVERY_MS: i64 = 15_000;

#[cfg(test)]
thread_local! {
    /// Bundles a test hands to the sync path instead of a ledger.
    static TEST_SOURCE: std::cell::RefCell<Option<Vec<Value>>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn test_source(items: Vec<Value>) {
    TEST_SOURCE.with(|cell| *cell.borrow_mut() = Some(items));
}

fn install(items: &[Value], trust: &Trust, state: &Path, consume: bool) -> usize {
    let mut installed = 0;
    for item in items {
        let id = item["id"].as_str().unwrap_or_default();
        let bundle = json!({"doc": item["doc"], "proof": item["proof"]});
        let Ok(prepared) = prepare(trust, state, &bundle) else {
            continue;
        };
        if consume && crate::hub::grant::declared("grant_consume", json!({"id": id})).is_err() {
            continue;
        }
        if prepared.write().is_ok() {
            installed += 1;
        }
    }
    installed
}

/// Installs the approved `gate.override` and `gate.session` grants the ledger holds for this
/// host (and this session) before the gate refuses a rule. Called from `decide`. Quiet on
/// failure: a gate that cannot reach the ledger still refuses exactly as before.
pub fn sync_approved(trust: &Trust, state: &Path, session: Option<&str>, now: i64) -> usize {
    if !required(trust, state, now) {
        return 0;
    }
    #[cfg(test)]
    if let Some(items) = TEST_SOURCE.with(|cell| cell.borrow_mut().take()) {
        return install(&items, trust, state, false);
    }
    let stamp = state.join("sync-at");
    if let Ok(text) = std::fs::read_to_string(&stamp)
        && let Ok(at) = text.trim().parse::<i64>()
        && now - at < SYNC_EVERY_MS
    {
        return 0;
    }
    if let Err(e) =
        std::fs::create_dir_all(state).and_then(|()| std::fs::write(&stamp, now.to_string()))
    {
        eprintln!("stenio gate: cannot record the grant sync time: {e}");
    }
    let reply = match crate::hub::grant::declared(
        "grant_gate_sync",
        json!({"host": super::audit::host_name(), "session": session}),
    ) {
        Ok(reply) => reply,
        Err(_) => return 0,
    };
    let items = reply["items"].as_array().cloned().unwrap_or_default();
    install(&items, trust, state, true)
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
