//! What waits for the owner: recorded approvals of pull requests the engine refuses to merge on
//! its own, questions that carry a deadline and a safe default, and the end of stale questions.
//!
//! None of these is a self-taken claim. An approval is the owner's, at a terminal, pinned to one
//! head commit and limited in time. A default or a retirement by an agent never releases a merge
//! the question was holding.

use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{BufRead, IsTerminal, Write};

use super::merge::Forge;
use super::store::{self, NewEvent, Store, append};
use super::{HubError, HubResult, config::Config, grant, iso, ledger, now_ms};

pub const APPROVAL: &str = "merge_approval";
/// The longest an approval may last.
pub const APPROVAL_MAX_SECS: u64 = 7 * 24 * 3600;
/// A question of a silent worker without claims may be retired after this long.
const STALE_MS: i64 = 24 * 3600 * 1000;
/// The question states that still hold the pull request or row they name. `dismissed` is the
/// owner's end of a question and holds nothing.
pub const HOLDING: &str = "('waiting', 'defaulted', 'retired')";

const TERMS: &str = "CREATE TABLE IF NOT EXISTS question_terms(
  question INTEGER PRIMARY KEY, deadline INTEGER NOT NULL, fallback TEXT NOT NULL)";

const EXPIRIES: &str = "CREATE TABLE IF NOT EXISTS question_expiries(
  question INTEGER PRIMARY KEY, approve_before INTEGER, grant_id TEXT)";

fn has_table(conn: &Connection, name: &str) -> HubResult<bool> {
    Ok(conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
        [name],
        |r| r.get::<_, i64>(0),
    )? > 0)
}

/// Stores the deadline of a new question and what is assumed when it passes.
pub fn set_terms(conn: &Connection, id: i64, deadline: i64, fallback: &str) -> HubResult<()> {
    conn.execute_batch(TERMS)?;
    conn.execute(
        "INSERT INTO question_terms(question, deadline, fallback) VALUES(?1, ?2, ?3)",
        params![id, deadline, fallback],
    )?;
    Ok(())
}

/// Stores the approval expiry and/or linked grant id carried by a question (GB-735).
pub fn set_expiry(
    conn: &Connection,
    id: i64,
    approve_before: Option<i64>,
    grant_id: Option<&str>,
) -> HubResult<()> {
    conn.execute_batch(EXPIRIES)?;
    conn.execute(
        "INSERT INTO question_expiries(question, approve_before, grant_id) VALUES(?1, ?2, ?3)",
        params![id, approve_before, grant_id],
    )?;
    Ok(())
}

/// Loads recorded question expiries (`approve_before`, `grant_id`) and deadlines in bulk.
#[allow(clippy::type_complexity)]
pub fn load_question_meta(
    conn: &Connection,
) -> HubResult<(
    BTreeMap<i64, (Option<i64>, Option<String>)>,
    BTreeMap<i64, i64>,
)> {
    let mut expiries = BTreeMap::new();
    if has_table(conn, "question_expiries")? {
        let mut stmt =
            conn.prepare("SELECT question, approve_before, grant_id FROM question_expiries")?;
        for row in stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Option<i64>>(1)?,
                r.get::<_, Option<String>>(2)?,
            ))
        })? {
            let (q, ab, gid) = row?;
            expiries.insert(q, (ab, gid));
        }
    }
    let mut deadlines = BTreeMap::new();
    if has_table(conn, "question_terms")? {
        let mut stmt = conn.prepare("SELECT question, deadline FROM question_terms")?;
        for row in stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))? {
            let (q, dl) = row?;
            deadlines.insert(q, dl);
        }
    }
    Ok((expiries, deadlines))
}

/// Extracts a grant id from an `/approve/<id>` link or a `grant <32-hex>` mention in a
/// question's text (GB-735).
pub fn extract_grant_id(text: &str) -> Option<String> {
    let marker = "/approve/";
    for (pos, _) in text.match_indices(marker) {
        let rest = &text[pos + marker.len()..];
        let id: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        if !id.is_empty() {
            return Some(id);
        }
    }
    let lower = text.to_ascii_lowercase();
    for (pos, _) in lower.match_indices("grant ") {
        let rest = &text[pos + "grant ".len()..];
        let token: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric())
            .collect();
        if token.len() == 32 && token.chars().all(|c| c.is_ascii_hexdigit()) {
            return Some(token.to_ascii_lowercase());
        }
    }
    None
}

/// Whether a waiting question's approval window, linked grant, or deadline has expired (GB-735).
pub fn question_is_stale(
    state: &str,
    approve_before: Option<i64>,
    grant_state: Option<&str>,
    deadline: Option<i64>,
    now: i64,
) -> bool {
    if state != "waiting" {
        return false;
    }
    grant_state == Some("expired")
        || approve_before.is_some_and(|ts| ts <= now)
        || deadline.is_some_and(|ts| ts <= now)
}

/// Gives every waiting question whose deadline passed its declared default. The state says
/// `defaulted`, never `answered`: nobody decided anything.
pub fn apply_defaults(conn: &Connection, now: i64) -> HubResult<usize> {
    if !has_table(conn, "question_terms")? {
        return Ok(0);
    }
    let mut stmt = conn.prepare(
        "SELECT q.id, IFNULL(q.row, ''), q.run, t.fallback FROM questions q \
         JOIN question_terms t ON t.question = q.id \
         WHERE q.state = 'waiting' AND t.deadline <= ?1 ORDER BY q.id",
    )?;
    let due = stmt
        .query_map([now], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    for (id, row, run, fallback) in &due {
        conn.execute(
            "UPDATE questions SET state = 'defaulted', answer = ?1, answered_via = 'deadline', \
             answered = ?2 WHERE id = ?3",
            params![fallback, now, id],
        )?;
        let name = if row.is_empty() {
            String::new()
        } else {
            format!("row:{row}")
        };
        append(
            conn,
            NewEvent {
                worker: "",
                run: run.as_deref(),
                kind: "answer",
                resource: &name,
                payload: json!({"id": id, "answer": fallback, "via": "deadline"}),
            },
        )?;
    }
    Ok(due.len())
}

/// Ends a question without an answer. `worker` is the agent doing it: it may withdraw its own, or
/// retire one older than a day whose asker holds no claim and has been silent as long. Without a
/// worker it is the owner's dismissal, which also releases what the question was holding.
pub fn end_question(
    store: &mut Store,
    id: i64,
    worker: Option<&str>,
    reason: &str,
) -> HubResult<Value> {
    if reason.trim().is_empty() {
        return Err(HubError::Usage("--reason must not be empty".to_string()));
    }
    if worker.is_none() {
        grant::unsigned_allowed(store, "question.dismiss")?;
    }
    ledger::sweep_now(store)?;
    store.write(|tx| end_question_tx(tx, id, worker, reason, None))
}

/// The same end of a question, inside a transaction. A signed grant calls it with its own id so
/// the record names what the owner approved.
pub(super) fn end_question_tx(
    tx: &Connection,
    id: i64,
    worker: Option<&str>,
    reason: &str,
    signed: Option<&str>,
) -> HubResult<Value> {
    if reason.trim().is_empty() {
        return Err(HubError::Usage("--reason must not be empty".to_string()));
    }
    let now = now_ms();
    let found: Option<(String, String, i64, String)> = tx
        .query_row(
            "SELECT state, worker, asked, IFNULL(row, '') FROM questions WHERE id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((state, asker, asked, row)) = found else {
        return Err(HubError::refused(
            "unknown_question",
            format!("question {id} does not exist"),
            "stenio hub questions",
        ));
    };
    let open: &[&str] = match worker {
        Some(_) => &["waiting"],
        None => &["waiting", "defaulted", "retired"],
    };
    if !open.contains(&state.as_str()) {
        return Err(HubError::refused(
            "answered",
            format!("question {id} is already {state}"),
            "stenio hub questions",
        ));
    }
    if let Some(who) = worker {
        ledger::worker(tx, who)?;
        if who != asker {
            let beat: Option<i64> = tx
                .query_row(
                    "SELECT last_beat FROM workers WHERE id = ?1",
                    [&asker],
                    |r| r.get(0),
                )
                .optional()?;
            let holds = ledger::claims(tx, "WHERE released IS NULL AND holder = ?1", [&asker])?
                .iter()
                .any(|c| c.live(now));
            if holds || now - asked < STALE_MS || beat.is_some_and(|b| now - b < STALE_MS) {
                return Err(HubError::refused(
                    "not_stale",
                    format!(
                        "question {id} belongs to {asker} and is not stale (older than 24h, \
                         asker silent as long and without a claim)"
                    ),
                    "leave it; the owner ends it with: stenio hub dismiss --id <n> --reason <why>",
                ));
            }
        }
    }
    let state = if worker.is_some() {
        "retired"
    } else {
        "dismissed"
    };
    tx.execute(
        "UPDATE questions SET state = ?1, answered = ?2 WHERE id = ?3",
        params![state, now, id],
    )?;
    let name = if row.is_empty() {
        String::new()
    } else {
        format!("row:{row}")
    };
    let mut payload = json!({"id": id, "reason": reason, "asker": asker});
    if let Some(grant) = signed {
        payload["grant"] = json!(grant);
    }
    append(
        tx,
        NewEvent {
            worker: worker.unwrap_or("owner"),
            run: None,
            kind: &format!("question_{state}"),
            resource: &name,
            payload,
        },
    )?;
    Ok(json!({"ok": true, "question": id, "state": state,
        "holds_merges": worker.is_some()}))
}

/// The live approvals of one repository: pull request, head and event number, newest first.
pub fn approvals(conn: &Connection, repo: &str, now: i64) -> HubResult<Vec<Value>> {
    Ok(store::events(conn)?
        .into_iter()
        .rev()
        .filter(|e| e.kind == APPROVAL)
        .filter_map(|e| {
            let said: Value = serde_json::from_str(&e.payload).unwrap_or(Value::Null);
            let live = said["until_ms"].as_i64().is_some_and(|u| u > now)
                && said["repo"]
                    .as_str()
                    .is_some_and(|r| r.eq_ignore_ascii_case(repo));
            live.then(|| {
                let mut item = json!({"seq": e.seq, "pr": said["pr"], "head": said["head"],
                    "until": said["until"]});
                if let Some(tree) = said["tree"].as_str() {
                    item["tree"] = json!(tree);
                }
                if let Some(batch) = said["batch"].as_str() {
                    item["batch"] = json!(batch);
                }
                item
            })
        })
        .collect())
}

/// One pull request of a batch: `owner/name#12`, or `owner/name#12@<40 hex head>`.
#[derive(Debug, Clone, PartialEq)]
pub struct Pin {
    pub repo: String,
    pub pr: u64,
    pub head: Option<String>,
}

impl std::fmt::Display for Pin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}#{}", self.repo, self.pr)?;
        match &self.head {
            Some(head) => write!(f, "@{head}"),
            None => Ok(()),
        }
    }
}

pub fn pin(text: &str) -> HubResult<Pin> {
    let bad = || {
        HubError::Usage(format!(
            "--pr {text}: write owner/name#number, or owner/name#number@<full head commit>"
        ))
    };
    let (repo, rest) = text.trim().split_once('#').ok_or_else(bad)?;
    let (number, head) = match rest.split_once('@') {
        Some((number, head)) => (number, Some(head.to_ascii_lowercase())),
        None => (rest, None),
    };
    let plain = repo.matches('/').count() == 1
        && !repo.contains("..")
        && repo
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./".contains(c));
    let pr: u64 = number.parse().map_err(|_| bad())?;
    let full = head
        .as_deref()
        .is_none_or(|h| h.len() == 40 && h.chars().all(|c| c.is_ascii_hexdigit()));
    if !plain || pr == 0 || !full {
        return Err(bad());
    }
    Ok(Pin {
        repo: repo.to_string(),
        pr,
        head,
    })
}

fn unreadable(what: String) -> HubError {
    HubError::refused(
        "unreadable",
        what,
        "give the head: --pr owner/name#number@<full head commit>",
    )
}

/// The pin with its head, and what the owner is shown about it. A pinned head needs no forge (the
/// ledger machine may have none), but a forge that answers with another head refuses.
fn shown(forge: &dyn Forge, mut item: Pin) -> HubResult<(Pin, String)> {
    let path = format!("repos/{}/pulls/{}", item.repo, item.pr);
    let body = match forge.get(&path) {
        Ok(Some(body)) => body,
        other => {
            let why = other.err().unwrap_or_else(|| "not found".to_string());
            return match item.head {
                Some(_) => {
                    let text = format!("{item}\n  title and files NOT READ here: {why}\n");
                    Ok((item, text))
                }
                None => Err(unreadable(format!("{item}: {why}"))),
            };
        }
    };
    let head = body["head"]["sha"].as_str().unwrap_or_default().to_string();
    if body["state"] != "open" || head.is_empty() {
        return Err(unreadable(format!("{item} is not an open pull request")));
    }
    if item.head.as_ref().is_some_and(|h| *h != head) {
        return Err(HubError::refused(
            "head_moved",
            format!("{item}: the head is now {head}"),
            "read the new commits, then approve that head",
        ));
    }
    let files = forge
        .get(&format!("{path}/files?per_page=100"))
        .map_err(unreadable)?
        .and_then(|v| {
            v.as_array().map(|l| {
                l.iter()
                    .filter_map(|f| f["filename"].as_str())
                    .collect::<Vec<_>>()
                    .join("\n    ")
            })
        })
        .ok_or_else(|| unreadable(format!("{item}: changed files")))?;
    let title: String = body["title"]
        .as_str()
        .unwrap_or_default()
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    item.head = Some(head);
    let text = format!(
        "{item} \"{title}\"\n  {} file(s), +{} -{}:\n    {files}\n",
        body["changed_files"], body["additions"], body["deletions"]
    );
    Ok((item, text))
}

/// Records one approval per pinned head, inside the caller's transaction. Reached only from the
/// owner's terminal command and from a grant the owner signed.
pub(super) fn record_approvals(
    tx: &Connection,
    pins: &[Pin],
    until: i64,
    via: &str,
    signed: Option<&str>,
) -> HubResult<Vec<Value>> {
    record_approvals_pinned(tx, pins, until, via, signed, None, None)
}

/// Records approvals with optional batch id and pinned git tree hash (GB-712/717).
pub(super) fn record_approvals_pinned(
    tx: &Connection,
    pins: &[Pin],
    until: i64,
    via: &str,
    signed: Option<&str>,
    batch: Option<&str>,
    tree: Option<&str>,
) -> HubResult<Vec<Value>> {
    let mut done = Vec::new();
    for item in pins {
        let Some(head) = &item.head else {
            return Err(HubError::Usage(format!("{item}: no head pinned")));
        };
        let resource = format!("repo:{}", item.repo.to_ascii_lowercase());
        let mut payload = json!({"repo": item.repo, "pr": item.pr, "head": head,
            "until": iso(until), "until_ms": until, "via": via, "grant": signed});
        if let Some(batch_id) = batch {
            payload["batch"] = json!(batch_id);
        }
        if let Some(tree_sha) = tree {
            payload["tree"] = json!(tree_sha);
        }
        let seq = append(
            tx,
            NewEvent {
                worker: "owner",
                run: None,
                kind: APPROVAL,
                resource: &resource,
                payload,
            },
        )?;
        done.push(
            json!({"repo": item.repo, "pr": item.pr, "head": head, "tree": tree, "seq": seq}),
        );
    }
    Ok(done)
}

/// Reads every pull request with this machine's forge and returns the pins with what is shown.
fn batch(forge: &dyn Forge, pulls: &[String]) -> HubResult<(Vec<Pin>, String)> {
    let mut pins = Vec::new();
    let mut text = String::new();
    for entry in pulls {
        let (item, said) = shown(forge, pin(entry)?)?;
        text.push_str(&said);
        pins.push(item);
    }
    Ok((pins, text))
}

fn not_approved() -> HubError {
    HubError::refused(
        "not_approved",
        "nothing recorded",
        "run it again and type yes",
    )
}

/// Shows the whole batch and records one approval per head if `confirm` says yes to it.
pub fn approve(
    store: &mut Store,
    forge: &dyn Forge,
    pulls: &[String],
    secs: u64,
    confirm: impl FnOnce(&str) -> bool,
) -> HubResult<Value> {
    if pulls.is_empty() || !(1..=APPROVAL_MAX_SECS).contains(&secs) {
        return Err(HubError::Usage(
            "give at least one --pr owner/name#number and --for up to 168h".to_string(),
        ));
    }
    grant::unsigned_allowed(store, grant::MERGE)?;
    let (pins, text) = batch(forge, pulls)?;
    if !confirm(&text) {
        return Err(not_approved());
    }
    let until = now_ms() + (secs as i64) * 1000;
    let done = store.write(|tx| record_approvals(tx, &pins, until, "terminal", None))?;
    Ok(json!({"ok": true, "approved": done, "until": iso(until),
        "next": "an agent merges each with: stenio hub merge --repo <owner/name> --pr <n>"}))
}

/// The owner's workstation half: read each head (and its files) with this machine's forge, show
/// them, and send only the confirmed pins to the ledger. The ledger host needs no forge, no
/// login and no token of the forge: it stores the head the owner read here.
pub fn approve_remote(
    mut send: impl FnMut(&str, Value) -> HubResult<Value>,
    forge: &dyn Forge,
    pulls: &[String],
    secs: u64,
    confirm: impl FnOnce(&str) -> bool,
) -> HubResult<Value> {
    if pulls.is_empty() || !(1..=APPROVAL_MAX_SECS).contains(&secs) {
        return Err(HubError::Usage(
            "give at least one --pr owner/name#number and --for up to 168h".to_string(),
        ));
    }
    let (pins, text) = batch(forge, pulls)?;
    if !confirm(&text) {
        return Err(not_approved());
    }
    let pins: Vec<String> = pins.iter().map(ToString::to_string).collect();
    send("merge_approve", json!({"pulls": pins, "for_secs": secs}))
}

/// The ledger host half: records the pins the owner confirmed on a workstation. A head is
/// mandatory (the host cannot read the forge), and a signed grant still overrides the older
/// terminal path when grants are enforced.
pub fn record_from_workstation(store: &mut Store, pulls: &[String], secs: u64) -> HubResult<Value> {
    if pulls.is_empty() || !(1..=APPROVAL_MAX_SECS).contains(&secs) {
        return Err(HubError::Usage(
            "give at least one --pr owner/name#number@<full head> and --for up to 168h".to_string(),
        ));
    }
    grant::unsigned_allowed(store, grant::MERGE)?;
    let pins = pulls
        .iter()
        .map(|entry| pin(entry))
        .collect::<HubResult<Vec<_>>>()?;
    if let Some(item) = pins.iter().find(|item| item.head.is_none()) {
        return Err(unreadable(format!("{item}: no head pinned")));
    }
    let until = now_ms() + (secs as i64) * 1000;
    let done = store.write(|tx| record_approvals(tx, &pins, until, "workstation", None))?;
    Ok(json!({"ok": true, "approved": done, "until": iso(until),
        "next": "an agent merges each with: stenio hub merge --repo <owner/name> --pr <n>"}))
}

/// Refuses an owner command that runs inside an agent session or without a terminal.
pub fn at_owner_terminal() -> HubResult<()> {
    let cfg = Config::load()?;
    let agent = cfg
        .session
        .env
        .iter()
        .any(|n| std::env::var_os(n).is_some_and(|v| !v.is_empty()));
    at_owner_terminal_with(agent, std::io::stdin().is_terminal())
}

/// The decision itself, so the mutation proof can show each half is owed to its own check.
fn at_owner_terminal_with(agent: bool, terminal: bool) -> HubResult<()> {
    if agent || !terminal {
        return Err(HubError::refused(
            "owner_only",
            "this is the owner's decision: an interactive terminal outside an agent session",
            "ask the owner (stenio hub ask --text <question> --worker <id>)",
        ));
    }
    Ok(())
}

/// Shows the batch on the terminal and reads the answer.
pub fn typed_yes(shown: &str) -> bool {
    let mut out = std::io::stderr();
    let _ = write!(
        out,
        "{shown}\nType yes to approve exactly these heads for merging: "
    );
    let _ = out.flush();
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line).is_ok() && line.trim() == "yes"
}

#[cfg(test)]
#[path = "owner_test.rs"]
mod tests;
