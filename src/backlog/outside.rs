//! A queue file changed outside the engine (GB-475). Every engine write records the hash of the
//! files it wrote in the ledger; `stenio backlog verify`, the queue scan and the next
//! `backlog close` compare them. A path the engine never wrote is not judged until
//! `stenio backlog adopt` records it.
//!
//! Accepting a hand-edited queue is an audited action, not a terminal one: `adopt` records who
//! accepted, when, from where and why, with the hash the ledger had, the hash on disk and the row
//! ids the edit added or removed. The record is written before the acceptance, so no acceptance
//! exists without it, and `verify` reports a record whose acceptance did not land.
//!
//! One guard stays: rows the ledger knows and no file of the queue shows any more — rows no engine
//! event archived — are refused unless `--force` names every one of them. An acceptance that
//! silently drops rows is worse than the refusal it replaces.

use clap::Parser;
use rusqlite::Connection;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

use super::queue_index::present_queues;
use super::{ARCHIVE_REL, BACKLOG_REL, drift};
use crate::engine::Violation;
use crate::hub::{HubError, config, guard, remote, store};
use crate::rule::Severity;

pub const ID: &str = "DOC-BACKLOG-OUTSIDE-ENGINE";
/// The event that records who accepted a queue file changed outside the engine.
pub const ADOPT_KIND: &str = "backlog_adopt";
const FIX: &str = "restore the file and use `stenio backlog close` or `stenio opportunity add`; \
                   to keep the change, accept it with `stenio backlog adopt --why <who and why>`";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// The engine never recorded this path.
    Unarmed,
    Same,
    Changed,
}

/// `history` holds the `backlog_write` events, oldest first, as `{resource, payload}`. A hash
/// recorded after this path's last write for the same queue file elsewhere also counts: a
/// synchronised copy written on another host carries another path.
pub fn state(history: &[Value], prefix: &str, path: &str, hash: Option<&str>) -> State {
    let name = Path::new(path).file_name();
    let mut known: Vec<&str> = Vec::new();
    let mut armed = false;
    for event in history {
        let same_queue = event["resource"]
            .as_str()
            .is_some_and(|r| r.split(',').any(|p| p == prefix));
        for file in event["payload"]["files"].as_array().into_iter().flatten() {
            let (Some(there), Some(recorded)) = (file["path"].as_str(), file["sha256"].as_str())
            else {
                continue;
            };
            if file["engine"] != json!(2) {
                continue;
            }
            if there == path {
                armed = true;
                known.clear();
                known.push(recorded);
            } else if armed && same_queue && Path::new(there).file_name() == name {
                known.push(recorded);
            }
        }
    }
    match (armed, hash) {
        (false, _) => State::Unarmed,
        (true, Some(hash)) if known.contains(&hash) => State::Same,
        (true, _) => State::Changed,
    }
}

/// The state of every queue file under `root`.
pub fn inspect(root: &Path, history: &[Value]) -> Vec<(String, PathBuf, bool, State)> {
    let mut out = Vec::new();
    for queue in present_queues(root) {
        let Ok(dir) = queue.dir.canonicalize() else {
            continue;
        };
        for (name, archive) in [(ARCHIVE_REL, true), (BACKLOG_REL, false)] {
            let path = dir.join(name);
            let found = state(
                history,
                &queue.prefix,
                &path.display().to_string(),
                crate::util::sha256_file_hex(&path).as_deref(),
            );
            out.push((queue.prefix.clone(), path, archive, found));
        }
    }
    out
}

fn violation(path: &Path, severity: Severity, message: String) -> Violation {
    Violation {
        rule_id: ID.to_string(),
        rule_name: "Queue File Changed Outside the Engine".to_string(),
        severity,
        file_path: path.display().to_string(),
        line_number: 1,
        snippet: path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        message,
        suggestion: Some(FIX.to_string()),
    }
}

/// An archive that changed is an error; the active file, which the owner also edits by hand, a
/// warning.
pub fn findings(root: &Path, history: &[Value]) -> Vec<Violation> {
    inspect(root, history)
        .into_iter()
        .filter(|(_, _, _, state)| *state == State::Changed)
        .map(|(prefix, path, archive, _)| {
            let severity = if archive {
                Severity::Error
            } else {
                Severity::Warning
            };
            violation(
                &path,
                severity,
                format!(
                    "the {prefix} queue file differs from the last write the engine recorded in \
                     the ledger"
                ),
            )
        })
        .collect()
}

/// The queue part of a scan. Without a ledger there is nothing to compare with; a ledger that
/// cannot answer is said so.
pub fn audit(root: &Path) -> Vec<Violation> {
    if present_queues(root).is_empty() {
        return Vec::new();
    }
    match guard::history() {
        Ok(Some(history)) => findings(root, &history),
        Ok(None) => Vec::new(),
        Err(e) => vec![violation(
            root,
            Severity::Warning,
            format!("not judged: the ledger did not answer ({e})"),
        )],
    }
}

/// Refuses a close while an archive it would write was changed by hand, so that the next engine
/// write cannot absorb the change.
pub fn refuse_changed(root: &Path, prefixes: &[String]) -> Result<(), HubError> {
    let Some(history) = guard::history()? else {
        return Ok(());
    };
    let changed = inspect(root, &history)
        .into_iter()
        .find(|(prefix, _, archive, state)| {
            *archive && *state == State::Changed && prefixes.contains(prefix)
        });
    match changed {
        Some((_, path, _, _)) => Err(HubError::refused(
            "outside_engine",
            format!(
                "{} was changed outside the engine; nothing written",
                path.display()
            ),
            FIX,
        )),
        None => Ok(()),
    }
}

/// The queue an event names: `GB` for a write over `GB` or over `GB,SB`.
fn belongs(event: &Value, prefix: &str) -> bool {
    event["resource"]
        .as_str()
        .is_some_and(|r| r.split(',').any(|p| p == prefix))
}

/// Whether `id` is a row of the `prefix` queue (`GB-001` for `GB`).
fn is_row(id: &str, prefix: &str) -> bool {
    id.strip_prefix(prefix)
        .and_then(|rest| rest.strip_prefix('-'))
        .is_some_and(|digits| !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()))
}

/// The row ids `path` presents; empty when it cannot be read.
fn read_ids(path: &Path, prefix: &str) -> Vec<String> {
    std::fs::read_to_string(path)
        .map(|text| super::ids_in(&text, prefix))
        .unwrap_or_default()
}

/// The ids of `left` that `right` does not hold, compared without case.
fn difference(left: &[String], right: &[String]) -> Vec<String> {
    left.iter()
        .filter(|id| {
            !right
                .iter()
                .any(|other| other.eq_ignore_ascii_case(id.as_str()))
        })
        .cloned()
        .collect()
}

/// The ids the ledger recorded the engine writing to `prefix`, in the order it recorded them.
fn known_rows(history: &[Value], prefix: &str) -> Vec<String> {
    let mut ids: Vec<String> = Vec::new();
    for event in history {
        if !belongs(event, prefix) {
            continue;
        }
        for row in event["payload"]["rows"].as_array().into_iter().flatten() {
            let Some(id) = row.as_str().filter(|id| is_row(id, prefix)) else {
                continue;
            };
            if !ids.iter().any(|known| known.eq_ignore_ascii_case(id)) {
                ids.push(id.to_string());
            }
        }
    }
    ids
}

/// The ids the `prefix` queue presents now, from both of its files.
fn present_rows(root: &Path, prefix: &str) -> Vec<String> {
    let Some(dir) = guard::queue_dir(root, prefix) else {
        return Vec::new();
    };
    let mut ids: Vec<String> = Vec::new();
    for name in [BACKLOG_REL, ARCHIVE_REL] {
        for id in read_ids(&dir.join(name), prefix) {
            if !ids.iter().any(|seen| seen.eq_ignore_ascii_case(&id)) {
                ids.push(id);
            }
        }
    }
    ids
}

/// The hashes the ledger holds for `path`, in the order it recorded them: an exact path re-arms the
/// list, and after that a write of the same file name in the same queue also counts, because a
/// synchronised copy written on another host carries another path. [`state`] reads the same list.
fn recorded_hashes(history: &[Value], prefix: &str, path: &str) -> Vec<String> {
    let name = Path::new(path).file_name();
    let mut hashes: Vec<String> = Vec::new();
    let mut armed = false;
    for event in history {
        let same_queue = belongs(event, prefix);
        for file in event["payload"]["files"].as_array().into_iter().flatten() {
            if file["engine"] != json!(2) {
                continue;
            }
            let (Some(there), Some(recorded)) = (file["path"].as_str(), file["sha256"].as_str())
            else {
                continue;
            };
            if there == path {
                armed = true;
                hashes.clear();
                hashes.push(recorded.to_string());
            } else if armed && same_queue && Path::new(there).file_name() == name {
                hashes.push(recorded.to_string());
            }
        }
    }
    hashes
}

/// The row set a previous acceptance recorded for `path`, with the moment it recorded it, so a
/// later edit is diffed against a state that was really accepted.
fn accepted_rows(records: &[Value], prefix: &str, path: &Path) -> Option<(Vec<String>, String)> {
    let wanted = path.display().to_string();
    let mut found = None;
    for record in records {
        for file in record["payload"]["files"].as_array().into_iter().flatten() {
            if file["prefix"].as_str() != Some(prefix)
                || file["path"].as_str() != Some(wanted.as_str())
            {
                continue;
            }
            let rows: Vec<String> = file["present"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|id| id.as_str().map(str::to_string))
                .collect();
            let at = record["at"]
                .as_i64()
                .map(crate::hub::iso)
                .unwrap_or_default();
            found = Some((rows, at));
        }
    }
    found
}

/// The `backlog_adopt` events as `{at, worker, resource, payload}`, oldest first.
pub(crate) fn records(conn: &Connection) -> crate::hub::HubResult<Vec<Value>> {
    Ok(store::events(conn)?
        .into_iter()
        .filter(|event| event.kind == ADOPT_KIND)
        .map(|event| {
            let payload: Value = serde_json::from_str(&event.payload).unwrap_or(Value::Null);
            json!({"at": event.at, "worker": event.worker, "resource": event.resource,
                "payload": payload})
        })
        .collect())
}

/// The adoptions of the declared ledger; `None` when this host has no ledger.
fn adoption_history() -> Result<Option<Vec<Value>>, HubError> {
    if let Some(server) = remote::declared()? {
        let reply = server.call("queue_adopts", json!({}))?;
        return Ok(Some(
            reply["events"].as_array().cloned().unwrap_or_default(),
        ));
    }
    let path = config::db_path()?;
    if !path.is_file() {
        return Ok(None);
    }
    store::Store::open(&path)?.read(records).map(Some)
}

/// Appends the record of one acceptance. It runs before the acceptance, so a failure here accepts
/// nothing, and a failure of the acceptance itself leaves a record that `verify` reports as such.
fn record_adoption(payload: &Value, worker: Option<&str>, resource: &str) -> Result<(), HubError> {
    let path = config::db_path()?;
    if !path.is_file() {
        return Err(HubError::Store(format!(
            "no ledger at {}: nothing recorded and nothing accepted",
            path.display()
        )));
    }
    let mut store = store::Store::open(&path)?;
    store.write(|tx| {
        store::append(
            tx,
            store::NewEvent {
                worker: worker.unwrap_or_default(),
                run: None,
                kind: ADOPT_KIND,
                resource,
                payload: payload.clone(),
            },
        )
        .map(|_seq| ())
    })
}

#[derive(Parser)]
#[command(
    about = "Compare the queue files with the engine writes recorded in the ledger (verify), or \
             record their present state (adopt)"
)]
struct Args {
    /// Vault or repository root (default: the vault found from the cwd)
    #[arg(long)]
    path: Option<PathBuf>,
    /// Only this queue prefix, e.g. GB
    #[arg(long)]
    queue: Option<String>,
    #[arg(long, help = "Ledger worker id (adopt under a held write claim)")]
    worker: Option<String>,
    /// Why a hand-edited queue is accepted (required when a change is accepted)
    #[arg(long)]
    why: Option<String>,
    /// Row id this acceptance deletes on purpose (repeatable, or comma-separated)
    #[arg(long, value_delimiter = ',')]
    force: Vec<String>,
    /// Machine-readable output (verify)
    #[arg(long)]
    json: bool,
}

fn adopt(root: &Path, args: &Args) -> Result<i32, HubError> {
    let Some(history) = guard::history()? else {
        println!("no ledger on this host: nothing to record");
        return Ok(1);
    };
    let why = args
        .why
        .as_deref()
        .map(str::trim)
        .filter(|why| !why.is_empty());
    if args.why.is_some() && why.is_none() {
        return Err(HubError::Usage(
            "--why must say something: an empty reason records nothing and accepts nothing"
                .to_string(),
        ));
    }
    let wanted = args.queue.as_ref().map(|q| q.to_uppercase());
    let found: Vec<(String, PathBuf, bool, State)> = inspect(root, &history)
        .into_iter()
        .filter(|(p, ..)| wanted.as_ref().is_none_or(|w| w == p))
        .collect();
    if found.is_empty() {
        println!("no queue under {}", root.display());
        return Ok(1);
    }
    let mut prefixes: Vec<String> = found.iter().map(|(p, ..)| p.clone()).collect();
    prefixes.sort();
    prefixes.dedup();
    let worker = config::worker_or_env(args.worker.as_deref());
    // Starting to watch a queue accepts nothing: no reason, no guard and no row claim. The rows it
    // presents reach the ledger with the first acceptance, which records the whole queue.
    if !found.iter().any(|(.., state)| *state == State::Changed) {
        let files: Vec<PathBuf> = found.iter().map(|(_, path, ..)| path.clone()).collect();
        guard::backlog_write(root, &prefixes, worker.as_deref(), None, || {
            Ok((
                (),
                guard::Written {
                    rows: Vec::new(),
                    files: files.clone(),
                },
            ))
        })?;
        for file in &files {
            println!("recorded {}", file.display());
        }
        return Ok(0);
    }
    let Some(why) = why else {
        return Err(HubError::Usage(
            "--why is required to accept a queue file changed outside the engine: say who changed \
             it and why the change is accepted"
                .to_string(),
        ));
    };
    let mut changed_prefixes: Vec<String> = Vec::new();
    for (prefix, _, _, state) in &found {
        if *state == State::Changed && !changed_prefixes.contains(prefix) {
            changed_prefixes.push(prefix.clone());
        }
    }
    let forced: Vec<String> = args
        .force
        .iter()
        .map(|id| id.trim().to_ascii_uppercase())
        .filter(|id| !id.is_empty())
        .collect();
    // The one guard: a row the ledger knows and no file of the queue presents any more is gone. The
    // payload records what a write touched, not where each row ended up, so a row that moved into
    // the archive is still present and needs nothing; a row that left every file has to be named,
    // or the acceptance would swallow it.
    let mut dropped: Vec<String> = Vec::new();
    for prefix in &changed_prefixes {
        let present = present_rows(root, prefix);
        for id in known_rows(&history, prefix) {
            let kept = present.iter().any(|p| p.eq_ignore_ascii_case(&id));
            if !kept && !dropped.iter().any(|d| d.eq_ignore_ascii_case(&id)) {
                dropped.push(id);
            }
        }
    }
    let unforced: Vec<String> = dropped
        .iter()
        .filter(|id| !forced.contains(&id.to_ascii_uppercase()))
        .cloned()
        .collect();
    if !unforced.is_empty() {
        return Err(HubError::refused(
            "drops_rows",
            format!(
                "accepting this edit would delete row(s) no engine event archived: {}; nothing \
                 recorded and nothing accepted",
                unforced.join(", ")
            ),
            format!(
                "pass --force {} if those rows are meant to go",
                unforced.join(",")
            ),
        )
        .with("rows", json!(unforced)));
    }
    let unknown: Vec<&str> = forced
        .iter()
        .filter(|id| !dropped.iter().any(|d| d.eq_ignore_ascii_case(id)))
        .map(String::as_str)
        .collect();
    if !unknown.is_empty() {
        return Err(HubError::Usage(format!(
            "--force names {} but this acceptance deletes no such row",
            unknown.join(", ")
        )));
    }
    let past = adoption_history()?.unwrap_or_default();
    let mut files: Vec<Value> = Vec::new();
    let mut accepted: Vec<String> = Vec::new();
    for (prefix, path, _, state) in &found {
        let changed = *state == State::Changed;
        let present = read_ids(path, prefix);
        let (added, removed, baseline) = if changed {
            match accepted_rows(&past, prefix, path) {
                Some((rows, at)) => (
                    difference(&present, &rows),
                    difference(&rows, &present),
                    json!(at),
                ),
                None => (
                    difference(&present, &known_rows(&history, prefix)),
                    Vec::new(),
                    json!("ledger"),
                ),
            }
        } else {
            (Vec::new(), Vec::new(), Value::Null)
        };
        for id in &present {
            if !accepted.iter().any(|seen| seen.eq_ignore_ascii_case(id)) {
                accepted.push(id.clone());
            }
        }
        files.push(json!({
            "prefix": prefix,
            "path": path.display().to_string(),
            "changed": changed,
            "before": recorded_hashes(&history, prefix, &path.display().to_string()).last(),
            "after": crate::util::sha256_file_hex(path),
            "present": present,
            "added": added,
            "removed": removed,
            "baseline": baseline,
        }));
    }
    // The accepted state of the whole queue is what the write records, so the next acceptance has
    // the complete row set of this one to diff against.
    for prefix in &changed_prefixes {
        for id in present_rows(root, prefix) {
            if !accepted.iter().any(|seen| seen.eq_ignore_ascii_case(&id)) {
                accepted.push(id);
            }
        }
    }
    let payload = json!({
        "root": root.display().to_string(),
        "cwd": std::env::current_dir().map(|p| p.display().to_string()).unwrap_or_default(),
        "why": why,
        "worker": worker.clone().unwrap_or_default(),
        "files": files,
        "dropped": dropped,
        "forced": forced,
    });
    record_adoption(&payload, worker.as_deref(), &changed_prefixes.join(","))?;
    let written: Vec<PathBuf> = found.iter().map(|(_, path, ..)| path.clone()).collect();
    if let Err(e) = guard::backlog_write(root, &prefixes, worker.as_deref(), None, || {
        Ok((
            (),
            guard::Written {
                rows: accepted.clone(),
                files: written.clone(),
            },
        ))
    }) {
        eprintln!(
            "the acceptance is recorded in the ledger, but the write did not land: the queue stays \
             refused until `stenio backlog adopt --why <reason>` succeeds"
        );
        return Err(e);
    }
    for file in payload["files"].as_array().into_iter().flatten() {
        if file["changed"] != json!(true) {
            continue;
        }
        println!("accepted {}", file["path"].as_str().unwrap_or_default());
        if let Some(before) = file["before"].as_str() {
            println!("  was {before}");
        }
        for id in file["added"].as_array().into_iter().flatten() {
            println!("  + {}", id.as_str().unwrap_or_default());
        }
        for id in file["removed"].as_array().into_iter().flatten() {
            println!("  - {}", id.as_str().unwrap_or_default());
        }
    }
    if let Some(ids) = payload["dropped"].as_array().filter(|ids| !ids.is_empty()) {
        let names: Vec<&str> = ids.iter().filter_map(Value::as_str).collect();
        println!("deleted with --force: {}", names.join(", "));
    }
    println!(
        "recorded the acceptance in the ledger: why \"{why}\", by {}",
        worker.as_deref().unwrap_or("(no worker id)")
    );
    Ok(0)
}

fn verify(root: &Path, args: &Args) -> Result<i32, HubError> {
    let Some(history) = guard::history()? else {
        if args.json {
            println!(
                "{}",
                json!({"ok": false, "judged": false, "why": "no ledger on this host",
                    "queues": [], "adopts": []})
            );
        } else {
            println!("not judged: no ledger on this host");
        }
        return Ok(0);
    };
    let wanted = args.queue.as_ref().map(|q| q.to_uppercase());
    let mut failed = 0;
    let mut queues: Vec<Value> = Vec::new();
    for (prefix, path, archive, state) in inspect(root, &history) {
        if wanted.as_ref().is_some_and(|w| *w != prefix) {
            continue;
        }
        let word = match state {
            State::Same => "same",
            State::Unarmed => "not watched (stenio backlog adopt)",
            State::Changed if archive => {
                failed += 1;
                "ERROR changed outside the engine"
            }
            State::Changed => "warning: changed outside the engine",
        };
        if args.json {
            queues.push(json!({"prefix": prefix, "path": path.display().to_string(),
                "archive": archive, "state": word}));
        } else {
            println!("{prefix} {}: {word}", path.display());
        }
    }
    let adopts = adoptions_json(&history)?;
    // The rows: a hash of the bytes says nothing about them. Both forms of the report carry the
    // counts and the verb that prints the ids, so `verify` cannot go quiet about a drift.
    let rows = drift::counts(root, args.queue.as_deref());
    if args.json {
        let (disagreements, unjudged) = match &rows {
            Ok((found, unjudged)) => (json!(found), json!(unjudged)),
            Err(why) => (Value::Null, json!(why)),
        };
        let doc = json!({"ok": failed == 0, "judged": true, "queues": queues,
            "adopts": adopts.unwrap_or_default(),
            "drift": {"verb": "stenio backlog drift", "disagreements": disagreements,
                "unjudged": unjudged}});
        println!(
            "{}",
            serde_json::to_string_pretty(&doc)
                .map_err(|e| HubError::Store(format!("cannot print the report: {e}")))?
        );
        return Ok(i32::from(failed > 0));
    }
    if let Some(records) = &adopts {
        for record in records {
            for file in record["files"].as_array().into_iter().flatten() {
                println!(
                    "adopted {} at {} by {}: +{} -{}{}",
                    file["path"].as_str().unwrap_or_default(),
                    record["at"].as_str().unwrap_or_default(),
                    record["worker"].as_str().unwrap_or_default(),
                    file["added"].as_array().map_or(0, Vec::len),
                    file["removed"].as_array().map_or(0, Vec::len),
                    if file["accepted"] == json!(true) {
                        ""
                    } else {
                        " (recorded only: the acceptance did not land)"
                    },
                );
            }
        }
    }
    if failed > 0 {
        println!("{ID}: {failed} archive file(s) changed. {FIX}");
    }
    // The bytes and the rows answer two different questions. When the rows disagree, this verb
    // must not go quiet: it names the counts and the verb that prints the ids.
    match &rows {
        Ok((0, _)) => {}
        Ok((found, unjudged)) => {
            let not_judged = if *unjudged > 0 {
                format!(" ({unjudged} queue(s) not judged: nothing recorded for it yet)")
            } else {
                String::new()
            };
            println!(
                "stenio backlog drift: {found} row-level disagreement(s){not_judged}; run \
                 `stenio backlog drift --path {}`",
                root.display()
            );
        }
        Err(e) => println!(
            "stenio backlog drift: not compared ({e}); the hashes above say nothing about the rows"
        ),
    }
    Ok(i32::from(failed > 0))
}

/// The ledger's acceptances with what each moved and whether its acceptance landed. `accepted` is
/// read from the hashes the ledger recorded: a record whose `after` no write ever recorded names
/// an acceptance that did not happen.
fn adoptions_json(history: &[Value]) -> Result<Option<Vec<Value>>, HubError> {
    let Some(records) = adoption_history()? else {
        return Ok(None);
    };
    let mut out = Vec::new();
    for record in records {
        let payload = &record["payload"];
        let resource = record["resource"].as_str().unwrap_or_default();
        let mut files = Vec::new();
        for file in payload["files"].as_array().into_iter().flatten() {
            let path = file["path"].as_str().unwrap_or_default();
            let prefix = file["prefix"].as_str().unwrap_or(resource);
            let accepted = file["after"].as_str().is_some_and(|after| {
                recorded_hashes(history, prefix, path)
                    .iter()
                    .any(|hash| hash == after)
            });
            files.push(json!({
                "prefix": prefix, "path": path, "changed": file["changed"], "before": file["before"],
                "after": file["after"], "added": file["added"], "removed": file["removed"],
                "baseline": file["baseline"], "accepted": accepted,
            }));
        }
        out.push(json!({
            "at": record["at"].as_i64().map(crate::hub::iso).unwrap_or_default(),
            "worker": record["worker"], "why": payload["why"], "cwd": payload["cwd"],
            "dropped": payload["dropped"], "forced": payload["forced"], "files": files,
        }));
    }
    Ok(Some(out))
}

/// `stenio backlog verify|adopt`. Exit 0 clean, 1 changed or refused, 3 ledger unavailable.
pub fn run_cli(command: &str, argv: &[String]) -> i32 {
    match run_verb(command, argv) {
        Ok(code) | Err(code) => code,
    }
}

fn run_verb(command: &str, argv: &[String]) -> Result<i32, i32> {
    let (args, root) = super::start(argv, |a: &Args| &a.path)?;
    let done = if command == "adopt" {
        adopt(&root, &args)
    } else {
        verify(&root, &args)
    };
    Ok(done.unwrap_or_else(|e| {
        eprintln!("{e}");
        e.exit_code()
    }))
}

pub fn self_test_cases() -> Vec<(String, bool)> {
    let event = |path: &str, hash: &str, engine: i64| {
        json!({"resource": "HB", "payload": {"files":
            [{"path": path, "sha256": hash, "engine": engine}]}})
    };
    let ids = |list: &[&str]| -> Vec<String> { list.iter().map(|id| id.to_string()).collect() };
    let path = "/v/m/backlog-archive.md";
    let written = [event(path, "aa", 2)];
    let moved = [
        event(path, "aa", 2),
        event("/other/backlog-archive.md", "bb", 2),
    ];
    vec![
        (
            "queue: a hand change after an engine write is seen".to_string(),
            state(&written, "HB", path, Some("cc")) == State::Changed,
        ),
        (
            "queue: the recorded content passes".to_string(),
            state(&written, "HB", path, Some("aa")) == State::Same,
        ),
        (
            "queue: a synchronised write of another host passes".to_string(),
            state(&moved, "HB", path, Some("bb")) == State::Same,
        ),
        (
            "queue: a path recorded by an older engine is not judged".to_string(),
            state(&[event(path, "aa", 1)], "HB", path, Some("cc")) == State::Unarmed,
        ),
        (
            "queue: the rows an edit moved are diffed by id".to_string(),
            difference(&ids(&["GB-001", "GB-002"]), &ids(&["GB-001"])) == ids(&["GB-002"]),
        ),
        (
            "queue: a row id is matched without case and never by prefix alone".to_string(),
            difference(&ids(&["gb-001"]), &ids(&["GB-001"])).is_empty()
                && is_row("GB-001", "GB")
                && !is_row("GB-", "GB")
                && !is_row("GBX1", "GB"),
        ),
    ]
}
