//! A queue file changed outside the engine (GB-475). Every engine write records the hash of the
//! files it wrote in the ledger; `stenio backlog verify`, the queue scan and the next
//! `backlog close` compare them. A path the engine never wrote is not judged until
//! `stenio backlog adopt` records it.

use clap::Parser;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

use super::queue_index::present_queues;
use super::{ARCHIVE_REL, BACKLOG_REL, drift};
use crate::engine::Violation;
use crate::hub::{HubError, guard};
use crate::rule::Severity;

pub const ID: &str = "DOC-BACKLOG-OUTSIDE-ENGINE";
const FIX: &str = "restore the file and use `stenio backlog close` or `stenio opportunity add`; \
                   only the owner may accept the change, at a terminal: stenio backlog adopt";

#[derive(Debug, PartialEq, Eq)]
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
}

fn adopt(root: &Path, args: &Args) -> Result<i32, HubError> {
    let Some(history) = guard::history()? else {
        println!("no ledger on this host: nothing to record");
        return Ok(1);
    };
    let wanted = args.queue.as_ref().map(|q| q.to_uppercase());
    let found: Vec<_> = inspect(root, &history)
        .into_iter()
        .filter(|(p, ..)| wanted.as_ref().is_none_or(|w| w == p))
        .collect();
    // Starting to watch a queue needs nobody; accepting a change is the owner's decision.
    if found.iter().any(|(.., state)| *state == State::Changed) {
        crate::gate::confirm_owner("ADOPT")
            .map_err(|why| HubError::refused("owner_only", why, "run it yourself at a terminal"))?;
    }
    let mut prefixes: Vec<String> = found.iter().map(|(p, ..)| p.clone()).collect();
    prefixes.dedup();
    if prefixes.is_empty() {
        println!("no queue under {}", root.display());
        return Ok(1);
    }
    let files: Vec<PathBuf> = found.into_iter().map(|(_, path, ..)| path).collect();
    let worker = crate::hub::config::worker_or_env(args.worker.as_deref());
    guard::backlog_write(root, &prefixes, worker.as_deref(), None, || {
        let written = guard::Written {
            rows: Vec::new(),
            files: files.clone(),
        };
        Ok(((), written))
    })?;
    for file in &files {
        println!("recorded {}", file.display());
    }
    Ok(0)
}

fn verify(root: &Path, args: &Args) -> Result<i32, HubError> {
    let Some(history) = guard::history()? else {
        println!("not judged: no ledger on this host");
        return Ok(0);
    };
    let wanted = args.queue.as_ref().map(|q| q.to_uppercase());
    let mut failed = 0;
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
        println!("{prefix} {}: {word}", path.display());
    }
    if failed > 0 {
        println!("{ID}: {failed} archive file(s) changed. {FIX}");
    }
    // The bytes and the rows answer two different questions. When the rows disagree, this verb
    // must not go quiet: it names the counts and the verb that prints the ids.
    match drift::counts(root, args.queue.as_deref()) {
        Ok((0, _)) => {}
        Ok((rows, unjudged)) => {
            let not_judged = if unjudged > 0 {
                format!(" ({unjudged} queue(s) not judged: no `backlog_write` in the ledger)")
            } else {
                String::new()
            };
            println!(
                "stenio backlog drift: {rows} row-level disagreement(s){not_judged}; run \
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
    ]
}
