//! `stenio backlog close-wave`: many rows, one queue lock, one report.
//!
//! The write lock is per queue (`backlog:<prefix>:write`), not per row. Closing rows one command at
//! a time keeps that lock between commands, so a worker that thinks between two closes refuses
//! every other writer of the same queue for as long as it thinks — measured 2026-12-06, a child
//! held `backlog:GB:write` for a whole wave and another worker's `opportunity add` was refused for
//! 20 minutes.
//!
//! A wave validates and plans every row **before** it takes the lock, takes the lock once for the
//! write, and records one event per row plus one for the batch. Per row it is still all-or-nothing:
//! a row whose receipt went stale, whose mother closed or whose id is not in the queue is left open
//! with its reason and never blocks the rows that passed (backlog-method.md section 6).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use clap::Parser;
use serde::Deserialize;
use serde_json::{Value, json};

use super::close::{self, CloseItem, Skip};
use crate::hub::store::{NewEvent, Store, append};
use crate::hub::{config, guard, receipt, remote};

/// A wave line: one row, its closing note, and optionally the state it closes as.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Line {
    id: String,
    note: String,
    #[serde(default)]
    state: Option<String>,
}

#[derive(Parser, Debug)]
#[command(
    name = "stenio backlog close-wave",
    about = "Close many rows under one queue lock, recording one ledger event per row",
    after_help = "File: one JSON object per line, {\"id\": \"GB-1\", \"note\": \"<proof>\", \"state\": \
                  \"resolved|discarded\"}; `state` defaults to resolved and '#' lines are ignored.\n\
                  Every row is proved, checked against its mother and planned BEFORE the queue lock is\n\
                  taken; the lock is held for the write only, so the wave may think for an hour and\n\
                  write in a millisecond. A row that fails its own check is reported as `left open`\n\
                  and the other rows still close: per row it is all-or-nothing, never per batch.\n\
                  Exit: 0 every row closed, 1 at least one left open, 2 usage, 3 ledger unavailable."
)]
struct Args {
    /// JSON lines file with one row per line
    #[arg(long, value_name = "FILE")]
    from: PathBuf,
    /// Vault or repository root (default: the vault found from the cwd)
    #[arg(long)]
    path: Option<PathBuf>,
    /// Closing date YYYY-MM-DD (default: today)
    #[arg(long)]
    date: Option<String>,
    #[arg(long)]
    dry_run: bool,
    /// Ledger worker id (or $STENIO_HUB_WORKER): needed while that worker holds a backlog:<prefix>:write claim
    #[arg(long)]
    worker: Option<String>,
}

/// Reads the JSON lines. A malformed line refuses the file: it names no row, so no row can be
/// blamed for it, and closing the rest would hide a broken batch file.
fn read(path: &Path, default_state: &str) -> Result<Vec<CloseItem>, String> {
    let text =
        fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut items = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parsed: Line = serde_json::from_str(line)
            .map_err(|e| format!("{} line {}: {e}", path.display(), n + 1))?;
        items.push(CloseItem {
            id: parsed.id,
            state: parsed.state.unwrap_or_else(|| default_state.to_string()),
            note: parsed.note,
            proof: None,
            provisional: false,
        });
    }
    Ok(items)
}

/// The proof a receipt carries, as the wave records it: what ran, on which tree, with what output.
fn proof(receipt: &Value) -> Value {
    json!({"command": receipt["command"], "tree_hash": receipt["tree_hash"],
        "output_sha256": receipt["output_sha256"], "commit": receipt["commit"]})
}

/// The one proof every row of the wave shares, when they share one: the honest record of a single
/// run that was already recorded for several rows (`hub receipt --rows`). Different proofs stay
/// per row and this is `null`.
fn shared_proof(rows: &[String], proofs: &BTreeMap<String, Value>) -> Option<Value> {
    let first = proofs.get(rows.first()?)?;
    rows.iter()
        .all(|row| proofs.get(row).is_some_and(|found| found == first))
        .then(|| first.clone())
}

/// Records what the wave wrote: one event per row and one for the batch.
///
/// The queue write itself carries a `backlog_write` event with every row and every file hash; these
/// events add the attribution a single batch event cannot give — which row closed, under which
/// proof, and what the batch left open. Locally they land in one transaction; a served ledger
/// stores them through the `wave_events` operation, and a server too old to know it says so.
fn record_wave(worker: &str, events: &[(String, String, Value)]) -> Result<(), String> {
    let sent: Vec<Value> = events
        .iter()
        .map(|(kind, resource, payload)| {
            json!({"kind": kind, "resource": resource, "payload": payload})
        })
        .collect();
    match remote::declared() {
        Err(e) => Err(e.to_string()),
        Ok(Some(server)) => server
            .call("wave_events", json!({"worker": worker, "events": sent}))
            .map(|_| ())
            .map_err(|e| e.to_string()),
        Ok(None) => {
            let path = config::db_path().map_err(|e| e.to_string())?;
            if !path.exists() {
                return Err("this host has no ledger, so no event can record it".to_string());
            }
            let mut store = Store::open(&path).map_err(|e| e.to_string())?;
            store
                .write(|tx| {
                    for (kind, resource, payload) in events {
                        append(
                            tx,
                            NewEvent {
                                worker,
                                run: None,
                                kind,
                                resource,
                                payload: payload.clone(),
                            },
                        )?;
                    }
                    Ok(())
                })
                .map_err(|e| e.to_string())
        }
    }
}

/// The events of one wave, in the order the ledger records them: every row it closed, then the
/// batch that names the rows it left open, the proof they shared and the lock they were written
/// under.
#[allow(clippy::too_many_arguments)]
fn events_of(
    root: &Path,
    rows: &[String],
    states: &BTreeMap<String, String>,
    proofs: &BTreeMap<String, Value>,
    skipped: &[(String, String)],
    lock: &Value,
) -> Vec<(String, String, Value)> {
    let mut out: Vec<(String, String, Value)> = rows
        .iter()
        .map(|row| {
            let resource = row
                .split_once('-')
                .map(|(prefix, _)| prefix.to_ascii_uppercase())
                .unwrap_or_default();
            (
                "backlog_row".to_string(),
                resource,
                json!({"root": root.display().to_string(), "row": row,
                    "state": states.get(row), "proof": proofs.get(row), "wave": true}),
            )
        })
        .collect();
    out.push((
        "backlog_wave".to_string(),
        "backlog:wave".to_string(),
        json!({"root": root.display().to_string(), "rows": rows,
            "skipped": skipped.iter().map(|(id, why)| json!({"id": id, "why": why}))
                .collect::<Vec<_>>(),
            "proof": shared_proof(rows, proofs), "lock": lock}),
    ));
    out
}

/// Entry point of `stenio backlog close-wave`.
pub fn run_cli(argv: &[String]) -> i32 {
    let a = match Args::try_parse_from(argv) {
        Ok(a) => a,
        Err(e) => return crate::util::usage_exit(&e),
    };
    let root = crate::opportunity::vault_root(a.path.as_deref());
    let date = a
        .date
        .clone()
        .unwrap_or_else(|| chrono::Local::now().format("%Y-%m-%d").to_string());
    let read = match read(&a.from, "resolved") {
        Ok(items) => items,
        Err(why) => {
            eprintln!("{why}");
            return 2;
        }
    };
    if read.is_empty() {
        eprintln!("{}: no row in the wave", a.from.display());
        return 2;
    }
    let total = read.len();
    // The ids are canonicalised once, so the receipt, the claim and the queue all name the same
    // row: `GB-1`, `GB-01` and `GB-001` are one row in the ledger, and a wave that looked one of
    // them up in `backlog.md` would not find it.
    let mut skipped: Vec<Skip> = Vec::new();
    let mut items: Vec<CloseItem> = Vec::new();
    for item in read {
        match crate::hub::resource::row_id(&item.id) {
            Ok(id) => items.push(CloseItem { id, ..item }),
            Err(e) => skipped.push(Skip {
                id: item.id.clone(),
                why: e.to_string(),
            }),
        }
    }
    let mut prefixes: Vec<String> = items
        .iter()
        .filter_map(|i| i.id.split_once('-'))
        .map(|(prefix, _)| prefix.trim().to_ascii_uppercase())
        .collect();
    prefixes.sort();
    prefixes.dedup();
    let worker = config::worker_or_env(a.worker.as_deref());
    // A queue another worker holds, or an archive changed by hand, is said before the plan costs
    // anything — and before the rows are judged, because neither is a fault of a row.
    if let Err(e) = guard::guarded(&root, &prefixes, worker.as_deref(), true, || {
        Ok(((), guard::Written::default()))
    }) {
        eprintln!("{}", guard::failure_text(&e));
        return e.exit_code();
    }
    if let Err(e) = super::outside::refuse_changed(&root, &prefixes) {
        eprintln!("{}", guard::failure_text(&e));
        return e.exit_code();
    }
    let started = Instant::now();

    // Which rows a receipt still proves. One ledger read per row, before the lock: this is the
    // part that may take an hour, and it holds nothing.
    let ids: Vec<String> = items.iter().map(|i| i.id.clone()).collect();
    let mut open: Vec<CloseItem> = Vec::new();
    let mut proofs: BTreeMap<String, Value> = BTreeMap::new();
    let mut states: BTreeMap<String, String> = BTreeMap::new();
    let judged = match receipt::judge_rows(&ids) {
        Ok(judged) => judged,
        Err(e) => {
            eprintln!("{e}");
            return e.exit_code();
        }
    };
    for (item, (_, verdict)) in items.iter().zip(judged.unwrap_or_default()) {
        match verdict {
            Ok(Some(found)) => {
                proofs.insert(item.id.clone(), proof(&found));
                states.insert(item.id.clone(), item.state.clone());
                let mut closing = item.clone();
                closing.proof = receipt::proof_of(&found);
                closing.provisional = receipt::class_of(&found) == receipt::Class::Citation;
                open.push(closing);
            }
            Ok(None) if item.state == "discarded" => open.push(item.clone()),
            Ok(None) => skipped.push(Skip {
                id: item.id.clone(),
                why: "no_receipt: a row closes as resolved only on a replay receipt; record one \
                      with `stenio hub receipt --rows <ids> --tree <dir> -- <command>`, or discard \
                      it"
                .to_string(),
            }),
            Err(e) => skipped.push(Skip {
                id: item.id.clone(),
                why: e.to_string(),
            }),
        }
    }

    // Every surviving row is validated and placed in memory here; the files are untouched.
    if open.is_empty() {
        // Nothing to plan: every row was left open before the queue was even read.
        let verb = if a.dry_run { "would close" } else { "closed" };
        for skip in &skipped {
            println!("left open {}: {}", skip.id, skip.why);
        }
        println!(
            "wave: 0 of {total} row(s) {verb}, {} left open",
            skipped.len()
        );
        return 1;
    }
    let (plan, unplanned) = match close::plan_wave(&root, &open, &date) {
        Ok(found) => found,
        Err(why) => {
            eprintln!("{why}");
            return 1;
        }
    };
    skipped.extend(unplanned);
    let prepared_ms = started.elapsed().as_millis();
    let rows: Vec<String> = plan.rows.iter().map(|(id, _)| id.clone()).collect();
    let files: Vec<PathBuf> = plan
        .changes
        .iter()
        .filter(|c| c.before != c.after)
        .map(|c| c.path.clone())
        .collect();
    let skipped_rows: Vec<(String, String)> = skipped
        .iter()
        .map(|s| (s.id.clone(), s.why.clone()))
        .collect();
    let verb = if a.dry_run { "would close" } else { "closed" };

    if !rows.is_empty() && !a.dry_run {
        // The lock is taken here and nowhere else: one acquisition for the whole wave.
        let mut writes = 0u32;
        let held = Instant::now();
        let written = guard::backlog_write(&root, &prefixes, worker.as_deref(), None, || {
            writes += 1;
            close::apply(&plan)?;
            Ok((
                (),
                guard::Written {
                    rows: rows.clone(),
                    files: files.clone(),
                },
            ))
        });
        let held_ms = held.elapsed().as_millis();
        if let Err(e) = written {
            eprintln!("{}", guard::failure_text(&e));
            return e.exit_code();
        }
        let lock = json!({"writes": writes, "prepared_ms": prepared_ms, "held_ms": held_ms});
        let events = events_of(&root, &rows, &states, &proofs, &skipped_rows, &lock);
        if let Err(why) = record_wave(worker.as_deref().unwrap_or_default(), &events) {
            eprintln!(
                "stenio: the rows were written but their per-row events were not recorded: {why}"
            );
        }
        println!("lock: {writes} write, held {held_ms} ms after {prepared_ms} ms of planning");
    }
    for line in &plan.checks {
        println!("check {line}");
    }
    for (id, row) in &plan.rows {
        println!("{verb} {id}");
        if a.dry_run {
            println!("  {row}");
        }
    }
    for c in plan.changes.iter().filter(|c| c.before != c.after) {
        let how = if a.dry_run { "would write" } else { "wrote" };
        println!("{how} {}", c.path.display());
    }
    for w in &plan.warnings {
        println!("warning: {w}");
    }
    for (id, why) in &skipped_rows {
        println!("left open {id}: {why}");
    }
    println!(
        "wave: {} of {} row(s) {verb}, {} left open",
        plan.rows.len(),
        total,
        skipped_rows.len()
    );
    if skipped_rows.is_empty() { 0 } else { 1 }
}
