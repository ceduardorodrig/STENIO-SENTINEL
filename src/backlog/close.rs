//! `stenio backlog close`: moves rows from the active queue to the archive (backlog-method.md
//! section 4, rule 3) and removes their ids from every document's `pending:` list in the same
//! operation (GB-252).
//!
//! The command is all-or-nothing: every id is validated and every file is computed in memory
//! before the first write. The archive is written before the active queue, so an interrupted run
//! leaves a duplicated id (which `DOC-BACKLOG-DRIFT` reports) and never a lost row.
//!
//! The write is a set of row operations merged into the file read inside the lock (`merge`), not a
//! document snapshot written back: a row another worker wrote after the plan was made is kept, and
//! a row the plan itself moves refuses by name when it changed in the meantime.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use clap::Parser;

use super::integrity::cells;
use super::merge::{Fingerprint, Rewrite, RowOp};
use super::{
    ARCHIVE_REL, BACKLOG_REL, CLOSED_STATES, Queue, extract_id, normalize_header, remove_pending,
};

/// One row to close.
#[derive(Clone, Debug)]
pub struct CloseItem {
    pub id: String,
    /// `resolved` or `discarded`.
    pub state: String,
    /// How it was resolved (or why it was discarded).
    pub note: String,
    /// Who proved it, when the ledger says: the reviewer and the hand-back it reviewed.
    pub proof: Option<String>,
}

/// A computed file change: the row operations, never a document to overwrite.
#[derive(Clone, Debug)]
pub struct Change {
    pub path: PathBuf,
    /// The file as the plan read it.
    pub before: String,
    /// The file the plan expects to write; the merge is recomputed at write time.
    pub after: String,
    /// What the write merges into the file it finds, addressed by row id.
    pub rewrite: Rewrite,
    /// The fingerprint of the file at plan time.
    pub fingerprint: Fingerprint,
}

/// What [`plan`] computed.
#[derive(Debug)]
pub struct Plan {
    /// Writes in the order they must happen: archives, active queues, documents.
    pub changes: Vec<Change>,
    /// The archive row of every closed id.
    pub rows: Vec<(String, String)>,
    /// Things a human still has to look at.
    pub warnings: Vec<String>,
    /// GB-673: the mother check each discarded note went through, one line per mother.
    pub checks: Vec<String>,
    queues: Vec<(Queue, PathBuf)>,
}

// The plan reports the shared shape: rows, changes, warnings, queues and checks.
super::queue_plan!(Plan);

/// A header-led id table: header names and the line index of its last row.
struct IdTable {
    header: Vec<String>,
    last: usize,
}

/// The last table of `lines` whose header starts with `ID`.
fn id_table(lines: &[String]) -> Option<IdTable> {
    let mut found = None;
    let mut i = 0;
    while i < lines.len() {
        let c = cells(&lines[i]);
        let is_header = lines[i].trim_start().starts_with('|')
            && c.first().is_some_and(|f| normalize_header(f) == "id");
        if !is_header {
            i += 1;
            continue;
        }
        let mut last = i;
        while last + 1 < lines.len() && lines[last + 1].trim_start().starts_with('|') {
            last += 1;
        }
        found = Some(IdTable {
            header: c.iter().map(|h| normalize_header(h)).collect(),
            last,
        });
        i = last + 1;
    }
    found
}

/// Line indexes of the rows whose first cell is exactly `id`.
pub(super) fn rows_of(lines: &[String], id: &str, prefix: &str) -> Vec<usize> {
    lines
        .iter()
        .enumerate()
        .filter(|(_, l)| l.trim_start().starts_with('|'))
        .filter(|(_, l)| {
            cells(l)
                .first()
                .and_then(|c| extract_id(c, prefix))
                .is_some_and(|f| f == id)
        })
        .map(|(i, _)| i)
        .collect()
}

pub(super) fn clean_note(note: &str) -> String {
    note.replace('|', "/")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .trim_end_matches('.')
        .to_string()
}

/// Builds the archive row from the active row, column by column, following the archive header.
fn archive_row(
    archive_header: &[String],
    active_header: &[String],
    active: &[String],
    item: &CloseItem,
    date: &str,
) -> String {
    let from = |names: &[&str]| -> Option<String> {
        active_header
            .iter()
            .position(|h| names.contains(&h.as_str()))
            .and_then(|i| active.get(i))
            .cloned()
    };
    let note = clean_note(&item.note);
    let proof = item
        .proof
        .as_deref()
        .map(clean_note)
        .filter(|p| !p.is_empty())
        .map(|p| format!(" Proof: {p}."))
        .unwrap_or_default();
    let origin = from(&["origin", "origem"]).unwrap_or_default();
    let out: Vec<String> = archive_header
        .iter()
        .map(|h| match h.as_str() {
            "id" => from(&["id"]).unwrap_or_default(),
            "item" => {
                let mut text = from(&["item"]).unwrap_or_default();
                for open in ["Status: open.", "Status: in progress.", "Status: blocked."] {
                    text = text.replace(open, "Status: closed.");
                }
                let recurrence = from(&["recurrence", "recorrência", "recorrencia"]);
                if let Some(rec) = recurrence.filter(|rec| rec.chars().any(|c| c.is_ascii_digit()))
                {
                    text = format!("{text} Recurrence: {rec}.");
                }
                format!("{text} Closed {date} ({}): {note}.{proof}", item.state)
            }
            "ref" => from(&["ref"]).unwrap_or_default(),
            "sev" | "severity" | "severidade" => {
                from(&["sev", "severity", "severidade"]).unwrap_or_default()
            }
            "state" | "estado" => item.state.clone(),
            "closed" | "fechado" => date.to_string(),
            "origin / closed" => format!("{origin}; closed {date}"),
            "recurred-by" | "recurred by" | "recorrido por" => "—".to_string(),
            other => from(&[other]).unwrap_or_else(|| "—".to_string()),
        })
        .collect();
    format!("| {} |", out.join(" | "))
}

/// Markdown documents under `root`, skipping Syncthing history.
fn documents(root: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = crate::baseline::build_file_walker(root)
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("md"))
        .filter(|p| {
            let s = p.to_string_lossy();
            !s.contains("/.stversions/") && !s.contains("/.smart-env/")
        })
        .collect();
    out.sort();
    out
}

/// Computes every change needed to close `items` under `root`; writes nothing.
pub fn plan(root: &Path, items: &[CloseItem], date: &str) -> Result<Plan, String> {
    if items.is_empty() {
        return Err("no id to close".to_string());
    }
    if chrono::NaiveDate::parse_from_str(date, "%Y-%m-%d").is_err() {
        return Err(format!("--date '{date}' is not YYYY-MM-DD"));
    }
    // One spelling per row: `GB-1`, `gb-001` and `GB-001` name the same row of the queue.
    let items: Vec<CloseItem> = items
        .iter()
        .map(|item| {
            super::ids::canonical(&item.id)
                .map(|id| CloseItem {
                    id,
                    state: item.state.clone(),
                    note: item.note.clone(),
                    proof: item.proof.clone(),
                })
                .map_err(|e| e.to_string())
        })
        .collect::<Result<_, String>>()?;
    let mut seen = BTreeSet::new();
    // GB-673: a discarded note names the row that absorbs it; that id is resolved before anything
    // is planned, so a mother that closed, vanished or cannot absorb refuses the whole batch.
    let checks = super::mother::check(root, &items)?;
    // One entry per queue: what it read, and the row operations the write will merge.
    let mut files: BTreeMap<String, super::QueueFiles> = BTreeMap::new();
    let mut rows = Vec::new();
    let mut warnings = Vec::new();

    for item in &items {
        let id = item.id.clone();
        if !seen.insert(id.clone()) {
            return Err(format!("{id} is listed twice"));
        }
        if !CLOSED_STATES.contains(&item.state.as_str()) {
            return Err(format!(
                "{id}: state '{}' is not 'resolved' or 'discarded'",
                item.state
            ));
        }
        if clean_note(&item.note).is_empty() {
            return Err(format!("{id}: a closing note is mandatory"));
        }
        let f = super::files_for(root, &mut files, &id)?;
        let prefix = f.read.queue.prefix.clone();
        let active = &mut f.read.active_lines;
        let archive = &mut f.read.archive_lines;

        let archived = rows_of(archive, &id, &prefix);
        if let Some(i) = archived.first() {
            return Err(format!(
                "{id} is already in {ARCHIVE_REL} (line {}); nothing written",
                i + 1
            ));
        }
        let found = rows_of(active, &id, &prefix);
        let at = match found.as_slice() {
            [one] => *one,
            [] => {
                let active_text = active.join("\n");
                let archive_text = archive.join("\n");
                return Err(super::ids::absent(
                    &id,
                    BACKLOG_REL,
                    &[&active_text, &archive_text],
                ));
            }
            many => {
                let lines: Vec<String> = many.iter().map(|i| (i + 1).to_string()).collect();
                return Err(format!(
                    "{id} identifies {} rows of {BACKLOG_REL} (lines {}): renumber first; nothing written",
                    many.len(),
                    lines.join(", ")
                ));
            }
        };
        // The header that governs this row is the nearest one above it.
        let active_header = super::governing_header(active.as_slice(), at, id.as_str())?;
        let row = super::row_cells(active, at, &active_header, &id)?;
        let table = id_table(archive)
            .ok_or_else(|| format!("{id}: {ARCHIVE_REL} has no '| ID |' table; nothing written"))?;
        let new_row = archive_row(&table.header, &active_header, &row, item, date);
        archive.insert(table.last + 1, new_row.clone());
        let expect = active.remove(at);
        f.append.push(RowOp::Append {
            prefix: prefix.clone(),
            new: new_row.clone(),
        });
        f.remove.push(RowOp::Remove {
            id: id.clone(),
            expect: expect.clone(),
        });
        let rec = active_header
            .iter()
            .position(|h| h.starts_with("recurr") || h.starts_with("recorr"))
            .and_then(|i| row.get(i))
            .filter(|c| c.chars().any(|c| c.is_ascii_digit()));
        if let Some(rec) = rec {
            warnings.push(format!(
                "{id} recurred from {rec}: check the 'Recurred-by' cell of that archived row"
            ));
        }
        rows.push((id, new_row));
    }

    let ids: Vec<String> = rows.iter().map(|(i, _)| i.clone()).collect();
    let mut archives = Vec::new();
    let mut actives = Vec::new();
    let mut docs = Vec::new();
    let mut handled = BTreeSet::new();
    let mut queues = Vec::new();
    for f in files.into_values() {
        let apath = f.read.dir.join(BACKLOG_REL);
        let hpath = f.read.dir.join(ARCHIVE_REL);
        // The queue files may carry their own `pending:` frontmatter: take the closed ids off it
        // in the same write, and only those the plan saw there.
        let queued = |text: &str| super::merge::present_pending(text, &ids);
        archives.push(Change {
            path: hpath.clone(),
            after: remove_pending(&f.read.archive_lines.join("\n"), &ids)
                .unwrap_or_else(|| f.read.archive_lines.join("\n")),
            before: f.read.archive.text.clone(),
            fingerprint: f.read.archive.fingerprint.clone(),
            rewrite: Rewrite {
                rows: f.append,
                drop_pending: queued(&f.read.archive.text),
                add_pending: Vec::new(),
            },
        });
        actives.push(Change {
            path: apath.clone(),
            after: remove_pending(&f.read.active_lines.join("\n"), &ids)
                .unwrap_or_else(|| f.read.active_lines.join("\n")),
            before: f.read.active.text.clone(),
            fingerprint: f.read.active.fingerprint.clone(),
            rewrite: Rewrite {
                rows: f.remove,
                drop_pending: queued(&f.read.active.text),
                add_pending: Vec::new(),
            },
        });
        handled.insert(apath);
        handled.insert(hpath);
        queues.push((f.read.queue, f.read.dir));
    }
    let mut candidates = documents(root);
    for (_, dir) in &queues {
        candidates.extend(documents(dir));
    }
    candidates.sort();
    candidates.dedup();
    for path in candidates {
        if handled.contains(&path) {
            continue;
        }
        let Ok(before) = fs::read_to_string(&path) else {
            continue;
        };
        match remove_pending(&before, &ids) {
            Some(after) if after != before => {
                let drop = super::merge::present_pending(&before, &ids);
                docs.push(Change {
                    fingerprint: Fingerprint::for_text(&path, &before),
                    path,
                    before,
                    after,
                    rewrite: Rewrite::drop_pending(drop),
                });
            }
            Some(_) => {}
            None => warnings.push(format!(
                "{}: block-style `pending:` list, remove the closed ids by hand",
                path.display()
            )),
        }
    }
    let mut changes = archives;
    changes.extend(actives);
    changes.extend(docs);
    Ok(Plan {
        changes,
        rows,
        warnings,
        checks,
        queues,
    })
}

/// Writes the plan. Every rewrite is merged into the file read on disk first, so a refusal leaves
/// every file untouched and a row another worker wrote is kept; on a write failure the files
/// already written are restored.
pub fn apply(plan: &Plan) -> Result<Vec<String>, String> {
    super::merge::write_plan(&plan.changes)
}

#[derive(Parser, Debug)]
#[command(
    name = "stenio backlog close",
    about = "Move rows from backlog.md to backlog-archive.md and drop their ids from every `pending:` list",
    after_help = "Batch file: one row per line, TAB separated: ID<TAB>note  or  ID<TAB>state<TAB>note.\nLines starting with '#' are ignored. All ids are validated before the first write.\nWith --state discarded the first id the note names (row:<ID> first) is the mother: it must exist in\nbacklog.md or backlog-archive.md, be open, and be class D, R or J, or nothing is written."
)]
struct CloseArgs {
    /// Ids that share --state and --note, e.g. GB-008 GB-138
    ids: Vec<String>,
    #[arg(
        long,
        default_value = "resolved",
        value_parser = ["resolved", "discarded"],
        help = "resolved or discarded (an active state belongs to `stenio backlog set-state`)"
    )]
    state: String,
    #[arg(
        long,
        help = "How it was resolved (with proof) or why it was discarded"
    )]
    note: Option<String>,
    #[arg(long, help = "Batch file with one id per line (see below)")]
    file: Option<PathBuf>,
    #[arg(long, help = "Closing date YYYY-MM-DD (default: today)")]
    date: Option<String>,
    #[arg(
        long,
        help = "Vault or repository root (default: the vault found from the cwd)"
    )]
    path: Option<PathBuf>,
    #[arg(long)]
    dry_run: bool,
    #[arg(
        long,
        help = "Owner only, at a terminal: resolve rows that have no receipt (recorded as unverified)"
    )]
    without_receipt: bool,
    #[arg(
        long,
        help = "Ledger worker id (or $STENIO_HUB_WORKER): needed while that worker holds a backlog:<prefix>:write claim"
    )]
    worker: Option<String>,
}

super::queue_args!(CloseArgs);

/// Parses the batch file format of `--file`.
pub fn parse_batch(text: &str, default_state: &str) -> Result<Vec<CloseItem>, String> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split('\t').map(str::trim).collect();
        let (id, state, note) = match parts.as_slice() {
            [id, note] => (*id, default_state, *note),
            [id, state, note] => (*id, *state, *note),
            _ => {
                return Err(format!(
                    "batch line {}: expected ID<TAB>note or ID<TAB>state<TAB>note",
                    n + 1
                ));
            }
        };
        out.push(CloseItem {
            id: id.to_string(),
            state: state.to_string(),
            note: note.to_string(),
            proof: None,
        });
    }
    Ok(out)
}

fn collect_items(a: &CloseArgs) -> Result<Vec<CloseItem>, String> {
    let mut items = Vec::new();
    if let Some(file) = &a.file {
        let text =
            fs::read_to_string(file).map_err(|e| format!("cannot read {}: {e}", file.display()))?;
        items.extend(parse_batch(&text, &a.state)?);
    }
    if !a.ids.is_empty() {
        let note = a
            .note
            .clone()
            .ok_or_else(|| "--note is mandatory with ids on the command line".to_string())?;
        items.extend(a.ids.iter().map(|id| CloseItem {
            id: id.clone(),
            state: a.state.clone(),
            note: note.clone(),
            proof: None,
        }));
    }
    items
        .into_iter()
        .map(|item| {
            super::ids::canonical(&item.id)
                .map(|id| CloseItem { id, ..item })
                .map_err(|e| e.to_string())
        })
        .collect()
}

/// GB-475: a row is resolved only on a receipt; one without it may be discarded (and is reported
/// as unverified), or resolved by the owner at a terminal.
pub fn proven(
    items: &[CloseItem],
    unverified: &[String],
    without_receipt: bool,
    owner: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let bare: Vec<&str> = items
        .iter()
        .filter(|i| i.state == "resolved" && unverified.contains(&i.id))
        .map(|i| i.id.as_str())
        .collect();
    if bare.is_empty() {
        return Ok(());
    }
    if without_receipt {
        return owner();
    }
    Err(format!(
        "no_receipt: {} cannot be closed as resolved without a replay receipt; nothing written. \
         Run `stenio hub receipt --worker <id> --row <ID> --tree <dir> -- <command>`, or leave \
         the row open and hand it back partial or needs-owner",
        bare.join(", ")
    ))
}

/// Entry point of `stenio backlog close`. Exit codes: 0 done, 1 refused, 2 usage, 3 ledger unavailable.
pub fn run_cli(argv: &[String]) -> i32 {
    run(argv).unwrap_or_else(|code| code)
}

/// The verb itself: `Err(code)` is the exit code a refusal returns.
fn run(argv: &[String]) -> Result<i32, i32> {
    let (a, root, date, mut items, prefixes) = super::head(argv, collect_items, |i| i.id.clone())?;
    // GB-354: a recorded proof that the tree has left behind does not close a row.
    let ids: Vec<String> = items.iter().map(|i| i.id.clone()).collect();
    let gate = match crate::hub::receipt::refuse_invalid(&ids) {
        Ok(found) => found.unwrap_or_default(),
        Err(e) => {
            eprintln!("{e}");
            return Err(e.exit_code());
        }
    };
    // The archive names who proved the row and the hand-back it reviewed, read from the ledger and
    // never from the note the caller wrote.
    for item in &mut items {
        item.proof = gate.proofs.get(&item.id).cloned();
    }
    let unverified = gate.unverified;
    // `super::head` already refused a queue another worker holds, before anything was read.
    if let Err(why) = proven(&items, &unverified, a.without_receipt, || {
        crate::gate::confirm_owner("UNVERIFIED")
    }) {
        eprintln!("{why}");
        return Err(1);
    }
    for id in &unverified {
        println!("unverified {id}: no replay receipt, the note is the only proof");
    }
    if let Some(code) = super::refuse_outside(&root, &prefixes) {
        return Err(code);
    }
    // Planned and applied under one lock, so no other writer changes a file in between.
    let (p, notes) = super::commit(
        &root,
        &prefixes,
        a.worker.as_deref(),
        a.dry_run,
        || plan(&root, &items, &date),
        apply,
    )?;
    let verb = if a.dry_run { "would close" } else { "closed" };
    let open = super::print_report(&root, verb, a.dry_run, &notes, &p, |_| Vec::new());
    if !a.dry_run {
        println!(
            "{} row(s) moved; {open} audit finding(s) on them",
            p.rows.len()
        );
    }
    Ok(0)
}
