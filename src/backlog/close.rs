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
use super::merge::{Fingerprint, Rewrite, RowOp, Snapshot};
use super::{
    ARCHIVE_REL, BACKLOG_REL, CLOSED_STATES, Queue, audit_queue, extract_id, normalize_header,
    registry, remove_pending, resolve_queue_dir,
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
    /// The newest receipt of this row only cites a reference, so the close is `provisional`
    /// (GB-776): the acceptance was never exercised, and the archive must not read as proven.
    pub provisional: bool,
}

/// What a close appends when its receipt only cited a reference (GB-776). `backlog drift` counts
/// the closes that carry it apart from the proven ones.
pub const PROVISIONAL: &str = "[provisional: citation receipt]";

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

/// One queue as the plan read it, with the row operations the write must merge.
struct QueueFiles {
    queue: Queue,
    dir: PathBuf,
    active: Snapshot,
    active_lines: Vec<String>,
    archive: Snapshot,
    archive_lines: Vec<String>,
    remove: Vec<RowOp>,
    append: Vec<RowOp>,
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
    // A close the ledger only let through on a citation says so in the row itself: the drift
    // report reads this marker back and counts those closes apart from the proven ones (GB-776).
    let marker = if item.provisional {
        format!(" {PROVISIONAL}")
    } else {
        String::new()
    };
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
                if let Some(rec) = from(&["recurrence", "recorrência", "recorrencia"]) {
                    if rec.chars().any(|c| c.is_ascii_digit()) {
                        text = format!("{text} Recurrence: {rec}.");
                    }
                }
                format!(
                    "{text} Closed {date} ({}): {note}.{proof}{marker}",
                    item.state
                )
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

/// A row a wave could not close, and the reason its own check gave.
#[derive(Clone, Debug)]
pub struct Skip {
    pub id: String,
    pub why: String,
}

/// What placing one row produced.
struct Placed {
    row: String,
    warning: Option<String>,
    check: Vec<String>,
}

/// Validates one row and places it in the in-memory queue files; mutates nothing before the last
/// check passes.
///
/// Every refusal here concerns this row alone, so a wave can leave it open and close the others.
/// `with_mother` runs GB-673's mother check for this row — a wave pays one row for a bad mother —
/// where [`plan`] checks every mother of the batch once and before anything else.
fn place(
    root: &Path,
    item: &CloseItem,
    id: &str,
    date: &str,
    files: &mut BTreeMap<String, QueueFiles>,
    discarding: &[String],
    with_mother: bool,
) -> Result<Placed, String> {
    if !CLOSED_STATES.contains(&item.state.as_str()) {
        return Err(format!(
            "{id}: state '{}' is not 'resolved' or 'discarded'",
            item.state
        ));
    }
    if clean_note(&item.note).is_empty() {
        return Err(format!("{id}: a closing note is mandatory"));
    }
    let check = if with_mother {
        super::mother::check_one(root, item, discarding)?
    } else {
        Vec::new()
    };
    let q = registry()
        .into_iter()
        .find(|q| extract_id(id, &q.prefix).is_some())
        .ok_or_else(|| format!("{id}: no queue has this prefix (backlog-queues.toml)"))?;
    if !files.contains_key(&q.prefix) {
        let dir = resolve_queue_dir(root, &q)
            .ok_or_else(|| format!("{id}: queue {} not found under {}", q.name, root.display()))?;
        let active = Snapshot::read(&dir.join(BACKLOG_REL))?;
        let archive = Snapshot::read(&dir.join(ARCHIVE_REL))?;
        files.insert(
            q.prefix.clone(),
            QueueFiles {
                active_lines: active.text.split('\n').map(str::to_string).collect(),
                archive_lines: archive.text.split('\n').map(str::to_string).collect(),
                active,
                archive,
                remove: Vec::new(),
                append: Vec::new(),
                queue: q.clone(),
                dir,
            },
        );
    }
    let Some(f) = files.get_mut(&q.prefix) else {
        return Err(format!("{id}: queue not loaded"));
    };
    let active = &mut f.active_lines;
    let archive = &mut f.archive_lines;

    let archived = rows_of(archive, id, &q.prefix);
    if let Some(i) = archived.first() {
        return Err(format!(
            "{id} is already in {ARCHIVE_REL} (line {}); nothing written",
            i + 1
        ));
    }
    let found = rows_of(active, id, &q.prefix);
    let at = match found.as_slice() {
        [one] => *one,
        [] => {
            let active_text = active.join("\n");
            let archive_text = archive.join("\n");
            return Err(super::ids::absent(
                id,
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
    let active_header = super::governing_header(active.as_slice(), at, id)?;
    let row = cells(&active[at]);
    if row.len() != active_header.len() {
        return Err(format!(
            "{id}: line {} has {} cells, the header has {} (an unescaped '|'?); fix the row first; nothing written",
            at + 1,
            row.len(),
            active_header.len()
        ));
    }
    let table = id_table(archive)
        .ok_or_else(|| format!("{id}: {ARCHIVE_REL} has no '| ID |' table; nothing written"))?;
    let new_row = archive_row(&table.header, &active_header, &row, item, date);
    archive.insert(table.last + 1, new_row.clone());
    let expect = active.remove(at);
    f.append.push(RowOp::Append {
        prefix: q.prefix.clone(),
        new: new_row.clone(),
    });
    f.remove.push(RowOp::Remove {
        id: id.to_string(),
        expect,
    });
    let warning = active_header
        .iter()
        .position(|h| h.starts_with("recurr") || h.starts_with("recorr"))
        .and_then(|i| row.get(i))
        .filter(|c| c.chars().any(|c| c.is_ascii_digit()))
        .map(|rec| {
            format!("{id} recurred from {rec}: check the 'Recurred-by' cell of that archived row")
        });
    Ok(Placed {
        row: new_row,
        warning,
        check,
    })
}

/// Plans every row; `skip` decides what one row's refusal costs.
///
/// Without `skip` the batch is all-or-nothing: the first refusal is the plan's error (GB-252).
/// With `skip` the row is reported and the others are planned — a wave closes what passed and
/// says what it left open.
fn plan_each(
    root: &Path,
    items: &[CloseItem],
    date: &str,
    skip: bool,
) -> Result<(Plan, Vec<Skip>), String> {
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
                    provisional: item.provisional,
                })
                .map_err(|e| e.to_string())
        })
        .collect::<Result<_, String>>()?;
    let discarding: Vec<String> = items
        .iter()
        .filter(|i| i.state == "discarded")
        .map(|i| i.id.clone())
        .collect();
    // GB-673: a discarded note names the row that absorbs it; that id is resolved before anything
    // is planned, so a mother that closed, vanished or cannot absorb refuses the whole batch.
    // A wave checks one row at a time instead, so a bad mother costs only that row.
    let mut checks = if skip {
        Vec::new()
    } else {
        super::mother::check(root, &items)?
    };
    // One entry per queue: what it read, and the row operations the write will merge.
    let mut files: BTreeMap<String, QueueFiles> = BTreeMap::new();
    let mut rows = Vec::new();
    let mut warnings = Vec::new();
    let mut skipped: Vec<Skip> = Vec::new();
    let mut seen = BTreeSet::new();

    for item in &items {
        let id = item.id.clone();
        if !seen.insert(id.clone()) {
            return Err(format!("{id} is listed twice"));
        }
        match place(root, item, &id, date, &mut files, &discarding, skip) {
            Ok(placed) => {
                rows.push((id, placed.row));
                warnings.extend(placed.warning);
                checks.extend(placed.check);
            }
            Err(why) if skip => skipped.push(Skip { id, why }),
            Err(why) => return Err(why),
        }
    }

    let ids: Vec<String> = rows.iter().map(|(i, _)| i.clone()).collect();
    let mut archives = Vec::new();
    let mut actives = Vec::new();
    let mut docs = Vec::new();
    let mut handled = BTreeSet::new();
    let mut queues = Vec::new();
    for f in files.into_values() {
        let apath = f.dir.join(BACKLOG_REL);
        let hpath = f.dir.join(ARCHIVE_REL);
        // The queue files may carry their own `pending:` frontmatter: take the closed ids off it
        // in the same write, and only those the plan saw there.
        let queued = |text: &str| super::merge::present_pending(text, &ids);
        archives.push(Change {
            path: hpath.clone(),
            after: remove_pending(&f.archive_lines.join("\n"), &ids)
                .unwrap_or_else(|| f.archive_lines.join("\n")),
            before: f.archive.text.clone(),
            fingerprint: f.archive.fingerprint.clone(),
            rewrite: Rewrite {
                rows: f.append,
                drop_pending: queued(&f.archive.text),
                add_pending: Vec::new(),
            },
        });
        actives.push(Change {
            path: apath.clone(),
            after: remove_pending(&f.active_lines.join("\n"), &ids)
                .unwrap_or_else(|| f.active_lines.join("\n")),
            before: f.active.text.clone(),
            fingerprint: f.active.fingerprint.clone(),
            rewrite: Rewrite {
                rows: f.remove,
                drop_pending: queued(&f.active.text),
                add_pending: Vec::new(),
            },
        });
        handled.insert(apath);
        handled.insert(hpath);
        queues.push((f.queue, f.dir));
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
    Ok((
        Plan {
            changes,
            rows,
            warnings,
            checks,
            queues,
        },
        skipped,
    ))
}

/// Computes every change needed to close `items` under `root`; writes nothing.
///
/// All-or-nothing: one row that fails its own check refuses the batch (GB-252).
pub fn plan(root: &Path, items: &[CloseItem], date: &str) -> Result<Plan, String> {
    plan_each(root, items, date, false).map(|(plan, _)| plan)
}

/// Computes what a wave can close and what it must leave open; writes nothing, takes no lock.
///
/// A row that fails its own check is a [`Skip`] and costs nothing to the others. A refusal that
/// belongs to the file rather than to a row — an empty batch, a repeated id, an invalid date — is
/// still an error, because leaving "the file" open would say nothing.
pub fn plan_wave(
    root: &Path,
    items: &[CloseItem],
    date: &str,
) -> Result<(Plan, Vec<Skip>), String> {
    plan_each(root, items, date, true)
}

/// Writes the plan. Every rewrite is merged into the file read on disk first, so a refusal leaves
/// every file untouched and a row another worker wrote is kept; on a write failure the files
/// already written are restored (`merge::write_plan` — one implementation for close and reopen).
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
            provisional: false,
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
            provisional: false,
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
    let a = match CloseArgs::try_parse_from(argv) {
        Ok(a) => a,
        Err(e) => return crate::util::usage_exit(&e),
    };
    let root = crate::opportunity::vault_root(a.path.as_deref());
    let date = a
        .date
        .clone()
        .unwrap_or_else(|| chrono::Local::now().format("%Y-%m-%d").to_string());
    let mut items = match collect_items(&a) {
        Ok(items) => items,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    let mut prefixes: Vec<String> = items
        .iter()
        .filter_map(|i| i.id.split_once('-'))
        .map(|(prefix, _)| prefix.trim().to_uppercase())
        .collect();
    prefixes.sort();
    prefixes.dedup();
    // GB-354: a recorded proof that the tree has left behind does not close a row.
    let ids: Vec<String> = items.iter().map(|i| i.id.clone()).collect();
    let gate = match crate::hub::receipt::refuse_invalid(&ids) {
        Ok(found) => found.unwrap_or_default(),
        Err(e) => {
            eprintln!("{e}");
            return e.exit_code();
        }
    };
    // The archive names who proved the row and the hand-back it reviewed, read from the ledger and
    // never from the note the caller wrote. A row whose receipt only cites a reference closes as
    // `provisional` (GB-776): the archive and the drift count both say the acceptance was not
    // exercised, instead of reading as proven.
    for item in &mut items {
        item.proof = gate.proofs.get(&item.id).cloned();
        item.provisional = gate.cited.contains(&item.id);
    }
    let cited = gate.cited;
    let unverified = gate.unverified;
    // A queue another worker holds is said first.
    if let Err(e) = crate::hub::guard::guarded(&root, &prefixes, a.worker.as_deref(), true, || {
        Ok(((), crate::hub::guard::Written::default()))
    }) {
        eprintln!("{}", crate::hub::guard::failure_text(&e));
        return e.exit_code();
    }
    if let Err(why) = proven(&items, &unverified, a.without_receipt, || {
        crate::gate::confirm_owner("UNVERIFIED")
    }) {
        eprintln!("{why}");
        return 1;
    }
    for id in &unverified {
        println!("unverified {id}: no replay receipt, the note is the only proof");
    }
    for id in &cited {
        println!(
            "provisional {id}: the receipt cites a reference; it proves nothing about the \
             acceptance, and the row is recorded as provisional"
        );
    }
    if let Err(e) = super::outside::refuse_changed(&root, &prefixes) {
        eprintln!("{e}");
        return e.exit_code();
    }
    // Planned and applied under one lock, so no other writer changes a file in between.
    let written =
        crate::hub::guard::guarded(&root, &prefixes, a.worker.as_deref(), a.dry_run, || {
            let p = plan(&root, &items, &date)?;
            let notes = if a.dry_run { Vec::new() } else { apply(&p)? };
            let changed = crate::hub::guard::Written {
                rows: p.rows.iter().map(|(id, _)| id.clone()).collect(),
                files: p
                    .changes
                    .iter()
                    .filter(|c| c.before != c.after)
                    .map(|c| c.path.clone())
                    .collect(),
            };
            Ok(((p, notes), changed))
        });
    let (p, notes) = match written {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{}", crate::hub::guard::failure_text(&e));
            return e.exit_code();
        }
    };
    let verb = if a.dry_run { "would close" } else { "closed" };
    for note in &notes {
        println!("{note}");
    }
    for line in &p.checks {
        println!("check {line}");
    }
    for (id, row) in &p.rows {
        println!("{verb} {id}");
        if a.dry_run {
            println!("  {row}");
        }
    }
    for c in p.changes.iter().filter(|c| c.before != c.after) {
        let how = if a.dry_run { "would write" } else { "wrote" };
        println!("{how} {}", c.path.display());
    }
    for w in &p.warnings {
        println!("warning: {w}");
    }
    if !a.dry_run {
        let mut open = 0usize;
        for (q, dir) in &p.queues {
            let report = audit_queue(&root, dir, q);
            for v in report
                .violations
                .iter()
                .filter(|v| p.rows.iter().any(|(id, _)| v.snippet == *id))
            {
                open += 1;
                println!(
                    "audit: [{}] {}:{} {}",
                    v.rule_id, v.file_path, v.line_number, v.message
                );
            }
        }
        println!(
            "{} row(s) moved; {open} audit finding(s) on them",
            p.rows.len()
        );
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(header: &[&str]) -> Vec<String> {
        header.iter().map(|name| name.to_string()).collect()
    }

    fn row() -> Vec<String> {
        names(&[
            "**GB-001**",
            "the row",
            "[d](doc.md)",
            "🟡",
            "open",
            "2026-11-01",
            "—",
        ])
    }

    fn item(provisional: bool) -> CloseItem {
        CloseItem {
            id: "GB-001".to_string(),
            state: "resolved".to_string(),
            note: "the probe exits 1".to_string(),
            proof: None,
            provisional,
        }
    }

    #[test]
    fn a_close_on_a_citation_is_recorded_provisional() {
        let archive_header = names(&["id", "item", "ref", "sev", "state", "closed", "recurred-by"]);
        let active_header = names(&["id", "item", "ref", "sev", "state", "origin", "recurrence"]);
        let proven = archive_row(
            &archive_header,
            &active_header,
            &row(),
            &item(false),
            "2026-12-07",
        );
        assert!(
            proven.contains("Closed 2026-12-07 (resolved): the probe exits 1."),
            "{proven}"
        );
        assert!(
            !proven.contains(PROVISIONAL),
            "a replay close is proven: {proven}"
        );

        let cited = archive_row(
            &archive_header,
            &active_header,
            &row(),
            &item(true),
            "2026-12-07",
        );
        assert!(
            cited.contains(
                "Closed 2026-12-07 (resolved): the probe exits 1. [provisional: citation receipt]"
            ),
            "a citation close is provisional: {cited}"
        );
        // The marker rides inside the Item cell: the row keeps the archive's column count.
        assert_eq!(
            cited.matches('|').count(),
            proven.matches('|').count(),
            "{cited}"
        );
    }
}
