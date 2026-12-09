//! `stenio backlog reopen`: the inverse of `backlog close` (GB-769).
//!
//! A close is a claim about reality, so it is as reversible as it is claimable. Reopening moves
//! the row from `backlog-archive.md` back to `backlog.md` with its text intact, restores its
//! `State` to `open`, takes the id back to the `pending:` list of the document its `Ref` names,
//! and keeps the archive honest: the archived row stays where it is, keeps its closing date and
//! gains `Reopened <date>: <why>`. Its id cell becomes `**GB-184** (reopened)`, a tombstone that
//! no longer *claims* the id — the active row owns it again, so `DOC-BACKLOG-DRIFT` stays silent
//! and the next `backlog close` can archive the row a second time.
//!
//! A close whose proof still holds is not reopened: the receipt's command is re-run on the
//! current tree, and an exit 0 (with a `pass` verdict when the receipt has a stage) refuses the
//! whole batch naming the passing command. That is the counter-rule of `backlog-method.md` §10 —
//! the refusal names what the caller can do — and it is the only reason a reopen may be refused
//! besides a malformed or absent row.
//!
//! **Only a replay receipt may refuse (GB-776).** A receipt is judged by what its command can
//! prove: a test run, a probe, a `--explain` or a `gate` check exercises the acceptance, so it is
//! a `replay` and its exit 0 holds the close shut. A command that only looks up a commit, a pull
//! request or an id in prose is a `citation` (`git log --grep`, `git show`, `gh pr view`): it
//! exits 0 whether or not the acceptance holds, so it never runs and never refuses. The row comes
//! back, and both the archive note and the ledger event state `citation receipt: <command> proved
//! nothing about the acceptance`, because a reopen that hides why it was allowed repeats the lie
//! the close told.
//!
//! The write is all-or-nothing and merged by row id (`merge::write_plan`): the active queue is
//! written before the archive, so an interrupted run leaves the id in both files (drift, which is
//! visible) and never a tombstone with no live row (a lost row). `--why` is mandatory: the
//! archive note and the `backlog_reopen` ledger event carry the worker, the date, the disproving
//! command and its output.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use clap::Parser;
use serde_json::{Value, json};

use super::close::{Change, clean_note, rows_of};
use super::merge::{Rewrite, RowOp, Snapshot};
use super::{ARCHIVE_REL, BACKLOG_REL, Queue, add_pending, extract_id, extract_link, header_index};
use crate::hub::{HubResult, config, remote, store};

/// The ledger event that records why a close was undone.
pub const KIND: &str = "backlog_reopen";

/// One row to reopen.
#[derive(Clone, Debug)]
pub struct ReopenItem {
    pub id: String,
    /// What disproves the close: the command and its output, or the citation that fails.
    pub why: String,
}

/// The disproving command and what it printed, recorded with the row.
#[derive(Clone, Debug, Default)]
pub struct Evidence {
    /// The sentence the caller gave: what disproves the close.
    pub why: String,
    /// The command as the receipt stored it, or why there is none to run.
    pub command: String,
    /// Its exit code, when it ran here.
    pub exit: Option<i32>,
    /// The tail of what it printed.
    pub output: String,
    /// What the receipt's command can prove: `replay`, `citation`, or `none` for no receipt.
    pub class: String,
}

/// What one re-run of a receipt produced.
#[derive(Clone, Debug)]
pub struct Run {
    pub exit: i32,
    pub output: String,
}

/// What [`plan`] computed.
#[derive(Debug)]
pub struct Plan {
    /// Writes in the order they must happen: active queues, archives, documents.
    pub changes: Vec<Change>,
    /// The row that returned to `backlog.md`, id and text.
    pub rows: Vec<(String, String)>,
    /// The evidence recorded with every row.
    pub evidence: Vec<(String, Evidence)>,
    /// Things a human still has to look at.
    pub warnings: Vec<String>,
    /// A reopen has no check line to print; the field keeps the report shape shared with close.
    pub checks: Vec<String>,
    queues: Vec<(Queue, PathBuf)>,
}

// The plan reports the shared shape: rows, changes, warnings, queues and checks.
super::queue_plan!(Plan);

/// True for an id token such as `GB-184`.
fn is_id(text: &str) -> bool {
    let Some((prefix, digits)) = text.split_once('-') else {
        return false;
    };
    (2..=4).contains(&prefix.len())
        && prefix.chars().all(|c| c.is_ascii_uppercase())
        && !digits.is_empty()
        && digits.chars().all(|c| c.is_ascii_digit())
}

/// True for `YYYY-MM-DD`.
fn is_date(text: &str) -> bool {
    text.len() == 10
        && text.as_bytes().iter().enumerate().all(|(i, b)| {
            if i == 4 || i == 7 {
                *b == b'-'
            } else {
                b.is_ascii_digit()
            }
        })
}

/// Where the closing sentence `close` appended starts, if the item carries one.
fn closed_at(text: &str) -> Option<usize> {
    let mut found = None;
    for (at, _) in text.match_indices(" Closed ") {
        let rest = text.get(at + 1..).unwrap_or_default();
        let Some(date) = rest.get(7..17) else {
            continue;
        };
        let shaped = date.as_bytes().iter().enumerate().all(|(i, b)| {
            if i == 4 || i == 7 {
                *b == b'-'
            } else {
                b.is_ascii_digit()
            }
        });
        let tail = rest.get(17..).unwrap_or_default();
        if shaped && (tail.starts_with(" (resolved): ") || tail.starts_with(" (discarded): ")) {
            found = Some(at);
        }
    }
    found
}

/// The trailing ` Recurrence: GB-007.` a close folded into the item, with its offset.
fn recurrence_at(text: &str) -> Option<(usize, String)> {
    let at = text.rfind(" Recurrence: ")?;
    let tail = text
        .get(at + " Recurrence: ".len()..)?
        .trim_end_matches('.')
        .trim();
    // A close appends its own recurrence last; an item that quotes one mid-sentence keeps it.
    if !text.ends_with('.') || !is_id(tail) {
        return None;
    }
    Some((at, tail.to_string()))
}

/// The item text as it read before `close` wrote it, and the recurrence that close folded into
/// it. Everything the close did not add is returned byte for byte.
fn restore(text: &str) -> (String, Option<String>) {
    let mut text = text.to_string();
    let mut recurrence = None;
    if let Some(at) = closed_at(&text) {
        text.truncate(at);
    }
    if let Some((at, id)) = recurrence_at(&text) {
        text.truncate(at);
        recurrence = Some(id);
    }
    (text.replace("Status: closed.", "Status: open."), recurrence)
}

/// The active row rebuilt from the archived one, column by column, following the active header.
fn restored_row(
    active_header: &[String],
    archive_header: &[String],
    archived: &[String],
    id: &str,
    item: &str,
    recurrence: Option<&str>,
) -> Result<String, String> {
    let from = |names: &[&str]| -> Option<String> {
        archive_header
            .iter()
            .position(|h| names.contains(&h.as_str()))
            .and_then(|i| archived.get(i))
            .cloned()
    };
    if archive_header
        .iter()
        .position(|h| h == "item")
        .and_then(|i| archived.get(i))
        .is_none()
    {
        return Err(format!(
            "{id}: the {ARCHIVE_REL} row has no Item cell; nothing written"
        ));
    }
    let origin = from(&["origin / closed", "origin", "origem"])
        .map(|cell| match cell.split_once("; closed ") {
            Some((origin, _)) => origin.trim().to_string(),
            // A row written by hand may carry the closing date alone under `Origin / Closed`.
            None if is_date(cell.trim()) => String::new(),
            None => cell.trim().to_string(),
        })
        .filter(|cell| !cell.is_empty())
        .unwrap_or_else(|| "—".to_string());
    let out: Vec<String> = active_header
        .iter()
        .map(|h| match h.as_str() {
            "id" => from(&["id"]).unwrap_or_else(|| id.to_string()),
            "item" | "description" | "title" => item.to_string(),
            "ref" => from(&["ref"]).unwrap_or_default(),
            "sev" | "severity" | "severidade" => {
                from(&["sev", "severity", "severidade"]).unwrap_or_else(|| "—".to_string())
            }
            "state" | "estado" => "open".to_string(),
            "origin" | "origem" => origin.clone(),
            "recurrence" | "recorrência" | "recorrencia" => recurrence
                .map(str::to_string)
                .unwrap_or_else(|| "—".to_string()),
            "closed" | "fechado" | "recurred-by" | "recurred by" | "recorrido por" => {
                "—".to_string()
            }
            other => from(&[other]).unwrap_or_else(|| "—".to_string()),
        })
        .collect();
    Ok(format!("| {} |", out.join(" | ")))
}

/// Computes every change needed to reopen `items` under `root`; writes nothing.
pub fn plan(
    root: &Path,
    items: &[ReopenItem],
    date: &str,
    evidence: &BTreeMap<String, Evidence>,
) -> Result<Plan, String> {
    if items.is_empty() {
        return Err("no id to reopen".to_string());
    }
    if chrono::NaiveDate::parse_from_str(date, "%Y-%m-%d").is_err() {
        return Err(format!("--date '{date}' is not YYYY-MM-DD"));
    }
    let mut seen = BTreeSet::new();
    let mut files: BTreeMap<String, super::QueueFiles> = BTreeMap::new();
    let mut rows = Vec::new();
    let mut warnings = Vec::new();
    // document path -> ids that go back to its `pending:` list
    let mut docs: BTreeMap<PathBuf, Vec<String>> = BTreeMap::new();

    for item in items {
        let id = item.id.trim().to_uppercase();
        let why = clean_note(&item.why);
        if why.is_empty() {
            return Err(format!(
                "{id}: --why is mandatory: say what disproves the close (the command and what it \
                 printed, or the citation that fails)"
            ));
        }
        if !seen.insert(id.clone()) {
            return Err(format!("{id} is listed twice"));
        }
        let f = super::files_for(root, &mut files, &id)?;
        let prefix = f.read.queue.prefix.clone();
        if let Some(at) = rows_of(&f.read.active_lines, &id, &prefix).first() {
            return Err(format!(
                "{id} is already in {BACKLOG_REL} (line {}); nothing written",
                at + 1
            ));
        }
        let found = rows_of(&f.read.archive_lines, &id, &prefix);
        let at = match found.as_slice() {
            [one] => *one,
            [] => {
                return Err(format!(
                    "{id} is not in {ARCHIVE_REL}; nothing written. Only an archived row reopens: \
                     new work enters with `stenio opportunity add`"
                ));
            }
            many => {
                let lines: Vec<String> = many.iter().map(|i| (i + 1).to_string()).collect();
                return Err(format!(
                    "{id} identifies {} rows of {ARCHIVE_REL} (lines {}): renumber first; nothing written",
                    many.len(),
                    lines.join(", ")
                ));
            }
        };
        let header = super::governing_header(&f.read.archive_lines, at, id.as_str())?;
        let row = super::row_cells(&f.read.archive_lines, at, &header, &id)?;
        let item_col = header_index(&header, &["item", "description", "title"])
            .ok_or_else(|| format!("{id}: no Item column in {ARCHIVE_REL}; nothing written"))?;
        let id_col = header_index(&header, &["id"])
            .ok_or_else(|| format!("{id}: no ID column in {ARCHIVE_REL}; nothing written"))?;
        let (item_text, recurrence) = restore(&row[item_col]);
        let point = super::merge::insert_point(&f.read.active_lines, &prefix).ok_or_else(|| {
            format!("{id}: {BACKLOG_REL} has no table to receive the row; nothing written")
        })?;
        let active_header = super::governing_header(&f.read.active_lines, point, id.as_str())?;
        let new_active = restored_row(
            &active_header,
            &header,
            &row,
            &id,
            &item_text,
            recurrence.as_deref(),
        )?;

        // The archived row stays as the history: it keeps its closing date and gains the fact
        // that it was reopened, and its id cell stops claiming the id the active row owns again.
        let mut tombstone = row.clone();
        let mut said = format!("{} Reopened {date}: {why}.", row[item_col].trim_end());
        // A reopen on a citation says what the receipt proved, so the file keeps the correction
        // and not only the fact (GB-776).
        if let Some(cited) = evidence
            .get(&id)
            .filter(|e| e.class == crate::hub::receipt::Class::Citation.as_str())
        {
            said = format!(
                "{said} Citation receipt: `{}` proved nothing about the acceptance.",
                cited.command
            );
        }
        tombstone[item_col] = said;
        tombstone[id_col] = format!("{} (reopened)", row[id_col]);
        let archived_line = f.read.archive_lines[at].clone();
        f.read.archive_lines[at] = format!("| {} |", tombstone.join(" | "));
        f.replace.push(RowOp::Replace {
            id: id.clone(),
            expect: archived_line,
            new: f.read.archive_lines[at].clone(),
        });
        f.append.push(RowOp::Append {
            prefix: prefix.clone(),
            new: new_active.clone(),
        });

        if f.read.queue.linked {
            match header_index(&header, &["ref"])
                .and_then(|i| row.get(i))
                .and_then(|cell| extract_link(cell))
            {
                Some(reference) => {
                    let target = f.read.dir.join(reference.trim_start_matches("./"));
                    match fs::read_to_string(&target) {
                        Ok(text) if add_pending(&text, &id).is_some() => {
                            docs.entry(target).or_default().push(id.clone());
                        }
                        Ok(_) => warnings.push(format!(
                            "{id}: {} has no inline `pending:` list; add the id by hand",
                            target.display()
                        )),
                        Err(_) => warnings.push(format!(
                            "{id}: Ref '{reference}' is not readable under {}; add the id to its \
                             `pending:` list by hand",
                            f.read.dir.display()
                        )),
                    }
                }
                None => warnings.push(format!(
                    "{id}: the archived row has no linked Ref; add the id to the document's \
                     `pending:` list by hand"
                )),
            }
        }
        rows.push((id, new_active));
    }

    // The active queue is written before the archive: an interrupted run leaves the id in both
    // files (drift, which `stenio backlog verify` reports) and never a tombstone with no row.
    let mut actives = Vec::new();
    let mut archives = Vec::new();
    let mut queues = Vec::new();
    for f in files.into_values() {
        actives.push(super::merge::planned(
            f.read.active,
            Rewrite::rows(f.append),
        )?);
        archives.push(super::merge::planned(
            f.read.archive,
            Rewrite::rows(f.replace),
        )?);
        queues.push((f.read.queue, f.read.dir));
    }
    let mut changes = actives;
    changes.extend(archives);
    for (path, ids) in docs {
        let snapshot = Snapshot::read(&path)?;
        changes.push(super::merge::planned(snapshot, Rewrite::add_pending(ids))?);
    }
    let mut recorded = Vec::new();
    for (id, _) in &rows {
        recorded.push((id.clone(), evidence.get(id).cloned().unwrap_or_default()));
    }
    Ok(Plan {
        changes,
        rows,
        evidence: recorded,
        warnings,
        checks: Vec::new(),
        queues,
    })
}

/// Writes the plan: every change is merged into the file read on disk, and a refusal writes
/// nothing.
pub fn apply(plan: &Plan) -> Result<Vec<String>, String> {
    super::merge::write_plan(&plan.changes)
}

/// The last part of a command's output: a ledger event keeps the end, where the failure is.
fn tail(text: &str) -> String {
    const KEEP: usize = 1200;
    let text = text.trim();
    let total = text.chars().count();
    if total <= KEEP {
        return text.to_string();
    }
    let tail: String = text.chars().skip(total - KEEP).collect();
    format!("[…{} chars elided…]\n{tail}", total - KEEP)
}

/// Runs `command` in `dir`, keeping the tail of its output.
pub fn run_command(command: &[String], dir: &Path) -> Result<Run, String> {
    let Some((program, args)) = command.split_first() else {
        return Err("the receipt names no command".to_string());
    };
    let out = Command::new(program)
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run {program} in {}: {e}", dir.display()))?;
    let mut text = String::from_utf8_lossy(&out.stdout).to_string();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    Ok(Run {
        exit: out.status.code().unwrap_or(-1),
        output: tail(&text),
    })
}

/// Judges one receipt: `Err` when a replay still passes, `Ok` with the evidence when it does not,
/// or when the receipt is a citation, which proves nothing about the acceptance (GB-776).
fn judge(
    id: &str,
    receipt: Option<&Value>,
    run: &impl Fn(&[String], &Path) -> Result<Run, String>,
) -> Result<Evidence, String> {
    let Some(receipt) = receipt else {
        return Ok(Evidence {
            command: "(no receipt)".to_string(),
            class: "none".to_string(),
            output: "no replay receipt in the ledger: the note is the only proof".to_string(),
            ..Evidence::default()
        });
    };
    let command = crate::hub::receipt::command_of(receipt);
    let shown = command.join(" ");
    let class = crate::hub::receipt::class_of(receipt);
    let before = receipt["exit"].as_i64().map(|exit| exit as i32);
    if receipt["stage"] == json!(crate::hub::receipt::PR_DIFF) {
        return Ok(Evidence {
            command: shown,
            exit: before,
            class: class.as_str().to_string(),
            output: "a blind diff review: not re-runnable from this tree".to_string(),
            ..Evidence::default()
        });
    }
    if command.is_empty() {
        return Ok(Evidence {
            command: "(no command)".to_string(),
            class: class.as_str().to_string(),
            output: "the receipt names no command".to_string(),
            ..Evidence::default()
        });
    }
    // A citation is a lookup: `git log --grep=<id>` exits 0 for the right commit and for the wrong
    // one alike. Running it again would prove nothing, so it does not run and it cannot refuse —
    // the record keeps the fact that it proved nothing (GB-776).
    if !class.blocks() {
        return Ok(Evidence {
            command: shown.clone(),
            class: class.as_str().to_string(),
            output: format!("citation receipt: {shown} proved nothing about the acceptance"),
            ..Evidence::default()
        });
    }
    let dir = receipt["cwd"]
        .as_str()
        .or_else(|| receipt["clone"].as_str())
        .unwrap_or_default();
    let dir = Path::new(dir);
    if !dir.is_dir() {
        return Ok(Evidence {
            command: shown,
            exit: before,
            class: class.as_str().to_string(),
            output: format!(
                "the tree {} of the receipt is not on this host",
                dir.display()
            ),
            ..Evidence::default()
        });
    }
    let result = run(&command, dir)?;
    let passed = result.exit == 0
        && receipt["verdict"]
            .as_str()
            .is_none_or(|verdict| verdict.eq_ignore_ascii_case("pass"));
    if passed {
        return Err(format!(
            "proof_holds: {id} still passes: `{shown}` exited 0; nothing written. The close \
             stands. Run that command yourself and show it failing, or record the receipt of the \
             acceptance that changed (`stenio hub receipt --row {id} --tree <dir> -- <command>`)"
        ));
    }
    Ok(Evidence {
        command: shown,
        exit: Some(result.exit),
        class: class.as_str().to_string(),
        output: result.output,
        ..Evidence::default()
    })
}

/// Re-runs the receipt of every row; a proof that still holds refuses the whole batch.
pub fn proofs(
    items: &[ReopenItem],
    fetch: impl Fn(&str) -> Result<Option<Value>, String>,
    run: impl Fn(&[String], &Path) -> Result<Run, String>,
) -> Result<BTreeMap<String, Evidence>, String> {
    let mut out = BTreeMap::new();
    for item in items {
        let id = item.id.trim().to_uppercase();
        let receipt = fetch(&id).map_err(|e| format!("{id}: the ledger did not answer: {e}"))?;
        let mut evidence = judge(&id, receipt.as_ref(), &run)?;
        evidence.why = item.why.trim().to_string();
        out.insert(id, evidence);
    }
    Ok(out)
}

#[derive(Parser, Debug)]
#[command(
    name = "stenio backlog reopen",
    about = "Move a row the archive holds back to backlog.md, keeping the archive's history",
    after_help = "The row returns with its text intact and State: open; its id returns to the \
                  `pending:` list of the document its Ref names. The archived row keeps its \
                  closing date and gains `Reopened <date>: <why>`. Only a REPLAY receipt (a test \
                  run, a probe, a `--explain`, a `gate` check) can refuse: it is re-run on the \
                  current tree and an exit 0 refuses the batch naming the command. A CITATION \
                  receipt (`git log --grep`, `git show`, `gh pr view`, `rg` for an id) proves \
                  nothing about the acceptance, so it never blocks: the row comes back and the \
                  record says `citation receipt: <command> proved nothing about the acceptance`. \
                  Batch file: one row per line, ID or ID<TAB>why."
)]
struct ReopenArgs {
    /// Ids to reopen, e.g. GB-184 GB-229
    ids: Vec<String>,
    #[arg(
        long,
        help = "What disproves the close: the command and its output, or the failing citation"
    )]
    why: Option<String>,
    #[arg(long, help = "Batch file with one id per line (see below)")]
    file: Option<PathBuf>,
    #[arg(long, help = "Reopening date YYYY-MM-DD (default: today)")]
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
        help = "Ledger worker id (or $STENIO_HUB_WORKER): needed while that worker holds a backlog:<prefix>:write claim"
    )]
    worker: Option<String>,
}

super::queue_args!(ReopenArgs);

/// Parses the batch file of `--file`: `ID` or `ID<TAB>why`.
pub fn parse_batch(text: &str, default_why: Option<&str>) -> Result<Vec<ReopenItem>, String> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split('\t').map(str::trim).collect();
        let (id, why) = match parts.as_slice() {
            [id] => (*id, default_why),
            [id, why] => (*id, Some(*why)),
            _ => {
                return Err(format!("batch line {}: expected ID or ID<TAB>why", n + 1));
            }
        };
        let why = why
            .map(str::trim)
            .filter(|why| !why.is_empty())
            .ok_or_else(|| format!("batch line {}: an empty --why records nothing", n + 1))?;
        out.push(ReopenItem {
            id: id.to_string(),
            why: why.to_string(),
        });
    }
    Ok(out)
}

fn collect_items(a: &ReopenArgs) -> Result<Vec<ReopenItem>, String> {
    let mut items = Vec::new();
    if let Some(file) = &a.file {
        let text =
            fs::read_to_string(file).map_err(|e| format!("cannot read {}: {e}", file.display()))?;
        items.extend(parse_batch(&text, a.why.as_deref())?);
    }
    if !a.ids.is_empty() {
        let why = a
            .why
            .clone()
            .filter(|why| !why.trim().is_empty())
            .ok_or_else(|| "--why is mandatory with ids on the command line".to_string())?;
        items.extend(a.ids.iter().map(|id| ReopenItem {
            id: id.clone(),
            why: why.clone(),
        }));
    }
    if items.is_empty() {
        return Err("no id to reopen".to_string());
    }
    Ok(items)
}

/// The `backlog_reopen` payload: who, when, and the evidence that disproved each close.
fn payload(root: &Path, date: &str, worker: Option<&str>, plan: &Plan) -> Value {
    let rows: Vec<Value> = plan
        .evidence
        .iter()
        .map(|(id, e)| {
            json!({"id": id, "why": e.why, "command": e.command, "exit": e.exit,
                "class": e.class, "output": e.output})
        })
        .collect();
    json!({
        "root": root.display().to_string(),
        "date": date,
        "worker": worker.unwrap_or_default(),
        "rows": rows,
    })
}

/// Appends one record to a named ledger; reads and writes only that file.
fn record_at(path: &Path, payload: &Value, worker: Option<&str>, resource: &str) -> HubResult<()> {
    let mut store = store::Store::open(path)?;
    store::write_event(
        &mut store,
        |_| Ok(()),
        worker.unwrap_or_default(),
        KIND,
        resource,
        payload,
    )
}

/// Records the reopen in the ledger this host reads. `false` when there is no local ledger to
/// write (a served ledger records the write itself, and the archive note carries the evidence).
fn record(payload: &Value, worker: Option<&str>, resource: &str) -> HubResult<bool> {
    if remote::declared()?.is_some() {
        return Ok(false);
    }
    let path = config::db_path()?;
    if !path.is_file() {
        return Ok(false);
    }
    record_at(&path, payload, worker, resource)?;
    Ok(true)
}

/// Entry point of `stenio backlog reopen`. Exit codes: 0 done, 1 refused, 2 usage, 3 ledger unavailable.
pub fn run_cli(argv: &[String]) -> i32 {
    run(argv).unwrap_or_else(|code| code)
}

/// The verb itself: `Err(code)` is the exit code a refusal returns.
fn run(argv: &[String]) -> Result<i32, i32> {
    let (a, root, date, items, prefixes) = super::head(argv, collect_items, |i| i.id.clone())?;
    // An archive changed by hand refuses the write that would absorb the change.
    if let Some(code) = super::refuse_outside(&root, &prefixes) {
        return Err(code);
    }
    // A close whose proof still holds is not reopened; the refusal names the passing command.
    let evidence = match proofs(
        &items,
        |id| crate::hub::receipt::newest(id).map_err(|e| e.to_string()),
        run_command,
    ) {
        Ok(evidence) => evidence,
        Err(e) => {
            eprintln!("{e}");
            return Err(1);
        }
    };
    let worker = config::worker_or_env(a.worker.as_deref());
    let (p, notes) = super::commit(
        &root,
        &prefixes,
        worker.as_deref(),
        a.dry_run,
        || plan(&root, &items, &date, &evidence),
        apply,
    )?;
    let verb = if a.dry_run {
        "would reopen"
    } else {
        "reopened"
    };
    let open = super::print_report(&root, verb, a.dry_run, &notes, &p, |id| {
        let evidence = p
            .evidence
            .iter()
            .find(|(row, _)| row == id)
            .map(|(_, e)| e.clone())
            .unwrap_or_default();
        let how = match (evidence.class.as_str(), evidence.exit) {
            ("citation" | "none", _) => "proved nothing about the acceptance".to_string(),
            (_, Some(exit)) => format!("exited {exit}"),
            _ => "did not run here".to_string(),
        };
        vec![
            format!("  why: {}", evidence.why),
            format!(
                "  receipt: {} — `{}` {how}",
                evidence.class, evidence.command
            ),
        ]
    });
    if !a.dry_run {
        println!(
            "{} row(s) reopened; {open} audit finding(s) on them",
            p.rows.len()
        );
        let record_payload = payload(&root, &date, worker.as_deref(), &p);
        match record(&record_payload, worker.as_deref(), &prefixes.join(",")) {
            Ok(true) => println!("recorded {KIND}: {} row(s) at {date}", p.rows.len()),
            Ok(false) => println!(
                "no local ledger to record {KIND}: a served ledger records the write itself, and \
                 the evidence rides in the archive note"
            ),
            Err(e) => {
                eprintln!("the queue was written, but the ledger did not record {KIND}: {e}");
                return Err(e.exit_code());
            }
        }
    }
    Ok(0)
}

/// Invariants `--self-test` checks without touching a queue.
pub fn self_test_cases() -> Vec<(String, bool)> {
    vec![
        (
            "reopen: the closing sentence is undone and the status word restored".to_string(),
            restore("Item. Status: closed. Closed 2026-12-06 (resolved): proof.")
                == ("Item. Status: open.".to_string(), None),
        ),
        (
            "reopen: the recurrence a close folded into the item comes back".to_string(),
            restore("Item. Recurrence: GB-007. Closed 2026-12-06 (discarded): dup.")
                == ("Item.".to_string(), Some("GB-007".to_string())),
        ),
        (
            "reopen: a tombstone id no longer names a row".to_string(),
            extract_id("**GB-184** (reopened)", "GB-").is_none()
                && extract_id("**GB-184**", "GB-").is_some(),
        ),
        (
            "reopen: an empty why is refused".to_string(),
            parse_batch("GB-184\t \n", None).is_err(),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backlog::outside;
    use crate::backlog::{audit_backlog, audit_product_queues};
    use crate::engine::Violation;
    use crate::hub::guard;

    const HEAD: &str =
        "| ID | Item | Ref | Sev | State | Origin | Recurrence |\n|---|---|---|---|---|---|---|\n";
    const AHEAD: &str =
        "| ID | Item | Ref | Sev | State | Closed | Recurred-by |\n|---|---|---|---|---|---|---|\n";

    fn open(id: &str, item: &str) -> String {
        format!("| **{id}** | {item} | [d](doc.md) | 🟡 | open | 2026-11-01 | — |\n")
    }

    fn closed(id: &str, item: &str, date: &str) -> String {
        format!(
            "| **{id}** | {item} Closed {date} (resolved): proof. | [d](doc.md) | 🟡 | resolved | \
             {date} | — |\n"
        )
    }

    /// A vault with one governance queue and the document its rows reference.
    struct Vault(PathBuf);

    impl Vault {
        fn new(name: &str, active: &str, archive: &str, pending: &str) -> Self {
            let root =
                std::env::temp_dir().join(format!("stenio-reopen-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            let v = Vault(root);
            v.write("governance/backlog.md", &format!("{HEAD}{active}"));
            v.write(
                "governance/backlog-archive.md",
                &format!("{AHEAD}{archive}"),
            );
            v.write(
                "governance/doc.md",
                &format!("---\ntags: [a]\npending: [{pending}]\n---\nbody\n"),
            );
            v
        }

        fn write(&self, rel: &str, text: &str) {
            let path = self.0.join(rel);
            if let Some(parent) = path.parent() {
                assert!(fs::create_dir_all(parent).is_ok());
            }
            assert!(fs::write(path, text).is_ok());
        }

        fn read(&self, rel: &str) -> String {
            fs::read_to_string(self.0.join(rel)).unwrap_or_default()
        }

        fn findings(&self) -> Vec<Violation> {
            let mut found = audit_backlog(&self.0).violations;
            found.extend(audit_product_queues(&self.0).violations);
            found
        }

        fn root(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for Vault {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn item(id: &str, why: &str) -> ReopenItem {
        ReopenItem {
            id: id.to_string(),
            why: why.to_string(),
        }
    }

    fn evidence_of(ids: &[&str]) -> BTreeMap<String, Evidence> {
        ids.iter()
            .map(|id| {
                (
                    id.to_string(),
                    Evidence {
                        why: "why".to_string(),
                        command: "cargo test".to_string(),
                        exit: Some(1),
                        output: "no matches".to_string(),
                        class: "replay".to_string(),
                    },
                )
            })
            .collect()
    }

    #[test]
    fn reopen_moves_the_row_and_both_files_stay_same_in_the_ledger() {
        let v = Vault::new(
            "moves",
            &open("GB-002", "keep"),
            &closed("GB-001", "the disproved row", "2026-11-02"),
            "GB-002",
        );
        let items = [item("GB-001", "the cited commit touches another file")];
        let Ok(p) = plan(v.root(), &items, "2026-12-06", &evidence_of(&["GB-001"])) else {
            panic!("plan refused");
        };
        assert!(
            !v.read("governance/backlog.md").contains("GB-001"),
            "plan writes nothing"
        );
        assert!(apply(&p).is_ok());
        let active = v.read("governance/backlog.md");
        assert!(
            active.contains("| **GB-001** | the disproved row | [d](doc.md) | 🟡 | open |"),
            "{active}"
        );
        assert!(active.contains("GB-002"), "the other row is kept: {active}");
        assert!(
            v.read("governance/doc.md")
                .contains("pending: [GB-002, GB-001]")
        );

        // The write records both files the way every engine write does: verify says `same`.
        let v = Vault::new(
            "verify",
            &open("GB-002", "keep"),
            &closed("GB-001", "the disproved row", "2026-11-02"),
            "GB-002",
        );
        let ledger = v.0.join("hub.db");
        assert!(store::Store::open(&ledger).is_ok());
        let done = guard::backlog_write(v.root(), &["GB".to_string()], None, Some(&ledger), || {
            let p = plan(v.root(), &items, "2026-12-06", &evidence_of(&["GB-001"]))?;
            apply(&p)?;
            let files = p.changes.iter().map(|c| c.path.clone()).collect::<Vec<_>>();
            Ok((
                p,
                guard::Written {
                    rows: vec!["GB-001".to_string()],
                    files,
                },
            ))
        });
        assert!(done.is_ok(), "{:?}", done.err());
        let history = store::Store::open(&ledger)
            .and_then(|mut store| store.read(guard::recorded_writes))
            .unwrap_or_else(|e| panic!("{e}"));
        for name in ["governance/backlog.md", "governance/backlog-archive.md"] {
            let path = v.0.join(name);
            let hash = crate::util::sha256_file_hex(&path).unwrap_or_default();
            assert_eq!(
                outside::state(&history, "GB", &path.display().to_string(), Some(&hash)),
                outside::State::Same,
                "{name} is the file the ledger recorded"
            );
        }
    }

    #[test]
    fn the_archive_keeps_closed_and_gains_reopened_without_drift() {
        let v = Vault::new(
            "history",
            "",
            &closed("GB-001", "the disproved row", "2026-11-02"),
            "",
        );
        let items = [item("GB-001", "`rg needle` -> exit 1")];
        let Ok(p) = plan(v.root(), &items, "2026-12-06", &evidence_of(&["GB-001"])) else {
            panic!("plan refused");
        };
        assert!(apply(&p).is_ok());
        let archive = v.read("governance/backlog-archive.md");
        assert!(
            archive.contains("| resolved | 2026-11-02 |"),
            "the closing date is kept: {archive}"
        );
        assert!(
            archive.contains("Reopened 2026-12-06: `rg needle` -> exit 1."),
            "the archive gains the reopen: {archive}"
        );
        assert!(
            archive.contains("| **GB-001** (reopened) |"),
            "the tombstone no longer claims the id: {archive}"
        );
        // The id lives in backlog.md now, and the tombstone keeps `DOC-BACKLOG-DRIFT` silent.
        let found = v.findings();
        assert!(
            found.is_empty(),
            "{}",
            found
                .iter()
                .map(|v| format!("{}: {}", v.rule_id, v.message))
                .collect::<Vec<_>>()
                .join("\n")
        );
    }

    #[test]
    fn a_replay_that_still_passes_is_refused_naming_the_command() {
        let receipt = json!({
            "command": ["cargo", "test", "--bin", "stenio"],
            "clone": std::env::temp_dir().display().to_string(),
            "exit": 0, "authoritative": true,
        });
        let fetch = |_: &str| Ok(Some(receipt.clone()));
        let passing = |_: &[String], _: &Path| {
            Ok(Run {
                exit: 0,
                output: "test result: ok. 579 passed".to_string(),
            })
        };
        let err = proofs(&[item("GB-184", "cited a commit")], fetch, passing)
            .err()
            .unwrap_or_default();
        assert!(err.contains("proof_holds"), "{err}");
        assert!(err.contains("GB-184"), "{err}");
        assert!(
            err.contains("cargo test --bin stenio"),
            "the refusal names the command: {err}"
        );
        assert!(err.contains("exited 0"), "{err}");

        // The same replay whose command now fails does not refuse: it becomes the evidence.
        let failing = |_: &[String], _: &Path| {
            Ok(Run {
                exit: 1,
                output: "test result: FAILED. 1 failed".to_string(),
            })
        };
        let Ok(found) = proofs(&[item("GB-184", "cited a commit")], fetch, failing) else {
            panic!("a failing replay must not refuse");
        };
        assert_eq!(found["GB-184"].exit, Some(1));
        assert_eq!(found["GB-184"].output, "test result: FAILED. 1 failed");
        assert_eq!(found["GB-184"].class, "replay");
    }

    #[test]
    fn a_citation_receipt_never_blocks_a_reopen_and_says_it_proved_nothing() {
        // Yesterday's false closes carried exactly this: a lookup that exits 0 either way.
        let receipt = json!({
            "command": ["git", "log", "--grep=GB-132", "--oneline"],
            "clone": std::env::temp_dir().display().to_string(),
            "exit": 0, "authoritative": true,
        });
        let fetch = |_: &str| Ok(Some(receipt.clone()));
        let ran = std::cell::Cell::new(false);
        let watched = |_: &[String], _: &Path| {
            ran.set(true);
            Ok(Run {
                exit: 0,
                output: "abc123 the commit".to_string(),
            })
        };
        let Ok(found) = proofs(
            &[item("GB-132", "the commit touches another file")],
            fetch,
            watched,
        ) else {
            panic!("a citation must not refuse");
        };
        assert!(
            !ran.get(),
            "a citation is not re-run: its exit says nothing about the acceptance"
        );
        assert_eq!(found["GB-132"].class, "citation");
        assert_eq!(
            found["GB-132"].output,
            "citation receipt: git log --grep=GB-132 --oneline proved nothing about the acceptance"
        );

        // And the row comes back, with the correction written beside it in the archive.
        let v = Vault::new(
            "citation",
            "",
            &closed("GB-132", "the cited commit", "2026-11-02"),
            "",
        );
        let Ok(p) = plan(
            v.root(),
            &[item("GB-132", "the commit touches another file")],
            "2026-12-06",
            &found,
        ) else {
            panic!("plan refused a citation reopen");
        };
        assert!(apply(&p).is_ok());
        let active = v.read("governance/backlog.md");
        assert!(
            active.contains("| **GB-132** | the cited commit |"),
            "{active}"
        );
        let archive = v.read("governance/backlog-archive.md");
        assert!(
            archive.contains(
                "Citation receipt: `git log --grep=GB-132 --oneline` proved nothing about the \
                 acceptance."
            ),
            "the archive keeps the correction: {archive}"
        );
        assert!(v.findings().is_empty(), "the tombstone keeps drift silent");
    }

    #[test]
    fn an_empty_why_is_refused() {
        assert!(parse_batch("GB-184\t   \n", None).is_err());
        assert!(parse_batch("GB-184\n", None).is_err());
        let v = Vault::new("why", "", &closed("GB-001", "x", "2026-11-02"), "");
        let err = plan(
            v.root(),
            &[item("GB-001", "  ")],
            "2026-12-06",
            &evidence_of(&["GB-001"]),
        )
        .err()
        .unwrap_or_default();
        assert!(err.contains("--why is mandatory"), "{err}");
    }

    #[test]
    fn reopening_a_row_that_is_not_archived_is_refused() {
        let v = Vault::new("not-archived", &open("GB-002", "live"), "", "GB-002");
        let err = plan(
            v.root(),
            &[item("GB-002", "why")],
            "2026-12-06",
            &evidence_of(&["GB-002"]),
        )
        .err()
        .unwrap_or_default();
        assert!(err.contains("already in backlog.md"), "{err}");
        let err = plan(
            v.root(),
            &[item("GB-404", "why")],
            "2026-12-06",
            &evidence_of(&["GB-404"]),
        )
        .err()
        .unwrap_or_default();
        assert!(err.contains("is not in backlog-archive.md"), "{err}");
        assert!(!v.read("governance/backlog.md").contains("GB-404"));
    }

    #[test]
    fn a_batch_of_three_reopens_in_one_write() {
        let archive = closed("GB-001", "one", "2026-11-02")
            + &closed("GB-002", "two", "2026-11-03")
            + &closed("GB-003", "three", "2026-11-04");
        let v = Vault::new("batch", "", &archive, "");
        let items = [
            item("GB-001", "proof one fails"),
            item("GB-002", "proof two fails"),
            item("GB-003", "proof three fails"),
        ];
        let Ok(p) = plan(
            v.root(),
            &items,
            "2026-12-06",
            &evidence_of(&["GB-001", "GB-002", "GB-003"]),
        ) else {
            panic!("plan refused");
        };
        assert_eq!(p.rows.len(), 3);
        assert!(apply(&p).is_ok());
        let active = v.read("governance/backlog.md");
        for id in ["GB-001", "GB-002", "GB-003"] {
            assert!(active.contains(&format!("| **{id}** |")), "{id}: {active}");
        }
        let archive = v.read("governance/backlog-archive.md");
        for id in ["GB-001", "GB-002", "GB-003"] {
            assert!(
                archive.contains(&format!("| **{id}** (reopened) |")),
                "{id}: {archive}"
            );
            assert!(archive.contains("Reopened 2026-12-06: proof"));
        }
        assert!(v.findings().is_empty());
    }

    #[test]
    fn the_batch_file_carries_a_why_per_row() {
        let items = parse_batch(
            "# comment\nGB-001\tthe probe fails\nGB-002\tthe citation is false\n",
            None,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(items.len(), 2);
        assert_eq!(items[1].why, "the citation is false");
        let shared = parse_batch("GB-003\n", Some("one reason")).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(shared[0].why, "one reason");
        assert!(parse_batch("GB-001\ta\tb\n", None).is_err());
    }

    #[test]
    fn the_backlog_reopen_event_carries_worker_date_and_evidence() {
        let v = Vault::new("event", "", &closed("GB-001", "x", "2026-11-02"), "");
        let Ok(p) = plan(
            v.root(),
            &[item("GB-001", "the probe fails")],
            "2026-12-06",
            &evidence_of(&["GB-001"]),
        ) else {
            panic!("plan refused");
        };
        let payload = payload(v.root(), "2026-12-06", Some("w-1"), &p);
        let ledger = v.0.join("events.db");
        assert!(store::Store::open(&ledger).is_ok());
        assert!(record_at(&ledger, &payload, Some("w-1"), "GB").is_ok());
        let events = store::Store::open(&ledger)
            .and_then(|mut store| store.read(store::events))
            .unwrap_or_else(|e| panic!("{e}"));
        let event = events
            .iter()
            .find(|event| event.kind == KIND)
            .unwrap_or_else(|| panic!("no {KIND} event: {events:?}"));
        assert_eq!(event.worker, "w-1");
        assert_eq!(event.resource, "GB");
        let payload: Value = serde_json::from_str(&event.payload).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(payload["date"], "2026-12-06");
        assert_eq!(payload["rows"][0]["id"], "GB-001");
        assert_eq!(payload["rows"][0]["command"], "cargo test");
        assert_eq!(payload["rows"][0]["class"], "replay");
        assert_eq!(payload["rows"][0]["exit"], 1);
        assert_eq!(payload["rows"][0]["output"], "no matches");
    }

    #[test]
    fn the_origin_and_recurrence_of_a_closed_row_come_back() {
        let ahead = "| ID | Item | Ref | Sev | State | Origin / Closed | Recurred-by |\n|---|---|---|---|---|---|---|\n";
        let v = Vault::new("origin", "", "", "");
        v.write(
            "governance/backlog-archive.md",
            &format!(
                "{ahead}| **GB-001** | the row. Recurrence: GB-002. Closed 2026-12-06 (resolved): \
                 proof. | [d](doc.md) | 🟡 | resolved | 2026-11-01; closed 2026-12-06 | — |\n"
            ),
        );
        let Ok(p) = plan(
            v.root(),
            &[item("GB-001", "why")],
            "2026-12-06",
            &evidence_of(&["GB-001"]),
        ) else {
            panic!("plan refused");
        };
        assert!(apply(&p).is_ok());
        let active = v.read("governance/backlog.md");
        assert!(
            active.contains(
                "| **GB-001** | the row. | [d](doc.md) | 🟡 | open | 2026-11-01 | GB-002 |"
            ),
            "{active}"
        );
    }

    #[test]
    fn the_close_append_is_undone_and_the_recurrence_comes_back() {
        assert_eq!(
            restore("Item. Status: closed. Closed 2026-12-06 (resolved): proof."),
            ("Item. Status: open.".to_string(), None)
        );
        assert_eq!(
            restore("Item. Recurrence: GB-007. Closed 2026-12-06 (discarded): duplicate."),
            ("Item.".to_string(), Some("GB-007".to_string()))
        );
        // Prose that merely mentions a close is kept.
        let prose = "a Closed 2020-01-01 note, not a closing sentence";
        assert_eq!(restore(prose), (prose.to_string(), None));
        // The tombstone id no longer names the row, so `rows_of` and the allocator ignore it.
        assert!(extract_id("**GB-184** (reopened)", "GB-").is_none());
        assert!(extract_id("**GB-184**", "GB-").is_some());
    }
}
