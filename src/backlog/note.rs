//! `stenio backlog note <ID> --note <text>`: strictly append-only note on an open row in
//! `backlog.md` under `guard::guarded()` and `outside::refuse_changed()`, without touching
//! `State` or `Acceptance`.
//!
//! The text is appended **verbatim** (GB-691): every byte the caller wrote survives, and exactly
//! one `YYYY-MM-DD: ` prefix is written — a note that already starts with its own date keeps it
//! instead of receiving a second one. A `|` is stored as `\|` because a table cell cannot hold a
//! bare pipe; that is the only change, it renders back as `|`, and the tests prove the round trip,
//! so a proof command such as `rg -c "a|b" f || true` is replayable from the row.
//!
//! `--repair-dates` (with `--dry-run`) removes one duplicate prefix from the rows the earlier
//! verb damaged, through the same guarded write path, so `backlog verify` answers `same`.

use std::fs;
use std::path::{Path, PathBuf};

use clap::Parser;

use super::close::rows_of;
use super::integrity::cells;
use super::merge::{Rewrite, RowOp, Snapshot};
use super::{BACKLOG_REL, extract_id, header_index, registry, resolve_queue_dir};
use crate::opportunity::guarded_write;

#[derive(Parser, Debug)]
#[command(
    name = "stenio backlog note",
    about = "Append a dated note to an open row in backlog.md without touching State or Acceptance",
    after_help = "The note is appended byte for byte with exactly one date prefix; a note that \
                  already starts with YYYY-MM-DD: keeps its own date. `|` is stored as `\\|` and a \
                  backslash as `\\\\`, the only escapes a Markdown cell needs. \
                  `--repair-dates` removes one duplicated prefix from rows already damaged, and \
                  `--dry-run` prints what it would change without writing."
)]
struct NoteArgs {
    /// Open row id, e.g. GB-123 (omit with --repair-dates to repair every queue)
    #[arg(required_unless_present = "repair_dates")]
    id: Option<String>,
    #[arg(
        long,
        required_unless_present = "repair_dates",
        conflicts_with = "repair_dates",
        help = "Note text to append, written verbatim"
    )]
    note: Option<String>,
    #[arg(
        long,
        conflicts_with = "repair_dates",
        help = "Note date YYYY-MM-DD (default: today)"
    )]
    date: Option<String>,
    #[arg(
        long,
        help = "Vault or repository root (default: the vault found from the cwd)"
    )]
    path: Option<PathBuf>,
    #[arg(
        long,
        help = "Remove one duplicated date prefix from the rows already damaged (with --dry-run: report only)"
    )]
    repair_dates: bool,
    #[arg(long)]
    dry_run: bool,
    #[arg(
        long,
        help = "Ledger worker id (or $STENIO_HUB_WORKER): needed while that worker holds a backlog:<prefix>:write claim"
    )]
    worker: Option<String>,
}

/// True when `text` opens with a `YYYY-MM-DD:` date, the prefix this verb writes.
fn starts_with_date(text: &str) -> bool {
    date_at(text, 0).is_some() && text.get(10..11) == Some(":")
}

/// The 10 bytes of an ISO date starting at `i`, when they are one.
fn date_at(text: &str, i: usize) -> Option<&str> {
    let date = text.get(i..i.checked_add(10)?)?;
    let shaped = date.as_bytes().iter().enumerate().all(|(k, c)| {
        if k == 4 || k == 7 {
            *c == b'-'
        } else {
            c.is_ascii_digit()
        }
    });
    shaped.then_some(date)
}

/// `text` with the two escapes a Markdown table cell needs: `\` and `|`.
fn escape_cell(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\|"),
            other => out.push(other),
        }
    }
    out
}

/// The literal text of a cell this verb writes: the inverse of [`escape_cell`], used by the tests
/// to prove a note survives a write byte for byte.
#[cfg(test)]
fn unescape_cell(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some(escaped @ ('\\' | '|')) => out.push(escaped),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

/// The column a note goes into: Notes, Evidence, else the Item/Description/Title.
fn note_column(header: &[String], id: &str) -> Result<usize, String> {
    header_index(header, &["notes", "note", "evidence"])
        .or_else(|| header_index(header, &["item", "description", "title"]))
        .ok_or_else(|| format!("{id}: no Notes, Evidence, or Item column in header"))
}

/// Computes the updated `backlog.md` content for `id`, returning `(path, before, after, updated_row)`.
/// What a note appends: the row as a row operation, never a whole document to overwrite.
#[derive(Clone, Debug)]
pub struct NoteChange {
    /// The file as the plan read it, with its fingerprint.
    pub snapshot: Snapshot,
    /// The row's line as the plan read it; the write refuses when it no longer reads so.
    pub expect: String,
    /// The row's line after the note.
    pub row: String,
}

impl NoteChange {
    /// The document as it reads once the note lands: the plan's text with its row replaced.
    pub fn after(&self) -> String {
        let mut text = self.snapshot.text.clone();
        if let Some(at) = text.find(&self.expect) {
            text.replace_range(at..at + self.expect.len(), &self.row);
        }
        text
    }
}

/// Computes the row operation that appends `note` to `id`; reads, writes nothing.
pub fn plan_note(root: &Path, id: &str, note: &str, date: &str) -> Result<NoteChange, String> {
    let id = id.trim().to_uppercase();
    // Verbatim: only the whitespace the shell adds around the argument is dropped. Interior
    // spacing, indentation, a trailing period and every `|` stay as written (GB-691).
    let note = note.trim();
    if note.is_empty() {
        return Err("--note must not be empty".to_string());
    }
    let q = registry()
        .into_iter()
        .find(|q| extract_id(&id, &q.prefix).is_some())
        .ok_or_else(|| format!("{id}: no queue has this prefix (backlog-queues.toml)"))?;
    let dir = resolve_queue_dir(root, &q)
        .ok_or_else(|| format!("{id}: queue {} not found under {}", q.name, root.display()))?;
    let apath = dir.join(BACKLOG_REL);
    let before =
        fs::read_to_string(&apath).map_err(|e| format!("cannot read {}: {e}", apath.display()))?;
    let lines: Vec<String> = before.split('\n').map(str::to_string).collect();
    let found = rows_of(&lines, &id, &q.prefix);
    let at = match found.as_slice() {
        [one] => *one,
        [] => return Err(format!("{id} is not in {BACKLOG_REL}; nothing written")),
        many => {
            let locs: Vec<String> = many.iter().map(|i| (i + 1).to_string()).collect();
            return Err(format!(
                "{id} identifies {} rows of {BACKLOG_REL} (lines {}): renumber first; nothing written",
                many.len(),
                locs.join(", ")
            ));
        }
    };
    let header = super::governing_header(&lines, at, id.as_str())?;
    let mut row = cells(&lines[at]);
    if row.len() != header.len() {
        return Err(format!(
            "{id}: line {} has {} cells, the header has {} (an unescaped '|'?); fix the row first; nothing written",
            at + 1,
            row.len(),
            header.len()
        ));
    }
    let target_col = note_column(&header, id.as_str())?;
    let existing = row[target_col].trim();
    let entry = if starts_with_date(note) {
        note.to_string()
    } else {
        format!("{date}: {note}")
    };
    let entry = escape_cell(&entry);
    row[target_col] = if existing.is_empty() || existing == "—" || existing == "-" {
        entry
    } else {
        format!("{existing}; {entry}")
    };
    Ok(NoteChange {
        snapshot: Snapshot::of(&apath, before),
        expect: lines[at].clone(),
        row: format!("| {} |", row.join(" | ")),
    })
}

/// The `D: D: ` duplicate starting at `at`, as `(start of the second copy, date)`.
fn doubled_at(cell: &str, at: usize) -> Option<(usize, &str)> {
    let first = date_at(cell, at)?;
    let second = at.checked_add(12)?;
    let copy = date_at(cell, second)?;
    if copy != first {
        return None;
    }
    cell.get(second.checked_add(10)?..)?
        .starts_with(": ")
        .then_some((second, first))
}

/// Every doubled `D: D: ` that opens a note entry of `cell`, left to right: an entry starts at the
/// cell or right after the `; ` separator this verb writes. A duplicate inside a quotation — a
/// row that documents the defect, for instance — is evidence, not damage, and is left alone.
fn doubled_prefixes(cell: &str) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    let mut quotes = 0usize;
    for (i, byte) in cell.bytes().enumerate() {
        if byte == b'\'' {
            if opens_a_quote(cell, i) || !quotes.is_multiple_of(2) {
                quotes += 1;
            }
            continue;
        }
        if !quotes.is_multiple_of(2) {
            continue;
        }
        let boundary = i == 0 || cell.get(..i).is_some_and(|before| before.ends_with("; "));
        if boundary && let Some((start, date)) = doubled_at(cell, i) {
            found.push((start, date.to_string()));
        }
    }
    found
}

/// True for the `'` that opens a quotation (`wrote 'text'`), false for the one inside a word
/// (`app's`) or glued to a code span (`` `kavure`'s ``), which is not a delimiter.
fn opens_a_quote(cell: &str, at: usize) -> bool {
    let before = cell.get(..at).and_then(|s| s.chars().next_back());
    let after = cell.get(at + 1..).and_then(|s| s.chars().next());
    let opener = before.is_none_or(|c| c.is_whitespace() || "([{\"—".contains(c));
    opener && after.is_some_and(|c| !c.is_whitespace())
}

/// `cell` with one `D: ` removed from every doubled prefix, plus the prefixes removed.
fn collapse_doubled_dates(cell: &str) -> (String, Vec<String>) {
    let hits = doubled_prefixes(cell);
    if hits.is_empty() {
        return (cell.to_string(), Vec::new());
    }
    let mut out = String::with_capacity(cell.len());
    let mut cursor = 0usize;
    let mut removed = Vec::new();
    for (start, date) in hits {
        let end = start + 12;
        out.push_str(&cell[cursor..start]);
        cursor = end;
        removed.push(format!("{date}: "));
    }
    out.push_str(&cell[cursor..]);
    (out, removed)
}

/// One row the repair rewrites.
#[derive(Debug)]
struct RowFix {
    id: String,
    removed: Vec<String>,
}

/// The planned repair of one queue file: the prefixes only, byte for byte.
#[derive(Debug)]
struct QueueFix {
    prefix: String,
    path: PathBuf,
    before: String,
    after: String,
    rows: Vec<RowFix>,
}

/// Plans `--repair-dates` over every registered queue under `root`, or only the queue `only`
/// names. Reads; writes nothing.
fn plan_repair_dates(root: &Path, only: Option<&str>) -> Result<Vec<QueueFix>, String> {
    let wanted = only.map(|id| id.trim().to_uppercase());
    let mut fixes = Vec::new();
    for q in registry() {
        if wanted
            .as_deref()
            .is_some_and(|id| extract_id(id, &q.prefix).is_none())
        {
            continue;
        }
        let Some(dir) = resolve_queue_dir(root, &q) else {
            continue;
        };
        let path = dir.join(BACKLOG_REL);
        let Ok(before) = fs::read_to_string(&path) else {
            continue;
        };
        let mut lines: Vec<String> = before.split('\n').map(str::to_string).collect();
        let mut rewritten: Vec<(usize, String, RowFix)> = Vec::new();
        for at in 0..lines.len() {
            let line = &lines[at];
            if !line.trim_start().starts_with('|') {
                continue;
            }
            let mut row = cells(line);
            let Some(id) = row.first().and_then(|c| extract_id(c, &q.prefix)) else {
                continue;
            };
            let Ok(header) = super::governing_header(&lines, at, &id) else {
                continue;
            };
            if row.len() != header.len() {
                continue;
            }
            let Ok(col) = note_column(&header, &id) else {
                continue;
            };
            let (cell, removed) = collapse_doubled_dates(&row[col]);
            if removed.is_empty() {
                continue;
            }
            // Only a row whose spacing is already canonical is rebuilt: the write must move the
            // duplicated prefix and nothing else.
            let canonical = format!("| {} |", row.join(" | "));
            if canonical != *line {
                continue;
            }
            row[col] = cell;
            rewritten.push((
                at,
                format!("| {} |", row.join(" | ")),
                RowFix { id, removed },
            ));
        }
        if rewritten.is_empty() {
            continue;
        }
        let mut rows = Vec::with_capacity(rewritten.len());
        for (at, line, fix) in rewritten {
            lines[at] = line;
            rows.push(fix);
        }
        fixes.push(QueueFix {
            prefix: q.prefix.trim_end_matches('-').to_uppercase(),
            path,
            before,
            after: lines.join("\n"),
            rows,
        });
    }
    Ok(fixes)
}

/// `stenio backlog note --repair-dates`: removes one duplicate date prefix per damaged row.
fn run_repair_dates(root: &Path, worker: Option<&str>, dry_run: bool, only: Option<&str>) -> i32 {
    let fixes = match plan_repair_dates(root, only) {
        Ok(fixes) => fixes,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    if fixes.is_empty() {
        println!("no row carries a doubled date prefix: nothing to repair");
        return 0;
    }
    let mut prefixes: Vec<String> = fixes.iter().map(|f| f.prefix.clone()).collect();
    prefixes.sort();
    prefixes.dedup();
    if let Err(e) = super::outside::refuse_changed(root, &prefixes) {
        eprintln!("{e}");
        return e.exit_code();
    }
    let rows = fixes.iter().map(|f| f.rows.len()).sum::<usize>();
    let res = crate::hub::guard::guarded(root, &prefixes, worker, dry_run, || {
        if !dry_run {
            for fix in &fixes {
                guarded_write(&fix.path, &fix.before, &fix.after)
                    .map_err(|e| format!("cannot write {}: {e}", fix.path.display()))?;
            }
        }
        let ids: Vec<String> = fixes
            .iter()
            .flat_map(|f| f.rows.iter().map(|r| r.id.clone()))
            .collect();
        let files = if dry_run {
            Vec::new()
        } else {
            fixes.iter().map(|f| f.path.clone()).collect()
        };
        Ok(((), crate::hub::guard::Written { rows: ids, files }))
    });
    match res {
        Ok(()) => {
            let verb = if dry_run { "would repair" } else { "repaired" };
            println!(
                "{verb} {rows} row(s) in {} file(s) (one duplicate date prefix each)",
                fixes.len()
            );
            for fix in &fixes {
                println!("  {}", fix.path.display());
                for row in &fix.rows {
                    println!("    {}: removed {}", row.id, row.removed.join(", "));
                }
            }
            0
        }
        Err(e) => {
            eprintln!("{}", crate::hub::guard::failure_text(&e));
            e.exit_code()
        }
    }
}

/// Entry point of `stenio backlog note`. Exit codes: 0 done, 1 refused, 2 usage, 3 ledger unavailable.
pub fn run_cli(argv: &[String]) -> i32 {
    let a = match NoteArgs::try_parse_from(argv) {
        Ok(a) => a,
        Err(e) => return crate::util::usage_exit(&e),
    };
    let root = match crate::opportunity::vault_root_cli(a.path.as_deref()) {
        Ok(root) => root,
        Err(code) => return code,
    };
    if a.repair_dates {
        return run_repair_dates(&root, a.worker.as_deref(), a.dry_run, a.id.as_deref());
    }
    let (Some(id), Some(note)) = (a.id.as_deref(), a.note.as_deref()) else {
        eprintln!("stenio backlog note needs an id and --note, or --repair-dates");
        return 2;
    };
    let id = id.trim().to_uppercase();
    let prefix = match registry()
        .into_iter()
        .find(|q| extract_id(&id, &q.prefix).is_some())
    {
        Some(q) => q.prefix.trim_end_matches('-').to_uppercase(),
        None => {
            eprintln!("{id}: no queue has this prefix (backlog-queues.toml)");
            return 1;
        }
    };
    let date = a
        .date
        .clone()
        .unwrap_or_else(|| chrono::Local::now().format("%Y-%m-%d").to_string());
    if let Err(e) = super::outside::refuse_changed(&root, std::slice::from_ref(&prefix)) {
        eprintln!("{e}");
        return e.exit_code();
    }
    let res = crate::hub::guard::guarded(
        &root,
        std::slice::from_ref(&prefix),
        a.worker.as_deref(),
        a.dry_run,
        || {
            let change = plan_note(&root, &id, note, &date)?;
            let mut merged = Vec::new();
            if !a.dry_run {
                let op = RowOp::Replace {
                    id: id.clone(),
                    expect: change.expect.clone(),
                    new: change.row.clone(),
                };
                let rewritten = super::merge::commit(&change.snapshot, &Rewrite::rows(vec![op]))?;
                if let Some(note) = rewritten.note() {
                    merged.push(note);
                }
            }
            let files = if a.dry_run {
                Vec::new()
            } else {
                vec![change.snapshot.path.clone()]
            };
            Ok((
                (change, merged),
                crate::hub::guard::Written {
                    rows: vec![id.clone()],
                    files,
                },
            ))
        },
    );
    match res {
        Ok((change, merged)) => {
            let verb = if a.dry_run { "would update" } else { "updated" };
            println!("{verb} {id} in {}", change.snapshot.path.display());
            println!("  {}", change.row);
            for line in merged {
                println!("  {line}");
            }
            0
        }
        Err(e) => {
            eprintln!("{}", crate::hub::guard::failure_text(&e));
            e.exit_code()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempVault(PathBuf);

    impl TempVault {
        fn new(name: &str) -> Self {
            let root =
                std::env::temp_dir().join(format!("stenio-note-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            let _ = fs::create_dir_all(root.join("governance"));
            Self(root)
        }
    }

    impl Drop for TempVault {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn appends_to_item_column_preserving_state() {
        let dir = TempVault::new("item");
        let backlog = dir.0.join("governance/backlog.md");
        let initial = "\
| ID | Item | Ref | Sev | State | Origin | Recurrence |\n\
| --- | --- | --- | --- | --- | --- | --- |\n\
| GB-999 | Initial description | `doc.md` | 🟡 | open | test | — |\n";
        fs::write(&backlog, initial).ok();

        let change = plan_note(&dir.0, "gb-999", "checked logs | ok.", "2026-12-03")
            .unwrap_or_else(|e| panic!("plan_note failed: {e}"));
        let path = change.snapshot.path.clone();
        let updated = change.row.clone();
        let after = change.after();
        assert_eq!(path, backlog);
        // The pipe survives as the escape a cell needs, and the trailing period stays.
        assert!(updated.contains("Initial description; 2026-12-03: checked logs \\| ok."));
        assert!(updated.contains("| open |"));
        assert!(after.contains(&updated));
    }

    /// The notes cell of the single row of `after`, unescaped: the text a reader copies out.
    fn appended_note(after: &str) -> String {
        let row = after
            .lines()
            .find(|line| line.starts_with("| GB-997"))
            .unwrap_or_else(|| panic!("row not found in {after}"));
        let cells = cells(row);
        cells.last().map(|c| unescape_cell(c)).unwrap_or_default()
    }

    #[test]
    fn a_note_round_trips_byte_identical_with_one_date() {
        let dir = TempVault::new("roundtrip");
        fs::write(
            dir.0.join("governance/backlog.md"),
            "| ID | Item | Ref | Sev | State | Acceptance | Notes |\n\
| --- | --- | --- | --- | --- | --- | --- |\n\
| GB-997 | Task | `doc.md` | 🟡 | open | Must pass | — |\n",
        )
        .ok();
        let note = "rg -c \"a|b\" f || true; echo `x` 'q' C:\\tmp\\y 20% | tail -1";
        let change = plan_note(&dir.0, "GB-997", note, "2026-12-06")
            .unwrap_or_else(|e| panic!("plan_note failed: {e}"));
        let row = change.row.clone();
        let after = change.after();
        // One row, one cell per column: an escaped pipe never splits the row.
        assert_eq!(cells(&row).len(), 7, "{row}");
        assert_eq!(appended_note(&after), format!("2026-12-06: {note}"));
        assert!(
            row.contains("\\|"),
            "the pipe is escaped in the file: {row}"
        );
        assert!(!row.contains("||"), "no bare double pipe: {row}");

        // A second note on the same row keeps both entries and one prefix each.
        fs::write(dir.0.join("governance/backlog.md"), &after).ok();
        let change = plan_note(&dir.0, "GB-997", "probed", "2026-12-07")
            .unwrap_or_else(|e| panic!("second plan_note failed: {e}"));
        let row = change.row.clone();
        let again = change.after();
        assert_eq!(cells(&row).len(), 7, "{row}");
        assert_eq!(
            appended_note(&again),
            format!("2026-12-06: {note}; 2026-12-07: probed")
        );
    }

    #[test]
    fn a_note_that_carries_its_own_date_keeps_exactly_one_prefix() {
        let dir = TempVault::new("own-date");
        fs::write(
            dir.0.join("governance/backlog.md"),
            "| ID | Item | Ref | Sev | State | Acceptance | Notes |\n\
| --- | --- | --- | --- | --- | --- | --- |\n\
| GB-997 | Task | `doc.md` | 🟡 | open | Must pass | — |\n",
        )
        .ok();
        let change = plan_note(&dir.0, "GB-997", "2026-12-06: probed", "2026-12-06")
            .unwrap_or_else(|e| panic!("plan_note failed: {e}"));
        assert_eq!(appended_note(&change.after()), "2026-12-06: probed");

        // The date the note carries wins over --date: the text is never rewritten.
        let change = plan_note(&dir.0, "GB-997", "2026-12-05: probed", "2026-12-06")
            .unwrap_or_else(|e| panic!("plan_note failed: {e}"));
        assert_eq!(appended_note(&change.after()), "2026-12-05: probed");
    }

    const DAMAGED: &str = "\
| ID | Item | Ref | Sev | State | Notes |\n\
| --- | --- | --- | --- | --- | --- |\n\
| GB-990 | Task one | `a.md` | 🟡 | open | Status: open.; 2026-12-06: 2026-12-06: probed \\|\\| x |\n\
| GB-991 | Task two | `b.md` | 🟡 | open | 2026-12-06: single date |\n\
| GB-992 | Task three | `c.md` | 🟡 | open | wrote 'open.; 2026-12-05: 2026-12-05: x' |\n";

    #[test]
    fn repair_removes_one_prefix_from_a_doubled_row_and_nothing_else() {
        let dir = TempVault::new("repair");
        let backlog = dir.0.join("governance/backlog.md");
        fs::write(&backlog, DAMAGED).ok();

        let fixes = plan_repair_dates(&dir.0, None)
            .unwrap_or_else(|e| panic!("plan_repair_dates failed: {e}"));
        assert_eq!(fixes.len(), 1);
        assert_eq!(fixes[0].rows.len(), 1, "one damaged row: {:?}", fixes[0]);
        assert_eq!(fixes[0].rows[0].id, "GB-990");
        assert_eq!(fixes[0].rows[0].removed, vec!["2026-12-06: ".to_string()]);
        // Byte for byte: the file is the old one with that one prefix gone.
        assert_eq!(
            fixes[0].after,
            DAMAGED.replace("2026-12-06: 2026-12-06: probed", "2026-12-06: probed")
        );
        // The single-dated row and the quotation keep their bytes.
        assert!(fixes[0].after.contains("| 2026-12-06: single date |"));
        assert!(
            fixes[0]
                .after
                .contains("wrote 'open.; 2026-12-05: 2026-12-05: x'")
        );
    }

    #[test]
    fn a_row_whose_date_is_single_is_untouched() {
        let dir = TempVault::new("single");
        fs::write(
            dir.0.join("governance/backlog.md"),
            "| ID | Item | Ref | Sev | State | Notes |\n\
| --- | --- | --- | --- | --- | --- |\n\
| GB-991 | Task two | `b.md` | 🟡 | open | 2026-12-06: single date |\n",
        )
        .ok();
        let fixes = plan_repair_dates(&dir.0, None)
            .unwrap_or_else(|e| panic!("plan_repair_dates failed: {e}"));
        assert!(fixes.is_empty(), "nothing to repair: {fixes:?}");
    }

    #[test]
    fn planning_the_repair_reports_the_rows_but_writes_nothing() {
        let dir = TempVault::new("dry");
        let backlog = dir.0.join("governance/backlog.md");
        fs::write(&backlog, DAMAGED).ok();
        // What `--dry-run` counts is the plan itself: one row, one prefix.
        let fixes = plan_repair_dates(&dir.0, None)
            .unwrap_or_else(|e| panic!("plan_repair_dates failed: {e}"));
        let rows: usize = fixes.iter().map(|f| f.rows.len()).sum();
        assert_eq!(rows, 1);
        assert_eq!(fs::read_to_string(&backlog).ok().as_deref(), Some(DAMAGED));
    }

    #[test]
    fn appends_to_notes_column_when_present() {
        let dir = TempVault::new("notes");
        let backlog = dir.0.join("governance/backlog.md");
        let initial = "\
| ID | Item | Ref | Sev | State | Acceptance | Notes |\n\
| --- | --- | --- | --- | --- | --- | --- |\n\
| GB-998 | Task | `doc.md` | 🟡 | in progress | Must pass | — |\n";
        fs::write(&backlog, initial).ok();

        let updated = plan_note(&dir.0, "GB-998", "first note", "2026-12-03")
            .unwrap_or_else(|e| panic!("plan_note failed: {e}"))
            .row;
        assert_eq!(
            updated,
            "| GB-998 | Task | `doc.md` | 🟡 | in progress | Must pass | 2026-12-03: first note |"
        );
    }

    #[test]
    fn rejects_empty_note_or_missing_id() {
        let dir = TempVault::new("reject");
        fs::write(
            dir.0.join("governance/backlog.md"),
            "| ID | Item | Ref | Sev | State |\n| --- | --- | --- | --- | --- |\n",
        )
        .ok();
        assert!(plan_note(&dir.0, "GB-999", "   ", "2026-12-03").is_err());
        assert!(plan_note(&dir.0, "GB-999", "valid", "2026-12-03").is_err());
    }
}
