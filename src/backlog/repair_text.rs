//! `stenio backlog repair-text <ID> --queue GB --text <new Item text>`: rewrites only the Item
//! cell of one row — in `backlog.md`, or in `backlog-archive.md` when the row is already archived —
//! and appends one dated note saying the text was translated and by whom. One `backlog_write`
//! event keeps `DOC-BACKLOG-OUTSIDE-ENGINE` silent (GB-684).
//!
//! The row's identity cells (ID, Ref, Sev, State, Origin and Recurrence/Closed) are never touched
//! and the row keeps its place in the file. A value that cannot live in one cell (an unescaped
//! `|`, an empty text) is refused before the file is opened for writing.

use std::fs;
use std::path::{Path, PathBuf};

use clap::Parser;

use super::close::rows_of;
use super::integrity::cells;
use super::merge::{Rewrite, RowOp, Snapshot};
use super::{
    ARCHIVE_REL, BACKLOG_REL, extract_id, normalize_header, queue_index, registry,
    resolve_queue_dir,
};

#[derive(Parser, Debug)]
#[command(
    name = "stenio backlog repair-text",
    about = "Rewrite only the Item cell of one row, open or archived, keeping its identity cells",
    after_help = "The new text is cleaned for one Markdown cell ('|' becomes '/'). One dated note \
                  naming who translated it is appended inside the Item cell; every other cell and \
                  the row's place stay byte-identical. One backlog_write event keeps \
                  DOC-BACKLOG-OUTSIDE-ENGINE silent."
)]
struct RepairArgs {
    /// Row id, e.g. GB-575
    id: String,
    /// Queue prefix, e.g. GB (must match the id)
    #[arg(long)]
    queue: String,
    /// New Item text, in English
    #[arg(long)]
    text: String,
    /// Who translated it (default: $STENIO_HUB_WORKER, else the command itself)
    #[arg(long)]
    by: Option<String>,
    #[arg(long, help = "Note date YYYY-MM-DD (default: today)")]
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

/// The computed in-place change of one row.
#[derive(Clone, Debug)]
pub struct TextChange {
    /// The file as the plan read it, with its fingerprint.
    pub snapshot: Snapshot,
    /// The Item cell as it was.
    pub old: String,
    /// The Item cell as it will be.
    pub new: String,
    /// The whole row after the change.
    pub row: String,
    /// True when the row lives in `backlog-archive.md`.
    pub archived: bool,
    /// The row's line before the change; the write refuses when it no longer reads so.
    pub expect: String,
}

/// The rewritten row inside a buffer of lines.
#[derive(Debug)]
struct RowRepair {
    old: String,
    new: String,
    row: String,
    /// The row's line before the change.
    expect: String,
}

/// A value that has to fit one Markdown cell: no separator, no newline, no runs of whitespace.
fn one_cell(text: &str) -> String {
    text.replace('|', "/")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Rewrites the Item cell of the single row whose first cell is `id`. Nothing is changed when the
/// row is absent, ambiguous or malformed.
fn repair_lines(
    lines: &mut [String],
    id: &str,
    prefix: &str,
    text: &str,
    by: &str,
    date: &str,
) -> Result<RowRepair, String> {
    let text = one_cell(text);
    if text.is_empty() {
        return Err("--text must not be empty".to_string());
    }
    let by = one_cell(by);
    if by.is_empty() {
        return Err("--by must not be empty".to_string());
    }
    let at = match rows_of(lines, id, prefix).as_slice() {
        [one] => *one,
        [] => return Err(format!("{id}: not in this queue file")),
        many => {
            let locs: Vec<String> = many.iter().map(|i| (i + 1).to_string()).collect();
            return Err(format!(
                "{id} identifies {} rows (lines {}): renumber first; nothing written",
                many.len(),
                locs.join(", ")
            ));
        }
    };
    let header: Vec<String> = lines[..at]
        .iter()
        .rev()
        .map(|l| cells(l))
        .find(|c| c.first().is_some_and(|f| normalize_header(f) == "id"))
        .map(|c| c.iter().map(|h| normalize_header(h)).collect())
        .ok_or_else(|| format!("{id}: no table header above the row; nothing written"))?;
    let mut row = cells(&lines[at]);
    if row.len() != header.len() {
        return Err(format!(
            "{id}: line {} has {} cells, the header has {} (an unescaped '|'?); fix the row first; nothing written",
            at + 1,
            row.len(),
            header.len()
        ));
    }
    let item_col = header
        .iter()
        .position(|h| matches!(h.as_str(), "item" | "description" | "title"))
        .ok_or_else(|| format!("{id}: no Item column in the table header; nothing written"))?;
    let old = row[item_col].trim().to_string();
    let new = format!("{text}; {date}: text translated to English by {by}");
    if new == old {
        return Err(format!("{id} already reads that text; nothing written"));
    }
    row[item_col] = new.clone();
    let updated_row = format!("| {} |", row.join(" | "));
    let expect = lines[at].clone();
    lines[at] = updated_row.clone();
    Ok(RowRepair {
        old,
        new,
        row: updated_row,
        expect,
    })
}

/// Calculates the repair of `id` in its queue file; writes nothing.
pub fn plan_repair(
    root: &Path,
    queue: &str,
    id: &str,
    text: &str,
    by: &str,
    date: &str,
) -> Result<TextChange, String> {
    let queue = queue.trim().trim_end_matches('-').to_uppercase();
    let declared = queue_index::declared_prefixes();
    let q = registry()
        .into_iter()
        .find(|q| q.prefix.trim_end_matches('-').eq_ignore_ascii_case(&queue))
        .ok_or_else(|| format!("{queue}: not a declared queue ({})", declared.join(", ")))?;
    let id = super::ids::canonical(id).map_err(|e| e.to_string())?;
    if extract_id(&id, &q.prefix).is_none() {
        return Err(format!("{id} is not a {} id; nothing written", q.prefix));
    }
    let dir = resolve_queue_dir(root, &q)
        .ok_or_else(|| format!("{id}: queue {} not found under {}", q.name, root.display()))?;
    let active_path = dir.join(BACKLOG_REL);
    let archive_path = dir.join(ARCHIVE_REL);
    let active = fs::read_to_string(&active_path)
        .map_err(|e| format!("cannot read {}: {e}", active_path.display()))?;
    let archive = fs::read_to_string(&archive_path)
        .map_err(|e| format!("cannot read {}: {e}", archive_path.display()))?;
    let active_lines: Vec<String> = active.split('\n').map(str::to_string).collect();
    let archive_lines: Vec<String> = archive.split('\n').map(str::to_string).collect();

    let mut found: Vec<(bool, PathBuf, String, usize)> = Vec::new();
    for (archived, path, lines) in [
        (false, &active_path, &active_lines),
        (true, &archive_path, &archive_lines),
    ] {
        for at in rows_of(lines, &id, &q.prefix) {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            found.push((archived, path.clone(), name, at));
        }
    }
    let (archived, path, _, _) = match found.as_slice() {
        [one] => one.clone(),
        [] => {
            return Err(format!(
                "{id} is in neither {BACKLOG_REL} nor {ARCHIVE_REL}; nothing written"
            ));
        }
        many => {
            let locs: Vec<String> = many
                .iter()
                .map(|(_, _, name, at)| format!("{name}:{}", at + 1))
                .collect();
            return Err(format!(
                "{id} identifies {} rows ({}): fix the duplicate first; nothing written",
                many.len(),
                locs.join(", ")
            ));
        }
    };
    let (before, mut lines) = if archived {
        (archive, archive_lines)
    } else {
        (active, active_lines)
    };
    let repair = repair_lines(&mut lines, &id, &q.prefix, text, by, date)?;
    Ok(TextChange {
        snapshot: Snapshot::of(&path, before),
        old: repair.old,
        new: repair.new,
        row: repair.row,
        archived,
        expect: repair.expect,
    })
}

/// Entry point of `stenio backlog repair-text`. Exit codes: 0 done, 1 refused, 2 usage,
/// 3 ledger unavailable.
pub fn run_cli(argv: &[String]) -> i32 {
    let a = match RepairArgs::try_parse_from(argv) {
        Ok(a) => a,
        Err(e) => return crate::util::usage_exit(&e),
    };
    let root = crate::opportunity::vault_root(a.path.as_deref());
    let queue = a.queue.trim().trim_end_matches('-').to_uppercase();
    let id = match super::ids::canonical(&a.id) {
        Ok(id) => id,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    let date = a
        .date
        .clone()
        .unwrap_or_else(|| chrono::Local::now().format("%Y-%m-%d").to_string());
    let by = crate::hub::config::worker_or_env(a.by.as_deref())
        .unwrap_or_else(|| "stenio backlog repair-text".to_string());
    if let Err(e) = super::outside::refuse_changed(&root, std::slice::from_ref(&queue)) {
        eprintln!("{e}");
        return e.exit_code();
    }
    let res = crate::hub::guard::guarded(
        &root,
        std::slice::from_ref(&queue),
        a.worker.as_deref(),
        a.dry_run,
        || {
            let change = plan_repair(&root, &queue, &id, &a.text, &by, &date)?;
            if !a.dry_run {
                let op = RowOp::Replace {
                    id: id.clone(),
                    expect: change.expect.clone(),
                    new: change.row.clone(),
                };
                let merged = super::merge::commit(&change.snapshot, &Rewrite::rows(vec![op]))?;
                if let Some(note) = merged.note() {
                    println!("{note}");
                }
            }
            let files = if a.dry_run {
                Vec::new()
            } else {
                vec![change.snapshot.path.clone()]
            };
            Ok((
                change,
                crate::hub::guard::Written {
                    rows: vec![id.clone()],
                    files,
                },
            ))
        },
    );
    match res {
        Ok(change) => {
            let verb = if a.dry_run {
                "would repair"
            } else {
                "repaired"
            };
            let place = if change.archived {
                "archived row"
            } else {
                "open row"
            };
            println!(
                "{verb} {id} in {} ({place})",
                change.snapshot.path.display()
            );
            println!("  before: {}", change.old);
            println!("  after:  {}", change.new);
            println!("  row:    {}", change.row);
            0
        }
        Err(e) => {
            eprintln!("{}", crate::hub::guard::failure_text(&e));
            e.exit_code()
        }
    }
}

/// Cheap checks of the row rewrite, registered in `--self-test` (no file is touched).
pub fn self_test_cases() -> Vec<(String, bool)> {
    let seeded = || {
        vec![
            "| ID | Item | Ref | Sev | State | Origin | Recurrence |".to_string(),
            "|---|---|---|---|---|---|---|".to_string(),
            "| **GB-001** | Texto em portugues | `area.md` | 🟡 | open | test | — |".to_string(),
            "| **GB-002** | Untouched | `area.md` | 🔵 | blocked | test | — |".to_string(),
        ]
    };
    let mut rewritten = seeded();
    let repair = repair_lines(
        &mut rewritten,
        "GB-001",
        "GB-",
        "English text",
        "tester",
        "2026-12-05",
    );
    let keeps_row = repair.as_ref().is_ok_and(|r| {
        r.row == "| **GB-001** | English text; 2026-12-05: text translated to English by tester | `area.md` | 🟡 | open | test | — |"
            && rewritten[3] == seeded()[3]
    });
    let mut absent = seeded();
    let refuses = repair_lines(
        &mut absent,
        "GB-009",
        "GB-",
        "English",
        "tester",
        "2026-12-05",
    )
    .is_err()
        && absent == seeded();
    vec![
        (
            "backlog: repair-text rewrites one Item cell and keeps the row".to_string(),
            keeps_row,
        ),
        (
            "backlog: repair-text refuses an unknown id without changing a line".to_string(),
            refuses,
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempVault(PathBuf);

    impl TempVault {
        fn new(name: &str) -> Self {
            let root =
                std::env::temp_dir().join(format!("stenio-repair-{name}-{}", std::process::id()));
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

    const ACTIVE: &str = "\
| ID | Item | Ref | Sev | State | Origin | Recurrence |
|---|---|---|---|---|---|---|
| **GB-575** | Texto em português | `area.md` | 🟡 | open | test | — |
| **GB-576** | Untouched | `area.md` | 🔵 | blocked | test | — |
";

    const ARCHIVE: &str = "\
| ID | Item | Ref | Sev | State | Closed | Recurred-by |
|---|---|---|---|---|---|---|
| **GB-900** | Texto antigo em português | `area.md` | 🟡 | resolved | 2026-12-04 | — |
";

    fn seeded(name: &str) -> TempVault {
        let dir = TempVault::new(name);
        fs::write(dir.0.join("governance/backlog.md"), ACTIVE).ok();
        fs::write(dir.0.join("governance/backlog-archive.md"), ARCHIVE).ok();
        dir
    }

    /// The text the write merges into the file, computed the way every write does it.
    fn written(change: &TextChange, id: &str) -> String {
        let op = RowOp::Replace {
            id: id.to_string(),
            expect: change.expect.clone(),
            new: change.row.clone(),
        };
        super::super::merge::prepare(&change.snapshot, &Rewrite::rows(vec![op]))
            .map(|m| m.text)
            .unwrap_or_default()
    }

    #[test]
    fn rewrites_the_item_cell_and_keeps_id_and_state() {
        let dir = seeded("open");
        let change = plan_repair(
            &dir.0,
            "gb",
            "gb-575",
            "Translate the row text",
            "hermes",
            "2026-12-05",
        )
        .unwrap_or_else(|e| panic!("plan_repair failed: {e}"));
        assert_eq!(change.snapshot.path, dir.0.join("governance/backlog.md"));
        assert!(!change.archived);
        assert_eq!(change.old, "Texto em português");
        assert_eq!(
            change.row,
            "| **GB-575** | Translate the row text; 2026-12-05: text translated to English by hermes | `area.md` | 🟡 | open | test | — |"
        );
        let after = written(&change, "GB-575");
        assert!(after.contains("| **GB-576** | Untouched | `area.md` | 🔵 | blocked | test | — |"));
        assert!(!after.contains("português"));
        assert_eq!(after.lines().count(), ACTIVE.lines().count());
    }

    #[test]
    fn repairs_an_archived_row_in_the_archive() {
        let dir = seeded("archive");
        let change = plan_repair(&dir.0, "GB", "GB-900", "Old text", "hermes", "2026-12-05")
            .unwrap_or_else(|e| panic!("plan_repair failed: {e}"));
        assert!(change.archived);
        assert_eq!(
            change.snapshot.path,
            dir.0.join("governance/backlog-archive.md")
        );
        let after = written(&change, "GB-900");
        assert!(after.contains("| resolved | 2026-12-04 | — |"));
        assert!(
            change
                .new
                .starts_with("Old text; 2026-12-05: text translated")
        );
    }

    #[test]
    fn refuses_an_unknown_row_or_a_queue_that_does_not_match() {
        let dir = seeded("reject");
        assert!(plan_repair(&dir.0, "GB", "GB-404", "Text", "hermes", "2026-12-05").is_err());
        assert!(plan_repair(&dir.0, "HB", "GB-575", "Text", "hermes", "2026-12-05").is_err());
        assert!(plan_repair(&dir.0, "GB", "GB-575", "   ", "hermes", "2026-12-05").is_err());
        // A second row with the same id makes the target ambiguous.
        fs::write(
            dir.0.join("governance/backlog.md"),
            format!("{ACTIVE}| **GB-575** | Duplicate | `area.md` | 🟡 | open | test | — |\n"),
        )
        .ok();
        assert!(plan_repair(&dir.0, "GB", "GB-575", "Text", "hermes", "2026-12-05").is_err());
    }
}
