//! `stenio backlog note <ID> --note <text>`: strictly append-only note on an open row in
//! `backlog.md` under `guard::guarded()` and `outside::refuse_changed()`, without touching
//! `State` or `Acceptance`. The write is a row operation merged into the file read inside the
//! lock, so a row another worker wrote in the meantime survives it.

use std::fs;
use std::path::{Path, PathBuf};

use clap::Parser;

use super::close::{clean_note, rows_of};
use super::integrity::cells;
use super::merge::{Rewrite, RowOp, Snapshot};
use super::{BACKLOG_REL, extract_id, registry, resolve_queue_dir};

#[derive(Parser, Debug)]
#[command(
    name = "stenio backlog note",
    about = "Append a dated note to an open row in backlog.md without touching State or Acceptance"
)]
struct NoteArgs {
    /// Open row id, e.g. GB-123
    id: String,
    #[arg(long, help = "Note text to append")]
    note: String,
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

/// Computes the row operation that appends `note` to `id`; reads, writes nothing.
pub fn plan_note(root: &Path, id: &str, note: &str, date: &str) -> Result<NoteChange, String> {
    let id = id.trim().to_uppercase();
    let note = clean_note(note);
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
    let target_col = header
        .iter()
        .position(|h| matches!(h.as_str(), "notes" | "note" | "evidence"))
        .or_else(|| {
            header
                .iter()
                .position(|h| matches!(h.as_str(), "item" | "description" | "title"))
        })
        .ok_or_else(|| format!("{id}: no Notes, Evidence, or Item column in header"))?;
    let existing = row[target_col].trim();
    let entry = format!("{date}: {note}");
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

/// Entry point of `stenio backlog note`. Exit codes: 0 done, 1 refused, 2 usage, 3 ledger unavailable.
pub fn run_cli(argv: &[String]) -> i32 {
    let a = match NoteArgs::try_parse_from(argv) {
        Ok(a) => a,
        Err(e) => return crate::util::usage_exit(&e),
    };
    let root = crate::opportunity::vault_root(a.path.as_deref());
    let id = a.id.trim().to_uppercase();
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
            let change = plan_note(&root, &id, &a.note, &date)?;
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
            let verb = if a.dry_run { "would update" } else { "updated" };
            println!("{verb} {id} in {}", change.snapshot.path.display());
            println!("  {}", change.row);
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
        assert_eq!(change.snapshot.path, backlog);
        assert!(
            change
                .row
                .contains("Initial description; 2026-12-03: checked logs / ok")
        );
        assert!(change.row.contains("| open |"));
        assert!(change.expect.contains("Initial description"));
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

        let change = plan_note(&dir.0, "GB-998", "first note", "2026-12-03")
            .unwrap_or_else(|e| panic!("plan_note failed: {e}"));
        assert_eq!(
            change.row,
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
