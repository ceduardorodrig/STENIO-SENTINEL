//! `stenio backlog note <ID> --note <text>`: strictly append-only note on an open row in
//! `backlog.md` under `guard::guarded()` and `outside::refuse_changed()`, without touching
//! `State` or `Acceptance`.

use std::fs;
use std::path::{Path, PathBuf};

use clap::Parser;

use super::close::{clean_note, rows_of};
use super::integrity::cells;
use super::{BACKLOG_REL, extract_id, normalize_header, registry, resolve_queue_dir};
use crate::opportunity::guarded_write;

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

/// Computes the updated `backlog.md` content for `id`, returning `(path, before, after, updated_row)`.
pub fn plan_note(
    root: &Path,
    id: &str,
    note: &str,
    date: &str,
) -> Result<(PathBuf, String, String, String), String> {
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
    let mut lines: Vec<String> = before.split('\n').map(str::to_string).collect();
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
    let updated_row = format!("| {} |", row.join(" | "));
    lines[at] = updated_row.clone();
    Ok((apath, before, lines.join("\n"), updated_row))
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
            let (apath, before, after, row) = plan_note(&root, &id, &a.note, &date)?;
            if !a.dry_run && before != after {
                guarded_write(&apath, &before, &after)
                    .map_err(|e| format!("cannot write {}: {e}", apath.display()))?;
            }
            let files = if before != after {
                vec![apath.clone()]
            } else {
                Vec::new()
            };
            Ok((
                (apath, row),
                crate::hub::guard::Written {
                    rows: vec![id.clone()],
                    files,
                },
            ))
        },
    );
    match res {
        Ok((apath, row)) => {
            let verb = if a.dry_run { "would update" } else { "updated" };
            println!("{verb} {id} in {}", apath.display());
            println!("  {row}");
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

        let (path, _before, after, updated) =
            plan_note(&dir.0, "gb-999", "checked logs | ok.", "2026-12-03")
                .unwrap_or_else(|e| panic!("plan_note failed: {e}"));
        assert_eq!(path, backlog);
        assert!(updated.contains("Initial description; 2026-12-03: checked logs / ok"));
        assert!(updated.contains("| open |"));
        assert!(after.contains(&updated));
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

        let (_path, _before, _after, updated) =
            plan_note(&dir.0, "GB-998", "first note", "2026-12-03")
                .unwrap_or_else(|e| panic!("plan_note failed: {e}"));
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
