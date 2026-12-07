//! `stenio backlog set-state <ID> --state open|in-progress|blocked --note <why>`: rewrites only
//! the `State` cell of one row in `backlog.md`, keeps the row in the active queue, and records one
//! `backlog_write` event under `guard::guarded()` and `outside::refuse_changed()` (GB-559).
//!
//! Closing stays the job of `backlog close`: a closed state here is refused, because accepting it
//! would archive a live row by another name. `in-progress` is accepted as the command-line spelling
//! of the table's canonical `in progress`.

use std::fs;
use std::path::{Path, PathBuf};

use clap::Parser;

use super::close::{clean_note, rows_of};
use super::integrity::cells;
use super::merge::{Rewrite, RowOp, Snapshot};
use super::{BACKLOG_REL, extract_id, normalize_header, registry, resolve_queue_dir};

/// States this verb may write. Closing a row belongs to `backlog close`.
const ACTIVE_CHOICES: [&str; 4] = ["open", "in-progress", "in progress", "blocked"];

#[derive(Parser, Debug)]
#[command(
    name = "stenio backlog set-state",
    about = "Rewrite only the State cell of one open row, keeping it in the active queue",
    after_help = "Accepted states: open, in-progress, blocked. `in-progress` is written as the \
                  table's `in progress`. A closed state is refused: use `stenio backlog close`."
)]
struct SetStateArgs {
    /// Open row id, e.g. GB-123
    id: String,
    #[arg(
        long,
        value_parser = ACTIVE_CHOICES,
        help = "New state: open, in-progress or blocked"
    )]
    state: String,
    #[arg(
        long,
        help = "Why the state changes; recorded in the backlog_write ledger event"
    )]
    note: String,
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
pub struct StateChange {
    /// The file as the plan read it, with its fingerprint.
    pub snapshot: Snapshot,
    /// The state cell as it was.
    pub old: String,
    /// The state cell as it will be written.
    pub new: String,
    /// The whole row after the change.
    pub row: String,
    /// The row's line before the change; the write refuses when it no longer reads so.
    pub expect: String,
}

/// The canonical cell for a state word accepted on the command line.
fn canonical(state: &str) -> Option<&'static str> {
    match state.trim().to_ascii_lowercase().as_str() {
        "open" => Some("open"),
        "in-progress" | "in progress" => Some("in progress"),
        "blocked" => Some("blocked"),
        _ => None,
    }
}

/// Computes the updated `backlog.md` content for `id`; writes nothing.
pub fn plan_set_state(
    root: &Path,
    id: &str,
    state: &str,
    note: &str,
) -> Result<StateChange, String> {
    let id = super::ids::canonical(id).map_err(|e| e.to_string())?;
    if clean_note(note).is_empty() {
        return Err("--note must not be empty".to_string());
    }
    let new = canonical(state)
        .ok_or_else(|| format!("state '{state}' is not one of open, in-progress, blocked"))?;
    let q = registry()
        .into_iter()
        .find(|q| extract_id(&id, &q.prefix).is_some())
        .ok_or_else(|| format!("{id}: no queue has this prefix (backlog-queues.toml)"))?;
    let dir = resolve_queue_dir(root, &q)
        .ok_or_else(|| format!("{id}: queue {} not found under {}", q.name, root.display()))?;
    let path = dir.join(BACKLOG_REL);
    let before =
        fs::read_to_string(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let lines: Vec<String> = before.split('\n').map(str::to_string).collect();
    let at = match rows_of(&lines, &id, &q.prefix).as_slice() {
        [one] => *one,
        [] => return Err(super::ids::absent(&id, BACKLOG_REL, &[&before])),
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
    let state_col = header
        .iter()
        .position(|h| matches!(h.as_str(), "state" | "estado"))
        .ok_or_else(|| format!("{id}: no State column in the table header; nothing written"))?;
    let old = row[state_col].trim().to_string();
    if old == new {
        return Err(format!("{id} is already '{new}'; nothing written"));
    }
    row[state_col] = new.to_string();
    let updated_row = format!("| {} |", row.join(" | "));
    let expect = lines[at].clone();
    Ok(StateChange {
        snapshot: Snapshot::of(&path, before),
        old,
        new: new.to_string(),
        row: updated_row,
        expect,
    })
}

/// Entry point of `stenio backlog set-state`. Exit codes: 0 done, 1 refused, 2 usage, 3 ledger unavailable.
pub fn run_cli(argv: &[String]) -> i32 {
    let a = match SetStateArgs::try_parse_from(argv) {
        Ok(a) => a,
        Err(e) => return crate::util::usage_exit(&e),
    };
    let root = crate::opportunity::vault_root(a.path.as_deref());
    let id = match super::ids::canonical(&a.id) {
        Ok(id) => id,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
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
    if let Err(e) = super::outside::refuse_changed(&root, std::slice::from_ref(&prefix)) {
        eprintln!("{e}");
        return e.exit_code();
    }
    let note = clean_note(&a.note);
    let res = crate::hub::guard::guarded(
        &root,
        std::slice::from_ref(&prefix),
        a.worker.as_deref(),
        a.dry_run,
        || {
            let change = plan_set_state(&root, &id, &a.state, &a.note)?;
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
                "would set-state"
            } else {
                "set-state"
            };
            println!("{verb} {id} in {}", change.snapshot.path.display());
            println!("  State: {} -> {}", change.old, change.new);
            println!("  Why: {note}");
            if a.dry_run {
                println!("  {}", change.row);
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
            let root = std::env::temp_dir()
                .join(format!("stenio-set-state-{name}-{}", std::process::id()));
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

    const INITIAL: &str = "\
| ID | Item | Ref | Sev | State | Origin | Recurrence |
|---|---|---|---|---|---|---|
| GB-999 | Blocked work | `area.md` | 🟡 | open | test | — |
| GB-998 | Another row | `area.md` | 🔵 | in progress | test | — |
";

    fn seeded(name: &str) -> TempVault {
        let dir = TempVault::new(name);
        fs::write(dir.0.join("governance/backlog.md"), INITIAL).ok();
        dir
    }

    /// The text the write merges into the file, computed the way every write does it.
    fn written(change: &StateChange, id: &str) -> String {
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
    fn rewrites_only_the_state_cell_and_keeps_the_row() {
        let dir = seeded("cell");
        let change = plan_set_state(&dir.0, "gb-999", "blocked", "waiting on GB-409")
            .unwrap_or_else(|e| panic!("plan_set_state failed: {e}"));
        assert_eq!(change.old, "open");
        assert_eq!(change.new, "blocked");
        assert_eq!(
            change.row,
            "| GB-999 | Blocked work | `area.md` | 🟡 | blocked | test | — |"
        );
        let after = written(&change, "GB-999");
        assert!(after.contains(&change.row));
        // The other row and every other cell are untouched.
        assert!(
            after.contains("| GB-998 | Another row | `area.md` | 🔵 | in progress | test | — |")
        );
        assert_eq!(after.lines().count(), INITIAL.lines().count());
        assert!(!after.contains("| open |"));
    }

    #[test]
    fn in_progress_is_written_as_the_table_spelling() {
        let dir = seeded("hyphen");
        let change = plan_set_state(&dir.0, "GB-999", "in-progress", "started")
            .unwrap_or_else(|e| panic!("plan_set_state failed: {e}"));
        assert_eq!(change.new, "in progress");
        assert!(change.row.contains("| in progress |"));
    }

    #[test]
    fn refuses_a_closed_state_an_unknown_row_or_an_empty_note() {
        let dir = seeded("reject");
        assert!(plan_set_state(&dir.0, "GB-999", "resolved", "done").is_err());
        assert!(plan_set_state(&dir.0, "GB-999", "blocked", "  ").is_err());
        assert!(plan_set_state(&dir.0, "GB-997", "blocked", "why").is_err());
        // The same state is not a write.
        assert!(plan_set_state(&dir.0, "GB-999", "open", "why").is_err());
    }

    #[test]
    fn the_row_must_stay_well_formed() {
        let dir = TempVault::new("malformed");
        fs::write(
            dir.0.join("governance/backlog.md"),
            "| ID | Item | Ref | Sev | State |\n|---|---|---|---|---|\n\
             | GB-999 | short | `x.md` | 🟡 |\n",
        )
        .ok();
        assert!(plan_set_state(&dir.0, "GB-999", "blocked", "why").is_err());
    }
}
