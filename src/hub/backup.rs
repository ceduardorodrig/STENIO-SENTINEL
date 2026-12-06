//! Ledger backup: an online snapshot plus the event export, each proven by restoring it into a
//! scratch directory and auditing the restored copy. A receipt beside the ledger lets
//! `hub status` report a backup that stopped happening.

use chrono::{NaiveDateTime, Utc};
use serde_json::{Value, json};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

use super::store::{self, Store};
use super::{HubError, HubResult, audit, config, view};

const STAMP: &str = "%Y%m%dT%H%M%S%3fZ";
const PREFIX: &str = "hub-";
/// A ledger only grows: every event is appended to the chain, never rewritten. A snapshot that
/// lost more than half of the events of the previous one is therefore not a smaller ledger but a
/// wrong one, and the owner must see it. 50% leaves room for a legitimate pruning of a queue, which
/// removes rows and not events, while a ledger that went backwards loses the bulk of its history.
const SHRINK_WARN_PERCENT: usize = 50;

fn io(what: &str, path: &Path, e: std::io::Error) -> HubError {
    HubError::Store(format!("cannot {what} {}: {e}", path.display()))
}

fn receipt_of(db: &Path) -> PathBuf {
    let mut name = db.as_os_str().to_owned();
    name.push(".backup.json");
    PathBuf::from(name)
}

fn private(path: &Path) -> HubResult<()> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| io("protect", path, e))
}

/// Non-empty lines of an exported ledger: one event each.
fn exported_events(exported: &str) -> usize {
    exported.lines().filter(|l| !l.trim().is_empty()).count()
}

/// A snapshot with no events is not a backup. An empty ledger passes the audit because there is
/// nothing to break, so without this guard `hub backup` and `hub backup --check` accept a
/// 74 KB proof of nothing.
fn require_events(snapshot: &Path, events: usize) -> HubResult<()> {
    if events > 0 {
        return Ok(());
    }
    Err(HubError::refused(
        "backup_invalid",
        format!(
            "{} holds no events: an empty ledger passes the audit and proves nothing",
            snapshot.display()
        ),
        "stenio hub backup --out <dir> on the machine that holds a ledger with events",
    ))
}

/// Events of the export written beside `snapshot`, when that export is there to read.
fn sibling_events(snapshot: &Path) -> Option<usize> {
    std::fs::read_to_string(snapshot.with_extension("events.jsonl"))
        .ok()
        .map(|text| exported_events(&text))
}

/// A drop of more than `SHRINK_WARN_PERCENT` against the previous valid snapshot is reported, never
/// refused: both numbers are what lets the owner see a ledger that went backwards.
fn shrink_warning(previous: Option<usize>, current: usize) -> Option<Value> {
    let previous = previous.filter(|p| *p > 0)?;
    let lost = previous.saturating_sub(current);
    if lost * 100 <= previous * SHRINK_WARN_PERCENT {
        return None;
    }
    Some(
        json!({"previous_events": previous, "current_events": current,
        "percent_lost": lost * 100 / previous}),
    )
}

/// Restores `snapshot` into a private local scratch directory, audits it there and returns the
/// audit report with the event export. The backup folder itself may be synchronised or remote,
/// where a ledger is never opened.
fn restore_test(snapshot: &Path) -> HubResult<(Value, String)> {
    let scratch = std::env::temp_dir().join(format!(
        "stenio-restore-test-{}-{}",
        std::process::id(),
        Utc::now().timestamp_micros()
    ));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&scratch)
        .map_err(|e| io("create", &scratch, e))?;
    let result = (|| {
        let copy = scratch.join("hub.db");
        std::fs::copy(snapshot, &copy).map_err(|e| io("restore", snapshot, e))?;
        let mut store = Store::open(&copy)?;
        let report = audit::audit(&mut store, None, false)?;
        let events = view::export(&mut store, None)?;
        require_events(snapshot, exported_events(&events))?;
        Ok::<_, HubError>((report, events))
    })();
    std::fs::remove_dir_all(&scratch).map_err(|e| io("remove", &scratch, e))?;
    let (report, events) = result?;
    if report["ok"] != json!(true) {
        return Err(HubError::refused(
            "backup_invalid",
            format!(
                "the restored copy of {} fails the audit",
                snapshot.display()
            ),
            "stenio hub audit",
        )
        .with("audit", report));
    }
    Ok((report, events))
}

/// Snapshots in `dir`, oldest first, with the instant their name records.
fn snapshots(dir: &Path) -> HubResult<Vec<(NaiveDateTime, PathBuf)>> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(|e| io("read", dir, e))? {
        let path = entry.map_err(|e| io("read", dir, e))?.path();
        let at = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_prefix(PREFIX)?.strip_suffix(".db"))
            .and_then(|s| NaiveDateTime::parse_from_str(s, STAMP).ok());
        if let Some(at) = at {
            found.push((at, path));
        }
    }
    found.sort();
    Ok(found)
}

/// Writes a snapshot and its event export into `out`, restore-tests it and keeps the newest
/// `keep` snapshots.
pub fn backup(out: &Path, keep: usize) -> HubResult<Value> {
    let db = config::db_path()?;
    if !db.exists() {
        return Err(HubError::Store(format!("no ledger at {}", db.display())));
    }
    std::fs::create_dir_all(out).map_err(|e| io("create", out, e))?;
    let mut store = Store::open(&db)?;
    // The previous valid snapshot is the yardstick: its export was written only after it passed.
    let previous = snapshots(out)?.last().and_then(|(_, p)| sibling_events(p));
    let file = out.join(format!("{PREFIX}{}.db", Utc::now().format(STAMP)));
    store.snapshot(&file)?;
    let proven = private(&file).and_then(|()| {
        let (_, events) = restore_test(&file)?;
        let jsonl = file.with_extension("events.jsonl");
        std::fs::write(&jsonl, &events).map_err(|e| io("write", &jsonl, e))?;
        private(&jsonl)?;
        Ok(exported_events(&events))
    });
    let events = match proven {
        Ok(count) => count,
        Err(e) => {
            // An unproven snapshot must not pass for a backup.
            std::fs::remove_file(&file).map_err(|x| io("remove", &file, x))?;
            return Err(e);
        }
    };
    let receipt = receipt_of(&db);
    let text = json!({"file": file.display().to_string(), "at": Utc::now().timestamp()});
    std::fs::write(&receipt, text.to_string()).map_err(|e| io("write", &receipt, e))?;
    let all = snapshots(out)?;
    let mut pruned = 0;
    for (_, old) in all.iter().take(all.len().saturating_sub(keep.max(1))) {
        std::fs::remove_file(old).map_err(|e| io("remove", old, e))?;
        let jsonl = old.with_extension("events.jsonl");
        if jsonl.exists() {
            std::fs::remove_file(&jsonl).map_err(|e| io("remove", &jsonl, e))?;
        }
        pruned += 1;
    }
    Ok(
        json!({"ok": true, "file": file.display().to_string(), "events": events,
        "restore_test": "audit ok", "pruned": pruned,
        "shrink": shrink_warning(previous, events)}),
    )
}

/// Refuses unless the newest snapshot in `dir` is young enough and restores cleanly.
pub fn check(dir: &Path, max_age_secs: u64) -> HubResult<Value> {
    let stale = |message: String| {
        HubError::refused(
            "backup_stale",
            message,
            "stenio hub backup --out <dir>; check the backup timer",
        )
    };
    let mut all = snapshots(dir)?;
    let Some((at, file)) = all.pop() else {
        return Err(stale(format!("no ledger backup in {}", dir.display())));
    };
    // The snapshot before the newest is the yardstick for a ledger that went backwards.
    let previous = all.last().and_then(|(_, p)| sibling_events(p));
    let age = (Utc::now().naive_utc() - at).num_seconds();
    if age > i64::try_from(max_age_secs).unwrap_or(i64::MAX) {
        return Err(stale(format!(
            "newest ledger backup {} is {} h old (limit {} h)",
            file.display(),
            age / 3600,
            max_age_secs / 3600
        )));
    }
    let (_, events) = restore_test(&file)?;
    same_history(&config::db_path()?, &file, &events)?;
    let count = exported_events(&events);
    Ok(
        json!({"ok": true, "file": file.display().to_string(), "age_secs": age,
        "events": count, "restore_test": "audit ok",
        "shrink": shrink_warning(previous, count)}),
    )
}

/// A snapshot backs up this ledger only when its last event is the live event of that number.
fn same_history(db: &Path, file: &Path, exported: &str) -> HubResult<()> {
    if !db.exists() {
        return Err(HubError::Store(format!("no ledger at {}", db.display())));
    }
    let last: Value = exported
        .lines()
        .rfind(|l| !l.trim().is_empty())
        .and_then(|l| serde_json::from_str(l).ok())
        .unwrap_or(Value::Null);
    let live = Store::open(db)?.read(store::events)?;
    let found = last["seq"]
        .as_i64()
        .and_then(|seq| live.iter().find(|e| e.seq == seq));
    if found.is_some_and(|e| last["hash"] == json!(e.hash)) {
        return Ok(());
    }
    Err(HubError::refused(
        "backup_foreign",
        format!(
            "{} does not hold the history of the ledger at {}",
            file.display(),
            db.display()
        ),
        "stenio hub backup --out <dir> on the machine that holds the ledger",
    ))
}

/// Why the last backup of the ledger at `db` does not count, if it does not.
pub fn overdue(db: &Path, max_age_secs: u64) -> Option<String> {
    let text = std::fs::read_to_string(receipt_of(db)).ok();
    let receipt: Option<Value> = text.and_then(|t| serde_json::from_str(&t).ok());
    let Some(receipt) = receipt else {
        return Some("this ledger was never backed up".to_string());
    };
    let file = receipt["file"].as_str().unwrap_or_default();
    if !Path::new(file).is_file() {
        return Some(format!("the last backup file is gone: {file}"));
    }
    let age = Utc::now().timestamp() - receipt["at"].as_i64().unwrap_or_default();
    (age > i64::try_from(max_age_secs).unwrap_or(i64::MAX))
        .then(|| format!("the last backup is {} h old: {file}", age / 3600))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The export as `hub backup` writes it: the private JSONL beside the snapshot.
    fn export(count: usize) -> String {
        (0..count)
            .map(|n| format!("{{\"seq\":{n},\"kind\":\"join\"}}\n"))
            .collect()
    }

    /// (a) A ledger with no events passes the audit because there is nothing to break. A snapshot
    /// of it proves nothing, so the restore test refuses it instead of calling it a backup.
    #[test]
    fn a_snapshot_without_events_is_refused() {
        assert_eq!(exported_events(""), 0);
        assert_eq!(exported_events("\n  \n"), 0);
        let snapshot = Path::new("/backups/hub-20261204T000000000Z.db");
        let refused = require_events(snapshot, exported_events(""))
            .expect_err("an empty ledger cannot be proven");
        let out = refused.to_json();
        assert_eq!(out["code"], "backup_invalid");
        assert_eq!(out["ok"], false);
        assert!(
            out["message"]
                .as_str()
                .is_some_and(|m| m.contains("holds no events") && m.contains("20261204T000000000Z")),
            "{out}"
        );
        assert!(require_events(snapshot, 1).is_ok());
    }

    /// (b) The ledger grows monotonically, so losing 60% of the events is a wrong snapshot, not a
    /// smaller one: it is reported with both numbers and the owner decides. Never a refusal.
    #[test]
    fn a_ledger_that_lost_60_percent_is_reported_with_both_numbers() {
        let warning = shrink_warning(Some(100), 40).expect("a 60% drop must be reported");
        assert_eq!(warning["previous_events"], 100);
        assert_eq!(warning["current_events"], 40);
        assert_eq!(warning["percent_lost"], 60);
        // Half is the edge the const names: only *more* than half is a warning.
        assert!(shrink_warning(Some(100), 50).is_none());
        assert!(shrink_warning(Some(10), 5).is_none());
        assert!(shrink_warning(Some(10), 4).is_some());
    }

    /// (c) Normal growth, and a first backup with no snapshot to compare against, pass silently.
    #[test]
    fn a_ledger_that_grew_passes_without_a_warning() {
        assert!(shrink_warning(Some(100), 130).is_none());
        assert!(shrink_warning(Some(100), 100).is_none());
        assert!(shrink_warning(None, 130).is_none());
        assert!(shrink_warning(Some(0), 5).is_none());
    }

    /// The yardstick is the export written beside the previous snapshot, which only exists once
    /// that snapshot passed: a missing export means no comparison instead of a false alarm.
    #[test]
    fn the_previous_count_comes_from_the_export_beside_the_snapshot() {
        let dir = std::env::temp_dir().join(format!("stenio-backup-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch");
        let snapshot = dir.join("hub-20261204T000000000Z.db");
        std::fs::write(&snapshot, b"snapshot").expect("snapshot");
        assert_eq!(sibling_events(&snapshot), None);
        std::fs::write(snapshot.with_extension("events.jsonl"), export(12)).expect("export");
        assert_eq!(sibling_events(&snapshot), Some(12));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
