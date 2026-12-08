//! One write, merged by row id.
//!
//! Every verb that reads a queue, transforms it and writes the whole file back goes through here.
//! The plan keeps row-level operations, never a document snapshot to overwrite: at write time the
//! file is re-read inside the caller's lock (`guard::guarded`), the operations are applied to what
//! is there *now*, and every row the plan did not name is kept. The invariant is absolute — a row
//! another worker wrote is never dropped by my write.
//!
//! A plan is stale when the file changed between the read that produced it and the write. The
//! fingerprint taken at plan time (size, mtime_ns, sha256) is compared with the one at write time
//! and the difference is named. A change to rows the plan does not touch is merged and reported; a
//! change to the row the plan does touch refuses by name (`row_moved`, `row_gone`, `doc_moved`) and
//! writes nothing, because that row is the one the caller believed it was editing.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use sha2::{Digest, Sha256};

use super::close::{Change, rows_of};
use super::integrity::cells;
use super::{add_pending, extract_id, normalize_header, remove_pending};

/// How many concurrent movements one report line names before it says "and N more".
const NAMED: usize = 4;

/// What a file looked like when it was read: size, modification time and content hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fingerprint {
    pub bytes: u64,
    pub mtime_ns: u128,
    pub sha256: String,
}

impl Fingerprint {
    pub fn of(path: &Path) -> Result<Self, String> {
        let bytes = fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let meta =
            fs::metadata(path).map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
        let mtime_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        Ok(Self {
            bytes: bytes.len() as u64,
            mtime_ns,
            sha256: digest(&bytes),
        })
    }

    /// The fingerprint of `text`, carrying the modification time of `path` when it can be read.
    pub fn for_text(path: &Path, text: &str) -> Self {
        let mtime_ns = fs::metadata(path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        Self {
            bytes: text.len() as u64,
            mtime_ns,
            sha256: digest(text.as_bytes()),
        }
    }

    /// How `now` differs from this fingerprint, in the words a report or a refusal uses.
    pub fn movement(&self, now: &Self) -> String {
        let mut parts = Vec::new();
        if self.bytes != now.bytes {
            parts.push(format!("size {}→{}", self.bytes, now.bytes));
        }
        if self.mtime_ns != now.mtime_ns {
            let delta = now.mtime_ns as i128 - self.mtime_ns as i128;
            parts.push(format!("mtime_ns {delta:+}"));
        }
        if self.sha256 != now.sha256 {
            parts.push(format!(
                "sha256 {}→{}",
                short(&self.sha256),
                short(&now.sha256)
            ));
        }
        if parts.is_empty() {
            "no change".to_string()
        } else {
            parts.join(", ")
        }
    }
}

fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn short(hash: &str) -> &str {
    hash.get(..12).unwrap_or(hash)
}

/// A file as it read at plan time: its text and its fingerprint.
#[derive(Clone, Debug)]
pub struct Snapshot {
    pub path: PathBuf,
    pub text: String,
    pub fingerprint: Fingerprint,
}

impl Snapshot {
    pub fn read(path: &Path) -> Result<Self, String> {
        let text =
            fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let fingerprint = Fingerprint::of(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            text,
            fingerprint,
        })
    }

    pub fn of(path: &Path, text: String) -> Self {
        let fingerprint = Fingerprint::for_text(path, &text);
        Self {
            path: path.to_path_buf(),
            text,
            fingerprint,
        }
    }
}

/// One row-level change, addressed by id instead of by line number.
#[derive(Clone, Debug)]
pub enum RowOp {
    /// Rewrite the whole line of `id`; valid only while it still reads `expect`.
    Replace {
        id: String,
        expect: String,
        new: String,
    },
    /// Drop the line of `id` (the row moved to the archive).
    Remove { id: String, expect: String },
    /// Add `new` after the last row of `prefix`'s table.
    Append { prefix: String, new: String },
}

/// What a verb asks a file to become without naming the document that will hold it.
#[derive(Clone, Debug, Default)]
pub struct Rewrite {
    /// Row operations inside a queue file.
    pub rows: Vec<RowOp>,
    /// Ids the plan saw on this document's `pending:` list and took off it.
    pub drop_pending: Vec<String>,
    /// Ids the plan returns to this document's `pending:` list (a reopen, GB-769).
    pub add_pending: Vec<String>,
}

impl Rewrite {
    pub fn rows(rows: Vec<RowOp>) -> Self {
        Self {
            rows,
            ..Self::default()
        }
    }

    pub fn drop_pending(ids: Vec<String>) -> Self {
        Self {
            drop_pending: ids,
            ..Self::default()
        }
    }

    pub fn add_pending(ids: Vec<String>) -> Self {
        Self {
            add_pending: ids,
            ..Self::default()
        }
    }
}

/// The ids of `ids` this document actually declares on its `pending:` list.
pub fn present_pending(text: &str, ids: &[String]) -> Vec<String> {
    ids.iter()
        .filter(|id| {
            remove_pending(text, std::slice::from_ref(*id)).is_some_and(|after| after != text)
        })
        .cloned()
        .collect()
}

/// The text a rewrite produced and what it met on the way.
#[derive(Clone, Debug)]
pub struct Merged {
    pub path: PathBuf,
    /// The text read at write time, before any operation.
    pub fresh: String,
    /// The text to write.
    pub text: String,
    /// The fingerprint of the file at plan time.
    pub before: Fingerprint,
    /// The fingerprint of the file at write time.
    pub at_write: Fingerprint,
    /// Rows and pending ids that appeared, changed or left since the plan.
    pub moved: Vec<String>,
    /// Rows another worker wrote that this write kept.
    pub kept: Vec<String>,
}

impl Merged {
    /// True when the file moved between the plan and the write.
    pub fn stale(&self) -> bool {
        self.before != self.at_write
    }

    /// True when the merged text is what is already on disk.
    pub fn unchanged(&self) -> bool {
        self.fresh == self.text
    }

    /// What the merged write must tell the caller, or `None` for a write nobody else affected.
    pub fn note(&self) -> Option<String> {
        if !self.stale() {
            return None;
        }
        let mut parts = vec![format!(
            "{} changed since the plan ({})",
            self.path.display(),
            self.before.movement(&self.at_write)
        )];
        if !self.moved.is_empty() {
            parts.push(format!("moved: {}", name(&self.moved)));
        }
        if !self.kept.is_empty() {
            parts.push(format!(
                "kept a row another worker wrote: {}",
                name(&self.kept)
            ));
        }
        Some(format!("merged: {}", parts.join("; ")))
    }
}

fn name(items: &[String]) -> String {
    let head: Vec<&str> = items.iter().take(NAMED).map(String::as_str).collect();
    if items.len() > NAMED {
        format!("{} and {} more", head.join(", "), items.len() - NAMED)
    } else {
        head.join(", ")
    }
}

/// The id of a table row, whatever its queue prefix.
fn id_of(line: &str) -> Option<String> {
    let first = cells(line).into_iter().next()?;
    let trimmed = first.trim_matches(|c: char| c == '*' || c.is_whitespace());
    let (prefix, _) = trimmed.split_once('-')?;
    extract_id(&first, &format!("{prefix}-"))
}

/// Every table row of `text`, keyed by id.
fn rows_by_id(text: &str) -> std::collections::BTreeMap<String, String> {
    text.split('\n')
        .filter(|l| l.trim_start().starts_with('|'))
        .filter_map(|l| id_of(l).map(|id| (id, l.to_string())))
        .collect()
}

/// What changed between the two texts, row by row.
fn movements(old: &str, new: &str) -> (Vec<String>, Vec<String>) {
    let was = rows_by_id(old);
    let now = rows_by_id(new);
    let mut moved = Vec::new();
    let mut kept = Vec::new();
    for (id, line) in &now {
        match was.get(id) {
            None => {
                moved.push(format!("{id} added"));
                kept.push(id.clone());
            }
            Some(before) if before != line => {
                let header = governing_header(new, id);
                moved.push(format!(
                    "{id} changed ({})",
                    cell_delta(before, line, &header)
                ));
                kept.push(id.clone());
            }
            Some(_) => {}
        }
    }
    for id in was.keys() {
        if !now.contains_key(id) {
            moved.push(format!("{id} left"));
        }
    }
    (moved, kept)
}

/// The header of the table holding `id`, best effort.
fn governing_header(text: &str, id: &str) -> Vec<String> {
    let lines: Vec<String> = text.split('\n').map(str::to_string).collect();
    let Some(at) = lines.iter().position(|l| id_of(l).as_deref() == Some(id)) else {
        return Vec::new();
    };
    let cells_of = super::governing_header(&lines, at, id).unwrap_or_default();
    cells_of.iter().map(|h| h.to_lowercase()).collect()
}

/// The cells that differ between two versions of one row.
fn cell_delta(before: &str, after: &str, header: &[String]) -> String {
    let was = cells(before);
    let now = cells(after);
    let mut parts = Vec::new();
    for (i, (a, b)) in was.iter().zip(now.iter()).enumerate() {
        if a != b {
            let column = header
                .get(i)
                .cloned()
                .unwrap_or_else(|| format!("cell {}", i + 1));
            parts.push(format!("{column} {a:?}→{b:?}"));
            if parts.len() == 2 {
                break;
            }
        }
    }
    if parts.is_empty() {
        "line rewritten".to_string()
    } else {
        parts.join(", ")
    }
}

/// The prefix of an id, as `rows_of` wants it.
fn prefix_of(id: &str) -> String {
    id.split_once('-')
        .map(|(p, _)| format!("{p}-"))
        .unwrap_or_default()
}

/// The line index of `id` in `lines`, refusing an id that names no row or more than one.
fn locate(lines: &[String], id: &str, path: &Path) -> Result<usize, String> {
    let rows = rows_of(lines, id, &prefix_of(id));
    match rows.as_slice() {
        [one] => Ok(*one),
        [] => Err(format!(
            "row_gone: {id} is no longer in {} (another writer moved it); nothing written — re-read the queue and retry",
            path.display()
        )),
        many => {
            let locs: Vec<String> = many.iter().map(|i| (i + 1).to_string()).collect();
            Err(format!(
                "row_moved: {id} now names {} rows of {} (lines {}); nothing written",
                many.len(),
                path.display(),
                locs.join(", ")
            ))
        }
    }
}

/// True for a table row of the queue `prefix` (`GB-` and `GB` are both accepted).
pub fn is_row(line: &str, prefix: &str) -> bool {
    if !line.trim_start().starts_with('|') {
        return false;
    }
    let prefix = if prefix.ends_with('-') {
        prefix.to_string()
    } else {
        format!("{prefix}-")
    };
    cells(line)
        .first()
        .is_some_and(|cell| extract_id(cell, &prefix).is_some())
}

/// Inserts `new` after the last table row of `prefix`; `None` when the file has no such row.
pub fn append_row(text: &str, prefix: &str, new: &str) -> Option<String> {
    let lines: Vec<&str> = text.split('\n').collect();
    let last = lines.iter().rposition(|l| is_row(l, prefix))?;
    let mut out: Vec<&str> = lines[..=last].to_vec();
    out.push(new);
    out.extend_from_slice(&lines[last + 1..]);
    Some(out.join("\n"))
}

/// Where a new row of `prefix` goes: after the last one, or right under the table's header when
/// the table holds none yet, so an empty queue still takes its first row.
fn append_at(lines: &[String], prefix: &str) -> Option<usize> {
    if let Some(last) = lines.iter().rposition(|l| is_row(l, prefix)) {
        return Some(last + 1);
    }
    let header = lines.iter().rposition(|l| {
        cells(l)
            .first()
            .is_some_and(|c| normalize_header(c) == "id")
    })?;
    let separator = lines.get(header + 1).is_some_and(|l| is_separator(l));
    Some(header + if separator { 2 } else { 1 })
}

/// The line a new row of `prefix` would be inserted at, so a plan can read the header that
/// governs it before the write appends it.
pub fn insert_point(lines: &[String], prefix: &str) -> Option<usize> {
    append_at(lines, prefix)
}

/// True for a Markdown table separator row (`|---|---|`).
fn is_separator(line: &str) -> bool {
    line.trim_start().starts_with('|')
        && cells(line)
            .iter()
            .all(|c| !c.is_empty() && c.chars().all(|ch| ch == '-' || ch == ':'))
}

/// The lines of one queue file, while the plan's operations are applied to them.
struct Table {
    lines: Vec<String>,
}

impl Table {
    fn of(text: &str) -> Self {
        Self {
            lines: text.split('\n').map(str::to_string).collect(),
        }
    }

    fn text(&self) -> String {
        self.lines.join("\n")
    }

    /// The line index of `id`, refusing when the row no longer reads `expect`.
    fn exact(&self, id: &str, expect: &str, path: &Path) -> Result<usize, String> {
        let at = locate(&self.lines, id, path)?;
        if self.lines[at] != expect {
            return Err(format!(
                "row_moved: {id} changed in {} between the plan and the write (line {}): {}; \
                 nothing written — re-read the queue and retry",
                path.display(),
                at + 1,
                cell_delta(expect, &self.lines[at], &governing_header(&self.text(), id))
            ));
        }
        Ok(at)
    }

    /// Applies one row operation to the lines read at write time.
    fn apply(&mut self, op: &RowOp, path: &Path) -> Result<(), String> {
        match op {
            RowOp::Replace { id, expect, new } => {
                let at = self.exact(id, expect, path)?;
                self.lines[at] = new.clone();
                Ok(())
            }
            RowOp::Remove { id, expect } => {
                let at = self.exact(id, expect, path)?;
                self.lines.remove(at);
                Ok(())
            }
            RowOp::Append { prefix, new } => {
                let at = append_at(&self.lines, prefix).ok_or_else(|| {
                    format!(
                        "no {} row found in {}; nothing written",
                        prefix.trim_end_matches('-'),
                        path.display()
                    )
                })?;
                self.lines.insert(at, new.clone());
                Ok(())
            }
        }
    }
}

/// Applies `rewrite` to a copy of `text`, returning the new text.
fn rewrite_text(snapshot: &Snapshot, rewrite: &Rewrite, fresh: &str) -> Result<String, String> {
    let path = &snapshot.path;
    let mut text = fresh.to_string();
    if !rewrite.rows.is_empty() {
        let mut table = Table::of(&text);
        for op in &rewrite.rows {
            table.apply(op, path)?;
        }
        text = table.text();
    }
    if !rewrite.drop_pending.is_empty() {
        match remove_pending(&text, &rewrite.drop_pending) {
            Some(after) if after != text => text = after,
            _ => {
                return Err(format!(
                    "doc_moved: {} changed since the plan ({}): none of {} is on its `pending:` list any more; nothing written — re-read the queue and retry",
                    path.display(),
                    snapshot
                        .fingerprint
                        .movement(&Fingerprint::for_text(path, fresh)),
                    rewrite.drop_pending.join(", ")
                ));
            }
        }
    }
    for id in &rewrite.add_pending {
        let Some(after) = add_pending(&text, id) else {
            return Err(format!(
                "doc_moved: {} has no inline `pending:` frontmatter to receive {id}; nothing written — add the id to that document by hand and retry",
                path.display()
            ));
        };
        text = after;
    }
    Ok(text)
}

/// Re-reads the file, merges the rewrite into what is there now, and returns the text to write.
/// Nothing is written.
pub fn prepare(snapshot: &Snapshot, rewrite: &Rewrite) -> Result<Merged, String> {
    let fresh = fs::read_to_string(&snapshot.path)
        .map_err(|e| format!("cannot re-read {}: {e}", snapshot.path.display()))?;
    let at_write = Fingerprint::for_text(&snapshot.path, &fresh);
    let (moved, kept) = if fresh == snapshot.text {
        (Vec::new(), Vec::new())
    } else {
        movements(&snapshot.text, &fresh)
    };
    let text = rewrite_text(snapshot, rewrite, &fresh)?;
    Ok(Merged {
        path: snapshot.path.clone(),
        fresh,
        text,
        before: snapshot.fingerprint.clone(),
        at_write,
        moved,
        kept,
    })
}

/// [`prepare`] and the write: the merge is computed from the text on disk and the write refuses
/// when the file changed again in between.
pub fn commit(snapshot: &Snapshot, rewrite: &Rewrite) -> Result<Merged, String> {
    let merged = prepare(snapshot, rewrite)?;
    if !merged.unchanged() {
        crate::opportunity::guarded_write(&merged.path, &merged.fresh, &merged.text)?;
    }
    Ok(merged)
}

/// A file the plan expects to become `rewrite`, as the plan read it. The text is computed the
/// same way the write will compute it, so a plan that cannot be merged refuses before any write.
pub fn planned(snapshot: Snapshot, rewrite: Rewrite) -> Result<Change, String> {
    let after = prepare(&snapshot, &rewrite)?.text;
    Ok(Change {
        path: snapshot.path,
        before: snapshot.text,
        after,
        rewrite,
        fingerprint: snapshot.fingerprint,
    })
}

/// Writes every change of a plan, each merged into the file found on disk at write time, so a
/// row another worker wrote is kept and a row the plan touches refuses by name when it moved.
/// A refusal writes nothing; a write that fails restores the files already written.
pub fn write_plan(changes: &[Change]) -> Result<Vec<String>, String> {
    let mut prepared = Vec::new();
    for c in changes {
        let snapshot = Snapshot {
            path: c.path.clone(),
            text: c.before.clone(),
            fingerprint: c.fingerprint.clone(),
        };
        prepared.push(prepare(&snapshot, &c.rewrite)?);
    }
    let mut notes = Vec::new();
    for (n, merged) in prepared.iter().enumerate() {
        if merged.unchanged() {
            continue;
        }
        if let Err(e) = crate::opportunity::guarded_write(&merged.path, &merged.fresh, &merged.text)
        {
            let mut left = Vec::new();
            for done in prepared[..n].iter().rev() {
                if done.unchanged() {
                    continue;
                }
                if crate::opportunity::guarded_write(&done.path, &done.text, &done.fresh).is_err() {
                    left.push(done.path.display().to_string());
                }
            }
            return Err(if left.is_empty() {
                format!("{e}; earlier writes were restored")
            } else {
                format!("{e}; could NOT restore: {}", left.join(", "))
            });
        }
        if let Some(note) = merged.note() {
            notes.push(note);
        }
    }
    Ok(notes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct Vault(PathBuf);

    impl Vault {
        fn new(name: &str) -> Self {
            let root =
                std::env::temp_dir().join(format!("stenio-merge-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            let _ = fs::create_dir_all(root.join("governance"));
            Self(root)
        }

        fn queue(&self) -> PathBuf {
            self.0.join("governance/backlog.md")
        }

        fn seed(&self, rows: &str) {
            let head = "| ID | Item | Ref | Sev | State | Origin | Recurrence |\n\
                        |---|---|---|---|---|---|---|\n";
            assert!(fs::write(self.queue(), format!("{head}{rows}")).is_ok());
        }

        fn read(&self) -> String {
            fs::read_to_string(self.queue()).unwrap_or_default()
        }

        fn append(&self, row: &str) {
            let mut text = self.read();
            text.push_str(row);
            assert!(fs::write(self.queue(), text).is_ok());
        }
    }

    impl Drop for Vault {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const A: &str = "| GB-001 | First | `area.md` | 🟡 | open | test | — |\n";
    const B: &str = "| GB-002 | Second | `area.md` | 🔵 | open | test | — |\n| GB-003 | Third | `area.md` | 🟡 | in progress | test | — |\n";

    fn replace(snapshot: &Snapshot, id: &str, cell: &str, note: &str) -> RowOp {
        let at = snapshot
            .text
            .lines()
            .position(|l| l.contains(&format!("| {id} |")))
            .unwrap_or_else(|| panic!("{id} not in fixture"));
        let mut row = cells(snapshot.text.lines().nth(at).unwrap_or_default());
        let header = cells(
            snapshot
                .text
                .lines()
                .find(|l| l.contains("| State |"))
                .unwrap_or_default(),
        );
        let col = header.iter().position(|h| h == cell).unwrap_or(4);
        row[col] = note.to_string();
        RowOp::Replace {
            id: id.to_string(),
            expect: snapshot
                .text
                .lines()
                .nth(at)
                .unwrap_or_default()
                .to_string(),
            new: format!("| {} |", row.join(" | ")),
        }
    }

    #[test]
    fn a_row_another_worker_wrote_survives_my_write() {
        let v = Vault::new("kept");
        v.seed(&format!("{A}{B}"));
        // My plan: rename GB-001's Item cell, computed from the file as it is now.
        let plan = Snapshot::read(&v.queue()).unwrap_or_else(|e| panic!("{e}"));
        let op = RowOp::Replace {
            id: "GB-001".to_string(),
            expect: A.trim_end().to_string(),
            new: "| GB-001 | First, noted | `area.md` | 🟡 | open | test | — |".to_string(),
        };
        // Another worker notes GB-002 before my write lands.
        v.append("| GB-002 | Second; 2026-12-06: checked | `area.md` | 🔵 | open | test | — |\n");

        let merged = commit(&plan, &Rewrite::rows(vec![op]))
            .unwrap_or_else(|e| panic!("a concurrent row must merge, not refuse: {e}"));
        let text = v.read();
        assert!(text.contains("First, noted"), "my row is written: {text}");
        assert!(
            text.contains("Second; 2026-12-06: checked"),
            "the row another worker wrote is kept: {text}"
        );
        assert!(
            text.contains("| GB-003 |"),
            "an untouched row is kept: {text}"
        );
        assert!(merged.stale(), "the movement is reported");
        assert!(
            merged.note().is_some_and(|n| n.contains("GB-002")),
            "the report names the row that moved: {:?}",
            merged.note()
        );
    }

    #[test]
    fn a_stale_plan_refuses_by_name_and_writes_nothing() {
        let v = Vault::new("stale");
        v.seed(&format!("{A}{B}"));
        let plan = Snapshot::read(&v.queue()).unwrap_or_else(|e| panic!("{e}"));
        let op = replace(&plan, "GB-001", "State", "blocked");
        // Another worker changes the very row my plan edits, before my write lands.
        let text = v.read().replace(
            "| GB-001 | First | `area.md` | 🟡 | open | test | — |",
            "| GB-001 | First | `area.md` | 🟡 | in progress | test | — |",
        );
        assert!(fs::write(v.queue(), &text).is_ok());
        let before = v.read();

        let err = commit(&plan, &Rewrite::rows(vec![op]))
            .err()
            .unwrap_or_default();
        assert!(err.contains("row_moved"), "{err}");
        assert!(err.contains("GB-001"), "the refusal names the row: {err}");
        assert!(err.contains("state"), "the refusal names the cell: {err}");
        assert_eq!(v.read(), before, "nothing written");
    }

    #[test]
    fn closing_a_row_keeps_the_note_another_worker_left_on_a_neighbour() {
        let v = Vault::new("close-merge");
        v.seed(&format!("{A}{B}"));
        let plan = Snapshot::read(&v.queue()).unwrap_or_else(|e| panic!("{e}"));
        // A peer notes GB-002; my close of GB-001 must not take the note with it.
        let text = v.read().replace(
            "| GB-002 | Second |",
            "| GB-002 | Second; 2026-12-06: peer note |",
        );
        assert!(fs::write(v.queue(), &text).is_ok());
        let op = RowOp::Remove {
            id: "GB-001".to_string(),
            expect: A.trim_end().to_string(),
        };
        let merged = commit(&plan, &Rewrite::rows(vec![op]))
            .unwrap_or_else(|e| panic!("merge refused: {e}"));
        let text = v.read();
        assert!(!text.contains("| GB-001 |"), "{text}");
        assert!(text.contains("peer note"), "{text}");
        assert!(merged.kept.iter().any(|id| id == "GB-002"));
    }

    #[test]
    fn append_lands_after_the_last_row_and_keeps_the_peers_rows() {
        let v = Vault::new("append");
        v.seed(&format!("{A}{B}"));
        let plan = Snapshot::read(&v.queue()).unwrap_or_else(|e| panic!("{e}"));
        v.append("| GB-004 | peer | `area.md` | 🟡 | open | test | — |\n");
        let op = RowOp::Append {
            prefix: "GB-".to_string(),
            new: "| GB-005 | mine | `area.md` | 🟡 | open | test | — |".to_string(),
        };
        commit(&plan, &Rewrite::rows(vec![op])).unwrap_or_else(|e| panic!("{e}"));
        let text = v.read();
        let mine = text.find("GB-005").unwrap_or(usize::MAX);
        let peer = text.find("GB-004").unwrap_or(0);
        assert!(peer < mine, "the new row goes last: {text}");
    }

    #[test]
    fn a_pending_document_that_lost_the_list_refuses() {
        let v = Vault::new("pending");
        v.seed(A);
        let doc = v.0.join("governance/area.md");
        assert!(fs::write(&doc, "---\ntags: [a]\npending: [GB-001]\n---\nbody\n").is_ok());
        let plan = Snapshot::read(&doc).unwrap_or_else(|e| panic!("{e}"));
        assert!(fs::write(&doc, "edited meanwhile\n").is_ok());
        let err = prepare(&plan, &Rewrite::drop_pending(vec!["GB-001".to_string()]))
            .err()
            .unwrap_or_default();
        assert!(err.contains("doc_moved"), "{err}");
        assert!(err.contains("GB-001"), "{err}");
    }

    #[test]
    fn a_pending_document_keeps_the_id_a_peer_added() {
        let v = Vault::new("pending-merge");
        v.seed(A);
        let doc = v.0.join("governance/area.md");
        assert!(fs::write(&doc, "---\ntags: [a]\npending: [GB-001]\n---\nbody\n").is_ok());
        let plan = Snapshot::read(&doc).unwrap_or_else(|e| panic!("{e}"));
        assert!(
            fs::write(
                &doc,
                "---\ntags: [a]\npending: [GB-001, GB-007]\n---\nbody\n"
            )
            .is_ok()
        );
        commit(&plan, &Rewrite::drop_pending(vec!["GB-001".to_string()]))
            .unwrap_or_else(|e| panic!("{e}"));
        let text = fs::read_to_string(&doc).unwrap_or_default();
        assert!(text.contains("pending: [GB-007]"), "{text}");
        assert!(!text.contains("GB-001"), "{text}");
    }

    #[test]
    fn a_fingerprint_names_size_and_hash() {
        let v = Vault::new("fingerprint");
        v.seed(A);
        let plan = Snapshot::read(&v.queue()).unwrap_or_else(|e| panic!("{e}"));
        v.append(B);
        let now = Fingerprint::of(&v.queue()).unwrap_or_else(|e| panic!("{e}"));
        assert!(plan.fingerprint != now);
        let said = plan.fingerprint.movement(&now);
        assert!(said.contains("size "), "{said}");
        assert!(said.contains("sha256 "), "{said}");
    }
}
