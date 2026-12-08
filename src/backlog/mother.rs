//! GB-673: the row a discard names as the one that absorbs it.
//!
//! `stenio backlog close --state discarded` used to accept any note. A row could be discarded
//! naming a mother that had already closed as resolved, and nothing read the id inside the note:
//! the check had to be done by hand, row by row (GB-058's six absorbed rows, 2026-12-04).
//!
//! The guard resolves the one id the note names and refuses unless it exists, is open, and declares
//! a class that can absorb (`D`, `R`, `J` — governance/backlog-method.md section 6). It is
//! deliberately not a coverage judge: whether `GB-672` really absorbs `GB-085` is a reading of the
//! two rows, so every check prints what it decided instead of scoring it.

use std::fs;
use std::path::Path;

use super::close::{CloseItem, rows_of};
use super::ghost::class_in;
use super::integrity::cells;
use super::{ARCHIVE_REL, BACKLOG_REL, queue_index};

/// Classes that can absorb another row: `D` defect, `R` rule to create, `J` already done.
const ABSORBENT: [char; 3] = ['D', 'R', 'J'];

/// What the queue files say about one id. The `file` is the path the verdict was read from, so a
/// refusal names the archive it found instead of only the id.
enum Found {
    /// In `backlog.md`: work that is still open.
    Open {
        class: Option<char>,
        file: String,
    },
    /// In `backlog-archive.md`, with the state it closed as and the date the row records.
    Archived {
        state: String,
        date: String,
        file: String,
    },
    Missing,
}

/// The id a discard note names as the mother: the first `row:<ID>`, else the first `<PREFIX>-<n>`
/// whose prefix is a declared queue (so `UTF-8` is not an id). `None` is a standalone discard —
/// legitimate, and the batch closes as it always did.
pub fn named_mother(note: &str, own: &str) -> Option<String> {
    let ids = ids_in(note, own);
    ids.iter()
        .find(|(at, _)| is_row_form(note, *at))
        .or_else(|| ids.first())
        .map(|(_, id)| id.clone())
}

/// The other ids the note names. They are not the mother and are not resolved: a note may explain
/// that the previous target closed as `J` (GB-085 did exactly that), and refusing that would
/// refuse a true note.
fn other_ids(note: &str, own: &str, mother: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for (_, id) in ids_in(note, own) {
        if id != mother && !out.contains(&id) {
            out.push(id);
        }
    }
    out
}

/// True when the id at char index `at` is written as `row:<ID>`.
fn is_row_form(note: &str, at: usize) -> bool {
    let head: Vec<char> = note.chars().take(at).collect();
    let tail: String = head[head.len().saturating_sub(4)..]
        .iter()
        .collect::<String>()
        .to_ascii_lowercase();
    tail == "row:"
}

/// Every `<PREFIX>-<n>` of the note whose prefix is a declared queue, with its char index.
/// The row's own id is skipped: a note that mentions itself does not name a mother.
fn ids_in(note: &str, own: &str) -> Vec<(usize, String)> {
    let upper: Vec<char> = note.to_ascii_uppercase().chars().collect();
    let known = queue_index::declared_prefixes();
    let mut out: Vec<(usize, String)> = Vec::new();
    let mut i = 0;
    while i < upper.len() {
        if !upper[i].is_ascii_uppercase() {
            i += 1;
            continue;
        }
        let start = i;
        while i < upper.len() && upper[i].is_ascii_uppercase() {
            i += 1;
        }
        let letters: String = upper[start..i].iter().collect();
        // A prefix glued to a word ("emgb-100") is not an id.
        let bounded =
            start == 0 || !(upper[start - 1].is_alphanumeric() || upper[start - 1] == '-');
        if !bounded || upper.get(i) != Some(&'-') {
            continue;
        }
        let mut end = i + 1;
        while end < upper.len() && upper[end].is_ascii_digit() {
            end += 1;
        }
        if end == i + 1 {
            continue;
        }
        let digits: String = upper[i + 1..end].iter().collect();
        let id = format!("{letters}-{digits}");
        if known.contains(&letters)
            && !id.eq_ignore_ascii_case(own)
            && !out.iter().any(|(_, seen)| *seen == id)
        {
            out.push((start, id));
        }
    }
    out
}

/// Reads `id` from the active queue and from the archive of the queue its prefix declares.
fn resolve(root: &Path, id: &str) -> Result<Found, String> {
    let Some((prefix, _)) = id.split_once('-') else {
        return Ok(Found::Missing);
    };
    let Some(queue) = queue_index::present_queues(root)
        .into_iter()
        .find(|q| q.prefix.eq_ignore_ascii_case(prefix))
    else {
        return Ok(Found::Missing);
    };
    let read = |path: &Path| {
        fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))
    };
    let active = read(&queue.active())?;
    let archive = read(&queue.archive())?;
    let dashed = format!("{prefix}-");
    if let Some((header, row)) = row_with_header(&active, id, &dashed)? {
        return Ok(Found::Open {
            class: class_in(&header, &row),
            file: shown(root, &queue.active()),
        });
    }
    if let Some((header, row)) = row_with_header(&archive, id, &dashed)? {
        return Ok(Found::Archived {
            state: field(&header, &row, &["state", "estado", "status"]),
            date: field(&header, &row, &["closed", "fechado"]),
            file: shown(root, &queue.archive()),
        });
    }
    Ok(Found::Missing)
}

/// The path as the message should read it: relative to the audited root when it sits under it.
fn shown(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .display()
        .to_string()
}

/// One queue row: the header that governs it and its cells.
type Row = (Vec<String>, Vec<String>);

/// The header that governs `at` (the nearest one above it) and the row's cells.
fn row_with_header(text: &str, id: &str, prefix: &str) -> Result<Option<Row>, String> {
    let lines: Vec<String> = text.split('\n').map(str::to_string).collect();
    let Some(at) = rows_of(&lines, id, prefix).first().copied() else {
        return Ok(None);
    };
    let header = super::governing_header(&lines, at, id)?;
    Ok(Some((header, cells(&lines[at]))))
}

fn field(header: &[String], row: &[String], names: &[&str]) -> String {
    header
        .iter()
        .position(|h| names.contains(&h.as_str()))
        .and_then(|i| row.get(i))
        .map(|c| c.trim().to_string())
        .unwrap_or_default()
}

/// The verdict on one mother and every kid that named it: the line to print, or the refusal that
/// stops the batch. `discarding` holds the ids this batch discards, because a row cannot absorb
/// another in the same breath it is discarded.
fn judge_mother(
    root: &Path,
    mother: &str,
    kids: &[String],
    discarding: &[String],
) -> Result<String, String> {
    let kids = kids.join(", ");
    if discarding.iter().any(|i| i.eq_ignore_ascii_case(mother)) {
        return Err(format!(
            "mother_discarded: {mother} is discarded in this same batch, so it cannot absorb {kids}; nothing written"
        ));
    }
    match resolve(root, mother)? {
        Found::Open { class, file } => {
            if let Some(c) = class
                && !ABSORBENT.contains(&c)
            {
                return Err(format!(
                    "mother_class: {mother} declares class {c}; only D (defect), R (rule) and J (already done) can absorb another row (governance/backlog-method.md section 6); nothing written"
                ));
            }
            let class = class
                .map(|c| c.to_string())
                .unwrap_or_else(|| "not declared, D/R/J required".to_string());
            Ok(format!(
                "mother {mother}: open in {file}, class {class} — checked that {mother} exists and is open for {kids}; whether it covers them is a human judgement"
            ))
        }
        Found::Archived { state, date, file } => {
            let when = if date.is_empty() {
                String::new()
            } else {
                format!(" on {date}")
            };
            let code = if state.contains("discarded") {
                "mother_discarded"
            } else {
                "mother_closed"
            };
            Err(format!(
                "{code}: {mother} is archived in {file} as {state}{when}, so it cannot absorb {kids}; name the open row that does, or discard {kids} without a mother id; nothing written"
            ))
        }
        Found::Missing => Err(format!(
            "mother_missing: {mother} (named by {kids}) is in neither {BACKLOG_REL} nor {ARCHIVE_REL} of a queue under {}; a discard names the open row that absorbs it, so that id has to resolve; nothing written",
            root.display()
        )),
    }
}

/// Refuses a batch whose discarded note names a mother that cannot absorb it, and returns one line
/// per mother the batch did check (printed by the command, dry run included).
pub fn check(root: &Path, items: &[CloseItem]) -> Result<Vec<String>, String> {
    let mut mothers: Vec<(String, Vec<String>)> = Vec::new();
    let mut lines: Vec<String> = Vec::new();
    let discarding: Vec<String> = items
        .iter()
        .filter(|i| i.state == "discarded")
        .map(|i| i.id.trim().to_uppercase())
        .collect();
    for item in items.iter().filter(|i| i.state == "discarded") {
        let id = item.id.trim().to_uppercase();
        let Some(mother) = named_mother(&item.note, &id) else {
            continue;
        };
        // The note may spell the mother short; the queue row is the padded one.
        let mother = super::ids::canonical(&mother).unwrap_or(mother);
        for extra in other_ids(&item.note, &id, &mother) {
            lines.push(format!(
                "{id}: the note also names {extra}; only the first id is the mother and only it is resolved"
            ));
        }
        match mothers.iter_mut().find(|(m, _)| *m == mother) {
            Some((_, kids)) => kids.push(id),
            None => mothers.push((mother, vec![id])),
        }
    }
    let mut checked = Vec::new();
    for (mother, kids) in mothers {
        checked.push(judge_mother(root, &mother, &kids, &discarding)?);
    }
    lines.extend(checked);
    Ok(lines)
}

/// The mother check of one row, for a wave: the same verdict [`check`] reaches for it inside the
/// batch, reached on its own, so a bad mother costs one row instead of the whole file.
pub fn check_one(
    root: &Path,
    item: &CloseItem,
    discarding: &[String],
) -> Result<Vec<String>, String> {
    let id = item.id.trim().to_uppercase();
    let mut lines = Vec::new();
    let Some(mother) = named_mother(&item.note, &id) else {
        return Ok(lines);
    };
    for extra in other_ids(&item.note, &id, &mother) {
        lines.push(format!(
            "{id}: the note also names {extra}; only the first id is the mother and only it is resolved"
        ));
    }
    lines.push(judge_mother(root, &mother, &[id], discarding)?);
    Ok(lines)
}
