//! `stenio backlog drift`: where the queue files and the ledger tell different stories.
//!
//! `stenio backlog verify` hashes files. It answers `same` when the bytes are the ones the engine
//! wrote, which says nothing about the rows inside them: measured 2026-12-06, four rows handed
//! back as done on 2026-11-30 were still open in the queue six days later (a claim on one of them
//! was refused `row_final`), and a 24-row wave wrote 19 rows into the files without writing their
//! events. Neither state moves a byte, so `verify` stayed `same` through both.
//!
//! This is its own verb rather than `verify --drift`: `verify` answers about bytes and treats a
//! host without a ledger as `not judged` at exit 0, while this one must never say `clean` without
//! having read a ledger (exit 3). One verb, one exit-code contract per question, so a caller can
//! run both without one mode changing what the other means.
//!
//! Read-only. The queue files are only read; a local ledger is opened with `PRAGMA query_only` by
//! [`Store::open_existing`], so no check here can write. In particular an expired claim is
//! reported and never swept.
//!
//! The archive has no self-evident baseline: a synchronised queue file was written long before the
//! ledger existed, and judging every archived row for a missing write event would report the whole
//! history and be ignored within a week. The engine's own record sets the horizon — the newest id
//! a `backlog_write` named. Above it every row was created while the engine was recording, so a
//! closure with no write event is a disagreement; below it a row may predate the record and is
//! judged only when the ledger already knows it (a claim or a row event). The horizon is printed
//! and carried in `--json`, so a zero count never hides what it did not look at.

use clap::Parser;
use rusqlite::Connection;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use super::queue_index::present_queues;
use crate::hub::store::{self, Store};
use crate::hub::{HubError, HubResult, config, iso, ledger, now_ms, remote};

/// The ledger operation that serves [`Facts`] to a client of a shared ledger.
const OP: &str = "queue_drift";

/// Reasons a `release` may carry to mean the work ended, so the row must leave the open queue.
/// `handback` is the release the ledger appends right after a row hand-back. An `expired` release
/// says the opposite (nobody finished) and is judged by `claimed_abandoned` instead.
const CLOSING_RELEASES: [&str; 6] = [
    "handback",
    "done",
    "fixed",
    "resolved",
    "complete",
    "completed",
];

/// One event scoped to a row (`resource = row:<ID>`), as the ledger stores it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowEvent {
    pub id: String,
    pub seq: i64,
    pub at: i64,
    pub kind: String,
    pub fence: Option<i64>,
    pub verdict: Option<String>,
    pub reason: Option<String>,
}

impl RowEvent {
    fn to_json(&self) -> Value {
        json!({"id": self.id, "seq": self.seq, "at": self.at, "type": self.kind,
            "fence": self.fence, "verdict": self.verdict, "reason": self.reason})
    }

    fn from_json(value: &Value) -> Option<Self> {
        Some(RowEvent {
            id: value.get("id")?.as_str()?.to_string(),
            seq: value.get("seq")?.as_i64()?,
            at: value.get("at")?.as_i64()?,
            kind: value.get("type")?.as_str()?.to_string(),
            fence: value.get("fence").and_then(Value::as_i64),
            verdict: value
                .get("verdict")
                .and_then(Value::as_str)
                .map(str::to_string),
            reason: value
                .get("reason")
                .and_then(Value::as_str)
                .map(str::to_string),
        })
    }
}

/// One claim of a row (`resource = row:<ID>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimFact {
    pub id: String,
    pub holder: String,
    pub fence: i64,
    pub expires: i64,
    pub reason: Option<String>,
    pub released: bool,
}

/// What the ledger says about rows, independent of any queue file. It crosses the wire unchanged,
/// so a client of a shared ledger compares the same facts a local one would.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {
    pub rows: Vec<RowEvent>,
    /// Every id a `backlog_write` event named as written.
    pub written: Vec<String>,
    /// Every queue prefix a `backlog_write` covers: the engine has recorded a write of that queue.
    pub queues: Vec<String>,
    pub claims: Vec<ClaimFact>,
    pub counted_from: store::Size,
}

fn size_from(value: &Value) -> store::Size {
    let count = |key: &str| {
        usize::try_from(value.get(key).and_then(Value::as_u64).unwrap_or(0)).unwrap_or(0)
    };
    store::Size {
        events: count("events"),
        claims: count("claims"),
        results: count("results"),
        questions: count("questions"),
        runs: count("runs"),
        meta: count("meta"),
    }
}

impl Facts {
    pub fn to_json(&self) -> Value {
        json!({
            "rows": self.rows.iter().map(RowEvent::to_json).collect::<Vec<_>>(),
            "written": self.written,
            "queues": self.queues,
            "claims": self.claims.iter()
                .map(|c| json!({"id": c.id, "holder": c.holder, "fence": c.fence,
                    "expires": c.expires, "reason": c.reason, "released": c.released}))
                .collect::<Vec<_>>(),
            "counted_from": self.counted_from.to_json(),
        })
    }

    /// A reply without `rows`, `written` or `claims` is not an answer: guessing empty would report
    /// a clean pair out of a ledger that said nothing.
    pub fn from_json(value: &Value) -> HubResult<Self> {
        let list = |key: &str| -> HubResult<&Vec<Value>> {
            value.get(key).and_then(Value::as_array).ok_or_else(|| {
                HubError::Store(format!(
                    "the ledger answered without '{key}': it may be older than this engine"
                ))
            })
        };
        let strings = |key: &str| -> HubResult<Vec<String>> {
            Ok(list(key)?
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect())
        };
        let rows = list("rows")?
            .iter()
            .map(RowEvent::from_json)
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| {
                HubError::Store("the ledger answered a malformed row event".to_string())
            })?;
        let written = strings("written")?;
        let claims = list("claims")?
            .iter()
            .filter_map(|c| {
                Some(ClaimFact {
                    id: c.get("id")?.as_str()?.to_string(),
                    holder: c.get("holder")?.as_str()?.to_string(),
                    fence: c.get("fence")?.as_i64()?,
                    expires: c.get("expires")?.as_i64()?,
                    reason: c.get("reason").and_then(Value::as_str).map(str::to_string),
                    released: c.get("released")?.as_bool()?,
                })
            })
            .collect();
        let counted_from = value.get("counted_from").map(size_from).unwrap_or_default();
        Ok(Facts {
            rows,
            written,
            queues: strings("queues")?,
            claims,
            counted_from,
        })
    }
}

/// The row events, writes and claims of a ledger, read through one connection.
pub fn facts(conn: &Connection) -> HubResult<Facts> {
    let mut rows = Vec::new();
    let mut written = Vec::new();
    let mut queues = Vec::new();
    for event in store::events(conn)? {
        let payload: Value = serde_json::from_str(&event.payload).unwrap_or(Value::Null);
        if event.kind == "backlog_write" {
            for prefix in event.resource.split(',').map(str::trim) {
                if !prefix.is_empty() {
                    queues.push(prefix.to_uppercase());
                }
            }
            for row in payload["rows"].as_array().into_iter().flatten() {
                if let Some(id) = row.as_str() {
                    written.push(id.to_string());
                }
            }
            continue;
        }
        let Some(id) = event.resource.strip_prefix("row:") else {
            continue;
        };
        rows.push(RowEvent {
            id: id.to_string(),
            seq: event.seq,
            at: event.at,
            kind: event.kind.clone(),
            fence: payload["fence"].as_i64(),
            verdict: payload["verdict"].as_str().map(str::to_string),
            reason: payload["reason"].as_str().map(str::to_string),
        });
    }
    let claims = ledger::claims(conn, "", [])?
        .into_iter()
        .filter_map(|c| {
            Some(ClaimFact {
                id: c.resource.strip_prefix("row:")?.to_string(),
                holder: c.holder,
                fence: c.fence,
                expires: c.expires,
                reason: c.reason,
                released: c.released.is_some(),
            })
        })
        .collect();
    Ok(Facts {
        rows,
        written,
        queues,
        claims,
        counted_from: store::size(conn)?,
    })
}

/// The facts a read-only client can reach: the declared server, else this host's ledger file.
pub fn ledger_facts() -> HubResult<Facts> {
    if let Some(server) = remote::declared()? {
        let reply = server.call(OP, json!({})).map_err(|e| {
            HubError::Store(format!("the served ledger did not answer `{OP}`: {e}"))
        })?;
        return Facts::from_json(reply.get("facts").unwrap_or(&Value::Null));
    }
    let path = config::db_path()?;
    if !path.is_file() {
        return Err(HubError::MissingStore(path));
    }
    let mut store = Store::open_existing(&path)?;
    store.read(facts)
}

/// A row handed back while still open in `backlog.md`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Done {
    pub id: String,
    pub event: String,
    pub verdict: Option<String>,
    pub fence: Option<i64>,
    pub at: i64,
}

/// A row in the archive with no `backlog_write` naming it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Closed {
    pub id: String,
}

/// A claim whose lease expired with no hand-back and no release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Abandoned {
    pub id: String,
    pub holder: String,
    pub fence: i64,
    pub expires: i64,
}

/// Events of a row that is in neither file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Orphan {
    pub id: String,
    pub events: usize,
    pub last: String,
    pub at: i64,
}

/// The four disagreements of one queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueDrift {
    pub prefix: String,
    pub present: bool,
    /// Whether the ledger has any record of this queue: a `backlog_write`, or a row event naming
    /// it. Without one there is nothing to compare with, and the queue is said to be not judged.
    pub judged: bool,
    /// The newest queue id the engine recorded writing. Rows above it are judged for a missing
    /// write event; rows below it may predate the record.
    pub horizon: Option<u32>,
    pub done_not_closed: Vec<Done>,
    pub closed_no_event: Vec<Closed>,
    pub claimed_abandoned: Vec<Abandoned>,
    pub orphan_events: Vec<Orphan>,
    /// Closes whose receipt only cited a reference: recorded as `provisional` in the archive
    /// (GB-776). They are not a disagreement between the file and the ledger — they are counted
    /// apart from the proven closes so the number the owner reads is honest.
    pub provisional: Vec<String>,
}

impl QueueDrift {
    fn new(prefix: &str, present: bool) -> Self {
        QueueDrift {
            prefix: prefix.to_string(),
            present,
            judged: false,
            horizon: None,
            done_not_closed: Vec::new(),
            closed_no_event: Vec::new(),
            claimed_abandoned: Vec::new(),
            orphan_events: Vec::new(),
            provisional: Vec::new(),
        }
    }

    pub fn total(&self) -> usize {
        self.done_not_closed.len()
            + self.closed_no_event.len()
            + self.claimed_abandoned.len()
            + self.orphan_events.len()
    }

    fn to_json(&self) -> Value {
        json!({
            "queue": self.prefix,
            "present": self.present,
            "judged": self.judged,
            "horizon": self.horizon,
            "done_not_closed": self.done_not_closed.iter().map(|d| json!({"id": d.id,
                "event": d.event, "verdict": d.verdict, "fence": d.fence,
                "at": iso(d.at)})).collect::<Vec<_>>(),
            "closed_no_event": self.closed_no_event.iter()
                .map(|c| json!({"id": c.id})).collect::<Vec<_>>(),
            "claimed_abandoned": self.claimed_abandoned.iter().map(|a| json!({"id": a.id,
                "holder": a.holder, "fence": a.fence, "expires": iso(a.expires)}))
                .collect::<Vec<_>>(),
            "orphan_events": self.orphan_events.iter().map(|o| json!({"id": o.id,
                "events": o.events, "last": o.last, "at": iso(o.at)}))
                .collect::<Vec<_>>(),
            "provisional": self.provisional,
        })
    }
}

/// The whole comparison: one entry per queue present, plus one per queue the ledger remembers and
/// the files do not.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    pub queues: Vec<QueueDrift>,
}

impl Report {
    pub fn total(&self) -> usize {
        self.queues.iter().map(QueueDrift::total).sum()
    }

    pub fn unjudged(&self) -> usize {
        self.queues.iter().filter(|q| !q.judged).count()
    }

    pub fn to_json(&self) -> Value {
        let sum = |pick: fn(&QueueDrift) -> usize| self.queues.iter().map(pick).sum::<usize>();
        json!({
            "ok": true,
            "total": self.total(),
            "unjudged": self.unjudged(),
            "counts": {
                "done_not_closed": sum(|q| q.done_not_closed.len()),
                "closed_no_event": sum(|q| q.closed_no_event.len()),
                "claimed_abandoned": sum(|q| q.claimed_abandoned.len()),
                "orphan_events": sum(|q| q.orphan_events.len()),
                "provisional": sum(|q| q.provisional.len()),
            },
            "queues": self.queues.iter().map(QueueDrift::to_json).collect::<Vec<_>>(),
        })
    }
}

/// The ids a file holds, in file order, deduplicated, for the rows `keep` accepts. A file that
/// cannot be read holds none: the error belongs to `verify`, and inventing rows here would report
/// a drift the file does not have.
fn ids_where(path: &Path, prefix: &str, keep: impl Fn(&str) -> bool) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let needle = format!("{prefix}-");
    let mut seen = BTreeSet::new();
    text.lines()
        .filter(|line| keep(line))
        .filter_map(|line| {
            super::split_row(line)
                .first()
                .and_then(|cell| super::extract_id(cell, &needle))
        })
        .filter(|id| seen.insert(id.clone()))
        .collect()
}

/// The ids a queue file holds, in file order.
pub fn file_ids(path: &Path, prefix: &str) -> Vec<String> {
    ids_where(path, prefix, |_| true)
}

/// The ids of an archive whose closing sentence carries the provisional marker: a receipt that
/// only cited a reference closed them, so nothing exercised the acceptance (GB-776).
pub fn provisional_ids(archive: &Path, prefix: &str) -> Vec<String> {
    ids_where(archive, prefix, |line| {
        line.contains(super::close::PROVISIONAL)
    })
}

fn is_closing(event: &RowEvent) -> bool {
    if event.kind == "handback" {
        return true;
    }
    event.kind == "release"
        && event.reason.as_deref().is_some_and(|reason| {
            CLOSING_RELEASES
                .iter()
                .any(|word| word.eq_ignore_ascii_case(reason))
        })
}

/// Compares the queue files under `root` with `facts`. `queue` limits the comparison to one
/// prefix, like `verify --queue`.
pub fn compare(root: &Path, facts: &Facts, now: i64, queue: Option<&str>) -> Report {
    let wanted = queue.map(|q| q.trim_end_matches('-').to_uppercase());
    let queues = super::queue_index::present_for(root, wanted.as_deref());
    let mut open: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut archived: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut report = Report::default();
    for queue in &queues {
        open.insert(
            queue.prefix.clone(),
            file_ids(&queue.active(), &queue.prefix),
        );
        archived.insert(
            queue.prefix.clone(),
            file_ids(&queue.archive(), &queue.prefix),
        );
        report.queues.push(QueueDrift::new(&queue.prefix, true));
        if let Some(drift) = report.queues.last_mut() {
            drift.provisional = provisional_ids(&queue.archive(), &queue.prefix);
        }
    }

    let mut known: BTreeSet<&str> = BTreeSet::new();
    for ids in open.values().chain(archived.values()) {
        known.extend(ids.iter().map(String::as_str));
    }

    // Ordered by sequence, so "the last event of a row" is the highest seq whatever order a
    // server sent them in.
    let mut ordered: Vec<&RowEvent> = facts.rows.iter().collect();
    ordered.sort_by_key(|event| event.seq);
    let mut latest: BTreeMap<&str, &RowEvent> = BTreeMap::new();
    for event in &ordered {
        latest.insert(event.id.as_str(), event);
    }
    let written: BTreeSet<&str> = facts.written.iter().map(String::as_str).collect();
    let watched: BTreeSet<&str> = facts.queues.iter().map(String::as_str).collect();
    // The engine's high-water mark per queue: the newest id any `backlog_write` named. A row below
    // it may predate the record (a synchronised archive written before the ledger); a row above it
    // was created while the engine was recording, so its closure must have left a write event.
    let mark: BTreeMap<&str, u32> = facts
        .written
        .iter()
        .filter_map(|id| {
            let (prefix, number) = id.split_once('-')?;
            Some((prefix, number.parse::<u32>().ok()?))
        })
        .fold(BTreeMap::new(), |mut marks, (prefix, number)| {
            let mark = marks.entry(prefix).or_insert(0);
            *mark = (*mark).max(number);
            marks
        });
    // Ids the ledger already knows by a row event or a claim: a row in the archive without a write
    // event is judged even below the mark when the record shows it was worked on.
    let traced: BTreeSet<&str> = ordered
        .iter()
        .map(|event| event.id.as_str())
        .chain(facts.claims.iter().map(|claim| claim.id.as_str()))
        .collect();

    // The newest claim of each row: an older expired claim that was taken again is not drift.
    let mut newest_claim: BTreeMap<&str, &ClaimFact> = BTreeMap::new();
    for claim in &facts.claims {
        let keep = newest_claim
            .get(claim.id.as_str())
            .is_none_or(|known| claim.fence > known.fence);
        if keep {
            newest_claim.insert(claim.id.as_str(), claim);
        }
    }
    // A hand-back at or after the claim's fence is the record of that claim ending with a result.
    let handed_back_by = |id: &str, fence: i64| {
        facts
            .rows
            .iter()
            .any(|e| e.id == id && e.kind == "handback" && e.fence.is_some_and(|f| f >= fence))
    };

    for drift in &mut report.queues {
        let prefix = drift.prefix.clone();
        let opened = open.get(&prefix).cloned().unwrap_or_default();
        let closed = archived.get(&prefix).cloned().unwrap_or_default();
        let mine = format!("{prefix}-");
        // Something to compare with: a recorded write of this queue, or a row event naming it.
        drift.judged =
            watched.contains(prefix.as_str()) || traced.iter().any(|id| id.starts_with(&mine));
        drift.horizon = mark.get(prefix.as_str()).copied();
        for id in &opened {
            let Some(event) = latest.get(id.as_str()).copied().filter(|e| is_closing(e)) else {
                continue;
            };
            // The ledger ends the claim right after a row hand-back with a `release` of reason
            // `handback`; the verdict the worker gave lives in the hand-back itself.
            let said = if event.kind == "release" {
                facts
                    .rows
                    .iter()
                    .rfind(|e| e.id == *id && e.kind == "handback" && e.fence == event.fence)
                    .unwrap_or(event)
            } else {
                event
            };
            drift.done_not_closed.push(Done {
                id: id.clone(),
                event: said.kind.clone(),
                verdict: said.verdict.clone(),
                fence: said.fence,
                at: said.at,
            });
        }
        for id in &closed {
            if written.contains(id.as_str()) {
                continue;
            }
            // Below the mark with no trace, a row predates the record and is not judged.
            let number = id
                .split_once('-')
                .and_then(|(_, number)| number.parse::<u32>().ok());
            let above = number.is_some_and(|n| drift.horizon.is_some_and(|mark| n > mark));
            if traced.contains(id.as_str()) || above {
                drift.closed_no_event.push(Closed { id: id.clone() });
            }
        }
        for (id, claim) in &newest_claim {
            let ended_without_result =
                !claim.released || claim.reason.as_deref() == Some("expired");
            if id.starts_with(&mine)
                && claim.expires <= now
                && ended_without_result
                && !handed_back_by(id, claim.fence)
            {
                drift.claimed_abandoned.push(Abandoned {
                    id: (*id).to_string(),
                    holder: claim.holder.clone(),
                    fence: claim.fence,
                    expires: claim.expires,
                });
            }
        }
    }

    // Events for rows in neither file: the ledger remembers work the queues do not hold.
    let mut orphans: BTreeMap<String, Orphan> = BTreeMap::new();
    for event in &ordered {
        if known.contains(event.id.as_str()) {
            continue;
        }
        let entry = orphans.entry(event.id.clone()).or_insert_with(|| Orphan {
            id: event.id.clone(),
            events: 0,
            last: String::new(),
            at: event.at,
        });
        entry.events += 1;
        entry.last.clone_from(&event.kind);
        entry.at = event.at;
    }
    for orphan in orphans.into_values() {
        let prefix = orphan
            .id
            .split_once('-')
            .map_or_else(|| orphan.id.clone(), |(prefix, _)| prefix.to_uppercase());
        match report.queues.iter_mut().find(|q| q.prefix == prefix) {
            Some(drift) => drift.orphan_events.push(orphan),
            None => {
                let mut drift = QueueDrift::new(&prefix, false);
                drift.orphan_events.push(orphan);
                report.queues.push(drift);
            }
        }
    }
    report.queues.sort_by(|a, b| a.prefix.cmp(&b.prefix));
    report
}

fn report_for(root: &Path, queue: Option<&str>) -> HubResult<Report> {
    let facts = ledger_facts()?;
    Ok(compare(root, &facts, now_ms(), queue))
}

/// The counts `verify` points at: `(disagreements, queues not judged)`, or why it could not
/// compare. Reading the ledger twice is cheaper than the two verbs disagreeing in silence.
pub fn counts(root: &Path, queue: Option<&str>) -> Result<(usize, usize), String> {
    let report = report_for(root, queue).map_err(|e| e.to_string())?;
    Ok((report.total(), report.unjudged()))
}

fn print_text(report: &Report, facts: &Facts) {
    for queue in &report.queues {
        println!(
            "{}{}: done_not_closed {}, closed_no_event {}, claimed_abandoned {}, orphan_events {}, \
             provisional {}",
            queue.prefix,
            if queue.present {
                ""
            } else {
                " (no queue file here)"
            },
            queue.done_not_closed.len(),
            queue.closed_no_event.len(),
            queue.claimed_abandoned.len(),
            queue.orphan_events.len(),
            queue.provisional.len()
        );
        for id in &queue.provisional {
            println!(
                "  provisional {id}: closed on a citation receipt, which proved nothing about the \
                 acceptance"
            );
        }
        if !queue.judged {
            println!(
                "  {}: not judged (the ledger has no write of this queue; `stenio backlog adopt` \
                 starts watching it)",
                queue.prefix
            );
        } else if queue.horizon.is_none() {
            println!(
                "  {}: no row write recorded yet; only archived rows the ledger already knows are \
                 judged",
                queue.prefix
            );
        }
        for row in &queue.done_not_closed {
            println!(
                "  done_not_closed {}: {} {} (fence {}, {}) still open",
                row.id,
                row.event,
                row.verdict.as_deref().unwrap_or("-"),
                row.fence.map_or_else(|| "-".to_string(), |f| f.to_string()),
                iso(row.at)
            );
        }
        for row in &queue.closed_no_event {
            println!(
                "  closed_no_event {}: in the archive, no write event in the ledger",
                row.id
            );
        }
        for row in &queue.claimed_abandoned {
            println!(
                "  claimed_abandoned {}: {} held fence {} until {}, no hand-back or release",
                row.id,
                row.holder,
                row.fence,
                iso(row.expires)
            );
        }
        for row in &queue.orphan_events {
            println!(
                "  orphan_events {}: {} event(s), last {} at {}, the row is in neither file",
                row.id,
                row.events,
                row.last,
                iso(row.at)
            );
        }
    }
    println!(
        "counted from: {} event(s), {} claim(s), {} row result(s)",
        facts.counted_from.events, facts.counted_from.claims, facts.counted_from.results
    );
    let total = report.total();
    let unjudged = report.unjudged();
    let provisional: usize = report
        .queues
        .iter()
        .map(|queue| queue.provisional.len())
        .sum();
    // A provisional close is not a disagreement, so it does not move the exit code: it is the
    // number of archived closes that nothing proved, printed apart from the proven ones (GB-776).
    if provisional > 0 {
        println!(
            "{provisional} close(s) are provisional: a citation receipt closed them and nothing \
             exercised the acceptance"
        );
    }
    if total == 0 && unjudged == 0 {
        println!("stenio backlog drift: clean");
    } else if total == 0 {
        println!(
            "stenio backlog drift: 0 disagreement(s) in {} judged queue(s); {unjudged} not judged",
            report.queues.len() - unjudged
        );
    } else {
        println!(
            "stenio backlog drift: {total} disagreement(s) in {} queue(s)",
            report.queues.len()
        );
    }
}

#[derive(Parser)]
#[command(
    name = "stenio backlog drift",
    about = "Report where the queue files and the ledger disagree about rows (read-only)",
    after_help = "Compares the rows of every queue file with the ledger, per queue:\n\
                  done_not_closed   the last event is a hand-back (or a release that says done) and\n\
                                    the id is still open in backlog.md\n\
                  closed_no_event   the id is in backlog-archive.md with no `backlog_write` naming it,\n\
                                    and it is either above the newest id the ledger recorded writing\n\
                                    or a row the ledger already knows\n\
                  claimed_abandoned a claim whose lease expired with no hand-back and no release\n\
                  orphan_events     events for ids in neither file\n\
                  Never writes a queue file and never sweeps the ledger: an expired claim is\n\
                  reported, not ended. Exit: 0 every count is zero, 1 any is not, 2 usage, 3 the\n\
                  ledger could not be read (nothing is judged then, and `clean` is never printed).\n\
                  `stenio backlog verify` compares file hashes and points here when these counts\n\
                  are not zero."
)]
struct Args {
    /// Vault or repository root (default: the vault found from the cwd)
    #[arg(long)]
    path: Option<PathBuf>,
    /// Only this queue prefix, e.g. GB
    #[arg(long)]
    queue: Option<String>,
    /// One JSON object with the same fields and the ids
    #[arg(long)]
    json: bool,
}

fn run(root: &Path, args: &Args) -> i32 {
    let facts = match ledger_facts() {
        Ok(facts) => facts,
        Err(e) => {
            eprintln!("stenio backlog drift: not compared, the ledger could not be read: {e}");
            return 3;
        }
    };
    let report = compare(root, &facts, now_ms(), args.queue.as_deref());
    if args.json {
        let mut out = report.to_json();
        if let Some(map) = out.as_object_mut() {
            map.insert("counted_from".to_string(), facts.counted_from.to_json());
        }
        println!("{out}");
        return i32::from(report.total() > 0);
    }
    print_text(&report, &facts);
    i32::from(report.total() > 0)
}

/// `stenio backlog drift`. Exit 0 clean, 1 any disagreement, 2 usage, 3 ledger unavailable.
pub fn run_cli(argv: &[String]) -> i32 {
    match run_verb(argv) {
        Ok(code) | Err(code) => code,
    }
}

fn run_verb(argv: &[String]) -> Result<i32, i32> {
    let (args, root) = super::start(argv, |a: &Args| &a.path)?;
    if present_queues(&root).is_empty() {
        eprintln!(
            "stenio backlog drift: no queue under {}; nothing compared",
            root.display()
        );
        return Ok(1);
    }
    Ok(run(&root, &args))
}

/// What `stenio --self-test` proves without a ledger: the event kinds that end a row's record.
pub fn self_test_cases() -> Vec<(String, bool)> {
    let event = |kind: &str, reason: Option<&str>, verdict: Option<&str>| RowEvent {
        id: "GB-001".to_string(),
        seq: 1,
        at: 0,
        kind: kind.to_string(),
        fence: Some(1),
        verdict: verdict.map(str::to_string),
        reason: reason.map(str::to_string),
    };
    vec![
        (
            "drift: a hand-back ends the row's record".to_string(),
            is_closing(&event("handback", None, Some("done"))),
        ),
        (
            "drift: the release a hand-back appends ends it too".to_string(),
            is_closing(&event("release", Some("handback"), None)),
        ),
        (
            "drift: an expired release does not".to_string(),
            !is_closing(&event("release", Some("expired"), None)),
        ),
        (
            "drift: a voluntary release does not".to_string(),
            !is_closing(&event("release", Some("released"), None)),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_provisional_close_is_counted_apart_from_the_proven_ones() {
        // Created exclusively: `process::id()` is not unique under an agent sandbox.
        let dir = std::env::temp_dir().join(format!(
            "stenio-drift-provisional-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or_default()
        ));
        assert!(std::fs::create_dir(&dir).is_ok(), "exclusive scratch dir");
        let archive = dir.join("backlog-archive.md");
        let text = "| ID | Item | Ref | Sev | State | Closed | Recurred-by |
|---|---|---|---|---|---|---|
| **GB-001** | one | [d](doc.md) | 🟡 | resolved | 2026-11-02 | — |
| **GB-002** | two Closed 2026-11-03 (resolved): probed. [provisional: citation receipt] | [d](doc.md) | 🟡 | resolved | 2026-11-03 | — |
| **GB-003** | three Closed 2026-11-04 (resolved): cargo test. | [d](doc.md) | 🟡 | resolved | 2026-11-04 | — |
";
        assert!(std::fs::write(&archive, text).is_ok());
        // Only the row the close marked provisional counts; the proven close does not.
        assert_eq!(provisional_ids(&archive, "GB"), vec!["GB-002".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
