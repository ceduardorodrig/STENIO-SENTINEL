//! `stenio hub wave-report`: what one dispatch actually moved.
//!
//! A coordinator can hand back forty children and still leave the queue where it found it. This
//! report reads only the local ledger (`$STENIO_HUB_DB`) and prints the two counts the rite needs:
//! `C`, rows closed with a receipt whose tree still matches (the `hub closable` judgement, never a
//! raw hand-back count), and `O`, rows that entered the queue inside the window. `net = C - O`
//! decides the verdict: a negative net moved the queue, a zero net with closes cannot explain its
//! openings (the ledger does not know which of them are new mechanisms), and a non-negative net
//! with no closes is not work.
//!
//! Every child that joined must leave an outcome: closed, refused or a reason. One that claimed a
//! row and recorded nothing is named with its lack, and the command exits non-zero while that is
//! true, so a wave cannot be reported as done on silence.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::Connection;
use serde_json::{Value, json};

use super::store::{self, Event};
use super::{HubError, HubResult, iso, receipt};

/// The half-open interval a report covers, in Unix milliseconds.
#[derive(Debug, Clone, Copy)]
pub struct Window {
    pub since: i64,
    pub until: i64,
}

impl Window {
    fn holds(&self, at: i64) -> bool {
        at >= self.since && at <= self.until
    }
}

/// What the report is narrowed to. `None` means every child and every run.
#[derive(Debug, Clone, Default)]
pub struct Scope {
    pub parent: Option<String>,
    pub run: Option<String>,
}

/// One claim read from the ledger with the fields the report needs.
struct ClaimRow {
    row: String,
    holder: String,
    run: Option<String>,
    released: Option<i64>,
    reason: Option<String>,
}

/// One current hand-back of a row.
struct Handback {
    row: String,
    worker: String,
    verdict: String,
    remaining: Option<String>,
    run: String,
}

/// One joined child, as the report names it.
struct ChildRow {
    id: String,
    harness: String,
    parent: Option<String>,
    joined: i64,
}

fn row_of(resource: &str) -> Option<&str> {
    resource.strip_prefix("row:").filter(|r| !r.is_empty())
}

fn children(conn: &Connection, window: &Window) -> HubResult<Vec<ChildRow>> {
    let mut stmt = conn.prepare(
        "SELECT id, harness, parent, joined FROM workers \
         WHERE parent IS NOT NULL AND joined >= ?1 AND joined <= ?2 ORDER BY joined, id",
    )?;
    let found = stmt
        .query_map([window.since, window.until], |r| {
            Ok(ChildRow {
                id: r.get::<_, String>(0)?,
                harness: r.get::<_, String>(1)?,
                parent: r.get::<_, Option<String>>(2)?,
                joined: r.get::<_, i64>(3)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(found)
}

fn claims_in(conn: &Connection, window: &Window) -> HubResult<Vec<ClaimRow>> {
    let mut stmt = conn.prepare(
        "SELECT resource, holder, run, released, reason FROM claims \
         WHERE acquired >= ?1 AND acquired <= ?2 ORDER BY acquired, id",
    )?;
    let found = stmt
        .query_map([window.since, window.until], |r| {
            Ok(ClaimRow {
                row: r.get::<_, String>(0)?,
                holder: r.get::<_, String>(1)?,
                run: r.get::<_, Option<String>>(2)?,
                released: r.get::<_, Option<i64>>(3)?,
                reason: r.get::<_, Option<String>>(4)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(found)
}

fn handbacks_in(conn: &Connection, window: &Window) -> HubResult<Vec<Handback>> {
    let mut stmt = conn.prepare(
        "SELECT row, worker, verdict, remaining, IFNULL(run, '') FROM results \
         WHERE current = 1 AND at >= ?1 AND at <= ?2 ORDER BY at, id",
    )?;
    let found = stmt
        .query_map([window.since, window.until], |r| {
            Ok(Handback {
                row: r.get::<_, String>(0)?,
                worker: r.get::<_, String>(1)?,
                verdict: r.get::<_, String>(2)?,
                remaining: r.get::<_, Option<String>>(3)?,
                run: r.get::<_, String>(4)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(found)
}

/// The first time a row id appears as a claim, a result or a receipt, so the legacy opening
/// heuristic can tell a new row from an old one touched by a note or a state change.
type Firsts = (
    BTreeMap<String, i64>,
    BTreeMap<String, i64>,
    BTreeMap<String, i64>,
);

fn firsts(conn: &Connection, events: &[Event]) -> HubResult<Firsts> {
    let mut claimed = BTreeMap::new();
    let mut stmt = conn.prepare(
        "SELECT resource, MIN(acquired) FROM claims WHERE resource LIKE 'row:%' GROUP BY resource",
    )?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
    for pair in rows {
        let (resource, at) = pair?;
        if let Some(id) = row_of(&resource) {
            claimed.insert(id.to_string(), at);
        }
    }
    let mut resulted = BTreeMap::new();
    let mut stmt = conn.prepare("SELECT row, MIN(at) FROM results GROUP BY row")?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
    for pair in rows {
        let (row, at) = pair?;
        resulted.insert(row, at);
    }
    let mut received = BTreeMap::new();
    for event in events.iter().filter(|e| e.kind == receipt::KIND) {
        if let Some(id) = row_of(&event.resource) {
            let entry = received.entry(id.to_string()).or_insert(event.at);
            if event.at < *entry {
                *entry = event.at;
            }
        }
    }
    Ok((claimed, resulted, received))
}

fn touched_before(firsts: &Firsts, row: &str, at: i64) -> bool {
    let (claimed, resulted, received) = firsts;
    [claimed, resulted, received]
        .into_iter()
        .any(|map| map.get(row).is_some_and(|seen| *seen <= at))
}

/// Rows that entered the queue inside the window. The ledger records no add/close marker, so a
/// row is an opening only when the first `backlog_write` that ever named it is inside the window
/// and nothing had claimed, resulted or receipted it yet. A close always carries a receipt and a
/// note never starts a row, so neither is mistaken for new work.
fn opened_in(events: &[Event], window: &Window, firsts: &Firsts) -> BTreeSet<String> {
    let mut first_write: BTreeMap<String, i64> = BTreeMap::new();
    for event in events.iter().filter(|e| e.kind == "backlog_write") {
        let payload: Value = serde_json::from_str(&event.payload).unwrap_or(Value::Null);
        for item in payload["rows"].as_array().into_iter().flatten() {
            if let Some(id) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                let entry = first_write.entry(id.to_string()).or_insert(event.seq);
                if event.seq < *entry {
                    *entry = event.seq;
                }
            }
        }
    }
    let mut opened = BTreeSet::new();
    for event in events
        .iter()
        .filter(|e| e.kind == "backlog_write" && window.holds(e.at))
    {
        let payload: Value = serde_json::from_str(&event.payload).unwrap_or(Value::Null);
        for item in payload["rows"].as_array().into_iter().flatten() {
            if let Some(id) = item.as_str().map(str::trim).filter(|s| !s.is_empty())
                && first_write.get(id) == Some(&event.seq)
                && !touched_before(firsts, id, event.at)
            {
                opened.insert(id.to_string());
            }
        }
    }
    opened
}

/// The state of the newest receipt of a closed row: `valid`, or the refusal code that voided it.
fn receipt_state(conn: &Connection, row: &str) -> HubResult<String> {
    let name = format!("row:{row}");
    let Some(found) = receipt::latest(conn, &name)? else {
        return Ok("no_receipt".to_string());
    };
    match receipt::judge_row(row, &found) {
        Ok(()) => Ok("valid".to_string()),
        Err(e) => Ok(e.code().to_string()),
    }
}

fn outcome_of(verdict: &str, remaining: Option<&str>, receipt: &str) -> (String, Option<String>) {
    if verdict == "done" {
        if receipt == "valid" {
            ("closed".to_string(), None)
        } else {
            (
                "refused".to_string(),
                Some(format!("handed back done but its receipt is {receipt}")),
            )
        }
    } else {
        let reason = remaining
            .map(str::to_string)
            .unwrap_or_else(|| verdict.to_string());
        ("refused".to_string(), Some(reason))
    }
}

fn verdict_of(net: i64, closed: usize, opened: usize) -> (&'static str, String) {
    if net < 0 {
        (
            "moved",
            format!("net {net} < 0: the queue moved ({closed} closed, {opened} opened)"),
        )
    } else if net == 0 && closed > 0 {
        (
            "unexplained",
            format!(
                "net 0 with {closed} close(s): the ledger cannot say which of the {opened} \
                 opening(s) are new mechanisms"
            ),
        )
    } else if net >= 0 && closed == 0 {
        (
            "not work",
            format!("net {net} >= 0 with 0 closes: not work"),
        )
    } else {
        (
            "moved",
            format!("net {net} > 0: the queue moved forward ({closed} closed, {opened} opened)"),
        )
    }
}

/// The whole report, read from a ledger connection.
pub fn report(conn: &Connection, window: &Window, scope: &Scope) -> HubResult<Value> {
    let events = store::events(conn)?;
    let firsts = firsts(conn, &events)?;
    let all_claims = claims_in(conn, window)?;
    let all_handbacks = handbacks_in(conn, window)?;
    let run_ok = |run: Option<&str>| match scope.run.as_deref() {
        Some(wanted) => run == Some(wanted),
        None => true,
    };
    let run_ok_str = |run: &str| match scope.run.as_deref() {
        Some(wanted) => run == wanted,
        None => true,
    };
    let claims: Vec<&ClaimRow> = all_claims
        .iter()
        .filter(|c| row_of(&c.row).is_some() && run_ok(c.run.as_deref()))
        .collect();
    let handbacks: Vec<&Handback> = all_handbacks
        .iter()
        .filter(|h| run_ok_str(&h.run))
        .collect();
    let receipts: Vec<&Event> = events
        .iter()
        .filter(|e| e.kind == receipt::KIND && row_of(&e.resource).is_some() && window.holds(e.at))
        .collect();

    let mut closed: BTreeMap<String, String> = BTreeMap::new();
    for handback in &handbacks {
        if handback.verdict == "done" {
            closed
                .entry(handback.row.clone())
                .or_insert_with(|| "unchecked".to_string());
        }
    }
    let rows_to_check: Vec<String> = closed.keys().cloned().collect();
    for row in rows_to_check {
        let state = receipt_state(conn, &row)?;
        if let Some(slot) = closed.get_mut(&row) {
            *slot = state;
        }
    }
    let valid: BTreeSet<String> = closed
        .iter()
        .filter(|(_, state)| state.as_str() == "valid")
        .map(|(row, _)| row.clone())
        .collect();
    let c = valid.len();

    let mut children_list = children(conn, window)?;
    if let Some(parent) = &scope.parent {
        children_list.retain(|child| child.parent.as_deref() == Some(parent.as_str()));
    }
    if scope.run.is_some() {
        children_list.retain(|child| {
            claims.iter().any(|c| c.holder == child.id)
                || handbacks.iter().any(|h| h.worker == child.id)
        });
    }

    let mut child_rows = Vec::new();
    let mut silent = Vec::new();
    for ChildRow {
        id,
        harness,
        joined,
        ..
    } in &children_list
    {
        let mine: Vec<&&ClaimRow> = claims.iter().filter(|c| &c.holder == id).collect();
        let their_handbacks: Vec<&&Handback> =
            handbacks.iter().filter(|h| &h.worker == id).collect();
        let my_receipts: Vec<&&Event> = receipts.iter().filter(|e| &e.worker == id).collect();
        let mut outcomes = Vec::new();
        let mut lacks = Vec::new();
        let mut claimed = BTreeSet::new();
        for claim in &mine {
            let Some(row) = row_of(&claim.row) else {
                continue;
            };
            claimed.insert(row.to_string());
            if let Some(handback) = their_handbacks.iter().find(|h| h.row == row) {
                let state = closed.get(row).map(String::as_str).unwrap_or("none");
                let (outcome, reason) =
                    outcome_of(&handback.verdict, handback.remaining.as_deref(), state);
                outcomes.push(json!({"row": row, "outcome": outcome, "reason": reason}));
            } else if claim.released.is_some() {
                outcomes.push(json!({"row": row, "outcome": "refused",
                    "reason": format!("released without a result: {}",
                        claim.reason.clone().unwrap_or_else(|| "no reason".to_string()))}));
            } else {
                lacks.push(format!("claimed {row} and recorded no hand-back"));
            }
        }
        for handback in &their_handbacks {
            if claimed.contains(&handback.row) {
                continue;
            }
            let state = closed
                .get(&handback.row)
                .map(String::as_str)
                .unwrap_or("none");
            let (outcome, reason) =
                outcome_of(&handback.verdict, handback.remaining.as_deref(), state);
            outcomes.push(json!({"row": handback.row, "outcome": outcome, "reason": reason}));
        }
        if outcomes.is_empty() && !my_receipts.is_empty() {
            outcomes.push(json!({"row": Value::Null, "outcome": "reason",
                "reason": "recorded a receipt but no hand-back"}));
        }
        let summary = if outcomes.iter().any(|o| o["outcome"] == json!("closed")) {
            "closed"
        } else if outcomes.iter().any(|o| o["outcome"] == json!("refused")) {
            "refused"
        } else if !outcomes.is_empty() {
            "reason"
        } else {
            "nothing"
        };
        if lacks.is_empty() && outcomes.is_empty() {
            lacks.push("joined, claimed nothing and recorded nothing".to_string());
        }
        if !lacks.is_empty() {
            silent.push(json!({"child": id, "lack": lacks.join("; ")}));
        }
        child_rows.push(json!({
            "worker": id,
            "harness": harness,
            "joined": iso(*joined),
            "claimed": claimed.len(),
            "handbacks": their_handbacks.len(),
            "receipts": my_receipts.len(),
            "outcome": summary,
            "rows": outcomes,
        }));
    }

    let opened = opened_in(&events, window, &firsts);
    let claimed_rows: BTreeSet<&str> = claims.iter().filter_map(|c| row_of(&c.row)).collect();
    let complete = !children_list.is_empty() && silent.is_empty();
    let net = c as i64 - opened.len() as i64;
    let (verdict, verdict_line) = verdict_of(net, c, opened.len());

    let closed_rows: Vec<Value> = closed
        .iter()
        .map(|(row, state)| json!({"row": row, "receipt": state}))
        .collect();
    let mut out = json!({
        "ok": complete,
        "complete": complete,
        "window": {"since": iso(window.since), "until": iso(window.until)},
        "scope": {"parent": scope.parent, "run": scope.run},
        "counts": {
            "children": children_list.len(),
            "rows_claimed": claimed_rows.len(),
            "receipts": receipts.len(),
            "rows_closed": closed.len(),
            "c": c,
            "o": opened.len(),
        },
        "net": net,
        "verdict": verdict,
        "verdict_line": verdict_line,
        "opened": opened.iter().collect::<Vec<_>>(),
        "opened_source": if opened.is_empty() { "none" } else { "write-heuristic" },
        "closed": closed_rows,
        "children": child_rows,
        "silent_children": silent,
        "next": if complete {
            "the report is complete: every dispatched child has an outcome"
        } else {
            "name each silent child and give it an outcome before reporting the wave"
        },
    });
    if verdict == "unexplained" {
        out["unexplained_openings"] = json!(opened.iter().collect::<Vec<_>>());
    }
    Ok(out)
}

/// The command line: reads `$STENIO_HUB_DB` and never the network.
pub fn run(window: Window, scope: Scope) -> HubResult<Value> {
    let path = super::config::db_path()?;
    if !path.exists() {
        return Err(HubError::Store(format!(
            "the ledger {} does not exist: nothing to report",
            path.display()
        )));
    }
    let mut store = super::store::Store::open(&path)?;
    store.read(|conn| report(conn, &window, &scope))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hub::now_ms;
    use crate::hub::store::{NewEvent, Store, append};
    use rusqlite::{Transaction, params};
    use serde_json::json;
    use std::path::{Path, PathBuf};

    struct Fixture {
        store: Store,
        dir: PathBuf,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn fixture(label: &str) -> Fixture {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let dir = std::env::temp_dir().join(format!(
            "stenio-wave-{}-{label}-{nanos}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("fixture directory");
        let path = dir.join("hub.db");
        Fixture {
            store: Store::open(&path).expect("ledger"),
            dir,
        }
    }

    fn child(tx: &Transaction<'_>, id: &str, parent: &str, at: i64) -> HubResult<()> {
        tx.execute(
            "INSERT INTO workers(id, harness, account, parent, joined, last_beat) \
             VALUES(?1, 'test', 'acct', ?2, ?3, ?3)",
            params![id, parent, at],
        )?;
        append(
            tx,
            NewEvent {
                worker: id,
                run: None,
                kind: "join",
                resource: "",
                payload: json!({"parent": parent}),
            },
        )?;
        Ok(())
    }

    fn claim(
        tx: &Transaction<'_>,
        row: &str,
        holder: &str,
        run: &str,
        at: i64,
        released: Option<i64>,
    ) -> HubResult<()> {
        tx.execute(
            "INSERT INTO claims(resource, holder, fence, run, acquired, ttl_ms, expires, \
             released, reason, loss_reported) VALUES(?1, ?2, 1, ?3, ?4, 600000, ?5, ?6, ?7, 0)",
            params![
                format!("row:{row}"),
                holder,
                run,
                at,
                at + 600_000,
                released,
                released.map(|_| "done")
            ],
        )?;
        Ok(())
    }

    fn handback(
        tx: &Transaction<'_>,
        row: &str,
        worker: &str,
        run: &str,
        verdict: &str,
        at: i64,
    ) -> HubResult<()> {
        tx.execute(
            "INSERT INTO results(run, row, worker, fence, verdict, remaining, lesson, current, at) \
             VALUES(?1, ?2, ?3, 1, ?4, ?5, 'none', 1, ?6)",
            params![run, row, worker, verdict, "what is left", at],
        )?;
        Ok(())
    }

    fn receipt_of(tx: &Transaction<'_>, row: &str, worker: &str, payload: Value) -> HubResult<()> {
        append(
            tx,
            NewEvent {
                worker,
                run: None,
                kind: receipt::KIND,
                resource: &format!("row:{row}"),
                payload,
            },
        )?;
        Ok(())
    }

    fn content(dir: &Path) -> Value {
        let snap = receipt::snapshot(dir).expect("snapshot");
        json!({
            "stage": "tree",
            "vcs": snap.vcs,
            "clone": dir.display().to_string(),
            "commit": snap.commit,
            "tree_hash": snap.tree,
            "output_sha256": "a".repeat(64),
            "command": ["true"],
            "exit": 0,
            "authoritative": true,
            "excluded": snap.excluded.to_json(),
        })
    }

    fn write_backlog(tx: &Transaction<'_>, opened: &[&str], rows: &[&str]) -> HubResult<()> {
        append(
            tx,
            NewEvent {
                worker: "",
                run: None,
                kind: "backlog_write",
                resource: "GB",
                payload: json!({"rows": rows, "opened": opened, "files": []}),
            },
        )?;
        Ok(())
    }

    fn window_around(at: i64) -> Window {
        Window {
            since: at - 60_000,
            until: at + 60_000,
        }
    }

    /// A fixture with one note committed to its tree, its receipt, and `coord`'s first two
    /// children already joined: the start every wave test shares.
    fn seeded(label: &str) -> HubResult<(Fixture, i64, Value)> {
        let mut f = fixture(label);
        let at = now_ms();
        let tree = f.dir.join("tree");
        std::fs::create_dir_all(&tree).expect("tree");
        std::fs::write(tree.join("note.md"), "one\n").expect("note");
        let receipt = content(&tree);
        f.store.write(|tx| {
            child(tx, "c1", "coord", at)?;
            child(tx, "c2", "coord", at + 1)?;
            Ok(())
        })?;
        Ok((f, at, receipt))
    }

    /// 3 children, 2 close writes closing 3 rows with live receipts, 5 opening writes: C=3, O=5,
    /// net -2, verdict `moved`. The two close writes are the "2 closes"; the batch closes 2 rows.
    #[test]
    fn two_closes_and_five_openings_move_the_queue_by_minus_two() -> HubResult<()> {
        let (mut f, at, receipt) = seeded("net")?;
        f.store.write(|tx| {
            child(tx, "c3", "coord", at + 2)?;
            for (row, worker) in [("GB-1", "c1"), ("GB-2", "c1"), ("GB-3", "c2")] {
                claim(tx, row, worker, "run-1", at + 10, None)?;
                handback(tx, row, worker, "run-1", "done", at + 20)?;
                receipt_of(tx, row, worker, receipt.clone())?;
            }
            claim(tx, "GB-4", "c3", "run-1", at + 10, None)?;
            handback(tx, "GB-4", "c3", "run-1", "blocked", at + 20)?;
            // Two close writes: the first closes two rows, the second one.
            write_backlog(tx, &[], &["GB-1", "GB-2"])?;
            write_backlog(tx, &[], &["GB-3"])?;
            for row in ["GB-10", "GB-11", "GB-12", "GB-13", "GB-14"] {
                write_backlog(tx, &[row], &[row])?;
            }
            Ok(())
        })?;
        let out = f.store.read(|conn| {
            report(
                conn,
                &window_around(at),
                &Scope {
                    parent: Some("coord".to_string()),
                    run: None,
                },
            )
        })?;
        assert_eq!(out["counts"]["c"], json!(3));
        assert_eq!(out["counts"]["o"], json!(5));
        assert_eq!(out["net"], json!(-2));
        assert_eq!(out["verdict"], json!("moved"));
        assert_eq!(out["complete"], json!(true), "{out}");
        Ok(())
    }

    /// A child that claimed a row and recorded nothing is named with its lack, and the wave is not
    /// complete.
    #[test]
    fn a_child_that_produced_nothing_is_named() -> HubResult<()> {
        let (mut f, at, receipt) = seeded("silent")?;
        f.store.write(|tx| {
            claim(tx, "GB-1", "c1", "run-1", at + 10, None)?;
            handback(tx, "GB-1", "c1", "run-1", "done", at + 20)?;
            receipt_of(tx, "GB-1", "c1", receipt)?;
            claim(tx, "GB-2", "c2", "run-1", at + 10, None)?;
            Ok(())
        })?;
        let out = f
            .store
            .read(|conn| report(conn, &window_around(at), &Scope::default()))?;
        assert_eq!(out["complete"], json!(false));
        let silent = out["silent_children"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        assert_eq!(silent.len(), 1, "{out}");
        assert_eq!(silent[0]["child"], json!("c2"));
        assert!(
            silent[0]["lack"]
                .as_str()
                .unwrap_or_default()
                .contains("GB-2"),
            "{out}"
        );
        Ok(())
    }

    /// A receipt whose tree moved no longer proves a close: `C` must not count the row.
    #[test]
    fn a_moved_tree_is_not_closed() -> HubResult<()> {
        let mut f = fixture("stale");
        let at = now_ms();
        let tree = f.dir.join("tree");
        std::fs::create_dir_all(&tree).expect("tree");
        std::fs::write(tree.join("note.md"), "one\n").expect("note");
        let receipt = content(&tree);
        // The delivered file changes after the receipt: the tree no longer matches.
        std::fs::write(tree.join("note.md"), "two\n").expect("note");
        f.store.write(|tx| {
            child(tx, "c1", "coord", at)?;
            claim(tx, "GB-1", "c1", "run-1", at + 10, None)?;
            handback(tx, "GB-1", "c1", "run-1", "done", at + 20)?;
            receipt_of(tx, "GB-1", "c1", receipt)?;
            Ok(())
        })?;
        let out = f
            .store
            .read(|conn| report(conn, &window_around(at), &Scope::default()))?;
        assert_eq!(out["counts"]["c"], json!(0), "{out}");
        assert_eq!(out["counts"]["rows_closed"], json!(1));
        assert_eq!(out["closed"][0]["receipt"], json!("stale_receipt"), "{out}");
        assert_eq!(out["verdict"], json!("not work"));
        Ok(())
    }

    /// The three verdict tokens are asserted, not the prose around them.
    #[test]
    fn the_verdict_tokens_are_the_three_the_rite_names() {
        assert_eq!(verdict_of(-1, 1, 2).0, "moved");
        assert_eq!(verdict_of(0, 2, 2).0, "unexplained");
        assert_eq!(verdict_of(0, 0, 0).0, "not work");
        assert_eq!(verdict_of(3, 0, 0).0, "not work");
        assert_eq!(verdict_of(2, 2, 0).0, "moved");
    }
}
