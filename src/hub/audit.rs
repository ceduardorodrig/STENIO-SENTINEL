//! `hub audit`: the chain is intact, and the state tables say exactly what the events say.

use rusqlite::Connection;
use serde_json::{Value, json};
use std::collections::BTreeMap;

use super::store::{self, Event, GENESIS, Store};
use super::{HubResult, grant, ledger, view};

/// Longest list of problems returned; the count is always complete.
const SHOWN: usize = 20;

#[derive(Debug, Default, PartialEq)]
struct ClaimState {
    holder: String,
    expires: i64,
    reason: Option<String>,
    checkpoint: Option<Value>,
}

#[derive(Debug, Default)]
struct Replay {
    claims: BTreeMap<(i64, String), ClaimState>,
    /// `(row, fence)` to the stored columns of the result.
    results: BTreeMap<(String, i64), ResultState>,
    /// Question id to its text and answer.
    questions: BTreeMap<i64, (Option<String>, Option<String>)>,
    /// Worker to the harness session its join recorded.
    sessions: BTreeMap<String, Option<String>>,
}

#[derive(Debug, Clone, PartialEq)]
struct ResultState {
    verdict: String,
    current: bool,
    worker: String,
    run: String,
    /// Branch, pull request, proof, remaining work, lesson and defects.
    said: [Option<String>; 6],
}

/// What a hand-back said, in the order the stored row is compared. A hand-back recorded before
/// lessons existed has no `lesson` key, so it reads as `None`, exactly like its NULL column: an
/// old row keeps auditing (GB-558).
fn said_of(payload: &Value) -> [Option<String>; 6] {
    let said = ["branch", "pr", "proof", "remaining", "lesson"]
        .map(|k| payload[k].as_str().map(str::to_string));
    let [branch, pr, proof, remaining, lesson] = said;
    // Defects are stored as their serialized list, never as a bare string.
    let defects = payload.get("defects").map(Value::to_string);
    [branch, pr, proof, remaining, lesson, defects]
}

impl Replay {
    fn apply(&mut self, event: &Event) {
        let payload: Value = serde_json::from_str(&event.payload).unwrap_or(Value::Null);
        let fence = payload["fence"].as_i64().unwrap_or(-1);
        let key = (fence, event.resource.clone());
        let row = event.resource.trim_start_matches("row:").to_string();
        match event.kind.as_str() {
            "claim" => {
                self.claims.insert(
                    key,
                    ClaimState {
                        holder: event.worker.clone(),
                        expires: payload["expires"].as_i64().unwrap_or(0),
                        ..ClaimState::default()
                    },
                );
            }
            "beat" => {
                if let Some(c) = self.claims.get_mut(&key) {
                    c.expires = payload["expires"].as_i64().unwrap_or(0);
                }
            }
            "release" | "lease_expired" => {
                if let Some(c) = self.claims.get_mut(&key) {
                    c.reason = payload["reason"].as_str().map(str::to_string);
                }
            }
            "checkpoint" => {
                if let Some(c) = self.claims.get_mut(&key) {
                    let mut body = payload.clone();
                    if let Some(map) = body.as_object_mut() {
                        map.remove("fence");
                    }
                    c.checkpoint = Some(body);
                }
            }
            "handback" if event.resource.starts_with("row:") => {
                self.results.insert(
                    (row, fence),
                    ResultState {
                        verdict: payload["verdict"].as_str().unwrap_or("").to_string(),
                        current: true,
                        worker: event.worker.clone(),
                        run: event.run.clone(),
                        said: said_of(&payload),
                    },
                );
            }
            "result_superseded" => {
                if let Some(r) = self.results.get_mut(&(row, fence)) {
                    r.current = false;
                }
            }
            "question" => {
                if let Some(id) = payload["id"].as_i64() {
                    let text = payload["text"].as_str().map(str::to_string);
                    self.questions.insert(id, (text, None));
                }
            }
            "answer" => {
                if let Some(id) = payload["id"].as_i64() {
                    self.questions.entry(id).or_default().1 =
                        payload["answer"].as_str().map(str::to_string);
                }
            }
            // Joins recorded before the session was part of the event say nothing about it.
            "join" if payload.get("session").is_some() => {
                self.sessions.insert(
                    event.worker.clone(),
                    payload["session"].as_str().map(str::to_string),
                );
            }
            _ => {}
        }
    }
}

/// The first broken link of the chain, as `(seq, why)`.
fn chain_break(events: &[Event], head: Option<(String, String)>) -> Option<(i64, String)> {
    let mut prev = GENESIS.to_string();
    for (n, e) in events.iter().enumerate() {
        let expected_seq = n as i64 + 1;
        if e.seq != expected_seq {
            return Some((expected_seq, "an event is missing".to_string()));
        }
        if e.prev_hash != prev {
            return Some((e.seq, "it does not link to the previous event".to_string()));
        }
        if e.hash != e.expected_hash() {
            return Some((e.seq, "its content does not match its hash".to_string()));
        }
        prev.clone_from(&e.hash);
    }
    let (seq, hash) = head.unwrap_or_else(|| ("0".to_string(), GENESIS.to_string()));
    if seq != events.len().to_string() || hash != prev {
        return Some((
            events.len() as i64 + 1,
            "the chain is shorter than the recorded head".to_string(),
        ));
    }
    None
}

fn compare_claims(conn: &Connection, replay: &Replay) -> HubResult<Vec<String>> {
    let mut problems = Vec::new();
    let stored = ledger::claims(conn, "", [])?;
    let mut live: BTreeMap<&str, usize> = BTreeMap::new();
    for c in &stored {
        if c.released.is_none() {
            *live.entry(c.resource.as_str()).or_default() += 1;
        }
        let actual = ClaimState {
            holder: c.holder.clone(),
            expires: c.expires,
            reason: c.reason.clone(),
            checkpoint: c
                .checkpoint
                .as_deref()
                .and_then(|t| serde_json::from_str(t).ok()),
        };
        if replay.claims.get(&(c.fence, c.resource.clone())) != Some(&actual)
            || c.released.is_none() != c.reason.is_none()
        {
            problems.push(format!(
                "claim {} fence {} differs from its events",
                c.resource, c.fence
            ));
        }
    }
    if stored.len() != replay.claims.len() {
        problems.push(format!(
            "{} claims stored, {} in the events",
            stored.len(),
            replay.claims.len()
        ));
    }
    for (resource, n) in live.into_iter().filter(|(_, n)| *n > 1) {
        problems.push(format!("{resource} has {n} live holders"));
    }
    Ok(problems)
}

fn compare_results(conn: &Connection, replay: &Replay) -> HubResult<Vec<String>> {
    let mut problems = Vec::new();
    let mut stmt = conn.prepare(
        "SELECT row, fence, verdict, current, worker, IFNULL(run, ''), branch, pr, proof, \
         remaining, lesson, defects FROM results ORDER BY id",
    )?;
    let stored = stmt
        .query_map([], |r| {
            Ok((
                (r.get::<_, String>(0)?, r.get::<_, i64>(1)?),
                ResultState {
                    verdict: r.get(2)?,
                    current: r.get(3)?,
                    worker: r.get(4)?,
                    run: r.get(5)?,
                    said: [
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                        r.get(9)?,
                        r.get(10)?,
                        r.get(11)?,
                    ],
                },
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let mut current: BTreeMap<(String, String), usize> = BTreeMap::new();
    for (key, value) in &stored {
        if value.current {
            *current
                .entry((key.0.clone(), value.run.clone()))
                .or_default() += 1;
        }
        if replay.results.get(key) != Some(value) {
            problems.push(format!(
                "result of {} fence {} differs from its events",
                key.0, key.1
            ));
        }
    }
    if stored.len() != replay.results.len() {
        problems.push(format!(
            "{} results stored, {} in the events",
            stored.len(),
            replay.results.len()
        ));
    }
    for ((row, _), n) in current.into_iter().filter(|(_, n)| *n > 1) {
        problems.push(format!("{row} has {n} accepted results"));
    }
    Ok(problems)
}

fn compare_questions(conn: &Connection, replay: &Replay) -> HubResult<Vec<String>> {
    let mut problems = Vec::new();
    let mut stmt = conn.prepare("SELECT id, text, answer FROM questions ORDER BY id")?;
    let stored = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                (
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<String>>(2)?,
                ),
            ))
        })?
        .collect::<Result<BTreeMap<_, _>, _>>()?;
    for (id, value) in &stored {
        if replay.questions.get(id) != Some(value) {
            problems.push(format!("question {id} differs from its events"));
        }
    }
    for id in replay.questions.keys() {
        if !stored.contains_key(id) {
            problems.push(format!(
                "question {id} is in the events and no longer stored"
            ));
        }
    }
    Ok(problems)
}

/// Values beside the tables that steer a decision: owner overrides and session bindings.
fn compare_meta(conn: &Connection, events: &[Event], replay: &Replay) -> HubResult<Vec<String>> {
    let mut problems = Vec::new();
    let mut overrides: BTreeMap<String, Value> = BTreeMap::new();
    for e in events.iter().filter(|e| e.kind == "quota_override") {
        let mut record: Value = serde_json::from_str(&e.payload).unwrap_or(Value::Null);
        if let Some(map) = record.as_object_mut() {
            map.remove("actor");
            map.remove("verified");
        }
        overrides.insert(format!("quota_override:{}", e.resource), record);
    }
    let mut stmt = conn.prepare(
        "SELECT key, value FROM meta WHERE key LIKE 'quota_override:%' \
         OR key LIKE 'session:%' ORDER BY key",
    )?;
    let stored = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .collect::<Result<BTreeMap<_, _>, _>>()?;
    for (key, value) in &stored {
        if let Some(worker) = key.strip_prefix("session:") {
            if let Some(recorded) = replay.sessions.get(worker)
                && recorded.as_ref() != Some(value)
            {
                problems.push(format!("the session of {worker} differs from its join"));
            }
        } else if overrides.get(key) != serde_json::from_str(value).ok().as_ref() {
            problems.push(format!("{key} differs from its events"));
        }
    }
    for key in overrides.keys().filter(|k| !stored.contains_key(*k)) {
        problems.push(format!("{key} is in the events and no longer stored"));
    }
    for (worker, session) in &replay.sessions {
        if session.is_some() && !stored.contains_key(&format!("session:{worker}")) {
            problems.push(format!("the session of {worker} is no longer stored"));
        }
    }
    Ok(problems)
}

/// Verifies the ledger. `ok` is false on any integrity problem and, with `require_final`, while
/// a row of the run has no final state.
///
/// Three answers, never two: `PASS` over `examined` items, `FAIL` over the same total, and
/// `UNKNOWN` when the ledger holds nothing at all — an empty file cannot be called healthy,
/// because "nothing is wrong" and "there was nothing to look at" are not the same claim.
pub fn audit(store: &mut Store, run: Option<&str>, require_final: bool) -> HubResult<Value> {
    let trust = store.trust.clone();
    store.read(|conn| {
        let events = store::events(conn)?;
        let size = store::size(conn)?;
        let head = store::meta(conn, "head_seq")?.zip(store::meta(conn, "head_hash")?);
        let broken = chain_break(&events, head);
        let mut problems = Vec::new();
        let sound: String = conn.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        if sound != "ok" {
            problems.push(format!("database integrity: {sound}"));
        }
        let mut replay = Replay::default();
        for e in &events {
            replay.apply(e);
        }
        problems.extend(compare_claims(conn, &replay)?);
        problems.extend(compare_results(conn, &replay)?);
        problems.extend(compare_questions(conn, &replay)?);
        problems.extend(compare_meta(conn, &events, &replay)?);
        let (grant_problems, batches) = grant::audit_with_batches(conn, &trust)?;
        problems.extend(grant_problems);
        let mut rows = Vec::new();
        if let Some(run) = run {
            for row in ledger::run_rows(conn, run)? {
                let state = view::row_state(conn, &row, Some(run))?;
                rows.push(json!({"row": row, "state": state["state"]}));
            }
            if rows.is_empty() {
                problems.push(format!("run {run} has no rows"));
            }
        }
        let open = rows
            .iter()
            .filter(|r| !view::is_final(r["state"].as_str().unwrap_or("")))
            .count();
        let complete = run.is_some() && open == 0 && !rows.is_empty();
        let intact = broken.is_none() && problems.is_empty() && (!require_final || complete);
        // What the verifier looked at. Zero means it looked at nothing, which is not a pass.
        let examined = size.total();
        let verdict = match (examined, intact) {
            (0, _) => "UNKNOWN",
            (_, true) => "PASS",
            (_, false) => "FAIL",
        };
        let total = problems.len();
        problems.truncate(SHOWN);
        let mut out = json!({"ok": verdict == "PASS", "verdict": verdict, "examined": examined,
            "ledger": size.to_json(), "events": events.len(), "chain": broken.is_none(),
            "first_bad_seq": broken.as_ref().map(|b| b.0),
            "chain_problem": broken.map(|b| b.1),
            "problems": problems, "problem_count": total});
        if !batches.is_empty() {
            out["batches"] = json!(batches);
        }
        if let Some(run) = run {
            out["run"] = json!(run);
            out["rows"] = json!(rows);
            out["rows_without_final_state"] = json!(open);
            out["complete"] = json!(complete);
        }
        match verdict {
            "UNKNOWN" => {
                out["reason"] = json!(
                    "nothing to verify: the ledger holds no events, claims, results, \
                     questions, runs or metadata"
                );
                out["code"] = json!("nothing_to_verify");
            }
            "FAIL" => out["code"] = json!("audit_failed"),
            _ => {}
        }
        Ok(out)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hand_back_recorded_before_lessons_still_matches_its_stored_row() {
        // No `lesson` key, as a v1 hand-back left it: it reads as `None`, like its NULL column.
        let older = json!({"fence": 1, "verdict": "done", "branch": null, "pr": null,
            "proof": "p", "remaining": null, "defects": []});
        assert_eq!(
            said_of(&older),
            [
                None,
                None,
                Some("p".to_string()),
                None,
                None,
                Some("[]".to_string())
            ]
        );
        let newer = json!({"fence": 1, "verdict": "done", "proof": "p",
            "lesson": "measure before you read", "defects": []});
        assert_eq!(
            said_of(&newer)[4].as_deref(),
            Some("measure before you read")
        );
    }
}
