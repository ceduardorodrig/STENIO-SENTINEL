//! `stenio hub metrics`: what the restrictions cost and what the work delivered, read from the
//! ledger events and the gate record. Read only. What cannot be measured is listed as unknown.

use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::path::Path;

use super::store::Event;
use super::{HubError, HubResult, iso, now_ms};

const HOUR_MS: f64 = 3_600_000.0;

fn hours(ms: i64) -> f64 {
    (ms as f64 / HOUR_MS * 10.0).round() / 10.0
}

fn median(mut values: Vec<i64>) -> Value {
    values.sort_unstable();
    values
        .get(values.len() / 2)
        .map_or(Value::Null, |m| json!(hours(*m)))
}

fn body(event: &Event) -> Value {
    serde_json::from_str(&event.payload).unwrap_or(Value::Null)
}

/// The ledger part, over the events at or after `from` (milliseconds).
fn ledger_part(events: &[Event], from: i64, now: i64) -> Map<String, Value> {
    let mut harness: BTreeMap<&str, String> = BTreeMap::new();
    let mut claimed: BTreeMap<(&str, &str), i64> = BTreeMap::new();
    let mut asked: BTreeMap<i64, i64> = BTreeMap::new();
    let mut handed: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut refusals: BTreeMap<String, u64> = BTreeMap::new();
    let mut done_rows: BTreeMap<String, u64> = BTreeMap::new();
    let (mut lead, mut answered, mut merges) = (Vec::new(), Vec::new(), 0u64);
    for event in events {
        let said = body(event);
        let worker = event.worker.as_str();
        let row = event.resource.as_str();
        let inside = event.at >= from;
        match event.kind.as_str() {
            "join" => {
                let name = said["harness"].as_str().unwrap_or("unknown");
                harness.insert(worker, name.to_string());
            }
            "claim" if row.starts_with("row:") => {
                claimed.entry((worker, row)).or_insert(event.at);
            }
            "question" => {
                if let Some(id) = said["id"].as_i64() {
                    asked.insert(id, event.at);
                }
            }
            "answer" if inside && said["via"] != "deadline" => {
                if let Some(at) = said["id"].as_i64().and_then(|id| asked.get(&id)) {
                    answered.push(event.at - at);
                }
            }
            "handback" if inside => {
                let who = harness
                    .get(worker)
                    .cloned()
                    .unwrap_or_else(|| "unknown".to_string());
                let entry = handed.entry(who).or_default();
                entry.1 += 1;
                if said["verdict"] == "done" {
                    entry.0 += 1;
                    let day = iso(event.at).chars().take(10).collect();
                    *done_rows.entry(day).or_default() += 1;
                    if let Some(at) = claimed.get(&(worker, row)) {
                        lead.push(event.at - at);
                    }
                }
            }
            "refused" if inside => {
                let code = said["code"].as_str().unwrap_or("unknown");
                *refusals.entry(code.to_string()).or_default() += 1;
            }
            "merge" if inside => merges += 1,
            _ => {}
        }
    }
    let by_harness: Map<String, Value> = handed
        .into_iter()
        .map(|(h, (done, all))| (h, json!({"done": done, "handbacks": all})))
        .collect();
    let mut out = Map::new();
    out.insert("window_from".into(), json!(iso(from)));
    out.insert("window_to".into(), json!(iso(now)));
    out.insert("handbacks_by_harness".into(), Value::Object(by_harness));
    out.insert("rows_done_by_day".into(), json!(done_rows));
    out.insert("claim_to_done_median_hours".into(), median(lead));
    out.insert("answer_wait_median_hours".into(), median(answered));
    out.insert("merges".into(), json!(merges));
    out.insert("ledger_refusals".into(), json!(refusals));
    out
}

/// Entries and denials of the gate record at or after `since`. The record holds the calls that
/// change something and every denial, not every tool call. `gate report` verifies the chain.
fn gate_part(dir: &Path, since: &str) -> Value {
    let Ok(listed) = std::fs::read_dir(dir) else {
        return json!({"unknown": format!("no gate record at {}", dir.display())});
    };
    let mut seen: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for path in listed.flatten().map(|e| e.path()) {
        if path.extension().is_none_or(|x| x != "jsonl") {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else {
            return json!({"unknown": format!("cannot read {}", path.display())});
        };
        for line in text.lines() {
            let entry: Value = serde_json::from_str(line).unwrap_or(Value::Null);
            if entry["at"].as_str().is_none_or(|at| at < since) {
                continue;
            }
            let who = entry["harness"].as_str().unwrap_or("unlabelled");
            let count = seen.entry(who.to_string()).or_default();
            count.0 += 1;
            count.1 += u64::from(entry["verdict"] == "deny");
        }
    }
    let share = |all: u64, deny: u64| {
        json!({"entries": all, "denied": deny,
            "denied_per_100": if all == 0 { Value::Null }
                else { json!((deny as f64 * 1000.0 / all as f64).round() / 10.0) }})
    };
    let total = seen
        .values()
        .fold((0, 0), |sum, v| (sum.0 + v.0, sum.1 + v.1));
    let by_harness: Map<String, Value> = seen
        .into_iter()
        .map(|(h, (all, deny))| (h, share(all, deny)))
        .collect();
    json!({"total": share(total.0, total.1), "by_harness": by_harness})
}

/// The events of `stenio hub export`, from the local ledger or a served one.
fn parse(export: &str) -> HubResult<Vec<Event>> {
    export
        .lines()
        .map(|line| {
            let said: Value = serde_json::from_str(line)
                .map_err(|e| HubError::Store(format!("unreadable export line: {e}")))?;
            let text = |key: &str| said[key].as_str().unwrap_or_default().to_string();
            Ok(Event {
                seq: said["seq"].as_i64().unwrap_or_default(),
                at: said["at_ms"].as_i64().unwrap_or_default(),
                worker: text("worker"),
                run: text("run"),
                kind: text("type"),
                resource: text("resource"),
                payload: said["payload"].to_string(),
                prev_hash: String::new(),
                hash: String::new(),
            })
        })
        .collect()
}

/// The report for the last `window_secs` over an export of the ledger.
pub fn report(export: &str, audit: &Path, window_secs: u64) -> HubResult<Value> {
    report_at(&parse(export)?, audit, window_secs, now_ms())
}

fn report_at(events: &[Event], audit: &Path, window_secs: u64, now: i64) -> HubResult<Value> {
    let from = now.saturating_sub(i64::try_from(window_secs).unwrap_or(i64::MAX / 1000) * 1000);
    let mut out = ledger_part(events, from, now);
    let mut waiting: BTreeMap<i64, i64> = BTreeMap::new();
    for event in events {
        let Some(id) = body(event)["id"].as_i64() else {
            continue;
        };
        match event.kind.as_str() {
            "question" => {
                waiting.insert(id, event.at);
            }
            "answer" | "question_retired" | "question_dismissed" => {
                waiting.remove(&id);
            }
            _ => {}
        }
    }
    out.insert(
        "owner_wait".into(),
        json!({"questions_waiting": waiting.len(),
            "oldest_hours": waiting.values().min().map(|at| hours(now - at))}),
    );
    out.insert("gate_of_this_host".into(), gate_part(audit, &iso(from)));
    out.insert(
        "unknown".into(),
        json!([
            "which denials were false positives (nobody labels them)",
            "blocks by hooks outside the engine and by the harness itself",
            "wait of green pull requests that are not merged (the forge is not read)",
            "harmful actions that were not denied, and the time to undo them",
            "rows done per quota percent (`stenio hub quota` shows the limits now)"
        ]),
    );
    // A report over an empty export counted nothing: that is not a pass.
    let verdict = if events.is_empty() { "UNKNOWN" } else { "PASS" };
    out.insert("verdict".into(), json!(verdict));
    out.insert("examined".into(), json!(events.len()));
    out.insert("ok".into(), json!(verdict == "PASS"));
    Ok(Value::Object(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(at: i64, worker: &str, kind: &str, resource: &str, payload: Value) -> Event {
        Event {
            seq: at,
            at,
            worker: worker.to_string(),
            run: String::new(),
            kind: kind.to_string(),
            resource: resource.to_string(),
            payload: payload.to_string(),
            prev_hash: String::new(),
            hash: String::new(),
        }
    }

    #[test]
    fn counts_the_window_and_leaves_defaults_out_of_the_owner_wait() {
        let h = 3_600_000;
        let events = [
            event(0, "a", "join", "", json!({"harness": "opencode"})),
            event(h, "a", "claim", "row:GB-1", json!({})),
            event(h, "a", "question", "", json!({"id": 1})),
            event(h, "a", "question", "", json!({"id": 2})),
            event(
                3 * h,
                "a",
                "handback",
                "row:GB-1",
                json!({"verdict": "done"}),
            ),
            event(
                3 * h,
                "a",
                "handback",
                "row:GB-2",
                json!({"verdict": "blocked"}),
            ),
            event(5 * h, "", "answer", "", json!({"id": 1, "via": "cli"})),
            event(9 * h, "", "answer", "", json!({"id": 2, "via": "deadline"})),
            event(5 * h, "a", "refused", "", json!({"code": "held"})),
        ];
        let out = ledger_part(&events, 2 * h, 10 * h);
        assert_eq!(
            out["handbacks_by_harness"]["opencode"],
            json!({"done": 1, "handbacks": 2})
        );
        assert_eq!(out["claim_to_done_median_hours"], json!(2.0));
        assert_eq!(out["answer_wait_median_hours"], json!(4.0));
        assert_eq!(out["ledger_refusals"]["held"], json!(1));
        let all = report_at(&events, Path::new("/nonexistent"), 86_400, 10 * h).expect("report");
        assert_eq!(all["owner_wait"]["questions_waiting"], json!(0));
        assert!(all["gate_of_this_host"]["unknown"].is_string());
        assert!(parse("not json").is_err());
        let later = ledger_part(&events, 6 * h, 10 * h);
        assert_eq!(later["handbacks_by_harness"], json!({}));
        assert_eq!(later["answer_wait_median_hours"], Value::Null);
    }
}
