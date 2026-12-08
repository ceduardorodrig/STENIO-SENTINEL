//! `HUB-ROW-FINAL-WITHOUT-RECEIPT` (GB-637): a row handed back `done` whose hand-back carries no
//! replay receipt is final for every worker and closeable by none.
//!
//! WHY IT EXISTS: SB-003 was handed back `done` by a session that never recorded the receipt it
//! proved nothing with; the next worker asked `hub claim row:SB-003` and got `row_final`, while
//! `stenio backlog close --dry-run` still answered green. The row was finished nowhere, yet open
//! to nobody: the ledger's own record said one thing and every reader inferred another (`GB-644`
//! is the same defect from the other side, and lists six rows it stranded).
//!
//! WHAT IS JUDGED, and nothing more: the export of the ledger — one event per line, exactly what
//! `stenio hub export` prints (`src/hub/view.rs`, "enough on its own to rebuild the order"). A row
//! whose last `handback` says `done` and for which no `receipt` event names `row:<ID>` is reported
//! as `needs-owner` with the command that closes it (`stenio hub receipt --row <ID> --tree <dir> --
//! <command>`, the remedy `src/hub/ledger.rs` prints). A later `partial` or `blocked` hand-back is
//! the last word and keeps the row in the pool, so it is silent here. Whether a receipt still
//! matches its tree is `receipt::refuse_invalid`'s judgement, not this rule's: a stale receipt is
//! present, and this rule asks only that one exists.
//!
//! OFFLINE BY CONSTRUCTION: the rule reads files, never the live ledger. It judges every
//! `*.events.jsonl` under the tree — the name `hub backup` writes beside a snapshot
//! (`src/hub/backup.rs`) and `hub export --out` can write anywhere — so a tree without an export
//! answers nothing, which is not a pass and not a finding.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde_json::Value;

use crate::engine::Violation;
use crate::explain::RuleExplanation;
use crate::rule::Severity;

pub const RULE_ID: &str = "HUB-ROW-FINAL-WITHOUT-RECEIPT";

/// The suffix the ledger backup gives its export (`<snapshot>.events.jsonl`).
const EXPORT_SUFFIX: &str = ".events.jsonl";

pub(crate) static EXPLANATIONS: &[RuleExplanation] = &[RuleExplanation {
    id: RULE_ID,
    name: "Hub Row Handed Back Done Without A Replay Receipt",
    severity: "ERROR",
    tag: "hub",
    summary: "The hand-back says `done` and the export holds no `receipt` event for that row: every claim answers `row_final` and the row is stuck in `needs-owner` until a receipt exists.",
    rationale: "GB-637: SB-003 was handed back done with no receipt; the next worker was refused with `row_final` while `backlog close --dry-run` still passed. A row nobody proves and nobody can close is finished work that reads as pending forever (GB-644 lists six of them).",
    bad_example: "{\"type\":\"handback\",\"resource\":\"row:SB-003\",\"payload\":{\"verdict\":\"done\"}}\n(no receipt event for row:SB-003 anywhere in the export)",
    good_example: "{\"type\":\"handback\",\"resource\":\"row:SB-003\",\"payload\":{\"verdict\":\"done\"}}\n{\"type\":\"receipt\",\"resource\":\"row:SB-003\",\"payload\":{\"stage\":\"tree\",\"exit\":0}}",
    remediation: "Record the receipt the hand-back lacked: `stenio hub receipt --row <ID> --tree <dir> -- <command>`. A session that cannot prove the work hands the row back `partial` with `--remaining` instead.",
}];

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or_default()
}

/// The payload object of an export line: `hub export` writes it as an object, and a line whose
/// payload was serialized into a string is read back rather than skipped.
fn payload(line: &Value) -> Value {
    match line.get("payload") {
        Some(Value::String(serialized)) => serde_json::from_str(serialized).unwrap_or(Value::Null),
        Some(other) => other.clone(),
        None => Value::Null,
    }
}

/// `(row, worker, verdict)` of a `handback` line; `None` for every other line.
fn handback(line: &str) -> Option<(String, String, String)> {
    let said: Value = serde_json::from_str(line).ok()?;
    if text(&said, "type") != "handback" {
        return None;
    }
    let row = text(&said, "resource").strip_prefix("row:")?.to_string();
    Some((
        row,
        text(&said, "worker").to_string(),
        text(&payload(&said), "verdict").to_string(),
    ))
}

/// The row a `receipt` line covers; `None` when the line is not a receipt of a row (a `fence:` or
/// a `repo:` receipt covers no row and must not silence one).
fn receipt_row(line: &str) -> Option<String> {
    let said: Value = serde_json::from_str(line).ok()?;
    if text(&said, "type") != "receipt" {
        return None;
    }
    text(&said, "resource")
        .strip_prefix("row:")
        .map(str::to_string)
}

/// Every row the export leaves stuck, as `(row, worker, line of the hand-back)`.
///
/// The last hand-back of a row decides, so a `done` that a later `partial` superseded is silent,
/// and a receipt recorded at any point covers the row: the ledger asks `receipt::recorded`, which
/// is existence, not order.
pub fn stuck(export: &str) -> Vec<(String, String, usize)> {
    let mut receipts: BTreeSet<String> = BTreeSet::new();
    let mut last: BTreeMap<String, (String, String, usize)> = BTreeMap::new();
    for (index, line) in export.lines().enumerate() {
        if let Some(row) = receipt_row(line) {
            receipts.insert(row);
            continue;
        }
        if let Some((row, worker, verdict)) = handback(line) {
            last.insert(row, (worker, verdict, index + 1));
        }
    }
    last.into_iter()
        .filter(|(row, (_, verdict, _))| verdict == "done" && !receipts.contains(row))
        .map(|(row, (worker, _, line))| (row, worker, line))
        .collect()
}

/// The findings of one export file.
fn judge(path: &Path) -> Vec<Violation> {
    let Ok(export) = fs::read_to_string(path) else {
        return Vec::new();
    };
    stuck(&export)
        .into_iter()
        .map(|(row, worker, line)| Violation {
            rule_id: RULE_ID.to_string(),
            rule_name: "Hub Row Handed Back Done Without A Replay Receipt".to_string(),
            severity: Severity::Error,
            file_path: path.to_string_lossy().to_string(),
            line_number: line,
            snippet: format!("row:{row}"),
            message: format!(
                "row {row} was handed back done by {worker} and the export holds no replay receipt \
                 for it: `hub claim row:{row}` answers row_final to every worker and the row is \
                 needs-owner until a receipt exists"
            ),
            suggestion: Some(format!(
                "Record the receipt the hand-back lacked: `stenio hub receipt --row {row} --tree \
                 <dir> -- <command>`; a session that cannot prove the work hands the row back \
                 `partial` with `--remaining` instead."
            )),
        })
        .collect()
}

fn is_export(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.ends_with(EXPORT_SUFFIX))
}

/// Judges the ledger exports under `root` (a directory or one export file). A tree that carries
/// no export has nothing to answer about: no file, no finding.
pub fn audit(root: &Path) -> Vec<Violation> {
    if root.is_file() {
        return if is_export(root) {
            judge(root)
        } else {
            Vec::new()
        };
    }
    crate::shell::walk(root)
        .filter(|path| is_export(path))
        .flat_map(|path| judge(&path))
        .collect()
}

pub fn self_test_cases() -> Vec<(String, bool)> {
    let line = |kind: &str, resource: &str, payload: Value| {
        serde_json::json!({
            "seq": 1, "at_ms": 0, "worker": "claude-code-22bca82a", "run": "",
            "type": kind, "resource": resource, "payload": payload,
        })
        .to_string()
    };
    let claim = line("claim", "row:SB-003", serde_json::json!({"expires": 0}));
    let done = line(
        "handback",
        "row:SB-003",
        serde_json::json!({"verdict": "done"}),
    );
    let receipt = line(
        "receipt",
        "row:SB-003",
        serde_json::json!({"stage": "tree", "exit": 0}),
    );
    let fence_receipt = line(
        "receipt",
        "fence:722",
        serde_json::json!({"stage": "tree", "exit": 0}),
    );
    let partial = line(
        "handback",
        "row:SB-003",
        serde_json::json!({"verdict": "partial", "remaining": "the receipt"}),
    );
    let export = |lines: &[&String]| {
        lines
            .iter()
            .map(|line| line.as_str())
            .collect::<Vec<&str>>()
            .join("\n")
    };
    // The fixture proves the discovery half too: the rule only ever sees a `*.events.jsonl`.
    let tree = |body: &str| {
        let files = vec![("ledger-20261208.events.jsonl".to_string(), body.to_string())];
        let root = crate::frappe::write_fixture("rowreceipt", &files)?;
        let found = audit(&root);
        let _ = fs::remove_dir_all(&root);
        Some(found)
    };
    let stuck_names = |body: &str| {
        stuck(body)
            .into_iter()
            .map(|(row, _, _)| row)
            .collect::<Vec<String>>()
    };
    let empty = crate::frappe::write_fixture("rowreceipt-empty", &[]);
    let empty_silent = empty.as_deref().is_some_and(|root| audit(root).is_empty());
    if let Some(root) = &empty {
        let _ = fs::remove_dir_all(root);
    }
    vec![
        (
            "hub rows: mutation, a done hand-back with no receipt is reported".to_string(),
            stuck_names(&export(&[&claim, &done])) == ["SB-003"]
                && tree(&export(&[&claim, &done])).is_some_and(|found| {
                    found.len() == 1
                        && found.iter().all(|v| v.message.contains("SB-003"))
                        && found.iter().all(|v| v.message.contains("needs-owner"))
                        && found.iter().all(|v| v.severity == Severity::Error)
                }),
        ),
        (
            "hub rows: a receipt of the row silences it, a fence receipt does not".to_string(),
            stuck_names(&export(&[&claim, &done, &receipt])).is_empty()
                && stuck_names(&export(&[&claim, &done, &fence_receipt])) == ["SB-003"],
        ),
        (
            "hub rows: a later partial hand-back keeps the row in the pool".to_string(),
            stuck_names(&export(&[&claim, &done, &partial])).is_empty()
                && tree(&export(&[&claim, &done, &partial])).is_some_and(|found| found.is_empty()),
        ),
        (
            "hub rows: a tree without an export is silent".to_string(),
            empty_silent,
        ),
    ]
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_row_receipt_rule_proves_itself() {
        for (name, ok) in super::self_test_cases() {
            assert!(ok, "{name}");
        }
    }
}
