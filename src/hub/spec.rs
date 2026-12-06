//! Spec approval gate (GB-513): a row that is *explicitly* marked large or risky carries a
//! `requires_spec` metadata token in its backlog row. Such a row can be claimed only while the
//! spec file it names still hashes to the SHA-256 of its newest `spec.approved` event, so editing
//! an approved spec invalidates the approval. Rows without the token are untouched: routine work
//! gains no extra step.
//!
//! The spec path is the row's metadata, never a ledger constant:
//! `requires_spec` alone means `<queue dir>/specs/<ID>.md`; `requires_spec=<path>` (or
//! `requires_spec: <path>`) names a file relative to the queue directory, or an absolute path.

use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

use super::resource;
use super::store::{NewEvent, Store, append};
use super::{HubError, HubResult};

/// The event recorded when the spec is first written.
pub const DRAFTED: &str = "spec.drafted";
/// The event recorded when a reviewer approves the exact content.
pub const APPROVED: &str = "spec.approved";
/// The metadata token a row carries to opt in to the gate.
pub const MARKER: &str = "requires_spec";

/// Where a row's spec lives, as resolved from the row's own metadata.
#[derive(Debug, Clone)]
pub struct RowSpec {
    pub row: String,
    pub queue_root: PathBuf,
    pub spec_path: PathBuf,
    /// The path as recorded in the event: relative to the queue directory when possible.
    pub recorded: String,
}

fn hex(bytes: impl AsRef<[u8]>) -> String {
    bytes.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

/// The SHA-256 of a spec and its size. A spec that cannot be read is a refusal, never an empty
/// approval: the gate must not treat "unknown" as "approved".
pub fn sha256(path: &Path) -> HubResult<(String, u64)> {
    let body = fs::read(path).map_err(|e| {
        HubError::refused(
            "spec_missing",
            format!("cannot read the spec {}: {e}", path.display()),
            "write the spec, then run `stenio hub spec draft --row <ID>`",
        )
    })?;
    if String::from_utf8_lossy(&body).trim().is_empty() {
        return Err(HubError::refused(
            "spec_empty",
            format!("the spec {} is empty", path.display()),
            "write the spec, then run `stenio hub spec draft --row <ID>`",
        ));
    }
    Ok((hex(Sha256::digest(&body)), body.len() as u64))
}

/// Reads the raw `requires_spec` token of a backlog row line. `None` means the row did not opt
/// in; `Some("")` means the token is bare and the default path applies.
fn marker(line: &str) -> Option<String> {
    let start = line.find(MARKER)?;
    let after = line[start + MARKER.len()..].trim_start();
    let (sep, after) = match after.strip_prefix(':').or_else(|| after.strip_prefix('=')) {
        Some(rest) => (true, rest.trim_start()),
        None => (false, after),
    };
    if !sep {
        return Some(String::new());
    }
    let token = after
        .split(|c: char| c.is_whitespace() || matches!(c, '|' | ')' | ']' | '>' | ',' | ';'))
        .next()
        .unwrap_or("")
        .trim()
        .trim_matches('`')
        .trim_matches('"')
        .trim_matches('\'');
    Some(token.to_string())
}

/// The spec of `row` under `root`, or `None` when the row is not marked (or no queue holds it).
/// Discovery is the same one the queue writers use, so the ledger and the backlog cannot disagree
/// about which directories exist.
pub fn discover(row: &str, root: Option<&Path>) -> HubResult<Option<RowSpec>> {
    let id = resource::row_id(row)?;
    let root = match root {
        Some(root) => root.to_path_buf(),
        None => match super::config::discover_root(None) {
            Some(root) => root,
            None => return Ok(None),
        },
    };
    for queue in crate::backlog::queue_index::present_queues(&root) {
        let Ok(text) = fs::read_to_string(queue.active()) else {
            continue;
        };
        let Some(line) = crate::backlog::queue_index::row_line(&text, &id) else {
            continue;
        };
        let Some(token) = marker(line) else {
            continue;
        };
        let recorded = if token.is_empty() {
            format!("specs/{id}.md")
        } else {
            token
        };
        let spec_path = {
            let path = Path::new(&recorded);
            if path.is_absolute() {
                path.to_path_buf()
            } else {
                queue.dir.join(path)
            }
        };
        return Ok(Some(RowSpec {
            row: id,
            queue_root: root,
            spec_path,
            recorded,
        }));
    }
    Ok(None)
}

/// Builds the event payload of a draft or an approval from the file on this machine. The ledger
/// host may not see the same filesystem, so the client that holds the spec computes the hash.
pub fn payload(row: &str, root: Option<&Path>) -> HubResult<(RowSpec, Value)> {
    let found = discover(row, root)?.ok_or_else(|| {
        HubError::refused(
            "spec_not_required",
            format!("{row} is not marked {MARKER}, so it has no spec to record"),
            format!("add `{MARKER}=<path>` to the row only if it is large or risky"),
        )
    })?;
    let (sha, bytes) = sha256(&found.spec_path)?;
    let body = json!({
        "row": found.row,
        "spec": found.recorded,
        "spec_path": found.spec_path.display().to_string(),
        "queue_root": found.queue_root.display().to_string(),
        "sha256": sha,
        "bytes": bytes,
    });
    Ok((found, body))
}

/// Records a `spec.drafted` or `spec.approved` event. Both carry the exact SHA-256 they saw, so
/// a later claim can tell an approval from an edit.
pub fn record(store: &mut Store, worker: &str, kind: &str, payload: &Value) -> HubResult<()> {
    if kind != DRAFTED && kind != APPROVED {
        return Err(HubError::Usage(format!(
            "unknown spec event '{kind}'; use {DRAFTED} or {APPROVED}"
        )));
    }
    let row = payload["row"].as_str().unwrap_or_default();
    let id = resource::row_id(row)?;
    if payload["sha256"].as_str().unwrap_or_default().is_empty() {
        return Err(HubError::Usage(
            "the spec event carries no SHA-256".to_string(),
        ));
    }
    let name = format!("row:{id}");
    store.write(|tx| {
        super::ledger::worker(tx, worker)?;
        append(
            tx,
            NewEvent {
                worker,
                run: None,
                kind,
                resource: &name,
                payload: payload.clone(),
            },
        )?;
        Ok(())
    })
}

/// The newest event of `kind` for `row`.
pub fn latest(conn: &Connection, kind: &str, row: &str) -> HubResult<Option<Value>> {
    let found: Option<String> = conn
        .query_row(
            "SELECT payload FROM events WHERE type = ?1 AND resource = ?2 \
             ORDER BY seq DESC LIMIT 1",
            params![kind, format!("row:{row}")],
            |r| r.get(0),
        )
        .optional()?;
    found
        .map(|p| serde_json::from_str(&p).map_err(|e| HubError::Store(e.to_string())))
        .transpose()
}

/// The gate `hub claim` calls for every `row:` resource. Only a row with the marker is judged;
/// a marker whose spec is missing, empty or changed since its approval refuses the claim. The
/// caller names the queue root (the run's vault, the current tree or an explicit path).
pub fn enforce_at(conn: &Connection, row: &str, root: Option<&Path>) -> HubResult<()> {
    let Some(found) = discover(row, root)? else {
        return Ok(());
    };
    let (current, _) = sha256(&found.spec_path)?;
    let approved = latest(conn, APPROVED, row)?;
    let approved_sha = approved
        .as_ref()
        .and_then(|p| p["sha256"].as_str())
        .unwrap_or_default();
    if approved_sha == current {
        return Ok(());
    }
    let next = format!(
        "review {} and run `stenio hub spec approve --row {}`",
        found.recorded, found.row
    );
    let message = if approved_sha.is_empty() {
        format!(
            "{} is marked {MARKER}; its spec has no approval yet",
            found.row
        )
    } else {
        format!(
            "the spec of {} changed since its approval (approved {}, now {})",
            found.row,
            &approved_sha[..12.min(approved_sha.len())],
            &current[..12.min(current.len())]
        )
    };
    Err(HubError::refused("spec_unapproved", message, next)
        .with("resource", format!("row:{}", found.row))
        .with("spec", found.recorded.clone())
        .with("current_sha256", current)
        .with("approved_sha256", approved_sha))
}

/// The newest draft, the newest approval and every review receipt of one row.
fn events_of(store: &mut Store, id: &str) -> HubResult<(Option<Value>, Option<Value>, Value)> {
    store.read(|conn| {
        Ok((
            latest(conn, DRAFTED, id)?,
            latest(conn, APPROVED, id)?,
            reviews(conn, id)?,
        ))
    })
}

/// The ledger half of a row's spec state, for a client that cannot see the files.
pub fn history(store: &mut Store, row: &str) -> HubResult<Value> {
    let id = resource::row_id(row)?;
    let (drafted, approved, reviews) = events_of(store, &id)?;
    Ok(json!({
        "ok": true,
        "row": id,
        "draft": drafted,
        "approved": approved,
        "reviews": reviews,
    }))
}

/// The read-only state of one row: whether it opted in, what the file hashes to now, the newest
/// draft and approval, and the newest receipt of each review stage.
pub fn state(store: &mut Store, row: &str, root: Option<&Path>) -> HubResult<Value> {
    let id = resource::row_id(row)?;
    let found = discover(&id, root)?;
    let (drafted, approved, reviews) = events_of(store, &id)?;
    let mut out = json!({
        "ok": true,
        "row": id,
        "required": found.is_some(),
        "draft": drafted,
        "approved": approved,
        "reviews": reviews,
    });
    if let Some(found) = found {
        out["spec"] = json!(found.recorded);
        out["spec_path"] = json!(found.spec_path.display().to_string());
        match sha256(&found.spec_path) {
            Ok((current, _)) => {
                let approved_current = approved
                    .as_ref()
                    .and_then(|p| p["sha256"].as_str())
                    .is_some_and(|sha| sha == current);
                out["current_sha256"] = json!(current);
                out["approved_current"] = json!(approved_current);
            }
            Err(HubError::Refused(r)) => {
                out["current_error"] = json!(r.message);
                out["approved_current"] = json!(false);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

/// The newest receipt of each stage of a row, newest first.
fn reviews(conn: &Connection, row: &str) -> HubResult<Value> {
    let mut stmt = conn.prepare(
        "SELECT at, payload FROM events WHERE type = 'receipt' AND resource = ?1 ORDER BY seq",
    )?;
    let found = stmt.query_map([format!("row:{row}")], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
    })?;
    let mut stages = std::collections::BTreeMap::new();
    for event in found {
        let (at, payload) = event?;
        let body: Value = serde_json::from_str(&payload).unwrap_or(Value::Null);
        let Some(stage) = body["stage"].as_str() else {
            continue;
        };
        stages.insert(
            stage.to_string(),
            json!({
                "stage": stage,
                "verdict": body["verdict"],
                "at": at,
                "spec_sha256": body["spec_sha256"],
            }),
        );
    }
    Ok(json!(stages.into_values().collect::<Vec<_>>()))
}

#[cfg(test)]
mod tests {
    use super::marker;

    #[test]
    fn a_bare_marker_uses_the_default_path() {
        assert_eq!(
            marker("| **GB-007** | big `requires_spec` |").as_deref(),
            Some("")
        );
    }

    #[test]
    fn a_marker_names_a_path_relative_to_the_queue() {
        assert_eq!(
            marker("| GB-007 | risky requires_spec=specs/GB-007.md |").as_deref(),
            Some("specs/GB-007.md")
        );
        assert_eq!(
            marker("| GB-007 | risky requires_spec: `specs/x.md` |").as_deref(),
            Some("specs/x.md")
        );
    }

    #[test]
    fn a_row_without_the_token_is_not_gated() {
        assert_eq!(marker("| GB-001 | routine work |"), None);
    }
}
