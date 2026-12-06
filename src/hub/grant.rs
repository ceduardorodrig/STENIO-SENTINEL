//! Signed owner grants (GB-406): an agent asks for one owner act, the owner signs the exact
//! bytes on a device agents do not hold, and the engine verifies the signature before it acts.
//!
//! A grant names one act and its parameters (scope), expires, is used once, and every change of
//! state is a chained event that `hub audit` verifies again. Off until the signer file names a
//! signer (`signers`). With `enforce = true` in that file the older owner paths (a terminal, the
//! owner client role) no longer suffice, and a file that later goes missing or unusable does not
//! bring them back.

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::io::Read;

use super::signers::{Loaded, Proof, Signers, When};
use super::store::{NewEvent, Store, append, meta, set_meta};
use super::{HubError, HubResult, iso, ledger, notify, now_ms, quota, resource};

/// How long the owner has to sign a request.
const APPROVE_MS: i64 = 30 * 60 * 1000;
const PENDING_PER_WORKER: i64 = 3;
const PENDING_TOTAL: i64 = 10;
/// Requests of one worker that nobody approved in a day.
const UNAPPROVED_PER_DAY: i64 = 20;
const DAY_MS: i64 = 24 * 3600 * 1000;
pub const GATE_MAX_SECS: i64 = 3600;
/// Rules no grant lifts: the trust anchors of the gate and secrets.
pub const NEVER_GRANTABLE: [&str; 2] = ["GATE-TRUST", "GATE-SECRET"];
const REASON_CHARS: usize = 400;
const ANSWER_CHARS: usize = 2000;
/// The ledger sequence from which owner acts need a grant.
const LATCH: &str = "grants_required";

pub const QUOTA: &str = "quota.override";
pub const ANSWER: &str = "question.answer";
pub const DISMISS: &str = "question.dismiss";
pub const RESET: &str = "row.reset_attempts";
pub const GATE: &str = "gate.override";
pub const GATE_SESSION: &str = "gate.session";
pub const RELEASE: &str = "release.without_lease";
pub const MERGE: &str = "merge.approve";
pub const ADOPT: &str = "backlog.adopt";
pub const CLOSE_UNVERIFIED: &str = "backlog.close_unverified";
pub const RESUME: &str = "dispatch.resume";
const MERGE_PULLS: usize = 20;

const TABLE: &str = "CREATE TABLE IF NOT EXISTS grants(
  id TEXT PRIMARY KEY, act TEXT NOT NULL, same TEXT NOT NULL, worker TEXT NOT NULL,
  doc TEXT NOT NULL, state TEXT NOT NULL, created INTEGER NOT NULL,
  approve_before INTEGER NOT NULL, proof TEXT, signer TEXT, decided INTEGER)";

/// The signed document. The stored bytes are the signed bytes: they are never written again.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Doc {
    pub v: u8,
    pub id: String,
    pub ledger: String,
    pub act: String,
    pub params: Map<String, Value>,
    pub reason: String,
    pub requested_by: String,
    pub client: String,
    pub created: String,
    pub approve_before: String,
    /// 1: one use. 0: until the effect ends (a gate override).
    pub uses: u8,
}

impl Doc {
    pub fn parse(bytes: &str) -> Result<Self, String> {
        let doc: Doc = serde_json::from_str(bytes).map_err(|e| e.to_string())?;
        if doc.v != 1 {
            return Err(format!("grant version {} is not known", doc.v));
        }
        Ok(doc)
    }

    pub fn text(&self, key: &str) -> &str {
        self.params
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
    }

    /// A signed instant of the document or of its parameters, in milliseconds.
    pub fn instant(text: &str) -> Result<i64, String> {
        chrono::DateTime::parse_from_rfc3339(text)
            .map(|t| t.timestamp_millis())
            .map_err(|e| format!("'{text}' is not an instant: {e}"))
    }

    /// When the effect ends, for the acts that have one, held to the maximum from `created`.
    pub fn until(&self, max_secs: i64) -> Result<i64, String> {
        let until = Doc::instant(self.text("until"))?;
        let created = Doc::instant(&self.created)?;
        if until - created > max_secs.saturating_mul(1000) {
            return Err(format!("the effect lasts more than {max_secs} seconds"));
        }
        Ok(until)
    }

    /// The pinned pull requests of a merge approval.
    pub fn pulls(&self) -> Vec<&str> {
        self.params
            .get("pulls")
            .and_then(Value::as_array)
            .map(|l| l.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default()
    }

    /// The act in plain words. Everything shown comes from the signed bytes.
    pub fn summary(&self) -> String {
        match self.act.as_str() {
            QUOTA => format!(
                "Lift the quota gate of account {} until {}",
                self.text("account"),
                self.text("until")
            ),
            ANSWER => format!(
                "Answer question {} with: {}",
                self.params.get("question").unwrap_or(&Value::Null),
                self.text("answer")
            ),
            DISMISS => format!(
                "Dismiss question {}: {}",
                self.params.get("question").unwrap_or(&Value::Null),
                self.reason
            ),
            RESET => format!(
                "Give row {} a new attempt budget ({} used)",
                self.text("row"),
                self.params.get("attempts").unwrap_or(&Value::Null)
            ),
            GATE => format!(
                "Lift gate rule {} on host {} until {}, only for actions that contain: {}",
                self.text("rule"),
                self.text("host"),
                self.text("until"),
                self.text("match")
            ),
            GATE_SESSION => format!(
                "Lift gate rule {} in session {} on host {} until {}, only for actions that \
                 contain: {}",
                self.text("rule"),
                self.text("session"),
                self.text("host"),
                self.text("until"),
                self.text("match")
            ),
            ADOPT => format!(
                "Accept the changed {} queue file at {} on host {}",
                if self.text("queue").is_empty() {
                    "every"
                } else {
                    self.text("queue")
                },
                self.text("path"),
                self.text("host")
            ),
            CLOSE_UNVERIFIED => format!(
                "Close row {} as resolved without a replay receipt",
                self.text("row")
            ),
            RESUME => format!(
                "Turn the dispatcher's stop switch off on host {}",
                self.text("host")
            ),
            RELEASE => format!(
                "Release {} tag {} (commit {}) without the release claim",
                self.text("release"),
                self.text("tag"),
                self.text("commit")
            ),
            MERGE => format!(
                "Approve for merging, until {}, exactly these heads: {}",
                self.text("until"),
                self.pulls().join(", ")
            ),
            other => format!("Unknown act {other}"),
        }
    }
}

pub fn digest(text: &str) -> String {
    Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn random_id() -> HubResult<String> {
    let mut raw = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut raw))
        .map_err(|e| HubError::Store(format!("cannot read random bytes: {e}")))?;
    Ok(raw.iter().map(|b| format!("{b:02x}")).collect())
}

/// The signer file when grants are on: it is usable and names an active signer.
pub fn armed(store: &Store) -> HubResult<Box<Signers>> {
    let why = match store.trust.load() {
        Loaded::Found(signers) if signers.any_active(now_ms()) => return Ok(signers),
        Loaded::Found(_) => "the signer file names no active signer".to_string(),
        Loaded::Absent => "there is no signer file".to_string(),
        Loaded::Bad(why) => why,
    };
    Err(HubError::refused(
        "grants_off",
        format!("signed owner grants are off: {why}"),
        "the owner enrolls a signer: stenio hub grant guide",
    ))
}

/// Whether owner acts need a grant. The signer file decides; once it did, only a usable file that
/// says `enforce = false` undoes it.
pub fn required(store: &mut Store) -> HubResult<bool> {
    let loaded = store.trust.load();
    store.write(|tx| {
        let latched = meta(tx, LATCH)?.is_some();
        Ok(match &loaded {
            Loaded::Found(s) if s.enforce && s.any_active(now_ms()) => {
                if !latched {
                    let head = meta(tx, "head_seq")?.unwrap_or_else(|| "0".to_string());
                    set_meta(tx, LATCH, &head)?;
                }
                true
            }
            Loaded::Found(s) if !s.enforce => {
                if latched {
                    tx.execute("DELETE FROM meta WHERE key = ?1", [LATCH])?;
                }
                false
            }
            Loaded::Bad(why) => {
                eprintln!("stenio hub: unusable signer file, nothing in it is believed: {why}");
                latched
            }
            _ => latched,
        })
    })
}

/// The check in front of every owner act that carries no grant.
pub fn unsigned_allowed(store: &mut Store, act: &str) -> HubResult<()> {
    if !required(store)? {
        return Ok(());
    }
    Err(HubError::refused(
        "owner_grant_required",
        format!("{act} needs a grant the owner signed; a terminal or a client role is no proof"),
        format!("stenio hub grant request --act {act} ... then wait for the owner"),
    ))
}

/// Tells the owner that an act ran without a signature (GB-411). Silent without `[notify]`.
pub fn notice_unsigned(store: &Store, what: &str) {
    if let Loaded::Found(signers) = store.trust.load()
        && let Some(target) = &signers.notify
    {
        notify::send(
            target,
            "Stenio: unsigned owner act",
            &format!("{what}. Nobody signed it. If it was not you, check `stenio hub audit`."),
            None,
        );
    }
}

pub(super) fn table_exists(conn: &Connection) -> HubResult<bool> {
    Ok(conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'grants'",
            [],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

/// SHA-256 of the question as asked, so a signature cannot be moved to another wording.
pub fn question_digest(conn: &Connection, id: i64) -> HubResult<(String, String, String)> {
    let found: Option<(String, String, String)> = conn
        .query_row(
            "SELECT text, options, state FROM questions WHERE id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((text, options, state)) = found else {
        return Err(HubError::refused(
            "unknown_question",
            format!("question {id} does not exist"),
            "stenio hub questions",
        ));
    };
    let sha = digest(&json!([text, options]).to_string());
    Ok((sha, text, state))
}

fn given<'a>(args: &'a Map<String, Value>, key: &str) -> HubResult<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| HubError::Usage(format!("missing argument '{key}'")))
}

fn limited<'a>(args: &'a Map<String, Value>, key: &str, max: usize) -> HubResult<&'a str> {
    let value = given(args, key)?;
    if value.chars().count() > max {
        return Err(HubError::Usage(format!(
            "'{key}' is longer than {max} characters"
        )));
    }
    Ok(value)
}

/// An optional queue prefix: empty (every queue), or letters and digits.
fn finite(args: &Map<String, Value>, key: &str, max: usize) -> HubResult<String> {
    let value = args
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_ascii_uppercase();
    if value.len() > max || !value.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(HubError::Usage(format!(
            "'{key}' must be letters and digits, at most {max}"
        )));
    }
    Ok(value)
}

fn lasting(args: &Map<String, Value>, max: i64) -> HubResult<i64> {
    args.get("for_secs")
        .and_then(Value::as_i64)
        .filter(|s| (1..=max).contains(s))
        .ok_or_else(|| {
            HubError::Usage(format!(
                "--for must be between 1 and {max} seconds; revoking needs no grant"
            ))
        })
}

/// The scope of a request: the parameters without the instant, and how long the effect lasts.
fn scope(
    conn: &Connection,
    act: &str,
    args: &Map<String, Value>,
) -> HubResult<(Map<String, Value>, Option<i64>)> {
    let mut p = Map::new();
    let mut secs = None;
    match act {
        QUOTA => {
            p.insert("account".into(), json!(limited(args, "account", 80)?));
            secs = Some(lasting(args, quota::OVERRIDE_MAX_SECS as i64)?);
        }
        ANSWER => {
            let id = args
                .get("question")
                .and_then(Value::as_i64)
                .ok_or_else(|| HubError::Usage("missing argument 'question'".to_string()))?;
            let (sha, _, state) = question_digest(conn, id)?;
            if state != "waiting" {
                return Err(HubError::refused(
                    "answered",
                    format!("question {id} is already {state}"),
                    "stenio hub questions",
                ));
            }
            p.insert("question".into(), json!(id));
            p.insert("question_sha256".into(), json!(sha));
            p.insert(
                "answer".into(),
                json!(limited(args, "answer", ANSWER_CHARS)?),
            );
        }
        DISMISS => {
            let id = args
                .get("question")
                .and_then(Value::as_i64)
                .ok_or_else(|| HubError::Usage("missing argument 'question'".to_string()))?;
            let (sha, _, state) = question_digest(conn, id)?;
            if !["waiting", "defaulted", "retired"].contains(&state.as_str()) {
                return Err(HubError::refused(
                    "answered",
                    format!("question {id} is already {state}"),
                    "stenio hub questions",
                ));
            }
            p.insert("question".into(), json!(id));
            p.insert("question_sha256".into(), json!(sha));
        }
        RESET => {
            let row = resource::row_id(given(args, "row")?)?;
            p.insert("attempts".into(), json!(ledger::row_attempts(conn, &row)?));
            p.insert("row".into(), json!(row));
        }
        ADOPT => {
            p.insert("queue".into(), json!(finite(args, "queue", 8)?));
            p.insert("path".into(), json!(limited(args, "path", 400)?));
            p.insert("host".into(), json!(limited(args, "host", 80)?));
        }
        CLOSE_UNVERIFIED => {
            p.insert("row".into(), json!(resource::row_id(given(args, "row")?)?));
        }
        RESUME => {
            p.insert("host".into(), json!(limited(args, "host", 80)?));
        }
        GATE | GATE_SESSION => {
            let rule = limited(args, "rule", 40)?;
            if !crate::gate::is_rule(rule) {
                return Err(HubError::Usage(format!(
                    "{rule} is not a rule; see stenio gate policy"
                )));
            }
            if NEVER_GRANTABLE.contains(&rule) {
                return Err(HubError::refused(
                    "never_grantable",
                    format!("no grant lifts {rule}"),
                    "the owner does it on their own screen",
                ));
            }
            let matching = limited(args, "match", 300)?;
            if matching.chars().count() < 4 {
                return Err(HubError::Usage(
                    "--match needs at least 4 characters".to_string(),
                ));
            }
            p.insert("rule".into(), json!(rule));
            p.insert("match".into(), json!(matching));
            p.insert("host".into(), json!(limited(args, "host", 80)?));
            if act == GATE_SESSION {
                p.insert("session".into(), json!(limited(args, "session", 160)?));
            }
            secs = Some(lasting(args, GATE_MAX_SECS)?);
        }
        MERGE => {
            let listed: Vec<&str> = args
                .get("pulls")
                .and_then(Value::as_array)
                .map(|l| l.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            if listed.is_empty() || listed.len() > MERGE_PULLS {
                return Err(HubError::Usage(format!(
                    "{MERGE} needs 1 to {MERGE_PULLS} --pr owner/name#number@<head>"
                )));
            }
            let mut pins = Vec::new();
            for entry in listed {
                let item = super::owner::pin(entry)?;
                if item.head.is_none() {
                    return Err(HubError::Usage(format!(
                        "{entry}: pin the full head commit with @"
                    )));
                }
                pins.push(item.to_string());
            }
            p.insert("pulls".into(), json!(pins));
            secs = Some(lasting(args, super::owner::APPROVAL_MAX_SECS as i64)?);
        }
        RELEASE => {
            for key in ["release", "tag", "commit"] {
                p.insert(key.into(), json!(limited(args, key, 120)?));
            }
        }
        other => {
            return Err(HubError::Usage(format!(
                "unknown act '{other}': {QUOTA}, {ANSWER}, {DISMISS}, {RESET}, {ADOPT}, \
                 {CLOSE_UNVERIFIED}, {GATE}, {GATE_SESSION}, {RELEASE}, {MERGE} or {RESUME}"
            )));
        }
    }
    Ok((p, secs))
}

fn expire(conn: &Connection, now: i64) -> HubResult<()> {
    conn.execute(
        "UPDATE grants SET state = 'expired' WHERE state = 'pending' AND approve_before <= ?1",
        [now],
    )?;
    Ok(())
}

fn url(signers: &Signers, id: &str) -> Option<String> {
    signers
        .webauthn
        .as_ref()
        .map(|w| format!("{}/approve/{id}", w.origin.trim_end_matches('/')))
}

pub fn request_at(store: &mut Store, args: &Map<String, Value>, now: i64) -> HubResult<Value> {
    let signers = armed(store)?;
    required(store)?;
    let worker = given(args, "worker")?.to_string();
    let act = given(args, "act")?.to_string();
    let reason = limited(args, "reason", REASON_CHARS)?.to_string();
    let client = args
        .get("client")
        .and_then(Value::as_str)
        .unwrap_or("local")
        .to_string();
    let (id, merged, doc) = store.write(|tx| {
        ledger::worker(tx, &worker)?;
        tx.execute_batch(TABLE)?;
        expire(tx, now)?;
        let (mut p, secs) = scope(tx, &act, args)?;
        let same = digest(&json!([act, p, secs]).to_string());
        let found: Option<(String, String)> = tx
            .query_row(
                "SELECT id, doc FROM grants WHERE same = ?1 AND state = 'pending'",
                [&same],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((id, doc)) = found {
            return Ok((id, true, doc));
        }
        let count = |sql: &str, p: &[&dyn rusqlite::ToSql]| -> HubResult<i64> {
            Ok(tx.query_row(sql, p, |r| r.get(0))?)
        };
        let mine = count(
            "SELECT COUNT(*) FROM grants WHERE state = 'pending' AND worker = ?1",
            &[&worker],
        )?;
        let all = count("SELECT COUNT(*) FROM grants WHERE state = 'pending'", &[])?;
        let unapproved = count(
            "SELECT COUNT(*) FROM grants WHERE state IN ('expired', 'rejected') \
             AND worker = ?1 AND created > ?2",
            &[&worker, &(now - DAY_MS)],
        )?;
        if mine >= PENDING_PER_WORKER || all >= PENDING_TOTAL || unapproved >= UNAPPROVED_PER_DAY {
            return Err(HubError::refused(
                "grant_limit",
                format!(
                    "pending: {mine} of {PENDING_PER_WORKER} for this worker, {all} of \
                     {PENDING_TOTAL} in total; unapproved today: {unapproved} of \
                     {UNAPPROVED_PER_DAY}"
                ),
                "wait for the owner or reject a request you no longer need",
            ));
        }
        let ledger_id = match meta(tx, "ledger_id")? {
            Some(id) => id,
            None => {
                let id = random_id()?;
                set_meta(tx, "ledger_id", &id)?;
                id
            }
        };
        if let Some(secs) = secs {
            p.insert("until".into(), json!(iso(now + secs * 1000)));
        }
        let uses = u8::from(act != GATE && act != GATE_SESSION);
        let doc = Doc {
            v: 1,
            id: random_id()?,
            ledger: ledger_id,
            act: act.clone(),
            params: p,
            reason: reason.clone(),
            requested_by: worker.clone(),
            client: client.clone(),
            created: iso(now),
            approve_before: iso(now + APPROVE_MS),
            uses,
        };
        let bytes = serde_json::to_string(&doc)
            .map_err(|e| HubError::Store(format!("cannot write a grant: {e}")))?;
        tx.execute(
            "INSERT INTO grants(id, act, same, worker, doc, state, created, approve_before) \
             VALUES(?1, ?2, ?3, ?4, ?5, 'pending', ?6, ?7)",
            params![doc.id, act, same, worker, bytes, now, now + APPROVE_MS],
        )?;
        append(
            tx,
            NewEvent {
                worker: &worker,
                run: None,
                kind: "grant_requested",
                resource: &act,
                payload: json!({"grant": doc.id, "doc_sha256": digest(&bytes),
                    "summary": doc.summary(), "reason": reason}),
            },
        )?;
        Ok((doc.id.clone(), false, bytes))
    })?;
    let parsed = Doc::parse(&doc).map_err(HubError::Store)?;
    let page = url(&signers, &id);
    if !merged && let Some(target) = &signers.notify {
        notify::send(
            target,
            "Stenio: approval requested",
            &format!(
                "{}. Asked by {}. Expires {}. Grant {id}",
                parsed.summary(),
                parsed.requested_by,
                parsed.approve_before
            ),
            page.as_deref(),
        );
    }
    Ok(
        json!({"ok": true, "grant": id, "merged": merged, "state": "pending",
        "summary": parsed.summary(), "approve_before": parsed.approve_before, "url": page,
        "next": "tell the owner, then hand the row back needs-owner or check stenio hub grant status"}),
    )
}

/// A stored grant.
pub struct Row {
    pub doc: String,
    pub state: String,
    pub proof: Option<String>,
}

pub fn row(conn: &Connection, id: &str) -> HubResult<Row> {
    let found = if table_exists(conn)? {
        conn.query_row(
            "SELECT doc, state, proof FROM grants WHERE id = ?1",
            [id],
            |r| {
                Ok(Row {
                    doc: r.get(0)?,
                    state: r.get(1)?,
                    proof: r.get(2)?,
                })
            },
        )
        .optional()?
    } else {
        None
    };
    found.ok_or_else(|| {
        HubError::refused(
            "unknown_grant",
            format!("grant {id} does not exist"),
            "stenio hub grant status",
        )
    })
}

/// The document of a stored grant, held to its id and to this ledger.
fn own_doc(conn: &Connection, id: &str, stored: &Row) -> HubResult<Doc> {
    let doc = Doc::parse(&stored.doc)
        .map_err(|e| HubError::refused("bad_grant", e, "request a new grant"))?;
    if doc.id != id || Some(&doc.ledger) != meta(conn, "ledger_id")?.as_ref() {
        return Err(HubError::refused(
            "scope",
            "the signed document belongs to another grant or ledger",
            "request a new grant",
        ));
    }
    Ok(doc)
}

fn unusable(id: &str, state: &str) -> HubError {
    HubError::refused(
        "grant_used",
        format!("grant {id} is {state}; a grant is used once"),
        "request a new grant",
    )
}

fn expired(why: &str) -> HubError {
    HubError::refused("grant_expired", why.to_string(), "request a new grant")
}

fn scope_error(why: String) -> HubError {
    HubError::refused("scope", why, "request a new grant")
}

/// Performs a hub act, only with the parameters the owner signed.
fn apply(tx: &Transaction<'_>, doc: &Doc, now: i64) -> HubResult<()> {
    match doc.act.as_str() {
        QUOTA => {
            let until = doc
                .until(quota::OVERRIDE_MAX_SECS as i64)
                .map_err(scope_error)?;
            if until <= now {
                return Err(expired("the override would already be over"));
            }
            quota::override_tx(tx, doc.text("account"), until, &doc.reason, Some(&doc.id))
        }
        ANSWER => {
            let id = doc
                .params
                .get("question")
                .and_then(Value::as_i64)
                .ok_or_else(|| scope_error("no question".to_string()))?;
            let (sha, _, _) = question_digest(tx, id)?;
            if sha != doc.text("question_sha256") {
                return Err(scope_error(format!(
                    "question {id} is not the one that was signed"
                )));
            }
            ledger::answer_tx(tx, id, doc.text("answer"), "grant", Some(&doc.id))
        }
        DISMISS => {
            let id = doc
                .params
                .get("question")
                .and_then(Value::as_i64)
                .ok_or_else(|| scope_error("no question".to_string()))?;
            let (sha, _, _) = question_digest(tx, id)?;
            if sha != doc.text("question_sha256") {
                return Err(scope_error(format!(
                    "question {id} is not the one that was signed"
                )));
            }
            super::owner::end_question_tx(tx, id, None, &doc.reason, Some(&doc.id)).map(|_| ())
        }
        RESET => {
            let row = resource::row_id(doc.text("row"))?;
            let used = ledger::row_attempts(tx, &row)?;
            let signed = doc.params.get("attempts").and_then(Value::as_u64);
            if signed != Some(u64::from(used)) {
                return Err(scope_error(format!(
                    "{row} has {used} attempts now, which is not what was signed"
                )));
            }
            ledger::reset_tx(tx, &row, &doc.reason, Some(&doc.id)).map(|_| ())
        }
        MERGE => {
            let until = doc
                .until(super::owner::APPROVAL_MAX_SECS as i64)
                .map_err(scope_error)?;
            if until <= now {
                return Err(expired("the approval would already be over"));
            }
            let pins = doc
                .pulls()
                .into_iter()
                .map(super::owner::pin)
                .collect::<HubResult<Vec<_>>>()?;
            super::owner::record_approvals(tx, &pins, until, "grant", Some(&doc.id)).map(|_| ())
        }
        other => Err(scope_error(format!("{other} is not a ledger act"))),
    }
}

fn record_refusal(store: &mut Store, id: &str, why: &str) -> HubResult<()> {
    store.write(|tx| {
        append(
            tx,
            NewEvent {
                worker: "",
                run: None,
                kind: "grant_refused",
                resource: id,
                payload: json!({"grant": id, "why": why}),
            },
        )?;
        Ok(())
    })
}

fn notice_used(signers: &Signers, what: &str, by: &str) {
    if let Some(target) = &signers.notify {
        notify::send(
            target,
            "Stenio: grant used",
            &format!("{what}. Signed by {by}. Unexpected? Revoke the signer and check the audit."),
            None,
        );
    }
}

/// Verifies the signature and, for a ledger act, performs it in the same transaction that uses
/// the grant up. A gate or release grant becomes `approved` for `consume`.
pub fn submit_at(store: &mut Store, id: &str, proof: &Proof, now: i64) -> HubResult<Value> {
    let signers = armed(store)?;
    required(store)?;
    ledger::sweep_now(store)?;
    let (stored, doc) = store.read(|c| {
        let stored = row(c, id)?;
        let doc = own_doc(c, id, &stored)?;
        Ok((stored, doc))
    })?;
    if Doc::instant(&doc.approve_before).map_err(scope_error)? <= now {
        return Err(expired("the time to approve it is over"));
    }
    let signer = match signers.verify(stored.doc.as_bytes(), proof, When::Now(now)) {
        Ok(signer) => signer,
        Err(why) => {
            record_refusal(store, id, &why)?;
            return Err(HubError::refused(
                "bad_signature",
                why,
                "sign these exact bytes with an enrolled signer",
            ));
        }
    };
    let fingerprint = signer.fingerprint().map_err(HubError::Store)?;
    let proof_text = serde_json::to_string(proof)
        .map_err(|e| HubError::Store(format!("cannot store a signature: {e}")))?;
    let now_applies = [QUOTA, ANSWER, DISMISS, RESET, MERGE].contains(&doc.act.as_str());
    let (state, kind) = if now_applies {
        ("consumed", "grant_consumed")
    } else {
        ("approved", "grant_approved")
    };
    store.write(|tx| {
        // The one statement that makes a second use impossible.
        let taken = tx.execute(
            "UPDATE grants SET state = ?1, proof = ?2, signer = ?3, decided = ?4 \
             WHERE id = ?5 AND state = 'pending'",
            params![state, proof_text, fingerprint, now, id],
        )?;
        if taken != 1 {
            return Err(unusable(id, &row(tx, id)?.state));
        }
        append(
            tx,
            NewEvent {
                worker: "owner",
                run: None,
                kind,
                resource: &doc.act,
                payload: json!({"grant": id, "doc_sha256": digest(&stored.doc),
                    "signer": signer.name, "fingerprint": fingerprint,
                    "proof_sha256": digest(&proof_text)}),
            },
        )?;
        if now_applies {
            apply(tx, &doc, now)?;
        }
        Ok(())
    })?;
    notice_used(&signers, &doc.summary(), &signer.name);
    Ok(
        json!({"ok": true, "grant": id, "state": state, "signer": signer.name,
        "fingerprint": fingerprint, "summary": doc.summary()}),
    )
}

fn reject(store: &mut Store, id: &str) -> HubResult<Value> {
    store.write(|tx| {
        let stored = row(tx, id)?;
        let changed = tx.execute(
            "UPDATE grants SET state = 'rejected', decided = ?1 \
             WHERE id = ?2 AND state IN ('pending', 'approved')",
            params![now_ms(), id],
        )?;
        if changed != 1 {
            return Err(unusable(id, &stored.state));
        }
        append(
            tx,
            NewEvent {
                worker: "",
                run: None,
                kind: "grant_rejected",
                resource: id,
                payload: json!({"grant": id}),
            },
        )?;
        Ok(json!({"ok": true, "grant": id, "state": "rejected"}))
    })
}

/// The signed document and signature of an approved gate or release grant, for the host that
/// verifies it again before it uses it.
fn bundle(store: &mut Store, id: &str) -> HubResult<Value> {
    store.read(|c| {
        let stored = row(c, id)?;
        if stored.state != "approved" {
            return Err(unusable(id, &stored.state));
        }
        let proof: Value = stored
            .proof
            .as_deref()
            .and_then(|p| serde_json::from_str(p).ok())
            .ok_or_else(|| HubError::Store(format!("grant {id} holds no signature")))?;
        Ok(json!({"ok": true, "doc": stored.doc, "proof": proof}))
    })
}

/// Approved gate grants for one host and, when given, one harness session: the gate installs
/// them on its own before it refuses a matching rule. Only a grant whose signed document names
/// this host (and this session, for `gate.session`) is returned.
fn gate_pending(store: &mut Store, args: &Map<String, Value>) -> HubResult<Value> {
    let host = given(args, "host")?;
    let session = args.get("session").and_then(Value::as_str);
    let now = now_ms();
    let items = store.write(|tx| {
        if !table_exists(tx)? {
            return Ok(Vec::new());
        }
        expire(tx, now)?;
        let mut stmt = tx.prepare(
            "SELECT id, doc, proof FROM grants \
             WHERE state = 'approved' AND act IN (?1, ?2) ORDER BY created",
        )?;
        let found = stmt.query_map([GATE, GATE_SESSION], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, Option<String>>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for item in found {
            let (id, doc, proof) = item?;
            let (Some(doc), Some(proof)) = (doc, proof) else {
                continue;
            };
            let Ok(parsed) = Doc::parse(&doc) else {
                continue;
            };
            if parsed.text("host") != host
                || NEVER_GRANTABLE.contains(&parsed.text("rule"))
                || parsed.text("match").chars().count() < 4
            {
                continue;
            }
            if parsed.act == GATE_SESSION && session.is_none_or(|s| parsed.text("session") != s) {
                continue;
            }
            match parsed.until(GATE_MAX_SECS) {
                Ok(until) if until > now => {}
                _ => continue,
            }
            let proof: Value = match serde_json::from_str(&proof) {
                Ok(proof) => proof,
                Err(_) => continue,
            };
            out.push(json!({"id": id, "doc": doc, "proof": proof}));
        }
        Ok(out)
    })?;
    Ok(json!({"ok": true, "items": items}))
}

/// An approval does not wait forever: a gate override ends with its effect, a release grant a
/// day after it was asked for.
fn check_unused(doc: &Doc, now: i64) -> HubResult<()> {
    let end = match doc.act.as_str() {
        GATE | GATE_SESSION => doc.until(GATE_MAX_SECS),
        _ => Doc::instant(&doc.created).map(|at| at + DAY_MS),
    }
    .map_err(scope_error)?;
    if end <= now {
        return Err(expired("the approval is no longer valid"));
    }
    Ok(())
}

/// Uses a release grant for exactly this release, tag and commit: verified on this host with its
/// own signer file, then used up in the ledger.
pub fn use_release(
    trust: &super::signers::Trust,
    send: impl Fn(&str, Value) -> HubResult<Value>,
    id: &str,
    name: &str,
    tag: &str,
    commit: &str,
) -> HubResult<String> {
    let out = send("grant_bundle", json!({"id": id}))?;
    let bytes = out["doc"].as_str().unwrap_or_default();
    let proof: Proof = serde_json::from_value(out["proof"].clone())
        .map_err(|e| HubError::Store(format!("grant {id} holds no signature: {e}")))?;
    let Loaded::Found(signers) = trust.load() else {
        return Err(HubError::refused(
            "grants_off",
            "this host has no usable owner signer file",
            "the owner adds it: stenio hub grant guide",
        ));
    };
    let signer = signers
        .verify(bytes.as_bytes(), &proof, When::Now(now_ms()))
        .map_err(|why| HubError::refused("bad_signature", why, "request a new grant"))?;
    let doc = Doc::parse(bytes).map_err(scope_error)?;
    if doc.id != id
        || doc.act != RELEASE
        || doc.text("release") != name
        || doc.text("tag") != tag
        || doc.text("commit") != commit
    {
        return Err(scope_error(format!(
            "grant {id} was signed for: {}",
            doc.summary()
        )));
    }
    check_unused(&doc, now_ms())?;
    send("grant_consume", json!({"id": id}))?;
    Ok(signer.name.clone())
}

/// One grant operation on the declared server, else on the local ledger.
pub fn declared(op: &str, args: Value) -> HubResult<Value> {
    let Value::Object(args) = args else {
        return Err(HubError::Usage("arguments must be an object".to_string()));
    };
    match super::remote::declared()? {
        Some(server) => super::remote::operate(&server, op, args),
        None => operate(&mut Store::open(&super::config::db_path()?)?, op, &args),
    }
}

/// Uses an approved grant up, once.
fn consume(store: &mut Store, id: &str) -> HubResult<Value> {
    let out = bundle(store, id)?;
    let doc = Doc::parse(out["doc"].as_str().unwrap_or_default()).map_err(HubError::Store)?;
    check_unused(&doc, now_ms())?;
    store.write(|tx| {
        let taken = tx.execute(
            "UPDATE grants SET state = 'consumed', decided = ?1 \
             WHERE id = ?2 AND state = 'approved'",
            params![now_ms(), id],
        )?;
        if taken != 1 {
            return Err(unusable(id, &row(tx, id)?.state));
        }
        append(
            tx,
            NewEvent {
                worker: "",
                run: None,
                kind: "grant_used",
                resource: &doc.act,
                payload: json!({"grant": id}),
            },
        )?;
        Ok(())
    })?;
    if let Loaded::Found(signers) = store.trust.load() {
        notice_used(&signers, &doc.summary(), "the owner (approved before)");
    }
    Ok(out)
}

fn status(store: &mut Store, id: Option<&str>) -> HubResult<Value> {
    let required = required(store)?;
    let signers = armed(store).ok();
    let items = store.write(|tx| {
        if !table_exists(tx)? {
            return Ok(Vec::new());
        }
        expire(tx, now_ms())?;
        let mut stmt = tx.prepare(
            "SELECT id, doc, state, signer FROM grants WHERE ?1 IS NULL OR id = ?1 \
             ORDER BY state IN ('pending', 'approved') DESC, created DESC LIMIT 15",
        )?;
        let found = stmt.query_map([id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
            ))
        })?;
        let mut out = Vec::new();
        for item in found {
            let (id, doc, state, signer) = item?;
            let doc = Doc::parse(&doc).map_err(HubError::Store)?;
            let page = signers
                .as_deref()
                .filter(|_| state == "pending")
                .and_then(|s| url(s, &id));
            out.push(json!({"grant": id, "act": doc.act, "state": state,
                "summary": doc.summary(), "requested_by": doc.requested_by,
                "approve_before": doc.approve_before, "signer": signer, "url": page}));
        }
        Ok(out)
    })?;
    Ok(json!({"ok": true, "on": signers.is_some(), "required": required, "items": items}))
}

fn list_signers(store: &mut Store) -> HubResult<Value> {
    let required = required(store)?;
    let out = match store.trust.load() {
        Loaded::Absent => json!({"file": "absent", "signers": []}),
        Loaded::Bad(why) => json!({"file": "unusable", "why": why, "signers": []}),
        Loaded::Found(s) => {
            let now = now_ms();
            let list: Vec<Value> = s
                .signer
                .iter()
                .map(|k| {
                    json!({"name": k.name, "kind": k.kind, "active": k.active(now),
                        "fingerprint": k.fingerprint().unwrap_or_default()})
                })
                .collect();
            json!({"file": "ok", "enforce": s.enforce, "signers": list,
                "passkey_page": s.webauthn.is_some(), "notices": s.notify.is_some()})
        }
    };
    let mut out = out;
    out["ok"] = json!(true);
    out["required"] = json!(required);
    out["isolation"] = json!(
        "signed, verifier not isolated: whoever administers this host can replace the verifier"
    );
    Ok(out)
}

/// One grant operation, the same for the local CLI and the ledger server.
pub fn operate(store: &mut Store, op: &str, args: &Map<String, Value>) -> HubResult<Value> {
    match op {
        "grant_request" => request_at(store, args, now_ms()),
        "grant_status" => status(store, args.get("id").and_then(Value::as_str)),
        "grant_show" => {
            let id = given(args, "id")?;
            let stored = store.read(|c| row(c, id))?;
            Ok(
                json!({"ok": true, "grant": id, "state": stored.state, "doc": stored.doc,
                "namespace": super::signers::SSH_NAMESPACE}),
            )
        }
        "grant_submit" => {
            let id = given(args, "id")?;
            let proof: Proof = args
                .get("proof")
                .cloned()
                .and_then(|p| serde_json::from_value(p).ok())
                .ok_or_else(|| HubError::Usage("missing or malformed 'proof'".to_string()))?;
            submit_at(store, id, &proof, now_ms())
        }
        "grant_reject" => reject(store, given(args, "id")?),
        "grant_bundle" => bundle(store, given(args, "id")?),
        "grant_gate_sync" => gate_pending(store, args),
        "grant_consume" => consume(store, given(args, "id")?),
        "grant_signers" => list_signers(store),
        other => Err(HubError::Usage(format!("unknown operation '{other}'"))),
    }
}

/// What `hub audit` adds: every signature verifies again over the stored bytes, and after
/// enforcement no owner act exists without the grant that covers it.
pub fn audit(conn: &Connection, trust: &super::signers::Trust) -> HubResult<Vec<String>> {
    let mut problems = Vec::new();
    let latch = meta(conn, LATCH)?.and_then(|v| v.parse::<i64>().ok());
    let events = super::store::events(conn)?;
    if !table_exists(conn)? && latch.is_none() {
        return Ok(problems);
    }
    let signers = match trust.load() {
        Loaded::Found(s) => Some(s),
        _ => None,
    };
    let payload = |text: &str| serde_json::from_str::<Value>(text).unwrap_or(Value::Null);
    let mut signed = std::collections::BTreeMap::new();
    for e in events
        .iter()
        .filter(|e| e.kind == "grant_consumed" || e.kind == "grant_approved")
    {
        let said = payload(&e.payload);
        let id = said["grant"].as_str().unwrap_or_default().to_string();
        let stored = match row(conn, &id) {
            Ok(stored) => stored,
            Err(_) => {
                problems.push(format!("event {}: grant {id} has no record", e.seq));
                continue;
            }
        };
        let proof_text = stored.proof.clone().unwrap_or_default();
        if said["doc_sha256"] != json!(digest(&stored.doc))
            || said["proof_sha256"] != json!(digest(&proof_text))
        {
            problems.push(format!(
                "grant {id}: its record differs from what event {} signed",
                e.seq
            ));
            continue;
        }
        let verified = match (&signers, serde_json::from_str::<Proof>(&proof_text)) {
            (Some(s), Ok(proof)) => s
                .verify(stored.doc.as_bytes(), &proof, When::Past)
                .map(|_| ()),
            (None, _) => Err("no usable signer file to verify it with".to_string()),
            (_, Err(e)) => Err(e.to_string()),
        };
        match (verified, Doc::parse(&stored.doc)) {
            (Ok(()), Ok(doc)) => {
                signed.insert(id, doc);
            }
            (Err(why), _) | (_, Err(why)) => problems.push(format!("grant {id}: {why}")),
        }
    }
    if table_exists(conn)? {
        let mut stmt =
            conn.prepare("SELECT id FROM grants WHERE state IN ('approved', 'consumed')")?;
        for id in stmt.query_map([], |r| r.get::<_, String>(0))? {
            let id = id?;
            if !signed.contains_key(&id) && !problems.iter().any(|p| p.contains(&id)) {
                problems.push(format!("grant {id} is marked used and no event signed it"));
            }
        }
    }
    let mut spent = std::collections::BTreeSet::new();
    for e in &events {
        let act = match e.kind.as_str() {
            "quota_override" => QUOTA,
            "answer" => ANSWER,
            "attempts_reset" => RESET,
            _ => continue,
        };
        let said = payload(&e.payload);
        let revoke = act == QUOTA && said["until_ms"].as_i64().is_some_and(|u| u <= e.at);
        // A question whose deadline passed is given its declared default by the ledger itself
        // (`owner::apply_defaults`, via = "deadline"): nobody decided anything, so there is no
        // owner act to grant — the same reason `metrics` does not count it as an answer.
        let by_deadline = act == ANSWER && said["via"].as_str() == Some("deadline");
        let Some(id) = said["grant"].as_str() else {
            if latch.is_some_and(|seq| e.seq > seq) && !revoke && !by_deadline {
                problems.push(format!(
                    "event {}: {act} without a grant after grants became required",
                    e.seq
                ));
            }
            continue;
        };
        let covers = signed.get(id).is_some_and(|doc| {
            doc.act == act
                && match act {
                    QUOTA => {
                        doc.text("account") == e.resource
                            && Doc::instant(doc.text("until")).ok() == said["until_ms"].as_i64()
                    }
                    ANSWER => {
                        doc.params.get("question") == said.get("id")
                            && said["answer"] == json!(doc.text("answer"))
                    }
                    _ => e.resource == format!("row:{}", doc.text("row")),
                }
        });
        if !covers || !spent.insert(id.to_string()) {
            problems.push(format!(
                "event {}: grant {id} does not cover this {act}",
                e.seq
            ));
        }
    }
    Ok(problems)
}
