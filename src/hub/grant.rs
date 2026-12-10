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

use super::grant_patch::{self, PatchContext, PatchOutcome};
use super::signers::{Loaded, Proof, Signers, When};
use super::store::{NewEvent, Store, append, meta, set_meta};
use super::{HubError, HubResult, iso, ledger, notify, now_ms, quota, resource};

/// How long the owner has to sign a request.
const APPROVE_MS: i64 = 30 * 60 * 1000;
/// How far ahead of expiry a pending grant is re-announced once through `[notify]` (GB-735).
pub const REMIND_BEFORE_MS: i64 = 10 * 60 * 1000;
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
pub const PATCH_APPLY: &str = "patch.apply";
pub const BATCH: &str = "batch";
const MERGE_PULLS: usize = 20;
const BATCH_ITEMS_MAX: usize = 20;

const TABLE: &str = "CREATE TABLE IF NOT EXISTS grants(
  id TEXT PRIMARY KEY, act TEXT NOT NULL, same TEXT NOT NULL, worker TEXT NOT NULL,
  doc TEXT NOT NULL, state TEXT NOT NULL, created INTEGER NOT NULL,
  approve_before INTEGER NOT NULL, proof TEXT, signer TEXT, decided INTEGER, batch TEXT,
  reminded INTEGER);
CREATE TABLE IF NOT EXISTS grant_patches(
  id TEXT PRIMARY KEY, body BLOB NOT NULL)";

/// One item summary pinned inside a batch document's `params.items`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BatchEntry {
    pub id: String,
    pub act: String,
    pub doc_sha256: String,
    pub summary: String,
}

/// The signed document. The stored bytes are the signed bytes: they are never written again.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Doc {
    pub v: u8,
    pub id: String,
    pub ledger: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch: Option<String>,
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

    /// Trust anchor paths declared on a `patch.apply` document.
    pub fn anchors(&self) -> Vec<&str> {
        self.params
            .get("anchors")
            .and_then(Value::as_array)
            .map(|l| l.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default()
    }

    /// Items pinned inside a `batch` document.
    pub fn batch_items(&self) -> Vec<BatchEntry> {
        self.params
            .get("items")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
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
            MERGE => {
                let tree = self.text("tree");
                if tree.is_empty() {
                    format!(
                        "Approve for merging, until {}, exactly these heads: {}",
                        self.text("until"),
                        self.pulls().join(", ")
                    )
                } else {
                    format!(
                        "Approve for merging, until {}, {} pinned to patch tree {}",
                        self.text("until"),
                        self.pulls().join(", "),
                        tree
                    )
                }
            }
            PATCH_APPLY => {
                let anchors = self.anchors();
                let warn = if anchors.is_empty() {
                    String::new()
                } else {
                    format!(" [TRUST ANCHOR: {}]", anchors.join(", "))
                };
                format!(
                    "Apply patch {} onto {} at base {}{warn}",
                    self.text("patch_sha256"),
                    self.text("repo"),
                    self.text("base")
                )
            }
            BATCH => {
                let count = self.batch_items().len();
                format!(
                    "Approve batch of {count} act(s) (digest {})",
                    self.text("batch_sha256")
                )
            }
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

/// Canonical SHA-256 over the ordered active items of a batch.
pub fn batch_digest(items: &[BatchEntry]) -> String {
    let entries: Vec<[&str; 3]> = items
        .iter()
        .map(|item| {
            [
                item.id.as_str(),
                item.act.as_str(),
                item.doc_sha256.as_str(),
            ]
        })
        .collect();
    digest(&json!(entries).to_string())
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

fn has_column(conn: &Connection, column: &str) -> HubResult<bool> {
    if !table_exists(conn)? {
        return Ok(false);
    }
    let mut stmt = conn.prepare("PRAGMA table_info(grants)")?;
    let cols = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(cols.iter().any(|c| c == column))
}

pub(super) fn has_batch_column(conn: &Connection) -> HubResult<bool> {
    has_column(conn, "batch")
}

fn ensure_table(conn: &Connection) -> HubResult<()> {
    conn.execute_batch(TABLE)?;
    if !has_column(conn, "batch")? {
        conn.execute("ALTER TABLE grants ADD COLUMN batch TEXT", [])?;
    }
    if !has_column(conn, "reminded")? {
        conn.execute("ALTER TABLE grants ADD COLUMN reminded INTEGER", [])?;
    }
    Ok(())
}

/// Expiry instant (ms) and state of one grant, or `None` when absent or grants are unused.
pub(super) fn expiry_of(conn: &Connection, id: &str) -> HubResult<Option<(i64, String)>> {
    if !table_exists(conn)? {
        return Ok(None);
    }
    Ok(conn
        .query_row(
            "SELECT approve_before, state FROM grants WHERE id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?)
}

fn notify_grant(signers: &Signers, id: &str, parsed: &Doc, title: &str, prefix: &str) {
    if let Some(target) = &signers.notify {
        let page = url(signers, id);
        notify::send(
            target,
            title,
            &format!(
                "{prefix}{}. Asked by {}. Expires {}. Grant {id}",
                parsed.summary(),
                parsed.requested_by,
                parsed.approve_before
            ),
            page.as_deref(),
        );
    }
}

/// Re-announces every pending top-level grant within [`REMIND_BEFORE_MS`] of expiry, at most once
/// per grant, through the configured `[notify]` channel (GB-735).
pub fn remind_pending(store: &mut Store) -> HubResult<usize> {
    remind_pending_at(store, now_ms())
}

pub fn remind_pending_at(store: &mut Store, now: i64) -> HubResult<usize> {
    let Loaded::Found(signers) = store.trust.load() else {
        return Ok(0);
    };
    if signers.notify.is_none() {
        return Ok(0);
    }
    let due: Vec<(String, String)> = store.write(|tx| {
        if !table_exists(tx)? {
            return Ok(Vec::new());
        }
        ensure_table(tx)?;
        expire(tx, now)?;
        let cutoff = now.saturating_add(REMIND_BEFORE_MS);
        let mut stmt = tx.prepare(
            "SELECT id, doc FROM grants \
             WHERE state = 'pending' AND reminded IS NULL \
               AND approve_before > ?1 AND approve_before <= ?2 \
               AND (batch IS NULL OR act = 'batch') \
             ORDER BY approve_before ASC",
        )?;
        let rows = stmt
            .query_map(params![now, cutoff], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut claimed = Vec::new();
        for (id, doc) in rows {
            let changed = tx.execute(
                "UPDATE grants SET reminded = ?1 \
                 WHERE id = ?2 AND state = 'pending' AND reminded IS NULL",
                params![now, id],
            )?;
            if changed == 1 {
                claimed.push((id, doc));
            }
        }
        Ok(claimed)
    })?;
    let mut sent = 0;
    for (id, doc) in due {
        let Ok(parsed) = Doc::parse(&doc) else {
            continue;
        };
        let title = if parsed.act == BATCH {
            "Stenio: batch approval expiring soon"
        } else {
            "Stenio: approval expiring soon"
        };
        notify_grant(&signers, &id, &parsed, title, "Reminder: ");
        sent += 1;
    }
    Ok(sent)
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
            let mut tree = args
                .get("tree")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_ascii_lowercase);
            if let Some(ref t) = tree
                && !grant_patch::is_hex(t, 40)
            {
                return Err(HubError::Usage(format!(
                    "tree '{t}' must be a 40-character hex git tree hash"
                )));
            }
            let mut pins = Vec::new();
            for entry in listed {
                let (clean_entry, entry_tree) = match entry.split_once("@tree:") {
                    Some((base, t)) => (base, Some(t.trim().to_ascii_lowercase())),
                    None => (entry, None),
                };
                if let Some(ref t) = entry_tree {
                    if !grant_patch::is_hex(t, 40) {
                        return Err(HubError::Usage(format!(
                            "{entry}: tree hash must be 40 hex characters"
                        )));
                    }
                    if let Some(ref existing) = tree
                        && existing != t
                    {
                        return Err(HubError::Usage(format!(
                            "{entry}: conflicting tree hashes {existing} and {t}"
                        )));
                    }
                    tree = Some(t.clone());
                }
                let item = super::owner::pin(clean_entry)?;
                if item.head.is_none() && tree.is_none() {
                    return Err(HubError::Usage(format!(
                        "{entry}: pin the full head commit with @"
                    )));
                }
                pins.push(item.to_string());
            }
            p.insert("pulls".into(), json!(pins));
            if let Some(t) = tree {
                p.insert("tree".into(), json!(t));
            }
            secs = Some(lasting(args, super::owner::APPROVAL_MAX_SECS as i64)?);
        }
        PATCH_APPLY => {
            let repo = limited(args, "repo", 400)?;
            let base = limited(args, "base", 64)?.to_ascii_lowercase();
            if !grant_patch::is_hex(&base, 40) {
                return Err(HubError::Usage(format!(
                    "base '{base}' must be a 40-character hex commit hash"
                )));
            }
            let patch_path = args
                .get("patch_path")
                .or_else(|| args.get("patch_file"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|v| !v.is_empty());
            let inline_patch = args.get("patch").and_then(Value::as_str);
            let sample_bytes: Option<Vec<u8>> = if let Some(text) = inline_patch {
                Some(text.as_bytes().to_vec())
            } else if let Some(path) = patch_path {
                std::fs::read(path).ok()
            } else {
                None
            };
            let sha = match args
                .get("patch_sha256")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                Some(given_sha) => {
                    let lower = given_sha.to_ascii_lowercase();
                    if !grant_patch::is_hex(&lower, 64) {
                        return Err(HubError::Usage(format!(
                            "patch_sha256 '{given_sha}' must be a 64-character hex SHA-256"
                        )));
                    }
                    lower
                }
                None => match sample_bytes.as_deref() {
                    Some(bytes) => grant_patch::sha256_bytes(bytes),
                    None => {
                        return Err(HubError::Usage(
                            "patch.apply needs 'patch_sha256' (or a readable 'patch_path'/'patch')"
                                .to_string(),
                        ));
                    }
                },
            };
            p.insert("repo".into(), json!(repo));
            p.insert("base".into(), json!(base));
            p.insert("patch_sha256".into(), json!(sha));
            if let Some(path) = patch_path {
                if path.chars().count() > 600 {
                    return Err(HubError::Usage(
                        "'patch_path' is longer than 600 characters".to_string(),
                    ));
                }
                p.insert("patch_path".into(), json!(path));
            }
            if let Some(bytes) = sample_bytes.as_deref() {
                let anchors = grant_patch::trust_anchors(bytes);
                if !anchors.is_empty() {
                    p.insert("anchors".into(), json!(anchors));
                }
            }
        }
        RELEASE => {
            for key in ["release", "tag", "commit"] {
                p.insert(key.into(), json!(limited(args, key, 120)?));
            }
        }
        other => {
            return Err(HubError::Usage(format!(
                "unknown act '{other}': {QUOTA}, {ANSWER}, {DISMISS}, {RESET}, {ADOPT}, \
                 {CLOSE_UNVERIFIED}, {GATE}, {GATE_SESSION}, {RELEASE}, {MERGE}, \
                 {PATCH_APPLY} or {RESUME}"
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

fn check_pending_limits(tx: &Connection, worker: &str, now: i64) -> HubResult<()> {
    let count = |sql: &str, p: &[&dyn rusqlite::ToSql]| -> HubResult<i64> {
        Ok(tx.query_row(sql, p, |r| r.get(0))?)
    };
    let mine = count(
        "SELECT COUNT(*) FROM grants WHERE state = 'pending' AND worker = ?1 \
         AND (batch IS NULL OR act = 'batch')",
        &[&worker],
    )?;
    let all = count(
        "SELECT COUNT(*) FROM grants WHERE state = 'pending' \
         AND (batch IS NULL OR act = 'batch')",
        &[],
    )?;
    let unapproved = count(
        "SELECT COUNT(*) FROM grants WHERE state IN ('expired', 'rejected') \
         AND worker = ?1 AND created > ?2 AND (batch IS NULL OR act = 'batch')",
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
    Ok(())
}

fn ensure_ledger_id(tx: &Connection) -> HubResult<String> {
    match meta(tx, "ledger_id")? {
        Some(id) => Ok(id),
        None => {
            let id = random_id()?;
            set_meta(tx, "ledger_id", &id)?;
            Ok(id)
        }
    }
}

fn request_reason_and_client(args: &Map<String, Value>) -> HubResult<(String, String)> {
    let reason = limited(args, "reason", REASON_CHARS)?.to_string();
    let client = args
        .get("client")
        .and_then(Value::as_str)
        .unwrap_or("local")
        .to_string();
    Ok((reason, client))
}

pub fn request_at(store: &mut Store, args: &Map<String, Value>, now: i64) -> HubResult<Value> {
    if args.contains_key("items") {
        return request_batch_at(store, args, now);
    }
    let signers = armed(store)?;
    required(store)?;
    let worker = given(args, "worker")?.to_string();
    let act = given(args, "act")?.to_string();
    let (reason, client) = request_reason_and_client(args)?;
    let inline_patch = args
        .get("patch")
        .and_then(Value::as_str)
        .map(str::to_string);
    let (id, merged, doc) = store.write(|tx| {
        ledger::worker(tx, &worker)?;
        ensure_table(tx)?;
        expire(tx, now)?;
        let (mut p, secs) = scope(tx, &act, args)?;
        if act == MERGE && p.contains_key("tree") {
            return Err(HubError::Usage(
                "merge.approve with 'tree' must be requested in a batch alongside patch.apply"
                    .to_string(),
            ));
        }
        let same = digest(&json!([act, p, secs]).to_string());
        let found: Option<(String, String)> = tx
            .query_row(
                "SELECT id, doc FROM grants WHERE same = ?1 AND state = 'pending' AND batch IS NULL",
                [&same],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((id, doc)) = found {
            return Ok((id, true, doc));
        }
        check_pending_limits(tx, &worker, now)?;
        let ledger_id = ensure_ledger_id(tx)?;
        if let Some(secs) = secs {
            p.insert("until".into(), json!(iso(now + secs * 1000)));
        }
        let uses = u8::from(act != GATE && act != GATE_SESSION);
        let doc = Doc {
            v: 1,
            id: random_id()?,
            ledger: ledger_id,
            batch: None,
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
            "INSERT INTO grants(id, act, same, worker, doc, state, created, approve_before, batch) \
             VALUES(?1, ?2, ?3, ?4, ?5, 'pending', ?6, ?7, NULL)",
            params![doc.id, act, same, worker, bytes, now, now + APPROVE_MS],
        )?;
        if act == PATCH_APPLY
            && let Some(ref patch_body) = inline_patch
        {
            tx.execute(
                "INSERT INTO grant_patches(id, body) VALUES(?1, ?2)",
                params![doc.id, patch_body.as_bytes()],
            )?;
        }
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
    if !merged {
        notify_grant(&signers, &id, &parsed, "Stenio: approval requested", "");
    }
    Ok(
        json!({"ok": true, "grant": id, "merged": merged, "state": "pending",
        "summary": parsed.summary(), "approve_before": parsed.approve_before, "url": page,
        "next": "tell the owner, then hand the row back needs-owner or check stenio hub grant status"}),
    )
}

/// Requests a batch of acts under one request id and one shared `batch` id (GB-712 / GB-717).
pub fn request_batch_at(
    store: &mut Store,
    args: &Map<String, Value>,
    now: i64,
) -> HubResult<Value> {
    let signers = armed(store)?;
    required(store)?;
    let worker = given(args, "worker")?.to_string();
    let (reason, client) = request_reason_and_client(args)?;
    let raw_items = args
        .get("items")
        .and_then(Value::as_array)
        .ok_or_else(|| HubError::Usage("batch request needs an 'items' array".to_string()))?;
    if raw_items.is_empty() || raw_items.len() > BATCH_ITEMS_MAX {
        return Err(HubError::Usage(format!(
            "a batch must contain 1 to {BATCH_ITEMS_MAX} items"
        )));
    }
    let (batch_id, batch_doc_bytes, item_views) = store.write(|tx| {
        ledger::worker(tx, &worker)?;
        ensure_table(tx)?;
        expire(tx, now)?;
        check_pending_limits(tx, &worker, now)?;
        let ledger_id = ensure_ledger_id(tx)?;
        let batch_id = random_id()?;
        let mut entries = Vec::with_capacity(raw_items.len());
        let mut item_views = Vec::with_capacity(raw_items.len());
        let mut saw_patch = false;

        for (idx, raw) in raw_items.iter().enumerate() {
            let item_args = raw
                .as_object()
                .ok_or_else(|| HubError::Usage(format!("batch item {idx} must be a JSON object")))?;
            let item_act = given(item_args, "act")?.to_string();
            if item_act == BATCH {
                return Err(HubError::Usage(
                    "a batch cannot contain another batch".to_string(),
                ));
            }
            let item_reason = match item_args
                .get("reason")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                Some(r) => {
                    if r.chars().count() > REASON_CHARS {
                        return Err(HubError::Usage(format!(
                            "batch item {idx} 'reason' is longer than {REASON_CHARS} characters"
                        )));
                    }
                    r.to_string()
                }
                None => reason.clone(),
            };
            let (mut p, secs) = scope(tx, &item_act, item_args)?;
            if item_act == PATCH_APPLY {
                saw_patch = true;
            }
            if item_act == MERGE && p.contains_key("tree") && !saw_patch {
                return Err(HubError::Usage(
                    "merge.approve with 'tree' requires a preceding patch.apply item in the same batch"
                        .to_string(),
                ));
            }
            if let Some(secs) = secs {
                p.insert("until".into(), json!(iso(now + secs * 1000)));
            }
            let uses = u8::from(item_act != GATE && item_act != GATE_SESSION);
            let item_doc = Doc {
                v: 1,
                id: random_id()?,
                ledger: ledger_id.clone(),
                batch: Some(batch_id.clone()),
                act: item_act.clone(),
                params: p,
                reason: item_reason,
                requested_by: worker.clone(),
                client: client.clone(),
                created: iso(now),
                approve_before: iso(now + APPROVE_MS),
                uses,
            };
            let item_bytes = serde_json::to_string(&item_doc)
                .map_err(|e| HubError::Store(format!("cannot write a grant item: {e}")))?;
            let item_sha = digest(&item_bytes);
            let same = digest(&json!([batch_id, idx, item_doc.id]).to_string());
            tx.execute(
                "INSERT INTO grants(id, act, same, worker, doc, state, created, approve_before, batch) \
                 VALUES(?1, ?2, ?3, ?4, ?5, 'pending', ?6, ?7, ?8)",
                params![
                    item_doc.id,
                    item_act,
                    same,
                    worker,
                    item_bytes,
                    now,
                    now + APPROVE_MS,
                    batch_id
                ],
            )?;
            if item_act == PATCH_APPLY
                && let Some(patch_body) = item_args.get("patch").and_then(Value::as_str)
            {
                tx.execute(
                    "INSERT INTO grant_patches(id, body) VALUES(?1, ?2)",
                    params![item_doc.id, patch_body.as_bytes()],
                )?;
            }
            let summary = item_doc.summary();
            item_views.push(json!({
                "grant": item_doc.id,
                "batch": batch_id,
                "act": item_act,
                "state": "pending",
                "summary": summary,
                "doc_sha256": item_sha,
            }));
            entries.push(BatchEntry {
                id: item_doc.id,
                act: item_act,
                doc_sha256: item_sha,
                summary,
            });
        }

        let b_digest = batch_digest(&entries);
        let mut batch_params = Map::new();
        batch_params.insert("batch_sha256".into(), json!(b_digest));
        batch_params.insert("items".into(), json!(entries));
        let batch_doc = Doc {
            v: 1,
            id: batch_id.clone(),
            ledger: ledger_id,
            batch: Some(batch_id.clone()),
            act: BATCH.to_string(),
            params: batch_params,
            reason: reason.clone(),
            requested_by: worker.clone(),
            client: client.clone(),
            created: iso(now),
            approve_before: iso(now + APPROVE_MS),
            uses: 1,
        };
        let batch_bytes = serde_json::to_string(&batch_doc)
            .map_err(|e| HubError::Store(format!("cannot write a batch grant: {e}")))?;
        let batch_same = digest(&json!([BATCH, batch_id]).to_string());
        tx.execute(
            "INSERT INTO grants(id, act, same, worker, doc, state, created, approve_before, batch) \
             VALUES(?1, ?2, ?3, ?4, ?5, 'pending', ?6, ?7, ?8)",
            params![
                batch_id,
                BATCH,
                batch_same,
                worker,
                batch_bytes,
                now,
                now + APPROVE_MS,
                batch_id
            ],
        )?;
        let item_ids: Vec<&str> = entries.iter().map(|e| e.id.as_str()).collect();
        append(
            tx,
            NewEvent {
                worker: &worker,
                run: None,
                kind: "grant_requested",
                resource: BATCH,
                payload: json!({
                    "grant": batch_id,
                    "batch": batch_id,
                    "batch_sha256": b_digest,
                    "doc_sha256": digest(&batch_bytes),
                    "items": item_ids,
                    "summary": batch_doc.summary(),
                    "reason": reason
                }),
            },
        )?;
        Ok((batch_id, batch_bytes, item_views))
    })?;

    let parsed = Doc::parse(&batch_doc_bytes).map_err(HubError::Store)?;
    let page = url(&signers, &batch_id);
    notify_grant(
        &signers,
        &batch_id,
        &parsed,
        "Stenio: batch approval requested",
        "",
    );
    Ok(json!({
        "ok": true,
        "grant": batch_id,
        "batch": batch_id,
        "batch_sha256": parsed.text("batch_sha256"),
        "state": "pending",
        "summary": parsed.summary(),
        "approve_before": parsed.approve_before,
        "items": item_views,
        "url": page,
        "next": "tell the owner, then hand the row back needs-owner or check stenio hub grant status"
    }))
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
fn apply(
    tx: &Transaction<'_>,
    doc: &Doc,
    now: i64,
    produced_patches: &[PatchOutcome],
) -> HubResult<()> {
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
            let expected_tree = doc.text("tree");
            let (pins, pinned_tree) = if !expected_tree.is_empty() {
                let matched = produced_patches.iter().find(|p| p.tree == expected_tree);
                let Some(outcome) = matched else {
                    let found = if produced_patches.is_empty() {
                        "none (no patch applied in this batch)".to_string()
                    } else {
                        produced_patches
                            .iter()
                            .map(|p| p.tree.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    };
                    return Err(HubError::refused(
                        "tree_mismatch",
                        format!("merge.approve pinned tree {expected_tree}, found {found}"),
                        "ensure the batch patch produces the signed tree hash",
                    ));
                };
                let mut pins = Vec::new();
                for entry in doc.pulls() {
                    let mut item = super::owner::pin(entry)?;
                    match &item.head {
                        Some(h) if h != &outcome.commit => {
                            return Err(HubError::refused(
                                "head_mismatch",
                                format!(
                                    "merge.approve pinned head {h}, patch produced {}",
                                    outcome.commit
                                ),
                                "pin the tree hash or the exact produced commit",
                            ));
                        }
                        None => item.head = Some(outcome.commit.clone()),
                        Some(_) => {}
                    }
                    pins.push(item);
                }
                (pins, Some(expected_tree))
            } else {
                let pins = doc
                    .pulls()
                    .into_iter()
                    .map(super::owner::pin)
                    .collect::<HubResult<Vec<_>>>()?;
                (pins, None)
            };
            super::owner::record_approvals_pinned(
                tx,
                &pins,
                until,
                "grant",
                Some(&doc.id),
                doc.batch.as_deref(),
                pinned_tree,
            )
            .map(|_| ())
        }
        other => Err(scope_error(format!("{other} is not a ledger act"))),
    }
}

fn load_patch_bytes(conn: &Connection, doc: &Doc) -> HubResult<Vec<u8>> {
    let path = doc.text("patch_path");
    if !path.is_empty() {
        return std::fs::read(path).map_err(|e| {
            HubError::refused(
                "patch_unreadable",
                format!("cannot read patch file '{path}': {e}"),
                "ensure the signed patch file is present and readable",
            )
        });
    }
    let has_table: bool = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'grant_patches'",
            [],
            |_| Ok(()),
        )
        .optional()?
        .is_some();
    if has_table {
        let found: Option<Vec<u8>> = conn
            .query_row(
                "SELECT body FROM grant_patches WHERE id = ?1",
                [&doc.id],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(bytes) = found {
            return Ok(bytes);
        }
    }
    Err(HubError::refused(
        "patch_unreadable",
        format!("no patch bytes stored or referenced for grant {}", doc.id),
        "provide 'patch_path' or inline 'patch' when requesting patch.apply",
    ))
}

fn record_patch_applied(
    tx: &Connection,
    doc: &Doc,
    outcome: &PatchOutcome,
    batch_id: Option<&str>,
) -> HubResult<()> {
    let mut payload = json!({
        "grant": doc.id,
        "repo": outcome.repo,
        "base": outcome.base,
        "commit": outcome.commit,
        "tree": outcome.tree,
        "patch_sha256": outcome.patch_sha256,
        "signature_id": outcome.signature_id,
        "anchors": outcome.anchors,
    });
    if let Some(batch) = batch_id {
        payload["batch"] = json!(batch);
    }
    append(
        tx,
        NewEvent {
            worker: "owner",
            run: None,
            kind: "patch_applied",
            resource: &outcome.repo,
            payload,
        },
    )?;
    Ok(())
}

fn mark_batch_item_failed(
    store: &mut Store,
    batch_id: &str,
    item_id: &str,
    act: &str,
    err: &HubError,
    now: i64,
) -> HubResult<Value> {
    store.write(|tx| {
        tx.execute(
            "UPDATE grants SET state = 'failed', decided = ?1 \
             WHERE id = ?2 AND state = 'pending'",
            params![now, item_id],
        )?;
        append(
            tx,
            NewEvent {
                worker: "owner",
                run: None,
                kind: "grant_item_failed",
                resource: act,
                payload: json!({
                    "grant": item_id,
                    "batch": batch_id,
                    "act": act,
                    "code": err.code(),
                    "error": err.to_string(),
                }),
            },
        )?;
        Ok(())
    })?;
    Ok(json!({
        "grant": item_id,
        "act": act,
        "ok": false,
        "state": "failed",
        "code": err.code(),
        "error": err.to_string(),
    }))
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

/// Verifies the signature and, for a ledger act (or batch), performs it once. A gate or release
/// grant becomes `approved` for `consume`.
pub fn submit_at(store: &mut Store, id: &str, proof: &Proof, now: i64) -> HubResult<Value> {
    let signers = armed(store)?;
    required(store)?;
    ledger::sweep_now(store)?;
    let (stored, doc) = store.read(|c| {
        let stored = row(c, id)?;
        let doc = own_doc(c, id, &stored)?;
        Ok((stored, doc))
    })?;
    if doc.batch.is_some() && doc.act != BATCH {
        return Err(HubError::refused(
            "batch_item",
            format!(
                "grant {id} belongs to batch {}; sign the batch instead",
                doc.batch.as_deref().unwrap_or_default()
            ),
            "sign the parent batch request id",
        ));
    }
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
    let signature_id = digest(&proof_text);

    if doc.act == BATCH {
        return submit_batch_at(
            store,
            &signers,
            &stored,
            &doc,
            &proof_text,
            &signer.name,
            &fingerprint,
            &signature_id,
            now,
        );
    }

    if doc.act == PATCH_APPLY {
        let bytes = store.read(|c| load_patch_bytes(c, &doc))?;
        let outcome = grant_patch::apply_patch(
            &doc,
            &bytes,
            &PatchContext {
                batch_id: None,
                signature_id: &signature_id,
                signer_name: &signer.name,
                fingerprint: &fingerprint,
            },
        )?;
        store.write(|tx| {
            transition_pending(tx, id, "consumed", &proof_text, &fingerprint, now)?;
            append_event(
                tx,
                "owner",
                "grant_consumed",
                &doc.act,
                json!({"grant": id, "doc_sha256": digest(&stored.doc),
                    "signer": signer.name, "fingerprint": fingerprint,
                    "signature_id": signature_id, "proof_sha256": signature_id}),
            )?;
            record_patch_applied(tx, &doc, &outcome, None)?;
            Ok(())
        })?;
        notice_used(&signers, &doc.summary(), &signer.name);
        return Ok(json!({
            "ok": true,
            "grant": id,
            "state": "consumed",
            "signer": signer.name,
            "fingerprint": fingerprint,
            "signature_id": signature_id,
            "commit": outcome.commit,
            "tree": outcome.tree,
            "summary": doc.summary(),
        }));
    }

    let now_applies = [QUOTA, ANSWER, DISMISS, RESET, MERGE].contains(&doc.act.as_str());
    let (state, kind) = if now_applies {
        ("consumed", "grant_consumed")
    } else {
        ("approved", "grant_approved")
    };
    store.write(|tx| {
        // The one statement that makes a second use impossible.
        transition_pending(tx, id, state, &proof_text, &fingerprint, now)?;
        append_event(
            tx,
            "owner",
            kind,
            &doc.act,
            json!({"grant": id, "doc_sha256": digest(&stored.doc),
                "signer": signer.name, "fingerprint": fingerprint,
                "proof_sha256": digest(&proof_text)}),
        )?;
        if now_applies {
            apply(tx, &doc, now, &[])?;
        }
        Ok(())
    })?;
    notice_used(&signers, &doc.summary(), &signer.name);
    Ok(
        json!({"ok": true, "grant": id, "state": state, "signer": signer.name,
        "fingerprint": fingerprint, "summary": doc.summary()}),
    )
}

fn append_event(
    tx: &Connection,
    worker: &str,
    kind: &str,
    resource: &str,
    payload: Value,
) -> HubResult<()> {
    append(
        tx,
        NewEvent {
            worker,
            run: None,
            kind,
            resource,
            payload,
        },
    )
    .map(|_| ())
}

fn transition_pending(
    tx: &Connection,
    id: &str,
    state: &str,
    proof_text: &str,
    fingerprint: &str,
    now: i64,
) -> HubResult<()> {
    let taken = tx.execute(
        "UPDATE grants SET state = ?1, proof = ?2, signer = ?3, decided = ?4 \
         WHERE id = ?5 AND state = 'pending'",
        params![state, proof_text, fingerprint, now, id],
    )?;
    if taken != 1 {
        return Err(unusable(id, &row(tx, id)?.state));
    }
    Ok(())
}

struct BatchProgress<'a> {
    batch_id: &'a str,
    now: i64,
    applied: usize,
    failed: usize,
    results: Vec<Value>,
}

impl<'a> BatchProgress<'a> {
    fn new(batch_id: &'a str, now: i64, cap: usize) -> Self {
        Self {
            batch_id,
            now,
            applied: 0,
            failed: 0,
            results: Vec::with_capacity(cap),
        }
    }

    fn record_ok(&mut self, value: Value) {
        self.applied += 1;
        self.results.push(value);
    }

    fn record_err(
        &mut self,
        store: &mut Store,
        item_id: &str,
        act: &str,
        err: &HubError,
    ) -> HubResult<()> {
        self.failed += 1;
        self.results.push(mark_batch_item_failed(
            store,
            self.batch_id,
            item_id,
            act,
            err,
            self.now,
        )?);
        Ok(())
    }
}

fn batch_child_rows(
    tx: &Connection,
    batch_id: &str,
    only_pending: bool,
) -> HubResult<Vec<(String, String, String, String)>> {
    let sql = if only_pending {
        "SELECT id, act, doc, state FROM grants \
         WHERE batch = ?1 AND act != ?2 AND state = 'pending' ORDER BY rowid ASC"
    } else {
        "SELECT id, act, doc, state FROM grants \
         WHERE batch = ?1 AND act != ?2 ORDER BY rowid ASC"
    };
    let mut stmt = tx.prepare(sql)?;
    let rows = stmt
        .query_map(params![batch_id, BATCH], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

#[allow(clippy::too_many_arguments)]
fn submit_batch_at(
    store: &mut Store,
    signers: &Signers,
    stored: &Row,
    doc: &Doc,
    proof_text: &str,
    signer_name: &str,
    fingerprint: &str,
    signature_id: &str,
    now: i64,
) -> HubResult<Value> {
    let entries = doc.batch_items();
    if entries.is_empty() {
        return Err(scope_error("batch has no active items".to_string()));
    }
    let expected_digest = batch_digest(&entries);
    if doc.text("batch_sha256") != expected_digest {
        return Err(scope_error(
            "batch document digest does not match its items".to_string(),
        ));
    }
    let item_ids: Vec<&str> = entries.iter().map(|e| e.id.as_str()).collect();
    store.write(|tx| {
        transition_pending(tx, &doc.id, "consumed", proof_text, fingerprint, now)?;
        append_event(
            tx,
            "owner",
            "grant_consumed",
            BATCH,
            json!({
                "grant": doc.id,
                "batch": doc.id,
                "batch_sha256": expected_digest,
                "doc_sha256": digest(&stored.doc),
                "signer": signer_name,
                "fingerprint": fingerprint,
                "signature_id": signature_id,
                "proof_sha256": signature_id,
                "items": item_ids,
            }),
        )
    })?;

    let mut produced_patches: Vec<PatchOutcome> = Vec::new();
    let mut progress = BatchProgress::new(&doc.id, now, entries.len());

    for entry in &entries {
        let loaded = store.read(|c| {
            let item_row = row(c, &entry.id)?;
            let item_doc = own_doc(c, &entry.id, &item_row)?;
            Ok((item_row, item_doc))
        });
        let (item_row, item_doc) = match loaded {
            Ok(pair) => pair,
            Err(e) => {
                progress.record_err(store, &entry.id, &entry.act, &e)?;
                continue;
            }
        };
        if digest(&item_row.doc) != entry.doc_sha256
            || item_doc.batch.as_deref() != Some(doc.id.as_str())
            || item_row.state != "pending"
        {
            let err = scope_error(format!(
                "batch item {} no longer matches the signed batch (state: {})",
                entry.id, item_row.state
            ));
            progress.record_err(store, &entry.id, &entry.act, &err)?;
            continue;
        }

        if item_doc.act == PATCH_APPLY {
            let bytes = match store.read(|c| load_patch_bytes(c, &item_doc)) {
                Ok(b) => b,
                Err(e) => {
                    progress.record_err(store, &entry.id, &item_doc.act, &e)?;
                    continue;
                }
            };
            let ctx = PatchContext {
                batch_id: Some(&doc.id),
                signature_id,
                signer_name,
                fingerprint,
            };
            match grant_patch::apply_patch(&item_doc, &bytes, &ctx) {
                Ok(outcome) => {
                    store.write(|tx| {
                        tx.execute(
                            "UPDATE grants SET state = 'consumed', proof = ?1, signer = ?2, \
                             decided = ?3 WHERE id = ?4 AND state = 'pending'",
                            params![proof_text, fingerprint, now, entry.id],
                        )?;
                        record_patch_applied(tx, &item_doc, &outcome, Some(&doc.id))?;
                        Ok(())
                    })?;
                    progress.record_ok(json!({
                        "grant": entry.id,
                        "act": PATCH_APPLY,
                        "ok": true,
                        "state": "consumed",
                        "commit": outcome.commit,
                        "tree": outcome.tree,
                        "signature_id": outcome.signature_id,
                        "anchors": outcome.anchors,
                        "summary": item_doc.summary(),
                    }));
                    produced_patches.push(outcome);
                }
                Err(e) => progress.record_err(store, &entry.id, &item_doc.act, &e)?,
            }
            continue;
        }

        let is_ledger = [QUOTA, ANSWER, DISMISS, RESET, MERGE].contains(&item_doc.act.as_str());
        let (target_state, outcome) = if is_ledger {
            (
                "consumed",
                store.write(|tx| {
                    transition_pending(tx, &entry.id, "consumed", proof_text, fingerprint, now)?;
                    apply(tx, &item_doc, now, &produced_patches)
                }),
            )
        } else {
            (
                "approved",
                store.write(|tx| {
                    transition_pending(tx, &entry.id, "approved", proof_text, fingerprint, now)?;
                    append_event(
                        tx,
                        "owner",
                        "grant_batch_item_approved",
                        &item_doc.act,
                        json!({
                            "grant": entry.id,
                            "batch": doc.id,
                            "doc_sha256": entry.doc_sha256,
                            "signature_id": signature_id,
                        }),
                    )
                }),
            )
        };
        match outcome {
            Ok(()) => progress.record_ok(json!({
                "grant": entry.id,
                "act": item_doc.act,
                "ok": true,
                "state": target_state,
                "summary": item_doc.summary(),
            })),
            Err(e) => progress.record_err(store, &entry.id, &item_doc.act, &e)?,
        }
    }

    notice_used(signers, &doc.summary(), signer_name);
    Ok(json!({
        "ok": true,
        "grant": doc.id,
        "batch": doc.id,
        "state": "consumed",
        "signer": signer_name,
        "fingerprint": fingerprint,
        "signature_id": signature_id,
        "summary": doc.summary(),
        "applied": progress.applied,
        "failed": progress.failed,
        "results": progress.results,
    }))
}

fn rebuild_pending_batch(
    tx: &Connection,
    batch_id: &str,
    revoked_item: &str,
    now: i64,
) -> HubResult<(String, Option<String>, usize)> {
    let parent = row(tx, batch_id)?;
    if parent.state != "pending" {
        return Ok((parent.state, None, 0));
    }
    let mut parent_doc = Doc::parse(&parent.doc).map_err(HubError::Store)?;
    let remaining: Vec<BatchEntry> = batch_child_rows(tx, batch_id, true)?
        .into_iter()
        .map(|(id, act, doc_text, _)| {
            let summary = Doc::parse(&doc_text)
                .map(|d| d.summary())
                .unwrap_or_default();
            BatchEntry {
                id,
                act,
                doc_sha256: digest(&doc_text),
                summary,
            }
        })
        .collect();

    if remaining.is_empty() {
        tx.execute(
            "UPDATE grants SET state = 'rejected', decided = ?1 \
             WHERE id = ?2 AND state = 'pending'",
            params![now, batch_id],
        )?;
        append_event(
            tx,
            "",
            "grant_rejected",
            batch_id,
            json!({"grant": batch_id, "batch": batch_id, "revoked": revoked_item}),
        )?;
        return Ok(("rejected".to_string(), None, 0));
    }

    let new_digest = batch_digest(&remaining);
    parent_doc
        .params
        .insert("batch_sha256".into(), json!(new_digest));
    parent_doc.params.insert("items".into(), json!(remaining));
    let new_bytes = serde_json::to_string(&parent_doc)
        .map_err(|e| HubError::Store(format!("cannot update batch grant: {e}")))?;
    tx.execute(
        "UPDATE grants SET doc = ?1 WHERE id = ?2 AND state = 'pending'",
        params![new_bytes, batch_id],
    )?;
    append_event(
        tx,
        "",
        "grant_batch_updated",
        batch_id,
        json!({
            "batch": batch_id,
            "revoked": revoked_item,
            "batch_sha256": new_digest,
            "doc_sha256": digest(&new_bytes),
            "remaining": remaining.len(),
        }),
    )?;
    Ok(("pending".to_string(), Some(new_bytes), remaining.len()))
}

/// Revokes a single item inside a pending batch before the owner signs, updating the batch digest.
pub fn reject_batch_item(store: &mut Store, batch_id: &str, item_id: &str) -> HubResult<Value> {
    let now = now_ms();
    store.write(|tx| {
        let parent = row(tx, batch_id)?;
        if parent.state != "pending" {
            return Err(unusable(batch_id, &parent.state));
        }
        let item = row(tx, item_id)?;
        let item_doc = Doc::parse(&item.doc).map_err(HubError::Store)?;
        if item_doc.act == BATCH || item_doc.batch.as_deref() != Some(batch_id) {
            return Err(scope_error(format!(
                "grant {item_id} does not belong to batch {batch_id}"
            )));
        }
        let changed = tx.execute(
            "UPDATE grants SET state = 'rejected', decided = ?1 \
             WHERE id = ?2 AND state = 'pending'",
            params![now, item_id],
        )?;
        if changed != 1 {
            return Err(unusable(item_id, &item.state));
        }
        append(
            tx,
            NewEvent {
                worker: "",
                run: None,
                kind: "grant_rejected",
                resource: item_id,
                payload: json!({"grant": item_id, "batch": batch_id}),
            },
        )?;
        let (batch_state, new_doc, remaining) = rebuild_pending_batch(tx, batch_id, item_id, now)?;
        let new_digest = new_doc
            .as_deref()
            .and_then(|b| Doc::parse(b).ok())
            .map(|d| d.text("batch_sha256").to_string());
        let challenge = new_doc
            .as_deref()
            .map(|b| super::signers::challenge(b.as_bytes()));
        Ok(json!({
            "ok": true,
            "grant": item_id,
            "batch": batch_id,
            "state": "rejected",
            "batch_state": batch_state,
            "batch_sha256": new_digest,
            "challenge": challenge,
            "remaining": remaining,
        }))
    })
}

fn reject(store: &mut Store, id: &str) -> HubResult<Value> {
    let now = now_ms();
    store.write(|tx| {
        let stored = row(tx, id)?;
        let doc = Doc::parse(&stored.doc).ok();
        let changed = tx.execute(
            "UPDATE grants SET state = 'rejected', decided = ?1 \
             WHERE id = ?2 AND state IN ('pending', 'approved')",
            params![now, id],
        )?;
        if changed != 1 {
            return Err(unusable(id, &stored.state));
        }
        let batch_ref = doc.as_ref().and_then(|d| d.batch.as_deref());
        let mut payload = json!({"grant": id});
        if let Some(b) = batch_ref {
            payload["batch"] = json!(b);
        }
        append(
            tx,
            NewEvent {
                worker: "",
                run: None,
                kind: "grant_rejected",
                resource: id,
                payload,
            },
        )?;
        if let Some(d) = doc {
            if d.act == BATCH {
                if has_batch_column(tx)? {
                    tx.execute(
                        "UPDATE grants SET state = 'rejected', decided = ?1 \
                         WHERE batch = ?2 AND state = 'pending'",
                        params![now, id],
                    )?;
                }
            } else if let Some(ref batch_id) = d.batch {
                let (batch_state, new_doc, remaining) =
                    rebuild_pending_batch(tx, batch_id, id, now)?;
                let new_digest = new_doc
                    .as_deref()
                    .and_then(|b| Doc::parse(b).ok())
                    .map(|p| p.text("batch_sha256").to_string());
                return Ok(json!({
                    "ok": true,
                    "grant": id,
                    "batch": batch_id,
                    "state": "rejected",
                    "batch_state": batch_state,
                    "batch_sha256": new_digest,
                    "remaining": remaining,
                }));
            }
        }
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
        let mut out = json!({"ok": true, "doc": stored.doc, "proof": proof});
        if let Ok(doc) = Doc::parse(&stored.doc)
            && let Some(batch_id) = doc.batch
            && doc.act != BATCH
            && let Ok(parent) = row(c, &batch_id)
        {
            out["batch_doc"] = json!(parent.doc);
        }
        Ok(out)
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
            let mut item_json = json!({"id": id, "doc": doc, "proof": proof});
            if let Some(ref batch_id) = parsed.batch
                && parsed.act != BATCH
                && let Ok(parent) = row(tx, batch_id)
            {
                item_json["batch_doc"] = json!(parent.doc);
            }
            out.push(item_json);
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
    let signer = match out["batch_doc"].as_str() {
        Some(batch_bytes) => {
            let signer = signers
                .verify(batch_bytes.as_bytes(), &proof, When::Now(now_ms()))
                .map_err(|why| HubError::refused("bad_signature", why, "request a new grant"))?;
            let batch_doc = Doc::parse(batch_bytes).map_err(scope_error)?;
            let item_sha = digest(bytes);
            let covered = batch_doc.act == BATCH
                && batch_doc
                    .batch_items()
                    .iter()
                    .any(|e| e.id == id && e.doc_sha256 == item_sha);
            if !covered {
                return Err(scope_error(format!(
                    "grant {id} is not covered by signed batch {}",
                    batch_doc.id
                )));
            }
            signer
        }
        None => signers
            .verify(bytes.as_bytes(), &proof, When::Now(now_ms()))
            .map_err(|why| HubError::refused("bad_signature", why, "request a new grant"))?,
    };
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
    let _ = remind_pending(store);
    let items = store.write(|tx| {
        if !table_exists(tx)? {
            return Ok(Vec::new());
        }
        expire(tx, now_ms())?;
        let has_batch = has_batch_column(tx)?;
        let query = if has_batch {
            "SELECT id, doc, state, signer FROM grants \
             WHERE (?1 IS NOT NULL AND id = ?1) \
                OR (?1 IS NULL AND (batch IS NULL OR act = 'batch')) \
             ORDER BY state IN ('pending', 'approved') DESC, created DESC LIMIT 15"
        } else {
            "SELECT id, doc, state, signer FROM grants WHERE ?1 IS NULL OR id = ?1 \
             ORDER BY state IN ('pending', 'approved') DESC, created DESC LIMIT 15"
        };
        let mut stmt = tx.prepare(query)?;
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
            let mut row_json = json!({"grant": id, "act": doc.act, "state": state,
                "summary": doc.summary(), "requested_by": doc.requested_by,
                "approve_before": doc.approve_before, "signer": signer, "url": page});
            if let Some(ref b) = doc.batch {
                row_json["batch"] = json!(b);
            }
            if doc.act == BATCH {
                row_json["batch_sha256"] = json!(doc.text("batch_sha256"));
                if has_batch {
                    let children: Vec<Value> = batch_child_rows(tx, &id, false)?
                        .into_iter()
                        .filter_map(|(cid, _, cdoc, cstate)| {
                            let parsed = Doc::parse(&cdoc).ok()?;
                            Some(json!({
                                "grant": cid,
                                "act": parsed.act,
                                "state": cstate,
                                "summary": parsed.summary(),
                            }))
                        })
                        .collect();
                    row_json["items"] = json!(children);
                }
            }
            out.push(row_json);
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

/// Verifies every signed grant and batch, returning `(problems, batch_summaries)`.
pub fn audit_with_batches(
    conn: &Connection,
    trust: &super::signers::Trust,
) -> HubResult<(Vec<String>, Vec<Value>)> {
    let mut problems = Vec::new();
    let mut batches = Vec::new();
    let latch = meta(conn, LATCH)?.and_then(|v| v.parse::<i64>().ok());
    let events = super::store::events(conn)?;
    if !table_exists(conn)? && latch.is_none() {
        return Ok((problems, batches));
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
                if doc.act == BATCH {
                    let entries = doc.batch_items();
                    if doc.text("batch_sha256") != batch_digest(&entries) {
                        problems.push(format!("batch {id}: digest does not match its items"));
                        continue;
                    }
                    let mut applied = 0usize;
                    let mut approved = 0usize;
                    let mut failed = 0usize;
                    let mut acts = Vec::with_capacity(entries.len());
                    for entry in &entries {
                        match row(conn, &entry.id) {
                            Ok(child_row) => {
                                if digest(&child_row.doc) != entry.doc_sha256 {
                                    problems.push(format!(
                                        "batch {id} item {}: document differs from signed batch digest",
                                        entry.id
                                    ));
                                    continue;
                                }
                                match Doc::parse(&child_row.doc) {
                                    Ok(child_doc) if child_doc.batch.as_deref() == Some(&id) => {
                                        match child_row.state.as_str() {
                                            "consumed" => applied += 1,
                                            "approved" => approved += 1,
                                            "failed" => failed += 1,
                                            _ => {}
                                        }
                                        acts.push(json!({
                                            "grant": entry.id,
                                            "act": entry.act,
                                            "state": child_row.state,
                                        }));
                                        signed.insert(entry.id.clone(), child_doc);
                                    }
                                    Ok(_) => problems.push(format!(
                                        "batch {id} item {}: batch id mismatch",
                                        entry.id
                                    )),
                                    Err(why) => problems
                                        .push(format!("batch {id} item {}: {why}", entry.id)),
                                }
                            }
                            Err(_) => {
                                problems.push(format!("batch {id} item {} has no record", entry.id))
                            }
                        }
                    }
                    batches.push(json!({
                        "batch": id,
                        "batch_sha256": doc.text("batch_sha256"),
                        "signer": said["signer"],
                        "fingerprint": said["fingerprint"],
                        "signature_id": said["signature_id"],
                        "signatures": 1,
                        "signed_acts": entries.len(),
                        "applied": applied,
                        "approved": approved,
                        "failed": failed,
                        "items": acts,
                    }));
                }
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
            "patch_applied" => PATCH_APPLY,
            "merge_approval" => MERGE,
            _ => continue,
        };
        let said = payload(&e.payload);
        let revoke = act == QUOTA && said["until_ms"].as_i64().is_some_and(|u| u <= e.at);
        // A question whose deadline passed is given its declared default by the ledger itself
        // (`owner::apply_defaults`, via = "deadline"): nobody decided anything, so there is no
        // owner act to grant — the same reason `metrics` does not count it as an answer.
        let by_deadline = act == ANSWER && said["via"].as_str() == Some("deadline");
        let Some(id) = said["grant"].as_str() else {
            if latch.is_some_and(|seq| e.seq > seq) && !revoke && !by_deadline && act != MERGE {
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
                    RESET => e.resource == format!("row:{}", doc.text("row")),
                    PATCH_APPLY => {
                        let anchors = said["anchors"]
                            .as_array()
                            .map(|a| !a.is_empty())
                            .unwrap_or(false);
                        let anchor_ok = !anchors || doc.batch.is_some();
                        anchor_ok
                            && doc.text("repo") == said["repo"].as_str().unwrap_or_default()
                            && doc.text("base") == said["base"].as_str().unwrap_or_default()
                            && doc.text("patch_sha256")
                                == said["patch_sha256"].as_str().unwrap_or_default()
                    }
                    MERGE => {
                        let repo = said["repo"].as_str().unwrap_or_default();
                        let pr = said["pr"].as_u64().unwrap_or(0);
                        let tree = doc.text("tree");
                        let tree_ok = tree.is_empty() || said["tree"].as_str() == Some(tree);
                        let pull_ok = doc.pulls().iter().any(|entry| {
                            super::owner::pin(entry)
                                .is_ok_and(|p| p.repo.eq_ignore_ascii_case(repo) && p.pr == pr)
                        });
                        tree_ok && pull_ok
                    }
                    _ => false,
                }
        });
        let spend_key = if act == MERGE {
            format!(
                "{id}:{}#{}",
                said["repo"].as_str().unwrap_or_default(),
                said["pr"].as_u64().unwrap_or(0)
            )
        } else {
            id.to_string()
        };
        if !covers || !spent.insert(spend_key) {
            problems.push(format!(
                "event {}: grant {id} does not cover this {act}",
                e.seq
            ));
        }
    }
    Ok((problems, batches))
}
