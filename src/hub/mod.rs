//! `stenio hub`: the shared work ledger (first release, local, no daemon).
//!
//! One SQLite database, written only by the engine, reached by every harness through the same CLI
//! and stdio MCP tools. The markdown backlogs stay the record of *items*; the ledger records *who
//! is working on what, what happened and what was asked*.
//!
//! Guarantees: claims are all-or-nothing `BEGIN IMMEDIATE` transactions, one live holder per
//! resource (a unique index), fence tokens only grow, an expired lease can be taken over and the
//! old fence is then refused, and every state change appends one hash-chained event. Limit: every
//! process of the same Unix user can open the file, so the chain detects edits, it does not
//! prevent them.

pub mod approve;
pub mod audit;
pub mod backup;
pub mod cli;
pub mod config;
pub mod digest;
pub mod dispatch;
pub mod doctor;
pub mod exclusions;
pub mod grant;
pub mod grant_cli;
mod grant_fixture;
#[cfg(test)]
mod grant_test;
pub mod guard;
pub mod hooks;
pub mod hygiene;
pub mod ledger;
pub mod mcp;
pub mod memory;
#[allow(
    clippy::too_many_arguments,
    clippy::collapsible_if,
    clippy::manual_is_multiple_of,
    reason = "merge.rs is a GATE-TRUST file an agent may not edit: its grant path stays 8-argument, its one collapsible `if` and its two modulo tests are left exactly as written"
)]
pub mod merge;
pub mod metrics;
mod notify;
pub mod owner;
pub mod quota;
pub mod receipt;
pub mod remote;
pub mod resource;
pub mod route;
mod schema;
mod selftest;
pub mod server;
pub mod signers;
pub mod skill;
pub mod spec;
pub mod store;
pub mod view;
pub mod wave_report;

use serde_json::{Map, Value, json};

pub use selftest::self_test_cases;

/// Reports an error the way every `stenio hub` CLI reports it: one JSON document on `--json`,
/// the message on stderr otherwise, and the error's own exit code.
pub fn report_error(err: &HubError, json: bool) -> i32 {
    if json {
        println!("{}", err.to_json());
    } else {
        eprintln!("{err}");
    }
    err.exit_code()
}

/// Why an operation did not happen.
#[derive(Debug, Clone)]
pub enum HubError {
    /// The ledger said no (exit 1).
    Refused(Box<Refusal>),
    /// The request itself is malformed (exit 2).
    Usage(String),
    /// The ledger cannot be read or written, so nothing may be assumed (exit 3).
    Store(String),
    /// The ledger asked for does not exist. An audit never creates what it was asked to check:
    /// an empty file would say "nothing is wrong" while nothing was looked at (exit 3).
    MissingStore(std::path::PathBuf),
}

#[derive(Debug, Clone)]
pub struct Refusal {
    pub code: &'static str,
    pub message: String,
    /// The command or action that resolves the refusal.
    pub next: String,
    pub extra: Map<String, Value>,
}

pub type HubResult<T> = Result<T, HubError>;

impl HubError {
    pub fn refused(
        code: &'static str,
        message: impl Into<String>,
        next: impl Into<String>,
    ) -> Self {
        HubError::Refused(Box::new(Refusal {
            code,
            message: message.into(),
            next: next.into(),
            extra: Map::new(),
        }))
    }

    /// Attaches a machine-readable field to a refusal; other errors are returned unchanged.
    pub fn with(mut self, key: &str, value: impl Into<Value>) -> Self {
        if let HubError::Refused(r) = &mut self {
            r.extra.insert(key.to_string(), value.into());
        }
        self
    }

    pub fn exit_code(&self) -> i32 {
        match self {
            HubError::Refused(_) => 1,
            HubError::Usage(_) => 2,
            HubError::Store(_) | HubError::MissingStore(_) => 3,
        }
    }

    pub fn code(&self) -> &str {
        match self {
            HubError::Refused(r) => r.code,
            HubError::Usage(_) => "usage",
            HubError::Store(_) => "store_unavailable",
            HubError::MissingStore(_) => "nothing_to_verify",
        }
    }

    pub fn to_json(&self) -> Value {
        match self {
            HubError::Refused(r) => {
                let mut out = r.extra.clone();
                out.insert("ok".into(), json!(false));
                out.insert("code".into(), json!(r.code));
                out.insert("message".into(), json!(r.message));
                out.insert("next".into(), json!(r.next));
                Value::Object(out)
            }
            HubError::Usage(m) => json!({"ok": false, "code": "usage", "message": m,
                "next": "stenio hub --help"}),
            HubError::Store(m) => json!({"ok": false, "code": "store_unavailable", "message": m,
                "next": "claim nothing; check `stenio hub audit` and the database path"}),
            HubError::MissingStore(path) => json!({"ok": false, "verdict": "UNKNOWN",
                "code": "nothing_to_verify", "path": path.display().to_string(),
                "message": format!("UNKNOWN: no ledger at {}: nothing to verify, and it was not created",
                    path.display()),
                "next": "run `stenio hub join` first, or audit the path you meant"}),
        }
    }
}

impl std::fmt::Display for HubError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HubError::Refused(r) => {
                write!(f, "refused [{}]: {}; next: {}", r.code, r.message, r.next)
            }
            HubError::Usage(m) => write!(f, "usage: {m}"),
            HubError::Store(m) => write!(f, "ledger unavailable: {m}"),
            HubError::MissingStore(path) => write!(
                f,
                "UNKNOWN: no ledger at {}: nothing to verify, and it was not created",
                path.display()
            ),
        }
    }
}

impl std::error::Error for HubError {}

impl From<rusqlite::Error> for HubError {
    fn from(e: rusqlite::Error) -> Self {
        HubError::Store(e.to_string())
    }
}

/// RFC 3339 (UTC, seconds) of a millisecond timestamp.
pub fn iso(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms)
        .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_default()
}

pub fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}
