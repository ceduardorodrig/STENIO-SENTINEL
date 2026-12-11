//! Backlog traceability audit — "every pending item has a single, traceable source".
//!
//! Mnemocine keeps the **active queue** of pending work in `mnemocine/backlog.md` and the
//! **history** of closed items in `mnemocine/backlog-archive.md`. The technical detail stays
//! in the area document, which declares its own *active* items in the frontmatter field
//! `pending: [HB-xxx]`. The index and the documents must agree — that contract is what
//! stops the index from rotting into a second, disconnected list. See
//! `mnemocine/guides/backlog-routine.md` for the weekly cadence.
//!
//! The split keeps the queue lean: only `open` / `in progress` / `blocked` live in the
//! index; a closed item moves to the archive (with its closing date) and its id leaves the
//! document's `pending:` list. A problem that comes back opens a **new** item linked to the
//! archived one through the `Recurrence` / `Recurred-by` pair — a verifiable, bidirectional
//! recurrence edge, so "this is the same problem again" is a fact, not a memory.
//!
//! Emitted rules:
//!   * `DOC-BACKLOG-DRIFT`          — the two sides disagree: a `Ref` points to a missing
//!     document, an *active* item's document does not declare it, a document declares an id
//!     the active queue does not contain, or it declares an *archived* id.
//!   * `HOMELAB-BACKLOG-MALFORMED`  — a row is not well-formed (missing `Ref`, an unknown
//!     severity, an invalid state) or a table has no recognizable header.
//!   * `HOMELAB-BACKLOG-LIFECYCLE`  — a closed item (`resolved` / `discarded`) records no
//!     closing date.
//!   * `HOMELAB-BACKLOG-STATE`      — an id lives in both files at once, or an item's state
//!     does not match its file (a closed state in the queue, an active state in the archive).
//!   * `DOC-BACKLOG-RECURRENCE`     — a `Recurrence` link and its `Recurred-by` twin do not
//!     agree: a recurring item must point at an *archived* item, and that archived item must
//!     point back at the open one.
//!   * `DOC-BACKLOG-QUEUE-PARITY`   — the `## 2. Queues` table of `governance/backlog-method.md`
//!     and the embedded registry disagree (queue, prefix, label or directory). Silent when the
//!     document or its table is absent: the rule reconciles two sources, it never invents one.
//!
//! Severity is adaptive: a drift on a 🔴 (critical) item is an **Error** and blocks the gate;
//! every other finding stays a **Warning** (visible, never silenced). Columns are resolved
//! from the table header, so the layout can grow (e.g. `Recurrence`) without touching the
//! engine.

/// The three values every `backlog` writer needs before it touches the queue: the parsed
/// arguments, the vault root, and the date its note carries (`--date`, else today). The `Args`
/// type belongs to each verb, which is why this is a macro and not a function.
macro_rules! write_preamble {
    ($ty:ty, $argv:expr) => {{
        let a = match <$ty>::try_parse_from($argv) {
            Ok(a) => a,
            Err(e) => return crate::util::usage_exit(&e),
        };
        let root = crate::opportunity::vault_root(a.path.as_deref());
        let date = a
            .date
            .clone()
            .unwrap_or_else(|| chrono::Local::now().format("%Y-%m-%d").to_string());
        (a, root, date)
    }};
}
pub(crate) use write_preamble;

pub mod artefact;
pub mod close;
pub mod close_from_pr;
pub mod close_wave;
pub mod covers;
pub mod drift;
pub mod ghost;
pub mod ids;
pub mod integrity;
pub mod merge;
pub mod mother;
pub mod note;
pub mod outside;
pub mod queue_index;
pub mod reopen;
pub mod repair_text;
pub mod set_state;
pub mod summary;
#[cfg(test)]
mod test_support;
#[cfg(test)]
mod wave_tests;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use colored::Colorize;

use crate::engine::Violation;
use crate::hub::guard;
use crate::rule::Severity;

#[allow(dead_code)]
pub struct BacklogReport {
    pub total_items: usize,
    pub messages: Vec<String>,
    pub violations: Vec<Violation>,
}

/// Active queue, relative to the mnemocine tree root.
pub(crate) const BACKLOG_REL: &str = "backlog.md";
/// History of closed items, relative to the mnemocine tree root.
pub(crate) const ARCHIVE_REL: &str = "backlog-archive.md";

/// States accepted by the governance table in the backlog header.
const VALID_STATES: [&str; 5] = ["open", "in progress", "resolved", "discarded", "blocked"];
/// States that mean "still in the active queue".
const ACTIVE_STATES: [&str; 3] = ["open", "in progress", "blocked"];
/// States that mean "belongs in the archive".
const CLOSED_STATES: [&str; 2] = ["resolved", "discarded"];

/// Canonical row layout, echoed in the malformed-row suggestion.
const ACTIVE_LAYOUT: &str = "| ID | Item | Ref | Sev | State | Origin | Recurrence |";
const ARCHIVE_LAYOUT: &str = "| ID | Item | Ref | Sev | State | Closed | Recurred-by |";

/// Column layout resolved from the table header (name → position).
#[derive(Clone)]
struct Columns {
    id: usize,
    item: Option<usize>,
    reference: usize,
    severity: usize,
    state: usize,
    recurrence: Option<usize>,
    recurred_by: Option<usize>,
}

/// A parsed backlog row.
struct Item {
    id: String,
    reference: Option<String>,
    severity: Severity,
    severity_known: bool,
    /// 🔴 or 🟠: a stale `pending:` link to this item blocks the gate.
    urgent: bool,
    state: String,
    recurrence: Vec<String>,
    recurred_by: Vec<String>,
    line: usize,
}

/// One parsed Markdown table (header-driven).
struct Table {
    columns: Option<Columns>,
    items: Vec<Item>,
    /// Rows carrying an `HB-` id that could not be parsed (no header / short row).
    orphans: Vec<(usize, String)>,
}

impl Table {
    fn empty() -> Self {
        Table {
            columns: None,
            items: Vec::new(),
            orphans: Vec::new(),
        }
    }
}

/// The network a sandboxed `stenio run` receives when it works a row of a queue.
///
/// `Code` is the shipped policy of a run: the public internet, and every internal destination
/// refused (`localhost`, the LAN, the tailnet, link-local and metadata addresses), apart from the
/// model endpoints the owner declares as `local_endpoints`. `Infrastructure` adds only the
/// endpoints the owner declares as `[[internal_endpoint]]` in `~/.config/stenio/run.toml`,
/// read-only unless the declaration says otherwise. With no declaration the two profiles are
/// identical, so marking a queue changes nothing on its own.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkProfile {
    /// The public internet; internal destinations are closed.
    #[default]
    Code,
    /// The public internet plus the endpoints the owner declares for infrastructure work.
    Infrastructure,
}

impl NetworkProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            NetworkProfile::Code => "code",
            NetworkProfile::Infrastructure => "infrastructure",
        }
    }
}

/// A backlog queue, declared in the embedded registry (`backlog-queues.toml`). All queues share
/// one lifecycle model; `linked` decides whether items are also traced both ways to the
/// documents they reference (`pending:` frontmatter). The homelab queue is linked; the product
/// queues (Hub, Miracena) keep their detail in the repository's own docs and are checked for
/// structure, lifecycle, state, recurrence and `Ref` resolution only.
#[derive(Clone, Debug, serde::Deserialize)]
pub(super) struct Queue {
    name: String,
    prefix: String,
    dir: String,
    #[serde(default)]
    requires: Option<String>,
    #[serde(default)]
    linked: bool,
    #[serde(default)]
    self_if_named: bool,
    /// The queue directory is mirrored to a public repository.
    #[serde(default)]
    published: bool,
    /// The network of a sandboxed run that works a row of this queue.
    #[serde(default)]
    network: NetworkProfile,
}

#[derive(serde::Deserialize)]
struct Registry {
    queue: Vec<Queue>,
}

/// The registry is compiled into the binary: the set of queues is versioned and reproducible
/// with the engine.
const REGISTRY_TOML: &str = include_str!("../backlog-queues.toml");

/// Template of a new queue (`stenio --backlog-new`); `{{NAME}}` and `{{PREFIX}}` are substituted.
const TEMPLATE_QUEUE: &str = include_str!("../templates/backlog.md.tpl");
const TEMPLATE_ARCHIVE: &str = include_str!("../templates/backlog-archive.md.tpl");

fn registry() -> Vec<Queue> {
    toml::from_str::<Registry>(REGISTRY_TOML)
        .map(|r| r.queue)
        .unwrap_or_default()
}

/// The network profile of a run that works `row`: the queue that owns the id decides, so a row
/// of an unregistered queue, a malformed id or no row at all keeps the closed internal network.
pub fn network_profile(row: Option<&str>) -> NetworkProfile {
    let Some(row) = row else {
        return NetworkProfile::Code;
    };
    let upper = row.trim().to_ascii_uppercase();
    registry()
        .into_iter()
        .find(|q| upper.starts_with(&q.prefix))
        .map(|q| q.network)
        .unwrap_or_default()
}

/// Prefix (with its dash) and directory of the first queue that receives `profile`. The probe
/// builds its temporary queue from this pair, so a change of registry layout needs no engine edit.
pub fn queue_with(profile: NetworkProfile) -> Option<(String, String)> {
    registry()
        .into_iter()
        .find(|q| q.network == profile)
        .map(|q| (q.prefix, q.dir))
}

/// The state of `id` in the active queue it belongs to, under `root`: `None` when no active queue
/// there holds that row. A closed row lives only in the archive, so it is never returned: it is
/// not work a run may claim.
pub fn active_row_state(root: &Path, id: &str) -> Option<String> {
    let (prefix, _) = id.split_once('-')?;
    let wanted = format!("{prefix}-");
    for q in queue_index::present_queues(root) {
        if !wanted.eq_ignore_ascii_case(&format!("{}-", q.prefix)) {
            continue;
        }
        let Ok(text) = fs::read_to_string(q.active()) else {
            continue;
        };
        let table = parse_table(&text, &wanted);
        if let Some(item) = table.items.iter().find(|i| i.id.eq_ignore_ascii_case(id)) {
            return Some(item.state.clone());
        }
    }
    None
}

/// True when a row in `state` is still being worked (in the active queue).
pub fn is_active_state(state: &str) -> bool {
    ACTIVE_STATES.contains(&state)
}

/// The flags of a backlog verb and the root they name, from one place: `--help` and `--version`
/// exit 0, a bad flag exits 2, and the root defaults to the vault found from the cwd. A usage
/// error is already printed, so the caller only returns the code.
pub fn start<T: clap::Parser>(
    argv: &[String],
    path: impl FnOnce(&T) -> &Option<PathBuf>,
) -> Result<(T, PathBuf), i32> {
    let args = crate::util::parse_cli::<T>(argv)?;
    let root = crate::opportunity::vault_root(path(&args).as_deref());
    Ok((args, root))
}

/// Directory of a queue under `repo_root`, if the audited path contains it.
fn resolve_queue_dir(repo_root: &Path, q: &Queue) -> Option<PathBuf> {
    if let Some(req) = &q.requires {
        if !repo_root.join(req).is_dir() {
            return None;
        }
    }
    let dir = repo_root.join(&q.dir);
    if dir.is_dir() {
        Some(dir)
    } else if q.self_if_named && repo_root.ends_with(&q.dir) {
        Some(repo_root.to_path_buf())
    } else {
        None
    }
}

/// Audits every registered queue whose `linked` flag equals `linked`, found under `repo_root`.
fn audit_registered(repo_root: &Path, linked: bool) -> BacklogReport {
    let mut report = silent();
    for q in registry().into_iter().filter(|q| q.linked == linked) {
        let Some(dir) = resolve_queue_dir(repo_root, &q) else {
            continue;
        };
        let part = audit_queue(repo_root, &dir, &q);
        report.total_items += part.total_items;
        report.messages.extend(part.messages);
        report.violations.extend(part.violations);
    }
    report
}

/// Audits the *linked* queues (the homelab one), traced bidirectionally to their documents. A
/// scope without such a tree or without an adopted index yields nothing — the rule is inert
/// until it has data.
pub fn audit_backlog(repo_root: &Path) -> BacklogReport {
    audit_registered(repo_root, true)
}

/// Audits the *product* queues (Hub, Miracena, ...): structure, lifecycle, state, recurrence and
/// `Ref` resolution. They keep their detail in the repository's own docs, so no `pending:`
/// declaration is required.
pub fn audit_product_queues(repo_root: &Path) -> BacklogReport {
    audit_registered(repo_root, false)
}

/// Cross-checks one queue and its archive. For a linked queue the check also runs against the
/// `pending:` frontmatter of every note, in both directions.
fn audit_queue(repo_root: &Path, base_dir: &Path, q: &Queue) -> BacklogReport {
    let active_path = base_dir.join(BACKLOG_REL);
    let Ok(active_content) = fs::read_to_string(&active_path) else {
        // The index is optional until adopted: nothing to cross-check yet.
        return silent();
    };
    let active_display = display_path(&active_path, repo_root);

    let archive_path = base_dir.join(ARCHIVE_REL);
    let archive_content = fs::read_to_string(&archive_path).ok();
    let archive_display = display_path(&archive_path, repo_root);

    let active = parse_table(&active_content, &q.prefix);
    let archive = match archive_content.as_deref() {
        Some(content) => parse_table(content, &q.prefix),
        None => Table::empty(),
    };

    let active_ids: BTreeSet<&str> = active.items.iter().map(|item| item.id.as_str()).collect();
    let archive_ids: BTreeSet<&str> = archive.items.iter().map(|item| item.id.as_str()).collect();
    let active_by_id: BTreeMap<&str, &Item> = active
        .items
        .iter()
        .map(|item| (item.id.as_str(), item))
        .collect();
    let archive_by_id: BTreeMap<&str, &Item> = archive
        .items
        .iter()
        .map(|item| (item.id.as_str(), item))
        .collect();

    let mut violations = Vec::new();

    // ── R0. The tables themselves: an id row with no usable header ───────────
    violations.extend(report_orphans(&active_display, &active));
    violations.extend(report_orphans(&archive_display, &archive));

    // ── R1..R3. The active queue ─────────────────────────────────────────────
    for item in &active.items {
        violations.extend(check_row(
            &active_display,
            &active_content,
            item,
            ACTIVE_LAYOUT,
        ));
        violations.extend(crate::opportunity::check_format(
            &active_display,
            row_at(&active_content, item.line),
            &item.id,
            item.line,
        ));
        if CLOSED_STATES.contains(&item.state.as_str()) {
            push_state_mismatch(
                &mut violations,
                &active_display,
                item,
                format!(
                    "Backlog item {} is '{}' but lives in the active queue ({}).",
                    item.id, item.state, BACKLOG_REL
                ),
                format!(
                    "Move the row to {} and drop its id from the document's `pending:` list.",
                    ARCHIVE_REL
                ),
            );
        }
        violations.extend(check_forward(
            &q.prefix,
            repo_root,
            base_dir,
            &active_display,
            item,
            q.linked,
        ));

        // R5a. A recurring item must point at an archived item that points back.
        for target in &item.recurrence {
            match archive_by_id.get(target.as_str()) {
                None => violations.push(recurrence_violation(
                    &active_display,
                    item,
                    format!(
                        "Backlog item {} declares 'Recurrence: {}', but {} is not in {}.",
                        item.id, target, target, ARCHIVE_REL
                    ),
                    format!(
                        "Point the Recurrence at an archived item, or drop it if {} is not a recurrence.",
                        target
                    ),
                )),
                Some(archived) => {
                    if !archived.recurred_by.iter().any(|id| id == &item.id) {
                        violations.push(recurrence_violation(
                            &active_display,
                            item,
                            format!(
                                "Backlog item {} recurs from {}, but {} does not carry 'Recurred-by: {}'.",
                                item.id, target, target, item.id
                            ),
                            format!("Add 'Recurred-by: {}' to the {} row.", item.id, target),
                        ));
                    }
                }
            }
        }
    }

    // ── The archive (history) ────────────────────────────────────────────────
    for item in &archive.items {
        let archive_text = archive_content.as_deref().unwrap_or_default();
        violations.extend(check_row(
            &archive_display,
            archive_text,
            item,
            ARCHIVE_LAYOUT,
        ));
        if ACTIVE_STATES.contains(&item.state.as_str()) {
            push_state_mismatch(
                &mut violations,
                &archive_display,
                item,
                format!(
                    "Archived item {} is '{}' (an active state).",
                    item.id, item.state
                ),
                format!(
                    "Move the row back to {} while the item is still open.",
                    BACKLOG_REL
                ),
            );
        }
        // The Ref stays informational here — but it must still resolve.
        violations.extend(check_forward(
            &q.prefix,
            repo_root,
            base_dir,
            &archive_display,
            item,
            false,
        ));

        // R5b. A `Recurred-by` target must be an active item that points back.
        for target in &item.recurred_by {
            match active_by_id.get(target.as_str()) {
                None => violations.push(recurrence_violation(
                    &archive_display,
                    item,
                    format!(
                        "Archived item {} declares 'Recurred-by: {}', but {} is not in the active queue.",
                        item.id, target, target
                    ),
                    format!("Point Recurred-by at an open item, or drop it if {} never recurred.", item.id),
                )),
                Some(open) => {
                    if !open.recurrence.iter().any(|id| id == &item.id) {
                        violations.push(recurrence_violation(
                            &archive_display,
                            item,
                            format!(
                                "Archived item {} was recurred by {}, but {} does not declare 'Recurrence: {}'.",
                                item.id, target, target, item.id
                            ),
                            format!("Add 'Recurrence: {}' to the {} row.", item.id, target),
                        ));
                    }
                }
            }
        }
    }

    // ── R4. The tables as data: identity, shape and cross-references ────────
    violations.extend(integrity::audit(
        repo_root,
        q,
        integrity::File {
            display: &active_display,
            content: &active_content,
        },
        integrity::File {
            display: &archive_display,
            content: archive_content.as_deref().unwrap_or_default(),
        },
    ));

    // ── R6. Reverse direction: a document may only declare *active* ids ──────
    // Only linked queues declare `pending:` in documents; the product queues skip this walk.
    let documents: Vec<PathBuf> = if q.linked {
        crate::baseline::build_file_walker(base_dir).collect()
    } else {
        Vec::new()
    };
    for path in documents {
        let path_str = path.to_string_lossy().to_string();
        if path_str.contains("/.stversions/") || path_str.contains("/.smart-env/") {
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) != Some("md") {
            continue;
        }
        let Ok(doc) = fs::read_to_string(&path) else {
            continue;
        };
        for id in parse_pending(&doc, &q.prefix) {
            if active_ids.contains(id.as_str()) {
                continue;
            }
            let (message, suggestion) = if archive_ids.contains(id.as_str()) {
                (
                    format!(
                        "Document declares 'pending: [{}]', but {} is archived — the active queue no longer lists it.",
                        id, id
                    ),
                    format!(
                        "Remove {} from this document's `pending:` list (the archive keeps the history).",
                        id
                    ),
                )
            } else {
                (
                    format!(
                        "Document declares 'pending: [{}]', but {} is not an item in the backlog.",
                        id, id
                    ),
                    format!(
                        "Open {} in {} or remove the stale declaration.",
                        id, BACKLOG_REL
                    ),
                )
            };
            let urgent = archive_by_id
                .get(id.as_str())
                .is_some_and(|item| item.urgent);
            violations.push(Violation {
                rule_id: "DOC-BACKLOG-DRIFT".to_string(),
                rule_name: "Backlog Traceability Drift".to_string(),
                severity: if urgent {
                    Severity::Error
                } else {
                    Severity::Warning
                },
                file_path: display_path(&path, repo_root),
                line_number: 1,
                snippet: id.clone(),
                message,
                suggestion: Some(suggestion),
            });
        }
    }

    let mut messages = Vec::new();
    if violations.is_empty() {
        let how = if q.linked {
            "traced bidirectionally to their documents"
        } else {
            "well-formed"
        };
        messages.push(format!(
            "✅ {} active {}* backlog item(s) {} ({} archived).",
            active.items.len(),
            q.prefix,
            how,
            archive.items.len()
        ));
    } else {
        messages.push(format!(
            "⚠️ {} backlog issue(s) across {} active {}* item(s).",
            violations.len(),
            active.items.len(),
            q.prefix
        ));
    }

    BacklogReport {
        total_items: active.items.len(),
        messages,
        violations,
    }
}

fn silent() -> BacklogReport {
    BacklogReport {
        total_items: 0,
        messages: Vec::new(),
        violations: Vec::new(),
    }
}

/// Flags `HB-` rows that could not be parsed because the table header is missing or the row
/// is short — so a broken table never degrades into a silent "zero items" pass.
fn report_orphans(display: &str, table: &Table) -> Vec<Violation> {
    let reason = if table.columns.is_none() {
        "the table header is missing or unrecognized"
    } else {
        "the row is shorter than the header"
    };
    table
        .orphans
        .iter()
        .map(|(line, id)| Violation {
            rule_id: "HOMELAB-BACKLOG-MALFORMED".to_string(),
            rule_name: "Malformed Backlog Item".to_string(),
            severity: Severity::Warning,
            file_path: display.to_string(),
            line_number: *line,
            snippet: id.clone(),
            message: format!("Backlog item {} could not be parsed: {}.", id, reason),
            suggestion: Some(format!(
                "Restore the table header ('{}' or '{}') and keep every row aligned to it.",
                ACTIVE_LAYOUT, ARCHIVE_LAYOUT
            )),
        })
        .collect()
}

/// R1/R2 — structural integrity (malformed row) and lifecycle (closing date).
fn check_row(display: &str, content: &str, item: &Item, layout: &str) -> Vec<Violation> {
    let mut found = Vec::new();
    let state_ok = VALID_STATES.contains(&item.state.as_str());
    if item.reference.is_none() || !item.severity_known || !state_ok {
        let mut missing = Vec::new();
        if item.reference.is_none() {
            missing.push("Ref");
        }
        if !item.severity_known {
            missing.push("Severity");
        }
        if !state_ok {
            missing.push("State");
        }
        found.push(Violation {
            rule_id: "HOMELAB-BACKLOG-MALFORMED".to_string(),
            rule_name: "Malformed Backlog Item".to_string(),
            severity: Severity::Warning,
            file_path: display.to_string(),
            line_number: item.line,
            snippet: item.id.clone(),
            message: format!(
                "Backlog item {} is incomplete or invalid (missing {}).",
                item.id,
                missing.join(", ")
            ),
            suggestion: Some(format!(
                "Use the row layout '{}' with a resolvable Ref, a 🔴/🟡/🔵/💡 severity and a valid state.",
                layout
            )),
        });
    }

    if CLOSED_STATES.contains(&item.state.as_str()) && !has_iso_date(row_at(content, item.line)) {
        found.push(Violation {
            rule_id: "HOMELAB-BACKLOG-LIFECYCLE".to_string(),
            rule_name: "Backlog Item Missing Closing Date".to_string(),
            severity: Severity::Warning,
            file_path: display.to_string(),
            line_number: item.line,
            snippet: item.id.clone(),
            message: format!(
                "Backlog item {} is closed ('{}') but records no closing date (YYYY-MM-DD).",
                item.id, item.state
            ),
            suggestion: Some(
                "Record the resolution date (e.g. '2026-10-12 — fixed by #123') in the row."
                    .to_string(),
            ),
        });
    }
    found
}

/// R3 — forward direction: the `Ref` resolves, and (for an active item) the document
/// declares the item in its `pending:` frontmatter.
fn check_forward(
    prefix: &str,
    repo_root: &Path,
    base_dir: &Path,
    index_display: &str,
    item: &Item,
    require_pending: bool,
) -> Vec<Violation> {
    let mut found = Vec::new();
    let Some(reference) = &item.reference else {
        return found;
    };
    let target = base_dir.join(reference.trim_start_matches("./"));
    // A Ref ending in '/' names a directory (GB-138); any other Ref must be a file.
    let resolves = target.is_file() || (reference.ends_with('/') && target.is_dir());
    if !resolves {
        found.push(Violation {
            rule_id: "DOC-BACKLOG-DRIFT".to_string(),
            rule_name: "Backlog Traceability Drift".to_string(),
            severity: item.severity,
            file_path: index_display.to_string(),
            line_number: item.line,
            snippet: item.id.clone(),
            message: format!(
                "Backlog item {} points to '{}', which does not exist (tried '{}').",
                item.id,
                reference,
                display_path(&target, repo_root)
            ),
            suggestion: Some(
                "Fix the Ref to an existing document, or remove the item.".to_string(),
            ),
        });
        return found;
    }
    if !require_pending {
        return found;
    }
    let Ok(doc) = fs::read_to_string(&target) else {
        return found;
    };
    let declares_item = parse_pending(&doc, prefix)
        .iter()
        .any(|declared| declared == &item.id);
    if !declares_item {
        found.push(Violation {
            rule_id: "DOC-BACKLOG-DRIFT".to_string(),
            rule_name: "Backlog Traceability Drift".to_string(),
            severity: item.severity,
            file_path: display_path(&target, repo_root),
            line_number: 1,
            snippet: item.id.clone(),
            message: format!(
                "Backlog item {} references this document, but its frontmatter does not declare 'pending: [{}]'.",
                item.id, item.id
            ),
            suggestion: Some(format!(
                "Add 'pending: [{}]' to the frontmatter of this document.",
                item.id
            )),
        });
    }
    found
}

/// Records one state mismatch of `item` against the document that holds it.
fn push_state_mismatch(
    out: &mut Vec<Violation>,
    display: &str,
    item: &Item,
    message: String,
    suggestion: String,
) {
    out.push(state_violation(display, item, message, suggestion));
}

fn state_violation(display: &str, item: &Item, message: String, suggestion: String) -> Violation {
    Violation {
        rule_id: "HOMELAB-BACKLOG-STATE".to_string(),
        rule_name: "Backlog Item State Mismatch".to_string(),
        severity: Severity::Warning,
        file_path: display.to_string(),
        line_number: item.line,
        snippet: item.id.clone(),
        message,
        suggestion: Some(suggestion),
    }
}

fn recurrence_violation(
    display: &str,
    item: &Item,
    message: String,
    suggestion: String,
) -> Violation {
    Violation {
        rule_id: "DOC-BACKLOG-RECURRENCE".to_string(),
        rule_name: "Backlog Recurrence Link Drift".to_string(),
        severity: item.severity,
        file_path: display.to_string(),
        line_number: item.line,
        snippet: item.id.clone(),
        message,
        suggestion: Some(suggestion),
    }
}

fn row_at(content: &str, line: usize) -> &str {
    content.lines().nth(line.saturating_sub(1)).unwrap_or("")
}

/// Splits a Markdown table row into its trimmed cells (`| a | b |` → `["a", "b"]`).
fn split_row(line: &str) -> Vec<String> {
    integrity::cells(line)
}

/// Normalizes a header cell for comparison (`**Ref**` → `ref`).
/// The normalised header of the table that governs `lines[at]`: the nearest one above the row.
/// A row with no header above it is refused, because nothing can be written without one.
fn governing_header(lines: &[String], at: usize, id: &str) -> Result<Vec<String>, String> {
    lines[..at]
        .iter()
        .rev()
        .map(|l| integrity::cells(l))
        .find(|c| c.first().is_some_and(|f| normalize_header(f) == "id"))
        .map(|c| c.iter().map(|h| normalize_header(h)).collect())
        .ok_or_else(|| format!("{id}: no table header above the row; nothing written"))
}

fn normalize_header(cell: &str) -> String {
    cell.trim()
        .trim_matches(|c: char| c == '*' || c == '`' || c.is_whitespace())
        .to_lowercase()
}

/// Position of the first header cell matching any of `names`.
fn header_index(cells: &[String], names: &[&str]) -> Option<usize> {
    cells.iter().position(|cell| {
        let key = normalize_header(cell);
        names.iter().any(|name| key == *name)
    })
}

/// Resolves the column layout from a header row; `None` when a mandatory column is absent.
fn resolve_columns(header: &[String]) -> Option<Columns> {
    Some(Columns {
        id: header_index(header, &["id"])?,
        item: header_index(header, &["item"]),
        reference: header_index(header, &["ref"])?,
        severity: header_index(header, &["sev", "severity", "severidade"])?,
        state: header_index(header, &["state", "estado"])?,
        recurrence: header_index(header, &["recurrence", "recorrência", "recorrencia"]),
        recurred_by: header_index(header, &["recurred-by", "recurred by", "recorrido por"]),
    })
}

/// Extracts `HB-123` from a (possibly bolded) ID cell, tolerating surrounding `**`.
fn extract_id(cell: &str, prefix: &str) -> Option<String> {
    let cleaned = cell.trim_matches(|c: char| c == '*' || c.is_whitespace());
    let digits = cleaned.strip_prefix(prefix)?;
    if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) {
        Some(cleaned.to_string())
    } else {
        None
    }
}

/// Extracts every `HB-123` token from a cell (`↻ HB-007` → `["HB-007"]`).
fn extract_ids(cell: &str, prefix: &str) -> Vec<String> {
    let mut ids = Vec::new();
    let needle = prefix.as_bytes();
    let bytes = cell.as_bytes();
    let mut i = 0;
    while i + needle.len() <= bytes.len() {
        if &bytes[i..i + needle.len()] == needle {
            let start = i + needle.len();
            let mut end = start;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            if end > start {
                if let Some(digits) = cell.get(start..end) {
                    ids.push(format!("{prefix}{digits}"));
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }
    ids
}

/// Every row id that `text` presents, in file order and without repeats: the first cell of each
/// table line that names one. What a queue file holds is its rows, so two versions of the same
/// file are compared by these ids and not by their bytes.
pub(crate) fn ids_in(text: &str, prefix: &str) -> Vec<String> {
    let prefix = format!("{prefix}-");
    let mut ids: Vec<String> = Vec::new();
    for line in text.lines() {
        let cells = split_row(line);
        let Some(id) = cells.first().and_then(|cell| extract_id(cell, &prefix)) else {
            continue;
        };
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    ids
}

/// Extracts the target of a Markdown link cell (`[text](target)`).
fn extract_link(cell: &str) -> Option<String> {
    let open = cell.find("](")?;
    let rest = &cell[open + 2..];
    let close = rest.find(')')?;
    let target = rest[..close].split('#').next().unwrap_or("").trim();
    if target.is_empty() {
        None
    } else {
        Some(target.to_string())
    }
}

/// Maps the severity emoji to a rule severity; `false` when unrecognized.
fn parse_severity(cell: &str) -> (Severity, bool) {
    if cell.contains('🔴') {
        (Severity::Error, true)
    } else if ['🟠', '🟡', '🟢', '🔵', '💡']
        .iter()
        .any(|glyph| cell.contains(*glyph))
    {
        (Severity::Warning, true)
    } else {
        (Severity::Warning, false)
    }
}

/// Canonical state of a table cell. Accepts the English words (homelab) and the status glyphs
/// of the Hub documentation standard (⏳ open, 🏗 in progress, ⏸ blocked, ✅ resolved,
/// ✗ discarded), so every queue shares one lifecycle model.
fn normalize_state(cell: &str) -> String {
    for (glyph, state) in [
        ('⏳', "open"),
        ('🏗', "in progress"),
        ('⏸', "blocked"),
        ('✅', "resolved"),
        ('✗', "discarded"),
    ] {
        if cell.contains(glyph) {
            return state.to_string();
        }
    }
    cell.to_lowercase()
}

/// Parses a backlog table (header-driven): the column layout is resolved from the header row,
/// so the layout can grow (e.g. `Recurrence`) without an engine change.
fn parse_table(content: &str, prefix: &str) -> Table {
    let lines: Vec<&str> = content.lines().collect();
    let header = lines.iter().enumerate().find_map(|(idx, line)| {
        let cells = split_row(line);
        let is_header = cells
            .first()
            .map(|cell| normalize_header(cell) == "id")
            .unwrap_or(false);
        if is_header { Some((idx, cells)) } else { None }
    });

    let Some((header_idx, header_cells)) = header else {
        return Table {
            columns: None,
            items: Vec::new(),
            orphans: collect_orphans(&lines, prefix),
        };
    };
    let Some(columns) = resolve_columns(&header_cells) else {
        return Table {
            columns: None,
            items: Vec::new(),
            orphans: collect_orphans(&lines, prefix),
        };
    };

    let mut items = Vec::new();
    let mut orphans = Vec::new();
    for (idx, line) in lines.iter().enumerate().skip(header_idx + 1) {
        let cells = split_row(line);
        let Some(id) = cells
            .get(columns.id)
            .and_then(|cell| extract_id(cell, prefix))
        else {
            if let Some(id) = cells.first().and_then(|cell| extract_id(cell, prefix)) {
                orphans.push((idx + 1, id));
            }
            continue;
        };
        let (severity, severity_known) = cells
            .get(columns.severity)
            .map(|cell| parse_severity(cell))
            .unwrap_or((Severity::Warning, false));
        items.push(Item {
            id,
            reference: cells
                .get(columns.reference)
                .and_then(|cell| extract_link(cell)),
            severity,
            severity_known,
            urgent: cells
                .get(columns.severity)
                .is_some_and(|cell| cell.contains('🔴') || cell.contains('🟠')),
            state: cells
                .get(columns.state)
                .map(|cell| normalize_state(cell))
                .unwrap_or_default(),
            recurrence: column_ids(&cells, columns.recurrence, prefix),
            recurred_by: column_ids(&cells, columns.recurred_by, prefix),
            line: idx + 1,
        });
    }

    Table {
        columns: Some(columns),
        items,
        orphans,
    }
}

/// Reads the `HB-` tokens of an optional link column.
fn column_ids(cells: &[String], column: Option<usize>, prefix: &str) -> Vec<String> {
    column
        .and_then(|idx| cells.get(idx))
        .map(|cell| extract_ids(cell, prefix))
        .unwrap_or_default()
}

/// Rows carrying an `HB-` id in their first cell (candidates for a header-less table).
fn collect_orphans(lines: &[&str], prefix: &str) -> Vec<(usize, String)> {
    lines
        .iter()
        .enumerate()
        .filter_map(|(idx, line)| {
            let cells = split_row(line);
            let id = cells.first().and_then(|cell| extract_id(cell, prefix))?;
            Some((idx + 1, id))
        })
        .collect()
}

/// Next free id of a queue, looking at the id cells of the active file **and** the archive (an
/// id is never reused). Ids quoted in prose do not count, and a row far outside the series
/// (`BACKLOG-ID-CONTIGUOUS`) does not drag the allocator with it.
pub fn next_id_in(prefix: &str, texts: &[&str]) -> String {
    let p = prefix.trim_end_matches('-').to_uppercase();
    let used: BTreeSet<u32> = texts
        .iter()
        .flat_map(|t| integrity::id_numbers(t, &p))
        .collect();
    let top = match integrity::first_outlier(&used) {
        Some((top, _)) => top,
        None => used.iter().next_back().copied().unwrap_or(0),
    };
    let mut next = top + 1;
    while used.contains(&next) {
        next += 1;
    }
    format!("{p}-{next:03}")
}

/// `stenio --backlog --next-id MB`: the next free id of the queue with that prefix.
pub fn next_id(repo_root: &Path, prefix: &str) -> Result<String, String> {
    let wanted = prefix.trim_end_matches('-').to_uppercase();
    let q = registry()
        .into_iter()
        .find(|q| q.prefix.trim_end_matches('-').eq_ignore_ascii_case(&wanted))
        .ok_or_else(|| format!("no queue with prefix '{wanted}' in backlog-queues.toml"))?;
    let dir = resolve_queue_dir(repo_root, &q)
        .ok_or_else(|| format!("queue {wanted} not found under {}", repo_root.display()))?;
    let active = fs::read_to_string(dir.join(BACKLOG_REL))
        .map_err(|e| format!("cannot read the active file: {e}"))?;
    let archive = fs::read_to_string(dir.join(ARCHIVE_REL)).unwrap_or_default();
    Ok(next_id_in(&wanted, &[&active, &archive]))
}

/// Adds `id` to the `pending:` list of a document's frontmatter, touching nothing else.
/// None when the document has no frontmatter or uses a block list (left for a human).
pub fn add_pending(doc: &str, id: &str) -> Option<String> {
    let rest = doc.strip_prefix("---")?;
    let end = rest.find("\n---")?;
    let (front, tail) = rest.split_at(end);
    let mut lines: Vec<String> = front.split('\n').map(str::to_string).collect();
    match lines
        .iter()
        .position(|l| l.trim_start().starts_with("pending:"))
    {
        Some(i) => {
            let open = lines[i].find('[')?;
            let close = lines[i].rfind(']')?;
            if close < open {
                return None;
            }
            let inner = lines[i][open + 1..close].trim().to_string();
            if inner.split(',').any(|t| t.trim() == id) {
                return Some(doc.to_string());
            }
            let sep = if inner.is_empty() { "" } else { ", " };
            lines[i] = format!(
                "{}{}{}{}{}",
                lines[i][..close].trim_end(),
                sep,
                id,
                "",
                &lines[i][close..]
            );
        }
        None => lines.push(format!("pending: [{id}]")),
    }
    Some(format!("---{}{}", lines.join("\n"), tail))
}

/// Removes `ids` from the inline `pending:` list of a document's frontmatter, touching nothing
/// else. The document comes back unchanged when it declares none of them; `None` when one of them
/// sits in a block-style list (left for a human).
pub fn remove_pending(doc: &str, ids: &[String]) -> Option<String> {
    let Some(rest) = doc.strip_prefix("---") else {
        return Some(doc.to_string());
    };
    let Some(end) = rest.find("\n---") else {
        return Some(doc.to_string());
    };
    let (front, tail) = rest.split_at(end);
    let mut lines: Vec<String> = front.split('\n').map(str::to_string).collect();
    let Some(i) = lines.iter().position(|l| l.starts_with("pending:")) else {
        return Some(doc.to_string());
    };
    let wanted = |t: &str| {
        let t = t.trim().trim_matches(['"', '\'']);
        ids.iter().any(|id| id == t)
    };
    let (Some(open), Some(close)) = (lines[i].find('['), lines[i].rfind(']')) else {
        let block = lines[i + 1..]
            .iter()
            .map_while(|l| l.trim_start().strip_prefix("- "))
            .any(wanted);
        return (!block).then(|| doc.to_string());
    };
    if close < open {
        return None;
    }
    let inner = &lines[i][open + 1..close];
    if !inner.split(',').any(wanted) {
        return Some(doc.to_string());
    }
    let kept: Vec<&str> = inner
        .split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty() && !wanted(t))
        .collect();
    lines[i] = format!(
        "{}{}{}",
        &lines[i][..=open],
        kept.join(", "),
        &lines[i][close..]
    );
    Some(format!("---{}{}", lines.join("\n"), tail))
}

/// `--backlog --fix`: adds the missing ids to the `pending:` frontmatter of the referenced
/// documents and removes archived ids from every `pending:` list (GB-252).
/// Returns (documents changed, ids that need a human).
pub fn fix_drift(repo_root: &Path) -> (usize, Vec<String>) {
    let (mut changed, mut manual) = (0usize, Vec::new());
    for q in registry().into_iter().filter(|q| q.linked) {
        let Some(dir) = resolve_queue_dir(repo_root, &q) else {
            continue;
        };
        let report = audit_queue(repo_root, &dir, &q);
        for v in report.violations.iter().filter(|v| {
            v.rule_id == "DOC-BACKLOG-DRIFT"
                && v.message.contains("but ")
                && v.message.contains("is archived")
        }) {
            let path = repo_root.join(&v.file_path);
            let stale = [v.snippet.clone()];
            match fs::read_to_string(&path)
                .ok()
                .and_then(|d| remove_pending(&d, &stale).map(|n| (d, n)))
            {
                Some((d, n)) if d != n && fs::write(&path, &n).is_ok() => changed += 1,
                Some(_) => {}
                None => manual.push(format!("{} ({})", v.snippet, v.file_path)),
            }
        }
        for v in report
            .violations
            .iter()
            .filter(|v| v.rule_id == "DOC-BACKLOG-DRIFT" && v.message.contains("does not declare"))
        {
            let path = repo_root.join(&v.file_path);
            let Ok(doc) = fs::read_to_string(&path) else {
                manual.push(format!("{} ({})", v.snippet, v.file_path));
                continue;
            };
            match add_pending(&doc, &v.snippet) {
                Some(new) if new != doc && fs::write(&path, &new).is_ok() => changed += 1,
                Some(_) => {}
                None => manual.push(format!("{} ({})", v.snippet, v.file_path)),
            }
        }
    }
    (changed, manual)
}

// ─────────────────────────────────────────────────────────────────────────────────────────
// Queue registry × method-document parity (`DOC-BACKLOG-QUEUE-PARITY`, GB-066)
// ─────────────────────────────────────────────────────────────────────────────────────────

/// The method document carrying the human-readable queue table. The registry is the machine
/// source; the table is what a person reads, and the two were renamed apart by hand once.
const QUEUE_DOC_REL: &str = "governance/backlog-method.md";

/// Rule id of the parity check between the embedded registry and that table.
pub const QUEUE_DOC_RULE_ID: &str = "DOC-BACKLOG-QUEUE-PARITY";

/// One row of the `## 2. Queues` table, already normalised for comparison.
struct DocQueueRow {
    label: String,
    prefix: String,
    dir: String,
    line: usize,
    raw: String,
}

/// Strips the Markdown decoration a documentation table legitimately carries: backticks around a
/// value, bold markers, and a link whose visible text is the value (`[x](y)` becomes `x`).
fn clean_cell(cell: &str) -> String {
    let mut value = cell.trim().to_string();
    let link = match (value.find('['), value.find("](")) {
        (Some(open), Some(close)) if open < close => Some((open, close)),
        _ => None,
    };
    if let Some((open, close)) = link {
        let tail = value[close + 2..].to_string();
        if let Some(end) = tail.find(')') {
            value = format!("{}{}", &value[open + 1..close], &tail[end + 1..]);
        }
    }
    value.replace('`', "").replace("**", "").trim().to_string()
}

/// Directory the table's `Location` cell points at. The table names the queue's *index file*
/// (`mnemocine/backlog.md`) and hides the out-of-vault Hub root behind the `<hub>/` placeholder,
/// while the registry stores the directory only (`dir`). Tolerated and normalised away: the
/// placeholders of `clean_cell`, a leading `./`, a leading `<hub>/`, a trailing `/backlog.md`
/// and trailing slashes. `requires` has no counterpart in the table (the registry uses it to
/// recognise a repository root), so it is deliberately not compared.
fn doc_location_dir(location: &str) -> String {
    // The trailing slash may close the directory (`mnemocine/`) or the file (`…/backlog.md/`),
    // so it is removed before the index file is peeled off and again after it.
    let mut path = clean_cell(location).trim_end_matches('/').to_string();
    if let Some(rest) = path.strip_prefix("./") {
        path = rest.to_string();
    }
    if path.to_ascii_lowercase().starts_with("<hub>/") {
        path = path["<hub>/".len()..].to_string();
    }
    if let Some(head) = path.strip_suffix("backlog.md") {
        path = head.to_string();
    }
    path.trim_end_matches('/').to_string()
}

/// Reads the `## 2. Queues` table: the header must be `| Queue | Prefix | Location | ...`, the
/// separator row is skipped and columns are taken by position inside that fixed header. Anything
/// that does not look like that table yields `None` — the rule is inert instead of guessing, so a
/// reshaped document can never manufacture drift. Returns the header line plus the rows.
fn parse_queue_doc(content: &str) -> Option<(usize, Vec<DocQueueRow>)> {
    let lines: Vec<&str> = content.lines().collect();
    let header = lines.iter().position(|line| {
        let cells: Vec<String> = split_row(line)
            .iter()
            .map(|cell| clean_cell(cell).to_ascii_lowercase())
            .collect();
        cells.len() >= 3
            && cells.first().map(|c| c == "queue").unwrap_or(false)
            && cells.get(1).map(|c| c == "prefix").unwrap_or(false)
            && cells.iter().skip(2).any(|c| c.starts_with("location"))
    })?;

    let mut rows = Vec::new();
    for (offset, line) in lines.iter().enumerate().skip(header + 1) {
        let trimmed = line.trim();
        if !trimmed.starts_with('|') {
            break;
        }
        let cells: Vec<String> = split_row(trimmed)
            .iter()
            .map(|cell| clean_cell(cell))
            .collect();
        if cells
            .iter()
            .all(|c| c.is_empty() || c.chars().all(|ch| ch == '-' || ch == ':'))
        {
            continue;
        }
        if cells.len() < 3 {
            continue;
        }
        rows.push(DocQueueRow {
            label: cells[0].clone(),
            prefix: cells[1].trim().to_ascii_uppercase(),
            dir: doc_location_dir(&cells[2]),
            line: offset + 1,
            raw: trimmed.to_string(),
        });
    }
    if rows.is_empty() {
        None
    } else {
        Some((header + 1, rows))
    }
}

fn queue_doc_violation(
    line: usize,
    snippet: &str,
    message: String,
    suggestion: String,
) -> Violation {
    Violation {
        rule_id: QUEUE_DOC_RULE_ID.to_string(),
        rule_name: "Backlog Queue Registry / Method Doc Parity".to_string(),
        severity: Severity::Error,
        file_path: QUEUE_DOC_REL.to_string(),
        line_number: line,
        snippet: snippet.to_string(),
        message,
        suggestion: Some(suggestion),
    }
}

/// Reconciles the embedded registry with the `## 2. Queues` table of `backlog-method.md`, queue by
/// queue. A queue of either side that the other does not declare, a prefix that disagrees, a label
/// that is not the registry `name`, and a location that is not the registry `dir` are all Errors:
/// the table is the human reading aid, so it must not fork the vocabulary the engine prints.
/// Silent (no violation, no guess) when the document or its table is absent — product repositories
/// carry neither, and a reshaped table must not invent drift.
pub fn audit_queue_doc(repo_root: &Path) -> Vec<Violation> {
    let Ok(content) = fs::read_to_string(repo_root.join(QUEUE_DOC_REL)) else {
        return Vec::new();
    };
    let Some((header_line, rows)) = parse_queue_doc(&content) else {
        return Vec::new();
    };

    let mut violations = Vec::new();
    let mut claimed = vec![false; rows.len()];

    for q in registry() {
        let wanted = q.prefix.trim().to_ascii_uppercase();
        let by_prefix = rows
            .iter()
            .enumerate()
            .position(|(i, r)| !claimed[i] && r.prefix == wanted);
        // A row whose label is the registry name but whose prefix drifted is still that queue:
        // matching by label first would hide the prefix, so the prefix wins and the label is the
        // fallback that turns "missing + extra" into one honest finding.
        let found = by_prefix.or_else(|| {
            rows.iter()
                .enumerate()
                .position(|(i, r)| !claimed[i] && r.label.eq_ignore_ascii_case(&q.name))
        });
        let Some(idx) = found else {
            violations.push(queue_doc_violation(
                header_line,
                "",
                format!(
                    "queue '{}' ({}) is declared in backlog-queues.toml but missing from the queue table of backlog-method.md",
                    q.name, q.prefix
                ),
                format!(
                    "Add a row `| {} | `{}` | `<dir>/backlog.md` | ...` with the registry values (dir `{}`).",
                    q.name, q.prefix, q.dir
                ),
            ));
            continue;
        };
        claimed[idx] = true;
        let row = &rows[idx];

        if by_prefix.is_none() {
            violations.push(queue_doc_violation(
                row.line,
                &row.raw,
                format!(
                    "prefix differs: the table says '{}' for '{}' while backlog-queues.toml declares '{}'",
                    row.prefix, q.name, q.prefix
                ),
                format!("Use `{}` in the table, exactly as the registry declares it.", q.prefix),
            ));
        }
        if !row.label.eq_ignore_ascii_case(&q.name) {
            violations.push(queue_doc_violation(
                row.line,
                &row.raw,
                format!(
                    "label differs: the table says '{}' while the registry name is '{}'",
                    row.label, q.name
                ),
                format!(
                    "Rename the table cell to '{}' (the label `stenio --backlog` prints).",
                    q.name
                ),
            ));
        }
        if row.dir != q.dir.trim_end_matches('/') {
            violations.push(queue_doc_violation(
                row.line,
                &row.raw,
                format!(
                    "location differs: the table points at '{}' while the registry dir is '{}'",
                    row.dir, q.dir
                ),
                format!(
                    "Point the Location cell at '{}/backlog.md'.",
                    q.dir.trim_end_matches('/')
                ),
            ));
        }
    }

    for (i, row) in rows.iter().enumerate() {
        if claimed[i] {
            continue;
        }
        violations.push(queue_doc_violation(
            row.line,
            &row.raw,
            format!(
                "the queue table lists '{}' ({}) but backlog-queues.toml does not declare it",
                row.label, row.prefix
            ),
            "Register the queue in backlog-queues.toml and rebuild the engine, or remove the row."
                .to_string(),
        ));
    }

    violations
}

/// A §2 row in the shape `backlog-method.md` renders: backticks around the values, the index file
/// as `Location`, and `<hub>/` for the out-of-vault Hub root.
fn queue_doc_row(label: &str, q: &Queue) -> String {
    let location = if q.requires.is_some() {
        format!("<hub>/{}/backlog.md", q.dir)
    } else {
        format!("{}/backlog.md", q.dir)
    };
    format!("| {label} | `{}` | `{location}` | no | English |", q.prefix)
}

/// Builds the self-test fixture: the `## 2. Queues` table generated from the embedded registry, so
/// the clean case is in parity by construction and only the requested mutation (`rename` one
/// queue's label, `drop` a prefix, `extra` row) introduces drift. The caller removes the directory.
fn queue_doc_fixture(
    tag: &str,
    rename: Option<(&str, &str)>,
    drop: Option<&str>,
    extra: bool,
) -> Option<PathBuf> {
    let mut rows = Vec::new();
    for q in registry() {
        if drop == Some(q.prefix.as_str()) {
            continue;
        }
        let label = match rename {
            Some((prefix, new_label)) if prefix == q.prefix => new_label.to_string(),
            _ => q.name.clone(),
        };
        rows.push(queue_doc_row(&label, &q));
    }
    if extra {
        rows.push("| phantom | `ZZ-` | `phantom/backlog.md` | no | English |".to_string());
    }
    let doc = format!(
        "# Backlog Method (canonical)\n\n## 2. Queues\n\n| Queue | Prefix | Location | Traced to docs (`linked`) | Language |\n|---|---|---|---|---|\n{}\n\nPersonal work belongs to the homelab queue (`HB-`).\n",
        rows.join("\n")
    );
    let root = std::env::temp_dir().join(format!("stenio-queuedoc-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let dir = root.join("governance");
    fs::create_dir_all(&dir).ok()?;
    fs::write(dir.join("backlog-method.md"), doc).ok()?;
    Some(root)
}

pub fn self_test_cases() -> Vec<(String, bool)> {
    let doc = "---\ntags: [a]\npending: [HB-001]\nkind: x\n---\n# Body\npending: [HB-999]\n";
    let bare = "---\ntags: [a]\n---\nbody\n";
    // Parity fixtures: the clean table is generated from the registry (parity by construction)
    // and the drifted one renames a single queue label, the exact shape GB-066 was born from.
    let clean = queue_doc_fixture("self-good", None, None, false);
    let drifted = queue_doc_fixture("self-bad", Some(("SB-", "hub")), None, false);
    let parity_silent = clean
        .as_deref()
        .map(|root| audit_queue_doc(root).is_empty())
        .unwrap_or(false);
    let parity_fires = drifted
        .as_deref()
        .map(|root| {
            audit_queue_doc(root)
                .iter()
                .any(|v| v.rule_id == QUEUE_DOC_RULE_ID && v.message.contains("label differs"))
        })
        .unwrap_or(false);
    for root in [&clean, &drifted].into_iter().flatten() {
        let _ = fs::remove_dir_all(root);
    }
    vec![
        (
            "backlog next-id spans the archive".to_string(),
            next_id_in("MB", &["| MB-029 |", "| MB-031 |", "MB-9"]) == "MB-032"
                && next_id_in("GB-", &["x"]) == "GB-001",
        ),
        (
            "backlog fix adds only the id".to_string(),
            add_pending(doc, "HB-002").as_deref()
                == Some(
                    "---\ntags: [a]\npending: [HB-001, HB-002]\nkind: x\n---\n# Body\npending: [HB-999]\n",
                )
                && add_pending(bare, "HB-002").as_deref()
                    == Some("---\ntags: [a]\npending: [HB-002]\n---\nbody\n")
                && add_pending("no frontmatter", "HB-002").is_none(),
        ),
        (
            "backlog queue doc parity is silent when the table matches".to_string(),
            parity_silent,
        ),
        (
            "backlog queue doc parity fires on a drifted label".to_string(),
            parity_fires,
        ),
    ]
}

/// Reads the `pending: [HB-xxx, ...]` list from a document's frontmatter only.
fn parse_pending(content: &str, prefix: &str) -> Vec<String> {
    let mut ids = Vec::new();
    let Some(rest) = content.strip_prefix("---") else {
        return ids;
    };
    let Some(end) = rest.find("\n---") else {
        return ids;
    };
    for line in rest[..end].lines() {
        let Some(value) = line.trim().strip_prefix("pending:") else {
            continue;
        };
        for token in value.split(|c: char| c == '[' || c == ']' || c == ',') {
            let candidate = token.trim();
            if extract_id(candidate, prefix).is_some() {
                ids.push(candidate.to_string());
            }
        }
    }
    ids
}

/// Cheap ISO-8601 (`YYYY-MM-DD`) detector over a raw row.
fn has_iso_date(row: &str) -> bool {
    let bytes = row.as_bytes();
    bytes.windows(10).any(|w| {
        w[0].is_ascii_digit()
            && w[1].is_ascii_digit()
            && w[2].is_ascii_digit()
            && w[3].is_ascii_digit()
            && w[4] == b'-'
            && w[5].is_ascii_digit()
            && w[6].is_ascii_digit()
            && w[7] == b'-'
            && w[8].is_ascii_digit()
            && w[9].is_ascii_digit()
    })
}

fn display_path(path: &Path, repo_root: &Path) -> String {
    path.strip_prefix(repo_root)
        .unwrap_or(path)
        .to_string_lossy()
        .to_string()
}

// ── Shared pipeline of the queue-writing verbs (`close`, `reopen`) ──────────

/// The two files of one queue, as a plan read them.
pub(super) struct QueueRead {
    pub queue: Queue,
    pub dir: PathBuf,
    pub active: merge::Snapshot,
    pub active_lines: Vec<String>,
    pub archive: merge::Snapshot,
    pub archive_lines: Vec<String>,
}

/// One queue's files and the row operations a plan holds for them, loaded once per batch.
/// A reopen rewrites a row (its tombstone) and appends another; only a close drops rows, and it
/// keeps its own loader, so this struct carries no `remove`.
pub(super) struct QueueFiles {
    pub read: QueueRead,
    /// Rows the write rewrites in place (a reopen's tombstone).
    pub replace: Vec<merge::RowOp>,
    /// Rows the write appends (a close's archive row, a reopen's live row).
    pub append: Vec<merge::RowOp>,
}

impl QueueFiles {
    fn new(read: QueueRead) -> Self {
        Self {
            read,
            replace: Vec::new(),
            append: Vec::new(),
        }
    }
}

/// The files of the queue that owns `id`, read once and kept in `files` for the rest of the plan.
pub(super) fn files_for<'a>(
    root: &Path,
    files: &'a mut BTreeMap<String, QueueFiles>,
    id: &str,
) -> Result<&'a mut QueueFiles, String> {
    let q = queue_of(id)?;
    if !files.contains_key(&q.prefix) {
        files.insert(q.prefix.clone(), QueueFiles::new(read_queue(root, id)?));
    }
    files
        .get_mut(&q.prefix)
        .ok_or_else(|| format!("{id}: queue not loaded"))
}

/// The queue that owns `id`, by its registry prefix.
pub(super) fn queue_of(id: &str) -> Result<Queue, String> {
    registry()
        .into_iter()
        .find(|q| extract_id(id, &q.prefix).is_some())
        .ok_or_else(|| format!("{id}: no queue has this prefix (backlog-queues.toml)"))
}

/// Reads both files of the queue that owns `id`; a queue dir the tree does not hold is refused.
pub(super) fn read_queue(root: &Path, id: &str) -> Result<QueueRead, String> {
    let q = queue_of(id)?;
    let dir = resolve_queue_dir(root, &q)
        .ok_or_else(|| format!("{id}: queue {} not found under {}", q.name, root.display()))?;
    let active = merge::Snapshot::read(&dir.join(BACKLOG_REL))?;
    let archive = merge::Snapshot::read(&dir.join(ARCHIVE_REL))?;
    Ok(QueueRead {
        active_lines: active.text.split('\n').map(str::to_string).collect(),
        archive_lines: archive.text.split('\n').map(str::to_string).collect(),
        active,
        archive,
        queue: q,
        dir,
    })
}

/// The cells of the row at `at`, refused when they do not match the header that governs it.
pub(super) fn row_cells(
    lines: &[String],
    at: usize,
    header: &[String],
    id: &str,
) -> Result<Vec<String>, String> {
    let row = integrity::cells(&lines[at]);
    if row.len() != header.len() {
        return Err(format!(
            "{id}: line {} has {} cells, the header has {} (an unescaped '|'?); fix the row first; nothing written",
            at + 1,
            row.len(),
            header.len()
        ));
    }
    Ok(row)
}

/// The single row of `id` in `lines`: a missing row says `absent`, several rows name their lines
/// under `file` (the document, when the caller's message names one).
pub(super) fn one_row(
    lines: &[String],
    id: &str,
    prefix: &str,
    file: Option<&str>,
    absent: String,
) -> Result<usize, String> {
    match close::rows_of(lines, id, prefix).as_slice() {
        [one] => Ok(*one),
        [] => Err(absent),
        many => {
            let locs: Vec<String> = many.iter().map(|i| (i + 1).to_string()).collect();
            let scope = file.map(|f| format!(" of {f}")).unwrap_or_default();
            Err(format!(
                "{id} identifies {} rows{scope} (lines {}): renumber first; nothing written",
                many.len(),
                locs.join(", ")
            ))
        }
    }
}

/// The queue prefix of `id` as the verbs spell it (`GB`), or the refusal text.
pub(super) fn prefix_of(id: &str) -> Result<String, String> {
    queue_of(id).map(|q| q.prefix.trim_end_matches('-').to_uppercase())
}

/// Reads `path` as text and as lines, refusing with the path that could not be read.
pub(super) fn read_lines(path: &Path) -> Result<(String, Vec<String>), String> {
    let text =
        fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let lines = text.split('\n').map(str::to_string).collect();
    Ok((text, lines))
}

/// The active queue file of `q`: its path, text and lines, and the single row `id` names in it.
pub(super) fn active_row(
    root: &Path,
    q: &Queue,
    id: &str,
) -> Result<(PathBuf, String, Vec<String>, usize), String> {
    let dir = resolve_queue_dir(root, q)
        .ok_or_else(|| format!("{id}: queue {} not found under {}", q.name, root.display()))?;
    let path = dir.join(BACKLOG_REL);
    let (before, lines) = read_lines(&path)?;
    let at = one_row(
        &lines,
        id,
        &q.prefix,
        Some(BACKLOG_REL),
        ids::absent(id, BACKLOG_REL, &[&before]),
    )?;
    Ok((path, before, lines, at))
}

/// Runs `write` under the guard of `prefix`, the shape every single-row verb shares.
pub(super) fn guarded_row<T>(
    root: &Path,
    prefix: &str,
    worker: Option<&str>,
    dry_run: bool,
    write: impl FnOnce() -> Result<(T, guard::Written), String>,
) -> crate::hub::HubResult<T> {
    guard::guarded(root, &[prefix.to_string()], worker, dry_run, write)
}

/// Commits one planned row change unless this is a dry run, printing the merge note it raises.
pub(super) fn commit_planned(
    snapshot: &merge::Snapshot,
    id: &str,
    expect: &str,
    row: &str,
    dry_run: bool,
) -> Result<guard::Written, String> {
    if !dry_run && let Some(note) = replace_row(snapshot, id, expect, row)? {
        println!("{note}");
    }
    Ok(written_row(id, snapshot, dry_run))
}

/// The canonical id, or the exit code of a command line that cannot name one.
pub(super) fn canonical_id(raw: &str) -> Result<String, i32> {
    ids::canonical(raw).map_err(|e| {
        eprintln!("{e}");
        1
    })
}

/// The canonical id and its queue prefix, or the exit code of a refused command line.
pub(super) fn id_and_prefix(raw: &str) -> Result<(String, String), i32> {
    let id = canonical_id(raw)?;
    let prefix = prefix_of(&id).map_err(|e| {
        eprintln!("{e}");
        1
    })?;
    Ok((id, prefix))
}

/// Applies one row replacement and returns the merge's note when the file moved meanwhile.
pub(super) fn replace_row(
    snapshot: &merge::Snapshot,
    id: &str,
    expect: &str,
    row: &str,
) -> Result<Option<String>, String> {
    let op = merge::RowOp::Replace {
        id: id.to_string(),
        expect: expect.to_string(),
        new: row.to_string(),
    };
    merge::commit(snapshot, &merge::Rewrite::rows(vec![op])).map(|m| m.note())
}

/// What one row write reports to the ledger: the row, and its file only when it wrote.
pub(super) fn written_row(id: &str, snapshot: &merge::Snapshot, dry_run: bool) -> guard::Written {
    guard::Written {
        rows: vec![id.to_string()],
        files: if dry_run {
            Vec::new()
        } else {
            vec![snapshot.path.clone()]
        },
    }
}

/// Plans and commits one row change inside the guard: the body every single-row verb shares.
pub(super) fn guarded_change<T>(
    root: &Path,
    prefix: &str,
    worker: Option<&str>,
    dry_run: bool,
    plan: impl FnOnce() -> Result<T, String>,
    id: &str,
    fields: fn(&T) -> (&merge::Snapshot, &str, &str),
) -> crate::hub::HubResult<T> {
    guarded_row(root, prefix, worker, dry_run, || {
        let change = plan()?;
        let (snapshot, expect, row) = fields(&change);
        let written = commit_planned(snapshot, id, expect, row, dry_run)?;
        Ok((change, written))
    })
}

/// Runs a guarded verb and turns its result into the exit code, printing a refusal as it is.
pub(super) fn finish<T>(res: crate::hub::HubResult<T>, done: impl FnOnce(T) -> i32) -> i32 {
    match res {
        Ok(value) => done(value),
        Err(e) => {
            eprintln!("{}", guard::failure_text(&e));
            e.exit_code()
        }
    }
}

/// The vault root and the working date of a queue verb: today when the flag is absent.
pub(super) fn root_and_date(path: Option<&Path>, date: Option<String>) -> (PathBuf, String) {
    (
        crate::opportunity::vault_root(path),
        date.unwrap_or_else(|| chrono::Local::now().format("%Y-%m-%d").to_string()),
    )
}

/// The queue prefixes of a batch of ids, sorted and deduplicated.
pub(super) fn prefixes_of<'a>(ids: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut prefixes: Vec<String> = ids
        .filter_map(|id| id.split_once('-'))
        .map(|(prefix, _)| prefix.trim().to_uppercase())
        .collect();
    prefixes.sort();
    prefixes.dedup();
    prefixes
}

/// Refuses when another worker holds a `backlog:<prefix>:write` claim; prints it and returns the
/// exit code the caller must return.
pub(super) fn refuse_held(root: &Path, prefixes: &[String], worker: Option<&str>) -> Option<i32> {
    guard::guarded(root, prefixes, worker, true, || {
        Ok(((), guard::Written::default()))
    })
    .err()
    .map(|e| {
        eprintln!("{}", guard::failure_text(&e));
        e.exit_code()
    })
}

/// Refuses when a queue file was changed outside the engine; prints it and returns the exit code.
pub(super) fn refuse_outside(root: &Path, prefixes: &[String]) -> Option<i32> {
    outside::refuse_changed(root, prefixes).err().map(|e| {
        eprintln!("{e}");
        e.exit_code()
    })
}

/// What a queue-writing plan exposes to the shared write and report.
pub(super) trait QueuePlan {
    fn rows(&self) -> &[(String, String)];
    fn changes(&self) -> &[close::Change];
    fn warnings(&self) -> &[String];
    fn queues(&self) -> &[(Queue, PathBuf)];
    /// The check lines a verb prints before its rows; a reopen has none.
    fn checks(&self) -> &[String] {
        &[]
    }
}

/// Implements [`QueuePlan`] for a plan whose fields carry the shared report shape.
macro_rules! queue_plan {
    ($plan:ty) => {
        impl super::QueuePlan for $plan {
            fn rows(&self) -> &[(String, String)] {
                &self.rows
            }
            fn changes(&self) -> &[Change] {
                &self.changes
            }
            fn warnings(&self) -> &[String] {
                &self.warnings
            }
            fn queues(&self) -> &[(Queue, PathBuf)] {
                &self.queues
            }
            fn checks(&self) -> &[String] {
                &self.checks
            }
        }
    };
}
pub(super) use queue_plan;

/// The arguments of a queue verb that name the tree and the working date.
pub(super) trait QueueArgs: clap::Parser {
    fn path(&self) -> Option<&Path>;
    fn date(&self) -> Option<String>;
    fn worker(&self) -> Option<&str>;
}

/// Implements [`QueueArgs`] for an argument struct with `path` and `date` fields.
macro_rules! queue_args {
    ($args:ty) => {
        impl super::QueueArgs for $args {
            fn path(&self) -> Option<&Path> {
                self.path.as_deref()
            }
            fn date(&self) -> Option<String> {
                self.date.clone()
            }
            fn worker(&self) -> Option<&str> {
                self.worker.as_deref()
            }
        }
    };
}
pub(super) use queue_args;

/// Everything a queue verb does before it writes: the parsed arguments, the vault root, the
/// working date, the batch and the prefixes of the queues it touches. The error is printed here.
type QueueStart<A, T> = (A, PathBuf, String, Vec<T>, Vec<String>);

/// Reads and validates what a queue verb needs; see [`QueueStart`].
pub(super) fn head<A: QueueArgs, T>(
    argv: &[String],
    collect: impl FnOnce(&A) -> Result<Vec<T>, String>,
    id_of: impl Fn(&T) -> String,
) -> Result<QueueStart<A, T>, i32> {
    let a = A::try_parse_from(argv).map_err(|e| crate::util::usage_exit(&e))?;
    let (root, date) = root_and_date(a.path(), a.date());
    let items = collect(&a).map_err(|e| {
        eprintln!("{e}");
        1
    })?;
    let ids: Vec<String> = items.iter().map(id_of).collect();
    let prefixes = prefixes_of(ids.iter().map(String::as_str));
    // A queue another worker holds is said before anything else.
    if let Some(code) = refuse_held(&root, &prefixes, a.worker()) {
        return Err(code);
    }
    Ok((a, root, date, items, prefixes))
}

/// The queue files a plan writes, as `guard::Written` records them: only those that changed.
pub(super) fn written_files(changes: &[close::Change]) -> Vec<PathBuf> {
    changes
        .iter()
        .filter(|c| c.before != c.after)
        .map(|c| c.path.clone())
        .collect()
}

/// Plans and applies one write under the queue lock. On a refusal it prints the reason and
/// returns the exit code the caller must return; the plan and its report notes come back on
/// success, and a dry run writes nothing.
pub(super) fn commit<P: QueuePlan>(
    root: &Path,
    prefixes: &[String],
    worker: Option<&str>,
    dry_run: bool,
    plan: impl FnOnce() -> Result<P, String>,
    apply: impl FnOnce(&P) -> Result<Vec<String>, String>,
) -> Result<(P, Vec<String>), i32> {
    let written = guard::guarded(root, prefixes, worker, dry_run, || {
        let p = plan()?;
        let notes = if dry_run { Vec::new() } else { apply(&p)? };
        let changed = guard::Written {
            rows: p.rows().iter().map(|(id, _)| id.clone()).collect(),
            files: written_files(p.changes()),
        };
        Ok(((p, notes), changed))
    });
    written.map_err(|e| {
        eprintln!("{}", guard::failure_text(&e));
        e.exit_code()
    })
}

/// Prints what a queue-writing verb did: every note, the check lines, the rows it moved (with
/// `extra` as per-row lines), the files it wrote, the warnings, and the audit findings on those
/// rows. Returns the number of findings so the caller can print its own footer.
pub(super) fn print_report<P: QueuePlan>(
    root: &Path,
    verb: &str,
    dry_run: bool,
    notes: &[String],
    plan: &P,
    extra: impl Fn(&str) -> Vec<String>,
) -> usize {
    for note in notes {
        println!("{note}");
    }
    for line in plan.checks() {
        println!("check {line}");
    }
    for (id, row) in plan.rows() {
        println!("{verb} {id}");
        for line in extra(id) {
            println!("{line}");
        }
        if dry_run {
            println!("  {row}");
        }
    }
    for c in plan.changes().iter().filter(|c| c.before != c.after) {
        let how = if dry_run { "would write" } else { "wrote" };
        println!("{how} {}", c.path.display());
    }
    for w in plan.warnings() {
        println!("warning: {w}");
    }
    if dry_run {
        return 0;
    }
    let mut open = 0usize;
    for (q, dir) in plan.queues() {
        let audit = audit_queue(root, dir, q);
        for v in audit
            .violations
            .iter()
            .filter(|v| plan.rows().iter().any(|(id, _)| v.snippet == *id))
        {
            open += 1;
            println!(
                "audit: [{}] {}:{} {}",
                v.rule_id, v.file_path, v.line_number, v.message
            );
        }
    }
    open
}

// ── CLI mode: `stenio --backlog [--search <term>]` ──────────────────────────

/// Prints every registered queue found under the path (active items and archive size). With a
/// search term, it greps **both** files of each queue, so a problem that already happened shows
/// up — the dynamic half of the recurrence contract (`Recurrence` ↔ `Recurred-by` is the
/// verifiable half).
pub fn run_backlog_report(repo_root: &Path, search: Option<&str>) {
    crate::baseline::print_banner("StenioSentinel — Backlog: Active Queues & History");

    let found: Vec<(Queue, PathBuf)> = registry()
        .into_iter()
        .filter_map(|q| resolve_queue_dir(repo_root, &q).map(|dir| (q, dir)))
        .filter(|(_, dir)| dir.join(BACKLOG_REL).is_file())
        .collect();
    if found.is_empty() {
        println!(
            "   {}",
            "No backlog queue under this path (see backlog-queues.toml).".yellow()
        );
        return;
    }

    for (q, dir) in &found {
        let active_content = fs::read_to_string(dir.join(BACKLOG_REL)).unwrap_or_default();
        let archive_content = fs::read_to_string(dir.join(ARCHIVE_REL)).unwrap_or_default();

        if let Some(term) = search {
            println!("   {}", format!("[{} {}]", q.name, q.prefix).white().bold());
            print_backlog_search(&active_content, &archive_content, term, &q.prefix);
            continue;
        }

        let active = parse_table(&active_content, &q.prefix);
        let archive = parse_table(&archive_content, &q.prefix);
        println!(
            "   {} {}",
            format!("{} ({}) — active queue:", q.name, q.prefix)
                .white()
                .bold(),
            format!(
                "{} item(s), {} archived",
                active.items.len(),
                archive.items.len()
            )
            .dimmed()
        );
        print_queue(&active, &active_content);
        println!();
    }
    if search.is_none() {
        for line in crate::docrules::english_debt::totals(repo_root) {
            println!("   {line}");
        }
        println!(
            "   {}",
            "Tip: --backlog --search <term> greps every queue and its archive (find recurrences)."
                .dimmed()
        );
    }
}

/// `stenio --backlog-new <PREFIX> --path <dir>`: scaffolds a new queue (`backlog.md` +
/// `backlog-archive.md`) from the embedded templates and prints the registry entry to add.
/// Never overwrites an existing file. Returns `Err` with a human-readable reason on refusal.
pub fn scaffold_queue(
    prefix: &str,
    dir: &Path,
    name: Option<&str>,
) -> Result<Vec<PathBuf>, String> {
    let valid = prefix.len() >= 3
        && prefix.len() <= 5
        && prefix.ends_with('-')
        && prefix[..prefix.len() - 1]
            .chars()
            .all(|c| c.is_ascii_uppercase());
    if !valid {
        return Err(format!(
            "invalid prefix '{prefix}': use 2-4 capital letters and a dash (e.g. TB-)"
        ));
    }
    if registry().iter().any(|q| q.prefix == prefix) {
        return Err(format!("prefix '{prefix}' is already in the registry"));
    }
    let label = name.map(str::to_string).unwrap_or_else(|| {
        dir.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("Project")
            .to_string()
    });
    fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let mut written = Vec::new();
    for (file, template) in [
        (BACKLOG_REL, TEMPLATE_QUEUE),
        (ARCHIVE_REL, TEMPLATE_ARCHIVE),
    ] {
        let target = dir.join(file);
        if target.exists() {
            return Err(format!(
                "{} already exists; refusing to overwrite",
                target.display()
            ));
        }
        let body = template
            .replace("{{NAME}}", &label)
            .replace("{{PREFIX}}", prefix);
        fs::write(&target, body).map_err(|e| format!("cannot write {}: {e}", target.display()))?;
        written.push(target);
    }
    Ok(written)
}

/// Lists the parsed rows with their severity marker, one-line summary and state.
fn print_queue(table: &Table, content: &str) {
    if table.items.is_empty() {
        println!("     {}", "(empty — nothing pending)".dimmed());
        return;
    }
    for item in &table.items {
        let cells = split_row(row_at(content, item.line));
        let cell = |column: Option<usize>| {
            column
                .and_then(|idx| cells.get(idx))
                .cloned()
                .unwrap_or_default()
        };
        let marker = cell(table.columns.as_ref().map(|columns| columns.severity));
        let summary = cell(table.columns.as_ref().and_then(|columns| columns.item));
        println!(
            "     {} {}  {}  {}",
            marker,
            item.id.bold(),
            summary.dimmed(),
            format!("[{}]", item.state).cyan()
        );
    }
}

/// Greps both tables for a term, tagging each hit with its file — a hit in both files is a
/// recurrence.
fn print_backlog_search(active: &str, archive: &str, term: &str, prefix: &str) {
    let needle = term.to_lowercase();
    let mut hits = 0usize;
    for (label, content) in [("active", active), ("archived", archive)] {
        for line in content.lines() {
            let is_item = split_row(line)
                .first()
                .and_then(|cell| extract_id(cell, prefix))
                .is_some();
            if is_item && line.to_lowercase().contains(&needle) {
                hits += 1;
                println!("   {} {}", format!("[{label}]").cyan(), line.trim());
            }
        }
    }
    println!();
    if hits == 0 {
        println!(
            "   {}",
            format!("No backlog row matches '{term}'.").dimmed()
        );
    } else {
        println!(
            "   {}",
            format!(
                "{hits} match(es). A hit in both files is a recurrence — open a new item with 'Recurrence: <archived id>'."
            )
            .dimmed()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_item_rows_and_ignores_header() {
        let content = "| ID | Item | Ref | Sev | State | Origin |\n\
                       |---|---|---|---|---|---|\n\
                       | **HB-001** | disk | [`servers/a.md`](servers/a.md) | 🔴 | open | 2026-10-08 |";
        let table = parse_table(content, "HB-");
        assert_eq!(table.items.len(), 1);
        assert_eq!(table.items[0].id, "HB-001");
        assert_eq!(table.items[0].reference.as_deref(), Some("servers/a.md"));
        assert_eq!(table.items[0].severity, Severity::Error);
        assert_eq!(table.items[0].state, "open");
        assert!(table.orphans.is_empty());
    }

    #[test]
    fn resolves_columns_by_header_name_not_position() {
        // The Recurrence column is optional; a missing header column is not a failure.
        let content = "| ID | Item | Ref | Sev | State | Origin | Recurrence |\n\
                       |---|---|---|---|---|---|---|\n\
                       | **HB-019** | flapping | [`servers/a.md`](servers/a.md) | 🔵 | open | 2026-10-12 | ↻ HB-007 |";
        let table = parse_table(content, "HB-");
        assert_eq!(table.items[0].recurrence, vec!["HB-007".to_string()]);
        assert!(table.items[0].recurred_by.is_empty());
    }

    #[test]
    fn extracts_recurred_by_from_archive_rows() {
        let content = "| ID | Item | Ref | Sev | State | Closed | Recurred-by |\n\
                       |---|---|---|---|---|---|---|\n\
                       | **HB-007** | eno1 drops | [`servers/a.md`](servers/a.md) | 🔵 | resolved | 2026-10-12 | HB-019 |";
        let table = parse_table(content, "HB-");
        assert_eq!(table.items[0].recurred_by, vec!["HB-019".to_string()]);
    }

    #[test]
    fn headerless_table_reports_orphans_not_silence() {
        let content =
            "| **HB-001** | disk | [`servers/a.md`](servers/a.md) | 🔴 | open | 2026-10-08 |";
        let table = parse_table(content, "HB-");
        assert!(table.items.is_empty());
        assert_eq!(table.orphans.len(), 1);
    }

    #[test]
    fn critical_severity_is_blocking_and_others_are_not() {
        assert_eq!(parse_severity("🔴"), (Severity::Error, true));
        assert_eq!(parse_severity("🟡"), (Severity::Warning, true));
        assert_eq!(parse_severity("n/a"), (Severity::Warning, false));
    }

    #[test]
    fn reads_pending_from_frontmatter_only() {
        let doc =
            "---\ntags: [homelab]\npending: [HB-001, HB-009]\n---\n\n# Body\npending: [HB-999]\n";
        assert_eq!(
            parse_pending(doc, "HB-"),
            vec!["HB-001".to_string(), "HB-009".to_string()]
        );
    }

    #[test]
    fn lifecycle_date_is_detected() {
        assert!(has_iso_date(
            "| **HB-003** | x | y | 🔵 | resolved | 2026-10-12 — done |"
        ));
        assert!(!has_iso_date(
            "| **HB-003** | x | y | 🔵 | resolved | later |"
        ));
    }

    #[test]
    fn malformed_id_is_rejected() {
        assert_eq!(extract_id("**HB-12**", "HB-"), Some("HB-12".to_string()));
        assert_eq!(extract_id("ID", "HB-"), None);
        assert_eq!(extract_id("**HB-abc**", "HB-"), None);
    }

    #[test]
    fn prefix_is_configurable_and_isolated() {
        assert_eq!(extract_id("**SB-012**", "SB-"), Some("SB-012".to_string()));
        assert_eq!(extract_id("**SB-012**", "HB-"), None);
        assert_eq!(
            extract_ids("↻ SB-003 and HB-001", "SB-"),
            vec!["SB-003".to_string()]
        );
    }

    #[test]
    fn status_glyphs_map_to_canonical_states() {
        assert_eq!(normalize_state("⏳"), "open");
        assert_eq!(normalize_state("🏗"), "in progress");
        assert_eq!(normalize_state("⏸"), "blocked");
        assert_eq!(normalize_state("✅"), "resolved");
        assert_eq!(normalize_state("✗"), "discarded");
        assert_eq!(normalize_state("Open"), "open");
    }

    #[test]
    fn hub_severity_glyphs_are_recognized() {
        assert_eq!(parse_severity("🟠"), (Severity::Warning, true));
        assert_eq!(parse_severity("🟢"), (Severity::Warning, true));
        assert_eq!(parse_severity("🔴"), (Severity::Error, true));
    }

    #[test]
    fn portuguese_headers_resolve_to_the_same_columns() {
        let content = "| ID | Item | Ref | Severidade | Estado | Origem | Recorrência |\n\
                       |---|---|---|---|---|---|---|\n\
                       | **SB-001** | x | [a](a.md) | 🟠 | ⏳ | 2026-10-30 | ↻ SB-000 |";
        let table = parse_table(content, "SB-");
        assert_eq!(table.items.len(), 1);
        assert_eq!(table.items[0].state, "open");
        assert_eq!(table.items[0].recurrence, vec!["SB-000".to_string()]);
    }

    /// A product queue (Hub-style) is audited for structure and lifecycle but is not required
    /// to be declared in a document's `pending:` frontmatter.
    #[test]
    fn product_queue_needs_no_pending_declaration() {
        let root = std::env::temp_dir().join(format!("stenio-backlog-test-{}", std::process::id()));
        let docs = root.join("docs");
        let created =
            fs::create_dir_all(root.join("app")).is_ok() && fs::create_dir_all(&docs).is_ok();
        assert!(created);
        let wrote = fs::write(docs.join("area.md"), "# area\n").is_ok()
            && fs::write(
                docs.join("backlog.md"),
                "| ID | Item | Ref | Sev | State | Origin | Recurrence |\n\
                 |---|---|---|---|---|---|---|\n\
                 | **SB-001** | x | [area](area.md) | 🟠 | ⏳ | 2026-10-30 | — |\n",
            )
            .is_ok()
            && fs::write(
                docs.join("backlog-archive.md"),
                "| ID | Item | Ref | Sev | State | Closed | Recurred-by |\n|---|---|---|---|---|---|---|\n",
            )
            .is_ok();
        assert!(wrote);

        let report = audit_product_queues(&root);
        let _ = fs::remove_dir_all(&root);

        assert_eq!(report.total_items, 1);
        assert!(
            report.violations.is_empty(),
            "unexpected: {}",
            report.violations.len()
        );
    }

    #[test]
    fn embedded_registry_parses_with_unique_prefixes() {
        let queues = registry();
        assert!(
            queues.len() >= 3,
            "registry must declare the HB/SB/MB queues"
        );
        let mut prefixes: Vec<&str> = queues.iter().map(|q| q.prefix.as_str()).collect();
        prefixes.sort_unstable();
        prefixes.dedup();
        assert_eq!(
            prefixes.len(),
            queues.len(),
            "queue prefixes must be unique"
        );
        assert!(
            queues
                .iter()
                .all(|q| q.prefix.ends_with('-') && !q.dir.is_empty())
        );
        // Canonical names are lowercase (owner decision 2026-11-05): the label is what
        // `stenio --backlog` prints and what `backlog-method.md` lists, so a capitalized
        // variant would fork the vocabulary between report and documentation.
        assert!(
            queues.iter().all(|q| !q.name.is_empty()
                && q.name
                    .chars()
                    .all(|c| c.is_lowercase() || c.is_ascii_digit() || c == '-')),
            "queue names must be lowercase: {:?}",
            queues
                .iter()
                .map(|q| q.name.as_str())
                .collect::<Vec<&str>>()
        );
        // Bidirectional tracing is a property of the queues whose documents carry `pending:`
        // frontmatter — the homelab (HB-) and the governance one (GB-). The product (SB-) and
        // client (MB-) queues are path-scoped, so linking them would demand `pending:` in files
        // that never reference the id. This assertion pins that design instead of the old
        // "only HB- is linked" rule, which stopped being true when GB- became linked.
        let linked: Vec<&str> = queues
            .iter()
            .filter(|q| q.linked)
            .map(|q| q.prefix.as_str())
            .collect();
        assert!(
            linked.iter().all(|p| *p == "HB-" || *p == "GB-"),
            "unexpected linked queue(s): {:?}",
            linked
        );
        assert!(
            linked.contains(&"HB-") && linked.contains(&"GB-"),
            "both HB- and GB- must be traced to their documents"
        );
    }

    #[test]
    fn only_infrastructure_queues_widen_the_network() {
        let queues = registry();
        let infra: Vec<&str> = queues
            .iter()
            .filter(|q| q.network == NetworkProfile::Infrastructure)
            .map(|q| q.prefix.as_str())
            .collect();
        assert_eq!(
            infra,
            vec!["HB-"],
            "only the homelab queue may reach the owner's declared internal endpoints"
        );
        // The profile follows the row, whatever its case; an id of no queue, and no row at all,
        // keep the closed internal network.
        assert_eq!(
            network_profile(Some("HB-001")),
            NetworkProfile::Infrastructure
        );
        assert_eq!(
            network_profile(Some("hb-001")),
            NetworkProfile::Infrastructure
        );
        for row in ["GB-001", "SB-001", "MB-001", "XX-001", "", "HB"] {
            assert_eq!(network_profile(Some(row)), NetworkProfile::Code, "{row}");
        }
        assert_eq!(network_profile(None), NetworkProfile::Code);
        assert_eq!(
            queue_with(NetworkProfile::Infrastructure),
            Some(("HB-".to_string(), "mnemocine".to_string()))
        );
    }

    #[test]
    fn scaffold_rejects_bad_or_taken_prefixes() {
        let dir = std::env::temp_dir().join(format!("stenio-scaffold-bad-{}", std::process::id()));
        assert!(scaffold_queue("tb-", &dir, None).is_err());
        assert!(scaffold_queue("TB", &dir, None).is_err());
        assert!(scaffold_queue("TOOLONG-", &dir, None).is_err());
        assert!(
            scaffold_queue("HB-", &dir, None).is_err(),
            "HB- is already registered"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// A freshly scaffolded queue must audit clean once it is registered, and a second scaffold
    /// into the same directory must refuse to overwrite.
    #[test]
    fn scaffolded_queue_audits_clean_and_is_not_overwritten() {
        let root = std::env::temp_dir().join(format!("stenio-scaffold-ok-{}", std::process::id()));
        let dir = root.join("tasks");
        let written = scaffold_queue("ZZ-", &dir, Some("Tasks"));
        assert!(written.is_ok());
        assert!(
            scaffold_queue("ZY-", &dir, None).is_err(),
            "must not overwrite"
        );

        let active = fs::read_to_string(dir.join(BACKLOG_REL)).unwrap_or_default();
        assert!(active.contains("# Tasks Backlog") && active.contains("ZZ-nnn"));
        let queue = Queue {
            name: "tasks".to_string(),
            prefix: "ZZ-".to_string(),
            dir: "tasks".to_string(),
            requires: None,
            linked: false,
            self_if_named: false,
            published: false,
            network: NetworkProfile::Code,
        };
        let report = audit_queue(&root, &dir, &queue);
        let _ = fs::remove_dir_all(&root);
        assert!(
            report.violations.is_empty(),
            "unexpected: {}",
            report.violations.len()
        );
    }

    fn write_method_doc(tag: &str, body: Option<&str>) -> Option<PathBuf> {
        let root =
            std::env::temp_dir().join(format!("stenio-queuedoc-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).ok()?;
        if let Some(text) = body {
            let dir = root.join("governance");
            fs::create_dir_all(&dir).ok()?;
            fs::write(dir.join("backlog-method.md"), text).ok()?;
        }
        Some(root)
    }

    /// Tolerance contract: a label may be capitalised or bold, a value may be wrapped in backticks
    /// or a link, the Hub root may hide behind `<hub>/`, the cell may name the index file and carry
    /// a trailing slash. None of it is drift, so the rule must stay silent.
    #[test]
    fn queue_doc_parity_tolerates_markdown_and_placeholders() {
        let rows: Vec<String> = registry()
            .iter()
            .map(|q| {
                let location = if q.requires.is_some() {
                    format!("<hub>/{}/backlog.md", q.dir)
                } else {
                    format!("{}/backlog.md/", q.dir)
                };
                let mut chars = q.name.chars();
                let label = match chars.next() {
                    Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
                    None => String::new(),
                };
                format!(
                    "| **{label}** | `{}` | [`{location}`]({location}) | no | English |",
                    q.prefix
                )
            })
            .collect();
        let doc = format!(
            "## 2. Queues\n\n| Queue | Prefix | Location | Language |\n|---|---|---|---|\n{}\n",
            rows.join("\n")
        );
        let root = write_method_doc("tolerant", Some(&doc));
        let found = root.as_deref().map(audit_queue_doc).unwrap_or_default();
        for root in root.into_iter() {
            let _ = fs::remove_dir_all(root);
        }
        assert!(
            found.is_empty(),
            "tolerated markdown reported as drift: {:?}",
            found.iter().map(|v| v.message.clone()).collect::<Vec<_>>()
        );
    }

    /// The four accusations GB-066 asks for: a drifted label, a drifted prefix, a queue the table
    /// lost and a row the registry never declared. Each one is an Error on the document line.
    #[test]
    fn queue_doc_parity_reports_every_kind_of_drift() {
        let renamed = queue_doc_fixture("drift-label", Some(("SB-", "hub")), None, false);
        let missing = queue_doc_fixture("drift-missing", None, Some("GB-"), false);
        let extra = queue_doc_fixture("drift-extra", None, None, true);
        let prefixed = queue_doc_fixture("drift-prefix", None, None, false);
        let prefixed_text = prefixed.as_ref().and_then(|root| {
            let path = root.join(QUEUE_DOC_REL);
            fs::read_to_string(path)
                .ok()
                .map(|text| text.replace("`MB-`", "`MC-`"))
                .and_then(|text| fs::write(root.join(QUEUE_DOC_REL), text).ok())
        });
        assert!(prefixed_text.is_some(), "prefix fixture not written");

        let collect =
            |root: &Option<PathBuf>| root.as_deref().map(audit_queue_doc).unwrap_or_default();
        let (label_v, missing_v, extra_v, prefix_v) = (
            collect(&renamed),
            collect(&missing),
            collect(&extra),
            collect(&prefixed),
        );
        for root in [&renamed, &missing, &extra, &prefixed]
            .into_iter()
            .flatten()
        {
            let _ = fs::remove_dir_all(root);
        }

        assert_eq!(label_v.len(), 1, "{:?}", label_v);
        assert!(label_v[0].message.contains("label differs"));
        assert_eq!(label_v[0].rule_id, QUEUE_DOC_RULE_ID);
        assert!(label_v[0].line_number > 1 && label_v[0].file_path == QUEUE_DOC_REL);

        assert_eq!(missing_v.len(), 1, "{:?}", missing_v);
        assert!(
            missing_v[0]
                .message
                .contains("missing from the queue table")
        );

        assert_eq!(extra_v.len(), 1, "{:?}", extra_v);
        assert!(extra_v[0].message.contains("does not declare it"));

        assert_eq!(prefix_v.len(), 1, "{:?}", prefix_v);
        assert!(prefix_v[0].message.contains("prefix differs"));
    }

    /// No document, no table, or a table with another header: nothing to reconcile, so the rule is
    /// silent instead of reporting the whole registry as missing.
    #[test]
    fn queue_doc_parity_is_inert_without_the_table() {
        let absent = write_method_doc("absent", None);
        let reshaped = write_method_doc(
            "reshaped",
            Some(
                "# Method\n\n## 2. Queues\n\n| Fila | Prefixo | Local |\n|---|---|---|\n| homelab | `HB-` | `mnemocine` |\n",
            ),
        );
        let headerless = write_method_doc("headerless", Some("# Method\n\nNo table here.\n"));
        for root in [&absent, &reshaped, &headerless].into_iter().flatten() {
            assert!(
                audit_queue_doc(root).is_empty(),
                "inert case produced drift at {}",
                root.display()
            );
            let _ = fs::remove_dir_all(root);
        }
    }
}
