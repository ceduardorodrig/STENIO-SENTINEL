//! Stenio opportunities (backlog-method.md section 9): `STENIO-ITEM-FORMAT` and
//! `stenio opportunity add`, the one command every agent uses to log a missing rule.
//!
//! The command allocates the next `GB-` id, refuses a title that is already open, and inserts one
//! correctly formatted row after the last `GB-` row of `governance/backlog.md` (read, insert one
//! line, guarded write; refused when the file changed in between; no `.bak`), adds the id to the
//! `pending:` list of the referenced document and runs the backlog audit.
//!
//! The intake gate (2026-12-06): a row enters the queue only with a class — `D` a live defect
//! with a failing reproduction, `R` a rule that does not exist yet, `O` an owner decision, `S`
//! ergonomics of the tooling — and with its opening date stamped into `Origin`. An `R` needs a
//! pattern of `governance/failure-patterns.md` with three dated occurrences, counted from the
//! file. A drifted archive refuses the add exactly like it refuses the close.

use clap::Parser;
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::backlog::merge::{self, Rewrite, RowOp, Snapshot};
use crate::backlog::{self, artefact, queue_index::present_queues};
use crate::engine::Violation;
use crate::hub::{HubError, guard::Written};
use crate::rule::Severity;

pub const FORMAT_RULE_ID: &str = "STENIO-ITEM-FORMAT";
const FIELDS: [&str; 5] = [
    "Evidence:",
    "Desired behaviour:",
    "Acceptance:",
    "Origin:",
    "Status:",
];
/// Marks a vault root, and the queue written without `--queue`.
const BACKLOG_REL: &str = "governance/backlog.md";
const DEFAULT_QUEUE: &str = "GB";
const DEFAULT_REF: &str = "governance/stenio-troubleshooting.md";
const DEFAULT_VAULT: &str = "/mnt/NVME_PCI/agentic-ai";

/// `STENIO-ITEM-FORMAT`: a row titled `Stenio: ...` must carry the five mandatory fields.
pub fn check_format(display: &str, row: &str, id: &str, line: usize) -> Vec<Violation> {
    let title = row
        .split('|')
        .nth(2)
        .unwrap_or("")
        .trim()
        .trim_start_matches('*')
        .trim_start();
    if !title.starts_with("Stenio:") {
        return Vec::new();
    }
    let missing: Vec<&str> = FIELDS
        .iter()
        .copied()
        .filter(|f| !row.contains(f))
        .collect();
    if missing.is_empty() {
        return Vec::new();
    }
    vec![Violation {
        rule_id: FORMAT_RULE_ID.to_string(),
        rule_name: "Stenio Backlog Item Format".to_string(),
        severity: Severity::Error,
        file_path: display.to_string(),
        line_number: line,
        snippet: id.to_string(),
        message: format!("Stenio item {id} lacks the field(s): {}.", missing.join(" ")),
        suggestion: Some(
            "Use `stenio opportunity add` or add Evidence:, Desired behaviour:, Acceptance:, Origin: and Status: to the row (backlog-method.md section 9).".to_string(),
        ),
    }]
}

/// Why a row exists. The letter is written into the row (`[D]`) so `backlog ghost` can read it
/// and so no row is ever `class: null` again; it also decides how the row may be closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// `D` — something is broken now and a reproduction fails.
    Defect,
    /// `R` — a rule that does not exist yet; needs a pattern with three dated occurrences.
    Rule,
    /// `O` — a decision only the owner can take.
    Owner,
    /// `S` — ergonomics of the tooling.
    Ergonomics,
}

impl Class {
    /// The letter written into the row and read by `backlog ghost`.
    pub fn letter(self) -> char {
        match self {
            Class::Defect => 'D',
            Class::Rule => 'R',
            Class::Owner => 'O',
            Class::Ergonomics => 'S',
        }
    }

    /// The meaning of every class, in one sentence, for every refusal and every help text.
    pub fn meanings() -> &'static str {
        "D (a live defect with a failing reproduction), R (a rule that does not exist yet), \
         O (an owner decision), S (ergonomics of the tooling)"
    }
}

impl FromStr for Class {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "D" => Ok(Class::Defect),
            "R" => Ok(Class::Rule),
            "O" => Ok(Class::Owner),
            "S" => Ok(Class::Ergonomics),
            other => Err(format!(
                "unknown class '{other}': use {}",
                Class::meanings()
            )),
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "stenio opportunity add",
    about = "Add one formatted backlog row (default queue GB: a Stenio opportunity)"
)]
struct AddArgs {
    #[arg(
        long,
        help = "RULE-ID or subcommand (in GB the `Stenio: ` prefix is added)"
    )]
    title: String,
    #[arg(long)]
    evidence: String,
    #[arg(long)]
    desired: String,
    #[arg(long)]
    acceptance: String,
    #[arg(
        long,
        value_name = "D|R|O|S",
        help = "Required. Why the row exists: D (a live defect with a failing reproduction), R (a rule that does not exist yet), O (an owner decision), S (ergonomics of the tooling). Written into the row as `[D]` and dated in Origin"
    )]
    class: Option<Class>,
    #[arg(
        long = "pattern-ref",
        value_name = "SLUG",
        help = "For --class R: the pattern of governance/failure-patterns.md the rule would catch (the level-2 heading without its number). The file must carry at least 3 dated occurrences; the count is read from the file"
    )]
    pattern_ref: Option<String>,
    #[arg(
        long,
        value_name = "TEXT",
        help = "For --class D: the failing reproduction (the command and the output it gives). Absent, the row is written with a warning"
    )]
    prove: Option<String>,
    #[arg(long, default_value = "unspecified agent")]
    origin: String,
    #[arg(long, default_value = "🟡")]
    priority: String,
    #[arg(
        long = "ref",
        help = "Vault-relative document of the row; a linked queue gets `pending: [id]` in it. A name that only exists next to the queue file is taken from there (required outside GB)"
    )]
    doc: Option<String>,
    #[arg(long, default_value = DEFAULT_QUEUE, help = "Queue prefix: GB, HB, MB, SB, ...")]
    queue: String,
    #[arg(long, help = "Print one JSON document, also on refusal")]
    json: bool,
    #[arg(
        long,
        help = "Vault root (default: the vault found from the cwd, else the standard one)"
    )]
    path: Option<PathBuf>,
    #[arg(long)]
    dry_run: bool,
    #[arg(
        long,
        help = "Ledger worker id (or $STENIO_HUB_WORKER): needed while that worker holds backlog:GB:write"
    )]
    worker: Option<String>,
    #[arg(
        long,
        help = "GB id of an open row this one overlaps with on purpose: recorded as `Related:` and lets the add pass the similarity guard"
    )]
    duplicate_of: Option<String>,
}

/// Input of [`add`], independent from the clap surface so tests can drive the writer.
#[derive(Clone, Debug)]
pub struct AddRequest {
    /// Queue prefix without the dash.
    pub queue: String,
    pub title: String,
    pub evidence: String,
    pub desired: String,
    pub acceptance: String,
    pub origin: String,
    pub priority: String,
    /// Vault-relative document that receives `pending: [id]`.
    pub doc: String,
    /// Open row the author knows overlaps this one (intentional override, recorded in the row).
    pub duplicate_of: Option<String>,
    /// Why the row exists; written into the row and read by `backlog ghost`.
    pub class: Class,
    /// Pattern of `governance/failure-patterns.md` a class `R` row would catch.
    pub pattern_ref: Option<String>,
    /// The failing reproduction of a class `D` row.
    pub prove: Option<String>,
    /// The day the row was opened (`YYYY-MM-DD`), stamped into `Origin`.
    pub opened: String,
}

/// State of the `pending:` link after [`add`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pending {
    Added,
    AlreadyPresent,
    /// The document is missing, has no frontmatter or uses a block list.
    Manual,
    /// The queue keeps no `pending:` links.
    NotLinked,
}

/// What [`add`] wrote (or would write, under `dry_run`).
#[derive(Clone, Debug)]
pub struct Added {
    pub id: String,
    pub row: String,
    pub pending: Pending,
    /// The document the row links and traces, vault-relative as resolved from `--ref`.
    pub doc: PathBuf,
    /// The queue file, and the document when it changed.
    pub files: Vec<PathBuf>,
    /// What was written while the row was incomplete: a warning never blocks the write.
    pub warnings: Vec<String>,
}

fn clean(s: &str) -> String {
    s.replace(['|', '\n', '\r'], " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .trim_end_matches('.')
        .to_string()
}

pub(crate) fn vault_root(given: Option<&Path>) -> PathBuf {
    if let Some(p) = given {
        return p.to_path_buf();
    }
    let cwd = std::env::current_dir().unwrap_or_default();
    cwd.ancestors()
        .find(|a| a.join(BACKLOG_REL).is_file())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_VAULT))
}

/// The link from a queue directory (`queue` and `doc` are both relative to the root).
fn relative_link(queue: &Path, doc: &Path) -> String {
    let queue: Vec<_> = queue.components().collect();
    let parts: Vec<_> = doc.components().collect();
    let shared = queue.iter().zip(&parts).take_while(|(a, b)| a == b).count();
    let mut out = "../".repeat(queue.len() - shared);
    let rest: PathBuf = parts[shared..].iter().collect();
    out.push_str(&rest.to_string_lossy());
    out
}

/// Strips the `.` components, so `--ref ./area.md` and `--ref area.md` name one document.
fn normalize(doc: &str) -> PathBuf {
    Path::new(doc)
        .components()
        .filter(|c| !matches!(c, std::path::Component::CurDir))
        .collect()
}

/// Resolves `--ref` to the document that receives the row: a path relative to the vault root
/// as documented, or — when that path does not exist and the same name sits next to the queue
/// file — the document beside the queue.
///
/// The row links the resolved document from the queue file's own directory, so
/// `--ref egm-method-with-stenio.md` with the queue `governance/backlog.md` links
/// `egm-method-with-stenio.md` (not `../egm-method-with-stenio.md`) and the same file gets the
/// `pending: [id]` entry — a link `DOC-BACKLOG-DRIFT` would otherwise refuse (GB-520).
fn resolve_doc(root: &Path, queue_file: &Path, doc: &str) -> PathBuf {
    let rel = normalize(doc);
    if root.join(&rel).exists() {
        return rel;
    }
    let beside = queue_file.parent().map(|dir| dir.join(&rel));
    beside
        .filter(|path| path.exists())
        .and_then(|path| path.strip_prefix(root).ok().map(Path::to_path_buf))
        .unwrap_or(rel)
}

/// One ` Label: value.` sentence, or nothing when the field was not given.
fn sentence(label: &str, value: Option<&str>) -> String {
    value
        .map(clean)
        .filter(|v| !v.is_empty())
        .map_or(String::new(), |v| format!(" {label}: {v}."))
}

fn build_row(id: &str, a: &AddRequest, link: &str) -> String {
    let title = clean(&a.title);
    let title = title
        .strip_prefix("Stenio:")
        .map_or(title.clone(), |t| t.trim().to_string());
    let origin = clean(&a.origin);
    let opened = clean(&a.opened);
    let class = a.class.letter();
    let name = a.doc.rsplit('/').next().unwrap_or(&a.doc);
    let related = a
        .duplicate_of
        .as_deref()
        .map(clean)
        .filter(|r| !r.is_empty())
        .map_or(String::new(), |r| {
            format!(" Related: {r} (overlap acknowledged).")
        });
    let proof = sentence("Proof", a.prove.as_deref());
    let pattern = sentence("Pattern", a.pattern_ref.as_deref());
    let kind = if a.queue == DEFAULT_QUEUE {
        "Stenio: "
    } else {
        ""
    };
    format!(
        "| **{id}** | **{kind}{title} [{class}].** Evidence: {}. Desired behaviour: {}. Acceptance: {}.{proof}{pattern}{related} Origin: {origin}, {opened}. Status: open. | [`{name}`]({link}) | {} | open | {origin} — {opened} | — |",
        clean(&a.evidence),
        clean(&a.desired),
        clean(&a.acceptance),
        clean(&a.priority),
    )
}

/// True for a table row of the queue `prefix`.
fn is_row(line: &str, prefix: &str) -> bool {
    merge::is_row(line, prefix)
}

/// Title of a row: the leading bold text of its item cell. A `GB` row must carry `Stenio:`.
/// Shared with `backlog ghost --duplicates`, which reports the title similarity of a pair exactly
/// as `opportunity add` computes it.
pub(crate) fn row_title<'a>(row: &'a str, prefix: &str) -> Option<&'a str> {
    let cell = row.split('|').nth(2)?.trim().strip_prefix("**")?;
    let rest = if prefix == DEFAULT_QUEUE {
        cell.strip_prefix("Stenio:")?.trim_start()
    } else {
        cell
    };
    let title = rest.split("**").next().unwrap_or(rest).trim();
    Some(title.trim_end_matches('.'))
}

/// The class markers are provenance, not identity: `[D]` never distinguishes one title from
/// another, so the same title filed twice is still a duplicate.
fn without_markers(title: &str) -> String {
    let mut out = title.to_string();
    for letter in crate::backlog::ghost::RULE_CLASSES {
        out = out.replace(&format!("[{letter}]"), " ");
    }
    out
}

/// Comparison key: the `Stenio:` prefix and the trailing period are formatting, not identity.
fn title_key(title: &str) -> String {
    let text = clean(&without_markers(title));
    text.strip_prefix("Stenio:")
        .map_or_else(|| text.clone(), |t| t.trim().to_string())
        .to_lowercase()
}

/// Id of the active row already carrying this title. The archive is not consulted on purpose:
/// an archived problem that comes back is a *new* item linked with `Recurrence:` (§4).
fn find_duplicate(content: &str, prefix: &str, title: &str) -> Option<String> {
    let wanted = title_key(title);
    content.lines().find_map(|line| {
        if !is_row(line, prefix) {
            return None;
        }
        if title_key(row_title(line, prefix)?) != wanted {
            return None;
        }
        line.split('|')
            .nth(1)
            .map(|c| c.trim().trim_matches('*').to_string())
    })
}

const STOP: [&str; 14] = [
    "the", "and", "for", "with", "that", "this", "from", "was", "has", "not", "are", "but", "when",
    "stenio",
];

/// Lower-case alphanumeric tokens of at least `min` chars, stop words removed.
fn tokens(text: &str, min: usize) -> std::collections::BTreeSet<String> {
    text.to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| t.chars().count() >= min && !STOP.contains(t))
        .map(str::to_string)
        .collect()
}

/// Shared tokens and the containment ratio (shared / smaller set).
fn overlap(
    a: &std::collections::BTreeSet<String>,
    b: &std::collections::BTreeSet<String>,
) -> (usize, f64) {
    let shared = a.intersection(b).count();
    let small = a.len().min(b.len());
    let ratio = if small == 0 {
        0.0
    } else {
        shared as f64 / small as f64
    };
    (shared, ratio)
}

/// The `Evidence:` text of a row's item cell, up to `Desired behaviour:`.
fn row_evidence(row: &str) -> &str {
    let rest = row.split("Evidence:").nth(1).unwrap_or("");
    rest.split("Desired behaviour:").next().unwrap_or(rest)
}

/// The title score the guard reports, so `opportunity add` and `backlog ghost --duplicates` can
/// never disagree about how similar two rows are.
pub(crate) fn similarity(a: &str, b: &str) -> f64 {
    overlap(&tokens(&title_key(a), 3), &tokens(&title_key(b), 3)).1
}

/// The open rows of the queue as both duplicate signals see them: id, title and item cell.
/// The archive is not read: an archived problem that comes back is a new item linked with
/// `Recurrence:` (§4).
fn open_candidates(content: &str, prefix: &str) -> Vec<artefact::Candidate> {
    content
        .lines()
        .filter(|line| is_row(line, prefix))
        .filter_map(|line| {
            let cells: Vec<&str> = line.split('|').collect();
            let state = cells.get(5).map_or("", |c| c.trim());
            if state.contains("closed") || state.contains("done") {
                return None;
            }
            Some(artefact::Candidate {
                id: cells.get(1)?.trim().trim_matches('*').to_string(),
                title: row_title(line, prefix).unwrap_or_default().to_string(),
                text: cells
                    .get(2)
                    .map(|c| c.trim())
                    .unwrap_or_default()
                    .to_string(),
            })
        })
        .collect()
}

/// Open rows that look like the new one (GB-265): at least two shared title tokens covering
/// at least 60% of the shorter title, or at least six shared evidence words (5+ chars) covering
/// at least half of the shorter evidence. Returns `(id, reason)` pairs.
fn similar_rows(
    rows: &[artefact::Candidate],
    title: &str,
    evidence: &str,
) -> Vec<(String, String)> {
    let nt = tokens(&title_key(title), 3);
    let ne = tokens(evidence, 5);
    let mut out = Vec::new();
    for row in rows {
        let (ts, tr) = overlap(&nt, &tokens(&title_key(&row.title), 3));
        let (es, er) = overlap(&ne, &tokens(row_evidence(&row.text), 5));
        if ts >= 2 && tr >= 0.6 {
            out.push((row.id.clone(), format!("title shares {ts} word(s)")));
        } else if es >= 6 && er >= 0.5 {
            out.push((row.id.clone(), format!("evidence shares {es} word(s)")));
        }
    }
    out
}

/// The open row the new one collides with on a cited artefact (GB-716): the second, independent
/// signal of the duplicate guard. `BACKLOG-GHOST-REPO-NAME-AS-RULE` and `BACKLOG-GHOST-OBJECT-CLASS`
/// share two title tokens of four — 50%, under the 60% the token guard needs — while both name
/// `src/backlog/ghost.rs` and the same subcommand, which the row text states and the engine reads.
fn cited_pair(rows: &[artefact::Candidate], id: &str, req: &AddRequest) -> Option<artefact::Pair> {
    let mut all = rows.to_vec();
    all.push(artefact::Candidate {
        id: id.to_string(),
        title: req.title.clone(),
        text: format!(
            "{} {} {} {}",
            req.title, req.evidence, req.desired, req.acceptance
        ),
    });
    artefact::report(&all)
        .pairs
        .into_iter()
        .find(|pair| pair.left == id || pair.right == id)
}

fn validate(req: &AddRequest) -> Result<(), String> {
    for (name, v) in [
        ("title", &req.title),
        ("evidence", &req.evidence),
        ("desired", &req.desired),
        ("acceptance", &req.acceptance),
    ] {
        if clean(v).is_empty() {
            return Err(format!("--{name} must not be empty"));
        }
    }
    if chrono::NaiveDate::parse_from_str(&req.opened, "%Y-%m-%d").is_err() {
        return Err(format!("opened '{}' is not YYYY-MM-DD", req.opened));
    }
    if req.class != Class::Rule && req.pattern_ref.is_some() {
        return Err("--pattern-ref only applies to --class R; nothing written".to_string());
    }
    if req.class != Class::Defect && req.prove.is_some() {
        return Err("--prove only applies to --class D; nothing written".to_string());
    }
    Ok(())
}

/// A class `R` row asks for a rule; it must answer a pattern the catalogue measured at least
/// three times. The count is read from the file, never from the flag: one incident is an
/// anecdote, and a rule written from one incident encodes one machine on one day.
fn pattern_gate(root: &Path, req: &AddRequest) -> Result<(), String> {
    if req.class != Class::Rule {
        return Ok(());
    }
    let catalogue = backlog::pattern_ref::CATALOGUE_REL;
    let least = backlog::pattern_ref::MIN_OCCURRENCES;
    let Some(slug) = req
        .pattern_ref
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(format!(
            "--class R needs --pattern-ref <slug>: the pattern of {catalogue} the rule would \
             catch, with at least {least} dated occurrences; nothing written"
        ));
    };
    let (heading, count) = backlog::pattern_ref::occurrences(&root.join(catalogue), slug)
        .map_err(|e| format!("{e}; nothing written"))?;
    if count < least {
        return Err(format!(
            "--pattern-ref '{slug}' ({heading}) has {count} dated occurrence(s) in {catalogue}; \
             at least {least} are required before a rule is written; nothing written"
        ));
    }
    Ok(())
}

/// What is written while the row is still incomplete. A warning never blocks the write: the row
/// is worth keeping, and the missing piece is named so the next reader cannot miss it.
fn warning_for(id: &str, req: &AddRequest) -> Option<String> {
    let missing_proof = req
        .prove
        .as_deref()
        .map(clean)
        .filter(|p| !p.is_empty())
        .is_none();
    (req.class == Class::Defect && missing_proof).then(|| {
        format!(
            "{id}: --class D without --prove — a defect needs a failing reproduction; the row \
             was written, record one with `stenio backlog note {id}` before it closes"
        )
    })
}

/// The single writer behind `stenio opportunity add`: allocates the next id of the queue with the
/// same allocator as `--next-id`, refuses a title already open, inserts one row after the last row
/// of the queue (read, insert, guarded write, so the rest of the file is byte-identical) and, for a
/// linked queue, adds the id to the `pending:` frontmatter of `req.doc`.
pub fn add(root: &Path, req: &AddRequest, dry_run: bool) -> Result<Added, String> {
    validate(req)?;
    pattern_gate(root, req)?;
    let prefix = req.queue.as_str();
    let queue = present_queues(root)
        .into_iter()
        .find(|q| q.prefix == prefix)
        .ok_or_else(|| {
            format!(
                "no {prefix} queue under {}: give --path; nothing written",
                root.display()
            )
        })?;
    let id = backlog::next_id(root, prefix)?;
    let bpath = queue.active();
    let original =
        fs::read_to_string(&bpath).map_err(|e| format!("cannot read {}: {e}", bpath.display()))?;
    if let Some(existing) = find_duplicate(&original, prefix, &req.title) {
        return Err(format!(
            "duplicate: {existing} already has the title \"{}\"; nothing written",
            clean(&req.title)
        ));
    }
    let hint = req
        .duplicate_of
        .as_deref()
        .map(clean)
        .filter(|h| !h.is_empty());
    if let Some(h) = &hint {
        let known = original
            .lines()
            .any(|l| l.starts_with(&format!("| **{h}**")));
        if !known {
            return Err(format!(
                "--duplicate-of {h}: no such {prefix} row; nothing written"
            ));
        }
    } else {
        let open = open_candidates(&original, prefix);
        if let Some(pair) = cited_pair(&open, &id, req) {
            let other = if pair.left == id {
                &pair.right
            } else {
                &pair.left
            };
            let shared = pair.path().or_else(|| pair.strongest());
            let artefact = shared
                .map(|c| format!("{} {}", c.kind.as_str(), c.label))
                .unwrap_or_default();
            return Err(format!(
                "duplicate candidate: {id} and {other} cite the same {artefact} (title similarity {:.2}); nothing written. Rerun with --duplicate-of {other} to record Related:, or extend that row",
                pair.similarity
            ));
        }
        let similar = similar_rows(&open, &req.title, &req.evidence);
        if !similar.is_empty() {
            let names: Vec<String> = similar
                .iter()
                .map(|(i, why)| format!("{i} ({why})"))
                .collect();
            return Err(format!(
                "similar open row(s): {}; nothing written. If this is a distinct item rerun with --duplicate-of {} (recorded as Related:), otherwise extend that row",
                names.join(", "),
                similar[0].0
            ));
        }
    }
    let queue_rel = bpath
        .parent()
        .and_then(|dir| dir.strip_prefix(root).ok())
        .unwrap_or(Path::new(""));
    let doc = resolve_doc(root, &bpath, &req.doc);
    let row = build_row(&id, req, &relative_link(queue_rel, &doc));
    let warnings: Vec<String> = warning_for(&id, req).into_iter().collect();
    if dry_run {
        return Ok(Added {
            id,
            row,
            pending: Pending::Manual,
            doc,
            files: vec![bpath],
            warnings,
        });
    }
    // A queue with no row of this prefix is not a queue this verb may create a row in; the check
    // reads, it does not write.
    if merge::append_row(&original, prefix, &row).is_none() {
        return Err(format!(
            "no {prefix} row found in {}; nothing written",
            bpath.display()
        ));
    }
    // Read at plan time, merged into the file read inside the lock: a row another worker added
    // while this one was prepared survives the write.
    let snapshot = Snapshot::of(&bpath, original.clone());
    let rewrite = Rewrite::rows(vec![RowOp::Append {
        prefix: format!("{prefix}-"),
        new: row.clone(),
    }]);
    if let Some(note) = merge::commit(&snapshot, &rewrite)?.note() {
        println!("{note}");
    }
    let mut files = vec![bpath];

    if !backlog::queue_index::is_linked(prefix) {
        return Ok(Added {
            id,
            row,
            pending: Pending::NotLinked,
            doc,
            files,
            warnings,
        });
    }
    let dpath = root.join(&doc);
    let pending = match fs::read_to_string(&dpath)
        .ok()
        .and_then(|d| backlog::add_pending(&d, &id).map(|n| (d, n)))
    {
        Some((d, n)) if d == n => Pending::AlreadyPresent,
        Some((d, n)) => match guarded_write(&dpath, &d, &n) {
            Ok(()) => {
                files.push(dpath);
                Pending::Added
            }
            Err(_) => Pending::Manual,
        },
        None => Pending::Manual,
    };
    Ok(Added {
        id,
        row,
        pending,
        doc,
        files,
        warnings,
    })
}

/// Writes `new` over `path` only when the file still equals `original`, through a sibling temp
/// file and a rename. No `.bak`: the other backlog writers keep none, and the vault is
/// Syncthing-synced, where a per-run backup would replicate itself to every device.
pub(crate) fn guarded_write(path: &Path, original: &str, new: &str) -> Result<(), String> {
    let now =
        fs::read_to_string(path).map_err(|e| format!("cannot re-read {}: {e}", path.display()))?;
    if now != original {
        return Err(format!(
            "{} changed while the row was prepared; nothing written, retry",
            path.display()
        ));
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("backlog.md");
    let dir = path.parent().unwrap_or(Path::new("."));
    // A name of its own: two writers must never share a temporary file.
    static TEMPORARY: AtomicU64 = AtomicU64::new(0);
    let serial = TEMPORARY.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".{name}.{}-{serial}.tmp", std::process::id()));
    fs::write(&tmp, new).map_err(|e| format!("cannot write: {e}"))?;
    fs::rename(&tmp, path).map_err(|e| format!("cannot replace: {e}"))?;
    Ok(())
}

impl AddArgs {
    fn request(&self, queue: String, doc: String, class: Class, opened: String) -> AddRequest {
        AddRequest {
            queue,
            title: self.title.clone(),
            evidence: self.evidence.clone(),
            desired: self.desired.clone(),
            acceptance: self.acceptance.clone(),
            origin: self.origin.clone(),
            priority: self.priority.clone(),
            doc,
            duplicate_of: self.duplicate_of.clone(),
            class,
            pattern_ref: self.pattern_ref.clone(),
            prove: self.prove.clone(),
            opened,
        }
    }
}

/// Prints a refusal or failure (JSON on stdout when asked) and returns its exit code.
fn refuse(error: &HubError, json: bool) -> i32 {
    if json {
        println!("{}", error.to_json());
    } else {
        eprintln!("{}", crate::hub::guard::failure_text(error));
    }
    error.exit_code()
}

pub fn run_cli(argv: &[String]) -> i32 {
    let a = match crate::util::parse_cli::<AddArgs>(argv) {
        Ok(a) => a,
        Err(code) => return code,
    };
    let Some(class) = a.class else {
        let why = format!(
            "--class is required: {}; nothing written",
            Class::meanings()
        );
        return refuse(&HubError::Usage(why), a.json);
    };
    let queue = a.queue.trim().trim_end_matches('-').to_uppercase();
    let default_doc = (queue == DEFAULT_QUEUE).then(|| DEFAULT_REF.to_string());
    let Some(doc) = a.doc.clone().or(default_doc) else {
        let why = format!("--ref is required for the {queue} queue");
        return refuse(&HubError::Usage(why), a.json);
    };
    let root = vault_root(a.path.as_deref());
    // The freeze that pauses a close pauses a filing: a queue whose history was edited by hand
    // is not read into a new row either (GB-475, `backlog close` does the same).
    if let Err(e) = crate::backlog::outside::refuse_changed(&root, std::slice::from_ref(&queue)) {
        return refuse(&e, a.json);
    }
    let opened = chrono::Local::now().format("%Y-%m-%d").to_string();
    let req = a.request(queue.clone(), doc, class, opened);
    let written = crate::hub::guard::guarded(
        &root,
        std::slice::from_ref(&queue),
        a.worker.as_deref(),
        a.dry_run,
        || {
            add(&root, &req, a.dry_run).map(|done| {
                let changed = Written {
                    rows: vec![done.id.clone()],
                    files: done.files.clone(),
                };
                (done, changed)
            })
        },
    );
    let done = match written {
        Ok(d) => d,
        Err(e) => return refuse(&e, a.json),
    };
    for warning in &done.warnings {
        eprintln!("warning: {warning}");
    }
    let mine: Vec<Violation> = if a.dry_run {
        Vec::new()
    } else {
        let audit = backlog::audit_backlog(&root);
        audit
            .violations
            .into_iter()
            .filter(|v| v.snippet == done.id)
            .collect()
    };
    let code = i32::from(mine.iter().any(|v| v.severity == Severity::Error));
    let file = done.files.first().map(|f| f.display().to_string());
    if a.json {
        let findings: Vec<_> = mine
            .iter()
            .map(|v| json!({"rule": v.rule_id, "message": v.message}))
            .collect();
        let pending = match done.pending {
            Pending::Added => "added",
            Pending::AlreadyPresent => "present",
            Pending::NotLinked => "not_linked",
            Pending::Manual => "manual",
        };
        println!(
            "{}",
            json!({"ok": code == 0, "queue": queue, "id": done.id, "row": done.row,
                "file": file, "dry_run": a.dry_run, "pending": pending, "findings": findings,
                "class": class.letter().to_string(), "opened": req.opened,
                "warnings": done.warnings})
        );
        return code;
    }
    if a.dry_run {
        println!("{}\n{}", done.id, done.row);
        return 0;
    }
    println!("row written to {}", file.unwrap_or_default());
    let doc = done.doc.display();
    match done.pending {
        Pending::Added => println!("pending: [{}] added to {}", done.id, doc),
        Pending::AlreadyPresent => println!("pending: {} already in {}", done.id, doc),
        Pending::NotLinked => println!("the {queue} queue keeps no pending: links"),
        Pending::Manual => eprintln!("manual: add {} to the pending: list of {}", done.id, doc),
    }
    println!("{}", done.id);
    println!("audit: {} finding(s) about {}", mine.len(), done.id);
    for v in &mine {
        println!("  {} {}", v.rule_id, v.message);
    }
    code
}

pub fn self_test_cases() -> Vec<(String, bool)> {
    let args = |t: &str| AddRequest {
        queue: DEFAULT_QUEUE.into(),
        title: t.into(),
        evidence: "seen.".into(),
        desired: "do it".into(),
        acceptance: "fixture".into(),
        origin: "Claude, Code".into(),
        priority: "🟠".into(),
        doc: DEFAULT_REF.into(),
        duplicate_of: None,
        class: Class::Ergonomics,
        pattern_ref: None,
        prove: None,
        opened: "2026-12-06".into(),
    };
    let row = build_row("GB-099", &args("Stenio: X-RULE"), "x.md");
    let broken = row.replace("Acceptance:", "Accept:");
    let table = "| ID |\n| **GB-001** | a |\n| **GB-002** | b |\n\ntext\n";
    let backlog = "| **GB-247** | **Stenio: RELEASE-ENGINE-FMT-BEFORE-TAG.** Evidence: v4.30.0 was tagged and pushed with cargo fmt --check red in the CI step Check Formatting after the release workflow finished. Desired behaviour: x. Acceptance: y. | r | 🟡 | open | o | — |\n| **GB-100** | **Stenio: OTHER-THING.** Evidence: unrelated words entirely. Desired behaviour: x. | r | 🟡 | open | o | — |\n";
    let rows = open_candidates(backlog, DEFAULT_QUEUE);
    let names = |t: &str, e: &str| -> Vec<String> {
        similar_rows(&rows, t, e)
            .into_iter()
            .map(|(i, _)| i)
            .collect()
    };
    // The pair filed minutes apart on 2026-12-06 (GB-716/GB-718), replayed from the two rows as
    // they were written: 50% title overlap, both naming src/backlog/ghost.rs and the same
    // subcommand. The token guard must stay silent on them — the citation is what sees the pair.
    let g716 = "| **GB-716** | **Stenio: BACKLOG-GHOST-REPO-NAME-AS-RULE.** Evidence: 2026-12-06, engine 5.10.1, one code path in src/backlog/ghost.rs: `rule_like` (line 372) accepts any ALL-CAPS hyphenated token as a rule id, and `stenio backlog ghost --queue GB --json` reported GB-438 alive. Desired behaviour: x. Acceptance: y. Origin: o. Status: open. | r | 🟡 | open | o | — |\n";
    // The title literals keep the `Stenio: ` prefix every GB row carries: `add` strips it, the
    // token score is case-insensitive (so 50% is unchanged), and a bare ALL-CAPS token here would
    // be an id the registry must know (registry_matches_the_id_literals_of_the_sources).
    let g718_title = "Stenio: BACKLOG-GHOST-OBJECT-CLASS";
    let g718_evidence = "2026-12-06 HB queue triage: stenio backlog ghost --queue HB read the iptables chain DOCKER-FORWARD (HB-059) and the algorithm HMAC-SHA256 (HB-081) as rule ids and returned pending; 15 of the 40 rows fell to no-object";
    let replayed = open_candidates(g716, DEFAULT_QUEUE);
    let twin = AddRequest {
        evidence: g718_evidence.to_string(),
        ..args(g718_title)
    };
    let pair = cited_pair(&replayed, "GB-718", &twin);
    vec![
        (
            "opportunity add pairs the rows that cite the same artefact (GB-716/GB-718)"
                .to_string(),
            pair.as_ref()
                .is_some_and(|p| p.left == "GB-716" && p.right == "GB-718")
                && pair.as_ref().is_some_and(|p| p.similarity < 0.6)
                && similar_rows(&replayed, g718_title, g718_evidence).is_empty(),
        ),
        (
            "opportunity add does not pair rows that only share words".to_string(),
            cited_pair(
                &rows,
                "GB-901",
                &AddRequest {
                    title: "SWEEP-OWNERS".into(),
                    evidence: "gh repo list covered only the personal account".into(),
                    ..args("SWEEP-OWNERS")
                },
            )
            .is_none()
                && cited_pair(
                    &rows,
                    "GB-902",
                    &AddRequest {
                        title: "FMT-BEFORE-TAG".into(),
                        evidence: "cargo fmt --check before the tag".into(),
                        ..args("FMT-BEFORE-TAG")
                    },
                )
                .is_none(),
        ),
        (
            "opportunity add flags a semantic duplicate naming the row".to_string(),
            names("FMT-BEFORE-TAG", "cargo fmt --check before the tag") == ["GB-247"],
        ),
        (
            "opportunity add accepts a distinct row".to_string(),
            names(
                "SWEEP-OWNERS",
                "gh repo list covered only the personal account",
            )
            .is_empty(),
        ),
        (
            "opportunity add flags a duplicate by shared evidence".to_string(),
            names(
                "CI-GATE-ORDER",
                "tagged and pushed with cargo fmt --check red in the CI step Check Formatting after the release workflow finished",
            ) == ["GB-247"],
        ),
        (
            "opportunity add records the --duplicate-of override".to_string(),
            build_row(
                "GB-099",
                &AddRequest {
                    duplicate_of: Some("GB-247".into()),
                    ..args("X-RULE")
                },
                "x.md",
            )
            .contains("Related: GB-247"),
        ),
        (
            "item format accepts a built row".to_string(),
            check_format("b.md", &row, "GB-099", 3).is_empty() && !row.contains("Stenio: Stenio:"),
        ),
        (
            "opportunity add writes the class and stamps the opening date".to_string(),
            row.contains("**Stenio: X-RULE [S].**")
                && row.contains("Origin: Claude, Code, 2026-12-06.")
                && row.contains("| Claude, Code — 2026-12-06 |"),
        ),
        (
            "the class marker is provenance, not title identity".to_string(),
            title_key("Stenio: X-RULE [D]") == title_key("x-rule")
                && title_key("X-RULE") == title_key("X-RULE [R]"),
        ),
        (
            "item format rejects a missing field".to_string(),
            check_format("b.md", &broken, "GB-099", 3).len() == 1
                && check_format("b.md", "| **GB-1** | **Other.** | x |", "GB-1", 1).is_empty(),
        ),
        (
            "opportunity row inserted after last GB row".to_string(),
            merge::append_row(table, "GB", "| NEW |").as_deref()
                == Some("| ID |\n| **GB-001** | a |\n| **GB-002** | b |\n| NEW |\n\ntext\n")
                && merge::append_row("no rows", "GB", "x").is_none()
                && merge::append_row(table, "HB", "x").is_none(),
        ),
        (
            "opportunity add links a document from the queue file (GB-520)".to_string(),
            relative_link(
                Path::new("governance"),
                &PathBuf::from("governance/egm-method-with-stenio.md"),
            ) == "egm-method-with-stenio.md"
                && relative_link(Path::new("docs"), &PathBuf::from("README.md")) == "../README.md"
                && normalize("./area.md") == Path::new("area.md"),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SEQ: AtomicUsize = AtomicUsize::new(0);

    /// A throwaway vault tree; the directory is removed when the guard drops.
    struct Vault(PathBuf);

    impl Drop for Vault {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const BACKLOG: &str = "| ID | Item | Ref | Sev | State | Origin | Recurrence |\n\
|---|---|---|---|---|---|---|\n\
| **GB-002** | **Stenio: OLD-RULE.** Evidence: x. Desired behaviour: y. Acceptance: z. Origin: a. Status: open. | [`area.md`](area.md) | 🟡 | open | a | — |\n\
| **GB-009** | plain item | [`area.md`](area.md) | 🟠 | open | a | — |\n\
\nFooter kept.\n";

    fn vault(label: &str) -> Vault {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "stenio-opportunity-{}-{label}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        assert!(fs::create_dir_all(root.join("governance")).is_ok());
        Vault(root)
    }

    fn seed(v: &Vault, archive: &str) -> bool {
        seed_queue(v, BACKLOG, archive)
    }

    fn seed_queue(v: &Vault, queue: &str, archive: &str) -> bool {
        fs::write(v.0.join("governance/backlog.md"), queue).is_ok()
            && fs::write(v.0.join("governance/backlog-archive.md"), archive).is_ok()
            && fs::write(
                v.0.join("governance/area.md"),
                "---\ntags: [gov]\npending: [GB-002]\n---\n# Area\n",
            )
            .is_ok()
    }

    fn request(title: &str) -> AddRequest {
        AddRequest {
            queue: "GB".to_string(),
            title: title.to_string(),
            evidence: "seen".to_string(),
            desired: "do it".to_string(),
            acceptance: "fixture".to_string(),
            origin: "test, harness".to_string(),
            priority: "🟡".to_string(),
            doc: "governance/area.md".to_string(),
            duplicate_of: None,
            class: Class::Ergonomics,
            pattern_ref: None,
            prove: None,
            opened: "2026-12-06".to_string(),
        }
    }

    #[test]
    fn add_allocates_after_the_archive_and_preserves_the_file() {
        let v = vault("insert");
        assert!(seed(&v, "| **GB-040** | archived |\n"));
        let Ok(done) = add(&v.0, &request("NEW-RULE"), false) else {
            panic!("add failed");
        };
        assert_eq!(done.id, "GB-041");
        assert_eq!(done.pending, Pending::Added);
        let after = fs::read_to_string(v.0.join("governance/backlog.md")).unwrap_or_default();
        assert_eq!(after.lines().count(), BACKLOG.lines().count() + 1);
        assert_eq!(after.replacen(&format!("{}\n", done.row), "", 1), BACKLOG);
        assert!(after.contains("**Stenio: NEW-RULE [S].** Evidence: seen"));
        let doc = fs::read_to_string(v.0.join("governance/area.md")).unwrap_or_default();
        assert!(doc.contains("pending: [GB-002, GB-041]"));
        assert!(
            !fs::read_dir(v.0.join("governance"))
                .map(|d| d
                    .flatten()
                    .any(|e| e.file_name().to_string_lossy().contains(".bak")))
                .unwrap_or(true),
            "the writer must not leave a .bak in the synced vault"
        );
    }

    #[test]
    fn add_refuses_a_title_already_open() {
        let v = vault("dup");
        assert!(seed(&v, "| **GB-040** | archived |\n"));
        let Err(err) = add(&v.0, &request("Stenio: old-rule"), false) else {
            panic!("duplicate title accepted");
        };
        assert!(err.contains("duplicate") && err.contains("GB-002"), "{err}");
        let after = fs::read_to_string(v.0.join("governance/backlog.md")).unwrap_or_default();
        assert_eq!(after, BACKLOG);
    }

    #[test]
    fn add_refuses_a_semantic_duplicate_unless_overridden() {
        let v = vault("similar");
        assert!(seed(&v, "| **GB-040** | archived |\n"));
        let mut r = request("Stenio: OLD-RULE-EXTENDED");
        let Err(err) = add(&v.0, &r, false) else {
            panic!("semantic duplicate accepted");
        };
        assert!(
            err.contains("GB-002") && err.contains("--duplicate-of"),
            "{err}"
        );
        assert!(request("Stenio: BRAND-NEW-CHECK").duplicate_of.is_none());
        assert!(add(&v.0, &request("Stenio: BRAND-NEW-CHECK"), true).is_ok());
        r.duplicate_of = Some("GB-002".to_string());
        let Ok(done) = add(&v.0, &r, false) else {
            panic!("override refused");
        };
        assert!(done.row.contains("Related: GB-002"), "{}", done.row);
        r.duplicate_of = Some("GB-777".to_string());
        assert!(add(&v.0, &r, true).is_err());
    }

    /// Two rows that share a `file:line` and nothing else are a pair: the artifact, not the title.
    const CITED: &str = "| ID | Item | Ref | Sev | State | Origin | Recurrence |\n\
|---|---|---|---|---|---|---|\n\
| **GB-002** | **Stenio: GHOST-TOKEN-SHAPE.** Evidence: src/backlog/ghost.rs:372 accepts any ALL-CAPS token as a rule id. Desired behaviour: y. Acceptance: z. Origin: a. Status: open. | [`area.md`](area.md) | 🟡 | open | a | — |\n\
\nFooter kept.\n";

    #[test]
    fn add_refuses_a_row_that_cites_the_same_line() {
        let v = vault("cited");
        assert!(seed_queue(&v, CITED, "| **GB-040** | archived |\n"));
        let mut r = request("Stenio: VERDICT-BRANCH");
        r.evidence = "the same statement src/backlog/ghost.rs:372 decides the verdict".to_string();
        let Err(err) = add(&v.0, &r, false) else {
            panic!("citation duplicate accepted");
        };
        assert!(
            err.contains("GB-002") && err.contains("GB-041"),
            "the refusal names both ids: {err}"
        );
        assert!(err.contains("src/backlog/ghost.rs"), "{err}");
        assert!(
            err.contains("0.00"),
            "the refusal names the title score: {err}"
        );
        assert_eq!(
            fs::read_to_string(v.0.join("governance/backlog.md")).unwrap_or_default(),
            CITED,
            "a refusal writes nothing"
        );
    }

    #[test]
    fn add_accepts_two_rows_that_share_words_but_no_artefact() {
        let v = vault("words");
        assert!(seed_queue(&v, CITED, "| **GB-040** | archived |\n"));
        let mut r = request("Stenio: VERDICT-BRANCH");
        r.evidence = "the same statement decides the verdict of a token".to_string();
        let Ok(done) = add(&v.0, &r, false) else {
            panic!("a word-only neighbour must not refuse the row");
        };
        assert_eq!(done.id, "GB-041");
        let after = fs::read_to_string(v.0.join("governance/backlog.md")).unwrap_or_default();
        assert!(after.contains("**Stenio: VERDICT-BRANCH [S].**"), "{after}");
    }

    #[test]
    fn dry_run_reports_the_row_and_writes_nothing() {
        let v = vault("dry");
        assert!(seed(&v, "| **GB-040** | archived |\n"));
        let before_backlog = fs::read(v.0.join("governance/backlog.md")).unwrap_or_default();
        let before_doc = fs::read(v.0.join("governance/area.md")).unwrap_or_default();
        let before_entries = fs::read_dir(v.0.join("governance"))
            .map(|d| d.count())
            .unwrap_or(0);
        let Ok(done) = add(&v.0, &request("DRY-RULE"), true) else {
            panic!("dry run failed");
        };
        assert_eq!(done.id, "GB-041");
        assert!(done.row.contains("**Stenio: DRY-RULE [S].**"));
        assert_eq!(
            fs::read(v.0.join("governance/backlog.md")).unwrap_or_default(),
            before_backlog
        );
        assert_eq!(
            fs::read(v.0.join("governance/area.md")).unwrap_or_default(),
            before_doc
        );
        assert_eq!(
            fs::read_dir(v.0.join("governance"))
                .map(|d| d.count())
                .unwrap_or(0),
            before_entries,
            "dry run must not create a backup or temp file"
        );
    }

    #[test]
    fn add_refuses_a_backlog_without_gb_rows() {
        let v = vault("empty");
        assert!(fs::create_dir_all(v.0.join("governance")).is_ok());
        assert!(
            fs::write(
                v.0.join("governance/backlog.md"),
                "| ID | Item |\n|---|---|\n"
            )
            .is_ok()
        );
        let Err(err) = add(&v.0, &request("NO-ROW"), false) else {
            panic!("write without a GB row accepted");
        };
        assert!(err.contains("no GB row"), "{err}");
    }

    /// The `--ref` document of GB-520: it sits in `governance/` next to the queue file and the
    /// author names it without the directory.
    const BESIDE_REF: &str = "egm-method-with-stenio.md";

    fn seed_beside_ref(v: &Vault) -> bool {
        seed(v, "| **GB-040** | archived |\n")
            && fs::write(
                v.0.join("governance").join(BESIDE_REF),
                "---\ntags: [gov]\npending: []\n---\n# EGM\n",
            )
            .is_ok()
    }

    fn drift_of(vault_root: &Path, id: &str) -> Vec<String> {
        crate::backlog::audit_backlog(vault_root)
            .violations
            .into_iter()
            .filter(|x| x.rule_id == "DOC-BACKLOG-DRIFT" && x.snippet == id)
            .map(|x| x.message)
            .collect()
    }

    #[test]
    fn bare_ref_links_the_document_beside_the_queue_without_drift() {
        let v = vault("ref-beside");
        assert!(seed_beside_ref(&v));
        let mut r = request("NEW-RULE");
        r.doc = BESIDE_REF.to_string();
        let Ok(done) = add(&v.0, &r, false) else {
            panic!("add failed");
        };
        assert!(
            done.row
                .contains("[`egm-method-with-stenio.md`](egm-method-with-stenio.md)"),
            "the link must be relative to the queue file: {}",
            done.row
        );
        assert!(
            !done.row.contains(&format!("](../{BESIDE_REF})")),
            "the link must not climb out of the queue directory: {}",
            done.row
        );
        assert_eq!(done.doc, PathBuf::from("governance").join(BESIDE_REF));
        assert_eq!(done.pending, Pending::Added);
        let doc = fs::read_to_string(v.0.join("governance").join(BESIDE_REF)).unwrap_or_default();
        assert!(doc.contains(&format!("pending: [{}]", done.id)), "{doc}");
        let drift = drift_of(&v.0, &done.id);
        assert!(
            drift.is_empty(),
            "a row written by opportunity add must not drift: {drift:?}"
        );
    }

    /// Mutation proof: the same row with the old link is exactly what `DOC-BACKLOG-DRIFT`
    /// reports, so the assertion above is owed to the resolved document, not to a silent audit.
    #[test]
    fn the_old_link_is_what_the_backlog_audit_reports() {
        let v = vault("ref-old");
        assert!(seed_beside_ref(&v));
        let mut r = request("NEW-RULE");
        r.doc = BESIDE_REF.to_string();
        let Ok(done) = add(&v.0, &r, false) else {
            panic!("add failed");
        };
        let queue = v.0.join("governance/backlog.md");
        let written = fs::read_to_string(&queue).unwrap_or_default();
        let old = written.replace(
            "](egm-method-with-stenio.md)",
            &format!("](../{BESIDE_REF})"),
        );
        assert!(old != written, "the fixture row must carry the fixed link");
        assert!(fs::write(&queue, old).is_ok());
        let drift = drift_of(&v.0, &done.id);
        assert_eq!(drift.len(), 1, "{drift:?}");
        assert!(drift[0].contains("does not exist"), "{drift:?}");
    }

    /// `--path` naming the queue directory itself: the base is the queue *file*, so the link is
    /// still `egm-method-with-stenio.md` (GB-520).
    #[test]
    fn link_is_anchored_on_the_queue_file_not_the_queue_directory() {
        let v = vault("ref-qdir");
        assert!(seed_beside_ref(&v));
        let root = v.0.join("governance");
        let mut r = request("NEW-RULE");
        r.doc = BESIDE_REF.to_string();
        let Ok(done) = add(&root, &r, false) else {
            panic!("add failed");
        };
        assert!(
            done.row
                .contains("[`egm-method-with-stenio.md`](egm-method-with-stenio.md)"),
            "{}",
            done.row
        );
    }

    /// A catalogue with one pattern measured once and one measured three times.
    const CATALOGUE: &str = "# Failure patterns\n\n\
        ## 1. One day only\n\n\
        **Evidence.** Observed 2026-11-06 in one place.\n\n\
        ## 2. Three days\n\n\
        2026-10-13 lost the pair; 2026-11-02 the same shape; 2026-11-23 again.\n";

    fn seed_catalogue(v: &Vault) -> bool {
        fs::write(v.0.join("governance/failure-patterns.md"), CATALOGUE).is_ok()
    }

    #[test]
    fn a_rule_needs_three_dated_occurrences_counted_from_the_catalogue() {
        let v = vault("pattern");
        assert!(seed(&v, "| **GB-040** | archived |\n") && seed_catalogue(&v));
        let mut r = request("thin rule");
        r.class = Class::Rule;
        assert!(
            add(&v.0, &r, false).is_err(),
            "a rule without --pattern-ref was accepted"
        );
        r.pattern_ref = Some("one-day-only".into());
        let Err(err) = add(&v.0, &r, false) else {
            panic!("one dated occurrence passed the gate");
        };
        assert!(err.contains("1 dated occurrence"), "{err}");
        r.pattern_ref = Some("three-days".into());
        let Ok(done) = add(&v.0, &r, false) else {
            panic!("three dated occurrences were refused");
        };
        assert!(
            done.row.contains("**Stenio: thin rule [R].**"),
            "{}",
            done.row
        );
        assert!(done.row.contains("Pattern: three-days."), "{}", done.row);
    }

    #[test]
    fn a_defect_without_a_reproduction_is_written_with_a_warning() {
        let v = vault("defect");
        assert!(seed(&v, "| **GB-040** | archived |\n"));
        let mut r = request("close crashes on an empty queue");
        r.class = Class::Defect;
        let Ok(done) = add(&v.0, &r, false) else {
            panic!("a defect without --prove must be written, not refused");
        };
        assert_eq!(done.warnings.len(), 1, "{:?}", done.warnings);
        assert!(done.row.contains("[D]"), "{}", done.row);
        let mut proved = request("the proof is recorded verbatim");
        proved.class = Class::Defect;
        proved.prove = Some("stenio backlog close GB-1 -> panicked at close.rs:12".into());
        let Ok(written) = add(&v.0, &proved, false) else {
            panic!("a proved defect was refused");
        };
        assert!(written.warnings.is_empty(), "{:?}", written.warnings);
        assert!(
            written.row.contains("Proof: stenio backlog close GB-1"),
            "{}",
            written.row
        );
    }
}
