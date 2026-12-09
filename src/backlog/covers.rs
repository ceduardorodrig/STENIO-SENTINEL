//! `stenio backlog covers --path <file>:<line> [--json]` (GB-755).
//!
//! Answers one question before anyone opens a duplicate row or starts duplicate work:
//! which open backlog rows and open pull requests already cover a given `<file>:<line>`?
//!
//! When `<file>` is readable on disk, the target line is inspected for grant acts
//! (`src/hub/grant.rs` constants or dotted act literals) and rule ids (`crate::registry::IDS` /
//! known rule prefixes). Every open row of the registered queues is split into its structured
//! `Evidence:`, `Acceptance:` and remaining `body` fields, and every open pull request of the
//! selected repository is scanned across its `body` (ignoring HTML comments) and `title`.
//!
//! Matching stays exact:
//! - a citation of the same file at a *different* line (`src/hub/grant.rs:42` when the target is
//!   `src/hub/grant.rs:35`) does **not** claim to cover line 35;
//! - an overlapping line/range (`:35`, `:30-45`, `#L35`), an act name (`quota.override`), or a
//!   rule id (`GATE-TRUST`) is a **`direct`** match;
//! - a whole-file mention without a line number (when the target gave `:line`) is reported as
//!   **`file-only`** so it stays visible without inflating the verdict to `covered`;
//! - if no open row matches and the forge cannot be read (unless `--no-prs`), the overall verdict
//!   is **`unproven`** (exit 3) rather than falsely claiming `uncovered`.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use clap::Parser;
use serde_json::{Value, json};

use super::ghost::path_like;
use super::queue_index::{QueueFiles, present_queues};
use super::{CLOSED_STATES, extract_id, header_index, normalize_header, split_row};
use crate::hub::grant;
use crate::hub::merge::{Forge, Gh, plain};

const MAX_PR_PAGES: usize = 20;
const PR_PAGE_SIZE: usize = 100;

/// Canonical grant acts from `src/hub/grant.rs` paired with their Rust constant names.
const GRANT_ACTS: [(&str, &str); 11] = [
    ("QUOTA", grant::QUOTA),
    ("ANSWER", grant::ANSWER),
    ("DISMISS", grant::DISMISS),
    ("RESET", grant::RESET),
    ("GATE", grant::GATE),
    ("GATE_SESSION", grant::GATE_SESSION),
    ("RELEASE", grant::RELEASE),
    ("MERGE", grant::MERGE),
    ("ADOPT", grant::ADOPT),
    ("CLOSE_UNVERIFIED", grant::CLOSE_UNVERIFIED),
    ("RESUME", grant::RESUME),
];

/// Namespaces of dotted act literals recognised on a source line.
const ACT_NAMESPACES: [&str; 8] = [
    "quota", "question", "row", "gate", "release", "merge", "backlog", "dispatch",
];

/// Known Stenio rule prefixes used as a fallback for newly proposed rules not yet in `registry::IDS`.
const RULE_PREFIXES: [&str; 20] = [
    "GATE-", "RUST-", "DOC-", "INFRA-", "SEC-", "FRAPPE-", "HOMELAB-", "BACKLOG-", "ARCH-",
    "CODE-", "SH-", "DEPLOY-", "BUILD-", "QUEUE-", "STENIO-", "I18N-", "JS-", "UWSM-", "BACKUP-",
    "SOCKET-",
];

/// Generic filenames that never match by bare basename alone.
const GENERIC_BASENAMES: [&str; 8] = [
    "mod.rs",
    "lib.rs",
    "main.rs",
    "index.ts",
    "index.tsx",
    "index.js",
    "index.jsx",
    "__init__.py",
];

/// Parsed `--path` target together with any acts and rules derived from that source line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub spec: String,
    pub file: String,
    pub line: Option<usize>,
    pub end_line: Option<usize>,
    pub acts: Vec<String>,
    pub rules: Vec<String>,
    pub source_line: Option<String>,
}

/// Which field of a backlog row or pull request matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Field {
    Evidence,
    Acceptance,
    Body,
    Title,
}

impl Field {
    pub fn as_str(self) -> &'static str {
        match self {
            Field::Evidence => "evidence",
            Field::Acceptance => "acceptance",
            Field::Body => "body",
            Field::Title => "title",
        }
    }
}

/// What kind of citation matched the target.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum MatchKind {
    PathLine,
    Act,
    Rule,
    Path,
}

impl MatchKind {
    pub fn as_str(self) -> &'static str {
        match self {
            MatchKind::PathLine => "path_line",
            MatchKind::Act => "act",
            MatchKind::Rule => "rule",
            MatchKind::Path => "path",
        }
    }
}

/// One individual match inside a field.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hit {
    pub field: Field,
    pub kind: MatchKind,
    pub value: String,
}

/// Per-item verdict for a matching open row or open PR.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum HitVerdict {
    Direct,
    FileOnly,
}

impl HitVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            HitVerdict::Direct => "direct",
            HitVerdict::FileOnly => "file-only",
        }
    }
}

/// Overall coverage verdict for the queried target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Covered,
    Partial,
    Uncovered,
    Unproven,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Covered => "covered",
            Verdict::Partial => "partial",
            Verdict::Uncovered => "uncovered",
            Verdict::Unproven => "unproven",
        }
    }
}

/// One open row that matched the target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RowCover {
    pub id: String,
    pub queue: String,
    pub line: usize,
    pub title: String,
    pub field: Field,
    pub fields: Vec<Field>,
    pub verdict: HitVerdict,
    pub matches: Vec<Hit>,
}

/// One open pull request read from the forge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenPull {
    pub repo: String,
    pub number: u64,
    pub title: String,
    pub body: String,
    pub url: String,
}

/// One open pull request that matched the target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PullCover {
    pub repo: String,
    pub number: u64,
    pub url: String,
    pub title: String,
    pub field: Field,
    pub fields: Vec<Field>,
    pub verdict: HitVerdict,
    pub matches: Vec<Hit>,
}

/// Full coverage report for one `--path` query.
#[derive(Clone, Debug)]
pub struct Report {
    pub target: Target,
    pub verdict: Verdict,
    pub open_rows_scanned: usize,
    pub open_prs_scanned: usize,
    pub rows: Vec<RowCover>,
    pub pulls: Vec<PullCover>,
    pub prs_checked: bool,
    pub notes: Vec<String>,
}

// ── Target parsing and source inspection ───────────────────────────────────────────────────

fn normalize_path(raw: &str) -> String {
    let mut s = raw.trim().replace('\\', "/");
    while let Some(rest) = s.strip_prefix("./") {
        s = rest.to_string();
    }
    while s.ends_with('/') && s.len() > 1 {
        s.pop();
    }
    s
}

/// Parses `<file>`, `<file>:<line>`, or `<file>:<start>-<end>`.
pub fn parse_target(spec: &str) -> Result<Target, String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("--path must not be empty; expected <file>:<line>".to_string());
    }
    let (file_part, line, end_line) = if let Some((left, right)) = trimmed.rsplit_once(':') {
        if right.is_empty() {
            return Err(format!(
                "invalid --path '{trimmed}': trailing ':' with no line number"
            ));
        }
        let (start, end) = parse_line_range(right).ok_or_else(|| {
            format!("invalid --path '{trimmed}': '{right}' is not a positive line number or range")
        })?;
        (left, Some(start), end)
    } else {
        (trimmed, None, None)
    };
    let file = normalize_path(file_part);
    if file.is_empty() || file == "." || file == "/" {
        return Err(format!(
            "invalid --path '{trimmed}': file path is empty; expected <file>:<line>"
        ));
    }
    Ok(Target {
        spec: trimmed.to_string(),
        file,
        line,
        end_line,
        acts: Vec::new(),
        rules: Vec::new(),
        source_line: None,
    })
}

fn parse_line_range(text: &str) -> Option<(usize, Option<usize>)> {
    if let Some((a, b)) = text.split_once('-') {
        let start: usize = a.parse().ok()?;
        let end: usize = b.parse().ok()?;
        if start == 0 || end < start {
            return None;
        }
        Some((start, Some(end)))
    } else {
        let start: usize = text.parse().ok()?;
        if start == 0 {
            return None;
        }
        Some((start, None))
    }
}

/// Resolves `file` under the candidate source roots and extracts acts/rules from the target line(s).
pub fn enrich_target(
    target: &mut Target,
    src_roots: &[PathBuf],
    extra_acts: &[String],
    extra_rules: &[String],
) -> Vec<String> {
    let mut notes = Vec::new();
    let mut acts = BTreeSet::new();
    let mut rules = BTreeSet::new();

    for a in extra_acts {
        let t = a.trim();
        if !t.is_empty() {
            acts.insert(t.to_string());
        }
    }
    for r in extra_rules {
        let t = r.trim();
        if !t.is_empty() {
            rules.insert(t.to_string());
        }
    }

    if let Some(start) = target.line {
        let end = target.end_line.unwrap_or(start);
        match resolve_source_file(&target.file, src_roots) {
            Some(path) => match fs::read_to_string(&path) {
                Ok(content) => {
                    let lines: Vec<&str> = content.lines().collect();
                    if start <= lines.len() {
                        let clamped_end = end.min(lines.len());
                        let snippet = lines[start - 1..clamped_end].join("\n");
                        for act in extract_acts(&snippet) {
                            acts.insert(act);
                        }
                        for rule in extract_rules(&snippet) {
                            rules.insert(rule);
                        }
                        target.source_line = Some(snippet);
                    } else {
                        notes.push(format!(
                            "line {start} is past end of {} ({} lines); matching path only",
                            path.display(),
                            lines.len()
                        ));
                    }
                }
                Err(e) => notes.push(format!(
                    "could not read {}: {e}; matching path only",
                    path.display()
                )),
            },
            None => notes.push(format!(
                "source file '{}' not found locally; matching path and explicit flags only",
                target.file
            )),
        }
    }

    target.acts = acts.into_iter().collect();
    target.rules = rules.into_iter().collect();
    notes
}

fn resolve_source_file(file: &str, roots: &[PathBuf]) -> Option<PathBuf> {
    let direct = Path::new(file);
    if direct.is_absolute() && direct.is_file() {
        return Some(direct.to_path_buf());
    }
    let stripped = file
        .strip_prefix("governance/stenio/")
        .or_else(|| file.strip_prefix("stenio/"));
    for root in roots {
        let candidate = root.join(file);
        if candidate.is_file() {
            return Some(candidate);
        }
        if let Some(rel) = stripped {
            let candidate = root.join(rel);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        let nested = root.join("governance/stenio").join(file);
        if nested.is_file() {
            return Some(nested);
        }
    }
    if direct.is_file() {
        return Some(direct.to_path_buf());
    }
    None
}

/// Extracts grant acts named on a source line: literal dotted acts (`quota.override`) and
/// `grant::<CONST>` references (`grant::QUOTA`).
pub fn extract_acts(text: &str) -> Vec<String> {
    let mut found = BTreeSet::new();
    for (const_name, act) in GRANT_ACTS {
        if contains_token_ci(text, act, is_act_char) {
            found.insert(act.to_string());
        }
        let qualified = format!("grant::{const_name}");
        if contains_token_cs(text, &qualified, is_ident_char) {
            found.insert(act.to_string());
        }
    }
    // Also pick up any quoted `<namespace>.<verb>` literal for forward compatibility.
    for chunk in text.split('"').skip(1).step_by(2) {
        if is_dotted_act(chunk) {
            found.insert(chunk.to_string());
        }
    }
    found.into_iter().collect()
}

fn is_dotted_act(token: &str) -> bool {
    let Some((ns, verb)) = token.split_once('.') else {
        return false;
    };
    ACT_NAMESPACES.contains(&ns)
        && !verb.is_empty()
        && verb
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Extracts Stenio rule ids named on a source line.
pub fn extract_rules(text: &str) -> Vec<String> {
    let mut found = BTreeSet::new();
    for token in text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-')) {
        if is_rule_token(token) {
            found.insert(token.to_string());
        }
    }
    found.into_iter().collect()
}

fn is_rule_token(token: &str) -> bool {
    let mut parts = token.split('-');
    let first = parts.next().unwrap_or_default();
    let rest: Vec<&str> = parts.collect();
    if rest.is_empty() || first.len() < 2 || !first.bytes().all(|b| b.is_ascii_uppercase()) {
        return false;
    }
    if [
        "ADR", "GB", "HB", "SB", "MB", "PR", "RC", "MVP", "UFW", "RULE", "ID",
    ]
    .contains(&first)
    {
        return false;
    }
    if !rest.iter().all(|p| {
        !p.is_empty()
            && p.bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    }) {
        return false;
    }
    crate::registry::IDS.contains(&token)
        || crate::explain::get_explanation(token).is_some()
        || RULE_PREFIXES.iter().any(|prefix| token.starts_with(prefix))
}

fn is_act_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')
}

fn is_rule_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn contains_token_cs(haystack: &str, needle: &str, word_char: fn(u8) -> bool) -> bool {
    if needle.is_empty() {
        return false;
    }
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(needle) {
        let abs = start + pos;
        let end = abs + needle.len();
        let before_ok = abs == 0 || !word_char(bytes[abs - 1]);
        let after_ok = end == bytes.len() || !word_char(bytes[end]);
        if before_ok && after_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn contains_token_ci(haystack: &str, needle: &str, word_char: fn(u8) -> bool) -> bool {
    contains_token_cs(
        &haystack.to_ascii_lowercase(),
        &needle.to_ascii_lowercase(),
        word_char,
    )
}

// ── Row field splitting ────────────────────────────────────────────────────────────────────

/// Structured fields carved out of a backlog row's Item cell (plus its Ref link).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RowSections {
    pub evidence: String,
    pub acceptance: String,
    pub body: String,
}

#[derive(Clone, Copy)]
enum SectionTag {
    Evidence,
    Acceptance,
    Body,
}

/// Splits a backlog `Item` cell into `Evidence`, `Acceptance`, and `body` spans.
pub fn split_item_sections(item: &str, reference: &str) -> RowSections {
    const MARKERS: [(&str, SectionTag); 12] = [
        ("evidence:", SectionTag::Evidence),
        ("evidência:", SectionTag::Evidence),
        ("evidencia:", SectionTag::Evidence),
        ("acceptance:", SectionTag::Acceptance),
        ("aceite:", SectionTag::Acceptance),
        ("critério de aceite:", SectionTag::Acceptance),
        ("desired behaviour:", SectionTag::Body),
        ("desired behavior:", SectionTag::Body),
        ("comportamento desejado:", SectionTag::Body),
        ("origin:", SectionTag::Body),
        ("status:", SectionTag::Body),
        ("related:", SectionTag::Body),
    ];

    let lower = item.to_lowercase();
    let mut cuts: Vec<(usize, usize, SectionTag)> = Vec::new();
    for (marker, tag) in MARKERS {
        let mut search_from = 0;
        while let Some(rel) = lower[search_from..].find(marker) {
            let at = search_from + rel;
            let content_start = at + marker.len();
            let boundary = at == 0
                || lower[..at]
                    .chars()
                    .next_back()
                    .is_none_or(|c| c.is_whitespace() || matches!(c, '*' | '.' | ';' | '|' | '('));
            if boundary
                && lower.is_char_boundary(at)
                && item.is_char_boundary(at)
                && item.is_char_boundary(content_start)
            {
                // Skip leading `**` immediately before a bolded field header like `**Evidence:**`.
                let span_start = item[..at].trim_end_matches('*').len();
                cuts.push((span_start, content_start, tag));
            }
            search_from = content_start;
        }
    }
    cuts.sort_by_key(|(start, _, _)| *start);
    // Drop overlapping cuts.
    let mut clean_cuts: Vec<(usize, usize, SectionTag)> = Vec::new();
    for cut in cuts {
        if clean_cuts.last().is_none_or(|prev| cut.0 >= prev.1) {
            clean_cuts.push(cut);
        }
    }

    let mut sections = RowSections::default();
    let mut push = |tag: SectionTag, slice: &str| {
        let trimmed = slice.trim().trim_start_matches('*').trim();
        if trimmed.is_empty() {
            return;
        }
        let slot = match tag {
            SectionTag::Evidence => &mut sections.evidence,
            SectionTag::Acceptance => &mut sections.acceptance,
            SectionTag::Body => &mut sections.body,
        };
        if !slot.is_empty() {
            slot.push(' ');
        }
        slot.push_str(trimmed);
    };

    if clean_cuts.is_empty() {
        push(SectionTag::Body, item);
    } else {
        push(SectionTag::Body, &item[..clean_cuts[0].0]);
        for (idx, (_, content_start, tag)) in clean_cuts.iter().enumerate() {
            let end = clean_cuts
                .get(idx + 1)
                .map_or(item.len(), |(next, _, _)| *next);
            if *content_start <= end {
                push(*tag, &item[*content_start..end]);
            }
        }
    }
    if !reference.trim().is_empty() {
        push(SectionTag::Body, reference);
    }
    sections
}

// ── Citation matching ──────────────────────────────────────────────────────────────────────

/// Finds every path, path+line, act and rule hit inside `text` for `target`.
pub fn match_field(target: &Target, field: Field, text: &str) -> Vec<Hit> {
    if text.trim().is_empty() {
        return Vec::new();
    }
    let mut hits = BTreeSet::new();

    for token in scan_path_tokens(text) {
        if let Some(kind) = compare_path(target, &token.path, token.range) {
            hits.insert(Hit {
                field,
                kind,
                value: token.raw,
            });
        }
    }
    for act in &target.acts {
        if contains_token_ci(text, act, is_act_char) {
            hits.insert(Hit {
                field,
                kind: MatchKind::Act,
                value: act.clone(),
            });
        }
    }
    for rule in &target.rules {
        if contains_token_cs(text, rule, is_rule_char) {
            hits.insert(Hit {
                field,
                kind: MatchKind::Rule,
                value: rule.clone(),
            });
        }
    }
    hits.into_iter().collect()
}

struct PathToken {
    raw: String,
    path: String,
    range: Option<(usize, usize)>,
}

/// Scans `text` for path tokens, extracting optional `:line`, `:start-end`, `#Lline`, or `#Lstart-Lend`.
fn scan_path_tokens(text: &str) -> Vec<PathToken> {
    let mut out = Vec::new();
    for raw in text.split(|c: char| {
        c.is_whitespace() || matches!(c, '`' | '(' | ')' | '[' | ']' | ',' | ';' | '"' | '\'')
    }) {
        let token = raw.trim_matches(|c: char| matches!(c, '*' | '.' | ':' | '|' | '—'));
        if token.is_empty() {
            continue;
        }
        let (path_part, range) = split_path_and_line(token);
        let norm = normalize_path(path_part);
        if norm.is_empty() {
            continue;
        }
        if path_like(&norm) || norm.contains('/') {
            out.push(PathToken {
                raw: token.to_string(),
                path: norm,
                range,
            });
        }
    }
    out
}

fn split_path_and_line(token: &str) -> (&str, Option<(usize, usize)>) {
    if let Some((head, tail)) = token.rsplit_once("#L")
        && let Some(range) = parse_github_line_anchor(tail)
    {
        return (head, Some(range));
    }
    if let Some((head, tail)) = token.rsplit_once(':')
        && let Some((start, end)) = parse_line_range(tail)
    {
        return (head, Some((start, end.unwrap_or(start))));
    }
    (token, None)
}

fn parse_github_line_anchor(tail: &str) -> Option<(usize, usize)> {
    if let Some((a, b)) = tail.split_once("-L") {
        let start: usize = a.parse().ok()?;
        let end: usize = b.parse().ok()?;
        (start > 0 && end >= start).then_some((start, end))
    } else {
        let start: usize = tail.parse().ok()?;
        (start > 0).then_some((start, start))
    }
}

fn compare_path(
    target: &Target,
    cited_path: &str,
    cited_range: Option<(usize, usize)>,
) -> Option<MatchKind> {
    let target_range = target.line.map(|s| (s, target.end_line.unwrap_or(s)));

    let path_matches = if cited_path == target.file {
        true
    } else if cited_path.contains('/') && target.file.contains('/') {
        let suffix_cited = format!("/{cited_path}");
        let suffix_target = format!("/{}", target.file);
        target.file.ends_with(&suffix_cited) || cited_path.ends_with(&suffix_target)
    } else if !cited_path.contains('/') && target.file.contains('/') {
        // A bare filename (`grant.rs:35`) matches only when an explicit line matches and the
        // filename is specific (not `mod.rs` / `lib.rs` / `main.rs`).
        let base = target.file.rsplit('/').next().unwrap_or("");
        base == cited_path
            && !GENERIC_BASENAMES.contains(&base)
            && cited_range.is_some()
            && target_range.is_some()
    } else {
        false
    };

    if !path_matches {
        return None;
    }

    match (target_range, cited_range) {
        (Some((ts, te)), Some((cs, ce))) => {
            if cs <= te && ts <= ce {
                Some(MatchKind::PathLine)
            } else {
                // Same file, explicitly different line: does not cover the target line.
                None
            }
        }
        (Some(_), None) => Some(MatchKind::Path),
        (None, Some(_)) | (None, None) => Some(MatchKind::Path),
    }
}

fn classify_hits(target: &Target, hits: &[Hit]) -> HitVerdict {
    let is_direct = hits.iter().any(|h| match h.kind {
        MatchKind::PathLine | MatchKind::Act | MatchKind::Rule => true,
        MatchKind::Path => target.line.is_none(),
    });
    if is_direct {
        HitVerdict::Direct
    } else {
        HitVerdict::FileOnly
    }
}

fn summarize_fields(hits: &[Hit]) -> (Field, Vec<Field>) {
    let mut fields: Vec<Field> = hits.iter().map(|h| h.field).collect();
    fields.sort();
    fields.dedup();
    let primary = fields.first().copied().unwrap_or(Field::Body);
    (primary, fields)
}

// ── Queue scanning ─────────────────────────────────────────────────────────────────────────

struct ParsedOpenRow {
    id: String,
    queue: String,
    line: usize,
    title: String,
    item: String,
    reference: String,
}

fn read_open_rows(text: &str, prefix: &str) -> Vec<ParsedOpenRow> {
    let id_prefix = format!("{prefix}-");
    let mut out = Vec::new();
    let mut cols: Option<(usize, usize, Option<usize>, Option<usize>)> = None;
    for (idx, line) in text.lines().enumerate() {
        let cells = split_row(line);
        let Some(first) = cells.first() else { continue };
        if normalize_header(first) == "id" {
            let id_col = header_index(&cells, &["id"]);
            let item_col = header_index(
                &cells,
                &[
                    "item",
                    "items",
                    "tarefa",
                    "descrição",
                    "description",
                    "title",
                ],
            );
            let state_col = header_index(&cells, &["state", "estado", "status"]);
            let ref_col = header_index(&cells, &["ref"]);
            cols = id_col
                .zip(item_col)
                .map(|(i, it)| (i, it, state_col, ref_col));
            continue;
        }
        let Some((id_col, item_col, state_col, ref_col)) = cols else {
            continue;
        };
        let Some(id) = cells.get(id_col).and_then(|c| extract_id(c, &id_prefix)) else {
            continue;
        };
        let state = state_col
            .and_then(|i| cells.get(i))
            .map(|c| c.to_lowercase())
            .unwrap_or_else(|| "open".to_string());
        if CLOSED_STATES.iter().any(|closed| state.contains(closed)) {
            continue;
        }
        let item = cells.get(item_col).cloned().unwrap_or_default();
        let reference = cell_at(&cells, ref_col);
        let title = title_of(line, prefix);
        out.push(ParsedOpenRow {
            id,
            queue: prefix.to_string(),
            line: idx + 1,
            title,
            item,
            reference,
        });
    }
    out
}

/// Checks one backlog markdown file (for unit tests and the vault scanner).
pub fn cover_rows_in_text(target: &Target, text: &str, prefix: &str) -> (usize, Vec<RowCover>) {
    let open = read_open_rows(text, prefix);
    let scanned = open.len();
    let mut hits_out = Vec::new();
    for row in open {
        let sections = split_item_sections(&row.item, &row.reference);
        let mut hits = Vec::new();
        hits.extend(match_field(target, Field::Evidence, &sections.evidence));
        hits.extend(match_field(target, Field::Acceptance, &sections.acceptance));
        hits.extend(match_field(target, Field::Body, &sections.body));
        if hits.is_empty() {
            continue;
        }
        let (field, fields) = summarize_fields(&hits);
        let verdict = classify_hits(target, &hits);
        hits_out.push(RowCover {
            id: row.id,
            queue: row.queue,
            line: row.line,
            title: row.title,
            field,
            fields,
            verdict,
            matches: hits,
        });
    }
    (scanned, hits_out)
}

fn queue_selected(queue: &QueueFiles, only: &[String]) -> bool {
    only.is_empty() || only.iter().any(|p| p.eq_ignore_ascii_case(&queue.prefix))
}

// ── Pull request scanning ──────────────────────────────────────────────────────────────────

/// Strips HTML comments (`<!-- ... -->`) so PR template placeholders never count as coverage.
fn strip_html_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut slice = text;
    while let Some(pos) = slice.find("<!--") {
        out.push_str(&slice[..pos]);
        let after = &slice[pos + 4..];
        match after.find("-->") {
            Some(end) => slice = &after[end + 3..],
            None => return out,
        }
    }
    out.push_str(slice);
    out
}

/// Reads every open pull request of `repo` (`owner/name`) through `forge`.
pub fn fetch_open_pulls(forge: &dyn Forge, repo: &str) -> Result<Vec<OpenPull>, String> {
    if !(plain(repo) && repo.matches('/').count() == 1) {
        return Err(format!("invalid repository '{repo}': expected owner/name"));
    }
    let mut pulls = Vec::new();
    for page in 1..=MAX_PR_PAGES {
        let endpoint = format!("repos/{repo}/pulls?state=open&per_page={PR_PAGE_SIZE}&page={page}");
        let value = match forge.get(&endpoint)? {
            Some(v) => v,
            None => return Err(format!("{repo}: repository not found on the forge")),
        };
        let Some(items) = value.as_array() else {
            return Err(format!("{endpoint}: expected JSON array of pull requests"));
        };
        let count = items.len();
        for item in items {
            let state = item["state"].as_str().unwrap_or("open");
            if !state.eq_ignore_ascii_case("open") {
                continue;
            }
            let Some(number) = item["number"].as_u64() else {
                continue;
            };
            pulls.push(OpenPull {
                repo: repo.to_string(),
                number,
                title: item["title"].as_str().unwrap_or_default().to_string(),
                body: item["body"].as_str().unwrap_or_default().to_string(),
                url: item["html_url"].as_str().unwrap_or_default().to_string(),
            });
        }
        if count < PR_PAGE_SIZE {
            break;
        }
    }
    Ok(pulls)
}

/// Evaluates a list of open pull requests against `target`.
pub fn cover_pulls(target: &Target, pulls: &[OpenPull]) -> Vec<PullCover> {
    let mut out = Vec::new();
    for pr in pulls {
        let clean_body = strip_html_comments(&pr.body);
        let mut hits = Vec::new();
        hits.extend(match_field(target, Field::Body, &clean_body));
        hits.extend(match_field(target, Field::Title, &pr.title));
        if hits.is_empty() {
            continue;
        }
        let (field, fields) = summarize_fields(&hits);
        let verdict = classify_hits(target, &hits);
        out.push(PullCover {
            repo: pr.repo.clone(),
            number: pr.number,
            url: pr.url.clone(),
            title: pr.title.clone(),
            field,
            fields,
            verdict,
            matches: hits,
        });
    }
    out
}

/// Parses a GitHub `owner/name` slug from an HTTPS or SSH remote URL.
pub fn parse_github_slug(url: &str) -> Option<String> {
    let trimmed = url.trim().trim_end_matches('/').trim_end_matches(".git");
    let rest = trimmed
        .strip_prefix("https://github.com/")
        .or_else(|| trimmed.strip_prefix("http://github.com/"))
        .or_else(|| trimmed.strip_prefix("git@github.com:"))
        .or_else(|| trimmed.strip_prefix("ssh://git@github.com/"))?;
    if plain(rest) && rest.matches('/').count() == 1 {
        Some(rest.to_string())
    } else {
        None
    }
}

/// Stdout of one `git` call in `dir`, or `None` when git fails.
fn git_stdout(dir: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).to_string())
}

fn git_remote_slug(dir: &Path) -> Option<String> {
    parse_github_slug(&git_stdout(dir, &["config", "--get", "remote.origin.url"])?)
}

fn git_toplevel(dir: &Path) -> Option<PathBuf> {
    let path = git_stdout(dir, &["rev-parse", "--show-toplevel"])?
        .trim()
        .to_string();
    (!path.is_empty()).then(|| PathBuf::from(path))
}

// ── End-to-end evaluation and rendering ────────────────────────────────────────────────────

/// Runs the full coverage check over queues under `vault` and open PRs in `repos`.
pub fn evaluate(
    target: Target,
    vault: &Path,
    only_queues: &[String],
    repos: &[String],
    forge: Option<&dyn Forge>,
    mut notes: Vec<String>,
) -> Report {
    let mut open_rows_scanned = 0usize;
    let mut rows = Vec::new();

    for queue in present_queues(vault) {
        if !queue_selected(&queue, only_queues) {
            continue;
        }
        match fs::read_to_string(queue.active()) {
            Ok(text) => {
                let (scanned, found) = cover_rows_in_text(&target, &text, &queue.prefix);
                open_rows_scanned += scanned;
                rows.extend(found);
            }
            Err(e) => notes.push(format!("could not read {}: {e}", queue.active().display())),
        }
    }

    let mut open_prs_scanned = 0usize;
    let mut pulls = Vec::new();
    let mut prs_checked = true;
    let mut prs_failed = false;

    if let Some(forge) = forge {
        if repos.is_empty() {
            prs_checked = false;
            notes.push(
                "no repository inferred for open PR scan; pass --repo owner/name".to_string(),
            );
        } else {
            for repo in repos {
                match fetch_open_pulls(forge, repo) {
                    Ok(found) => {
                        open_prs_scanned += found.len();
                        pulls.extend(cover_pulls(&target, &found));
                    }
                    Err(e) => {
                        prs_checked = false;
                        prs_failed = true;
                        notes.push(format!("open PRs for {repo} unreadable: {e}"));
                    }
                }
            }
        }
    } else {
        prs_checked = false;
    }

    rows.sort_by(|a, b| {
        a.verdict
            .cmp(&b.verdict)
            .then_with(|| a.field.cmp(&b.field))
            .then_with(|| a.id.cmp(&b.id))
    });
    pulls.sort_by(|a, b| {
        a.verdict
            .cmp(&b.verdict)
            .then_with(|| a.repo.cmp(&b.repo))
            .then_with(|| a.number.cmp(&b.number))
    });

    let has_direct = rows.iter().any(|r| r.verdict == HitVerdict::Direct)
        || pulls.iter().any(|p| p.verdict == HitVerdict::Direct);
    let has_any = !rows.is_empty() || !pulls.is_empty();

    let verdict = if has_direct {
        Verdict::Covered
    } else if has_any {
        Verdict::Partial
    } else if prs_failed {
        Verdict::Unproven
    } else {
        Verdict::Uncovered
    };

    Report {
        target,
        verdict,
        open_rows_scanned,
        open_prs_scanned,
        rows,
        pulls,
        prs_checked,
        notes,
    }
}

impl Report {
    /// Machine-readable JSON value.
    pub fn to_json(&self) -> Value {
        let rows: Vec<Value> = self
            .rows
            .iter()
            .map(|r| {
                json!({
                    "id": r.id,
                    "queue": r.queue,
                    "line": r.line,
                    "title": r.title,
                    "field": r.field.as_str(),
                    "fields": field_names(&r.fields),
                    "verdict": r.verdict.as_str(),
                    "matches": hits_json(&r.matches),
                })
            })
            .collect();
        let pulls: Vec<Value> = self
            .pulls
            .iter()
            .map(|p| {
                json!({
                    "repo": p.repo,
                    "number": p.number,
                    "url": p.url,
                    "title": p.title,
                    "field": p.field.as_str(),
                    "fields": field_names(&p.fields),
                    "verdict": p.verdict.as_str(),
                    "matches": hits_json(&p.matches),
                })
            })
            .collect();
        json!({
            "target": {
                "spec": self.target.spec,
                "file": self.target.file,
                "line": self.target.line,
                "end_line": self.target.end_line,
                "acts": self.target.acts,
                "rules": self.target.rules,
            },
            "verdict": self.verdict.as_str(),
            "counts": {
                "open_rows_scanned": self.open_rows_scanned,
                "open_prs_scanned": self.open_prs_scanned,
                "matching_rows": self.rows.len(),
                "matching_prs": self.pulls.len(),
            },
            "rows": rows,
            "pulls": pulls,
            "prs_checked": self.prs_checked,
            "notes": self.notes,
        })
    }

    /// Plain human-readable table.
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        let mut extras = Vec::new();
        if !self.target.acts.is_empty() {
            extras.push(format!("acts: {}", self.target.acts.join(", ")));
        }
        if !self.target.rules.is_empty() {
            extras.push(format!("rules: {}", self.target.rules.join(", ")));
        }
        if extras.is_empty() {
            let _ = writeln!(out, "target: {}", self.target.spec);
        } else {
            let _ = writeln!(out, "target: {} ({})", self.target.spec, extras.join("; "));
        }
        let _ = writeln!(
            out,
            "verdict: {} ({} matching row(s), {} matching PR(s); scanned {} open row(s), {} open PR(s))",
            self.verdict.as_str(),
            self.rows.len(),
            self.pulls.len(),
            self.open_rows_scanned,
            self.open_prs_scanned,
        );
        for r in &self.rows {
            let matched = format_hits(&r.matches);
            let _ = writeln!(
                out,
                "  row  {:<8}  field={:<10}  verdict={:<9}  matched={}  -- {}",
                r.id,
                r.field.as_str(),
                r.verdict.as_str(),
                matched,
                r.title,
            );
        }
        for p in &self.pulls {
            let matched = format_hits(&p.matches);
            let _ = writeln!(
                out,
                "  pr   {}#{}  field={:<10}  verdict={:<9}  matched={}  -- {}",
                p.repo,
                p.number,
                p.field.as_str(),
                p.verdict.as_str(),
                matched,
                p.title,
            );
        }
        for note in &self.notes {
            let _ = writeln!(out, "note: {note}");
        }
        out
    }
}

fn format_hits(hits: &[Hit]) -> String {
    hits.iter()
        .map(|h| format!("{}({})", h.kind.as_str(), h.value))
        .collect::<Vec<_>>()
        .join(", ")
}

// ── CLI ────────────────────────────────────────────────────────────────────────────────────

#[derive(Parser, Debug)]
#[command(
    name = "stenio backlog covers",
    about = "List every open backlog row and open PR covering a file:line (by path, act or rule)",
    after_help = "Verdicts: covered (at least one open row or open PR directly names the \
                  file:line, act or rule) · partial (only a whole-file mention exists) · \
                  uncovered (no open row or open PR matched) · unproven (no row matched and open \
                  PRs could not be read from the forge; exits 3)."
)]
struct CoversArgs {
    /// Target location to check, e.g. src/hub/grant.rs:35 or src/gate/judge.rs:29
    #[arg(long = "path", value_name = "FILE[:LINE]")]
    target: String,
    /// Machine-readable JSON report
    #[arg(long)]
    json: bool,
    /// Vault root holding the backlog queues (default: discovered from cwd)
    #[arg(long, value_name = "DIR")]
    vault: Option<PathBuf>,
    /// Source tree root used to read FILE[:LINE] for act and rule extraction
    #[arg(long, value_name = "DIR")]
    src_root: Option<PathBuf>,
    /// Queue prefix filter (GB, HB, SB, MB); all queues when omitted
    #[arg(long)]
    queue: Vec<String>,
    /// GitHub repository owner/name to query for open PRs (repeatable; default: git origin)
    #[arg(long = "repo", value_name = "OWNER/NAME")]
    repo: Vec<String>,
    /// Additional grant act name to match alongside any act extracted from FILE:LINE
    #[arg(long = "act")]
    act: Vec<String>,
    /// Additional rule id to match alongside any rule extracted from FILE:LINE
    #[arg(long = "rule")]
    rule: Vec<String>,
    /// Skip querying GitHub open pull requests (queues only)
    #[arg(long)]
    no_prs: bool,
}

/// Entry point of `stenio backlog covers`.
/// Exit codes: 0 evaluated, 1 no queues under vault, 2 usage error, 3 unproven (forge unreadable).
pub fn run_cli(argv: &[String]) -> i32 {
    let args = match CoversArgs::try_parse_from(argv) {
        Ok(a) => a,
        Err(e) => return crate::util::usage_exit(&e),
    };
    let mut target = match parse_target(&args.target) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    for repo in &args.repo {
        if !(plain(repo) && repo.matches('/').count() == 1) {
            eprintln!("invalid --repo '{repo}': expected owner/name");
            return 2;
        }
    }

    let vault = crate::opportunity::vault_root(args.vault.as_deref());
    if present_queues(&vault).is_empty() {
        eprintln!(
            "no registered queue under {}: pass --vault <dir>",
            vault.display()
        );
        return 1;
    }

    let cwd = std::env::current_dir().unwrap_or_default();
    let mut src_roots = Vec::new();
    if let Some(root) = &args.src_root {
        src_roots.push(root.clone());
    }
    if let Some(top) = git_toplevel(&cwd) {
        src_roots.push(top);
    }
    src_roots.push(cwd.clone());
    src_roots.push(vault.clone());

    let notes = enrich_target(&mut target, &src_roots, &args.act, &args.rule);

    let only_queues: Vec<String> = args
        .queue
        .iter()
        .map(|q| q.trim().trim_end_matches('-').to_uppercase())
        .filter(|q| !q.is_empty())
        .collect();

    let repos = if args.no_prs {
        Vec::new()
    } else if !args.repo.is_empty() {
        args.repo.clone()
    } else {
        let mut inferred = Vec::new();
        for dir in &src_roots {
            if let Some(slug) = git_remote_slug(dir) {
                inferred.push(slug);
                break;
            }
            let engine_dir = dir.join("governance/stenio");
            if engine_dir.is_dir()
                && let Some(slug) = git_remote_slug(&engine_dir)
            {
                inferred.push(slug);
                break;
            }
        }
        inferred
    };

    let forge: Option<&dyn Forge> = if args.no_prs { None } else { Some(&Gh) };
    let report = evaluate(target, &vault, &only_queues, &repos, forge, notes);

    if args.json {
        if let Ok(text) = serde_json::to_string_pretty(&report.to_json()) {
            println!("{text}");
        }
    } else {
        print!("{}", report.render_text());
    }

    match report.verdict {
        Verdict::Unproven => 3,
        Verdict::Covered | Verdict::Partial | Verdict::Uncovered => 0,
    }
}

/// The text of an optional column, empty when the row is shorter.
fn cell_at(cells: &[String], col: Option<usize>) -> String {
    col.and_then(|i| cells.get(i)).cloned().unwrap_or_default()
}

/// The row's bold title, empty when the line has none.
fn title_of(line: &str, prefix: &str) -> String {
    crate::opportunity::row_title(line, prefix)
        .unwrap_or_default()
        .to_string()
}

fn field_names(fields: &[Field]) -> Vec<&'static str> {
    fields.iter().map(|f| f.as_str()).collect()
}

fn hits_json(hits: &[Hit]) -> Vec<Value> {
    hits.iter()
        .map(|m| {
            json!({
                "field": m.field.as_str(),
                "kind": m.kind.as_str(),
                "value": m.value,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    struct FakeForge {
        responses: BTreeMap<String, Result<Option<Value>, String>>,
    }

    impl FakeForge {
        fn new() -> Self {
            Self {
                responses: BTreeMap::new(),
            }
        }

        fn with_json(mut self, path: &str, value: Value) -> Self {
            self.responses.insert(path.to_string(), Ok(Some(value)));
            self
        }

        fn with_err(mut self, path: &str, err: &str) -> Self {
            self.responses
                .insert(path.to_string(), Err(err.to_string()));
            self
        }
    }

    impl Forge for FakeForge {
        fn get(&self, path: &str) -> Result<Option<Value>, String> {
            match self.responses.get(path) {
                Some(Ok(v)) => Ok(v.clone()),
                Some(Err(e)) => Err(e.clone()),
                None => Ok(Some(json!([]))),
            }
        }

        fn raw(&self, _path: &str) -> Result<String, String> {
            Err("unused".to_string())
        }

        fn merge(&self, _path: &str, _head: &str) -> Result<Value, String> {
            Err("unused".to_string())
        }
    }

    const HEAD: &str =
        "| ID | Item | Ref | Sev | State | Origin | Recurrence |\n|---|---|---|---|---|---|---|\n";

    /// Writes the fixture queue: the table head and the given rows.
    fn write_queue(vault: &Path, rows: &str) {
        assert!(fs::write(vault.join("governance/backlog.md"), format!("{HEAD}{rows}")).is_ok());
    }

    fn fixture_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("stenio-covers-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        assert!(fs::create_dir_all(&dir).is_ok());
        dir
    }

    #[test]
    fn parse_target_handles_line_range_file_and_errors() {
        let one = parse_target("./src/hub/grant.rs:35").expect("valid file:line");
        assert_eq!(one.file, "src/hub/grant.rs");
        assert_eq!(one.line, Some(35));
        assert_eq!(one.end_line, None);

        let range = parse_target("src/hub/grant.rs:35-45").expect("valid range");
        assert_eq!(range.line, Some(35));
        assert_eq!(range.end_line, Some(45));

        let file_only = parse_target("src/hub/grant.rs").expect("valid file");
        assert_eq!(file_only.line, None);

        assert!(parse_target("").is_err());
        assert!(parse_target("src/hub/grant.rs:0").is_err());
        assert!(parse_target("src/hub/grant.rs:abc").is_err());
        assert!(parse_target("src/hub/grant.rs:45-35").is_err());
        assert!(parse_target(":35").is_err());
    }

    #[test]
    fn enriches_target_with_act_and_rule_from_source_line() {
        let root = fixture_dir("enrich");
        let src = root.join("src/hub");
        assert!(fs::create_dir_all(&src).is_ok());
        assert!(
            fs::write(
                src.join("grant.rs"),
                "line1\npub const QUOTA: &str = \"quota.override\";\n// see GATE-TRUST and grant::MERGE\n",
            )
            .is_ok()
        );

        let mut t1 = parse_target("src/hub/grant.rs:2").expect("t1");
        let notes = enrich_target(&mut t1, std::slice::from_ref(&root), &[], &[]);
        assert!(notes.is_empty());
        assert_eq!(t1.acts, vec!["quota.override"]);
        assert!(t1.rules.is_empty());

        let mut t2 = parse_target("src/hub/grant.rs:3").expect("t2");
        enrich_target(&mut t2, std::slice::from_ref(&root), &[], &[]);
        assert_eq!(t2.acts, vec!["merge.approve"]);
        assert_eq!(t2.rules, vec!["GATE-TRUST"]);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn matches_row_evidence_acceptance_and_body_with_exact_field() {
        let backlog = format!(
            "{HEAD}\
| **GB-740** | **Stenio: QUOTA-AUDIT.** Audit quota override. Evidence: `src/hub/grant.rs:35` defines `quota.override`. Desired behaviour: log calls. Acceptance: unit test passes. Origin: 2026-12-09. Status: open. | [doc](doc.md) | 🟡 | open | 2026-12-09 | — |\n\
| **GB-741** | **Stenio: QUOTA-TEST.** Verify quota. Evidence: unrelated text. Desired behaviour: test it. Acceptance: `quota.override` requires a signed grant. Origin: 2026-12-09. Status: open. | [doc](doc.md) | 🟡 | open | 2026-12-09 | — |\n\
| **GB-742** | **Stenio: GRANT-DOC.** Clean up `src/hub/grant.rs` comments. Evidence: docs drift. Acceptance: clean build. Origin: 2026-12-09. Status: open. | [doc](doc.md) | 🟢 | open | 2026-12-09 | — |\n\
| **GB-743** | **Stenio: MERGE-ACT.** Other line. Evidence: `src/hub/grant.rs:42` defines `merge.approve`. Acceptance: test passes. Origin: 2026-12-09. Status: open. | [doc](doc.md) | 🟡 | open | 2026-12-09 | — |\n\
| **GB-744** | **Stenio: CLOSED-ROW.** Evidence: `src/hub/grant.rs:35`. Acceptance: done. Origin: 2026-12-09. Status: closed. | [doc](doc.md) | 🟡 | resolved | 2026-12-09 | — |\n"
        );

        let mut target = parse_target("src/hub/grant.rs:35").expect("target");
        target.acts = vec!["quota.override".to_string()];

        let (scanned, covers) = cover_rows_in_text(&target, &backlog, "GB");
        assert_eq!(scanned, 4, "resolved row must be skipped");
        assert_eq!(
            covers.len(),
            3,
            "other-line row GB-743 must not match line 35"
        );

        let gb740 = covers.iter().find(|r| r.id == "GB-740").expect("GB-740");
        assert_eq!(gb740.field, Field::Evidence);
        assert_eq!(gb740.verdict, HitVerdict::Direct);
        assert!(gb740.matches.iter().any(|m| m.kind == MatchKind::PathLine));
        assert!(gb740.matches.iter().any(|m| m.kind == MatchKind::Act));

        let gb741 = covers.iter().find(|r| r.id == "GB-741").expect("GB-741");
        assert_eq!(gb741.field, Field::Acceptance);
        assert_eq!(gb741.verdict, HitVerdict::Direct);

        let gb742 = covers.iter().find(|r| r.id == "GB-742").expect("GB-742");
        assert_eq!(gb742.field, Field::Body);
        assert_eq!(gb742.verdict, HitVerdict::FileOnly);
    }

    #[test]
    fn matches_open_prs_and_ignores_html_comments() {
        let forge = FakeForge::new().with_json(
            "repos/owner/repo/pulls?state=open&per_page=100&page=1",
            json!([
                {
                    "number": 142,
                    "state": "open",
                    "title": "Harden GATE-TRUST checks",
                    "body": "Covers src/gate/judge.rs#L29 and enforces GATE-TRUST.",
                    "html_url": "https://github.com/owner/repo/pull/142"
                },
                {
                    "number": 143,
                    "state": "open",
                    "title": "Unrelated PR",
                    "body": "<!-- Template example: src/gate/judge.rs:29 GATE-TRUST -->\nFixes README typo.",
                    "html_url": "https://github.com/owner/repo/pull/143"
                },
                {
                    "number": 144,
                    "state": "open",
                    "title": "Different line in same file",
                    "body": "Touches src/gate/judge.rs:999 only.",
                    "html_url": "https://github.com/owner/repo/pull/144"
                }
            ]),
        );

        let pulls = fetch_open_pulls(&forge, "owner/repo").expect("fetch");
        assert_eq!(pulls.len(), 3);

        let mut target = parse_target("governance/stenio/src/gate/judge.rs:29").expect("target");
        target.rules = vec!["GATE-TRUST".to_string()];

        let matched = cover_pulls(&target, &pulls);
        assert_eq!(
            matched.len(),
            1,
            "HTML comments and different lines must not match"
        );
        assert_eq!(matched[0].number, 142);
        assert_eq!(matched[0].field, Field::Body);
        assert_eq!(matched[0].verdict, HitVerdict::Direct);
        assert!(
            matched[0]
                .matches
                .iter()
                .any(|m| m.kind == MatchKind::PathLine)
        );
        assert!(matched[0].matches.iter().any(|m| m.kind == MatchKind::Rule));
    }

    #[test]
    fn evaluate_distinguishes_covered_partial_uncovered_and_unproven() {
        let vault = fixture_dir("eval");
        assert!(fs::create_dir_all(vault.join("governance")).is_ok());
        write_queue(
            &vault,
            "| **GB-750** | **Stenio: FILE-ONLY.** Evidence: mentions `src/hub/owner.rs` generally. Acceptance: clean. Origin: 2026-12-09. Status: open. | [d](doc.md) | 🟡 | open | 2026-12-09 | — |\n",
        );

        let empty_forge = FakeForge::new();
        let broken_forge = FakeForge::new().with_err(
            "repos/owner/repo/pulls?state=open&per_page=100&page=1",
            "gh not authenticated",
        );

        // 1. Whole-file mention with specific line -> Partial
        let t_partial = parse_target("src/hub/owner.rs:400").expect("partial");
        let rep_partial = evaluate(
            t_partial,
            &vault,
            &[],
            &["owner/repo".to_string()],
            Some(&empty_forge),
            Vec::new(),
        );
        assert_eq!(rep_partial.verdict, Verdict::Partial);
        assert_eq!(rep_partial.rows.len(), 1);
        assert_eq!(rep_partial.rows[0].verdict, HitVerdict::FileOnly);

        // 2. No row, empty PRs -> Uncovered
        let t_uncovered = parse_target("src/hub/quota.rs:150").expect("uncovered");
        let rep_uncovered = evaluate(
            t_uncovered,
            &vault,
            &[],
            &["owner/repo".to_string()],
            Some(&empty_forge),
            Vec::new(),
        );
        assert_eq!(rep_uncovered.verdict, Verdict::Uncovered);

        // 3. No row, unreadable forge -> Unproven (honest unknown)
        let t_unproven = parse_target("src/hub/quota.rs:150").expect("unproven");
        let rep_unproven = evaluate(
            t_unproven,
            &vault,
            &[],
            &["owner/repo".to_string()],
            Some(&broken_forge),
            Vec::new(),
        );
        assert_eq!(rep_unproven.verdict, Verdict::Unproven);
        assert!(!rep_unproven.prs_checked);

        // 4. Open PR covers the line directly -> Covered, and JSON carries expected schema
        let pr_forge = FakeForge::new().with_json(
            "repos/owner/repo/pulls?state=open&per_page=100&page=1",
            json!([{
                "number": 99,
                "state": "open",
                "title": "Fix quota override",
                "body": "Addresses src/hub/quota.rs:145-155.",
                "html_url": "https://github.com/owner/repo/pull/99"
            }]),
        );
        let t_covered = parse_target("src/hub/quota.rs:150").expect("covered");
        let rep_covered = evaluate(
            t_covered,
            &vault,
            &[],
            &["owner/repo".to_string()],
            Some(&pr_forge),
            Vec::new(),
        );
        assert_eq!(rep_covered.verdict, Verdict::Covered);
        let json_out = rep_covered.to_json();
        assert_eq!(json_out["verdict"], "covered");
        assert_eq!(json_out["pulls"][0]["number"], 99);
        assert_eq!(json_out["pulls"][0]["field"], "body");
        assert_eq!(json_out["pulls"][0]["verdict"], "direct");

        let _ = fs::remove_dir_all(&vault);
    }

    #[test]
    fn parses_github_remote_urls() {
        assert_eq!(
            parse_github_slug("https://github.com/ceduardorodrig/STENIO-SENTINEL.git"),
            Some("ceduardorodrig/STENIO-SENTINEL".to_string())
        );
        assert_eq!(
            parse_github_slug("git@github.com:ceduardorodrig/STENIO-SENTINEL.git"),
            Some("ceduardorodrig/STENIO-SENTINEL".to_string())
        );
        assert_eq!(
            parse_github_slug("ssh://git@github.com/ceduardorodrig/STENIO-SENTINEL"),
            Some("ceduardorodrig/STENIO-SENTINEL".to_string())
        );
        assert_eq!(parse_github_slug("https://example.com/a/b.git"), None);
    }

    /// `file:line` of the first line of `file` that starts with `needle`, so the test follows the
    /// source when lines above it move.
    fn line_of(root: &Path, file: &str, needle: &str) -> String {
        let text = fs::read_to_string(root.join(file)).unwrap_or_default();
        let line = text
            .lines()
            .position(|l| l.starts_with(needle))
            .map_or(0, |i| i + 1);
        format!("{file}:{line}")
    }

    #[test]
    fn real_engine_lines_extract_act_and_rule() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let mut grant_target = parse_target(&line_of(&root, "src/hub/grant.rs", "pub const QUOTA"))
            .expect("grant target");
        let notes = enrich_target(&mut grant_target, std::slice::from_ref(&root), &[], &[]);
        assert!(notes.is_empty(), "unexpected notes: {notes:?}");
        assert_eq!(grant_target.acts, vec![grant::QUOTA]);

        let mut rule_target = parse_target(&line_of(&root, "src/gate/judge.rs", "pub const TRUST"))
            .expect("rule target");
        let notes = enrich_target(&mut rule_target, &[root], &[], &[]);
        assert!(notes.is_empty(), "unexpected notes: {notes:?}");
        assert_eq!(rule_target.rules, vec!["GATE-TRUST"]);
    }

    #[test]
    fn run_cli_end_to_end_handles_valid_json_usage_and_missing_vault() {
        let vault = fixture_dir("cli");
        assert!(fs::create_dir_all(vault.join("governance")).is_ok());
        write_queue(
            &vault,
            "| **GB-755** | **Stenio: COVERS-TEST.** Evidence: `src/hub/grant.rs:35` defines `quota.override`. Acceptance: unit test passes. Origin: 2026-12-09. Status: open. | [d](doc.md) | 🟡 | open | 2026-12-09 | — |\n",
        );
        let src_root = env!("CARGO_MANIFEST_DIR");

        let ok_code = run_cli(&[
            "stenio backlog covers".into(),
            "--path".into(),
            "src/hub/grant.rs:35".into(),
            "--vault".into(),
            vault.display().to_string(),
            "--src-root".into(),
            src_root.into(),
            "--no-prs".into(),
            "--json".into(),
        ]);
        assert_eq!(ok_code, 0);

        let bad_path_code = run_cli(&[
            "stenio backlog covers".into(),
            "--path".into(),
            "src/hub/grant.rs:notaline".into(),
            "--vault".into(),
            vault.display().to_string(),
            "--no-prs".into(),
        ]);
        assert_eq!(bad_path_code, 2);

        let empty_vault = fixture_dir("cli-empty");
        let missing_queue_code = run_cli(&[
            "stenio backlog covers".into(),
            "--path".into(),
            "src/hub/grant.rs:35".into(),
            "--vault".into(),
            empty_vault.display().to_string(),
            "--no-prs".into(),
        ]);
        assert_eq!(missing_queue_code, 1);

        let _ = fs::remove_dir_all(&vault);
        let _ = fs::remove_dir_all(&empty_vault);
    }
}
