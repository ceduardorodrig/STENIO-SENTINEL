//! Ghost detector — the mechanism behind `QUEUE-TRIAGE-SLA` (GB-662).
//!
//! The queue is an idea box: 405 rows where an idea of three months ago reads exactly like a
//! defect found today. This command audits **existence, never judgement**: for every open row it
//! tries to prove that the object the row is about still exists — a rule cited by its id, a
//! subcommand, a path, a service, a host — and prints `id | object | exists? | proof | age`.
//!
//! It proposes; it never closes on its own. Closing is `stenio backlog close`'s job (claim →
//! receipt → close), or this command's `--close-obsolete`, which refuses everything except a row
//! that is **older than seven days** *and* whose object was **proved absent**.
//!
//! Absence is not obsolescence. A row titled `Stenio: <NEW-RULE>` cites a rule that does not
//! exist *because that is what it asks for*; the same holds for a subcommand that is not built
//! yet. Those verdicts are `pending`, never closable. Only a path, a service or a host that the
//! row takes for granted, and that the machine proves gone, can make a row obsolete — and even
//! then the row's class decides: `X` closes, `R`/`D`/`J`/`O`/`S` never do.
//!
//! Class and date are read from the row itself (a `Classe:`/`Class:` field, a `[X]` marker or a
//! `Classe` column; the oldest `YYYY-MM-DD` of the Origin cell). A row with no date has no age,
//! and a row with no age is never closed: the detector cannot invent the proof it was asked for.

use clap::Parser;
use serde_json::json;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use super::artefact;
use super::queue_index::{QueueFiles, present_queues};
use super::{normalize_header, split_row};

/// The SLA of GB-662: a row younger than this is never called obsolete.
pub const MIN_AGE_DAYS: i64 = 7;

const RULE_CLASSES: [char; 6] = ['J', 'X', 'O', 'D', 'R', 'S'];
const TOPOLOGY: &str = "mnemocine/network/service-topology.md";

/// What kind of object a row is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Rule,
    Command,
    File,
    Service,
    Host,
    None,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Rule => "rule",
            Kind::Command => "command",
            Kind::File => "file",
            Kind::Service => "service",
            Kind::Host => "host",
            Kind::None => "none",
        }
    }
}

/// The three answers a probe can give. `Unproven` is a first-class answer: a machine without
/// Docker must not read as "the container is gone".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Existence {
    Yes,
    No,
    Unproven,
}

impl Existence {
    pub fn label(self) -> &'static str {
        match self {
            Existence::Yes => "yes",
            Existence::No => "no",
            Existence::Unproven => "unproven",
        }
    }
}

/// What the detector says about one row. Only `Obsolete` and `ObsoleteUnclassed` are closable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The object is there; the row is about something real.
    Alive,
    /// The object is missing and the row asks for it to be built: not obsolescence.
    Pending,
    /// Missing object, class `X`, age ≥ 7 days.
    Obsolete,
    /// Missing object, no class at all, age ≥ 7 days: the SLA's own definition.
    ObsoleteUnclassed,
    /// Present class (`R`/`D`/`J`/`O`/`S`), or too young, or no date to prove the age.
    Keep,
    /// No probe could answer; never closable.
    Unproven,
    /// The row names no object this detector can resolve; never closable.
    NoObject,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Alive => "alive",
            Verdict::Pending => "pending",
            Verdict::Obsolete => "obsolete",
            Verdict::ObsoleteUnclassed => "obsolete-unclassed",
            Verdict::Keep => "keep",
            Verdict::Unproven => "unproven",
            Verdict::NoObject => "no-object",
        }
    }

    pub fn closable(self) -> bool {
        matches!(self, Verdict::Obsolete | Verdict::ObsoleteUnclassed)
    }
}

/// One audited row.
#[derive(Clone, Debug)]
pub struct Finding {
    pub id: String,
    pub class: Option<char>,
    pub object: String,
    pub kind: Kind,
    pub exists: Existence,
    pub proof: String,
    pub age_days: Option<i64>,
    pub verdict: Verdict,
    pub line: usize,
}

impl Finding {
    fn to_json(&self, root: &Path, today: &str) -> serde_json::Value {
        json!({
            "id": self.id,
            "line": self.line,
            "class": self.class.map(|c| c.to_string()),
            "object": self.object,
            "kind": self.kind.as_str(),
            "exists": self.exists.label(),
            "proof": self.proof,
            "age_days": self.age_days,
            "verdict": self.verdict.as_str(),
            "closable": self.verdict.closable(),
            "close_command": self.verdict.closable()
                .then(|| self.close_command(root, today)),
        })
    }

    /// The exact command that closes this row, so the owner never has to assemble flags by hand.
    pub fn close_command(&self, root: &Path, today: &str) -> String {
        format!(
            "stenio backlog close {} --state discarded --date {today} \
             --note \"obsolete: {} ({}) proved absent [{}]; age {}d\" --path {}",
            self.id,
            self.object,
            self.kind.as_str(),
            self.proof.replace('"', "'"),
            self.age_days
                .map(|a| a.to_string())
                .unwrap_or_else(|| "?".into()),
            root.display()
        )
    }
}

/// The facts a probe gathered once, so every row is judged against the same world.
#[derive(Clone, Debug, Default)]
pub struct Facts {
    pub services: BTreeSet<String>,
    pub hosts: BTreeSet<String>,
    pub engine_src: Option<PathBuf>,
    /// Every `.rs` of the engine, concatenated once: a rule id or a flag literal is proved by
    /// one `contains`, not by 300 file reads.
    pub engine_text: Option<String>,
    /// True when the service list came from a live Docker/systemd probe (not a snapshot file).
    pub live: bool,
}

#[derive(serde::Deserialize)]
struct FactsFile {
    #[serde(default)]
    services: Vec<String>,
    #[serde(default)]
    hosts: Vec<String>,
}

impl Facts {
    /// Reads the live world: containers, units, host headings and the engine source.
    pub fn gather(root: &Path, engine: Option<&Path>) -> Facts {
        let engine_src = engine
            .map(Path::to_path_buf)
            .or_else(|| find_engine_src(root));
        let mut facts = Facts {
            engine_text: engine_src.as_deref().map(read_source),
            engine_src,
            ..Facts::default()
        };
        facts.services.extend(docker_names());
        facts.services.extend(unit_names());
        facts.hosts.extend(topology_hosts(root));
        facts.live = !facts.services.is_empty();
        facts
    }

    /// Reads a snapshot written by `stenio backlog ghost --facts` elsewhere: the offline path for
    /// a host without Docker, and the deterministic path for fixtures.
    pub fn from_file(path: &Path) -> Result<Facts, String> {
        let text =
            fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let parsed: FactsFile = serde_json::from_str(&text)
            .map_err(|e| format!("cannot parse {}: {e}", path.display()))?;
        Ok(Facts {
            services: parsed.services.into_iter().collect(),
            hosts: parsed.hosts.into_iter().collect(),
            engine_src: None,
            engine_text: None,
            live: false,
        })
    }
}

/// Names of the containers this host knows, running or stopped (a stopped container still exists).
fn docker_names() -> BTreeSet<String> {
    let out = std::process::Command::new("docker")
        .args(["ps", "-a", "--format", "{{.Names}}"])
        .output();
    let Ok(out) = out else {
        return BTreeSet::new();
    };
    if !out.status.success() {
        return BTreeSet::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

/// Names of the systemd units, with and without the `.service` suffix.
fn unit_names() -> BTreeSet<String> {
    let out = std::process::Command::new("systemctl")
        .args([
            "list-units",
            "--all",
            "--plain",
            "--no-legend",
            "--no-pager",
        ])
        .output();
    let Ok(out) = out else {
        return BTreeSet::new();
    };
    if !out.status.success() {
        return BTreeSet::new();
    };
    let mut names = BTreeSet::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let Some(unit) = line.split_whitespace().next() else {
            continue;
        };
        names.insert(unit.to_string());
        if let Some(stem) = unit.strip_suffix(".service") {
            names.insert(stem.to_string());
        }
    }
    names
}

/// Level-2 headings of the topology document: the hosts the owner declared.
fn topology_hosts(root: &Path) -> BTreeSet<String> {
    let Ok(text) = fs::read_to_string(root.join(TOPOLOGY)) else {
        return BTreeSet::new();
    };
    text.lines()
        .filter_map(|line| line.strip_prefix("## "))
        .map(|h| h.trim().trim_matches('`').to_lowercase())
        .filter(|h| !h.is_empty() && !h.contains(' '))
        .collect()
}

fn find_engine_src(root: &Path) -> Option<PathBuf> {
    ["governance/stenio/src", "stenio/src", "src"]
        .iter()
        .map(|rel| root.join(rel))
        .find(|dir| dir.join("main.rs").is_file())
}

// ── Column layout ───────────────────────────────────────────────────────────────────────────

#[derive(Clone, Copy)]
struct Columns {
    id: usize,
    item: usize,
    state: Option<usize>,
    origin: Option<usize>,
    class: Option<usize>,
}

fn columns_of(header: &[String]) -> Option<Columns> {
    let id = header.iter().position(|c| normalize_header(c) == "id")?;
    let item = header.iter().position(|c| {
        matches!(
            normalize_header(c).as_str(),
            "item" | "items" | "tarefa" | "descrição"
        )
    })?;
    let find = |names: &[&str]| {
        header
            .iter()
            .position(|c| names.contains(&normalize_header(c).as_str()))
    };
    Some(Columns {
        id,
        item,
        state: find(&["state", "estado", "status"]),
        origin: find(&["origin", "origem"]),
        class: find(&["class", "classe", "cl"]),
    })
}

/// The class a row declares: a column, a `Classe:`/`Class:` field, or a `[X]` marker.
/// Shared with `backlog close` (GB-673), which refuses a mother whose class cannot absorb a row.
pub(super) fn class_in(header: &[String], cells: &[String]) -> Option<char> {
    columns_of(header).and_then(|columns| class_of(cells, &columns))
}

/// The class read from an already resolved column layout.
fn class_of(cells: &[String], columns: &Columns) -> Option<char> {
    if let Some(idx) = columns.class
        && let Some(cell) = cells.get(idx)
    {
        let c = cell.trim().chars().next().map(|c| c.to_ascii_uppercase());
        if let Some(c) = c
            && RULE_CLASSES.contains(&c)
        {
            return Some(c);
        }
    }
    let item = cells.get(columns.item)?;
    let lowered = item.to_lowercase();
    for key in ["classe:", "class:"] {
        if let Some(pos) = lowered.find(key) {
            let rest = &item[pos + key.len()..];
            if let Some(c) = rest.trim_start().chars().next() {
                let c = c.to_ascii_uppercase();
                if RULE_CLASSES.contains(&c) {
                    return Some(c);
                }
            }
        }
    }
    // `[X]` anywhere in the title, but never a Markdown link (`[x](...)`, lowercase anyway).
    let chars: Vec<char> = item.chars().collect();
    for (i, c) in chars.iter().enumerate() {
        if *c != '[' || i + 2 >= chars.len() {
            continue;
        }
        let marker = chars[i + 1].to_ascii_uppercase();
        if chars[i + 2] != ']' || !RULE_CLASSES.contains(&marker) {
            continue;
        }
        if chars.get(i + 3) == Some(&'(') {
            continue;
        }
        return Some(marker);
    }
    None
}

// ── Object and date extraction ──────────────────────────────────────────────────────────────

fn rule_like(token: &str) -> bool {
    let mut parts = token.split('-');
    let first = parts.next().unwrap_or_default();
    let rest: Vec<&str> = parts.collect();
    if rest.is_empty() || first.len() < 2 || !first.chars().all(|c| c.is_ascii_uppercase()) {
        return false;
    }
    // A queue id, an architecture decision, a pull request: not a rule. `RULE` and `ID` are
    // excluded because a template writes its placeholder in the same shape (`<RULE-ID>`), and a
    // placeholder is not the name of anything.
    if [
        "ADR", "GB", "HB", "SB", "MB", "PR", "RC", "MVP", "UFW", "RULE", "ID",
    ]
    .contains(&first)
    {
        return false;
    }
    rest.iter().all(|p| {
        !p.is_empty()
            && p.chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
    })
}

fn rule_token(text: &str) -> Option<String> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .find(|t| rule_like(t))
        .map(str::to_string)
}

/// A token is a path only when it ends in a known extension or in `/`. Prose is full of slashes
/// (`20/40/40`, `Input/output`, `AC/battery`): a slash alone proves nothing, and treating it as a
/// path is how a detector invents ghosts. Shared with `backlog::artefact`, which reads the paths a
/// row cites to pair it with the rows that cite the same one.
pub(super) fn path_like(token: &str) -> bool {
    const EXT: [&str; 9] = [
        ".md", ".rs", ".toml", ".py", ".sh", ".yml", ".yaml", ".json", ".tpl",
    ];
    if token.len() < 4 || token.starts_with("http") || token.contains(' ') {
        return false;
    }
    if token
        .split('/')
        .any(|seg| seg.is_empty() || seg.chars().all(|c| c.is_ascii_digit()))
    {
        return false;
    }
    // A leading segment with a dot is a domain (`github.com/pricing`), not a directory.
    if token
        .split('/')
        .next()
        .is_some_and(|seg| seg.contains('.') && !seg.starts_with('.'))
    {
        return false;
    }
    token.ends_with('/') || EXT.iter().any(|e| token.to_lowercase().ends_with(e))
}

fn path_token(text: &str) -> Option<String> {
    text.split(|c: char| c.is_whitespace() || matches!(c, '`' | '(' | ')' | '"' | ',' | ';' | '|'))
        .map(|t| t.trim_matches(|c: char| matches!(c, '*' | ':' | '.')))
        .map(|t| t.split(':').next().unwrap_or(t))
        .find(|t| path_like(t))
        .map(|t| t.trim_end_matches(':').to_string())
}

/// `service: \`name\``, `container: \`name\``, `unit \`name.service\`` — the marker is what makes
/// the token a service; a bare word is not evidence of one.
fn service_token(text: &str) -> Option<String> {
    let lowered = text.to_lowercase();
    for key in ["service:", "container:", "unit:", "serviço:", "servico:"] {
        let mut from = 0;
        while let Some(pos) = lowered[from..].find(key) {
            let start = from + pos + key.len();
            let rest = &text[start..];
            let cleaned = rest.trim_start().trim_start_matches('`');
            let name: String = cleaned
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
                .collect();
            if name.len() >= 3 {
                return Some(name.trim_end_matches(".service").to_string());
            }
            from = start;
        }
    }
    None
}

fn host_token(text: &str) -> Option<String> {
    let lowered = text.to_lowercase();
    // Only the labelled form: `host without ...` is prose, `host: \`oldbox\`` is a claim.
    for key in ["host:", "hosts:"] {
        let mut from = 0;
        while let Some(pos) = lowered[from..].find(key) {
            let start = from + pos + key.len();
            let cleaned = text[start..].trim_start().trim_start_matches('`');
            let name: String = cleaned
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
                .collect();
            if name.len() >= 3 {
                return Some(name.to_lowercase());
            }
            from = start;
        }
    }
    None
}

fn command_token(text: &str) -> Option<String> {
    let mut from = 0;
    while let Some(pos) = text[from..].find("`stenio ") {
        let start = from + pos + "`stenio ".len();
        let name: String = text[start..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        if !name.is_empty() {
            return Some(name);
        }
        from = start;
    }
    None
}

/// The object a row is about, most specific first: a rule id in the title beats a path in the
/// body, because the title is what the row is named after.
pub fn object_of(item: &str, origin: &str) -> (Kind, String) {
    let full = format!("{item} {origin}");
    if let Some(token) = rule_token(item) {
        return (Kind::Rule, token);
    }
    if let Some(token) = path_token(&full) {
        return (Kind::File, token);
    }
    if let Some(token) = service_token(&full) {
        return (Kind::Service, token);
    }
    if let Some(token) = host_token(&full) {
        return (Kind::Host, token);
    }
    if let Some(token) = rule_token(&full) {
        return (Kind::Rule, token);
    }
    if let Some(token) = command_token(&full) {
        return (Kind::Command, token);
    }
    (Kind::None, String::new())
}

fn dates_in(text: &str) -> Vec<chrono::NaiveDate> {
    let mut out = Vec::new();
    let bytes: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i + 10 <= bytes.len() {
        let window: String = bytes[i..i + 10].iter().collect();
        if window.as_bytes()[4] == b'-'
            && window.as_bytes()[7] == b'-'
            && window[..4].chars().all(|c| c.is_ascii_digit())
            && window[5..7].chars().all(|c| c.is_ascii_digit())
            && window[8..].chars().all(|c| c.is_ascii_digit())
            && let Ok(date) = chrono::NaiveDate::parse_from_str(&window, "%Y-%m-%d")
        {
            out.push(date);
            i += 10;
            continue;
        }
        i += 1;
    }
    out
}

/// Age in days from the oldest date the row carries (Origin first: it is when the row was born).
fn age_of(item: &str, origin: &str, today: chrono::NaiveDate) -> Option<i64> {
    let mut dates = dates_in(origin);
    if dates.is_empty() {
        dates = dates_in(item);
    }
    let oldest = dates.into_iter().min()?;
    let days = (today - oldest).num_days();
    (days >= 0).then_some(days)
}

// ── The audit ───────────────────────────────────────────────────────────────────────────────

fn probe(kind: Kind, object: &str, facts: &Facts, bases: &[PathBuf]) -> (Existence, String) {
    match kind {
        Kind::Rule => {
            if crate::explain::get_explanation(object).is_some() {
                return (
                    Existence::Yes,
                    format!(
                        "rule {object} in the compiled catalogue (`stenio --explain {object}`)"
                    ),
                );
            }
            if let Some(src) = &facts.engine_src
                && facts
                    .engine_text
                    .as_deref()
                    .is_some_and(|t| t.contains(object))
            {
                return (
                    Existence::Yes,
                    format!("rule {object} cited in {}", src.display()),
                );
            }
            (
                Existence::No,
                format!("no rule {object} in the catalogue or the engine source"),
            )
        }
        Kind::Command => {
            let Some(src) = &facts.engine_src else {
                return (
                    Existence::Unproven,
                    "engine source not found under the root".into(),
                );
            };
            if facts
                .engine_text
                .as_deref()
                .is_some_and(|t| t.contains(&format!("\"{object}\"")))
            {
                (
                    Existence::Yes,
                    format!("subcommand {object} declared in {}", src.display()),
                )
            } else {
                (
                    Existence::No,
                    format!("no subcommand {object} in {}", src.display()),
                )
            }
        }
        Kind::File => prove_path(object, bases),
        Kind::Service => {
            if facts.services.contains(object) {
                (
                    Existence::Yes,
                    format!("container or unit {object} present on this host"),
                )
            } else if !facts.live && facts.services.is_empty() {
                (
                    Existence::Unproven,
                    "no container/unit list (Docker and systemd silent)".into(),
                )
            } else {
                (
                    Existence::No,
                    format!("no container or unit named {object} on this host"),
                )
            }
        }
        Kind::Host => {
            if facts.hosts.is_empty() {
                (
                    Existence::Unproven,
                    format!("topology document {TOPOLOGY} not readable"),
                )
            } else if facts.hosts.contains(&object.to_lowercase()) {
                (
                    Existence::Yes,
                    format!("host {object} declared in {TOPOLOGY}"),
                )
            } else {
                (
                    Existence::No,
                    format!("host {object} not declared in {TOPOLOGY}"),
                )
            }
        }
        Kind::None => (
            Existence::Unproven,
            "no object recognised in the row".into(),
        ),
    }
}

/// A path is judged only where its neighbourhood exists. A row of the homelab queue writes
/// `guides/x.md` relative to `mnemocine/`; a row of Miracena writes it relative to the client's
/// repository. When no base can be found the detector says `unproven` and refuses to close: it
/// could not tell a deleted file from a path it simply does not know how to read.
fn prove_path(object: &str, bases: &[PathBuf]) -> (Existence, String) {
    if object.starts_with('/') {
        return (
            Existence::Unproven,
            format!("{object} is absolute: it lives on a host this detector is not on"),
        );
    }
    let mut looked = Vec::new();
    for base in bases {
        let candidate = base.join(object);
        let Some(parent) = candidate.parent() else {
            continue;
        };
        if !parent.is_dir() {
            continue;
        }
        if candidate.exists() {
            return (
                Existence::Yes,
                format!("path exists: {}", candidate.display()),
            );
        }
        looked.push(candidate.display().to_string());
    }
    if looked.is_empty() {
        return (
            Existence::Unproven,
            format!("no base directory under the root holds {object}"),
        );
    }
    (
        Existence::No,
        format!("missing under {}", looked.join(", ")),
    )
}

/// Reads every `.rs` of the engine source into one string (once per run).
fn read_source(src: &Path) -> String {
    let Ok(entries) = fs::read_dir(src) else {
        return String::new();
    };
    let mut text = String::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().is_some_and(|x| x == "rs")
            && let Ok(body) = fs::read_to_string(&path)
        {
            text.push_str(&body);
            text.push('\n');
        }
    }
    text
}

/// Decides the verdict. Pure, so the self-test can exercise every branch without a filesystem.
pub fn decide(kind: Kind, exists: Existence, class: Option<char>, age: Option<i64>) -> Verdict {
    if kind == Kind::None {
        return Verdict::NoObject;
    }
    match exists {
        Existence::Yes => Verdict::Alive,
        Existence::Unproven => Verdict::Unproven,
        Existence::No => match class {
            Some('X') => {
                if age.is_some_and(|a| a >= MIN_AGE_DAYS) {
                    Verdict::Obsolete
                } else {
                    Verdict::Keep
                }
            }
            None => match kind {
                Kind::Rule | Kind::Command => Verdict::Pending,
                _ => {
                    if age.is_some_and(|a| a >= MIN_AGE_DAYS) {
                        Verdict::ObsoleteUnclassed
                    } else {
                        Verdict::Keep
                    }
                }
            },
            Some(_) => Verdict::Keep,
        },
    }
}

/// One open row of a queue, with the column layout that governs it already resolved.
struct OpenRow {
    id: String,
    title: String,
    item: String,
    origin: String,
    cells: Vec<String>,
    columns: Columns,
    line: usize,
}

/// True when `only` is empty or names this queue: the `--queue` filter of every subcommand.
fn selected(queue: &QueueFiles, only: &[String]) -> bool {
    only.is_empty() || only.iter().any(|p| p.eq_ignore_ascii_case(&queue.prefix))
}

/// Every open row of one queue file, `prefix` being the queue prefix without the dash. `audit` and
/// `--duplicates` both iterate this, so the two surfaces can never read a different set of rows.
fn open_rows(text: &str, prefix: &str) -> Vec<OpenRow> {
    let id_prefix = format!("{prefix}-");
    let mut rows = Vec::new();
    let mut columns: Option<Columns> = None;
    for (idx, line) in text.lines().enumerate() {
        let cells = split_row(line);
        let Some(first) = cells.first() else { continue };
        if normalize_header(first) == "id" {
            columns = columns_of(&cells);
            continue;
        }
        let Some(cols) = columns else {
            continue;
        };
        let id = cells
            .get(cols.id)
            .map(|cell| cell.trim().trim_matches('*').trim().to_string())
            .filter(|id| id.starts_with(&id_prefix))
            .unwrap_or_default();
        if id.is_empty() || !id[id_prefix.len()..].chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let state = cols
            .state
            .and_then(|i| cells.get(i))
            .map(|c| c.to_lowercase())
            .unwrap_or_else(|| "open".into());
        if super::CLOSED_STATES.iter().any(|s| state.contains(s)) {
            continue;
        }
        let item = cells.get(cols.item).cloned().unwrap_or_default();
        let origin = cols
            .origin
            .and_then(|i| cells.get(i))
            .cloned()
            .unwrap_or_default();
        let title = crate::opportunity::row_title(line, prefix)
            .unwrap_or_default()
            .to_string();
        rows.push(OpenRow {
            id,
            title,
            item,
            origin,
            cells,
            columns: cols,
            line: idx + 1,
        });
    }
    rows
}

/// Audits every open row of every queue under `root` whose prefix is in `only` (all when empty).
pub fn audit(
    root: &Path,
    only: &[String],
    facts: &Facts,
    today: chrono::NaiveDate,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for queue in present_queues(root) {
        if !selected(&queue, only) {
            continue;
        }
        let Ok(text) = fs::read_to_string(queue.active()) else {
            continue;
        };
        let bases = vec![
            root.to_path_buf(),
            queue.dir.clone(),
            root.join("mnemocine"),
        ];
        for row in open_rows(&text, &queue.prefix) {
            let class = class_of(&row.cells, &row.columns);
            let age = age_of(&row.item, &row.origin, today);
            let (kind, object) = object_of(&row.item, &row.origin);
            let (exists, proof) = probe(kind, &object, facts, &bases);
            let verdict = decide(kind, exists, class, age);
            findings.push(Finding {
                id: row.id,
                class,
                object,
                kind,
                exists,
                proof,
                age_days: age,
                verdict,
                line: row.line,
            });
        }
    }
    findings
}

// ── CLI ─────────────────────────────────────────────────────────────────────────────────────

#[derive(Parser, Debug)]
#[command(
    name = "stenio backlog ghost",
    about = "Prove the object of every open row still exists; propose the obsolete ones",
    after_help = "Verdicts: alive (object proved present) · pending (absent, but the row asks for \
                  it: a rule or subcommand to build) · obsolete (absent, class X, age >= 7d) · \
                  obsolete-unclassed (absent, no class, age >= 7d: the QUEUE-TRIAGE-SLA of GB-662) \
                  · keep (class R/D/J/O/S, too young, or no date) · unproven · no-object.\n\
                  Only obsolete and obsolete-unclassed are closable. The detector proposes: \
                  --close-obsolete runs `stenio backlog close --state discarded` per row.\n\
                  --duplicates instead lists the open rows that cite the same artefact \
                  (file:line, function, file/module, subcommand) whatever their titles say, \
                  prints one `overlap artefact=... rows=...` line per pair for the interference \
                  panorama, and exits 2 when a pair exists."
)]
struct GhostArgs {
    #[arg(
        long,
        help = "Queue prefix to audit (GB, HB, SB, MB); all queues when omitted"
    )]
    queue: Vec<String>,
    #[arg(
        long,
        help = "Vault or repository root (default: the vault found from the cwd)"
    )]
    path: Option<PathBuf>,
    #[arg(long, help = "Only rows whose verdict is closable")]
    only_obsolete: bool,
    #[arg(long, help = "Machine-readable output: one JSON object per row")]
    json: bool,
    #[arg(
        long,
        help = "Close every closable row through `stenio backlog close` (discarded)"
    )]
    close_obsolete: bool,
    #[arg(
        long,
        help = "With --close-obsolete: print the commands, write nothing"
    )]
    dry_run: bool,
    #[arg(
        long,
        help = "Judge the age against this date YYYY-MM-DD (default: today)"
    )]
    today: Option<String>,
    #[arg(
        long,
        help = "Read services and hosts from a snapshot instead of probing the host"
    )]
    facts: Option<PathBuf>,
    #[arg(long, help = "Engine source tree used to prove rules and subcommands")]
    engine: Option<PathBuf>,
    #[arg(
        long,
        conflicts_with_all = ["close_obsolete", "only_obsolete"],
        help = "List duplicate candidate pairs — two open rows that cite the same file:line, function, file or subcommand — without probing the host. Exits 2 when a pair exists, 0 when none, like the interference gate"
    )]
    duplicates: bool,
}

fn queue_prefixes(values: &[String]) -> Vec<String> {
    values
        .iter()
        .map(|v| v.trim().trim_end_matches('-').to_uppercase())
        .filter(|v| !v.is_empty())
        .collect()
}

pub fn run_cli(argv: &[String]) -> i32 {
    let args = match GhostArgs::try_parse_from(argv) {
        Ok(args) => args,
        Err(e) => return crate::util::usage_exit(&e),
    };
    let root = crate::opportunity::vault_root(args.path.as_deref());
    if present_queues(&root).is_empty() {
        eprintln!(
            "no registered queue under {}: nothing to audit",
            root.display()
        );
        return 1;
    }
    // Before any probe: `--duplicates` is a pure text pass over the queue files, so it needs no
    // Docker, no systemd and no engine source — and two runs on the same file print the same lines.
    if args.duplicates {
        return duplicates(&root, &queue_prefixes(&args.queue), args.json);
    }
    let today_text = args
        .today
        .clone()
        .unwrap_or_else(|| chrono::Local::now().format("%Y-%m-%d").to_string());
    let Ok(today) = chrono::NaiveDate::parse_from_str(&today_text, "%Y-%m-%d") else {
        eprintln!("--today expects YYYY-MM-DD, got '{today_text}'");
        return 2;
    };
    let facts = match &args.facts {
        Some(file) => match Facts::from_file(file) {
            Ok(facts) => facts,
            Err(e) => {
                eprintln!("{e}");
                return 1;
            }
        },
        None => Facts::gather(&root, args.engine.as_deref()),
    };
    let mut findings = audit(&root, &queue_prefixes(&args.queue), &facts, today);
    if args.only_obsolete {
        findings.retain(|f| f.verdict.closable());
    }
    let closable: Vec<&Finding> = findings.iter().filter(|f| f.verdict.closable()).collect();

    if args.json {
        for finding in &findings {
            let value = finding.to_json(&root, &today_text);
            if let Ok(line) = serde_json::to_string(&value) {
                println!("{line}");
            }
        }
    } else {
        print_table(&findings, findings.len());
    }

    if args.close_obsolete {
        if closable.is_empty() {
            eprintln!(
                "nothing to close: no row is older than {MIN_AGE_DAYS} days with a proved-absent object"
            );
            return 0;
        }
        let mut failures = 0;
        for finding in &closable {
            let command = finding.close_command(&root, &today_text);
            if args.dry_run {
                println!("{command}");
                continue;
            }
            println!("closing {}", finding.id);
            let code = super::close::run_cli(&[
                "stenio backlog close".to_string(),
                finding.id.clone(),
                "--state".into(),
                "discarded".into(),
                "--date".into(),
                today_text.clone(),
                "--note".into(),
                format!(
                    "obsolete: {} ({}) proved absent [{}]; age {}d",
                    finding.object,
                    finding.kind.as_str(),
                    finding.proof,
                    finding.age_days.unwrap_or_default()
                ),
                "--path".into(),
                root.display().to_string(),
            ]);
            if code != 0 {
                failures += 1;
                eprintln!("{} stayed open (close exited {code})", finding.id);
            }
        }
        return if failures == 0 { 0 } else { 1 };
    }
    if !args.json && !closable.is_empty() {
        println!(
            "\n{} closable row(s). Nothing was written: closing is \
             `stenio backlog close`, or `--close-obsolete` (review the list first).",
            closable.len()
        );
    }
    0
}

// ── Duplicate candidates (GB-716/GB-718, GB-725) ───────────────────────────────────────────

/// The candidate rows of the selected queues, read without touching the host.
fn candidate_rows(root: &Path, only: &[String]) -> Vec<artefact::Candidate> {
    let mut rows = Vec::new();
    for queue in present_queues(root) {
        if !selected(&queue, only) {
            continue;
        }
        let Ok(text) = fs::read_to_string(queue.active()) else {
            continue;
        };
        rows.extend(
            open_rows(&text, &queue.prefix)
                .into_iter()
                .map(|row| artefact::Candidate {
                    id: row.id,
                    title: row.title,
                    text: row.item,
                }),
        );
    }
    rows
}

/// `backlog ghost --duplicates`: the pairs, and the exit code the interference gate speaks
/// (2 = something to look at, 0 = nothing).
fn duplicates(root: &Path, only: &[String], json: bool) -> i32 {
    let rows = candidate_rows(root, only);
    let report = artefact::report(&rows);
    print!("{}", render_candidates(&report, rows.len(), json));
    if report.pairs.is_empty() { 0 } else { 2 }
}

/// One run's candidate pairs, as text or as one JSON object per line. Sorted and pure, so two runs
/// over the same queue print the same bytes.
///
/// Each pair carries the same `overlap` line the interference detector prints, with `artefact=` and
/// `rows=` in place of `path=` and `workers=`: a row whose cited file is also cited by another row
/// belongs in the panorama, and this is the line the coordinator pastes into its OVERLAP section.
fn render_candidates(report: &artefact::Report, open: usize, json: bool) -> String {
    let mut out = String::new();
    if json {
        for pair in &report.pairs {
            let shared: Vec<_> = pair
                .shared
                .iter()
                .map(|c| json!({"kind": c.kind.as_str(), "artefact": c.label}))
                .collect();
            out.push_str(&format!(
                "{}\n",
                json!({
                    "pair": [pair.left, pair.right],
                    "titles": [pair.left_title, pair.right_title],
                    "similarity": (pair.similarity * 100.0).round() / 100.0,
                    "shared": shared,
                })
            ));
        }
        for (label, holders) in &report.hubs {
            out.push_str(&format!("{}\n", json!({"hub": label, "rows": holders})));
        }
        return out;
    }
    if report.pairs.is_empty() {
        out.push_str(&format!(
            "no duplicate candidate: no two of {open} open row(s) cite the same artefact\n"
        ));
    } else {
        out.push_str(&format!(
            "{} candidate pair(s) among {open} open row(s):\n",
            report.pairs.len()
        ));
        for pair in &report.pairs {
            let best = pair.strongest();
            out.push_str(&format!(
                "{} <> {} | {} {} | title {:.2}\n",
                pair.left,
                pair.right,
                best.map(|c| c.kind.as_str()).unwrap_or("artefact"),
                best.map(|c| c.label.as_str()).unwrap_or(""),
                pair.similarity
            ));
            let cited = match pair.path() {
                Some(c) => c.label.clone(),
                None => best
                    .map(|c| format!("{}:{}", c.kind.as_str(), c.label))
                    .unwrap_or_default(),
            };
            if !cited.is_empty() {
                out.push_str(&format!(
                    "  overlap artefact=\"{cited}\" rows=\"{},{}\"\n",
                    pair.left, pair.right
                ));
            }
        }
    }
    if !report.hubs.is_empty() {
        let listed: Vec<String> = report
            .hubs
            .iter()
            .map(|(label, holders)| format!("{label} ({holders} rows)"))
            .collect();
        out.push_str(&format!(
            "\nhub(s) not paired, cited by more than {} open rows: {}\n",
            artefact::MAX_FANOUT,
            listed.join(", ")
        ));
    }
    out
}

fn print_table(findings: &[Finding], total: usize) {
    println!(
        "id         object                             exists?   class     age  verdict proof"
    );
    for f in findings {
        println!(
            "{:<10} {:<34} {:<9} {:<8} {:>4}  {:<6} {}",
            f.id,
            shorten(&f.object, 34),
            f.exists.label(),
            f.class.map(|c| c.to_string()).unwrap_or_else(|| "-".into()),
            f.age_days
                .map(|a| a.to_string())
                .unwrap_or_else(|| "?".into()),
            f.verdict.as_str(),
            f.proof
        );
    }
    let by = |v: Verdict| findings.iter().filter(|f| f.verdict == v).count();
    println!(
        "\n{total} open row(s): alive {} · pending {} · obsolete {} + unclassed {} · keep {} · \
         unproven {} · no-object {}",
        by(Verdict::Alive),
        by(Verdict::Pending),
        by(Verdict::Obsolete),
        by(Verdict::ObsoleteUnclassed),
        by(Verdict::Keep),
        by(Verdict::Unproven),
        by(Verdict::NoObject),
    );
}

fn shorten(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        return text.to_string();
    }
    let cut: String = text.chars().take(width.saturating_sub(1)).collect();
    format!("{cut}…")
}

// ── Tests and self-test ────────────────────────────────────────────────────────────────────

pub fn self_test_cases() -> Vec<(String, bool)> {
    let cases = [
        (
            "rule present",
            Kind::Rule,
            Existence::Yes,
            None,
            Some(30),
            Verdict::Alive,
        ),
        (
            "rule absent, class R",
            Kind::Rule,
            Existence::No,
            Some('R'),
            Some(30),
            Verdict::Keep,
        ),
        (
            "rule absent, no class",
            Kind::Rule,
            Existence::No,
            None,
            Some(30),
            Verdict::Pending,
        ),
        (
            "service absent, 10d",
            Kind::Service,
            Existence::No,
            None,
            Some(10),
            Verdict::ObsoleteUnclassed,
        ),
        (
            "service absent, 2d",
            Kind::Service,
            Existence::No,
            None,
            Some(2),
            Verdict::Keep,
        ),
        (
            "service absent, class X",
            Kind::Service,
            Existence::No,
            Some('X'),
            Some(10),
            Verdict::Obsolete,
        ),
        (
            "service absent, class D",
            Kind::Service,
            Existence::No,
            Some('D'),
            Some(30),
            Verdict::Keep,
        ),
        (
            "no object",
            Kind::None,
            Existence::Unproven,
            None,
            Some(30),
            Verdict::NoObject,
        ),
        (
            "probe silent",
            Kind::Host,
            Existence::Unproven,
            None,
            Some(30),
            Verdict::Unproven,
        ),
    ];
    cases
        .into_iter()
        .map(|(name, kind, exists, class, age, want)| {
            (
                format!("ghost: {name}"),
                decide(kind, exists, class, age) == want,
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn today() -> chrono::NaiveDate {
        chrono::NaiveDate::parse_from_str("2026-01-12", "%Y-%m-%d").expect("fixture date")
    }

    fn fixture(name: &str, rows: &[&str], services: &[&str]) -> PathBuf {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target/ghost-fixtures")
            .join(name);
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("governance")).expect("fixture queue dir");
        let mut text = String::from(
            "# governance Backlog\n\n| ID | Item | Ref | Sev | State | Origin | Recurrence |\n\
             |---|---|---|---|---|---|---|\n",
        );
        for row in rows {
            text.push_str(row);
            text.push('\n');
        }
        fs::write(root.join("governance/backlog.md"), text).expect("fixture queue");
        let facts = format!(
            "{{\"services\": [{}], \"hosts\": [\"psicopompo\"]}}",
            services
                .iter()
                .map(|s| format!("\"{s}\""))
                .collect::<Vec<_>>()
                .join(",")
        );
        fs::write(root.join("facts.json"), facts).expect("fixture facts");
        root
    }

    fn row(id: &str, item: &str, date: &str) -> String {
        format!("| **{id}** | {item} | [`doc.md`](doc.md) | 🟡 | open | Owner, {date} | — |")
    }

    fn findings(name: &str, rows: &[String], services: &[&str]) -> Vec<Finding> {
        let refs: Vec<&str> = rows.iter().map(String::as_str).collect();
        let root = fixture(name, &refs, services);
        let facts = Facts::from_file(&root.join("facts.json")).expect("fixture facts");
        audit(&root, &[], &facts, today())
    }

    /// Case 1: a row about a rule that exists is alive and never closable.
    #[test]
    fn existing_rule_does_not_close() {
        let found = findings(
            "rule-alive",
            &[row(
                "GB-901",
                "**Stenio: RUST-NO-UNWRAP** on production code.",
                "2025-10-01",
            )],
            &[],
        );
        assert_eq!(found.len(), 1, "one open row");
        assert_eq!(found[0].kind, Kind::Rule);
        assert_eq!(found[0].exists, Existence::Yes);
        assert_eq!(found[0].verdict, Verdict::Alive);
        assert!(!found[0].verdict.closable());
    }

    /// Case 2: a removed service on a ten-day-old unclassed row closes as obsolete.
    #[test]
    fn removed_service_older_than_a_week_is_obsolete() {
        let found = findings(
            "service-gone",
            &[row(
                "GB-902",
                "**Grafana board of the retired unit.** service: `obsolete-svc` must expose metrics.",
                "2026-01-02",
            )],
            &["sumaenimahub"],
        );
        assert_eq!(found[0].kind, Kind::Service);
        assert_eq!(found[0].exists, Existence::No);
        assert_eq!(found[0].age_days, Some(10));
        assert_eq!(found[0].verdict, Verdict::ObsoleteUnclassed);
        assert!(found[0].verdict.closable());
    }

    /// Case 3: a rule that does not exist yet, classed `R`, is a request — never a ghost.
    #[test]
    fn missing_rule_classed_r_never_closes() {
        let found = findings(
            "rule-pending",
            &[row(
                "GB-903",
                "**Stenio: NO-SUCH-RULE-XYZ.** Evidence: the gate cannot see this. Classe: R",
                "2025-09-01",
            )],
            &[],
        );
        assert_eq!(found[0].kind, Kind::Rule);
        assert_eq!(found[0].exists, Existence::No);
        assert_eq!(found[0].class, Some('R'));
        assert_eq!(found[0].verdict, Verdict::Keep);
        assert!(!found[0].verdict.closable());
    }

    /// Case 4: a two-day-old row is younger than the SLA, whatever the object.
    #[test]
    fn young_row_does_not_close() {
        let found = findings(
            "young",
            &[row(
                "GB-904",
                "**Loki retention.** service: `gone-svc` disappeared yesterday.",
                "2026-01-10",
            )],
            &["sumaenimahub"],
        );
        assert_eq!(found[0].age_days, Some(2));
        assert_eq!(found[0].verdict, Verdict::Keep);
        assert!(!found[0].verdict.closable());
    }

    /// The SLA's two gates hold together: class X plus seven days, and nothing else.
    #[test]
    fn class_x_closes_only_after_seven_days() {
        let found = findings(
            "class-x",
            &[
                row(
                    "GB-905",
                    "**Old job.** service: `retired` gone. [X]",
                    "2025-12-01",
                ),
                row(
                    "GB-906",
                    "**New job.** service: `retired` gone. [X]",
                    "2026-01-11",
                ),
            ],
            &["sumaenimahub"],
        );
        assert_eq!(found[0].verdict, Verdict::Obsolete);
        assert!(found[0].verdict.closable());
        assert_eq!(
            found[1].verdict,
            Verdict::Keep,
            "class X but only one day old"
        );
        assert!(!found[1].verdict.closable());
    }

    /// A missing file the row takes for granted is closable; a host not in the topology is too,
    /// but only once the topology answered.
    #[test]
    fn absent_path_and_host_are_proved_absent() {
        let root = fixture(
            "path-host",
            &[
                &row(
                    "GB-907",
                    "**Fix the script.** `scripts/gone.sh` no longer runs.",
                    "2025-12-01",
                ),
                &row(
                    "GB-908",
                    "**Decommission.** host: `oldbox` still answers.",
                    "2025-12-01",
                ),
            ],
            &[],
        );
        fs::create_dir_all(root.join("scripts")).expect("fixture scripts dir");
        let facts = Facts::from_file(&root.join("facts.json")).expect("fixture facts");
        let found = audit(&root, &[], &facts, today());
        let by_id = |id: &str| found.iter().find(|f| f.id == id).cloned();
        let file = by_id("GB-907").expect("file row");
        assert_eq!(file.kind, Kind::File);
        assert_eq!(file.exists, Existence::No);
        assert_eq!(file.verdict, Verdict::ObsoleteUnclassed);
        let host = by_id("GB-908").expect("host row");
        assert_eq!(host.kind, Kind::Host);
        assert_eq!(host.exists, Existence::No);
        assert!(host.verdict.closable());
    }

    /// No probe answer, no close: a snapshot without services cannot declare a service gone.
    #[test]
    fn empty_snapshot_never_closes() {
        let root = fixture(
            "no-probe",
            &["| **GB-909** | **x.** service: `svc` | r | 🟡 | open | 2025-12-01 | — |"],
            &[],
        );
        fs::write(root.join("facts.json"), "{\"services\": [], \"hosts\": []}").expect("facts");
        let facts = Facts::from_file(&root.join("facts.json")).expect("facts");
        let found = audit(&root, &[], &facts, today());
        assert_eq!(found[0].exists, Existence::Unproven);
        assert_eq!(found[0].verdict, Verdict::Unproven);
        assert!(!found[0].verdict.closable());
    }

    /// The proposed command closes the row as discarded, with the proof in the note.
    #[test]
    fn close_command_carries_the_proof() {
        let found = findings(
            "command",
            &[row(
                "GB-910",
                "**Gone.** service: `dead-svc` was removed.",
                "2026-01-01",
            )],
            &[],
        );
        let command = found[0].close_command(Path::new("/v"), "2026-01-12");
        assert!(command.contains("stenio backlog close GB-910"));
        assert!(command.contains("--state discarded"));
        assert!(command.contains("proved absent"));
        assert!(command.contains("--date 2026-01-12"));
    }

    /// The two rows filed minutes apart on 2026-12-06, as they were written: neither title
    /// contains the other, and the token guard needs 60% to pair them.
    fn gb716_718() -> Vec<String> {
        vec![
            row(
                "GB-716",
                "**Stenio: BACKLOG-GHOST-REPO-NAME-AS-RULE.** Evidence: one code path in src/backlog/ghost.rs: `rule_like` (line 372) accepts any ALL-CAPS hyphenated token as a rule id, and `stenio backlog ghost --queue GB --json` reported GB-438 alive.",
                "2026-12-06",
            ),
            row(
                "GB-718",
                "**Stenio: BACKLOG-GHOST-OBJECT-CLASS.** Evidence: stenio backlog ghost --queue HB read the iptables chain DOCKER-FORWARD as a rule id and returned pending; 15 of the 40 rows fell to no-object.",
                "2026-12-06",
            ),
        ]
    }

    fn candidates(name: &str, rows: &[String]) -> Vec<artefact::Candidate> {
        let refs: Vec<&str> = rows.iter().map(String::as_str).collect();
        candidate_rows(&fixture(name, &refs, &[]), &[])
    }

    /// The pair the guard missed today: same file, same function, same subcommand, 50% of words.
    #[test]
    fn the_pair_the_title_guard_missed_is_a_candidate_by_citation() {
        let report = artefact::report(&candidates("gb716", &gb716_718()));
        assert_eq!(report.pairs.len(), 1, "{:?}", report.pairs);
        let pair = &report.pairs[0];
        assert_eq!(
            (pair.left.as_str(), pair.right.as_str()),
            ("GB-716", "GB-718")
        );
        assert!(
            pair.similarity < 0.6,
            "the title guard needed 0.60 to see it: {}",
            pair.similarity
        );
        let rendered = render_candidates(&report, 2, false);
        assert!(rendered.contains("GB-716 <> GB-718"), "{rendered}");
        assert!(rendered.contains("overlap artefact="), "{rendered}");
    }

    /// Two rows that name the same `file:line` and nothing else are a pair.
    #[test]
    fn two_rows_that_cite_the_same_line_are_a_pair() {
        let items: Vec<String> = [
            "**Stenio: ALPHA-THING.** Evidence: src/backlog/ghost.rs:372 decides it.",
            "**Stenio: BETA-OTHER.** Evidence: the file src/backlog/ghost.rs:372 turns it into pending.",
        ]
        .iter()
        .enumerate()
        .map(|(n, item)| row(&format!("GB-92{n}"), item, "2026-12-01"))
        .collect();
        let report = artefact::report(&candidates("dup-line", &items));
        assert_eq!(report.pairs.len(), 1, "{:?}", report.pairs);
        let pair = &report.pairs[0];
        assert!(
            pair.strongest()
                .is_some_and(|c| c.kind == artefact::Kind::Line)
        );
        assert_eq!(
            pair.path().map(|c| c.label.clone()).as_deref(),
            Some("src/backlog/ghost.rs:372")
        );
        assert!(pair.similarity < 0.2, "{}", pair.similarity);
    }

    /// The false positive the citation signal must not make: shared vocabulary, no shared place.
    #[test]
    fn rows_that_only_share_words_are_not_a_pair() {
        let items: Vec<String> = [
            "**Stenio: GHOST-TOKEN-SHAPE.** Evidence: the token is read as a rule id.",
            "**Stenio: GHOST-RULE-ORDER.** Evidence: a token read as a rule id before the probe.",
        ]
        .iter()
        .enumerate()
        .map(|(n, item)| row(&format!("GB-93{n}"), item, "2026-12-01"))
        .collect();
        let report = artefact::report(&candidates("dup-words", &items));
        assert!(report.pairs.is_empty(), "{:?}", report.pairs);
        assert!(
            render_candidates(&report, 2, false).contains("no duplicate candidate"),
            "an empty run says so"
        );
    }

    /// A coordinator compares two runs: the same queue must print the same bytes.
    #[test]
    fn duplicates_output_is_stable_across_two_runs() {
        let first = render_candidates(
            &artefact::report(&candidates("dup-stable", &gb716_718())),
            2,
            false,
        );
        let second = render_candidates(
            &artefact::report(&candidates("dup-stable", &gb716_718())),
            2,
            false,
        );
        assert_eq!(first, second);
        let one = render_candidates(
            &artefact::report(&candidates("dup-json", &gb716_718())),
            2,
            true,
        );
        let two = render_candidates(
            &artefact::report(&candidates("dup-json", &gb716_718())),
            2,
            true,
        );
        assert_eq!(one, two);
        assert!(one.contains("\"pair\":[\"GB-716\",\"GB-718\"]"), "{one}");
    }

    /// The queue the owner still writes by hand must parse: a `Classe` column wins over a marker.
    #[test]
    fn class_column_is_read_from_the_header() {
        let root = fixture("class-column", &[], &["sumaenimahub"]);
        fs::write(
            root.join("governance/backlog.md"),
            "| ID | Item | Ref | Sev | State | Origin | Classe |\n|---|---|---|---|---|---|---|\n\
             | **GB-911** | **x.** service: `gone` | r | 🟡 | open | 2025-12-01 | D |\n",
        )
        .expect("queue");
        let facts = Facts::from_file(&root.join("facts.json")).expect("facts");
        let found = audit(&root, &[], &facts, today());
        assert_eq!(found[0].class, Some('D'));
        assert_eq!(found[0].verdict, Verdict::Keep);
    }
}
