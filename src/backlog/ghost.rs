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
//!
//! # Two proofs of completion (GB-695)
//!
//! Existence was the only question this command asked, and on a queue written from a git
//! repository it answered `no-object` for most rows: the object of a row is often a pull request
//! or a commit, not a rule. Two deterministic detectors answer the question a human answers by
//! reading `git log`:
//!
//! * `merged-on-main` — the repository's history proves the row's work landed. Three shapes count,
//!   all local (`git merge-base --is-ancestor`, `git log`):
//!   1. a pull request or commit the row cites as its fix (`fixed in`, `merged in`, `landed in`,
//!      `shipped in`, `resolved by`, …) that is merged on `origin/main`;
//!   2. a commit on `origin/main` whose subject ends with the row id (`… (GB-642)`) or whose body
//!      closes it (`Closes GB-642`) — the provenance convention of this repository;
//!   3. nothing else. A commit merely *mentioned* by a row (a version, an incident) is not proof.
//! * `stale-file-ref` — the row cites `path:line` and every base that holds the parent directory
//!   proves the file gone. A bare file name is not a locator and is never judged.
//!
//! Rule ids are matched against [`crate::registry::IDS`], the same list `stenio --explain`
//! answers: a repository name (`STENIO-SENTINEL`) or a token (`HMAC-SHA256`, `TEXT-ONLY`) is not a
//! rule, and a row that mentions one is not a row about a missing rule.

use clap::Parser;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use super::artefact;
use super::queue_index::{QueueFiles, present_queues};
use super::{normalize_header, split_row};

/// The SLA of GB-662: a row younger than this is never called obsolete.
pub const MIN_AGE_DAYS: i64 = 7;

/// The letters a row may carry; `backlog ghost` reads them and the intake gate writes one.
pub(crate) const RULE_CLASSES: [char; 6] = ['J', 'X', 'O', 'D', 'R', 'S'];
const TOPOLOGY: &str = "mnemocine/network/service-topology.md";

/// What kind of object a row is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Rule,
    Command,
    File,
    Service,
    Host,
    /// A pull request cited as the row's fix.
    Pull,
    /// A commit cited as the row's fix, or naming the row.
    Commit,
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
            Kind::Pull => "pull",
            Kind::Commit => "commit",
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
    /// The row's cited fix is merged on `origin/main`: work already shipped.
    MergedOnMain,
    /// The row cites `path:line` and the file is gone from every base that could hold it.
    StaleFileRef,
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
            Verdict::MergedOnMain => "merged-on-main",
            Verdict::StaleFileRef => "stale-file-ref",
            Verdict::Keep => "keep",
            Verdict::Unproven => "unproven",
            Verdict::NoObject => "no-object",
        }
    }

    pub fn closable(self) -> bool {
        matches!(
            self,
            Verdict::Obsolete
                | Verdict::ObsoleteUnclassed
                | Verdict::MergedOnMain
                | Verdict::StaleFileRef
        )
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
        let note = match self.verdict {
            Verdict::MergedOnMain => format!("done: {} [{}]", self.proof, self.object),
            Verdict::StaleFileRef => {
                format!("obsolete: cited file missing [{}]", self.proof)
            }
            _ => format!(
                "obsolete: {} ({}) proved absent [{}]; age {}d",
                self.object,
                self.kind.as_str(),
                self.proof,
                self.age_days
                    .map(|a| a.to_string())
                    .unwrap_or_else(|| "?".into())
            ),
        };
        format!(
            "stenio backlog close {} --state discarded --date {today} --note \"{}\" --path {}",
            self.id,
            note.replace('"', "'"),
            root.display()
        )
    }
}

/// A git checkout the detectors may read: `origin/main` is the reference branch of the ghost.
#[derive(Clone, Debug)]
pub struct Repo {
    pub root: PathBuf,
    pub label: String,
}

impl Repo {
    /// Opens `root` if it is (inside) a git checkout, naming it by the repository, not the
    /// worktree: a ghost run from a linked worktree must still say `STENIO-SENTINEL`.
    pub fn open(root: &Path) -> Option<Repo> {
        let inside = git(root, &["rev-parse", "--is-inside-work-tree"])?;
        if inside.trim() != "true" {
            return None;
        }
        let top = git(root, &["rev-parse", "--show-toplevel"])?;
        let top = PathBuf::from(top.trim());
        let label = git(&top, &["config", "--get", "remote.origin.url"])
            .map(|url| url.trim().trim_end_matches(".git").to_string())
            .and_then(|url| {
                url.rsplit(['/', ':'])
                    .next()
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
            .or_else(|| top.file_name().map(|n| n.to_string_lossy().to_string()))
            .unwrap_or_else(|| top.display().to_string());
        Some(Repo { root: top, label })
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
    /// Git checkouts whose `origin/main` proves a row's fix landed.
    pub repos: Vec<Repo>,
    /// Row id → (commit on `origin/main`, checkout) that names it, read once per checkout.
    pub named: BTreeMap<String, (String, String)>,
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
    pub fn gather(root: &Path, engine: Option<&Path>, repos: &[PathBuf]) -> Facts {
        let engine_src = engine
            .map(Path::to_path_buf)
            .or_else(|| find_engine_src(root));
        let repos = discover_repos(repos);
        let mut facts = Facts {
            engine_text: engine_src.as_deref().map(read_source),
            engine_src,
            named: provenance_of(&repos),
            repos,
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
            repos: Vec::new(),
            named: BTreeMap::new(),
            live: false,
        })
    }
}

/// The checkouts to judge: what `--repo` names, or the checkout holding the current directory.
/// A vault is not a git repository, so the default keeps the command useful without flags when it
/// is run from an engine checkout; when no checkout is found the detector says `unproven`.
fn discover_repos(explicit: &[PathBuf]) -> Vec<Repo> {
    if !explicit.is_empty() {
        return explicit.iter().filter_map(|p| Repo::open(p)).collect();
    }
    match std::env::current_dir()
        .ok()
        .and_then(|cwd| Repo::open(&cwd))
    {
        Some(repo) => vec![repo],
        None => Vec::new(),
    }
}

/// The provenance index of every checkout, merged: a row named by a commit is done, and the
/// first checkout that names it supplies the evidence.
fn provenance_of(repos: &[Repo]) -> BTreeMap<String, (String, String)> {
    let mut named = BTreeMap::new();
    for repo in repos {
        for (id, sha) in provenance_map(repo) {
            named.entry(id).or_insert_with(|| (sha, repo.label.clone()));
        }
    }
    named
}

/// Runs git in `root` and returns stdout only when the command succeeded. `None` is the detector's
/// `unproven`: no checkout, no `origin/main`, no such object.
fn git(root: &Path, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).to_string())
}

fn resolves(repo: &Repo, sha: &str) -> bool {
    git(
        &repo.root,
        &["cat-file", "-e", &format!("{sha}^{{commit}}")],
    )
    .is_some()
}

/// The local ancestry check: the commit is reachable from `origin/main`, so its work shipped.
fn on_main(repo: &Repo, sha: &str) -> bool {
    std::process::Command::new("git")
        .arg("-C")
        .arg(&repo.root)
        .args(["merge-base", "--is-ancestor", sha, "origin/main"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// The merge commit of pull request `n` on `origin/main`, if it is there.
fn merged_pull(repo: &Repo, n: u32) -> Option<String> {
    let needle = format!("Merge pull request #{n} ");
    let log = git(
        &repo.root,
        &[
            "log",
            "origin/main",
            "--merges",
            "--fixed-strings",
            &format!("--grep={needle}"),
            "--format=%H",
        ],
    )?;
    log.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .filter(|sha| on_main(repo, sha))
        .map(str::to_string)
}

/// A commit on `origin/main` that carries a row id as its provenance, indexed once per run:
/// `… (GB-642)` in the subject, or `Closes GB-642`/`Fixes GB-642`/`Resolved GB-642` in the body.
fn provenance_map(repo: &Repo) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Some(log) = git(
        &repo.root,
        &["log", "origin/main", "--format=%H%x1f%s%x1f%b%x1e"],
    ) else {
        return map;
    };
    for record in log.split('\x1e') {
        let mut fields = record.trim_start_matches(['\n', '\u{1f}']).split('\x1f');
        let Some(sha) = fields.next().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let subject = fields.next().unwrap_or_default();
        let body = fields.next().unwrap_or_default();
        for id in subject_ids(subject) {
            map.insert(id, sha.to_string());
        }
        for id in body_close_ids(body) {
            map.entry(id).or_insert_with(|| sha.to_string());
        }
    }
    map
}

/// The ids of the trailing parenthesised group of a commit subject: `(GB-311/312)` names both.
fn subject_ids(subject: &str) -> Vec<String> {
    let Some((_, tail)) = subject.rsplit_once('(') else {
        return Vec::new();
    };
    let Some(group) = tail.strip_suffix(')') else {
        return Vec::new();
    };
    group
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .filter(|token| queue_id(token))
        .map(str::to_string)
        .collect()
}

fn queue_id(token: &str) -> bool {
    let Some((prefix, number)) = token.split_once('-') else {
        return false;
    };
    prefix.len() == 2
        && prefix.chars().all(|c| c.is_ascii_uppercase())
        && number.len() == 3
        && number.chars().all(|c| c.is_ascii_digit())
}

/// The ids a commit body claims to close.
fn body_close_ids(body: &str) -> Vec<String> {
    [
        "closes ",
        "closed ",
        "fixes ",
        "fixed ",
        "resolves ",
        "resolved ",
    ]
    .iter()
    .flat_map(|verb| {
        body.match_indices(verb).filter_map(|(pos, _)| {
            let tail = &body[pos + verb.len()..];
            let token: String = tail
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
                .collect();
            queue_id(&token).then_some(token)
        })
    })
    .collect()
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

/// A token is a rule only when the registry answers for it: the same list `stenio --explain`
/// reads. A repository (`STENIO-SENTINEL`), an algorithm (`HMAC-SHA256`) and a flag (`TEXT-ONLY`)
/// share the shape of a rule id and are not rules.
fn rule_id(token: &str) -> bool {
    crate::registry::IDS.contains(&token) || crate::explain::get_explanation(token).is_some()
}

fn rule_token(text: &str) -> Option<String> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .find(|t| rule_like(t) && rule_id(t))
        .map(str::to_string)
}

/// The rule a row asks to be built: `**Stenio: NO-SUCH-RULE.**`. It is deliberately *not* resolved
/// against the registry — the row names the rule it wants — and it is never closable.
fn proposed_rule(item: &str) -> Option<String> {
    let start = item.find("Stenio: ")? + "Stenio: ".len();
    let token: String = item[start..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect();
    (rule_like(&token) && !rule_id(&token)).then_some(token)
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
    if let Some(token) = proposed_rule(item) {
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

/// Every `YYYY-MM-DD` of `text`, in order. Shared with the intake gate, which counts the dated
/// occurrences of a failure pattern (`backlog::pattern_ref`) with the same reader the age of a
/// row is measured by.
pub(crate) fn dates_in(text: &str) -> Vec<chrono::NaiveDate> {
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
            if crate::registry::IDS.contains(&object) {
                return (
                    Existence::Yes,
                    format!("rule {object} in the compiled registry (`stenio --explain {object}`)"),
                );
            }
            (
                Existence::No,
                format!("no rule {object} in the registry (`stenio --explain` does not answer)"),
            )
        }
        Kind::Pull | Kind::Commit => (
            Existence::Unproven,
            "a reference is judged by its merge on origin/main".into(),
        ),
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
    if matches!(kind, Kind::Pull | Kind::Commit) {
        return match exists {
            Existence::Yes => Verdict::Alive,
            _ => Verdict::Unproven,
        };
    }
    match exists {
        Existence::Yes => Verdict::Alive,
        Existence::Unproven => Verdict::Unproven,
        // A rule or a subcommand that is absent is what the row asks for: a request, never a
        // ghost, whatever class the row carries (a class `X` request is still a request).
        Existence::No if matches!(kind, Kind::Rule | Kind::Command) => Verdict::Pending,
        Existence::No => match class {
            Some('X') => {
                if age.is_some_and(|a| a >= MIN_AGE_DAYS) {
                    Verdict::Obsolete
                } else {
                    Verdict::Keep
                }
            }
            None => {
                if age.is_some_and(|a| a >= MIN_AGE_DAYS) {
                    Verdict::ObsoleteUnclassed
                } else {
                    Verdict::Keep
                }
            }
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
        let mut bases = vec![
            root.to_path_buf(),
            queue.dir.clone(),
            root.join("mnemocine"),
        ];
        bases.extend(facts.repos.iter().map(|r| r.root.clone()));
        for row in open_rows(&text, &queue.prefix) {
            let class = class_of(&row.cells, &row.columns);
            let age = age_of(&row.item, &row.origin, today);
            let claim = format!("{} {}", row.item, row.origin);
            let merged = if claims_still_open(&claim) {
                None
            } else {
                merged_evidence(&row.id, &claim, &facts.repos, &facts.named)
            };
            let (kind, object, exists, proof, verdict) = if let Some((kind, object, proof)) = merged
            {
                (kind, object, Existence::Yes, proof, Verdict::MergedOnMain)
            } else if age.is_some_and(|a| a >= MIN_AGE_DAYS)
                && let Some(proof) = stale_file(&claim, &facts.repos)
            {
                let reserved = object_of(&row.item, &row.origin);
                (
                    reserved.0,
                    reserved.1,
                    Existence::No,
                    proof,
                    Verdict::StaleFileRef,
                )
            } else {
                let (kind, object) = object_of(&row.item, &row.origin);
                let (exists, proof) = probe(kind, &object, facts, &bases);
                let verdict = decide(kind, exists, class, age);
                (kind, object, exists, proof, verdict)
            };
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

// ── Completion detectors: the fix is on main, the file is gone ─────────────────────────────

/// A reference a row cites.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Reference {
    Commit(String),
    Pull(u32),
}

/// The phrases that claim a reference as the fix. A row that only *measures* a commit (`at engine
/// 5916da0`, `on Hub fcabe5c`) does not claim it, and is not closed by it.
const FIX_MARKERS: [&str; 15] = [
    "fixed in",
    "fixed by",
    "fixed on",
    "fix in",
    "fixed at",
    "merged in",
    "merged as",
    "merged by",
    "landed in",
    "landed as",
    "shipped in",
    "resolved in",
    "resolved by",
    "closed by",
    "done in",
];

fn is_sha(token: &str) -> bool {
    let len = token.len();
    (7..=40).contains(&len)
        && token
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
        && token.chars().any(|c| c.is_ascii_alphabetic())
}

fn is_word_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// The first reference in `text`, with the byte offset where it starts.
fn first_reference(text: &str) -> Option<(Reference, usize)> {
    for (pos, _) in text.char_indices() {
        let rest = &text[pos..];
        let previous = text[..pos].chars().next_back();
        if previous.is_some_and(is_word_char) {
            continue;
        }
        if let Some(after) = rest.strip_prefix("pull/") {
            let digits: String = after.chars().take_while(char::is_ascii_digit).collect();
            if let Ok(n) = digits.parse::<u32>() {
                return Some((Reference::Pull(n), pos));
            }
        }
        if let Some(after) = rest.strip_prefix("PR") {
            let after = after.trim_start_matches([' ', '#']);
            let digits: String = after.chars().take_while(char::is_ascii_digit).collect();
            if !digits.is_empty()
                && let Ok(n) = digits.parse::<u32>()
            {
                return Some((Reference::Pull(n), pos));
            }
        }
        let token: String = rest.chars().take_while(|c| is_word_char(*c)).collect();
        if is_sha(&token) {
            return Some((Reference::Commit(token), pos));
        }
    }
    None
}

/// Words that may stand between the fix marker and the reference: `fixed in STENIO-SENTINEL PR
/// #82` is the same claim as `fixed in PR #82`, while `merged in 5.8.1 (PR #76)` is a different
/// row's release — the version is not a filler word.
const REF_FILLERS: [&str; 8] = [
    "the", "pr", "pull", "request", "commit", "merge", "head", "sha",
];

/// True when everything between the marker and the reference is the repository's own name or a
/// filler word. Anything else (a version, another repository) disqualifies the claim.
fn allowed_prefix(prefix: &str, repo: &Repo) -> bool {
    let label = repo.label.to_lowercase();
    let mut words = 0;
    for word in prefix.split_whitespace() {
        let clean = word.trim_matches(|c: char| !is_word_char(c)).to_lowercase();
        if clean.is_empty() {
            continue;
        }
        words += 1;
        if clean != label && !REF_FILLERS.contains(&clean.as_str()) {
            return false;
        }
    }
    words <= 3
}

/// The reference a row claims as its fix, in this repository, if it claims one.
fn cited_fix(text: &str, repo: &Repo) -> Option<Reference> {
    let lowered = text.to_lowercase();
    for marker in FIX_MARKERS {
        for (pos, _) in lowered.match_indices(marker) {
            let tail = &text[pos + marker.len()..];
            let window = &tail[..tail.len().min(90)];
            if let Some((reference, at)) = first_reference(window)
                && allowed_prefix(&window[..at], repo)
            {
                return Some(reference);
            }
        }
    }
    None
}

fn short(sha: &str) -> &str {
    sha.get(..9).unwrap_or(sha)
}

/// A row that says, in its own text, that the fix did not close it must not be closed by the
/// history: `close-from-pr` can land one half and the row records the other half still missing.
fn claims_still_open(text: &str) -> bool {
    let lowered = text.to_lowercase();
    [
        "left this row open",
        "left it open",
        "remains open",
        "still fails",
        "does not exist yet",
        "not fixed yet",
    ]
    .iter()
    .any(|marker| lowered.contains(marker))
}

/// Looks for the row's fix on `origin/main`, most explicit proof first.
fn merged_evidence(
    id: &str,
    text: &str,
    repos: &[Repo],
    named: &BTreeMap<String, (String, String)>,
) -> Option<(Kind, String, String)> {
    for repo in repos {
        let Some(reference) = cited_fix(text, repo) else {
            continue;
        };
        match reference {
            Reference::Pull(n) => {
                if let Some(sha) = merged_pull(repo, n) {
                    return Some((
                        Kind::Pull,
                        format!("PR #{n}"),
                        format!(
                            "PR #{n} merged on origin/main as {} ({})",
                            short(&sha),
                            repo.label
                        ),
                    ));
                }
            }
            Reference::Commit(sha) => {
                if resolves(repo, &sha) && on_main(repo, &sha) {
                    return Some((
                        Kind::Commit,
                        sha.clone(),
                        format!(
                            "commit {} is an ancestor of origin/main ({})",
                            short(&sha),
                            repo.label
                        ),
                    ));
                }
            }
        }
    }
    if let Some((sha, label)) = named.get(id) {
        return Some((
            Kind::Commit,
            sha.clone(),
            format!("origin/main commit {} names {id} ({label})", short(sha)),
        ));
    }
    None
}

/// `path:line` citations. A bare file name is not a locator: the path must carry a directory, or
/// the same file name in a dozen checkouts would prove a dozen different rows dead.
fn file_line_refs(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for token in text.split(|c: char| {
        c.is_whitespace() || matches!(c, '`' | '(' | ')' | '"' | ',' | ';' | '|' | '[' | ']')
    }) {
        let token = token.trim_matches(|c: char| matches!(c, '*' | '.' | '\''));
        let Some((path, line)) = token.rsplit_once(':') else {
            continue;
        };
        if path.contains('/')
            && !path.starts_with('/')
            && !path.starts_with("http")
            && line.chars().all(|c| c.is_ascii_digit())
            && !line.is_empty()
            && path_like(path)
        {
            out.push(path.to_string());
        }
    }
    out
}

/// The first `path:line` citation the repository itself proves deleted: the path is absent from
/// `HEAD` and present in its history. A path no declared checkout ever tracked belongs to some
/// other repository and is left `unproven` — the vault shares `scripts/` and `docs/` with half the
/// fleet, so a missing file there proves nothing.
fn stale_file(text: &str, repos: &[Repo]) -> Option<String> {
    for citation in file_line_refs(text) {
        let mut deleted = Vec::new();
        for repo in repos {
            if head_has(repo, &citation) {
                return None;
            }
            if tracked_in_history(repo, &citation) {
                deleted.push(format!("{}:{citation}", repo.label));
            }
        }
        if !deleted.is_empty() {
            return Some(format!("deleted from HEAD: {}", deleted.join(", ")));
        }
    }
    None
}

fn head_has(repo: &Repo, path: &str) -> bool {
    git(&repo.root, &["cat-file", "-e", &format!("HEAD:{path}")]).is_some()
}

fn tracked_in_history(repo: &Repo, path: &str) -> bool {
    git(&repo.root, &["log", "HEAD", "--format=%H", "--", path])
        .is_some_and(|log| !log.trim().is_empty())
}

// ── CLI ─────────────────────────────────────────────────────────────────────────────────────

#[derive(Parser, Debug)]
#[command(
    name = "stenio backlog ghost",
    about = "Prove the object of every open row still exists; propose the obsolete ones",
    after_help = "Verdicts: alive (object proved present) · pending (absent, but the row asks for \
                  it: a rule or subcommand to build) · obsolete (absent, class X, age >= 7d) · \
                  obsolete-unclassed (absent, no class, age >= 7d: the QUEUE-TRIAGE-SLA of GB-662) \
                  · merged-on-main (the cited fix or a commit naming the row is on origin/main) · \
                  stale-file-ref (a cited path:line is gone from the checkout's HEAD) · keep \
                  (class R/D/J/O/S, too young, or no date) · unproven · no-object.\n\
                  Only obsolete, obsolete-unclassed, merged-on-main and stale-file-ref are \
                  closable. The detector proposes: --close-obsolete runs `stenio backlog close \
                  --state discarded` per row, and --emit-tsv writes the list for a batch close.\n\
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
        long = "repo",
        value_name = "PATH",
        help = "Git checkout whose origin/main proves the rows (repeatable; default: the cwd)"
    )]
    repo: Vec<PathBuf>,
    #[arg(
        long,
        value_name = "PATH",
        help = "Write the closable rows to a TSV a batch close can read"
    )]
    emit_tsv: Option<PathBuf>,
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
        None => {
            let facts = Facts::gather(&root, args.engine.as_deref(), &args.repo);
            // Fail closed: a `--repo` the detector cannot open is a missing evidence base, not a
            // row with no object. Auditing anyway would print `no-object` and an empty TSV.
            if !args.repo.is_empty() && facts.repos.is_empty() {
                eprintln!("--repo names no git checkout: nothing audited");
                return 1;
            }
            facts
        }
    };
    let audited = audit(&root, &queue_prefixes(&args.queue), &facts, today);
    // GB-695: `--only-obsolete` filters what is printed, never what is counted. The footer is the
    // queue's own census and the printed subset is stated next to it, so a quiet week reads
    // `0 of 347 open row(s) shown`, never `0 open row(s)`.
    let shown: Vec<&Finding> = audited
        .iter()
        .filter(|f| !args.only_obsolete || f.verdict.closable())
        .collect();
    let closable: Vec<&Finding> = audited.iter().filter(|f| f.verdict.closable()).collect();

    if let Some(path) = &args.emit_tsv
        && let Err(e) = fs::write(path, tsv_document(&closable, &root, &today_text))
    {
        eprintln!("cannot write {}: {e}", path.display());
        return 1;
    }

    if args.json {
        for finding in &shown {
            let value = finding.to_json(&root, &today_text);
            if let Ok(line) = serde_json::to_string(&value) {
                println!("{line}");
            }
        }
    } else {
        print_table(&shown, &audited);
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

/// The operator's hand-off: one row per closable finding, no prose. Header always present, so a
/// batch close never guesses the column order.
fn tsv_document(findings: &[&Finding], root: &Path, today: &str) -> String {
    let mut out = String::from("id\tclass\tevidence\tcommand-to-replay\n");
    for f in findings {
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\n",
            f.id,
            f.class.map(|c| c.to_string()).unwrap_or_else(|| "-".into()),
            tsv_field(&f.proof),
            tsv_field(&f.close_command(root, today)),
        ));
    }
    out
}

fn tsv_field(text: &str) -> String {
    text.replace(['\t', '\n', '\r'], " ")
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

fn print_table(shown: &[&Finding], audited: &[Finding]) {
    // GB-695: the footer counts the audited census (`total_open`), never the printed subset, so a
    // quiet week with `--only-obsolete` reads `0 of 347 open row(s) shown`, never `0 open row(s)`.
    let total_open = audited.len();
    println!(
        "id         object                             exists?   class     age  verdict proof"
    );
    for f in shown {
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
    let by = |v: Verdict| audited.iter().filter(|f| f.verdict == v).count();
    println!(
        "\n{} of {total_open} open row(s) shown: alive {} · pending {} · obsolete {} + unclassed \
         {} · merged-on-main {} · stale-file-ref {} · keep {} · unproven {} · no-object {}",
        shown.len(),
        by(Verdict::Alive),
        by(Verdict::Pending),
        by(Verdict::Obsolete),
        by(Verdict::ObsoleteUnclassed),
        by(Verdict::MergedOnMain),
        by(Verdict::StaleFileRef),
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
            Verdict::Pending,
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

    /// One fixture directory per process: the fixture holds a git checkout the verdict depends on,
    /// so two runs of this binary — two merges audited at once — must never share the path. Every
    /// other fixture in the engine already names its directory by process id.
    fn fixture(name: &str, rows: &[&str], services: &[&str]) -> PathBuf {
        let root = std::env::temp_dir().join(format!("stenio-ghost-{name}-{}", std::process::id()));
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

    /// The same fixture, for tests that build rows with [`row`] and then edit the queue.
    fn fixture_rows(name: &str, rows: &[String], services: &[&str]) -> PathBuf {
        let refs: Vec<&str> = rows.iter().map(String::as_str).collect();
        fixture(name, &refs, services)
    }

    fn findings(name: &str, rows: &[String], services: &[&str]) -> Vec<Finding> {
        let refs: Vec<&str> = rows.iter().map(String::as_str).collect();
        let root = fixture(name, &refs, services);
        let facts = Facts::from_file(&root.join("facts.json")).expect("fixture facts");
        audit(&root, &[], &facts, today())
    }

    /// Runs `ghost --emit-tsv` over `root`, judging the cited fixes against `repo`.
    fn emit_tsv(root: &Path, repo: &Path) -> i32 {
        run_cli(&[
            "stenio backlog ghost".into(),
            "--path".into(),
            root.display().to_string(),
            "--repo".into(),
            repo.display().to_string(),
            "--today".into(),
            "2026-01-12".into(),
            "--emit-tsv".into(),
            root.join("closes.tsv").display().to_string(),
        ])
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
        assert_eq!(found[0].verdict, Verdict::Pending);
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

    // ── The completion detectors (GB-695) ──────────────────────────────────────────────────

    fn git_run(root: &Path, args: &[&str]) -> String {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(root)
            .args(args)
            .output()
            .expect("git runs");
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    /// A throwaway checkout with a real `origin/main`, so the ancestry check is the real one.
    fn git_repo(root: &Path) {
        fs::create_dir_all(root.join("scripts")).expect("repo dir");
        git_run(root, &["init", "-q", "-b", "main"]);
        git_run(root, &["config", "user.email", "ghost@example.invalid"]);
        git_run(root, &["config", "user.name", "Ghost Fixture"]);
        git_run(root, &["config", "commit.gpgsign", "false"]);
        assert!(
            Repo::open(root).is_some(),
            "the fixture checkout must be a worktree the detector can open"
        );
    }

    fn commit_all(root: &Path, message: &str) -> String {
        git_run(root, &["add", "-A"]);
        git_run(root, &["commit", "-q", "-m", message]);
        git_run(root, &["rev-parse", "HEAD"])
    }

    fn with_repo(root: &Path) -> Facts {
        let mut facts = Facts::from_file(&root.join("facts.json")).expect("facts");
        facts.repos = vec![Repo::open(&root.join("repo")).expect("fixture checkout")];
        facts.named = provenance_of(&facts.repos);
        facts
    }

    /// A row whose cited commit is an ancestor of `origin/main` closes with that commit as proof.
    #[test]
    fn cited_commit_on_main_is_closable() {
        let root = fixture_rows(
            "merged-commit",
            &[row(
                "GB-921",
                "**Ship the counter.** Evidence: measured twice. Fixed in commit COMMIT_SHA.",
                "2025-12-01",
            )],
            &[],
        );
        let repo = root.join("repo");
        git_repo(&repo);
        fs::write(repo.join("scripts/count.sh"), "#!/bin/sh\necho 1\n").expect("file");
        let sha = commit_all(&repo, "feat(counter): count once");
        git_run(&repo, &["update-ref", "refs/remotes/origin/main", "HEAD"]);
        let queue = fs::read_to_string(root.join("governance/backlog.md"))
            .expect("queue")
            .replace("COMMIT_SHA", &sha[..9]);
        fs::write(root.join("governance/backlog.md"), queue).expect("queue");

        let facts = with_repo(&root);
        let found = audit(&root, &[], &facts, today());
        assert_eq!(found[0].verdict, Verdict::MergedOnMain);
        assert_eq!(found[0].kind, Kind::Commit);
        assert!(found[0].verdict.closable());
        assert!(
            found[0].proof.contains(&sha[..9]),
            "evidence carries the commit: {}",
            found[0].proof
        );
    }

    /// A commit on `origin/main` that names the row in its subject is the repository's own
    /// provenance, and proves the row done without the row citing anything.
    #[test]
    fn commit_naming_the_row_is_closable() {
        let root = fixture_rows(
            "provenance",
            &[row(
                "GB-922",
                "**One owner for the report.** Desired behaviour: no second writer.",
                "2025-12-01",
            )],
            &[],
        );
        let repo = root.join("repo");
        git_repo(&repo);
        fs::write(repo.join("scripts/report.sh"), "#!/bin/sh\necho ok\n").expect("file");
        commit_all(&repo, "fix(report): one writer (GB-922)");
        git_run(&repo, &["update-ref", "refs/remotes/origin/main", "HEAD"]);

        let facts = with_repo(&root);
        let found = audit(&root, &[], &facts, today());
        assert_eq!(found[0].verdict, Verdict::MergedOnMain);
        assert!(found[0].proof.contains("names GB-922"));
    }

    /// A row citing `path:line` for a file the checkout deleted closes as obsolete.
    #[test]
    fn deleted_file_citation_is_closable() {
        let root = fixture_rows(
            "stale-file",
            &[row(
                "GB-923",
                "**Follow the script.** Evidence: scripts/gone.sh:12 printed the total.",
                "2025-12-01",
            )],
            &[],
        );
        let repo = root.join("repo");
        git_repo(&repo);
        fs::write(repo.join("scripts/gone.sh"), "#!/bin/sh\nexit 0\n").expect("file");
        commit_all(&repo, "feat: add the script");
        fs::remove_file(repo.join("scripts/gone.sh")).expect("remove");
        commit_all(&repo, "refactor: delete the script");
        git_run(&repo, &["update-ref", "refs/remotes/origin/main", "HEAD"]);

        let facts = with_repo(&root);
        let found = audit(&root, &[], &facts, today());
        assert_eq!(found[0].verdict, Verdict::StaleFileRef);
        assert!(found[0].verdict.closable());
        assert!(found[0].proof.contains("scripts/gone.sh"));
        assert!(found[0].proof.contains("deleted"));
    }

    /// The false positives of the old detector: a repository name and a token look like rule ids
    /// and are not rules. Neither may be reported as an existing rule or close the row.
    #[test]
    fn repo_name_and_tokens_are_not_rule_ids() {
        let found = findings(
            "not-rules",
            &[row(
                "GB-924",
                "**Hub release note.** Evidence: STENIO-SENTINEL signs with HMAC-SHA256 and the \
                 TEXT-ONLY path is untouched; DOCKER-FORWARD is a label, not a rule.",
                "2025-12-01",
            )],
            &[],
        );
        assert_ne!(found[0].kind, Kind::Rule, "no token became a rule");
        for token in [
            "STENIO-SENTINEL",
            "HMAC-SHA256",
            "TEXT-ONLY",
            "DOCKER-FORWARD",
        ] {
            assert!(!crate::registry::IDS.contains(&token));
            assert!(crate::explain::get_explanation(token).is_none());
        }
        assert!(!found[0].verdict.closable());
        assert_ne!(found[0].verdict, Verdict::Alive);
    }

    /// A row about a rule that does exist is alive, and a live row is never closable.
    #[test]
    fn live_row_is_not_closable() {
        let root = fixture_rows(
            "live",
            &[row(
                "GB-925",
                "**Rust panic.** Evidence: RUST-NO-UNWRAP fires on scripts/keep.sh:1.",
                "2025-12-01",
            )],
            &[],
        );
        fs::create_dir_all(root.join("scripts")).expect("scripts dir");
        fs::write(root.join("scripts/keep.sh"), "#!/bin/sh\nexit 0\n").expect("file");
        let facts = Facts::from_file(&root.join("facts.json")).expect("facts");
        let found = audit(&root, &[], &facts, today());
        assert_eq!(found[0].kind, Kind::Rule);
        assert_eq!(found[0].exists, Existence::Yes);
        assert_eq!(found[0].verdict, Verdict::Alive);
        assert!(!found[0].verdict.closable());
    }

    /// A row whose own text says the merged pull request left it open is not closed by history.
    #[test]
    fn note_saying_still_open_blocks_the_close() {
        let root = fixture_rows(
            "still-open-note",
            &[row(
                "GB-928",
                "**Half shipped.** Evidence: close-from-pr for PR #82 left this row open; the \
                 simulator does not exist yet.",
                "2025-12-01",
            )],
            &[],
        );
        let repo = root.join("repo");
        git_repo(&repo);
        fs::write(repo.join("scripts/two.sh"), "#!/bin/sh\nexit 0\n").expect("file");
        commit_all(&repo, "feat: the half fix (GB-928)");
        git_run(&repo, &["update-ref", "refs/remotes/origin/main", "HEAD"]);

        let facts = with_repo(&root);
        let found = audit(&root, &[], &facts, today());
        assert_ne!(found[0].verdict, Verdict::MergedOnMain);
        assert!(!found[0].verdict.closable());
    }

    /// `--emit-tsv` is the operator's contract: a header, one row per closable finding, and the
    /// ids exactly equal to the closable set — no prose.
    #[test]
    fn emit_tsv_parses_and_lists_exactly_the_closable_rows() {
        let root = fixture_rows(
            "emit-tsv",
            &[
                row(
                    "GB-926",
                    "**Fixed upstream.** Evidence: fixed in commit COMMIT_SHA.",
                    "2025-12-01",
                ),
                row(
                    "GB-927",
                    "**Still open.** Evidence: RUST-NO-UNWRAP is in the registry.",
                    "2025-12-01",
                ),
            ],
            &[],
        );
        let repo = root.join("repo");
        git_repo(&repo);
        fs::write(repo.join("scripts/one.sh"), "#!/bin/sh\nexit 0\n").expect("file");
        let sha = commit_all(&repo, "feat: the fix");
        git_run(&repo, &["update-ref", "refs/remotes/origin/main", "HEAD"]);
        let queue = fs::read_to_string(root.join("governance/backlog.md"))
            .expect("queue")
            .replace("COMMIT_SHA", &sha[..9]);
        fs::write(root.join("governance/backlog.md"), queue).expect("queue");

        let code = emit_tsv(&root, &repo);
        assert_eq!(code, 0);
        let text = fs::read_to_string(root.join("closes.tsv")).expect("tsv");
        let mut lines = text.lines();
        assert_eq!(lines.next(), Some("id\tclass\tevidence\tcommand-to-replay"));
        let ids: Vec<&str> = lines
            .map(|line| line.split('\t').next().unwrap_or_default())
            .collect();
        assert_eq!(ids, vec!["GB-926"], "only the closable row is emitted");
        let evidence = text
            .lines()
            .nth(1)
            .and_then(|l| l.split('\t').nth(2))
            .unwrap_or_default();
        assert!(evidence.contains(&sha[..9]));
        let command = text
            .lines()
            .nth(1)
            .and_then(|l| l.split('\t').nth(3))
            .unwrap_or_default();
        assert!(command.starts_with("stenio backlog close GB-926"));
    }

    /// A `--repo` that names no checkout is refused. The closable row of `emit-tsv` is proved by
    /// ancestry in that checkout; without it the row silently read `no-object` and the TSV came
    /// out empty. An absent evidence base must stop the run, never pass for "nothing to close".
    #[test]
    fn repo_flag_naming_no_checkout_is_refused() {
        let root = fixture_rows(
            "no-checkout",
            &[row(
                "GB-929",
                "**Fixed upstream.** Evidence: fixed in commit 0123abcde.",
                "2025-12-01",
            )],
            &[],
        );
        let code = emit_tsv(&root, &root.join("repo"));
        assert_eq!(code, 1, "a --repo that cannot be opened must refuse");
        assert!(
            !root.join("closes.tsv").exists(),
            "a refused run writes no TSV"
        );
    }
}
