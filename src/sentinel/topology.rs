//! `ARCH-NO-HARDCODED-TOPOLOGY`: host names, private network addresses and machine paths written
//! in sources are counted per file against a baseline that only shrinks. The names come from
//! discovery and the registry, never from the engine, and neither the baseline nor a finding
//! repeats a literal.

use ignore::WalkBuilder;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path};
use std::time::Duration;

use super::probe;
use crate::engine::Violation;
use crate::rule::Severity;

pub const BASELINE: &str = ".stenio-topology-baseline.json";
pub const LITERAL_ID: &str = "ARCH-NO-HARDCODED-TOPOLOGY";
pub const GREW_ID: &str = "ARCH-TOPOLOGY-BASELINE-GREW";
pub const STALE_ID: &str = "ARCH-TOPOLOGY-BASELINE-STALE";
pub const BLIND_ID: &str = "ARCH-TOPOLOGY-UNJUDGED";

const FILE_LIMIT: u64 = 1024 * 1024;
const GIT_LIMIT: Duration = Duration::from_secs(10);
const EXTENSIONS: [&str; 14] = [
    "rs", "sh", "bash", "fish", "py", "ts", "js", "toml", "yml", "yaml", "json", "conf", "service",
    "timer",
];
/// Where literals are allowed: tests, fixtures, documentation and third-party code.
const ALLOWED_DIRS: [&str; 7] = [
    "tests",
    "fixtures",
    "testdata",
    "docs",
    "target",
    "node_modules",
    "vendor",
];

/// Occurrences per class (`host`, `address`, `path`).
pub type Counts = BTreeMap<String, usize>;

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Baseline {
    pub version: u32,
    pub files: BTreeMap<String, Counts>,
}

impl Baseline {
    fn allowed(&self, file: &str, class: &str) -> usize {
        self.files
            .get(file)
            .and_then(|c| c.get(class))
            .copied()
            .unwrap_or(0)
    }

    /// The entries of `self` that allow more than `older` did.
    fn grown_over(&self, older: &Baseline) -> Vec<(String, String, usize, usize)> {
        self.files
            .iter()
            .flat_map(|(file, counts)| {
                counts.iter().filter_map(|(class, n)| {
                    let before = older.allowed(file, class);
                    (*n > before).then(|| (file.clone(), class.clone(), before, *n))
                })
            })
            .collect()
    }
}

fn matchers(hosts: &BTreeSet<String>) -> Result<Vec<(&'static str, Regex)>, String> {
    let compile = |p: &str| Regex::new(p).map_err(|e| e.to_string());
    let mut classes = vec![
        (
            "address",
            compile(concat!(
                r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b",
                r"|\b[A-Za-z0-9-]+\.ts\.net\b",
            ))?,
        ),
        ("path", compile(r"/(?:mnt|home|srv)/[A-Za-z0-9._-]+")?),
    ];
    if !hosts.is_empty() {
        let names: Vec<String> = hosts.iter().map(|h| regex::escape(h)).collect();
        classes.push((
            "host",
            compile(&format!(r"(?i)\b(?:{})\b", names.join("|")))?,
        ));
    }
    Ok(classes)
}

/// Names worth matching: short or generic ones would match ordinary words.
pub fn usable_names(names: impl IntoIterator<Item = String>) -> BTreeSet<String> {
    names
        .into_iter()
        .map(|n| n.trim().to_lowercase())
        .filter(|n| n.len() >= 3 && n != "localhost")
        .collect()
}

fn judged(relative: &Path) -> bool {
    let allowed = relative
        .components()
        .any(|c| matches!(c, Component::Normal(n) if ALLOWED_DIRS.iter().any(|d| n == *d)));
    let name = relative
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    !allowed
        && name != BASELINE
        && name != super::registry::FILE
        && !name.ends_with("-lock.json")
        && EXTENSIONS.contains(&crate::util::lower_ext(relative).as_str())
}

struct Found {
    file: String,
    class: &'static str,
    count: usize,
    lines: Vec<usize>,
}

struct Measured {
    found: Vec<Found>,
    unjudged: Vec<String>,
}

fn measure(root: &Path, hosts: &BTreeSet<String>) -> Result<Measured, String> {
    let matchers = matchers(hosts)?;
    let mut measured = Measured {
        found: Vec::new(),
        unjudged: Vec::new(),
    };
    if hosts.is_empty() {
        measured.unjudged.push(
            "no host name is known (registry, snapshot or host listing): host literals are not judged"
                .to_string(),
        );
    }
    let walk = WalkBuilder::new(root)
        .hidden(false)
        .require_git(false)
        .git_global(false)
        .filter_entry(|e| e.file_name() != ".git")
        .sort_by_file_path(Path::cmp)
        .build();
    for entry in walk {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                measured.unjudged.push(format!("walk: {e}"));
                continue;
            }
        };
        if !entry.file_type().is_some_and(|t| t.is_file()) {
            continue;
        }
        let relative = entry.path().strip_prefix(root).unwrap_or(entry.path());
        if !judged(relative) {
            continue;
        }
        let name = relative.to_string_lossy().into_owned();
        if entry.metadata().map_or(true, |m| m.len() > FILE_LIMIT) {
            measured
                .unjudged
                .push(format!("{name}: larger than the limit or unreadable"));
            continue;
        }
        let content = match std::fs::read(entry.path()) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(e) => {
                measured
                    .unjudged
                    .push(format!("{name}: unreadable ({})", e.kind()));
                continue;
            }
        };
        for (class, regex) in &matchers {
            let mut count = 0;
            let mut lines = Vec::new();
            for (index, line) in content.lines().enumerate() {
                let n = regex.find_iter(line).count();
                if n > 0 {
                    count += n;
                    lines.push(index + 1);
                }
            }
            if count > 0 {
                measured.found.push(Found {
                    file: name.clone(),
                    class,
                    count,
                    lines,
                });
            }
        }
    }
    Ok(measured)
}

fn parse_baseline(content: &str) -> Result<Baseline, String> {
    let baseline: Baseline =
        serde_json::from_str(content).map_err(|e| format!("not a topology baseline: {e}"))?;
    if baseline.version != 1 {
        return Err("unknown topology baseline version".to_string());
    }
    Ok(baseline)
}

fn read_baseline(path: &Path) -> Result<Option<Baseline>, String> {
    match std::fs::read_to_string(path) {
        Ok(content) => parse_baseline(&content)
            .map(Some)
            .map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// The baseline committed at `rev`; `Ok(None)` when that commit has none.
fn committed_baseline(root: &Path, rev: &str) -> Result<Option<Baseline>, String> {
    if rev.starts_with('-') {
        return Err("a revision cannot start with `-`".to_string());
    }
    let root = root.to_string_lossy();
    let git = |args: &[&str]| {
        let mut all = vec!["-C", root.as_ref()];
        all.extend_from_slice(args);
        probe::run("git", &all, GIT_LIMIT)
    };
    git(&[
        "rev-parse",
        "--verify",
        "--quiet",
        &format!("{rev}^{{commit}}"),
    ])?;
    if git(&["ls-tree", "--name-only", rev, "--", BASELINE])?
        .trim()
        .is_empty()
    {
        return Ok(None);
    }
    parse_baseline(&git(&["show", &format!("{rev}:./{BASELINE}")])?).map(Some)
}

fn finding(id: &str, severity: Severity, file: &str, line: usize, message: String) -> Violation {
    Violation {
        rule_id: id.to_string(),
        rule_name: "Hardcoded Topology".to_string(),
        severity,
        file_path: file.to_string(),
        line_number: line,
        snippet: String::new(),
        message,
        suggestion: Some(
            "Take the value from discovery or the location registry (`stenio --explain ARCH-NO-HARDCODED-TOPOLOGY`)."
                .to_string(),
        ),
    }
}

fn about_baseline(id: &str, severity: Severity, message: String) -> Violation {
    finding(id, severity, BASELINE, 1, message)
}

/// Findings of a tree against its baseline. `against` also judges the baseline itself: it may
/// not allow more than the one committed at that revision.
pub fn audit(
    root: &Path,
    hosts: &BTreeSet<String>,
    against: Option<&str>,
) -> Result<Vec<Violation>, String> {
    let baseline = read_baseline(&root.join(BASELINE))?;
    let adopted = baseline.is_some();
    let baseline = baseline.unwrap_or_default();
    let measured = measure(root, hosts)?;
    let mut found = Vec::new();
    for m in &measured.found {
        let allowed = baseline.allowed(&m.file, m.class);
        if m.count > allowed {
            let at: Vec<String> = m.lines.iter().take(10).map(usize::to_string).collect();
            found.push(finding(
                LITERAL_ID,
                Severity::Error,
                &m.file,
                m.lines.first().copied().unwrap_or(1),
                format!(
                    "{} {} literal(s), the baseline allows {allowed} (lines {})",
                    m.count,
                    m.class,
                    at.join(", ")
                ),
            ));
        }
    }
    for (file, counts) in &baseline.files {
        for (class, allowed) in counts {
            if class == "host" && hosts.is_empty() {
                continue;
            }
            let now = measured
                .found
                .iter()
                .find(|m| &m.file == file && m.class == class)
                .map_or(0, |m| m.count);
            if now < *allowed {
                found.push(about_baseline(
                    STALE_ID,
                    Severity::Warning,
                    format!(
                        "{file}: {now} {class} literal(s), the baseline still allows {allowed}; shrink it with --write-baseline"
                    ),
                ));
            }
        }
    }
    if let (Some(rev), true) = (against, adopted) {
        match committed_baseline(root, rev) {
            Ok(Some(older)) => {
                for (file, class, before, now) in baseline.grown_over(&older) {
                    found.push(about_baseline(
                        GREW_ID,
                        Severity::Error,
                        format!(
                            "{file}: the allowance for {class} literals grew from {before} to {now} since {rev}"
                        ),
                    ));
                }
            }
            Ok(None) => {}
            Err(reason) => found.push(about_baseline(
                BLIND_ID,
                Severity::Warning,
                format!("the baseline was not compared with {rev}: {reason}"),
            )),
        }
    }
    for reason in measured.unjudged {
        found.push(about_baseline(BLIND_ID, Severity::Warning, reason));
    }
    Ok(found)
}

/// Writes the baseline of the tree and returns how many literals it allows. An existing one may
/// only shrink. The error carries the exit code.
pub fn write_baseline(root: &Path, hosts: &BTreeSet<String>) -> Result<usize, (i32, String)> {
    let failed = |reason: String| (super::FINDINGS, reason);
    let path = root.join(BASELINE);
    let older = read_baseline(&path).map_err(failed)?;
    let measured = measure(root, hosts).map_err(failed)?;
    if !measured.unjudged.is_empty() {
        return Err((
            super::INCOMPLETE,
            format!(
                "a baseline cannot be written over blind spots: {}",
                measured.unjudged.join("; ")
            ),
        ));
    }
    let mut new = Baseline {
        version: 1,
        files: BTreeMap::new(),
    };
    for m in measured.found {
        new.files
            .entry(m.file)
            .or_default()
            .insert(m.class.to_string(), m.count);
    }
    if let Some(older) = older {
        let grown: Vec<String> = new
            .grown_over(&older)
            .iter()
            .map(|(f, c, before, now)| format!("{f} {c} {before} -> {now}"))
            .collect();
        if !grown.is_empty() {
            return Err(failed(format!(
                "the baseline only shrinks; refused: {}",
                grown.join("; ")
            )));
        }
    }
    let total = new.files.values().flat_map(|c| c.values()).sum();
    let body = serde_json::to_string_pretty(&new).map_err(|e| failed(e.to_string()))?;
    std::fs::write(&path, body + "\n").map_err(|e| failed(format!("{}: {e}", path.display())))?;
    Ok(total)
}
