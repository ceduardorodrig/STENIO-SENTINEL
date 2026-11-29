//! Discovery of git checkouts under the declared roots, and the findings about them. Only
//! `.git/config` and `.git/HEAD` are read; no git command runs.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::registry::Registry;
use super::snapshot::{Checkout, Section};
use crate::engine::Violation;
use crate::rule::Severity;

pub const DUPLICATE_ID: &str = "LOC-DUPLICATE-CHECKOUT";
pub const NO_REMOTE_ID: &str = "LOC-NO-REMOTE";

const DIRECTORY_BUDGET: usize = 200_000;
const TIME_BUDGET: Duration = Duration::from_secs(30);
const BLIND_LISTED: usize = 20;
/// Build output and tool caches hold no canonical checkout.
const SKIPPED: [&str; 6] = [
    ".git",
    "node_modules",
    "target",
    ".cache",
    ".stversions",
    ".snapshots",
];
/// Never entered: not even the names below them are recorded.
const DENIED: [&str; 4] = [".ssh", ".gnupg", "secrets", "personal"];

/// One identity for the spellings of a remote, with any user information removed.
pub fn normalize_remote(url: &str) -> String {
    let url = url.trim();
    let (rest, had_scheme) = match url.split_once("://") {
        Some((_, rest)) => (rest, true),
        None => (url, false),
    };
    let authority_end = rest.find('/').unwrap_or(rest.len());
    let rest = match rest[..authority_end].rfind('@') {
        Some(at) => &rest[at + 1..],
        None => rest,
    };
    // `host:owner/repo` is the scp form of `host/owner/repo`.
    let scp = !had_scheme
        && rest
            .find(':')
            .is_some_and(|c| rest.find('/').is_none_or(|s| c < s));
    let joined = if scp {
        rest.replacen(':', "/", 1)
    } else {
        rest.to_string()
    };
    let trimmed = joined.trim_end_matches('/');
    trimmed
        .strip_suffix(".git")
        .unwrap_or(trimmed)
        .to_lowercase()
}

fn origin_of(config: &str) -> Option<String> {
    let mut in_origin = false;
    let mut first = None;
    let mut in_remote = false;
    for line in config.lines().map(str::trim) {
        if line.starts_with('[') {
            in_remote = line.starts_with("[remote ");
            in_origin = line == "[remote \"origin\"]";
        } else if in_remote
            && let Some((key, value)) = line.split_once('=')
            && key.trim() == "url"
        {
            if in_origin {
                return Some(normalize_remote(value));
            }
            first.get_or_insert_with(|| normalize_remote(value));
        }
    }
    first
}

fn describe(dir: &Path, workdirs: &[PathBuf]) -> Result<Checkout, String> {
    let marker = dir.join(".git");
    let linked = marker.is_file();
    let (mut remote, mut branch) = (None, None);
    if !linked {
        let config = std::fs::read_to_string(marker.join("config"))
            .map_err(|e| format!("git configuration unreadable ({})", e.kind()))?;
        remote = origin_of(&config);
        let head = std::fs::read_to_string(marker.join("HEAD"))
            .map_err(|e| format!("git head unreadable ({})", e.kind()))?;
        branch = head
            .trim()
            .strip_prefix("ref: refs/heads/")
            .map(str::to_string);
    }
    Ok(Checkout {
        path: dir.display().to_string(),
        remote,
        branch,
        linked,
        workdir: workdirs.iter().any(|w| dir.starts_with(w)),
    })
}

/// Walks the roots. Everything that could not be entered is listed as unknown.
pub fn discover(roots: &[PathBuf], workdirs: &[PathBuf]) -> Section<Checkout> {
    if roots.is_empty() {
        return Section::blind("no repository root is declared for this host or given");
    }
    let canonical = |p: &PathBuf| p.canonicalize().unwrap_or_else(|_| p.clone());
    let workdirs: Vec<PathBuf> = workdirs.iter().map(canonical).collect();
    let deadline = Instant::now() + TIME_BUDGET;
    let mut section: Section<Checkout> = Section::of(Vec::new());
    let mut unreadable = Vec::new();
    let mut pending: Vec<PathBuf> = roots.iter().map(canonical).collect();
    let mut visited = HashSet::new();
    while let Some(dir) = pending.pop() {
        if visited.len() >= DIRECTORY_BUDGET || Instant::now() > deadline {
            unreadable.push(format!(
                "walk budget reached: {} directories were not walked",
                pending.len() + 1
            ));
            break;
        }
        if !visited.insert(dir.clone()) {
            continue;
        }
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) => {
                unreadable.push(format!("{}: unreadable ({})", dir.display(), e.kind()));
                continue;
            }
        };
        if std::fs::symlink_metadata(dir.join(".git")).is_ok() {
            match describe(&dir, &workdirs) {
                Ok(checkout) => section.items.push(checkout),
                Err(reason) => unreadable.push(format!("{}: {reason}", dir.display())),
            }
        }
        for entry in entries {
            let Ok((entry, kind)) = entry.and_then(|e| e.file_type().map(|t| (e, t))) else {
                unreadable.push(format!("{}: an entry is unreadable", dir.display()));
                continue;
            };
            let name = entry.file_name();
            let name = name.to_string_lossy();
            // A symbolic link is not followed: its target is walked where it lives.
            if kind.is_dir()
                && !SKIPPED.contains(&name.as_ref())
                && !DENIED.contains(&name.as_ref())
            {
                pending.push(entry.path());
            }
        }
    }
    unreadable.sort();
    if unreadable.len() > BLIND_LISTED {
        let more = unreadable.len() - BLIND_LISTED;
        unreadable.truncate(BLIND_LISTED);
        unreadable.push(format!("and {more} more unreadable places"));
    }
    section.unknown = unreadable;
    section.items.sort_by(|a, b| a.path.cmp(&b.path));
    section
}

fn finding(id: &str, severity: Severity, path: &str, message: String, fix: &str) -> Violation {
    Violation {
        rule_id: id.to_string(),
        rule_name: "Canonical Location".to_string(),
        severity,
        file_path: path.to_string(),
        line_number: 1,
        snippet: String::new(),
        message,
        suggestion: Some(fix.to_string()),
    }
}

/// Two canonical checkouts of one remote on one host, and checkouts without a remote.
pub fn judge(host: &str, checkouts: &[Checkout], registry: Option<&Registry>) -> Vec<Violation> {
    let mut by_remote: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut found = Vec::new();
    for c in checkouts.iter().filter(|c| !c.linked && !c.workdir) {
        match c.remote.as_deref() {
            Some(remote) => by_remote.entry(remote).or_default().push(&c.path),
            None => found.push(finding(
                NO_REMOTE_ID,
                Severity::Warning,
                &c.path,
                format!("a checkout on {host} has no remote: its history exists in one place"),
                "Add a private remote or record the backup that covers it.",
            )),
        }
    }
    for (remote, paths) in by_remote {
        let declared = registry.is_some_and(|r| {
            r.duplicates
                .iter()
                .any(|d| normalize_remote(&d.remote) == remote && !d.reason.trim().is_empty())
        });
        if paths.len() < 2 || declared {
            continue;
        }
        for path in &paths[1..] {
            found.push(finding(
                DUPLICATE_ID,
                Severity::Error,
                path,
                format!(
                    "second checkout of {remote} on {host}; the first is {}",
                    paths[0]
                ),
                "Keep one checkout (use a git worktree), declare the directory as a workdir, or declare `[[duplicate_ok]]` with the reason.",
            ));
        }
    }
    found
}
