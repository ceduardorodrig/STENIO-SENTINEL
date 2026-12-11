//! `HOST-AGENT-CLUTTER-OUTSIDE-SCRATCH` (GB-848): report-only audit of agent temporaries left
//! outside the configured scratch root, btrfs-excluded folders recreated as plain directories,
//! and loose `*.sh` scripts in the home directory.
//!
//! Report-only by design:
//! - never blocks commits, hooks, or folder creation (severity `WARNING`, CLI exits 0 on findings);
//! - never deletes or modifies any scanned folder or file;
//! - scan roots, scratch root, home directory, declared repos, and btrfs-excluded folders are
//!   all configurable via TOML (`~/.config/stenio/agent-clutter.toml`) or CLI flags;
//! - the owner can accept any folder (or loose script) once via
//!   `stenio hostops agent-clutter accept <PATH>` so it is never reported again.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

use super::{case, opt, opts, unreadable};
use crate::clean::format_bytes;
use crate::explain::RuleExplanation;

pub const RULE_ID: &str = "HOST-AGENT-CLUTTER-OUTSIDE-SCRATCH";

const DEFAULT_CONFIG_REL: &str = ".config/stenio/agent-clutter.toml";
const DEFAULT_ACCEPTED_REL: &str = ".config/stenio/agent-clutter-accepted.txt";
const DEFAULT_MAX_DEPTH: usize = 3;

#[cfg(target_os = "linux")]
const BTRFS_SUPER_MAGIC: u64 = 0x9123_683e;
#[cfg(target_os = "linux")]
const BTRFS_SUBVOL_INODE: u64 = 256;

/// Subdirectories skipped during discovery walks so scanning a home or data root stays fast.
const SKIP_WALK_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    ".venv",
    ".cargo",
    ".rustup",
    ".stversions",
    ".smart-env",
    "cold-storage",
    ".mozilla",
    ".thunderbird",
    ".steam",
    ".wine",
    ".local",
];

pub const EXPLAIN: RuleExplanation = RuleExplanation {
    id: RULE_ID,
    name: "Agent Clutter Outside Scratch Root",
    severity: "WARNING",
    tag: "homelab",
    summary: "Report-only audit (`stenio hostops agent-clutter`) that lists directories looking like agent temporaries (undeclared git clones, build output, task folders) outside the configured scratch root with path, size and age, reports btrfs-excluded folders recreated as plain directories, and reports loose `*.sh` scripts in the configured home directory. Never blocks and never deletes; run `stenio hostops agent-clutter accept <PATH>` to accept a legitimate folder once.",
    rationale: "GB-848: agent leftovers accumulated silently outside the 7-day scratch directory (stray clones, `cargo-target-*`, `*-tmp`, `.agents-work`, loose home `*.sh` scripts), and recreating a btrfs-excluded directory as a plain folder silently pulls scratch data into snapshots. Owner policy requires report-only visibility without ever hindering legitimate folder creation.",
    bad_example: "stray-clone/ (.git) outside scratch_root (size=1.20 GiB, age=9d), or loose ~/fix.sh",
    good_example: "temporary clones under scratch_root, permanent repos in declared_repos, accepted folders listed once",
    remediation: "Move temporary work under the configured scratch_root, remove leftovers manually when ready, recreate a btrfs-excluded directory as a btrfs subvolume, or accept a legitimate folder once with `stenio hostops agent-clutter accept <PATH>`.",
};

const USAGE: &str = "\
usage:
  stenio hostops agent-clutter [options]
  stenio hostops agent-clutter accept <PATH> [--accepted FILE] [--config FILE] [--reason TEXT]

Scan options (report-only; exits 0 on clean or findings, 2 on config/CLI error):
  --config FILE          TOML config file (default: ~/.config/stenio/agent-clutter.toml if present)
  --scratch-root DIR     Scratch root directory (entries inside are not reported)
  --scan-root DIR        Root directory to scan for agent clutter (repeatable)
  --home DIR             Home directory to check for loose *.sh files
  --declared-repo DIR    Declared project repository to exclude (repeatable)
  --btrfs-excluded DIR   Directory expected to be a btrfs subvolume (repeatable)
  --subvolumes-file FILE File listing known btrfs subvolume paths, one per line
  --accepted FILE        File holding owner-accepted paths, one per line
  --max-depth N          Maximum directory scan depth inside each scan root (default: 3)
  --json                 Emit JSON report";

/// Raw TOML configuration loaded from `~/.config/stenio/agent-clutter.toml` or `--config`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    pub scratch_root: Option<PathBuf>,
    #[serde(default)]
    pub scan_roots: Vec<PathBuf>,
    pub home_dir: Option<PathBuf>,
    #[serde(default)]
    pub declared_repos: Vec<PathBuf>,
    #[serde(default)]
    pub accepted: Vec<PathBuf>,
    pub accepted_file: Option<PathBuf>,
    #[serde(default)]
    pub btrfs_excluded: Vec<PathBuf>,
    pub max_depth: Option<usize>,
}

impl FileConfig {
    pub fn parse(content: &str) -> Result<Self, String> {
        toml::from_str(content).map_err(|e| format!("invalid agent-clutter config: {e}"))
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let content =
            fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        Self::parse(&content).map_err(|e| format!("{}: {e}", path.display()))
    }
}

/// Resolved, normalized configuration for one audit run.
#[derive(Debug, Clone)]
pub struct AuditConfig {
    pub scratch_root: Option<PathBuf>,
    pub scan_roots: Vec<PathBuf>,
    pub home_dir: Option<PathBuf>,
    pub declared_repos: BTreeSet<PathBuf>,
    pub accepted: BTreeSet<PathBuf>,
    pub btrfs_excluded: Vec<PathBuf>,
    pub max_depth: usize,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            scratch_root: None,
            scan_roots: Vec::new(),
            home_dir: None,
            declared_repos: BTreeSet::new(),
            accepted: BTreeSet::new(),
            btrfs_excluded: Vec::new(),
            max_depth: DEFAULT_MAX_DEPTH,
        }
    }
}

/// Category of one reported finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum FindingKind {
    Clone,
    BuildOutput,
    TaskFolder,
    BtrfsPlainDir,
    LooseHomeScript,
}

impl FindingKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Clone => "clone",
            Self::BuildOutput => "build-output",
            Self::TaskFolder => "task-folder",
            Self::BtrfsPlainDir => "btrfs-plain-dir",
            Self::LooseHomeScript => "loose-home-script",
        }
    }
}

/// One reported item (report-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub kind: FindingKind,
    pub path: PathBuf,
    pub bytes: u64,
    pub size: String,
    pub age_secs: u64,
    pub age: String,
    pub message: String,
}

/// Complete report-only output of an audit run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub rule: &'static str,
    pub mode: &'static str,
    pub checked: usize,
    pub total_bytes: u64,
    pub total_size: String,
    pub findings: Vec<Finding>,
}

/// Result of inspecting a path declared in `btrfs_excluded`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubvolumeState {
    Missing,
    Subvolume,
    PlainDirOnBtrfs,
    NotBtrfs,
    NotDir,
}

/// Abstraction over btrfs subvolume detection so live Linux hosts use `statfs` + inode 256
/// while tests and snapshots can inject deterministic fixture state.
pub trait SubvolumeProbe {
    fn probe(&self, path: &Path) -> SubvolumeState;
}

fn probe_dir_with(
    path: &Path,
    check_dir: impl FnOnce(&fs::Metadata) -> SubvolumeState,
) -> SubvolumeState {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return SubvolumeState::Missing,
        Err(_) => return SubvolumeState::NotBtrfs,
    };
    if !meta.file_type().is_dir() {
        return SubvolumeState::NotDir;
    }
    check_dir(&meta)
}

/// Live OS probe using `lstat` and `statfs` on Linux (`BTRFS_SUPER_MAGIC` + inode 256).
pub struct OsSubvolumeProbe;

impl SubvolumeProbe for OsSubvolumeProbe {
    fn probe(&self, path: &Path) -> SubvolumeState {
        probe_dir_with(path, |meta| os_probe_dir(path, meta))
    }
}

#[cfg(target_os = "linux")]
fn os_probe_dir(path: &Path, meta: &fs::Metadata) -> SubvolumeState {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;

    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return SubvolumeState::NotBtrfs;
    };
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::zeroed();
    let rc = unsafe { libc::statfs(c_path.as_ptr(), stat.as_mut_ptr()) };
    if rc != 0 {
        return SubvolumeState::NotBtrfs;
    }
    let fs_type = unsafe { stat.assume_init().f_type } as u64;
    if fs_type != BTRFS_SUPER_MAGIC {
        return SubvolumeState::NotBtrfs;
    }
    if meta.ino() == BTRFS_SUBVOL_INODE {
        SubvolumeState::Subvolume
    } else {
        SubvolumeState::PlainDirOnBtrfs
    }
}

#[cfg(not(target_os = "linux"))]
fn os_probe_dir(_path: &Path, _meta: &fs::Metadata) -> SubvolumeState {
    SubvolumeState::NotBtrfs
}

/// Probe backed by an explicit list of known btrfs subvolume paths (for fixtures and snapshots).
pub struct FileSubvolumeProbe {
    subvolumes: BTreeSet<PathBuf>,
    home: Option<PathBuf>,
}

impl FileSubvolumeProbe {
    pub fn load(file: &Path, home: Option<&Path>) -> Result<Self, String> {
        let content = fs::read_to_string(file)
            .map_err(|e| format!("cannot read subvolumes file {}: {e}", file.display()))?;
        Ok(Self::from_str(&content, home))
    }

    pub fn from_str(content: &str, home: Option<&Path>) -> Self {
        let subvolumes = parse_path_list(content, home);
        Self {
            subvolumes,
            home: home.map(Path::to_path_buf),
        }
    }
}

impl SubvolumeProbe for FileSubvolumeProbe {
    fn probe(&self, path: &Path) -> SubvolumeState {
        probe_dir_with(path, |_| {
            let norm = normalize_path(path, self.home.as_deref());
            if self.subvolumes.contains(&norm) {
                SubvolumeState::Subvolume
            } else {
                SubvolumeState::PlainDirOnBtrfs
            }
        })
    }
}

/// Outcome of recording a path in the owner's accepted list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcceptOutcome {
    Added(PathBuf),
    AlreadyAccepted(PathBuf),
}

/// Normalizes a path: expands leading `~`, resolves symlinks via `canonicalize` when possible
/// (keeping a symlink's own filename when the final component is a symlink), and falls back to
/// lexical normalization when the path does not yet exist.
pub fn normalize_path(path: &Path, home: Option<&Path>) -> PathBuf {
    let expanded = expand_tilde(path, home);
    if let Ok(meta) = fs::symlink_metadata(&expanded)
        && meta.file_type().is_symlink()
        && let (Some(parent), Some(name)) = (expanded.parent(), expanded.file_name())
    {
        let norm_parent = normalize_existing_or_lexical(parent);
        return norm_parent.join(name);
    }
    normalize_existing_or_lexical(&expanded)
}

fn expand_tilde(path: &Path, home: Option<&Path>) -> PathBuf {
    let Some(text) = path.to_str() else {
        return path.to_path_buf();
    };
    let resolved_home = home
        .map(Path::to_path_buf)
        .or_else(|| std::env::var_os("HOME").map(PathBuf::from));
    let Some(base) = resolved_home else {
        return path.to_path_buf();
    };
    if text == "~" {
        base
    } else if let Some(rest) = text.strip_prefix("~/") {
        base.join(rest)
    } else {
        path.to_path_buf()
    }
}

fn normalize_existing_or_lexical(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };
    lexical_clean(&abs)
}

fn lexical_clean(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Parses a newline-delimited path list (`#` comments, optional trailing ` # reason` comment).
pub fn parse_path_list(content: &str, home: Option<&Path>) -> BTreeSet<PathBuf> {
    let mut out = BTreeSet::new();
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let path_part = strip_inline_comment(line).trim();
        if path_part.is_empty() {
            continue;
        }
        out.insert(normalize_path(Path::new(path_part), home));
    }
    out
}

fn strip_inline_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    for i in 1..bytes.len() {
        if bytes[i] == b'#' && (bytes[i - 1] == b' ' || bytes[i - 1] == b'\t') {
            return &line[..i];
        }
    }
    line
}

/// Loads an accepted-paths file. A missing file yields an empty set.
pub fn load_accepted_file(path: &Path, home: Option<&Path>) -> Result<BTreeSet<PathBuf>, String> {
    match fs::read_to_string(path) {
        Ok(content) => Ok(parse_path_list(&content, home)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeSet::new()),
        Err(e) => Err(format!("cannot read accepted file {}: {e}", path.display())),
    }
}

/// Records `target` once in `accepted_file` so future audits do not report it again.
pub fn accept_path(
    target: &Path,
    accepted_file: &Path,
    reason: Option<&str>,
    home: Option<&Path>,
) -> Result<AcceptOutcome, String> {
    let norm = normalize_path(target, home);
    let existing = load_accepted_file(accepted_file, home)?;
    if existing.contains(&norm) {
        return Ok(AcceptOutcome::AlreadyAccepted(norm));
    }
    if let Some(parent) = accepted_file.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(accepted_file)
        .map_err(|e| format!("cannot open {}: {e}", accepted_file.display()))?;
    let clean_reason = reason
        .map(|r| r.replace(['\r', '\n'], " "))
        .map(|r| r.trim().to_string())
        .filter(|r| !r.is_empty());
    match clean_reason {
        Some(why) => writeln!(file, "{}  # {why}", norm.display()),
        None => writeln!(file, "{}", norm.display()),
    }
    .map_err(|e| format!("cannot write {}: {e}", accepted_file.display()))?;
    Ok(AcceptOutcome::Added(norm))
}

/// Formats an age duration in seconds as a concise human-readable unit (`45s`, `12m`, `5h`, `9d`).
pub fn format_age(secs: u64) -> String {
    if secs >= 86_400 {
        format!("{}d", secs / 86_400)
    } else if secs >= 3_600 {
        format!("{}h", secs / 3_600)
    } else if secs >= 60 {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}

/// Computes total byte size and newest modification time of a directory without following symlinks.
fn dir_size_and_mtime(root: &Path) -> (u64, Option<SystemTime>) {
    let mut total_bytes = 0u64;
    let mut newest = fs::symlink_metadata(root)
        .ok()
        .and_then(|m| m.modified().ok());
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if let Ok(modified) = meta.modified() {
                newest = Some(match newest {
                    Some(prev) if prev >= modified => prev,
                    _ => modified,
                });
            }
            let ft = meta.file_type();
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stack.push(path);
            } else {
                total_bytes = total_bytes.saturating_add(meta.len());
            }
        }
    }
    (total_bytes, newest)
}

fn age_secs_from(mtime: Option<SystemTime>, now: SystemTime) -> u64 {
    mtime
        .and_then(|t| now.duration_since(t).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn is_same_or_inside(candidate: &Path, root: &Path) -> bool {
    candidate == root || candidate.starts_with(root)
}

fn is_strict_ancestor(candidate: &Path, target: &Path) -> bool {
    candidate != target && target.starts_with(candidate)
}

fn has_cargo_target_marker(dir: &Path) -> bool {
    ["CACHEDIR.TAG", ".rustc_info.json", "debug", "release"]
        .iter()
        .any(|marker| dir.join(marker).exists())
}

fn is_backlog_task_dir(lower: &str) -> bool {
    let Some((prefix, rest)) = lower.split_once('-') else {
        return false;
    };
    if !matches!(prefix, "gb" | "hb" | "mb" | "sb") {
        return false;
    }
    let digits = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 {
        return false;
    }
    let tail = &rest[digits..];
    tail.is_empty() || tail.starts_with('-') || tail.starts_with('_')
}

fn is_agent_prefixed_dir(lower: &str) -> bool {
    for prefix in ["agy-", "agent-"] {
        if let Some(rest) = lower.strip_prefix(prefix)
            && rest.as_bytes().first().is_some_and(u8::is_ascii_digit)
        {
            return true;
        }
    }
    false
}

fn is_timestamp_run_dir(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() >= 15
        && bytes[..8].iter().all(u8::is_ascii_digit)
        && bytes[8] == b'T'
        && bytes[9..15].iter().all(u8::is_ascii_digit)
}

fn is_named_build_output(lower: &str, dir: &Path) -> bool {
    if lower == "cargo-target"
        || lower.starts_with("cargo-target-")
        || lower.starts_with("cargo-target_")
        || lower == "cargo_target"
        || lower.starts_with("cargo_target_")
        || lower.starts_with("cargo_target-")
    {
        return true;
    }
    (lower == "target" || lower.starts_with("target-") || lower.starts_with("target_"))
        && has_cargo_target_marker(dir)
}

fn is_named_task_folder(lower: &str) -> bool {
    matches!(
        lower,
        ".agents-work"
            | "agents-work"
            | "agent-work"
            | "agent-tmp"
            | "agent-scratch"
            | "stenio-run"
    ) || lower.starts_with("agent-work-")
        || lower.starts_with("agents-work-")
        || lower.starts_with("agent-tmp-")
        || lower.ends_with("-agent-tmp")
        || lower.starts_with("agent-scratch-")
        || lower.starts_with("stenio-run-")
        || lower.starts_with("stenio-tmp")
        || lower.starts_with("stenio-work")
        || lower.ends_with("-tmp")
        || lower.ends_with("_tmp")
        || lower.ends_with(".tmp")
        || lower.starts_with("tmp-")
        || lower.starts_with("tmp_")
        || lower.starts_with("wt-")
        || lower.starts_with("wt_")
        || lower.starts_with("worktree-")
        || lower.starts_with("worktree_")
        || lower.starts_with("task-")
        || is_backlog_task_dir(lower)
        || is_agent_prefixed_dir(lower)
}

/// Checks whether a directory named `work` directly contains agent clutter (clones, build
/// targets, task folders, or timestamped run folders). Prevents flagging an unrelated user
/// folder such as `~/work` holding plain documents.
fn work_dir_holds_agent_children(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let child = entry.path();
        let Ok(meta) = fs::symlink_metadata(&child) else {
            continue;
        };
        if !meta.file_type().is_dir() {
            continue;
        }
        let Some(name) = child.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if child.join(".git").exists()
            || is_named_build_output(&lower, &child)
            || is_named_task_folder(&lower)
            || is_timestamp_run_dir(name)
        {
            return true;
        }
    }
    false
}

/// Classifies a directory outside `scratch_root`, `declared_repos`, and `accepted`.
pub fn classify_dir(dir: &Path) -> Option<FindingKind> {
    let name = dir.file_name()?.to_str()?;
    let lower = name.to_ascii_lowercase();

    if is_named_build_output(&lower, dir) {
        return Some(FindingKind::BuildOutput);
    }
    if dir.join(".git").exists() {
        return Some(FindingKind::Clone);
    }
    if is_named_task_folder(&lower) || (lower == "work" && work_dir_holds_agent_children(dir)) {
        return Some(FindingKind::TaskFolder);
    }
    None
}

fn finding_message(kind: FindingKind, path: &Path) -> String {
    let accept_hint = format!(
        "run `stenio hostops agent-clutter accept {}` to accept once",
        path.display()
    );
    match kind {
        FindingKind::Clone => format!("undeclared git clone outside scratch root ({accept_hint})"),
        FindingKind::BuildOutput => format!(
            "build output directory outside scratch root and declared repositories ({accept_hint})"
        ),
        FindingKind::TaskFolder => {
            format!("temporary or agent task folder outside scratch root ({accept_hint})")
        }
        FindingKind::BtrfsPlainDir => format!(
            "btrfs-excluded folder is a plain directory instead of a btrfs subvolume ({accept_hint})"
        ),
        FindingKind::LooseHomeScript => {
            format!("loose shell script in home directory ({accept_hint})")
        }
    }
}

/// Runs the report-only audit against `config` using `now` and `probe`.
pub fn audit(config: &AuditConfig, now: SystemTime, probe: &dyn SubvolumeProbe) -> Report {
    let mut findings = Vec::new();
    let mut checked = 0usize;

    // 1. Scan configured roots for agent temporaries outside scratch_root / declared_repos / accepted.
    for root in &config.scan_roots {
        if !root.is_dir() {
            continue;
        }
        scan_dir(root, 0, config, now, &mut checked, &mut findings);
    }

    // 2. Check btrfs-excluded folders for plain-directory recreation (independent of scratch_root,
    //    because scratch_root itself is commonly a btrfs-excluded subvolume).
    for dir in &config.btrfs_excluded {
        if is_accepted(dir, &config.accepted) {
            continue;
        }
        checked += 1;
        if probe.probe(dir) == SubvolumeState::PlainDirOnBtrfs {
            let (bytes, mtime) = dir_size_and_mtime(dir);
            let age_secs = age_secs_from(mtime, now);
            findings.push(Finding {
                kind: FindingKind::BtrfsPlainDir,
                path: dir.clone(),
                bytes,
                size: format_bytes(bytes),
                age_secs,
                age: format_age(age_secs),
                message: finding_message(FindingKind::BtrfsPlainDir, dir),
            });
        }
    }

    // 3. Check loose `*.sh` files directly inside home_dir (depth 1).
    if let Some(home_dir) = &config.home_dir
        && home_dir.is_dir()
        && let Ok(entries) = fs::read_dir(home_dir)
    {
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_dir() {
                continue;
            }
            let is_sh = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("sh"));
            if !is_sh {
                continue;
            }
            let norm = normalize_path(&path, Some(home_dir));
            if config
                .scratch_root
                .as_ref()
                .is_some_and(|s| is_same_or_inside(&norm, s))
                || is_accepted(&norm, &config.accepted)
            {
                continue;
            }
            checked += 1;
            let bytes = meta.len();
            let age_secs = age_secs_from(meta.modified().ok(), now);
            findings.push(Finding {
                kind: FindingKind::LooseHomeScript,
                path: norm.clone(),
                bytes,
                size: format_bytes(bytes),
                age_secs,
                age: format_age(age_secs),
                message: finding_message(FindingKind::LooseHomeScript, &norm),
            });
        }
    }

    findings.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.kind.cmp(&b.kind)));
    findings.dedup_by(|a, b| a.path == b.path && a.kind == b.kind);

    let mut seen_paths = BTreeSet::new();
    let total_bytes: u64 = findings
        .iter()
        .filter(|f| seen_paths.insert(f.path.clone()))
        .map(|f| f.bytes)
        .fold(0u64, u64::saturating_add);

    Report {
        rule: RULE_ID,
        mode: "report-only",
        checked,
        total_bytes,
        total_size: format_bytes(total_bytes),
        findings,
    }
}

fn is_accepted(path: &Path, accepted: &BTreeSet<PathBuf>) -> bool {
    accepted.iter().any(|a| is_same_or_inside(path, a))
}

fn holds_protected_descendant(dir: &Path, config: &AuditConfig) -> bool {
    config
        .scratch_root
        .as_ref()
        .is_some_and(|s| is_strict_ancestor(dir, s))
        || config
            .declared_repos
            .iter()
            .any(|r| is_strict_ancestor(dir, r))
        || config.accepted.iter().any(|a| is_strict_ancestor(dir, a))
}

fn scan_dir(
    dir: &Path,
    depth: usize,
    config: &AuditConfig,
    now: SystemTime,
    checked: &mut usize,
    findings: &mut Vec<Finding>,
) {
    if depth >= config.max_depth {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut children: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    children.sort();

    for child in children {
        let Ok(meta) = fs::symlink_metadata(&child) else {
            continue;
        };
        if !meta.file_type().is_dir() {
            continue;
        }
        let norm = normalize_path(&child, config.home_dir.as_deref());
        if config
            .scratch_root
            .as_ref()
            .is_some_and(|s| is_same_or_inside(&norm, s))
            || config
                .declared_repos
                .iter()
                .any(|r| is_same_or_inside(&norm, r))
            || is_accepted(&norm, &config.accepted)
        {
            continue;
        }
        *checked += 1;

        if holds_protected_descendant(&norm, config) {
            scan_dir(&norm, depth + 1, config, now, checked, findings);
            continue;
        }

        if let Some(kind) = classify_dir(&norm) {
            let (bytes, mtime) = dir_size_and_mtime(&norm);
            let age_secs = age_secs_from(mtime, now);
            findings.push(Finding {
                kind,
                path: norm.clone(),
                bytes,
                size: format_bytes(bytes),
                age_secs,
                age: format_age(age_secs),
                message: finding_message(kind, &norm),
            });
            // Do not descend into an already-reported folder to avoid double-counting.
            continue;
        }

        let name = norm.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if !SKIP_WALK_DIRS.contains(&name) {
            scan_dir(&norm, depth + 1, config, now, checked, findings);
        }
    }
}

fn env_home() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn default_config_path() -> Option<PathBuf> {
    env_home().map(|h| h.join(DEFAULT_CONFIG_REL))
}

fn default_accepted_path(
    config_path: Option<&Path>,
    cfg_accepted_file: Option<&Path>,
) -> Option<PathBuf> {
    let home = env_home();
    if let Some(path) = cfg_accepted_file {
        return Some(normalize_path(path, home.as_deref()));
    }
    if let Some(cfg_file) = config_path
        && let Some(parent) = cfg_file.parent()
    {
        return Some(parent.join("agent-clutter-accepted.txt"));
    }
    home.map(|h| h.join(DEFAULT_ACCEPTED_REL))
}

fn build_audit_config(args: &[String]) -> Result<AuditConfig, String> {
    let explicit_config = opt(args, "--config").map(PathBuf::from);
    let cli_scratch = opt(args, "--scratch-root").map(PathBuf::from);
    let cli_scans: Vec<PathBuf> = opts(args, "--scan-root")
        .into_iter()
        .map(PathBuf::from)
        .collect();
    let cli_home = opt(args, "--home").map(PathBuf::from);
    let cli_repos: Vec<PathBuf> = opts(args, "--declared-repo")
        .into_iter()
        .map(PathBuf::from)
        .collect();
    let cli_btrfs: Vec<PathBuf> = opts(args, "--btrfs-excluded")
        .into_iter()
        .map(PathBuf::from)
        .collect();
    let cli_accepted_file = opt(args, "--accepted").map(PathBuf::from);
    let cli_max_depth = match opt(args, "--max-depth") {
        Some(raw) => Some(
            raw.parse::<usize>()
                .ok()
                .filter(|&d| d >= 1)
                .ok_or_else(|| format!("invalid --max-depth '{raw}' (expected integer >= 1)"))?,
        ),
        None => None,
    };

    let has_cli_targets = !cli_scans.is_empty()
        || cli_home.is_some()
        || !cli_btrfs.is_empty()
        || cli_scratch.is_some();

    let (file_cfg, loaded_config_path) = match &explicit_config {
        Some(path) => (FileConfig::load(path)?, Some(path.clone())),
        None if !has_cli_targets => match default_config_path() {
            Some(path) if path.is_file() => (FileConfig::load(&path)?, Some(path)),
            _ => {
                return Err(
                    "no config found (~/.config/stenio/agent-clutter.toml) and no --scan-root/--home/--btrfs-excluded passed"
                        .to_string(),
                );
            }
        },
        None => (FileConfig::default(), None),
    };

    let home_for_tilde = cli_home.clone().or_else(env_home);
    let home_ref = home_for_tilde.as_deref();

    let scratch_root = cli_scratch
        .or(file_cfg.scratch_root)
        .map(|p| normalize_path(&p, home_ref));
    let scan_roots = if !cli_scans.is_empty() {
        cli_scans
    } else {
        file_cfg.scan_roots
    }
    .into_iter()
    .map(|p| normalize_path(&p, home_ref))
    .collect();
    let home_dir = cli_home
        .or(file_cfg.home_dir)
        .map(|p| normalize_path(&p, home_ref));
    let mut declared_repos: BTreeSet<PathBuf> = file_cfg
        .declared_repos
        .into_iter()
        .map(|p| normalize_path(&p, home_ref))
        .collect();
    for repo in cli_repos {
        declared_repos.insert(normalize_path(&repo, home_ref));
    }

    let mut accepted: BTreeSet<PathBuf> = file_cfg
        .accepted
        .into_iter()
        .map(|p| normalize_path(&p, home_ref))
        .collect();

    let accepted_file_path = cli_accepted_file
        .map(|p| normalize_path(&p, home_ref))
        .or_else(|| {
            if loaded_config_path.is_some() || file_cfg.accepted_file.is_some() {
                default_accepted_path(
                    loaded_config_path.as_deref(),
                    file_cfg.accepted_file.as_deref(),
                )
            } else {
                None
            }
        });
    if let Some(af) = accepted_file_path {
        accepted.extend(load_accepted_file(&af, home_ref)?);
    }

    let mut btrfs_excluded: Vec<PathBuf> = file_cfg
        .btrfs_excluded
        .into_iter()
        .map(|p| normalize_path(&p, home_ref))
        .collect();
    for dir in cli_btrfs {
        btrfs_excluded.push(normalize_path(&dir, home_ref));
    }
    btrfs_excluded.sort();
    btrfs_excluded.dedup();

    let max_depth = cli_max_depth
        .or(file_cfg.max_depth)
        .unwrap_or(DEFAULT_MAX_DEPTH);
    if max_depth == 0 {
        return Err("max_depth must be >= 1".to_string());
    }

    Ok(AuditConfig {
        scratch_root,
        scan_roots,
        home_dir,
        declared_repos,
        accepted,
        btrfs_excluded,
        max_depth,
    })
}

fn run_accept_cli(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{USAGE}");
        return 0;
    }
    // Find the first positional argument (not a flag and not a flag value).
    let mut target: Option<String> = None;
    let mut skip_next = false;
    for arg in args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if matches!(arg.as_str(), "--accepted" | "--config" | "--reason") {
            skip_next = true;
            continue;
        }
        if arg.starts_with("--") {
            continue;
        }
        target = Some(arg.clone());
        break;
    }
    let Some(target_str) = target else {
        eprintln!("missing <PATH> to accept\n{USAGE}");
        return 2;
    };

    let explicit_accepted = opt(args, "--accepted").map(PathBuf::from);
    let explicit_config = opt(args, "--config").map(PathBuf::from);
    let reason = opt(args, "--reason");
    let home = env_home();

    let accepted_file = if let Some(path) = explicit_accepted {
        normalize_path(&path, home.as_deref())
    } else {
        let cfg_accepted = match &explicit_config {
            Some(cfg_path) => match FileConfig::load(cfg_path) {
                Ok(c) => c.accepted_file,
                Err(why) => return unreadable(RULE_ID, why),
            },
            None => match default_config_path() {
                Some(p) if p.is_file() => match FileConfig::load(&p) {
                    Ok(c) => c.accepted_file,
                    Err(why) => return unreadable(RULE_ID, why),
                },
                _ => None,
            },
        };
        match default_accepted_path(explicit_config.as_deref(), cfg_accepted.as_deref()) {
            Some(path) => path,
            None => {
                return unreadable(
                    RULE_ID,
                    "cannot determine accepted file; pass --accepted FILE",
                );
            }
        }
    };

    match accept_path(
        Path::new(&target_str),
        &accepted_file,
        reason.as_deref(),
        home.as_deref(),
    ) {
        Ok(AcceptOutcome::Added(p)) => {
            println!("ACCEPTED {} in {}", p.display(), accepted_file.display());
            0
        }
        Ok(AcceptOutcome::AlreadyAccepted(p)) => {
            println!(
                "ALREADY ACCEPTED {} in {}",
                p.display(),
                accepted_file.display()
            );
            0
        }
        Err(why) => unreadable(RULE_ID, why),
    }
}

pub fn run_cli(args: &[String]) -> i32 {
    if args.first().is_some_and(|a| a == "--help" || a == "-h") {
        println!("{USAGE}");
        return 0;
    }
    if args.first().is_some_and(|a| a == "accept") {
        return run_accept_cli(&args[1..]);
    }
    let json = args.iter().any(|a| a == "--json");
    let config = match build_audit_config(args) {
        Ok(c) => c,
        Err(why) => return unreadable(RULE_ID, why),
    };
    let subvolumes_file = opt(args, "--subvolumes-file").map(PathBuf::from);
    let report = match subvolumes_file {
        Some(path) => match FileSubvolumeProbe::load(&path, config.home_dir.as_deref()) {
            Ok(probe) => audit(&config, SystemTime::now(), &probe),
            Err(why) => return unreadable(RULE_ID, why),
        },
        None => audit(&config, SystemTime::now(), &OsSubvolumeProbe),
    };

    if json {
        match serde_json::to_string_pretty(&report) {
            Ok(text) => println!("{text}"),
            Err(e) => return unreadable(RULE_ID, format!("json encode failed: {e}")),
        }
        return 0;
    }

    for f in &report.findings {
        println!(
            "WARN {RULE_ID} [{}] {} size={} age={} — {}",
            f.kind.label(),
            f.path.display(),
            f.size,
            f.age,
            f.message
        );
    }
    if report.findings.is_empty() {
        println!(
            "PASS {RULE_ID}: {} item(s) checked, 0 finding(s)",
            report.checked
        );
    } else {
        println!(
            "REPORT {RULE_ID}: {} finding(s), {} item(s) checked (total {}, report-only)",
            report.findings.len(),
            report.checked,
            report.total_size
        );
    }
    // Report-only by design: never block.
    0
}

/// Self-tests and mutation proofs for `stenio --self-test` and `hostops::tests::synthetic_cases_pass`.
pub fn self_test_cases() -> Vec<(String, bool)> {
    let Ok(scratch) = crate::selftest_scratch::Scratch::under(&std::env::temp_dir()) else {
        return vec![case("agent-clutter: create scratch fixture", false)];
    };
    let base = scratch.path();
    let scan_root = base.join("data");
    let scratch_root = scan_root.join("agent-scratch");
    let home_dir = base.join("home");

    let mk = |rel: &str, bytes: &[u8]| -> bool {
        let p = base.join(rel);
        p.parent().is_none_or(|d| fs::create_dir_all(d).is_ok()) && fs::write(&p, bytes).is_ok()
    };

    // Fixture tree:
    // - data/stray-clone/.git/HEAD (outside scratch, not declared -> MUST report)
    // - data/agent-scratch/inside-clone/.git/HEAD (inside scratch -> MUST NOT report)
    // - data/declared-app/.git/HEAD + target/CACHEDIR.TAG (declared repo -> MUST NOT report)
    // - data/cargo-target-wt736/artifact.bin (build output -> MUST report)
    // - data/agentic-ai-tmp/blob.bin (task folder -> MUST report)
    // - data/legit-notes/readme.txt (normal user dir -> MUST NOT report)
    // - home/leftover.sh + home/notes.txt + home/bin/ok.sh (only leftover.sh -> MUST report)
    let setup_ok = mk("data/stray-clone/.git/HEAD", b"ref: refs/heads/main\n")
        && mk("data/stray-clone/payload.bin", &[b'x'; 2048])
        && mk(
            "data/agent-scratch/inside-clone/.git/HEAD",
            b"ref: refs/heads/main\n",
        )
        && mk("data/declared-app/.git/HEAD", b"ref: refs/heads/main\n")
        && mk(
            "data/declared-app/target/CACHEDIR.TAG",
            b"Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        && mk("data/cargo-target-wt736/artifact.bin", &[b'y'; 4096])
        && mk("data/agentic-ai-tmp/blob.bin", &[b'z'; 1024])
        && mk("data/legit-notes/readme.txt", b"hello\n")
        && mk("home/leftover.sh", b"#!/bin/sh\necho hi\n")
        && mk("home/notes.txt", b"not a script\n")
        && mk("home/bin/ok.sh", b"#!/bin/sh\necho ok\n");

    let norm = |p: PathBuf| normalize_path(&p, Some(&home_dir));
    let n_scan = norm(scan_root.clone());
    let n_scratch = norm(scratch_root.clone());
    let n_declared = norm(scan_root.join("declared-app"));
    let n_stray = norm(scan_root.join("stray-clone"));
    let n_build = norm(scan_root.join("cargo-target-wt736"));
    let n_task = norm(scan_root.join("agentic-ai-tmp"));
    let n_home = norm(home_dir.clone());
    let n_script = norm(home_dir.join("leftover.sh"));

    let mut cfg = AuditConfig {
        scratch_root: Some(n_scratch.clone()),
        scan_roots: vec![n_scan.clone()],
        home_dir: Some(n_home.clone()),
        declared_repos: BTreeSet::from([n_declared.clone()]),
        accepted: BTreeSet::new(),
        btrfs_excluded: vec![n_scratch.clone()],
        max_depth: DEFAULT_MAX_DEPTH,
    };

    let subvol_ok_probe =
        FileSubvolumeProbe::from_str(&format!("{}\n", n_scratch.display()), Some(&n_home));
    let subvol_broken_probe = FileSubvolumeProbe::from_str("", Some(&n_home));

    let now = SystemTime::now();
    let report = audit(&cfg, now, &subvol_ok_probe);

    let clone_reported = report
        .findings
        .iter()
        .any(|f| f.kind == FindingKind::Clone && f.path == n_stray && f.bytes >= 2048);
    let scratch_and_declared_clean = !report
        .findings
        .iter()
        .any(|f| f.path.starts_with(&n_scratch) || f.path.starts_with(&n_declared));
    let legit_clean = !report
        .findings
        .iter()
        .any(|f| f.path.ends_with("legit-notes"));
    let build_and_task_reported = report
        .findings
        .iter()
        .any(|f| f.kind == FindingKind::BuildOutput && f.path == n_build && f.bytes >= 4096)
        && report
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::TaskFolder && f.path == n_task && f.bytes >= 1024);
    let home_script_only = report
        .findings
        .iter()
        .filter(|f| f.kind == FindingKind::LooseHomeScript)
        .collect::<Vec<_>>();
    let loose_script_reported = home_script_only.len() == 1 && home_script_only[0].path == n_script;

    // Mutation proof 1: recreating btrfs-excluded folder as a plain directory turns check red.
    let btrfs_healthy = !report
        .findings
        .iter()
        .any(|f| f.kind == FindingKind::BtrfsPlainDir);
    let btrfs_mutated = audit(&cfg, now, &subvol_broken_probe)
        .findings
        .iter()
        .any(|f| f.kind == FindingKind::BtrfsPlainDir && f.path == n_scratch);

    // Mutation proof 2: accepting a reported folder silences it; unaccepted siblings stay reported.
    let accepted_file = base.join("accepted.txt");
    let accepted_once = matches!(
        accept_path(&n_stray, &accepted_file, Some("owner legit"), Some(&n_home)),
        Ok(AcceptOutcome::Added(_))
    ) && matches!(
        accept_path(&n_stray, &accepted_file, None, Some(&n_home)),
        Ok(AcceptOutcome::AlreadyAccepted(_))
    );
    let accepted_loaded = load_accepted_file(&accepted_file, Some(&n_home)).unwrap_or_default();
    cfg.accepted = accepted_loaded;
    let after_accept = audit(&cfg, now, &subvol_ok_probe);
    let accept_silences_only_target = accepted_once
        && !after_accept.findings.iter().any(|f| f.path == n_stray)
        && after_accept.findings.iter().any(|f| f.path == n_build);

    // Mutation proof 3: removing a declared repo from declared_repos causes it to be reported.
    cfg.declared_repos.clear();
    let undeclared_now_reported = audit(&cfg, now, &subvol_ok_probe)
        .findings
        .iter()
        .any(|f| f.kind == FindingKind::Clone && f.path == n_declared);

    // Template config parses cleanly.
    let template_parses =
        FileConfig::parse(include_str!("../../templates/agent-clutter.toml.example")).is_ok();

    vec![
        case(
            "agent-clutter: fixture clone outside scratch reported by path and size; inside scratch and declared repo excluded",
            setup_ok && clone_reported && scratch_and_declared_clean && legit_clean,
        ),
        case(
            "agent-clutter: build output and task folders outside scratch reported",
            setup_ok && build_and_task_reported,
        ),
        case(
            "agent-clutter: loose *.sh in home reported while non-.sh and nested scripts are clean",
            setup_ok && loose_script_reported,
        ),
        case(
            "agent-clutter: btrfs-excluded plain dir mutation flips clean to reported",
            setup_ok && btrfs_healthy && btrfs_mutated,
        ),
        case(
            "agent-clutter: owner accept silences target once while siblings stay reported",
            setup_ok && accept_silences_only_target,
        ),
        case(
            "agent-clutter: removing repo from declared_repos flips it to reported",
            setup_ok && undeclared_now_reported,
        ),
        case(
            "agent-clutter: example TOML template parses cleanly",
            template_parses,
        ),
    ]
}
