//! `BACKUP-SRC-COVERAGE` (GB-566): running Docker Compose stacks on every declared host against
//! each machine's config backup mirror.
//!
//! No host list and no stack list are hardcoded here: hosts come from declared manifests
//! (`locations.toml` / `sources.toml`, or explicit `--host`), and running compose projects are
//! discovered live on each host from Docker's standard compose labels
//! (`com.docker.compose.project`, `working_dir`, `config_files`).
//!
//! Three invariants:
//! - **Full paths, never basenames**: a mirrored copy must live under `<mirror>/<host>/` at the
//!   stack's full host path (exact `<abs>` or `golden/<abs>`, or `<rest>` for `/home/<user>/<dir>/…`).
//!   Another machine's directory or a bare basename match never counts as covered.
//! - **Uncovered or stale = ERROR**: a running compose stack whose config file is missing from the
//!   machine's mirror, or whose mirrored file lags the live file (different SHA-256, or older mtime
//!   when no hash was observed), is an ERROR (`BACKUP-SRC-COVERAGE`) in the homelab scope.
//! - **Uninspectable = blind spot**: a host that cannot be probed (SSH failure, timeout, Docker
//!   error) or an unreadable mirror is reported explicitly as a blind spot, never silently skipped
//!   and never counted as covered.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use clap::Parser;
use serde::Serialize;

use crate::engine::Violation;
use crate::explain::RuleExplanation;
use crate::reconcile::SourcesManifest;
use crate::rule::Severity;
use crate::sentinel::registry::{self, Registry};

pub const RULE_ID: &str = "BACKUP-SRC-COVERAGE";
pub const MIRROR_ENV: &str = "STENIO_CONFIG_MIRROR";
pub const SOURCES_ENV: &str = "STENIO_SOURCES";

/// A stalled edge VM can take tens of seconds to answer `docker inspect`.
pub const PROBE_TIMEOUT_SECS: u64 = 30;

const COMPOSE_CANDIDATES: [&str; 4] = [
    "compose.yml",
    "compose.yaml",
    "docker-compose.yml",
    "docker-compose.yaml",
];

pub const EXPLAIN: RuleExplanation = RuleExplanation {
    id: RULE_ID,
    name: "Running Compose Stack Missing or Stale in Config Mirror",
    severity: "ERROR",
    tag: "homelab",
    summary: "Discovers running Docker Compose projects on every declared host (`locations.toml` / `sources.toml`) and compares each stack's full compose file paths against `<mirror>/<host>/`. Uncovered or stale stacks are ERRORs in `--scope homelab` and `stenio backups`; uninspectable hosts are reported as blind spots.",
    rationale: "GB-566 / HB-153: a 16-container stack ran outside a host's backup transfer roots while a basename match on a different host made it look covered. Comparing live compose labels per machine against full paths in the config mirror catches both missing transfer roots and stale mirror copies without maintaining a hand-kept stack list.",
    bad_example: "host-a runs /srv/data/app/compose.yml while mirror holds only host-b/data/app/README.md or host-a/app/compose.yml (basename)",
    good_example: "host-a runs /srv/data/app/compose.yml and <mirror>/host-a/srv/data/app/compose.yml matches live content",
    remediation: "Add the stack's transfer root to config-backup and run a backup sync so `<mirror>/<host>/` carries the full host path matching the live compose file(s).",
};

/// Fixed read-only command run on each declared host.
///
/// Emits one `##src|<dir>` line per `SRC_DIRS` entry of `/etc/config-backup.conf` (the backup
/// stores entry `D` under `<mirror>/<host>/<basename D>/`), `##no-docker` when no `docker` binary is installed, `##none` when zero containers are
/// running, or one line per unique running compose stack:
/// `project|working_dir|config_files|path=mtime:sha256;...`
///
/// Only the three standard compose labels plus file mtime/SHA-256 are read: no environment
/// variables, command lines, or file contents leave the host.
pub const PROBE: &str = r###"if ! command -v docker >/dev/null 2>&1; then echo '##no-docker'; exit 0; fi
if [ -r /etc/config-backup.conf ]; then bash -c '. /etc/config-backup.conf >/dev/null 2>&1; for d in "${SRC_DIRS[@]}"; do printf "##src|%s\n" "$d"; done' 2>/dev/null || true; fi
ids=$(docker ps -q) || exit 1
if [ -z "$ids" ]; then echo '##none'; exit 0; fi
rows=$(printf '%s\n' "$ids" | xargs -r docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}|{{index .Config.Labels "com.docker.compose.project.working_dir"}}|{{index .Config.Labels "com.docker.compose.project.config_files"}}') || exit 1
printf '%s\n' "$rows" | sort -u | while IFS='|' read -r proj wd files; do
  [ -z "$proj" ] && continue
  [ "$proj" = "<no value>" ] && continue
  [ "$wd" = "<no value>" ] && wd=""
  [ "$files" = "<no value>" ] && files=""
  if [ -z "$files" ] && [ -n "$wd" ]; then
    for c in compose.yml compose.yaml docker-compose.yml docker-compose.yaml; do
      if [ -f "${wd%/}/$c" ]; then
        files="${files}${files:+,}${wd%/}/$c"
      fi
    done
  fi
  meta=""
  if [ -n "$files" ]; then
    OLDIFS=$IFS
    IFS=','
    for f in $files; do
      [ -z "$f" ] && continue
      case "$f" in /*) p="$f" ;; *) p="${wd%/}/$f" ;; esac
      mt=$(stat -c %Y -- "$p" 2>/dev/null || true)
      sh=$(sha256sum -- "$p" 2>/dev/null | awk '{print $1}' || true)
      meta="${meta}${meta:+;}${p}=${mt}:${sh}"
    done
    IFS=$OLDIFS
  fi
  printf '%s|%s|%s|%s\n' "$proj" "$wd" "$files" "$meta"
done"###;

/// Live metadata for one compose config file on a host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfigFileMeta {
    pub path: String,
    pub mtime: Option<i64>,
    pub sha256: Option<String>,
}

/// One running Docker Compose stack discovered on a host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ComposeStack {
    pub project: String,
    pub working_dir: String,
    pub config_files: Vec<ConfigFileMeta>,
}

/// Parsed output of [`PROBE`] for one host.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ParsedHost {
    pub no_docker: bool,
    /// Backup transfer roots the host itself declares.
    pub src_dirs: Vec<String>,
    pub stacks: Vec<ComposeStack>,
    pub notes: Vec<String>,
}

/// Coverage outcome for one row in the `stenio backups` table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageStatus {
    Covered,
    Uncovered,
    Stale,
    Blind,
    NoProjects,
}

impl CoverageStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Covered => "yes",
            Self::Uncovered => "NO",
            Self::Stale => "STALE",
            Self::Blind => "BLIND",
            Self::NoProjects => "-",
        }
    }
}

/// One rendered row of `stenio backups`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StackRow {
    pub host: String,
    pub project: String,
    pub covered: String,
    pub status: CoverageStatus,
    pub working_dir: String,
    pub mirror_paths: Vec<String>,
    pub detail: String,
}

impl StackRow {
    fn new(
        host: &str,
        project: &str,
        status: CoverageStatus,
        working_dir: &str,
        mirror_paths: Vec<String>,
        detail: String,
    ) -> Self {
        Self {
            host: host.to_string(),
            project: project.to_string(),
            covered: status.label().to_string(),
            status,
            working_dir: working_dir.to_string(),
            mirror_paths,
            detail,
        }
    }
}

/// Fleet-wide backup coverage report.
#[derive(Debug, Default, Serialize)]
pub struct FleetReport {
    pub hosts_declared: usize,
    pub hosts_observed: usize,
    pub stacks_checked: usize,
    pub uncovered: usize,
    pub stale: usize,
    pub blind_spots: Vec<String>,
    pub rows: Vec<StackRow>,
    #[serde(skip_serializing)]
    pub violations: Vec<Violation>,
    pub notes: Vec<String>,
    pub mirror: Option<String>,
}

#[derive(Parser, Debug)]
#[command(
    name = "stenio backups",
    about = "Discover running compose projects on every declared host and compare full paths against the config mirror (exit 0 clean, 1 uncovered/stale, 2 blind spot/unreadable)"
)]
struct BackupsCli {
    #[arg(
        long,
        default_value = ".",
        help = "Root directory for manifest discovery (locations.toml / sources.toml)"
    )]
    path: PathBuf,
    #[arg(
        long,
        help = "Config backup mirror root (default: $STENIO_CONFIG_MIRROR, locations.toml, or host mirror)"
    )]
    mirror: Option<PathBuf>,
    #[arg(long, help = "Observation manifest (sources.toml)")]
    sources: Option<PathBuf>,
    #[arg(long, help = "Location registry (locations.toml)")]
    registry: Option<PathBuf>,
    #[arg(
        long = "host",
        help = "Inspect only these host(s) (repeatable; default: all declared hosts)"
    )]
    hosts: Vec<String>,
    #[arg(long, help = "Emit machine-readable JSON")]
    json: bool,
}

/// Cleans an absolute POSIX path (`//` and `.` collapsed). Returns `None` for empty, relative,
/// or `..`-traversing paths so a malformed label can never escape `<mirror>/<host>/`.
pub fn clean_abs_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('/') {
        return None;
    }
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return None;
    }
    Some(format!("/{}", parts.join("/")))
}

/// Full-path candidate locations of `abs_host_path` inside one machine's mirror directory
/// (`<mirror>/<host>`).
///
/// Matches ONLY full paths — never basenames and never another host:
/// 1. `<host_mirror>/<abs without leading />`
/// 2. `<host_mirror>/golden/<abs without leading />`
/// 3. For `/home/<user>/<dir>/.../<file>` (at least 4 path components), `<host_mirror>/<dir>/.../<file>`
/// 4. For a path under a declared transfer root `D`, `<host_mirror>/<basename D>/<path below D>`
pub fn mirror_candidates(
    host_mirror: &Path,
    abs_host_path: &str,
    src_dirs: &[String],
) -> Vec<PathBuf> {
    let Some(clean) = clean_abs_path(abs_host_path) else {
        return Vec::new();
    };
    let rel = clean.trim_start_matches('/');
    let mut out = vec![host_mirror.join(rel), host_mirror.join("golden").join(rel)];
    let parts: Vec<&str> = rel.split('/').collect();
    if parts.len() >= 4 && parts[0] == "home" && !parts[1].is_empty() {
        out.push(host_mirror.join(parts[2..].join("/")));
    }
    for root in src_dirs {
        let Some(below) = clean.strip_prefix(root.as_str()) else {
            continue;
        };
        let Some(name) = Path::new(root).file_name() else {
            continue;
        };
        if below.is_empty() {
            out.push(host_mirror.join(name));
        } else if let Some(rest) = below.strip_prefix('/') {
            out.push(host_mirror.join(name).join(rest));
        }
    }
    out
}

fn opt_label(raw: &str) -> Option<String> {
    let text = raw.trim();
    if text.is_empty() || text == "<no value>" {
        None
    } else {
        Some(text.to_string())
    }
}

fn resolve_file_path(raw: &str, working_dir: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('/') {
        clean_abs_path(trimmed)
    } else if !working_dir.is_empty() {
        clean_abs_path(&format!("{}/{trimmed}", working_dir.trim_end_matches('/')))
    } else {
        None
    }
}

fn parse_meta_map(raw: &str, working_dir: &str) -> BTreeMap<String, (Option<i64>, Option<String>)> {
    let mut out = BTreeMap::new();
    for entry in raw.split(';').filter(|s| !s.trim().is_empty()) {
        let Some((raw_path, rest)) = entry.split_once('=') else {
            continue;
        };
        let Some(clean_path) = resolve_file_path(raw_path, working_dir) else {
            continue;
        };
        let (raw_mt, raw_sha) = rest.split_once(':').unwrap_or((rest, ""));
        let mtime = raw_mt.trim().parse::<i64>().ok();
        let sha_clean = raw_sha.trim().to_ascii_lowercase();
        let sha256 = (sha_clean.len() == 64 && sha_clean.chars().all(|c| c.is_ascii_hexdigit()))
            .then_some(sha_clean);
        out.insert(clean_path, (mtime, sha256));
    }
    out
}

/// Parses the output of [`PROBE`] for one host. Malformed lines become notes, never silent skips.
pub fn parse_host_output(text: &str) -> ParsedHost {
    let mut parsed = ParsedHost::default();
    let mut merged: BTreeMap<(String, String), BTreeMap<String, ConfigFileMeta>> = BTreeMap::new();

    for (index, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "##no-docker" {
            parsed.no_docker = true;
            continue;
        }
        if let Some(raw) = trimmed.strip_prefix("##src|") {
            parsed.src_dirs.extend(clean_abs_path(raw));
            continue;
        }
        if trimmed.starts_with("##") {
            continue;
        }
        let fields: Vec<&str> = line.split('|').collect();
        if fields.len() < 3 {
            parsed.notes.push(format!(
                "line {} of the probe output has {} field(s), expected at least 3",
                index + 1,
                fields.len()
            ));
            continue;
        }
        let Some(project) = opt_label(fields[0]) else {
            continue;
        };
        let working_dir = opt_label(fields[1])
            .and_then(|w| clean_abs_path(&w))
            .unwrap_or_default();
        let meta_map = fields
            .get(3)
            .map(|m| parse_meta_map(m, &working_dir))
            .unwrap_or_default();

        let entry = merged.entry((project, working_dir.clone())).or_default();
        if let Some(files_raw) = opt_label(fields[2]) {
            for raw_file in files_raw.split(',') {
                if let Some(clean_file) = resolve_file_path(raw_file, &working_dir) {
                    let (mtime, sha256) =
                        meta_map.get(&clean_file).cloned().unwrap_or((None, None));
                    entry.entry(clean_file.clone()).or_insert(ConfigFileMeta {
                        path: clean_file,
                        mtime,
                        sha256,
                    });
                }
            }
        }
        for (path, (mtime, sha256)) in meta_map {
            entry.entry(path.clone()).or_insert(ConfigFileMeta {
                path,
                mtime,
                sha256,
            });
        }
    }

    for ((project, working_dir), files) in merged {
        parsed.stacks.push(ComposeStack {
            project,
            working_dir,
            config_files: files.into_values().collect(),
        });
    }
    parsed
}

enum FileVerdict {
    Covered(PathBuf),
    Missing(String),
    Stale {
        path: String,
        mirror_file: PathBuf,
        reason: String,
    },
}

fn file_mtime_secs(path: &Path) -> Option<i64> {
    std::fs::metadata(path)
        .ok()?
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs() as i64)
}

fn check_config_file(
    host_mirror: &Path,
    file: &ConfigFileMeta,
    src_dirs: &[String],
) -> FileVerdict {
    let found = mirror_candidates(host_mirror, &file.path, src_dirs)
        .into_iter()
        .find(|p| p.is_file());
    let Some(mirror_file) = found else {
        return FileVerdict::Missing(file.path.clone());
    };
    if let Some(live_sha) = &file.sha256 {
        let mirror_sha = crate::util::sha256_file_hex(&mirror_file);
        if mirror_sha.as_deref() != Some(live_sha.as_str()) {
            return FileVerdict::Stale {
                path: file.path.clone(),
                mirror_file,
                reason: "compose file differs from mirror copy".to_string(),
            };
        }
        return FileVerdict::Covered(mirror_file);
    }
    if let Some(live_mt) = file.mtime
        && let Some(mirror_mt) = file_mtime_secs(&mirror_file)
        && live_mt > mirror_mt
    {
        return FileVerdict::Stale {
            path: file.path.clone(),
            mirror_file,
            reason: format!("live file (mtime {live_mt}) is newer than mirror (mtime {mirror_mt})"),
        };
    }
    FileVerdict::Covered(mirror_file)
}

/// Evaluates one running compose stack on `host` against `<mirror>/<host>/`.
pub fn evaluate_stack(
    host: &str,
    stack: &ComposeStack,
    mirror_root: &Path,
    src_dirs: &[String],
) -> (StackRow, Option<Violation>) {
    let host_mirror = mirror_root.join(host);
    let display_wd = if stack.working_dir.is_empty() {
        "(unknown working_dir)".to_string()
    } else {
        stack.working_dir.clone()
    };

    if !host_mirror.is_dir() {
        let detail = format!(
            "uncovered: host mirror directory {} does not exist",
            host_mirror.display()
        );
        return uncovered_result(host, &stack.project, &display_wd, detail);
    }

    if stack.config_files.is_empty() {
        let matched = if stack.working_dir.is_empty() {
            None
        } else {
            COMPOSE_CANDIDATES.iter().find_map(|name| {
                let candidate_abs = format!("{}/{name}", stack.working_dir.trim_end_matches('/'));
                mirror_candidates(&host_mirror, &candidate_abs, src_dirs)
                    .into_iter()
                    .find(|p| p.is_file())
            })
        };
        if let Some(mirror_file) = matched {
            let rel = mirror_file
                .strip_prefix(mirror_root)
                .unwrap_or(&mirror_file)
                .display()
                .to_string();
            return (
                StackRow::new(
                    host,
                    &stack.project,
                    CoverageStatus::Covered,
                    &display_wd,
                    vec![rel.clone()],
                    format!("mirrored at {rel} (no live hash observed)"),
                ),
                None,
            );
        }
        let detail = format!(
            "uncovered: no compose file at full path for {} under {}",
            display_wd,
            host_mirror.display()
        );
        return uncovered_result(host, &stack.project, &display_wd, detail);
    }

    let mut covered_paths = Vec::new();
    let mut missing = Vec::new();
    let mut stale = Vec::new();
    for file in &stack.config_files {
        match check_config_file(&host_mirror, file, src_dirs) {
            FileVerdict::Covered(p) => {
                let rel = p
                    .strip_prefix(mirror_root)
                    .unwrap_or(&p)
                    .display()
                    .to_string();
                covered_paths.push(rel);
            }
            FileVerdict::Missing(path) => missing.push(path),
            FileVerdict::Stale {
                path,
                mirror_file,
                reason,
            } => {
                let rel = mirror_file
                    .strip_prefix(mirror_root)
                    .unwrap_or(&mirror_file)
                    .display()
                    .to_string();
                covered_paths.push(rel.clone());
                stale.push(format!("{path} vs {rel} ({reason})"));
            }
        }
    }

    if !missing.is_empty() {
        let detail = format!(
            "uncovered: {} missing from {} (full-path match)",
            missing.join(", "),
            host_mirror.display()
        );
        return uncovered_result(host, &stack.project, &display_wd, detail);
    }

    if !stale.is_empty() {
        let detail = format!("stale: {}", stale.join("; "));
        return stack_error(
            host,
            &stack.project,
            CoverageStatus::Stale,
            &display_wd,
            covered_paths,
            detail,
        );
    }

    let detail = format!("mirrored ({})", covered_paths.join(", "));
    (
        StackRow::new(
            host,
            &stack.project,
            CoverageStatus::Covered,
            &display_wd,
            covered_paths,
            detail,
        ),
        None,
    )
}

fn stack_error(
    host: &str,
    project: &str,
    status: CoverageStatus,
    working_dir: &str,
    mirror_paths: Vec<String>,
    detail: String,
) -> (StackRow, Option<Violation>) {
    let violation = Violation {
        rule_id: RULE_ID.to_string(),
        rule_name: EXPLAIN.name.to_string(),
        severity: Severity::Error,
        file_path: format!("docker://{host}/{project}"),
        line_number: 1,
        snippet: working_dir.to_string(),
        message: format!("{host}/{project} ({working_dir}): {detail}"),
        suggestion: Some(EXPLAIN.remediation.to_string()),
    };
    let row = StackRow::new(host, project, status, working_dir, mirror_paths, detail);
    (row, Some(violation))
}

fn uncovered_result(
    host: &str,
    project: &str,
    working_dir: &str,
    detail: String,
) -> (StackRow, Option<Violation>) {
    stack_error(
        host,
        project,
        CoverageStatus::Uncovered,
        working_dir,
        Vec::new(),
        detail,
    )
}

fn blind_violation(host: &str, reason: &str) -> Violation {
    Violation {
        rule_id: RULE_ID.to_string(),
        rule_name: EXPLAIN.name.to_string(),
        severity: Severity::Warning,
        file_path: format!("docker://{host}"),
        line_number: 1,
        snippet: host.to_string(),
        message: format!(
            "blind spot: {host}: uninspectable ({reason}) — backup coverage not observed"
        ),
        suggestion: Some(format!(
            "Restore SSH/Docker access to {host} and re-run `stenio backups`."
        )),
    }
}

/// Evaluates already-collected host probe outputs against `mirror_root`.
/// Pure over filesystem + probe results, so unit tests and `--self-test` drive it directly.
pub fn evaluate_fleet(
    observations: &[(String, Result<String, String>)],
    mirror_root: Option<&Path>,
) -> FleetReport {
    let mut report = FleetReport {
        hosts_declared: observations.len(),
        mirror: mirror_root.map(|p| p.display().to_string()),
        ..FleetReport::default()
    };

    let valid_mirror = mirror_root.filter(|p| p.is_dir());
    if valid_mirror.is_none() {
        let why = match mirror_root {
            Some(p) => format!("config mirror {} is missing or unreadable", p.display()),
            None => "no config mirror path could be discovered".to_string(),
        };
        report.blind_spots.push(format!("mirror: {why}"));
        report.notes.push(format!("blind spot: mirror: {why}"));
        report.violations.push(Violation {
            rule_id: RULE_ID.to_string(),
            rule_name: EXPLAIN.name.to_string(),
            severity: Severity::Warning,
            file_path: mirror_root
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "mirror".to_string()),
            line_number: 1,
            snippet: "config mirror".to_string(),
            message: format!("blind spot: {why} — backup coverage not observed"),
            suggestion: Some(
                "Mount the config mirror or pass `--mirror <DIR>` / `$STENIO_CONFIG_MIRROR`."
                    .to_string(),
            ),
        });
    }

    for (host, outcome) in observations {
        match outcome {
            Err(why) => {
                let spot = format!("{host}: {why}");
                report.blind_spots.push(spot.clone());
                report.notes.push(format!("blind spot: {spot}"));
                report.violations.push(blind_violation(host, why));
                report.rows.push(StackRow {
                    host: host.clone(),
                    project: "-".to_string(),
                    covered: CoverageStatus::Blind.label().to_string(),
                    status: CoverageStatus::Blind,
                    working_dir: "-".to_string(),
                    mirror_paths: Vec::new(),
                    detail: format!("uninspectable: {why}"),
                });
            }
            Ok(text) => {
                report.hosts_observed += 1;
                let parsed = parse_host_output(text);
                for note in parsed.notes {
                    report.notes.push(format!("{host}: {note}"));
                }
                if parsed.no_docker {
                    report.rows.push(StackRow {
                        host: host.clone(),
                        project: "(no-docker)".to_string(),
                        covered: CoverageStatus::NoProjects.label().to_string(),
                        status: CoverageStatus::NoProjects,
                        working_dir: "-".to_string(),
                        mirror_paths: Vec::new(),
                        detail: "docker daemon not installed".to_string(),
                    });
                    continue;
                }
                if parsed.stacks.is_empty() {
                    report.rows.push(StackRow {
                        host: host.clone(),
                        project: "(none)".to_string(),
                        covered: CoverageStatus::NoProjects.label().to_string(),
                        status: CoverageStatus::NoProjects,
                        working_dir: "-".to_string(),
                        mirror_paths: Vec::new(),
                        detail: "0 running compose projects".to_string(),
                    });
                    continue;
                }
                for stack in &parsed.stacks {
                    report.stacks_checked += 1;
                    let Some(mirror) = valid_mirror else {
                        report.rows.push(StackRow {
                            host: host.clone(),
                            project: stack.project.clone(),
                            covered: CoverageStatus::Blind.label().to_string(),
                            status: CoverageStatus::Blind,
                            working_dir: stack.working_dir.clone(),
                            mirror_paths: Vec::new(),
                            detail: "mirror unreadable".to_string(),
                        });
                        continue;
                    };
                    let (row, violation) = evaluate_stack(host, stack, mirror, &parsed.src_dirs);
                    match row.status {
                        CoverageStatus::Uncovered => report.uncovered += 1,
                        CoverageStatus::Stale => report.stale += 1,
                        _ => {}
                    }
                    report.rows.push(row);
                    if let Some(v) = violation {
                        report.violations.push(v);
                    }
                }
            }
        }
    }

    report.notes.push(format!(
        "{RULE_ID}: {} stack(s) on {}/{} host(s), {} uncovered, {} stale, {} blind spot(s)",
        report.stacks_checked,
        report.hosts_observed,
        report.hosts_declared,
        report.uncovered,
        report.stale,
        report.blind_spots.len(),
    ));
    report
}

/// Probes every declared host in parallel (preserving input order) and compares against `mirror`.
pub fn audit_fleet(hosts: &[String], mirror: Option<&Path>) -> FleetReport {
    let observations = super::fleet_probe(hosts, PROBE, PROBE_TIMEOUT_SECS);
    evaluate_fleet(&observations, mirror)
}

fn load_registry_scoped(
    explicit: Option<&Path>,
    root: &Path,
    allow_global_fallback: bool,
) -> Result<(Option<Registry>, Option<PathBuf>), String> {
    if let Some(p) = explicit {
        return Ok((registry::load(Some(p), root)?, Some(p.to_path_buf())));
    }
    if let Some(env_path) = std::env::var_os(registry::ENV).filter(|v| !v.is_empty()) {
        let p = PathBuf::from(env_path);
        return Ok((registry::load(Some(&p), root)?, Some(p)));
    }
    let local = root.join("governance").join(registry::FILE);
    if local.is_file() {
        return Ok((registry::load(Some(&local), root)?, Some(local)));
    }
    if !allow_global_fallback {
        return Ok((None, None));
    }
    let vault_loc = crate::opportunity::vault_root(None)
        .join("governance")
        .join(registry::FILE);
    if vault_loc.is_file() {
        return Ok((registry::load(Some(&vault_loc), root)?, Some(vault_loc)));
    }
    Ok((registry::load(None, root)?, None))
}

fn find_sources_file(
    explicit: Option<&Path>,
    root: &Path,
    allow_global_fallback: bool,
) -> Result<Option<PathBuf>, String> {
    if let Some(p) = explicit {
        if !p.is_file() {
            return Err(format!("sources manifest {} does not exist", p.display()));
        }
        return Ok(Some(p.to_path_buf()));
    }
    if let Some(env_path) = std::env::var_os(SOURCES_ENV).filter(|v| !v.is_empty()) {
        let p = PathBuf::from(env_path);
        if !p.is_file() {
            return Err(format!("{SOURCES_ENV} {} does not exist", p.display()));
        }
        return Ok(Some(p));
    }
    let direct = [
        root.join("sources.toml"),
        root.join("governance/stenio/sources.toml"),
    ];
    if let Some(found) = direct.into_iter().find(|p| p.is_file()) {
        return Ok(Some(found));
    }
    if !allow_global_fallback {
        return Ok(None);
    }
    let canon = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    if let Some(found) = canon
        .ancestors()
        .map(|a| a.join("governance/stenio/sources.toml"))
        .find(|p| p.is_file())
    {
        return Ok(Some(found));
    }
    let vault_sources = crate::opportunity::vault_root(None).join("governance/stenio/sources.toml");
    Ok(vault_sources.is_file().then_some(vault_sources))
}

fn hosts_from_sources(path: &Path) -> Result<Vec<String>, String> {
    let content = std::fs::read_to_string(path)
        .map_err(|e| format!("sources manifest {}: {e}", path.display()))?;
    let manifest: SourcesManifest = toml::from_str(&content)
        .map_err(|e| format!("sources manifest {}: {}", path.display(), e.message()))?;
    let docker_hosts: BTreeSet<String> = manifest
        .sources
        .iter()
        .filter(|s| s.enabled && s.parser == "docker_names")
        .map(|s| s.host.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect();
    if !docker_hosts.is_empty() {
        return Ok(docker_hosts.into_iter().collect());
    }
    let all_hosts: BTreeSet<String> = manifest
        .sources
        .iter()
        .filter(|s| s.enabled)
        .map(|s| s.host.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect();
    Ok(all_hosts.into_iter().collect())
}

/// Discovered inputs for one backup coverage run.
pub struct Discovery {
    pub hosts: Vec<String>,
    pub mirror: Option<PathBuf>,
}

/// Discovers declared hosts and config mirror root from manifests, env vars, and flags.
/// Contains zero hardcoded host names.
pub fn discover(
    root: &Path,
    explicit_hosts: &[String],
    explicit_mirror: Option<&Path>,
    sources_override: Option<&Path>,
    registry_override: Option<&Path>,
    allow_global_fallback: bool,
) -> Result<Discovery, String> {
    let (reg, reg_path) = load_registry_scoped(registry_override, root, allow_global_fallback)?;

    let hosts = if !explicit_hosts.is_empty() {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for h in explicit_hosts {
            let trimmed = h.trim();
            if trimmed.is_empty()
                || trimmed.starts_with('-')
                || !crate::verify_release::safe(trimmed, "")
            {
                return Err(format!("unsafe --host value '{h}'"));
            }
            if seen.insert(trimmed.to_ascii_lowercase()) {
                out.push(trimmed.to_string());
            }
        }
        out
    } else {
        let mut discovered = BTreeSet::new();
        if let Some(r) = &reg {
            for h in &r.hosts {
                let name = h.name.trim().to_ascii_lowercase();
                if !name.is_empty() {
                    discovered.insert(name);
                }
            }
        }
        if let Some(src_path) = find_sources_file(sources_override, root, allow_global_fallback)? {
            for h in hosts_from_sources(&src_path)? {
                discovered.insert(h);
            }
        }
        let mut out = Vec::new();
        for h in discovered {
            if h.starts_with('-') || !crate::verify_release::safe(&h, "") {
                return Err(format!("unsafe declared host name '{h}'"));
            }
            out.push(h);
        }
        out
    };

    let mirror = explicit_mirror
        .map(Path::to_path_buf)
        .or_else(|| {
            std::env::var_os(MIRROR_ENV)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
        .or_else(|| {
            reg.as_ref().and_then(|r| {
                r.config_mirror.as_ref().map(|m| {
                    if m.is_relative() {
                        reg_path
                            .as_deref()
                            .and_then(Path::parent)
                            .unwrap_or(root)
                            .join(m)
                    } else {
                        m.clone()
                    }
                })
            })
        })
        .or_else(|| {
            let local = root.join("configs-homelab");
            local.is_dir().then_some(local)
        })
        .or_else(|| Some(PathBuf::from(super::MIRROR)));

    Ok(Discovery { hosts, mirror })
}

/// Formats the `HOST / PROJECT / COVERED / WORKING_DIR / DETAIL` table for `stenio backups`.
pub fn format_table(report: &FleetReport) -> String {
    let mut host_w = "HOST".len();
    let mut proj_w = "PROJECT".len();
    let mut cov_w = "COVERED".len();
    let mut wd_w = "WORKING_DIR".len();

    for row in &report.rows {
        host_w = host_w.max(row.host.len());
        proj_w = proj_w.max(row.project.len());
        cov_w = cov_w.max(row.covered.len());
        wd_w = wd_w.max(row.working_dir.len());
    }

    let mut out = String::new();
    out.push_str(&format!(
        "{:<host_w$}  {:<proj_w$}  {:<cov_w$}  {:<wd_w$}  {}\n",
        "HOST", "PROJECT", "COVERED", "WORKING_DIR", "DETAIL"
    ));
    for row in &report.rows {
        out.push_str(&format!(
            "{:<host_w$}  {:<proj_w$}  {:<cov_w$}  {:<wd_w$}  {}\n",
            row.host, row.project, row.covered, row.working_dir, row.detail
        ));
    }
    if let Some(summary) = report.notes.last() {
        out.push_str(summary);
        out.push('\n');
    }
    out
}

/// Entry point for `stenio backups` (and `stenio hostops backup-src-coverage`).
pub fn run_cli(argv: &[String]) -> i32 {
    let cli: BackupsCli = match crate::util::parse_cli(argv) {
        Ok(cli) => cli,
        Err(code) => return code,
    };
    let discovery = match discover(
        &cli.path,
        &cli.hosts,
        cli.mirror.as_deref(),
        cli.sources.as_deref(),
        cli.registry.as_deref(),
        true,
    ) {
        Ok(d) => d,
        Err(why) => return super::unreadable(RULE_ID, why),
    };
    if discovery.hosts.is_empty() {
        return super::unreadable(
            RULE_ID,
            "no declared hosts found in locations.toml or sources.toml (pass --host, --registry or --sources)",
        );
    }
    let report = audit_fleet(&discovery.hosts, discovery.mirror.as_deref());
    if cli.json {
        match serde_json::to_string_pretty(&report) {
            Ok(rendered) => println!("{rendered}"),
            Err(why) => return super::unreadable(RULE_ID, why),
        }
    } else {
        print!("{}", format_table(&report));
    }
    if report.uncovered > 0 || report.stale > 0 {
        1
    } else if !report.blind_spots.is_empty() {
        2
    } else {
        0
    }
}

/// Synthetic self-tests and mutation proofs for `stenio --self-test`; no ssh leaves the process.
pub fn self_test_cases() -> Vec<(String, bool)> {
    let Ok(scratch) = crate::selftest_scratch::Scratch::under(&std::env::temp_dir()) else {
        return vec![super::case(
            "backup-src-coverage: scratch directory setup",
            false,
        )];
    };
    let root = scratch.path();
    let mirror = root.join("mirror");
    let live_compose = "services:\n  app:\n    image: nginx:1.27\n";
    let stale_compose = "services:\n  app:\n    image: nginx:1.25\n";

    // Write live file once to obtain its real SHA-256.
    let live_tmp = root.join("live-compose.yml");
    let setup_ok = std::fs::create_dir_all(mirror.join("alpha/srv/data/web"))
        .and_then(|()| std::fs::create_dir_all(mirror.join("alpha/data/homeapp")))
        .and_then(|()| std::fs::create_dir_all(mirror.join("alpha/app")))
        .and_then(|()| std::fs::create_dir_all(mirror.join("beta/srv/data/missing")))
        .and_then(|()| std::fs::create_dir_all(mirror.join("beta/data/missing")))
        .and_then(|()| std::fs::write(&live_tmp, live_compose))
        .and_then(|()| std::fs::write(mirror.join("alpha/srv/data/web/compose.yml"), live_compose))
        .and_then(|()| std::fs::write(mirror.join("alpha/data/homeapp/compose.yml"), live_compose))
        .and_then(|()| std::fs::write(mirror.join("alpha/app/compose.yml"), live_compose))
        .and_then(|()| {
            std::fs::write(
                mirror.join("beta/srv/data/missing/compose.yml"),
                live_compose,
            )
        })
        .and_then(|()| std::fs::write(mirror.join("beta/data/missing/README.md"), "# decoy\n"))
        .is_ok();
    let Some(live_sha) = crate::util::sha256_file_hex(&live_tmp) else {
        return vec![super::case("backup-src-coverage: live hash setup", false)];
    };

    // 1. Covered full path + home-relative full path are clean.
    let covered_out = format!(
        "web|/srv/data/web|/srv/data/web/compose.yml|/srv/data/web/compose.yml=1000:{live_sha}\n\
         homeapp|/home/alpha/data/homeapp|/home/alpha/data/homeapp/compose.yml|/home/alpha/data/homeapp/compose.yml=1000:{live_sha}\n"
    );
    let clean = evaluate_fleet(&[("alpha".to_string(), Ok(covered_out))], Some(&mirror));

    // 2. Uncovered stack on alpha despite basename decoy on alpha AND full-path copy on beta.
    let decoy_out = format!(
        "missing|/srv/data/missing|/srv/data/missing/compose.yml|/srv/data/missing/compose.yml=1000:{live_sha}\n\
         app|/srv/data/app|/srv/data/app/compose.yml|/srv/data/app/compose.yml=1000:{live_sha}\n"
    );
    let uncovered = evaluate_fleet(&[("alpha".to_string(), Ok(decoy_out))], Some(&mirror));

    // 3. Mutation proof for staleness: overwrite mirror copy with older bytes -> STALE ERROR.
    let mutated =
        std::fs::write(mirror.join("alpha/srv/data/web/compose.yml"), stale_compose).is_ok();
    let stale_out = format!(
        "web|/srv/data/web|/srv/data/web/compose.yml|/srv/data/web/compose.yml=1000:{live_sha}\n"
    );
    let stale = evaluate_fleet(&[("alpha".to_string(), Ok(stale_out))], Some(&mirror));

    // 4. Uninspectable host -> blind spot, never marked covered.
    let blind = evaluate_fleet(
        &[("gamma".to_string(), Err("SSH timeout".to_string()))],
        Some(&mirror),
    );

    // 5. Table format carries HOST / PROJECT / COVERED header and values.
    let table = format_table(&uncovered);

    vec![
        super::case(
            "backup-src-coverage: covered full path and home-relative path are clean",
            setup_ok
                && clean.violations.is_empty()
                && clean.stacks_checked == 2
                && clean.rows.iter().all(|r| r.covered == "yes"),
        ),
        super::case(
            "backup-src-coverage: basename decoy and other-host copy never cover a stack",
            uncovered.uncovered == 2
                && uncovered
                    .violations
                    .iter()
                    .all(|v| v.severity == Severity::Error && v.rule_id == RULE_ID)
                && uncovered.rows.iter().all(|r| r.covered == "NO"),
        ),
        super::case(
            "backup-src-coverage: stale mirror copy is an ERROR",
            mutated
                && stale.stale == 1
                && stale.violations.len() == 1
                && stale.violations[0].severity == Severity::Error
                && stale.rows[0].covered == "STALE",
        ),
        super::case(
            "backup-src-coverage: uninspectable host is a blind spot, never covered",
            blind.blind_spots.len() == 1
                && blind.rows.len() == 1
                && blind.rows[0].covered == "BLIND"
                && blind.violations.len() == 1
                && blind.violations[0].severity == Severity::Warning,
        ),
        super::case(
            "backup-src-coverage: table renders HOST, PROJECT, COVERED columns",
            table.starts_with("HOST")
                && table.contains("PROJECT")
                && table.contains("COVERED")
                && table.contains("NO"),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::selftest_scratch::Scratch;

    #[test]
    fn full_path_matching_rejects_traversal_and_relative_paths() {
        assert_eq!(
            clean_abs_path("/srv//data/./miracena/"),
            Some("/srv/data/miracena".to_string())
        );
        assert_eq!(clean_abs_path("relative/path"), None);
        assert_eq!(clean_abs_path("/srv/../etc/passwd"), None);
        assert_eq!(clean_abs_path("/"), None);
    }

    #[test]
    fn mirror_candidates_never_fall_back_to_basename_or_strip_srv() {
        let host_mirror = Path::new("/mirror/node-a");
        let srv = mirror_candidates(host_mirror, "/srv/data/app/compose.yml", &[]);
        assert_eq!(
            srv,
            vec![
                PathBuf::from("/mirror/node-a/srv/data/app/compose.yml"),
                PathBuf::from("/mirror/node-a/golden/srv/data/app/compose.yml"),
            ]
        );
        // Never strips `/srv/` to `data/app/compose.yml` and never matches bare `app/compose.yml`.
        assert!(!srv.contains(&PathBuf::from("/mirror/node-a/data/app/compose.yml")));
        assert!(!srv.contains(&PathBuf::from("/mirror/node-a/app/compose.yml")));

        // Home-rooted full paths preserve the directory hierarchy under `/home/<user>/`.
        let home = mirror_candidates(host_mirror, "/home/ops/data/pihole/compose.yml", &[]);
        assert!(home.contains(&PathBuf::from("/mirror/node-a/data/pihole/compose.yml")));
        assert!(!home.contains(&PathBuf::from("/mirror/node-a/pihole/compose.yml")));

        // A file directly in `/home/<user>/compose.yml` does not collapse to bare `compose.yml`.
        let bare_home = mirror_candidates(host_mirror, "/home/ops/compose.yml", &[]);
        assert!(!bare_home.contains(&PathBuf::from("/mirror/node-a/compose.yml")));
    }

    #[test]
    fn mutation_proof_uncovered_then_covered_at_full_path() -> std::io::Result<()> {
        let scratch = Scratch::under(&std::env::temp_dir())?;
        let mirror = scratch.path().join("mirror");
        let compose = "services:\n  db:\n    image: postgres:16\n";
        let live_file = scratch.path().join("live.yml");
        std::fs::write(&live_file, compose)?;
        let sha = crate::util::sha256_file_hex(&live_file).unwrap_or_default();

        // Plant decoys: other host exact path, same host stripped `/srv/`, same host basename.
        for decoy in [
            "node-b/srv/data/stack/compose.yml",
            "node-b/data/stack/README.md",
            "node-a/data/stack/compose.yml",
            "node-a/stack/compose.yml",
        ] {
            let p = mirror.join(decoy);
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&p, compose)?;
        }

        let probe = format!(
            "stack|/srv/data/stack|/srv/data/stack/compose.yml|/srv/data/stack/compose.yml=2000:{sha}\n"
        );
        let before = evaluate_fleet(&[("node-a".to_string(), Ok(probe.clone()))], Some(&mirror));
        assert_eq!(before.uncovered, 1);
        assert_eq!(before.violations.len(), 1);
        assert_eq!(before.violations[0].severity, Severity::Error);

        // Mutation: place the exact full path under node-a -> flips from UNCOVERED to COVERED.
        let real_mirror = mirror.join("node-a/srv/data/stack/compose.yml");
        if let Some(parent) = real_mirror.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&real_mirror, compose)?;

        let after = evaluate_fleet(&[("node-a".to_string(), Ok(probe))], Some(&mirror));
        assert_eq!(after.uncovered, 0);
        assert_eq!(after.stale, 0);
        assert!(after.violations.is_empty());
        assert_eq!(after.rows[0].covered, "yes");
        Ok(())
    }

    #[test]
    fn declared_transfer_root_maps_to_its_basename_in_the_mirror() -> std::io::Result<()> {
        let scratch = Scratch::under(&std::env::temp_dir())?;
        let mirror = scratch.path().join("mirror");
        let copy = mirror.join("node-a/data/stack/compose.yml");
        std::fs::create_dir_all(mirror.join("node-a/data/stack"))?;
        std::fs::write(&copy, "services: {}\n")?;
        let sha = crate::util::sha256_file_hex(&copy).unwrap_or_default();
        let row = format!(
            "stack|/srv/data/stack|/srv/data/stack/compose.yml|/srv/data/stack/compose.yml=1:{sha}\n"
        );
        let run =
            |probe: String| evaluate_fleet(&[("node-a".to_string(), Ok(probe))], Some(&mirror));

        assert_eq!(run(format!("##src|/srv/data\n{row}")).uncovered, 0);
        // No declared root, or a root that is only a string prefix: not covered.
        assert_eq!(run(row.clone()).uncovered, 1);
        assert_eq!(run(format!("##src|/srv/dat\n{row}")).uncovered, 1);
        Ok(())
    }

    #[test]
    fn mutation_proof_mtime_staleness_when_hash_absent() -> std::io::Result<()> {
        let scratch = Scratch::under(&std::env::temp_dir())?;
        let mirror = scratch.path().join("mirror");
        let file = mirror.join("node-a/srv/app/compose.yml");
        if let Some(parent) = file.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&file, "services: {}\n")?;
        let mirror_mt = file_mtime_secs(&file).unwrap_or(0);

        let fresh_probe =
            format!("app|/srv/app|/srv/app/compose.yml|/srv/app/compose.yml={mirror_mt}:\n");
        let fresh = evaluate_fleet(&[("node-a".to_string(), Ok(fresh_probe))], Some(&mirror));
        assert!(fresh.violations.is_empty());
        assert_eq!(fresh.rows[0].covered, "yes");

        let newer_mt = mirror_mt + 3600;
        let stale_probe =
            format!("app|/srv/app|/srv/app/compose.yml|/srv/app/compose.yml={newer_mt}:\n");
        let stale = evaluate_fleet(&[("node-a".to_string(), Ok(stale_probe))], Some(&mirror));
        assert_eq!(stale.stale, 1);
        assert_eq!(stale.violations.len(), 1);
        assert_eq!(stale.violations[0].severity, Severity::Error);
        assert_eq!(stale.rows[0].covered, "STALE");
        Ok(())
    }

    #[test]
    fn discovers_hosts_from_locations_and_sources_without_hardcoding() -> std::io::Result<()> {
        let scratch = Scratch::under(&std::env::temp_dir())?;
        let root = scratch.path();
        std::fs::create_dir_all(root.join("governance/stenio"))?;
        std::fs::write(
            root.join("governance/locations.toml"),
            "config_mirror = \"../mirror\"\n\n[[host]]\nname = \"alpha\"\n\n[[host]]\nname = \"beta\"\n",
        )?;
        std::fs::write(
            root.join("governance/stenio/sources.toml"),
            "[[source]]\nhost = \"beta\"\ntransport = \"ssh\"\nparser = \"docker_names\"\ncommand = \"docker ps\"\n\n[[source]]\nhost = \"gamma\"\ntransport = \"ssh\"\nparser = \"docker_names\"\ncommand = \"docker ps\"\n",
        )?;
        let found = discover(root, &[], None, None, None, false).map_err(std::io::Error::other)?;
        assert_eq!(found.hosts, vec!["alpha", "beta", "gamma"]);
        assert_eq!(found.mirror, Some(root.join("governance/../mirror")));
        Ok(())
    }

    #[test]
    fn missing_mirror_is_a_blind_spot_not_covered() {
        let probe = "web|/srv/web|/srv/web/compose.yml|/srv/web/compose.yml=100:\n".to_string();
        let report = evaluate_fleet(
            &[("node-a".to_string(), Ok(probe))],
            Some(Path::new("/nonexistent/backup/mirror/gb566")),
        );
        assert!(!report.blind_spots.is_empty());
        assert_eq!(report.rows[0].covered, "BLIND");
        assert!(report.rows.iter().all(|r| r.covered != "yes"));
    }

    #[test]
    fn no_docker_and_empty_host_are_observed_not_blind() -> std::io::Result<()> {
        let scratch = Scratch::under(&std::env::temp_dir())?;
        let mirror = scratch.path().join("mirror");
        std::fs::create_dir_all(&mirror)?;
        let report = evaluate_fleet(
            &[
                ("probe-node".to_string(), Ok("##no-docker\n".to_string())),
                ("idle-node".to_string(), Ok("##none\n".to_string())),
            ],
            Some(&mirror),
        );
        assert_eq!(report.hosts_observed, 2);
        assert!(report.blind_spots.is_empty());
        assert!(report.violations.is_empty());
        assert_eq!(report.rows[0].status, CoverageStatus::NoProjects);
        assert_eq!(report.rows[1].status, CoverageStatus::NoProjects);
        Ok(())
    }
}
