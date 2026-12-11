//! `stenio hostops`: operations, monitoring, systemd and host rules.
//!
//! Two kinds of check live here, one file per queue item:
//! - static lints over a tree (vault plus config mirror), run by `--scope homelab`, by
//!   `stenio --only <RULE_ID> --path <dir>` and by `stenio hostops lint --path <dir>`;
//! - read-only host probes, run by `stenio hostops <check> --host <name|local>`.
//!
//! Every probe sends fixed read-only commands; nothing here changes a host.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::engine::Violation;
use crate::explain::RuleExplanation;
use crate::rule::Severity;

pub mod agent_clutter; // GB-848
mod alert_independence; // GB-213
mod autopilot_last; // GB-175
pub mod backup_src_coverage; // GB-566
mod backup_verify; // GB-051
mod boots; // GB-155
mod build_age; // GB-238
mod collector_budget; // GB-202
pub mod container_health; // GB-847
mod dead_target; // GB-629
mod direct_scanout_cm; // GB-277
mod domains; // GB-259
mod false_alive; // GB-231
mod fundamental_probe; // GB-232
mod grant_consulted; // GB-626
pub mod harness_approvals; // GB-356
mod hermes_release_tag; // GB-707
mod kuma; // GB-014 GB-015
pub mod log_drift; // GB-550
mod lua_load_api; // GB-234
mod lua_shutdown; // GB-239
mod mtu_budget; // GB-254
mod onfailure; // GB-016
mod polkit_action_match; // GB-621
mod ports_vs_ss; // GB-013
mod proxy_env; // GB-200
mod router_identity; // GB-256
mod session_orphan; // GB-235
mod shrink_guard; // GB-236
mod socket_order; // GB-171
mod vdisplay; // GB-253

pub use build_age::{stale as stale_build, stale_build_violation}; // GB-238

/// One file of a linted tree.
pub struct SourceFile {
    pub path: String,
    pub content: String,
}

type Lint = fn(&[SourceFile]) -> Vec<Violation>;

/// Static lints: rule id and function.
const LINTS: &[(&str, Lint)] = &[
    (alert_independence::RULE_ID, alert_independence::lint), // GB-213
    (backup_verify::RULE_ID, backup_verify::lint),           // GB-051
    (direct_scanout_cm::RULE_ID, direct_scanout_cm::lint),   // GB-277
    (dead_target::RULE_ID, dead_target::lint),               // GB-629
    (fundamental_probe::RULE_ID, fundamental_probe::lint),   // GB-232
    (grant_consulted::RULE_ID, grant_consulted::lint),       // GB-626
    (lua_load_api::RULE_ID, lua_load_api::lint),             // GB-234
    (lua_shutdown::RULE_ID, lua_shutdown::lint),             // GB-239
    (polkit_action_match::RULE_ID, polkit_action_match::lint), // GB-621
    (proxy_env::RULE_ID, proxy_env::lint),                   // GB-200
    (router_identity::RULE_ID, router_identity::lint),       // GB-256
    (session_orphan::RULE_ID, session_orphan::lint),         // GB-235
    (shrink_guard::RULE_ID, shrink_guard::lint),             // GB-236
    (socket_order::RULE_ID, socket_order::lint),             // GB-171
];

pub static EXPLANATIONS: &[RuleExplanation] = &[
    agent_clutter::EXPLAIN,       // GB-848
    alert_independence::EXPLAIN,  // GB-213
    autopilot_last::EXPLAIN,      // GB-175
    backup_src_coverage::EXPLAIN, // GB-566
    backup_verify::EXPLAIN,       // GB-051
    boots::EXPLAIN,               // GB-155
    build_age::EXPLAIN,           // GB-238
    collector_budget::EXPLAIN,    // GB-202
    container_health::EXPLAIN,    // GB-847
    dead_target::EXPLAIN,         // GB-629
    direct_scanout_cm::EXPLAIN,   // GB-277
    domains::EXPLAIN,             // GB-259
    false_alive::EXPLAIN,         // GB-231
    fundamental_probe::EXPLAIN,   // GB-232
    grant_consulted::EXPLAIN,     // GB-626
    harness_approvals::EXPLAIN,   // GB-356
    hermes_release_tag::EXPLAIN,  // GB-707
    kuma::EXPLAIN_LOOPBACK,       // GB-014
    kuma::EXPLAIN_NOTIFY,         // GB-015
    log_drift::EXPLAIN,           // GB-550
    lua_load_api::EXPLAIN,        // GB-234
    lua_shutdown::EXPLAIN,        // GB-239
    mtu_budget::EXPLAIN,          // GB-254
    onfailure::EXPLAIN,           // GB-016
    polkit_action_match::EXPLAIN, // GB-621
    ports_vs_ss::EXPLAIN,         // GB-013
    proxy_env::EXPLAIN,           // GB-200
    router_identity::EXPLAIN,     // GB-256
    session_orphan::EXPLAIN,      // GB-235
    shrink_guard::EXPLAIN,        // GB-236
    socket_order::EXPLAIN,        // GB-171
    vdisplay::EXPLAIN,            // GB-253
];

const USAGE: &str = "usage: stenio hostops <check> [options]\n  lint --path DIR [--only RULE_ID]";

pub fn run_cli(argv: &[String]) -> i32 {
    let Some(name) = argv.first() else {
        eprintln!("{USAGE}");
        return 2;
    };
    let rest = &argv[1..];
    match name.as_str() {
        "--help" | "-h" => {
            println!("{USAGE}");
            0
        }
        "lint" => lint_cli(rest),
        "agent-clutter" => agent_clutter::run_cli(rest), // GB-848
        "autopilot-last" => autopilot_last::run_cli(rest), // GB-175
        "backup-src-coverage" => {
            let mut argv = vec!["stenio hostops backup-src-coverage".to_string()];
            argv.extend_from_slice(rest);
            backup_src_coverage::run_cli(&argv)
        } // GB-566
        "boots" => boots::run_cli(rest),                 // GB-155
        "build-age" => build_age::run_cli(rest),         // GB-238
        "collector-budget" => collector_budget::run_cli(rest), // GB-202
        "container-health" => container_health::run_cli(rest), // GB-847
        "domains" => domains::run_cli(rest),             // GB-259
        "false-alive" => false_alive::run_cli(rest),     // GB-231
        "harness-approvals" => harness_approvals::run_cli(rest), // GB-356
        "hermes-release-tag" => hermes_release_tag::run_cli(rest), // GB-707
        "kuma" => kuma::run_cli(rest),                   // GB-014 GB-015
        "log-drift" => log_drift::run_cli(rest),         // GB-550
        "mtu" => mtu_budget::run_cli(rest),              // GB-254
        "onfailure" => onfailure::run_cli(rest),         // GB-016
        "ports" => ports_vs_ss::run_cli(rest),           // GB-013
        "vdisplay" => vdisplay::run_cli(rest),           // GB-253
        _ => {
            eprintln!("unknown check '{name}'\n{USAGE}");
            2
        }
    }
}

pub fn self_test_cases() -> Vec<(String, bool)> {
    let mut all = Vec::new();
    all.extend(agent_clutter::self_test_cases()); // GB-848
    all.extend(alert_independence::self_test_cases()); // GB-213
    all.extend(autopilot_last::self_test_cases()); // GB-175
    all.extend(backup_src_coverage::self_test_cases()); // GB-566
    all.extend(backup_verify::self_test_cases()); // GB-051
    all.extend(boots::self_test_cases()); // GB-155
    all.extend(build_age::self_test_cases()); // GB-238
    all.extend(collector_budget::self_test_cases()); // GB-202
    all.extend(container_health::self_test_cases()); // GB-847
    all.extend(dead_target::self_test_cases()); // GB-629
    all.extend(direct_scanout_cm::self_test_cases()); // GB-277
    all.extend(domains::self_test_cases()); // GB-259
    all.extend(false_alive::self_test_cases()); // GB-231
    all.extend(fundamental_probe::self_test_cases()); // GB-232
    all.extend(grant_consulted::self_test_cases()); // GB-626
    all.extend(harness_approvals::self_test_cases()); // GB-356
    all.extend(hermes_release_tag::self_test_cases()); // GB-707
    all.extend(kuma::self_test_cases()); // GB-014 GB-015
    all.extend(log_drift::self_test_cases()); // GB-550
    all.extend(lua_load_api::self_test_cases()); // GB-234
    all.extend(lua_shutdown::self_test_cases()); // GB-239
    all.extend(mtu_budget::self_test_cases()); // GB-254
    all.extend(onfailure::self_test_cases()); // GB-016
    all.extend(polkit_action_match::self_test_cases()); // GB-621
    all.extend(ports_vs_ss::self_test_cases()); // GB-013
    all.extend(proxy_env::self_test_cases()); // GB-200
    all.extend(router_identity::self_test_cases()); // GB-256
    all.extend(session_orphan::self_test_cases()); // GB-235
    all.extend(shrink_guard::self_test_cases()); // GB-236
    all.extend(socket_order::self_test_cases()); // GB-171
    all.push(case(
        "hostops: aggregate scope blocks on promoted lints only",
        aggregate_grading_holds(),
    ));
    all.extend(vdisplay::self_test_cases()); // GB-253
    all
}

/// True when `rule` is one of the static lints of this module.
pub fn is_lint_rule(rule: &str) -> bool {
    LINTS.iter().any(|(id, _)| id.eq_ignore_ascii_case(rule))
        || rule.eq_ignore_ascii_case(harness_approvals::RULE_ID)
}

fn violation(
    rule_id: &str,
    severity: Severity,
    file: &str,
    line: usize,
    snippet: &str,
    message: String,
    suggestion: &str,
) -> Violation {
    Violation {
        rule_id: rule_id.to_string(),
        rule_name: rule_id.to_string(),
        severity,
        file_path: file.to_string(),
        line_number: line.max(1),
        snippet: snippet.trim().chars().take(160).collect(),
        message,
        suggestion: Some(suggestion.to_string()),
    }
}

/// Runs `judge` over every call of every `.lua` source and collects the ERRORs it returns as
/// `(message, suggestion)`. The two Lua rules differ only in the predicate, never in the scan.
fn lua_lint(
    rule_id: &str,
    files: &[SourceFile],
    mut judge: impl FnMut(&lua_load_api::LuaCall) -> Option<(String, &'static str)>,
) -> Vec<Violation> {
    let mut out = Vec::new();
    for f in files.iter().filter(|f| f.path.ends_with(".lua")) {
        for call in lua_load_api::lua_calls(&f.content) {
            if let Some((message, suggestion)) = judge(&call) {
                lua_finding(&mut out, rule_id, f, &call, message, suggestion);
            }
        }
    }
    out
}

/// One ERROR of a Lua lint, anchored at the call: the rule, the file, the line and the snippet.
fn lua_finding(
    out: &mut Vec<Violation>,
    rule_id: &str,
    file: &SourceFile,
    call: &lua_load_api::LuaCall,
    message: String,
    suggestion: &str,
) {
    out.push(violation(
        rule_id,
        Severity::Error,
        &file.path,
        call.line,
        &call.text,
        message,
        suggestion,
    ));
}

const SKIP_DIRS: &[&str] = &[
    ".git",
    ".stversions",
    ".smart-env",
    ".agents-work",
    "cold-storage",
    "node_modules",
    "target",
];
const LINT_EXTENSIONS: &[&str] = &[
    "service", "socket", "timer", "conf", "lua", "sh", "md", "yml", "yaml", "desktop", "rs",
    "rules", "policy", "",
];

/// Walks `root` skipping VCS/build/backup directories while keeping hidden config files visible.
pub(super) fn walk_tree(root: &Path) -> ignore::Walk {
    ignore::WalkBuilder::new(root)
        .hidden(false)
        .standard_filters(false)
        .filter_entry(|e| {
            !(e.file_type().is_some_and(|t| t.is_dir())
                && e.file_name()
                    .to_str()
                    .is_some_and(|n| SKIP_DIRS.contains(&n)))
        })
        .build()
}

/// Reads the lintable files under `root` (backups and rollback copies are skipped).
pub fn collect(root: &Path) -> Vec<SourceFile> {
    let mut out = Vec::new();
    for entry in walk_tree(root).flatten() {
        if !entry.file_type().is_some_and(|t| t.is_file()) {
            continue;
        }
        let path = entry.path();
        let name = entry.file_name().to_string_lossy();
        let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
        if name.contains(".bak") || name.contains(".prev") || !LINT_EXTENSIONS.contains(&ext) {
            continue;
        }
        if entry.metadata().map_or(true, |m| m.len() > 512 * 1024) {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(path) else {
            continue;
        };
        if ext.is_empty() && !content.starts_with("#!") {
            continue;
        }
        out.push(SourceFile {
            path: path.to_string_lossy().into_owned(),
            content,
        });
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

/// Runs the static lints (all of them, or the `only` one) over `files`.
pub fn lint_files(files: &[SourceFile], only: Option<&str>) -> Vec<Violation> {
    LINTS
        .iter()
        .filter(|(id, _)| only.is_none_or(|o| o.eq_ignore_ascii_case(id)))
        .flat_map(|(_, f)| f(files))
        .collect()
}

const MIRROR: &str = "/mnt/BACKUP/configs-homelab";

/// Mirror subtrees that hold units, scripts, session and monitoring configs. Walking the whole
/// mirror reads service data and took 70 s.
const MIRROR_SUBDIRS: &[&str] = &[
    "bin",
    "golden/etc/systemd",
    "hypr",
    "data/monitoring",
    "homelab/mnemocine-ops/provisioning",
];

fn mirror_dirs(mirror: &Path) -> Vec<PathBuf> {
    let Ok(hosts) = std::fs::read_dir(mirror) else {
        return Vec::new();
    };
    hosts
        .flatten()
        .flat_map(|h| MIRROR_SUBDIRS.iter().map(move |s| h.path().join(s)))
        .filter(|d| d.is_dir())
        .collect()
}

/// Lints whose real trees are clean: they keep their declared severity in the aggregate scope.
const BLOCKING: &[&str] = &[backup_verify::RULE_ID, socket_order::RULE_ID];

/// Host directories of the configs mirror.
const FLEET: &[&str] = &["psicopompo", "kavure", "kuaray", "ybytu", "ybyra", "kururu"];

/// A mirrored repository checkout (`<host>/homelab/<repo>/…`, in the mirror or in a clone of it)
/// lags the repository, whose own scan is the authority; deployed units and scripts do not.
fn is_mirrored_checkout(path: &str) -> bool {
    let parts: Vec<&str> = path.split('/').collect();
    parts
        .windows(2)
        .any(|w| FLEET.contains(&w[0]) && w[1] == "homelab")
}

/// In the aggregate homelab scope only [`BLOCKING`] lints keep their severity (the live tree
/// still carries known open items of the others).
fn grade_aggregate(found: &mut [Violation]) {
    for v in found {
        if !BLOCKING.contains(&v.rule_id.as_str()) || is_mirrored_checkout(&v.file_path) {
            v.severity = Severity::Warning;
        }
    }
}

/// Mutation proof of [`grade_aggregate`].
fn aggregate_grading_holds() -> bool {
    let mk =
        |rule: &str, path: &str| violation(rule, Severity::Error, path, 1, "x", String::new(), "x");
    let mut v = vec![
        mk(socket_order::RULE_ID, "u/x.socket"),
        mk(
            backup_verify::RULE_ID,
            &format!("{MIRROR}/kuaray/bin/x-backup"),
        ),
        mk(
            backup_verify::RULE_ID,
            "clone/psicopompo/homelab/repo/x-backup",
        ),
        mk(alert_independence::RULE_ID, "m/alertmanager.yml"),
    ];
    grade_aggregate(&mut v);
    v.iter().map(|v| v.severity).eq([
        Severity::Error,
        Severity::Error,
        Severity::Warning,
        Severity::Warning,
    ])
}

/// Entry point of the main scan; an explicit `--only <RULE_ID>` keeps the severity the rule
/// declares.
pub fn audit(root: &Path, only: Option<&str>) -> (Vec<String>, Vec<Violation>) {
    let mut files = collect(root);
    if root.join("mnemocine").is_dir() {
        for dir in mirror_dirs(Path::new(MIRROR)) {
            files.extend(collect(&dir));
        }
    }
    let mut found = lint_files(&files, only);
    if only.is_none_or(|o| o.eq_ignore_ascii_case(harness_approvals::RULE_ID)) {
        found.extend(harness_approvals::audit_tree(root));
    }
    if only.is_none() {
        grade_aggregate(&mut found);
    }
    let message = format!(
        "hostops: {} static lint(s) over {} file(s), {} finding(s)",
        LINTS.len(),
        files.len(),
        found.len()
    );
    (vec![message], found)
}

fn lint_cli(args: &[String]) -> i32 {
    let root = PathBuf::from(opt(args, "--path").unwrap_or_else(|| ".".to_string()));
    let only = opt(args, "--only");
    if let Some(o) = &only
        && !is_lint_rule(o)
    {
        eprintln!("unknown static rule '{o}'");
        return 2;
    }
    let files = collect(&root);
    let check_harness = only
        .as_deref()
        .is_none_or(|o| o.eq_ignore_ascii_case(harness_approvals::RULE_ID));
    let mut found = lint_files(&files, only.as_deref());
    if check_harness {
        found.extend(harness_approvals::audit_tree(&root));
    }
    if files.is_empty() && found.is_empty() && !check_harness {
        eprintln!("nothing to lint under {}", root.display());
        return 2;
    }
    for v in &found {
        println!(
            "{} {} {}:{} {}",
            if v.severity == Severity::Error {
                "FAIL"
            } else {
                "WARN"
            },
            v.rule_id,
            v.file_path,
            v.line_number,
            v.message
        );
    }
    println!("{} file(s) linted, {} finding(s)", files.len(), found.len());
    i32::from(!found.is_empty())
}

/// Value of `--name value` or `--name=value`.
fn opt(args: &[String], name: &str) -> Option<String> {
    opts(args, name).into_iter().next()
}

/// All values of a repeatable `--name` option.
fn opts(args: &[String], name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == name {
            out.extend(it.next().cloned());
        } else if let Some(v) = a.strip_prefix(name).and_then(|r| r.strip_prefix('=')) {
            out.push(v.to_string());
        }
    }
    out
}

/// A host name safe to pass to ssh (`local` runs on this machine).
fn host_arg(args: &[String]) -> Option<String> {
    opt(args, "--host").filter(|h| !h.starts_with('-') && crate::verify_release::safe(h, ""))
}

/// Runs a fixed read-only shell command on `host` (`local` or an ssh name).
fn host_run(host: &str, command: &str) -> Result<String, String> {
    host_run_secs(host, command, 20)
}

/// Same probe with an explicit ssh budget: a fleet sweep that fans out over five hosts cannot
/// inherit the single-host 20 s default (a stalled edge VM would hide the others).
fn host_run_secs(host: &str, command: &str, timeout_secs: u64) -> Result<String, String> {
    let this = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    if host == "local" || host.eq_ignore_ascii_case(this.trim()) {
        let mut c = Command::new("sh");
        c.args(["-c", command]);
        let budget = timeout_secs + 60;
        let out =
            crate::verify_release::spawn_with_timeout(c, std::time::Duration::from_secs(budget))?;
        return if out.code == 0 {
            Ok(out.stdout)
        } else {
            Err(format!("command exited {}", out.code))
        };
    }
    match crate::remote::run_ssh(host, command, timeout_secs) {
        crate::remote::RemoteOutcome::Success(s) => Ok(s),
        other => Err(format!("{other:?}")),
    }
}

/// Probes every host in parallel (one thread per host, preserving input order) so one stalled VM
/// does not hide the others. A panicked worker becomes an `Err`, never a silent gap.
fn fleet_probe<S: AsRef<str>>(
    hosts: &[S],
    command: &str,
    timeout_secs: u64,
) -> Vec<(String, Result<String, String>)> {
    std::thread::scope(|scope| {
        let handles: Vec<_> = hosts
            .iter()
            .map(|host| {
                let name = host.as_ref().to_string();
                let worker = name.clone();
                let handle = scope.spawn(move || host_run_secs(&worker, command, timeout_secs));
                (name, handle)
            })
            .collect();
        handles
            .into_iter()
            .map(|(name, handle)| match handle.join() {
                Ok(out) => (name, out),
                Err(_) => (name, Err("probe panicked".to_string())),
            })
            .collect()
    })
}

/// Aggregated outcome of a parallel read-only fleet probe across a list of hosts.
#[derive(Debug, Default)]
pub struct FleetSummary {
    pub checked: usize,
    pub hosts_read: usize,
    pub violations: Vec<Violation>,
    pub notes: Vec<String>,
    pub unobserved: Vec<String>,
}

/// Probes every host in parallel, feeds each reachable host's output to `judge`, records
/// unreachable hosts as `not observed`, and appends the fleet summary line.
pub(super) fn run_fleet_audit<S: AsRef<str>>(
    rule_id: &str,
    issue_noun: &str,
    hosts: &[S],
    command: &str,
    timeout_secs: u64,
    mut judge: impl FnMut(&str, &str) -> (usize, Vec<Violation>, Vec<String>),
) -> FleetSummary {
    let mut summary = FleetSummary {
        checked: 0,
        hosts_read: 0,
        violations: Vec::new(),
        notes: Vec::new(),
        unobserved: Vec::new(),
    };
    for (host, outcome) in fleet_probe(hosts, command, timeout_secs) {
        match outcome {
            Ok(text) => {
                summary.hosts_read += 1;
                let (checked, violations, notes) = judge(&host, &text);
                summary.checked += checked;
                summary.violations.extend(violations);
                summary.notes.extend(notes);
            }
            Err(why) => {
                summary.notes.push(format!("{host}: not observed ({why})"));
                summary.unobserved.push(host);
            }
        }
    }
    summary.notes.push(format!(
        "{rule_id}: {} container(s) checked on {}/{} host(s), {} {issue_noun}, {} host(s) not observed",
        summary.checked,
        summary.hosts_read,
        hosts.len(),
        summary.violations.len(),
        summary.unobserved.len()
    ));
    summary
}

/// Prints the verdict of a probe: exit 0 without findings, 1 with findings.
fn verdict(rule: &str, subject: &str, checked: usize, findings: &[String]) -> i32 {
    for f in findings {
        println!("FAIL {rule} {f}");
    }
    if findings.is_empty() {
        println!("PASS {rule} {subject}: {checked} item(s) checked");
    } else {
        println!(
            "{} finding(s), {checked} item(s) checked on {subject}",
            findings.len()
        );
    }
    i32::from(!findings.is_empty())
}

/// Exit code for a fleet probe: 2 when no host was reachable, 1 on findings, 0 when clean.
fn fleet_exit(rule: &str, hosts_read: usize, has_findings: bool) -> i32 {
    if hosts_read == 0 {
        eprintln!("UNOBSERVED {rule}: no host could be read");
        return 2;
    }
    i32::from(has_findings)
}

fn unreadable(rule: &str, why: impl std::fmt::Display) -> i32 {
    eprintln!("UNREADABLE {rule}: {why}");
    2
}

/// `key=value` entries of a systemd unit as (section, key, value, line).
fn unit_entries(content: &str) -> Vec<(String, String, String, usize)> {
    let mut section = String::new();
    let mut out = Vec::new();
    for (i, raw) in content.lines().enumerate() {
        let l = raw.trim();
        if l.starts_with('#') || l.starts_with(';') {
            continue;
        }
        if let Some(s) = l.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = s.to_string();
        } else if let Some((k, v)) = l.split_once('=') {
            out.push((
                section.clone(),
                k.trim().to_string(),
                v.trim().to_string(),
                i + 1,
            ));
        }
    }
    out
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// One-file tree for the synthetic cases.
fn fixture(files: &[(&str, &str)]) -> Vec<SourceFile> {
    files
        .iter()
        .map(|(p, c)| SourceFile {
            path: (*p).to_string(),
            content: (*c).to_string(),
        })
        .collect()
}

fn case(name: &str, ok: bool) -> (String, bool) {
    (name.to_string(), ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_cases_pass() {
        crate::testkit::assert_cases(self_test_cases());
    }

    /// Goes through the public lookup, so an unregistered table fails too.
    #[test]
    fn every_rule_is_explained() {
        let ids = LINTS
            .iter()
            .map(|l| l.0)
            .chain(EXPLANATIONS.iter().map(|e| e.id));
        for id in ids {
            assert!(
                crate::explain::get_explanation(id).is_some(),
                "no --explain entry for {id}"
            );
        }
    }
}
