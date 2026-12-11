//! StenioSentinel — the engine as a library, so a rebuild of an unchanged tree is cacheable.
//!
//! `src/main.rs` is a three line binary that calls [`run`]. Everything else — every rule, every
//! auditor, the dispatch inside [`run`] — lives here, in the file that used to be `main.rs`. The
//! move is wiring, not refactoring: no function changed module and no behaviour changed.
//!
//! Why it matters: `sccache` never caches a `crate-type (bin)` compilation (`sccache --show-stats`
//! reports those calls as non-cacheable), so a binary-only engine recompiled every line on every
//! worktree. A `lib` target is cacheable, and the binary above it is what stays uncached — three
//! lines instead of 113k.

use anyhow::Result;
use clap::Parser;
use colored::*;
use std::fs;
use std::path::{Path, PathBuf};

mod acl;
mod backlog;
mod baseline;
mod build_paths;
mod catalogue;
mod ci;
mod clean;
mod cli_help;
mod comments;
mod compare_engines;
mod compose_refs;
mod config;
mod config_schema;
mod context;
mod cv;
mod dependabot;
mod deploy;
mod doc;
mod docker;
mod docrules;
mod dry;
mod dry_ast;
mod engine;
mod entrypoints;
mod explain;
mod frappe;
mod frappe_cabal;
mod frappe_drift;
mod frappe_perm;
mod frappe_whitelist;
mod frontend;
mod gaming;
mod gate;
mod gateparity;
mod gitfiles;
mod gov;
mod gpu;
mod graph;
mod guardian;
mod health;
mod hidden;
mod homelab;
mod hook_fixtures;
mod hostops;
mod hub;
mod i18n;
mod infra;
mod isolate;
mod learner;
mod lockparity;
mod mcp;
mod mcp_http_policy;
mod mcp_server;
mod mesh;
mod migrations;
mod opportunity;
mod parity;
mod pipeline;
mod ports;
mod pre_release;
mod reconcile;
mod registry;
mod release_bump;
pub mod release_engine;
mod release_file_gate;
mod release_order;
pub mod remote;
mod rollout;
mod rowreceipt;
mod rule;
#[cfg(test)]
mod rule_fixtures;
mod rules_file;
mod secrets_guard;
mod secrets_suite;
mod selectors;
mod selftest_scratch;
mod semantic;
mod sentinel;
mod shell;
mod skip_note;
mod staged;
mod sweep;
#[cfg(test)]
mod testkit;
mod testscope;
mod tools;
mod typegen;
mod util;
mod vault;
mod verify_host;
mod verify_release;
mod version_text;
mod watch;

use guardian::audit_stenio_integrity;

use baseline::Whitelist;
use dry::{print_dry_report, scan_dry_directory};
use engine::{Engine, Violation};
use rule::{Rule, Severity};

#[derive(Parser, Debug)]
#[command(
    name = "stenio",
    author = "Sumænimá Platform",
    version = env!("CARGO_PKG_VERSION"),
    about = "StenioSentinel — Universal Governance & Homelab Engine in Rust",
    after_help = "Subcommands:\n  opportunity add   Log a missing rule as a formatted GB backlog row (backlog-method.md section 9)\n                    e.g. stenio opportunity add --title <RULE> --evidence <...> --desired <...>\n                         --acceptance <...> --origin <agent, harness> [--dry-run]\n  hub               Shared work ledger: claims, hand-backs, owner questions, quota (stenio hub guide)\n  run               Start a harness in an unprivileged sandbox (stenio run --help; stenio run probe)\n  sentinel          Read-only discovery of hosts and checkouts, hardcoded topology; exit 3 lists what was not observed\n  sweep             Red runs, red PR checks, alerts without a PR and conflicting lockfile PRs across the gh account and every org (needs gh)\n  compare-engines   Old vs new engine over the owners' repos with each repo's CI scope; lists new ERROR lines (needs gh)\n  backlog          Alias of --backlog (stenio backlog --next-id GB)\n  backlog close     Move rows to the archive and drop their ids from every pending: list\n  backlog close-wave  Close many rows under one queue lock, one ledger event per row (backlog-method.md 6)\n  backlog close-from-pr  Close the rows a merged pull request cites, only with a valid receipt\n  backlog ghost     Prove the object of every open row still exists; propose the obsolete ones\n                    (--duplicates instead lists the open rows that cite the same artefact)\n  backlog note      Append a dated note to an open row without changing State\n  backlog repair-text  Rewrite only the Item cell of one row, open or archived (GB-684)\n  backlog reopen    Move a disproved close back to backlog.md; the archive keeps Closed and Reopened\n  backlog set-state Rewrite only the State cell of an open row (open, in-progress, blocked)\n  backups           Discover running compose stacks on declared hosts and print host/project/covered vs config mirror\n  release-bump      Move Cargo.toml, Cargo.lock and the action default to one version; refuse a stale pin, commit, open the PR\n  preflight         Alias of --pre-release --static-only"
)]
struct Args {
    #[arg(
        short = 's',
        long,
        help = selectors::scope_help()
    )]
    scope: Option<String>,

    #[arg(
        short,
        long,
        help = "Filter rules by tag (e.g. sec, arch, frontend, infra, gov, gpu, doc, db, custom)"
    )]
    tag: Option<String>,

    #[arg(short, long, help = "Fast mode: scan only Git-modified files")]
    fast: bool,

    #[arg(
        long,
        help = "steniocheck.toml to use instead of <path>/steniocheck.toml (scope frappe)"
    )]
    config: Option<PathBuf>,

    #[arg(
        long,
        help = "With --backlog: print the next free id of a queue (HB, SB, MB, GB), archive included"
    )]
    next_id: Option<String>,

    #[arg(long, help = "Root path for scanning", default_value = ".")]
    path: PathBuf,

    #[arg(long, help = "Emit output in JSON format")]
    json: bool,

    #[arg(long, help = "Format errors as GitHub Actions annotations")]
    github_format: bool,

    #[arg(
        long,
        help = "Accepted for 4.x callers: an ERROR finding fails the run with or without it"
    )]
    strict: bool,

    #[arg(
        long,
        conflicts_with_all = ["strict", "gate", "pre_commit"],
        help = "Report ERROR findings without failing the run (exit 0); a failed --fix still fails"
    )]
    advisory: bool,

    #[arg(
        long,
        help = "Dynamically learn new rule and persist in steniocheck.toml (JSON)"
    )]
    learn: Option<String>,

    #[arg(long, help = "List all active rules and automata")]
    list: bool,

    #[arg(long, help = "Execute only a specific rule (e.g. --only FRONT-HEX)")]
    only: Option<String>,

    #[arg(long, help = "Run synthetic self-test suite of engine rules")]
    self_test: bool,

    #[arg(
        long,
        help = "Print the private scratch directory the self-test uses (removed when it ends)"
    )]
    verbose: bool,

    #[arg(
        long,
        help = "Also scan the git history (git log -p --all) of --path for credential shapes (default off; slow on large repositories)"
    )]
    history: bool,

    #[arg(
        long,
        help = "Run full health diagnostics on infrastructure, disk, RAM, GPU and services"
    )]
    health: bool,

    #[arg(
        long,
        help = "Run Gaming Health diagnostics (session-aware: VRAM dmemcg, Hyprland scanout, game stack, kernel, shader cache)"
    )]
    gaming: bool,

    #[arg(
        long,
        help = "Audit Tailscale mesh connectivity across Homelab nodes via Tokio"
    )]
    mesh: bool,

    #[arg(
        long,
        help = "Audit local and remote attack surface and open ports against canonical catalog"
    )]
    ports: bool,

    #[arg(
        long,
        help = "Reconcile observed reality (containers, systemd units, sockets) against the declared documents: REALITY-UNDECLARED, DECLARATION-STALE, PURPOSE-MISSING, POLICY-UNDERIVABLE"
    )]
    reconcile: bool,

    #[arg(
        long,
        value_name = "FILE",
        help = "Observation-source manifest for --reconcile (default: governance/stenio/sources.toml)"
    )]
    sources: Option<PathBuf>,

    #[arg(
        long,
        help = "Audit operational tools in /usr/local/bin against repository versioned state (source of truth)"
    )]
    tools: bool,

    #[arg(
        long,
        help = "Automatically generate TypeScript types from Rust structs"
    )]
    typegen: bool,

    #[arg(
        long,
        help = "Generate high-density canonical context for LLMs in Markdown"
    )]
    context: bool,

    #[arg(
        long,
        help = "Apply automatic repairs (auto-fix) on repairable violations"
    )]
    fix: bool,

    #[arg(
        long,
        help = "Audit cryptographic integrity and anti-tampering mechanisms of Stenio itself (exit 1 on a tamper alert). Audits --path, else the checkout the binary was built from: a checkout on another branch than the binary reports false alerts"
    )]
    guardian: bool,

    #[arg(
        long,
        num_args = 0..=1,
        default_missing_value = "",
        help = "Surgical scan only on Git-modified files (e.g. --diff, --diff HEAD~1, --diff - for stdin)"
    )]
    diff: Option<String>,

    #[arg(
        long,
        help = "Manage Git pre-commit hook: 'install' to install in repository, or 'check' to execute validation"
    )]
    pre_commit: Option<String>,

    #[arg(
        long,
        help = "Ultra-compact single-line output per violation (optimized for AI agents and LLMs)"
    )]
    compact: bool,

    #[arg(
        long,
        help = "Watchdog Daemon mode: monitor filesystem via inotify and audit saved files instantly (<5ms)"
    )]
    watch: bool,

    #[arg(
        long,
        alias = "mcp-server",
        help = "MCP Server mode: run as Model Context Protocol server (stdio/JSON-RPC 2.0) for OpenCode, Claude Code, Antigravity, Cursor"
    )]
    mcp: bool,

    #[arg(
        long,
        alias = "mcp-server-sse",
        help = "MCP Server SSE mode: run as Model Context Protocol HTTP Server-Sent Events daemon on local network (for AI Chat, remote agents)"
    )]
    mcp_sse: bool,

    #[arg(
        long,
        value_name = "HOST",
        default_value = "127.0.0.1",
        help = "Bind IP literal for the MCP HTTP server. A non-loopback bind needs STENIO_MCP_ALLOWED_HOSTS for remote Host names and should set STENIO_MCP_TOKEN"
    )]
    mcp_host: String,

    #[arg(
        long,
        value_name = "PORT",
        default_value = "9099",
        help = "Port for MCP SSE HTTP server (default: 9099)"
    )]
    mcp_port: u16,

    #[arg(
        long,
        value_name = "QUERY",
        help = "Local offline semantic search over vault documents using TF-IDF vectorization (<5ms, zero external API keys)"
    )]
    semantic: Option<String>,

    #[arg(
        long,
        value_name = "N",
        default_value = "5",
        help = "Number of top semantic matches to return (default: 5)"
    )]
    top_k: usize,

    #[arg(
        long,
        num_args = 0..=1,
        default_missing_value = "all",
        help = "Display detailed technical documentation, bad/good examples, and remediation for rules (e.g. --explain SEC-SUDO, --explain RUST-NO-UNWRAP)"
    )]
    explain: Option<String>,

    #[arg(
        long,
        help = "Pre-Delivery Quality Gate: zero-tolerance audit that blocks AI agents if any error is found"
    )]
    gate: bool,

    #[arg(
        long,
        help = "Audit code duplication using Absolute DRY Principle with Rolling Block Hash (<15ms)"
    )]
    dry: bool,

    #[arg(
        long,
        num_args = 0..=1,
        default_missing_value = "safe",
        help = "Intelligent Janitor & Housekeeping: cleans caches, temp files (*.tmp, *.bak), Rust build trees (target/) and Docker clutter (dangling images, stopped containers). Modes: 'safe' (default), 'targets', 'temp', 'docker', 'all'"
    )]
    clean: Option<String>,

    #[arg(
        long,
        help = "Simulate cleanup (--clean) displaying what would be removed and reclaimable space without modifying disk"
    )]
    dry_run: bool,

    #[arg(
        long,
        num_args = 0..=1,
        default_missing_value = "front",
        help = "Automated deployment for Sumænimá ecosystem (e.g. --deploy front, --deploy sync)"
    )]
    deploy: Option<String>,

    #[arg(
        long,
        help = "Show the homelab backlog: the active queue and the archive size. Combine with --search <term> to grep both files"
    )]
    backlog: bool,

    #[arg(
        long,
        requires = "backlog",
        conflicts_with_all = ["search", "fix"],
        help = "With --backlog: count open and archived rows by priority and state, per queue and in total, and list the critical and unclassified rows (read only)"
    )]
    summary: bool,

    #[arg(
        long,
        help = "Search the backlog queue and the archive for a term (find recurrences); implies --backlog"
    )]
    search: Option<String>,

    #[arg(
        long,
        value_name = "PREFIX",
        help = "Scaffold a new backlog queue (backlog.md + backlog-archive.md) at --path from the embedded template, e.g. --backlog-new TB- --path ./tasks"
    )]
    backlog_new: Option<String>,

    #[arg(
        long,
        value_name = "NAME",
        help = "Display name for --backlog-new (defaults to the directory name)"
    )]
    backlog_name: Option<String>,

    #[arg(
        long,
        help = "Audit knowledge graph topology (nodes, edges, hubs, density) using petgraph"
    )]
    graph: bool,

    #[arg(long, help = "List all unreferenced orphan documents in the vault")]
    graph_orphans: bool,

    #[arg(long, help = "Export the vault knowledge graph in Graphviz DOT format")]
    graph_dot: bool,

    #[arg(
        long,
        alias = "docker-drift",
        help = "Audit live Docker containers, failed services, and insecure port binds directly via socket (bollard)"
    )]
    docker: bool,
}

fn install_pre_commit_hook(start_dir: &Path) -> Result<()> {
    let canonical = if let Ok(c) = fs::canonicalize(start_dir) {
        c
    } else {
        start_dir.to_path_buf()
    };
    let mut current = canonical.as_path();
    loop {
        let git_dir = current.join(".git");
        if git_dir.is_dir() {
            let hooks_dir = git_dir.join("hooks");
            fs::create_dir_all(&hooks_dir)?;
            let hook_file = hooks_dir.join("pre-commit");
            let hook_script = r#"#!/usr/bin/env bash
# StenioSentinel Universal Pre-Commit Hook (v3.1)
# Auto-installed by StenioSentinel
set -euo pipefail

if command -v stenio >/dev/null 2>&1; then
    echo "🛡️  [StenioSentinel] Auditing staged files..."
    stenio --diff staged --strict
    exec stenio catalogue --staged
else
    echo "⚠️  [StenioSentinel] 'stenio' binary not found in PATH. Skipping verification."
fi
"#;
            fs::write(&hook_file, hook_script)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(meta) = fs::metadata(&hook_file) {
                    let mut perms = meta.permissions();
                    perms.set_mode(0o755);
                    let _ = fs::set_permissions(&hook_file, perms);
                }
            }
            println!(
                "{} Pre-commit hook installed successfully at: {}",
                "✨".green().bold(),
                hook_file.display().to_string().cyan().bold()
            );
            return Ok(());
        }
        match current.parent() {
            Some(p) => current = p,
            None => break,
        }
    }
    anyhow::bail!(
        "No Git repository (.git) found starting from {:?}",
        start_dir
    );
}

/// Builds two synthetic files from `a`/`b` and returns the severity of the first
/// duplication the DRY engine reports between them (`None` = no duplication).
fn dry_run(a: &[&str], b: &[&str]) -> Option<Severity> {
    let mk = |name: &str, lines: &[&str]| dry::FileRecord {
        path: PathBuf::from(name),
        rel_path: name.to_string(),
        has_ignore: false,
        substantive: lines
            .iter()
            .enumerate()
            .map(|(i, t)| dry::SubstantiveLine {
                line_no: i + 1,
                text: t.trim().to_string(),
            })
            .collect(),
    };
    let fa = mk("CanaryA.rs", a);
    let fb = mk("CanaryB.rs", b);
    let whitelist = Whitelist::default();
    dry::detect_dry_duplication(&[fa, fb], 6, &whitelist)
        .first()
        .map(|v| v.severity)
}

/// Convenience predicate over [`dry_run`] for the boolean canaries.
fn dry_has_violation(a: &[&str], b: &[&str]) -> bool {
    dry_run(a, b).is_some()
}

/// GB-271: the tree a scope scans. A scope may descend into a conventional sub-folder of the
/// path it was given (`mnemocine/`, `curriculum-vitae/`, `sumaenimahub/sumaenima-hub`), which is
/// still inside that tree. The owner's local Hub checkout (`hub_fallback`) is only a default for a
/// run with no `--path`: with an explicit `--path` it is `None` and the scan never leaves the
/// tree that was passed (two agents had `--scope hub --path <clone>` silently scan the checkout).
fn resolve_scan_target(
    scope: &str,
    path: &Path,
    p_str: &str,
    hub_fallback: Option<&Path>,
) -> PathBuf {
    let inside = |rel: &str| path.join(rel).is_dir().then(|| path.join(rel));
    match scope {
        "homelab" | "mnemocine" => inside("mnemocine"),
        "hub" => {
            if p_str.contains("sumaenima-hub") || p_str.contains("SUMAENIMA-HUB") {
                None
            } else {
                inside("sumaenimahub/sumaenima-hub")
                    .or_else(|| inside("sumaenimahub/SUMAENIMA-HUB"))
                    .or_else(|| inside("sumaenima-hub"))
                    .or_else(|| hub_fallback.filter(|h| h.is_dir()).map(Path::to_path_buf))
            }
        }
        "cv" => inside("curriculum-vitae"),
        _ => None,
    }
    .unwrap_or_else(|| path.to_path_buf())
}

/// GB-271: findings print relative to the scanned tree, never with the host's absolute path.
fn relativize(file_path: &str, root: &Path) -> String {
    Path::new(file_path)
        .strip_prefix(root)
        .ok()
        .filter(|r| !r.as_os_str().is_empty())
        .map(|r| r.to_string_lossy().to_string())
        .unwrap_or_else(|| file_path.to_string())
}

/// GB-271 cases: with an explicit `--path` the scan target is that tree even when the owner's
/// default Hub checkout exists, and findings come out relative to it.
fn scope_path_cases() -> Vec<(String, bool)> {
    let tree = |tag: &str, files: &[(&str, &str)]| {
        let files: Vec<(String, String)> = files
            .iter()
            .map(|(p, t)| (p.to_string(), t.to_string()))
            .collect();
        frappe::write_fixture(tag, &files)
    };
    let a = tree("scope-clone-a", &[("src/main.rs", "fn main() {}\n")]);
    let b = tree("scope-default-b", &[("src/main.rs", "fn main() {}\n")]);
    let (Some(a), Some(b)) = (a, b) else {
        return vec![("scope: fixtures could not be written".to_string(), false)];
    };
    let explicit = resolve_scan_target("hub", &a, "clone-a", None);
    let legacy = resolve_scan_target("hub", &a, "clone-a", Some(&b));
    let nested = tree(
        "scope-parent",
        &[("sumaenima-hub/src/main.rs", "fn main() {}\n")],
    );
    let parent = nested
        .as_ref()
        .map(|n| resolve_scan_target("hub", n, "parent", None) == n.join("sumaenima-hub"));
    let dirty_src = concat!("fn main() { let x: Option<u8> = None; x.", "unwrap(); }\n");
    let dirty = compact_probe_scope("scope-hub-dirty", "hub", dirty_src);
    for d in [Some(a.clone()), Some(b), nested].into_iter().flatten() {
        let _ = std::fs::remove_dir_all(d);
    }
    vec![
        (
            "scope: explicit --path with --scope hub scans exactly that tree".to_string(),
            explicit == a,
        ),
        (
            "scope: mutation, without --path the default Hub checkout is the fallback".to_string(),
            legacy != a,
        ),
        (
            "scope: hub path that is a parent folder still resolves inside it".to_string(),
            parent == Some(true),
        ),
        (
            "scope: findings print relative to the scanned tree".to_string(),
            relativize("/x/clone/src/a.rs", Path::new("/x/clone")) == "src/a.rs"
                && relativize("rel/a.rs", Path::new("/x")) == "rel/a.rs"
                && dirty
                    .as_ref()
                    .is_some_and(|(t, code)| *code == 1 && t.contains("[ERROR] src/main.rs:")),
        ),
    ]
}

/// GB-266: the one line `--compact` always ends with, so a pass differs from a run that never
/// happened. Every number is the count of what the run actually iterated (rule 12.3); `exit=`
/// is the status the process is about to return.
fn compact_summary(
    rules: usize,
    files: usize,
    errors: usize,
    warnings: usize,
    blocking: bool,
) -> String {
    // The verdict follows the findings, never the exit code: an advisory run returns 0, and a
    // "PASS ... errors=7" line would be exactly the masked failure this summary exists to expose.
    let fail = errors > 0;
    format!(
        "stenio: {} rules={rules} files={files} violations={} errors={errors} warnings={warnings} exit={}",
        if fail { "FAIL" } else { "PASS" },
        errors + warnings,
        i32::from(fail && blocking)
    )
}

/// Runs this binary with `--compact --strict` over a one-crate tree and returns (stdout, exit).
fn compact_probe(tag: &str, source: &str) -> Option<(String, i32)> {
    compact_probe_scope(tag, "project", source)
}

/// Same probe under an explicit `--scope`; the scan must stay inside the fixture.
fn compact_probe_scope(tag: &str, scope: &str, source: &str) -> Option<(String, i32)> {
    let files = vec![
        (
            "Cargo.toml".to_string(),
            "[package]\nname = \"p\"\n".to_string(),
        ),
        ("src/main.rs".to_string(), source.to_string()),
    ];
    let root = frappe::write_fixture(tag, &files)?;
    let out = std::process::Command::new(std::env::current_exe().ok()?)
        .args(["--compact", "--strict", "--scope", scope, "--path"])
        .arg(&root)
        .output()
        .ok();
    let _ = std::fs::remove_dir_all(&root);
    let out = out?;
    Some((
        String::from_utf8_lossy(&out.stdout).to_string(),
        out.status.code()?,
    ))
}

/// GB-266 cases: a clean run prints the summary and exits 0; a dirty one prints the violation
/// plus the summary with the count and exits 1; N is the number of files really scanned.
fn compact_cases() -> Vec<(String, bool)> {
    let clean = compact_probe("compact-clean", "fn main() {}\n");
    let dirty_src = concat!("fn main() { let x: Option<u8> = None; x.", "unwrap(); }\n");
    let dirty = compact_probe("compact-dirty", dirty_src);
    let last = |o: &Option<(String, i32)>| {
        o.as_ref()
            .and_then(|(t, _)| t.lines().last().map(str::to_string))
            .unwrap_or_default()
    };
    vec![
        (
            "compact: pure summary line derives every number from its inputs".to_string(),
            compact_summary(45, 503, 0, 2, true)
                == "stenio: PASS rules=45 files=503 violations=2 errors=0 warnings=2 exit=0"
                && compact_summary(45, 3, 1, 0, true).starts_with("stenio: FAIL")
                && compact_summary(45, 3, 1, 0, false).ends_with("exit=0")
                && compact_summary(45, 3, 7, 0, false).starts_with("stenio: FAIL")
                && compact_summary(45, 3, 0, 0, false).starts_with("stenio: PASS"),
        ),
        (
            "compact: clean tree prints one summary line and exits 0".to_string(),
            clean.as_ref().is_some_and(|(t, code)| {
                *code == 0 && t.lines().count() == 1 && last(&clean).contains("violations=0 ")
            }) && last(&clean).contains("files=2 "),
        ),
        (
            "compact: mutation, violation prints finding, summary count and exits 1".to_string(),
            dirty.as_ref().is_some_and(|(t, code)| {
                *code == 1 && t.contains("[ERROR]") && t.lines().count() == 2
            }) && last(&dirty).contains("FAIL")
                && last(&dirty).contains("violations=1 "),
        ),
    ]
}

fn run_self_tests(rules: &[Rule]) -> Result<()> {
    baseline::print_banner("StenioKernel — Synthetic Self-Test Suite");

    let mut passed = 0;
    let mut total = 0;

    /// One line per case, shared by the regex-table and the specialized-scanner macros.
    fn report_case(name: &str, pattern_id: &str, found: bool, expected: bool) -> bool {
        if found == expected {
            println!("   ✅ Test {:<24} [{}] - OK", name, pattern_id.cyan());
            true
        } else {
            println!(
                "   ❌ Test {:<24} [{}] - FAILED (expected match={})",
                name,
                pattern_id.red(),
                expected
            );
            false
        }
    }

    macro_rules! check_case {
        ($name:expr, $pattern_id:expr, $sample:expr, $expected_match:expr) => {
            total += 1;
            let rule_opt = rules.iter().find(|r| r.id == $pattern_id);
            if let Some(rule) = rule_opt {
                let re = regex::Regex::new(&rule.pattern)?;
                let is_m = re.is_match($sample);
                if report_case($name, $pattern_id, is_m, $expected_match) {
                    passed += 1;
                }
            } else {
                println!("   ⚠️ Rule {} not found", $pattern_id.yellow());
            }
        };
    }

    /// A rule whose single implementation is `frontend::audit_frontend_file` runs its case
    /// through that scanner, which is also the path the engine takes.
    macro_rules! check_frontend_case {
        ($name:expr, $path:expr, $pattern_id:expr, $sample:expr, $expected_match:expr) => {{
            total += 1;
            let found = frontend::audit_frontend_file(
                &PathBuf::from($path),
                $sample,
                &Whitelist::default(),
            )
            .iter()
            .any(|v| v.rule_id == $pattern_id);
            if report_case($name, $pattern_id, found, $expected_match) {
                passed += 1;
            }
        }};
    }

    check_case!("Banned Python", "ARCH-NO-PYTHON", "print('hello')", true);

    // ── Secret scanners: infra key-name list, perms, token shapes, SOPS dotenv ──
    for (name, ok) in guardian::self_test_cases()
        .into_iter()
        .chain(infra::self_test_cases())
        .chain(comments::self_test_cases())
    {
        total += 1;
        if ok {
            passed += 1;
            println!("   ✅ Test {:<24} [secret scan] - OK", name);
        } else {
            println!("   ❌ Test {:<24} [secret scan] - FAILED", name);
        }
    }
    // ── Frappe rules, verify-release and pre-release fixtures (GB-007) ─────
    for (name, ok) in frappe::self_test_cases()
        .into_iter()
        .chain(verify_release::self_test_cases())
        .chain(pre_release::self_test_cases())
        .chain(infra::compose_restart_cases())
        .chain(infra::socket_proxy_cases())
        .chain(backlog::self_test_cases())
        .chain(backlog::close_from_pr::self_test_cases())
        .chain(backlog::outside::self_test_cases())
        .chain(backlog::drift::self_test_cases())
        .chain(backlog::ghost::self_test_cases())
        .chain(backlog::repair_text::self_test_cases())
        .chain(backlog::reopen::self_test_cases())
        .chain(hub::exclusions::self_test_cases())
        .chain(hub::merge::self_test_cases())
        .chain(hub::digest::self_test_cases())
        .chain(hub::dispatch::self_test_cases())
        .chain(verify_host::self_test_cases())
        .chain(frappe_cabal::self_test_cases())
        .chain(frappe_drift::self_test_cases())
        .chain(secrets_guard::self_test_cases())
        .chain(secrets_suite::self_test_cases())
        .chain(frappe_whitelist::self_test_cases())
        .chain(frappe_perm::self_test_cases())
        .chain(release_order::self_test_cases())
        .chain(release_file_gate::self_test_cases())
        .chain(release_engine::self_test_cases())
        .chain(entrypoints::self_test_cases())
        .chain(dependabot::self_test_cases())
        .chain(hook_fixtures::self_test_cases())
        .chain(hostops::self_test_cases())
        .chain(shell::self_test_cases())
        .chain(lockparity::self_test_cases())
        .chain(gateparity::self_test_cases())
        .chain(compose_refs::self_test_cases())
        .chain(rowreceipt::self_test_cases())
        .chain(parity::self_test_cases())
        .chain(ci::self_test_cases())
        .chain(opportunity::self_test_cases())
        .chain(sweep::self_test_cases())
        .chain(sentinel::self_test_cases())
        .chain(hub::self_test_cases())
        .chain(hub::hygiene::self_test_cases())
        .chain(hub::memory::self_test_cases())
        .chain(hub::route::self_test_cases())
        .chain(version_text::self_test_cases())
        .chain(gate::self_test_cases())
        .chain(cv::self_test_cases())
        .chain(compare_engines::self_test_cases())
        .chain(docrules::self_test_cases())
        .chain(docrules::english_debt::self_test_cases())
        .chain(isolate::self_test_cases())
        .chain(acl::self_test_cases())
        .chain(compact_cases())
        .chain(scope_path_cases())
    {
        total += 1;
        if ok {
            passed += 1;
            println!("   ✅ Test {:<34} [frappe] - OK", name);
        } else {
            println!("   ❌ Test {:<34} [frappe] - FAILED", name);
        }
    }

    // ── Gettext catalogue completeness (I18N-PO-INCOMPLETE) ────────────────
    for (name, ok) in i18n::self_test_cases() {
        total += 1;
        if ok {
            passed += 1;
            println!("   ✅ Test {:<24} [{}] - OK", name, i18n::RULE_ID.cyan());
        } else {
            println!("   ❌ Test {:<24} [{}] - FAILED", name, i18n::RULE_ID.red());
        }
    }
    check_case!(
        "Tokio Thread Sleep",
        "RUST-ASYNC-SLEEP",
        "#[tokio::main] async fn main() { std::thread::sleep(std::time::Duration::from_millis(100)); }", // stenio-ignore: RUST-ASYNC-SLEEP
        true
    );
    // RUST-ASYNC-SLEEP is context-dependent: Error in async files, Warning in
    // sync code (visible without blocking). The probe uses `concat!` to avoid planting
    // the rule literal in this file itself.
    if let Some(rule) = rules.iter().find(|r| r.id == "RUST-ASYNC-SLEEP") {
        total += 1;
        let probe = concat!("std::thread::", "sleep(x);");
        let pattern = regex::Regex::new(&rule.pattern)?;
        let context = rule
            .requires_pattern
            .as_ref()
            .map(|p| regex::Regex::new(p))
            .transpose()?;
        let async_ctx = context
            .as_ref()
            .map(|r| r.is_match("async fn f() { g().await; }"))
            .unwrap_or(false);
        let sync_ctx = context
            .as_ref()
            .map(|r| r.is_match("let _ = 1;"))
            .unwrap_or(true);
        let ok = pattern.is_match(probe)
            && async_ctx
            && !sync_ctx
            && matches!(rule.severity_without_requires, Some(Severity::Warning));
        if ok {
            passed += 1;
            println!(
                "   ✅ Test {:<24} [{}] - OK",
                "Sleep: async context",
                "RUST-ASYNC-SLEEP".cyan()
            );
        } else {
            println!(
                "   ❌ Test {:<24} [{}] - FAILED",
                "Sleep: async context",
                "RUST-ASYNC-SLEEP".red()
            );
        }
    }
    check_case!(
        "Valid Tokio Sleep",
        "RUST-ASYNC-SLEEP",
        "tokio::time::sleep(Duration::from_millis(100)).await;",
        false
    );
    check_case!(
        "Hardcoded Secret",
        "SEC-SECRETS",
        concat!("api_key = \"ghp", "_123456789012345678901234567890123456\""),
        true
    );
    // SEC-SECRETS token shapes (assembled with concat! so this file stays clean).
    check_case!(
        "Shape GitHub PAT",
        "SEC-SECRETS",
        concat!("github", "_pat_", "11ABCDEFG0abcdefghijkl_mnopqrstuvwxyz"),
        true
    );
    check_case!(
        "Shape AWS key id",
        "SEC-SECRETS",
        concat!("AK", "IAABCDEFGHIJKLMNOP12"),
        true
    );
    check_case!(
        "Shape Tailscale key",
        "SEC-SECRETS",
        concat!("ts", "key-auth-kABCDEFGHIJ-abcdefghij"),
        true
    );
    check_case!(
        "Shape Google API key",
        "SEC-SECRETS",
        concat!("AI", "zaSyA1234567890abcdefghijklmnopqrstuv"),
        true
    );
    check_case!(
        "Shape Slack token",
        "SEC-SECRETS",
        concat!("xo", "xb-1234567890-abcdefghij"),
        true
    );
    check_case!(
        "Shape GitLab PAT",
        "SEC-SECRETS",
        concat!("gl", "pat-abcdefghij0123456789"),
        true
    );
    check_case!(
        "Shape JWT",
        "SEC-SECRETS",
        concat!(
            "ey",
            "Jhbgcioijiuzi1nij9.ey",
            "Jzdwiioixmjm0nta2nzg5mh0.abc123def456"
        ),
        true
    );
    check_case!(
        "Shape Bearer header",
        "SEC-SECRETS",
        concat!("Authorization: Bea", "rer abcdefghijklmnopqrstuvwx"),
        true
    );
    check_case!(
        "Shape EC key header",
        "SEC-SECRETS",
        concat!("-----BEGIN EC ", "PRIVATE KEY-----"),
        true
    );
    check_case!(
        "Shape DSA key header",
        "SEC-SECRETS",
        concat!("-----BEGIN DSA ", "PRIVATE KEY-----"),
        true
    );
    check_case!(
        "Shape prefix only",
        "SEC-SECRETS",
        "ghp_ and AKIA are token prefixes",
        false
    );
    check_case!(
        "Shape env reference",
        "SEC-SECRETS",
        "Authorization: Bearer $TOKEN",
        false
    );
    check_case!(
        "Unprotected Sudo",
        "SEC-SUDO",
        "sudo systemctl restart nginx",
        true
    );
    check_case!(
        "Unprotected Sudo curl",
        "SEC-SUDO",
        "sudo curl https://example.com",
        true
    ); // New: matches any command
    check_case!(
        "Unprotected Sudo useradd",
        "SEC-SUDO",
        "sudo useradd -m user",
        true
    ); // New: was blind spot
    check_case!(
        "Valid Pkexec",
        "SEC-SUDO",
        "pkexec systemctl restart nginx",
        false
    );
    check_case!(
        "Forbidden Bare Except",
        "SEC-EXCEPT",
        "except:\n    pass",
        true
    );
    check_case!(
        "Typed Except",
        "SEC-EXCEPT",
        "except ValueError:\n    pass",
        false
    );
    check_case!(
        "GNU Tools in Shell",
        "ARCH-RUST-TOOLS",
        "grep -r pattern .",
        true
    ); // New: AGENTS.md terminal preference rule

    // CODE-NO-PORTUGUESE-COMMENTS self-tests
    total += 1;
    let pt_comment = "// validação de usuário";
    let en_comment = "// user validation";
    let extracted_pt = crate::comments::extract_comment("rs", pt_comment);
    let extracted_en = crate::comments::extract_comment("rs", en_comment);
    let is_pt_detected = extracted_pt.map_or(false, crate::comments::is_portuguese_comment);
    let is_en_detected = extracted_en.map_or(false, crate::comments::is_portuguese_comment);
    if is_pt_detected && !is_en_detected {
        passed += 1;
        println!(
            "   ✅ Test {:<24} [{}] - OK",
            "Portuguese Comments",
            "CODE-NO-PORTUGUESE-COMMENTS".cyan()
        );
    } else {
        println!(
            "   ❌ Test {:<24} [{}] - FAILED",
            "Portuguese Comments",
            "CODE-NO-PORTUGUESE-COMMENTS".red()
        );
    }
    check_case!(
        "Valid Rust Tools",
        "ARCH-RUST-TOOLS",
        "rg 'pattern' .",
        false
    ); // New: rg does not trigger
    check_case!(
        "Forbidden Curl in Rust",
        "ARCH-RUST-CMD-LEGACY",
        r#"Command::new("curl")"#,
        true
    ); // New: ARCH-RUST-CMD-LEGACY rule
    check_case!(
        "Valid XH in Rust",
        "ARCH-RUST-CMD-LEGACY",
        r#"Command::new("xh")"#,
        false
    ); // New: xh does not trigger
    check_case!(
        "Forbidden Console.log",
        "FRONT-LOGS",
        "  console.log('debug info')",
        true
    ); // Novo: FRONT-LOGS
    check_case!(
        "Forbidden Unwrap",
        "RUST-NO-UNWRAP",
        "let val = opt.unwrap();",
        true
    );
    check_case!(
        "Forbidden Expect",
        "RUST-NO-UNWRAP",
        r#"let val = opt.expect("erro");"#,
        true
    );
    check_case!(
        "Valid Match",
        "RUST-NO-UNWRAP",
        "let val = match opt { Some(v) => v, None => return };",
        false
    );

    check_case!(
        "Stub Rest of Code",
        "AGENT-NO-LAZY-STUB",
        "// rest of code here\nfn foo() {}", // stenio-ignore: AGENT-NO-LAZY-STUB
        true
    );
    check_case!(
        "Stub Todo Rust",
        "AGENT-NO-LAZY-STUB",
        r#"todo!("implement later");"#, // stenio-ignore: AGENT-NO-LAZY-STUB
        true
    );
    check_case!(
        "Valid Complete Code",
        "AGENT-NO-LAZY-STUB",
        "fn calculate() -> i32 { 42 }",
        false
    );
    check_case!(
        "ts-ignore Suppression",
        "AGENT-NO-SUPPRESSION-DIRECTIVES",
        "// @ts-ignore\nconst x = 1;",
        true
    );
    check_case!(
        "eslint-disable Suppression",
        "AGENT-NO-SUPPRESSION-DIRECTIVES",
        "/* eslint-disable */\nconst x = 1;",
        true
    );
    check_case!(
        "stenio-ignore all Suppression",
        "AGENT-NO-SUPPRESSION-DIRECTIVES",
        "// stenio-ignore: all",
        true
    );
    check_case!(
        "no-verify Tampering",
        "AGENT-NO-TAMPERING-VERIFIER",
        "git commit -m 'bypass' --no-verify",
        true
    );
    check_case!(
        "Regular Commit OK",
        "AGENT-NO-TAMPERING-VERIFIER",
        "git commit -m 'feat: implement'",
        false
    );
    check_case!(
        "tsconfig Strict Disabled",
        "CONF-NO-WEAKEN-STRICT",
        "\"strict\": false,",
        true
    );
    check_case!(
        "tsconfig Strict OK",
        "CONF-NO-WEAKEN-STRICT",
        "\"strict\": true,",
        false
    );
    check_case!(
        "Ignored Test Forbidden",
        "TEST-NO-SILENT-SKIP",
        "#[test]\n#[ignore]\nfn test_failure() {}",
        true
    );
    check_case!(
        "Commented Assertion",
        "TEST-NO-SILENT-SKIP",
        "// assert_eq!(res, 42);",
        true
    );
    check_case!(
        "Valid Test",
        "TEST-NO-SILENT-SKIP",
        "#[test]\nfn test_valid() { assert_eq!(1, 1); }",
        false
    );
    check_case!(
        "Empty Catch Forbidden",
        "CODE-NO-EMPTY-CATCH",
        "try { run(); } catch (e) {}",
        true
    );
    check_case!(
        "Catch with Log OK",
        "CODE-NO-EMPTY-CATCH",
        "try { run(); } catch (e) { log(e); }",
        false
    );
    check_case!(
        "Blocking I/O Forbidden",
        "BACKEND-BLOCKING-IO",
        r#"std::fs::read_to_string("data.json");"#, // stenio-ignore: BACKEND-BLOCKING-IO
        true
    );
    check_case!(
        "Tokio Async I/O OK",
        "BACKEND-BLOCKING-IO",
        r#"tokio::fs::read_to_string("data.json").await;"#,
        false
    );
    check_case!(
        "Server Panic Forbidden",
        "BACKEND-NO-PANIC",
        r#"panic!("critical error");"#, // stenio-ignore: BACKEND-NO-PANIC
        true
    );
    check_case!(
        "Valid Result Return",
        "BACKEND-NO-PANIC",
        "return Err(AppError::NotFound);",
        false
    );
    check_case!(
        "Backend Portuguese Error",
        "BACKEND-NO-HARDCODED-TEXT",
        r#"Json(serde_json::json!({ "error": "Erro no banco de dados" }))"#, // stenio-ignore: BACKEND-NO-HARDCODED-TEXT
        true
    );
    check_case!(
        "Backend English Error OK",
        "BACKEND-NO-HARDCODED-TEXT",
        r#"Json(serde_json::json!({ "error": "DATABASE_ERROR", "detail": "Database offline" }))"#,
        false
    );
    check_frontend_case!(
        "Zero-Repaint Box-Shadow",
        "a.css",
        "PERF-GPU-ZERO-REPAINT",
        "transition: box-shadow 0.3s ease;",
        true
    );
    check_frontend_case!(
        "Zero-Repaint Opacity OK",
        "a.css",
        "PERF-GPU-ZERO-REPAINT",
        "transition: opacity 0.25s ease;",
        false
    );
    check_frontend_case!(
        "Layout Thrashing rect",
        "a.tsx",
        "PERF-NO-LAYOUT-THRASH",
        "const rect = el.getBoundingClientRect();",
        true
    );
    check_frontend_case!(
        "Static will-change",
        "a.css",
        "PERF-GPU-WILL-CHANGE",
        "will-change: transform;",
        true
    );
    check_frontend_case!(
        "Front Modular Hooks",
        "src/pages/a.tsx",
        "FRONT-MODULAR-HOOKS",
        "const res = await fetch('/api/cards');",
        true
    );
    check_frontend_case!(
        "Feedback on Error",
        "src/components/a.tsx",
        "FRONT-FEEDBACK-ON-ERROR",
        "console.error(\"erro\");",
        true
    );
    // ── Specialized Frontend Validation Tests (audit_frontend_file) ─────
    total += 1;
    let v_lh = frontend::audit_frontend_file(
        &PathBuf::from("frontend/src/api.ts"),
        "const url = \"http://localhost:8000/api\";",
        &Whitelist::default(),
    );
    if v_lh.iter().any(|v| v.rule_id == "FRONT-NO-HARDCODED-HOST") {
        passed += 1;
        println!(
            "   ✅ Test {:<24} [{}] - OK",
            "Hardcoded Localhost",
            "FRONT-NO-HARDCODED-HOST".cyan()
        );
    } else {
        println!(
            "   ❌ Test {:<24} [{}] - FAILED",
            "Hardcoded Localhost",
            "FRONT-NO-HARDCODED-HOST".red()
        );
    }

    total += 1;
    let v_ok = frontend::audit_frontend_file(
        &PathBuf::from("frontend/src/api.ts"),
        "const url = \"/api/v1/cards\";",
        &Whitelist::default(),
    );
    if !v_ok.iter().any(|v| v.rule_id == "FRONT-NO-HARDCODED-HOST") {
        passed += 1;
        println!(
            "   ✅ Test {:<24} [{}] - OK",
            "Valid Relative Host",
            "FRONT-NO-HARDCODED-HOST".cyan()
        );
    } else {
        println!(
            "   ❌ Test {:<24} [{}] - FAILED",
            "Valid Relative Host",
            "FRONT-NO-HARDCODED-HOST".red()
        );
    }

    // ── Specialized SEO Validation Tests (SEO-* Rules) ───────────────────
    total += 1;
    let v_seo_bad = frontend::audit_frontend_file(
        &PathBuf::from("frontend/index.html"),
        "<!doctype html><html><head><title>Test</title></head></html>",
        &Whitelist::default(),
    );
    if v_seo_bad.iter().any(|v| v.rule_id == "SEO-INDEX-METADATA") {
        passed += 1;
        println!(
            "   ✅ Test {:<24} [{}] - OK",
            "Missing SEO Meta Desc",
            "SEO-INDEX-METADATA".cyan()
        );
    } else {
        println!(
            "   ❌ Test {:<24} [{}] - FAILED",
            "Missing SEO Meta Desc",
            "SEO-INDEX-METADATA".red()
        );
    }

    total += 1;
    let v_sitemap_bad = frontend::audit_frontend_file(
        &PathBuf::from("public/sitemap.xml"),
        "not a valid xml sitemap",
        &Whitelist::default(),
    );
    if v_sitemap_bad
        .iter()
        .any(|v| v.rule_id == "SEO-ROBOTS-SITEMAP")
    {
        passed += 1;
        println!(
            "   ✅ Test {:<24} [{}] - OK",
            "Invalid Sitemap XML",
            "SEO-ROBOTS-SITEMAP".cyan()
        );
    } else {
        println!(
            "   ❌ Test {:<24} [{}] - FAILED",
            "Invalid Sitemap XML",
            "SEO-ROBOTS-SITEMAP".red()
        );
    }

    total += 1;
    let v_img_bad = frontend::audit_frontend_file(
        &PathBuf::from("frontend/src/Card.tsx"),
        "<img src=\"/hero.jpg\" />",
        &Whitelist::default(),
    );
    if v_img_bad.iter().any(|v| v.rule_id == "SEO-IMG-ALT") {
        passed += 1;
        println!(
            "   ✅ Test {:<24} [{}] - OK",
            "Forbidden Image Missing Alt",
            "SEO-IMG-ALT".cyan()
        );
    } else {
        println!(
            "   ❌ Test {:<24} [{}] - FAILED",
            "Forbidden Image Missing Alt",
            "SEO-IMG-ALT".red()
        );
    }

    // ── i18n Namespace Test (FRONT-I18N-NAMESPACE) ─────────────────────────
    total += 1;
    let v_i18n_bad = frontend::audit_frontend_file(
        &PathBuf::from("frontend/src/Privacy.tsx"),
        "const { t } = useTranslation();\nreturn <h1>{t('privacy:title')}</h1>;",
        &Whitelist::default(),
    );
    if v_i18n_bad
        .iter()
        .any(|v| v.rule_id == "FRONT-I18N-NAMESPACE")
    {
        passed += 1;
        println!(
            "   ✅ Test {:<24} [{}] - OK",
            "Missing i18n Namespace",
            "FRONT-I18N-NAMESPACE".cyan()
        );
    } else {
        println!(
            "   ❌ Test {:<24} [{}] - FAILED",
            "Missing i18n Namespace",
            "FRONT-I18N-NAMESPACE".red()
        );
    }

    // ── Hardcoded Text Test (FRONT-NO-HARDCODED-TEXT) ──────────────────────
    total += 1;
    let v_hardcoded_bad = frontend::audit_frontend_file(
        &PathBuf::from("frontend/src/features/DeckDetail.tsx"),
        "<p>Seu deck ainda não tem cartas.</p>",
        &Whitelist::default(),
    );
    if v_hardcoded_bad
        .iter()
        .any(|v| v.rule_id == "FRONT-NO-HARDCODED-TEXT")
    {
        passed += 1;
        println!(
            "   ✅ Test {:<24} [{}] - OK",
            "Hardcoded UI Text in JSX",
            "FRONT-NO-HARDCODED-TEXT".cyan()
        );
    } else {
        println!(
            "   ❌ Test {:<24} [{}] - FAILED",
            "Hardcoded UI Text in JSX",
            "FRONT-NO-HARDCODED-TEXT".red()
        );
    }

    // ── Hardcoded Button Color Test (FRONT-NO-OFF-SPEC-BUTTON) ───────────
    total += 1;
    let v_btn_bad = frontend::audit_frontend_file(
        &PathBuf::from("frontend/src/index.css"),
        ".btn-google { --md-filled-button-container-color: rgb(255, 255, 255) !important; }",
        &Whitelist::default(),
    );
    if v_btn_bad
        .iter()
        .any(|v| v.rule_id == "FRONT-NO-OFF-SPEC-BUTTON")
    {
        passed += 1;
        println!(
            "   ✅ Test {:<24} [{}] - OK",
            "Hardcoded Button Color",
            "FRONT-NO-OFF-SPEC-BUTTON".cyan()
        );
    } else {
        println!(
            "   ❌ Test {:<24} [{}] - FAILED",
            "Hardcoded Button Color",
            "FRONT-NO-OFF-SPEC-BUTTON".red()
        );
    }

    // ── Missing i18n Key Test (FRONT-I18N-MISSING-KEY) ─────────────────────
    total += 1;
    let temp_base =
        std::env::temp_dir().join(format!("stenio_i18n_fixture_{}", std::process::id()));
    let mock_locales = temp_base.join("src/i18n/locales/pt-br");
    let _ = std::fs::create_dir_all(&mock_locales);
    let mock_json = mock_locales.join("arandu.json");
    let _ = std::fs::write(&mock_json, r#"{"grid": {"existing_key": "val"}}"#);
    let mock_file = temp_base.join("src/features/TestComponent.tsx");
    let v_missing_key = frontend::audit_frontend_file(
        &mock_file,
        "const label = t('arandu:grid.non_existent_ghost_key_9999', 'Fallback');",
        &Whitelist::default(),
    );
    let _ = std::fs::remove_dir_all(&temp_base);
    if v_missing_key
        .iter()
        .any(|v| v.rule_id == "FRONT-I18N-MISSING-KEY")
    {
        passed += 1;
        println!(
            "   ✅ Test {:<24} [{}] - OK",
            "Missing i18n Dict Key",
            "FRONT-I18N-MISSING-KEY".cyan()
        );
    } else {
        println!(
            "   ❌ Test {:<24} [{}] - FAILED",
            "Missing i18n Dict Key",
            "FRONT-I18N-MISSING-KEY".red()
        );
    }

    // ── SQL Idempotency Test (check_sql_idempotency) ───────────────────────
    total += 1;
    if migrations::check_sql_idempotency("CREATE TABLE users (id INT);").is_some() {
        passed += 1;
        println!(
            "   ✅ Test {:<24} [{}] - OK",
            "Non-Idempotent SQL",
            "DB-IDEMPOTENT-MIGRATION".cyan()
        );
    } else {
        println!(
            "   ❌ Test {:<24} [{}] - FAILED",
            "Non-Idempotent SQL",
            "DB-IDEMPOTENT-MIGRATION".red()
        );
    }

    total += 1;
    if migrations::check_sql_idempotency("CREATE TABLE IF NOT EXISTS users (id INT);").is_none() {
        passed += 1;
        println!(
            "   ✅ Test {:<24} [{}] - OK",
            "Valid Idempotent SQL",
            "DB-IDEMPOTENT-MIGRATION".cyan()
        );
    } else {
        println!(
            "   ❌ Test {:<24} [{}] - FAILED",
            "Valid Idempotent SQL",
            "DB-IDEMPOTENT-MIGRATION".red()
        );
    }

    // ── Service Naming Convention (HOMELAB-NAMING-SERVICE) ─────────────────
    // One unit that must fire and one that must stay clean, over the same pure
    // predicate used by `audit_infrastructure`.
    total += 1;
    let v_naming_bad = infra::check_service_naming(
        "minecraft-status.service",
        "provisioning/systemd/minecraft-status.service",
    );
    if v_naming_bad
        .as_ref()
        .is_some_and(|v| v.rule_id == "HOMELAB-NAMING-SERVICE")
    {
        passed += 1;
        println!(
            "   ✅ Test {:<24} [{}] - OK",
            "Service Missing hl- Prefix",
            "HOMELAB-NAMING-SERVICE".cyan()
        );
    } else {
        println!(
            "   ❌ Test {:<24} [{}] - FAILED",
            "Service Missing hl- Prefix",
            "HOMELAB-NAMING-SERVICE".red()
        );
    }

    total += 1;
    let v_naming_ok = infra::check_service_naming(
        "hl-minecraft-status.service",
        "provisioning/systemd/hl-minecraft-status.service",
    );
    if v_naming_ok.is_none() {
        passed += 1;
        println!(
            "   ✅ Test {:<24} [{}] - OK",
            "Service hl- Prefix Clean",
            "HOMELAB-NAMING-SERVICE".cyan()
        );
    } else {
        println!(
            "   ❌ Test {:<24} [{}] - FAILED",
            "Service hl- Prefix Clean",
            "HOMELAB-NAMING-SERVICE".red()
        );
    }

    // ── Tests for 6 Anti-Laziness / Anti-Bug Rust Best Practices ──────────
    check_case!(
        "Unbounded Channel",
        "RUST-NO-UNBOUNDED-CHANNEL",
        "let (tx, rx) = tokio::sync::mpsc::unbounded_channel();",
        true
    );
    check_case!(
        "Bounded Channel OK",
        "RUST-NO-UNBOUNDED-CHANNEL",
        "let (tx, rx) = tokio::sync::mpsc::channel(64);",
        false
    );
    check_case!(
        "Sync Cmd in Async",
        "RUST-ASYNC-BLOCKING-CMD",
        "let out = std::process::Command::new(\"ls\");",
        true
    );
    check_case!(
        "Tokio Cmd OK",
        "RUST-ASYNC-BLOCKING-CMD",
        "let out = tokio::process::Command::new(\"ls\");",
        false
    );
    check_case!(
        "Sync Mutex in Async",
        "RUST-NO-SYNC-MUTEX-AWAIT",
        "let m: std::sync::Mutex<i32> = std::sync::Mutex::new(0);",
        true
    );
    check_case!(
        "Tokio Mutex OK",
        "RUST-NO-SYNC-MUTEX-AWAIT",
        "let m: tokio::sync::Mutex<i32> = tokio::sync::Mutex::new(0);",
        false
    );
    check_case!(
        "Non-Idiomatic Arc Clone",
        "RUST-IDIOMATIC-ARC-CLONE",
        "let state = server_arc.clone();",
        true
    );
    check_case!(
        "Idiomatic Arc Clone OK",
        "RUST-IDIOMATIC-ARC-CLONE",
        "let state = Arc::clone(&server_arc);",
        false
    );
    check_case!(
        "Parameter &String",
        "RUST-IDIOMATIC-SLICES",
        "fn fetch_user(name: &String) -> bool { true }",
        true
    );
    check_case!(
        "Parameter &str OK",
        "RUST-IDIOMATIC-SLICES",
        "fn fetch_user(name: &str) -> bool { true }",
        false
    );
    check_case!(
        "Orphan Tokio Spawn",
        "RUST-SPAWN-ERROR-HANDLING",
        "    tokio::spawn(async move {",
        true
    );

    // ── Synthetic Test for DRY Engine (Rolling Block Hash) ───────────────
    total += 1;
    let sample_f1 = dry::FileRecord {
        path: PathBuf::from("ComponentA.tsx"),
        rel_path: "ComponentA.tsx".to_string(),
        has_ignore: false,
        substantive: vec![
            dry::SubstantiveLine {
                line_no: 10,
                text: "const filtered = items.filter(x => x.active);".to_string(),
            },
            dry::SubstantiveLine {
                line_no: 11,
                text: "const sorted = filtered.sort((a, b) => a.order - b.order);".to_string(),
            },
            dry::SubstantiveLine {
                line_no: 12,
                text: "const paginated = sorted.slice(0, 20);".to_string(),
            },
            dry::SubstantiveLine {
                line_no: 13,
                text: "const totalCount = filtered.length;".to_string(),
            },
            dry::SubstantiveLine {
                line_no: 14,
                text: "const isMaxReached = totalCount >= 100;".to_string(),
            },
            dry::SubstantiveLine {
                line_no: 15,
                text: "return { paginated, totalCount, isMaxReached };".to_string(),
            },
        ],
    };
    let sample_f2 = dry::FileRecord {
        path: PathBuf::from("ComponentB.tsx"),
        rel_path: "ComponentB.tsx".to_string(),
        has_ignore: false,
        substantive: sample_f1.substantive.clone(),
    };
    let empty_whitelist = Whitelist::default();
    let dry_v = dry::detect_dry_duplication(&[sample_f1, sample_f2], 6, &empty_whitelist);
    if !dry_v.is_empty() && dry_v[0].rule_id == "ARCH-DRY-DUPLICATION" {
        passed += 1;
        println!(
            "   ✅ Test {:<24} [{}] - OK",
            "DRY Block Duplication",
            "ARCH-DRY-DUPLICATION".cyan()
        );
    } else {
        println!(
            "   ❌ Test {:<24} [{}] - FAILED",
            "DRY Block Duplication",
            "ARCH-DRY-DUPLICATION".red()
        );
    }

    // ── DRY canaries: precision & recall guards (ARCH-DRY-DUPLICATION) ───
    let dry_logic: [&str; 6] = [
        "let filtered = items.iter().filter(|x| x.active).collect::<Vec<_>>();",
        "let ordered = filtered.iter().map(|x| x.order).collect::<Vec<_>>();",
        "let page = ordered.iter().skip(offset).take(limit).collect::<Vec<_>>();",
        "let total = filtered.len();",
        "let reached = total >= 100;",
        "return (page, total, reached);",
    ];
    let dry_declarative: [&str; 6] = [
        "severity: Severity::Warning,",
        "file_path: display_path.clone(),",
        "line_number: 1,",
        "snippet: format!(\"{}:\", svc_name),",
        "message,",
        "suggestion,",
    ];
    for (label, lines, expect) in [
        ("DRY logic clone", dry_logic, true),
        ("DRY declarative tail", dry_declarative, false),
    ] {
        total += 1;
        let got = dry_has_violation(&lines, &lines);
        if got == expect {
            passed += 1;
            println!(
                "   ✅ Test {:<26} [{}] - OK",
                label,
                "ARCH-DRY-DUPLICATION".cyan()
            );
        } else {
            println!(
                "   ❌ Test {:<26} [{}] - FAILED (got {}, expect {})",
                label,
                "ARCH-DRY-DUPLICATION".red(),
                got,
                expect
            );
        }
    }

    // ── DRY severity canary: mostly-declarative block -> Warning ─────────
    total += 1;
    let dry_mixed: [&str; 6] = [
        "let value = compute(input);",
        "severity: Severity::Warning,",
        "file_path: display_path.clone(),",
        "line_number: 1,",
        "message,",
        "suggestion,",
    ];
    if dry_run(&dry_mixed, &dry_mixed) == Some(Severity::Warning) {
        passed += 1;
        println!(
            "   ✅ Test {:<26} [{}] - OK",
            "DRY severity warning",
            "ARCH-DRY-DUPLICATION".cyan()
        );
    } else {
        println!(
            "   ❌ Test {:<26} [{}] - FAILED",
            "DRY severity warning",
            "ARCH-DRY-DUPLICATION".red()
        );
    }

    // ── AST structural canary (Fase 2): formatting-invariant detection ───
    total += 1;
    let ast_src = "fn lower(p: &std::path::Path) -> String {\n    let ext = p.extension().and_then(|s| s.to_str()).unwrap_or(\"\").to_lowercase();\n    ext\n}\n";
    let ast_units = dry_ast::rust_units(ast_src, 8);
    let ast_files = vec![
        ("CanaryA.rs".to_string(), ast_units.clone()),
        ("CanaryB.rs".to_string(), ast_units),
    ];
    if !dry_ast::detect_ast_duplication(&ast_files, 8).is_empty() {
        passed += 1;
        println!(
            "   ✅ Test {:<26} [{}] - OK",
            "DRY ast structural",
            "ARCH-DRY-DUPLICATION".cyan()
        );
    } else {
        println!(
            "   ❌ Test {:<26} [{}] - FAILED",
            "DRY ast structural",
            "ARCH-DRY-DUPLICATION".red()
        );
    }

    // ── Monorepo Scope Isolation Test (ARCH-SCOPE-ISOLATION) ─────────────
    total += 1;
    let mixed_paths = vec![
        PathBuf::from(
            "/mnt/NVME_PCI/agentic-ai/sumaenimahub/sumaenima-hub/app/frontend-v2/src/App.tsx",
        ),
        PathBuf::from("/mnt/NVME_PCI/agentic-ai/governance/stenio/src/engine.rs"),
    ];
    if let Some(v) = engine::Engine::check_scope_isolation(&mixed_paths) {
        if v.rule_id == "ARCH-SCOPE-ISOLATION" {
            passed += 1;
            println!(
                "   ✅ Test {:<24} [{}] - OK",
                "Scope Isolation",
                "ARCH-SCOPE-ISOLATION".cyan()
            );
        } else {
            println!(
                "   ❌ Test {:<24} [{}] - FAILED",
                "Scope Isolation",
                "ARCH-SCOPE-ISOLATION".red()
            );
        }
    } else {
        println!(
            "   ❌ Test {:<24} [{}] - FAILED",
            "Scope Isolation",
            "ARCH-SCOPE-ISOLATION".red()
        );
    }

    // ── Reconciliation invariants (HB-052): observed reality vs declaration ─
    let rc_catalog = reconcile::Catalog {
        entities: vec![reconcile::DeclaredEntity {
            host: "h".to_string(),
            name: "steniorec".to_string(),
            kind: reconcile::DeclKind::Container,
            purpose_present: true,
            owner_present: true,
            exempt: false,
            line: 1,
        }],
        hosts: vec![("h".to_string(), "100.0.0.1".to_string())],
        skipped_tables: Vec::new(),
        skipped_rows: 0,
    };
    let rc_alias = std::collections::HashMap::new();

    total += 1;
    let rc_ok = vec![reconcile::Observation::observed(
        "h",
        "docker_names",
        &["steniorec"],
    )];
    let (rc_v1, _) = reconcile::reconcile_all(&rc_catalog, "cat.md", &rc_ok, &rc_alias);
    if rc_v1.is_empty() {
        passed += 1;
        println!(
            "   ✅ Test {:<24} [{}] - OK",
            "Reconcile: pair passes",
            "REALITY-UNDECLARED".cyan()
        );
    } else {
        println!(
            "   ❌ Test {:<24} [{}] - FAILED",
            "Reconcile: pair passes",
            "REALITY-UNDECLARED".red()
        );
    }

    total += 1;
    let rc_ghost = vec![reconcile::Observation::observed(
        "h",
        "docker_names",
        &["steniorec", "ghost"],
    )];
    let (rc_v2, _) = reconcile::reconcile_all(&rc_catalog, "cat.md", &rc_ghost, &rc_alias);
    if rc_v2
        .iter()
        .filter(|v| v.rule_id == "REALITY-UNDECLARED")
        .count()
        == 1
    {
        passed += 1;
        println!(
            "   ✅ Test {:<24} [{}] - OK",
            "Reconcile: undeclared",
            "REALITY-UNDECLARED".cyan()
        );
    } else {
        println!(
            "   ❌ Test {:<24} [{}] - FAILED",
            "Reconcile: undeclared",
            "REALITY-UNDECLARED".red()
        );
    }

    total += 1;
    let rc_none: Vec<reconcile::Observation> =
        vec![reconcile::Observation::observed("h", "docker_names", &[])];
    let (rc_v3, _) = reconcile::reconcile_all(&rc_catalog, "cat.md", &rc_none, &rc_alias);
    if rc_v3.iter().any(|v| v.rule_id == "DECLARATION-STALE") {
        passed += 1;
        println!(
            "   ✅ Test {:<24} [{}] - OK",
            "Reconcile: stale",
            "DECLARATION-STALE".cyan()
        );
    } else {
        println!(
            "   ❌ Test {:<24} [{}] - FAILED",
            "Reconcile: stale",
            "DECLARATION-STALE".red()
        );
    }

    total += 1;
    let rc_policy = reconcile::parse_policy_grants(
        r#"{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}"#,
    );
    let rc_underivable = rc_policy
        .ok()
        .map(|grants| {
            reconcile::check_policy(
                &grants,
                &std::collections::BTreeSet::new(),
                &reconcile::RouteIndex::default(),
                "policy.hujson",
            )
        })
        .map(|v| v.iter().any(|x| x.rule_id == "POLICY-UNDERIVABLE"))
        .unwrap_or(false);
    if rc_underivable {
        passed += 1;
        println!(
            "   ✅ Test {:<24} [{}] - OK",
            "Reconcile: policy",
            "POLICY-UNDERIVABLE".cyan()
        );
    } else {
        println!(
            "   ❌ Test {:<24} [{}] - FAILED",
            "Reconcile: policy",
            "POLICY-UNDERIVABLE".red()
        );
    }

    println!();
    if passed == total {
        println!(
            "{}",
            format!(
                "✨ Self-test suite passed successfully! ({}/{} synthetic test suites valid)",
                passed, total
            )
            .green()
            .bold()
        );
    } else {
        println!(
            "{}",
            format!("❌ Self-test failure ({}/{} passed)", passed, total)
                .red()
                .bold()
        );
        std::process::exit(1);
    }
    println!();
    Ok(())
}

/// The gate's prose report and its JSON document are the same finding set: text and JSON are
/// rendered from it here — a flag that changes nothing about the output is refused, not ignored.
fn run_quality_gate(
    args: &Args,
    request: &pipeline::Request,
    prepared: pipeline::Prepared,
) -> Result<()> {
    // GB-703: `--json` is answered, never ignored. The banner and the numbered prose belong to the
    // text report; the JSON run prints one document and nothing else.
    if !args.json {
        baseline::print_banner(concat!(
            "StenioSentinel Quality Gate (v",
            env!("CARGO_PKG_VERSION"),
            ") — Rigorous Pre-Delivery Inspection"
        ));
        println!(
            "{}",
            "🛡️  Executing holistic zero-tolerance audit for task release...\n".white()
        );
    }

    let report = match pipeline::run_prepared(request, prepared) {
        Ok(outcome) => outcome.report,
        Err(e) => refuse(&e),
    };
    let blocker_errors = pipeline::blockers(&report.violations);
    // Low logic-density duplication is surfaced but does not block delivery.
    let dry_warnings = report
        .violations
        .iter()
        .filter(|v| v.rule_id == "ARCH-DRY-DUPLICATION" && v.severity == Severity::Warning)
        .count();

    if args.json {
        let document = gate_json(&report, dry_warnings);
        println!("{}", serde_json::to_string_pretty(&document)?);
        if !blocker_errors.is_empty() {
            std::process::exit(1);
        }
        return Ok(());
    }

    if blocker_errors.is_empty() {
        baseline::print_banner_green(
            "🎉 [GATE PASSED] Congratulations! Code is 100% compliant with rules.",
        );
        println!(
            "   • {} files audited successfully.",
            report.total_files_scanned
        );
        println!("   • Zero blocking errors.");
        println!("   • Zero stubs or placeholders detected.");
        println!("   • Zero silenced tests.");
        if dry_warnings == 0 {
            println!("   • Zero code duplication (100% DRY).");
        } else {
            println!(
                "   • Zero blocking duplication; {} non-blocking DRY warning(s).",
                dry_warnings
            );
        }
        println!("   • Zero leftover test artifacts.");
        println!();
        println!(
            "{}",
            "✨ Task is formally APPROVED for delivery to user with full quality assurance!"
                .green()
                .bold()
        );
        println!();
        return Ok(());
    }

    // If there are any blocking errors
    baseline::print_banner_red("🛑 [GATE REJECTED] Delivery Blocked by StenioSentinel!");
    println!(
        "{}",
        format!(
            "AI agent is NOT allowed to complete the task. Found {} blocking violation(s):\n",
            blocker_errors.len()
        )
        .red()
    );

    for (idx, err) in blocker_errors.iter().enumerate() {
        println!("   {}. {}", idx + 1, err);
    }

    println!();
    println!(
        "{}",
        "💡 MANDATORY INSTRUCTIONS FOR AI AGENT:".yellow().bold()
    );
    println!("   1. You MUST fix every violation listed above before finishing.");
    println!("   2. Run 'stenio --explain <RULE_ID>' to view compliant code and remediation.");
    println!(
        "   3. It is STRICTLY FORBIDDEN to bypass errors by disabling tests, adding stubs, or suppressing rules."
    );
    println!("   4. Re-run 'stenio --gate' until receiving [GATE PASSED].");
    println!();

    std::process::exit(1);
}

/// The gate's finding set as one JSON document: the blocking violations the text report numbers,
/// one for one, plus totals per rule and per class, so two runs are compared without reading prose
/// (GB-703).
fn gate_json(report: &engine::ScanReport, dry_warnings: usize) -> serde_json::Value {
    let blocking: Vec<&Violation> = report
        .violations
        .iter()
        .filter(|v| v.severity == Severity::Error)
        .collect();
    let mut per_rule: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    let mut per_class: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    for v in &blocking {
        *per_rule.entry(v.rule_id.as_str()).or_insert(0) += 1;
        *per_class.entry(rule::class_of(&v.rule_id)).or_insert(0) += 1;
    }
    serde_json::json!({
        "gate": if blocking.is_empty() { "passed" } else { "rejected" },
        "files_scanned": report.total_files_scanned,
        "blocking": blocking.len(),
        "dry_warnings": dry_warnings,
        "violations": blocking,
        "totals_per_rule": per_rule,
        "totals_per_class": per_class,
    })
}

/// `--scope frappe`: prints the findings of the Frappe rules and returns the exit code.
fn run_frappe_scope(args: &Args, request: &pipeline::Request, prepared: pipeline::Prepared) -> i32 {
    let fc = prepared.config.frappe.clone().unwrap_or_default();
    if args.list {
        for (id, name, sev) in frappe::rule_table() {
            println!(
                "{:<30} {:<6} {}",
                id,
                if sev == Severity::Error {
                    "ERROR"
                } else {
                    "WARN"
                },
                name
            );
        }
        return 0;
    }
    // GB-703: the banner belongs to the text report; a JSON run prints the document and nothing else.
    if !args.json {
        baseline::print_banner("StenioSentinel - scope frappe");
    }
    if args.fix {
        match frappe::desk::fix::apply(&args.path, &fc) {
            Ok(changes) => {
                let mut said = String::new();
                for line in &changes {
                    said.push_str(&format!("{} {line}\n", "FIXED".green().bold()));
                }
                said.push_str(&format!("frappe fix: {} change(s)", changes.len()));
                // GB-703: a JSON run owns stdout, so the fix narrative goes to stderr.
                if args.json {
                    eprintln!("{said}");
                } else {
                    println!("{said}");
                }
            }
            Err(e) => {
                eprintln!("{} {}", "ERROR".red().bold(), e);
                return 2;
            }
        }
    }
    let violations = match pipeline::run_prepared(request, prepared) {
        Ok(outcome) => outcome.report.violations,
        Err(e) => {
            eprintln!("{} {}", "ERROR".red().bold(), e);
            return 2;
        }
    };
    if args.json {
        match serde_json::to_string_pretty(&violations) {
            Ok(document) => println!("{document}"),
            Err(e) => {
                eprintln!("{} {e}", "ERROR".red().bold());
                return 2;
            }
        }
    } else {
        for v in &violations {
            let sev = if v.severity == Severity::Error {
                "ERROR".red().bold()
            } else {
                "WARN".yellow().bold()
            };
            println!(
                "{} [{}] {}:{} {}",
                sev,
                v.rule_id.cyan(),
                v.file_path,
                v.line_number,
                v.message
            );
        }
        for (id, _, _) in frappe::rule_table() {
            let n = violations.iter().filter(|v| v.rule_id == *id).count();
            println!("  {:<30} {}", id, n);
        }
    }
    let errors = violations
        .iter()
        .filter(|v| v.severity == Severity::Error)
        .count();
    let summary = format!(
        "{} error(s), {} warning(s)",
        errors,
        violations.len() - errors
    );
    // GB-703: in the JSON run the document is the only thing on stdout; the counts go to stderr.
    if args.json {
        eprintln!("{summary}");
    } else {
        println!("{summary}");
    }
    i32::from(errors > 0 && !args.advisory)
}

/// The linked queues are audited here only when no homelab audit already covers them.
fn should_audit_queues(vault: bool, homelab: bool, tag: Option<&str>) -> bool {
    vault && !homelab && tag.is_none_or(|t| t == "doc")
}

/// A request the engine cannot honour: nothing was judged, so the exit code is the usage one.
fn refuse(reason: &str) -> ! {
    eprintln!("stenio: {reason}");
    std::process::exit(2);
}

/// The modes that print a human report and hold no JSON document, so `--json` on one of them is
/// refused rather than ignored (GB-703). The order is the order of `main`'s dispatch: the first
/// flag that decides the output wins.
fn prose_only_mode(args: &Args) -> Option<&'static str> {
    let modes: &[(bool, &str)] = &[
        (args.deploy.is_some(), "--deploy"),
        (args.explain.is_some(), "--explain"),
        (args.learn.is_some(), "--learn"),
        (args.health, "--health"),
        (args.gaming, "--gaming"),
        (args.mesh, "--mesh"),
        (args.ports, "--ports"),
        (args.tools, "--tools"),
        (args.typegen, "--typegen"),
        (args.context, "--context"),
        (args.clean.is_some(), "--clean"),
        (args.pre_commit.is_some(), "--pre-commit"),
        (args.guardian, "--guardian"),
        (args.backlog_new.is_some(), "--backlog-new"),
        (args.next_id.is_some(), "--next-id"),
        (args.backlog || args.search.is_some(), "--backlog"),
        (
            args.graph || args.graph_orphans || args.graph_dot,
            "--graph",
        ),
        (args.semantic.is_some(), "--semantic"),
        (args.docker, "--docker"),
        (args.dry, "--dry"),
        (args.watch, "--watch"),
        (args.mcp, "--mcp"),
        (args.mcp_sse, "--mcp-sse"),
        (args.list, "--list"),
        (args.self_test, "--self-test"),
    ];
    modes.iter().find(|(set, _)| *set).map(|(_, name)| *name)
}

/// `stenio config show [--path DIR] [--config FILE]`.
fn run_config_cli(argv: &[String]) -> i32 {
    let value = |flag: &str| {
        argv.iter()
            .position(|a| a == flag)
            .and_then(|i| argv.get(i + 1))
            .map(PathBuf::from)
    };
    let known = argv.first().map(String::as_str) == Some("show")
        && argv[1..]
            .iter()
            .step_by(2)
            .all(|a| a == "--path" || a == "--config")
        && argv.len() % 2 == 1;
    if matches!(argv, [flag] if flag == "--help" || flag == "-h") {
        println!("usage: stenio config show [--path <dir>] [--config <file>]");
        return 0;
    }
    if !known {
        eprintln!("usage: stenio config show [--path <dir>] [--config <file>]");
        return 2;
    }
    let root = value("--path").unwrap_or_else(|| PathBuf::from("."));
    match config_schema::show(&root, value("--config").as_deref()) {
        Ok(text) => {
            print!("{text}");
            match hub::config::Config::load() {
                Ok(hub_config) => {
                    let source = hub::config::Config::override_file().map_or_else(
                        || "embedded hub declaration".to_string(),
                        |p| p.display().to_string(),
                    );
                    // A served ledger applies the declaration of its own host.
                    print!("{}", hub_config.quota.describe(&source));
                    0
                }
                Err(e) => {
                    eprintln!("{e}");
                    2
                }
            }
        }
        Err(e) => {
            eprintln!("stenio: {e}");
            2
        }
    }
}

fn print_rule_list(rules: &[Rule]) {
    baseline::print_banner("StenioKernel — Active Rules & Automata Catalog");
    println!(
        "{:<26} {:<10} {:<8} {:<14} {}",
        "RULE ID".bold(),
        "TAG".bold(),
        "SEV".bold(),
        "EXTENSIONS".bold(),
        "NAME".bold()
    );
    println!(
        "{}",
        "──────────────────────────────────────────────────────────────────────────────".dimmed()
    );
    for r in rules {
        let sev_str = match r.severity {
            Severity::Error => "ERROR".red().bold(),
            Severity::Warning => "WARN ".yellow().bold(),
        };
        let exts = r.file_extensions.join(", ");
        println!(
            "{:<26} {:<10} {:<8} {:<14} {}",
            r.id.cyan().bold(),
            r.tag.yellow(),
            sev_str,
            format!("[{}]", exts).dimmed(),
            r.name
        );
    }
    println!();
    println!("Total active rules: {}", rules.len().to_string().bold());
    println!();
}

/// A reader that closes the pipe (`| head`, `| rg -q`) ends the run quietly instead of
/// panicking. The status stays non zero (128 + SIGPIPE), so a cut report is never a pass.
fn end_quietly_on_a_closed_pipe() {
    let report = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let said = info
            .payload()
            .downcast_ref::<String>()
            .map(String::as_str)
            .unwrap_or_default();
        if said.starts_with("failed printing to std") && said.contains("Broken pipe") {
            std::process::exit(141);
        }
        report(info);
    }));
}

/// Dispatch of the whole command line: `stenio` called as a library.
///
/// The binary in `src/main.rs` is a wrapper around this function, nothing else.
pub fn run() -> Result<()> {
    end_quietly_on_a_closed_pipe();
    let mut argv: Vec<String> = std::env::args().collect();
    if let Some(code) = cli_help::announce(&argv) {
        std::process::exit(code);
    }
    if argv.get(1).map(String::as_str) == Some("backlog")
        && argv.get(2).map(String::as_str) == Some("close")
    {
        let mut rest = vec!["stenio backlog close".to_string()];
        rest.extend_from_slice(&argv[3..]);
        std::process::exit(backlog::close::run_cli(&rest))
    }
    if argv.get(1).map(String::as_str) == Some("backlog")
        && argv.get(2).map(String::as_str) == Some("close-from-pr")
    {
        let mut rest = vec!["stenio backlog close-from-pr".to_string()];
        rest.extend_from_slice(&argv[3..]);
        std::process::exit(backlog::close_from_pr::run_cli(&rest))
    }
    if argv.get(1).map(String::as_str) == Some("backlog")
        && argv.get(2).map(String::as_str) == Some("close-wave")
    {
        let mut rest = vec!["stenio backlog close-wave".to_string()];
        rest.extend_from_slice(&argv[3..]);
        std::process::exit(backlog::close_wave::run_cli(&rest))
    }
    if argv.get(1).map(String::as_str) == Some("backlog")
        && argv.get(2).map(String::as_str) == Some("covers")
    {
        let mut rest = vec!["stenio backlog covers".to_string()];
        rest.extend_from_slice(&argv[3..]);
        std::process::exit(backlog::covers::run_cli(&rest))
    }
    if argv.get(1).map(String::as_str) == Some("backlog")
        && argv.get(2).map(String::as_str) == Some("note")
    {
        let mut rest = vec!["stenio backlog note".to_string()];
        rest.extend_from_slice(&argv[3..]);
        std::process::exit(backlog::note::run_cli(&rest))
    }
    if argv.get(1).map(String::as_str) == Some("backlog")
        && argv.get(2).map(String::as_str) == Some("repair-text")
    {
        let mut rest = vec!["stenio backlog repair-text".to_string()];
        rest.extend_from_slice(&argv[3..]);
        std::process::exit(backlog::repair_text::run_cli(&rest))
    }
    if argv.get(1).map(String::as_str) == Some("backlog")
        && argv.get(2).map(String::as_str) == Some("set-state")
    {
        let mut rest = vec!["stenio backlog set-state".to_string()];
        rest.extend_from_slice(&argv[3..]);
        std::process::exit(backlog::set_state::run_cli(&rest))
    }
    if argv.get(1).map(String::as_str) == Some("backlog")
        && argv.get(2).map(String::as_str) == Some("reopen")
    {
        let mut rest = vec!["stenio backlog reopen".to_string()];
        rest.extend_from_slice(&argv[3..]);
        std::process::exit(backlog::reopen::run_cli(&rest))
    }
    if argv.get(1).map(String::as_str) == Some("backlog")
        && argv.get(2).map(String::as_str) == Some("ghost")
    {
        let mut rest = vec!["stenio backlog ghost".to_string()];
        rest.extend_from_slice(&argv[3..]);
        std::process::exit(backlog::ghost::run_cli(&rest))
    }
    if argv.get(1).map(String::as_str) == Some("backlog")
        && argv.get(2).map(String::as_str) == Some("drift")
    {
        let mut rest = vec!["stenio backlog drift".to_string()];
        rest.extend_from_slice(&argv[3..]);
        std::process::exit(backlog::drift::run_cli(&rest))
    }
    if argv.get(1).map(String::as_str) == Some("backlog")
        && let Some(command @ ("verify" | "adopt")) = argv.get(2).map(String::as_str)
    {
        let mut rest = vec![format!("stenio backlog {command}")];
        rest.extend_from_slice(&argv[3..]);
        std::process::exit(backlog::outside::run_cli(command, &rest))
    }
    if argv.get(1).map(String::as_str) == Some("backlog") {
        argv[1] = "--backlog".to_string(); // `stenio backlog --next-id MB`
        // GB-031: the documented subcommand form defaults --path to the vault root, so it works
        // from any directory instead of failing with "queue GB not found under .".
        if !argv
            .iter()
            .skip(2)
            .any(|a| a == "--path" || a.starts_with("--path="))
        {
            argv.push("--path".to_string());
            argv.push(opportunity::vault_root(None).display().to_string());
        }
    }
    if argv.get(1).map(String::as_str) == Some("preflight") {
        argv[1] = "pre-release".to_string(); // `stenio preflight --repo R` = `pre-release --static-only`
        argv.push("--static-only".to_string());
    }
    if let Some(code) = secrets_suite::dispatch(&argv) {
        std::process::exit(code);
    }
    match argv.get(1).map(String::as_str) {
        Some("acl") => std::process::exit(acl::run_cli(&argv[1..])),
        Some("backups") => {
            let mut rest = vec!["stenio backups".to_string()];
            rest.extend_from_slice(&argv[2..]);
            std::process::exit(hostops::backup_src_coverage::run_cli(&rest))
        }
        Some("binary-parity") => std::process::exit(parity::run_binary_parity(&argv[1..])),
        Some("drift") => std::process::exit(parity::run_drift(&argv[1..])),
        Some("catalogue") => std::process::exit(catalogue::run_cli(&argv[2..])),
        Some("verify-release") => std::process::exit(verify_release::run_cli(&argv[1..])),
        Some("verify-host") => std::process::exit(verify_host::run_cli(&argv[1..])),
        Some("language") => std::process::exit(docrules::english_debt::run_cli(&argv[2..])),
        Some("hostops") => std::process::exit(hostops::run_cli(&argv[2..])),
        Some("frappe-drift") => std::process::exit(frappe_drift::run_cli(&argv[1..])),
        Some("frappe-cabal") => std::process::exit(frappe_cabal::run_cli(&argv[1..])),
        Some("secrets-guard") => {
            let mut rest = vec!["stenio secrets-guard".to_string()];
            rest.extend_from_slice(&argv[2..]);
            std::process::exit(secrets_guard::run_cli(&rest))
        }
        Some("pre-release") => std::process::exit(pre_release::run_cli(&argv[1..])),
        Some("release-bump") => std::process::exit(release_bump::run_cli(&argv[1..])),
        Some("release-engine") => std::process::exit(release_engine::run_cli(&argv[1..])),
        Some("compare-engines") => {
            let mut rest = vec!["stenio compare-engines".to_string()];
            rest.extend_from_slice(&argv[2..]);
            std::process::exit(compare_engines::run_cli(&rest))
        }
        Some("hub") => std::process::exit(match std::env::var(isolate::IPC_ENV) {
            // Inside `stenio run` the ledger is reached through the supervisor.
            Ok(ipc) => isolate::forward_hub(&ipc, &argv[2..]),
            Err(_) => hub::cli::run_cli(&argv[2..]),
        }),
        Some("run") => std::process::exit(isolate::run_cli(&argv[2..])),
        // Their state lives on the host; from the empty home of a sandbox they would answer
        // with nothing and look like facts.
        Some(host @ ("dispatch" | "digest")) if std::env::var_os(isolate::IPC_ENV).is_some() => {
            eprintln!(
                "refused: `stenio {host}` reads the host, which a sandbox cannot see. Say that its state is unknown here; the owner runs it on the host."
            );
            std::process::exit(1)
        }
        Some("digest") => std::process::exit(hub::digest::run_cli(&argv[2..])),
        Some("dispatch") => std::process::exit(hub::dispatch::run_cli(&argv[2..])),
        Some("sentinel") => {
            let mut rest = vec!["stenio sentinel".to_string()];
            rest.extend_from_slice(&argv[2..]);
            std::process::exit(sentinel::run_cli(&rest))
        }
        Some("gate")
            if std::env::var_os(isolate::IPC_ENV).is_some()
                && argv.get(2).map(String::as_str) == Some("report") =>
        {
            eprintln!("refused: the gate audit is the host's and is not visible inside a sandbox.");
            std::process::exit(1)
        }
        Some("gate-audit") => std::process::exit(hub::gate_audit::cli(&argv[2..])),
        Some("gate") => {
            let mut rest = vec!["stenio gate".to_string()];
            rest.extend_from_slice(&argv[2..]);
            std::process::exit(gate::run_cli(&rest))
        }
        Some("sweep") => {
            let mut rest = vec!["stenio sweep".to_string()];
            rest.extend_from_slice(&argv[2..]);
            std::process::exit(sweep::run_cli(&rest))
        }
        Some("opportunity") => {
            // `stenio opportunity add ...` and `stenio opportunity --help` share one parser;
            // anything else falls through to the same usage error.
            let tail = if argv.get(2).map(String::as_str) == Some("add") {
                &argv[3..]
            } else {
                &argv[2..]
            };
            let mut rest = vec!["stenio opportunity add".to_string()];
            rest.extend_from_slice(tail);
            std::process::exit(opportunity::run_cli(&rest))
        }
        _ => {}
    }
    if argv.get(1).map(String::as_str) == Some("config") {
        std::process::exit(run_config_cli(&argv[2..]));
    }
    let args = Args::parse_from(&argv);

    // GB-703: a flag that is accepted and ignored is worse than one that errors — the caller
    // cannot tell whether the output it reads is a JSON document. Every mode that prints prose
    // refuses `--json` here; `--gate`, `--reconcile`, `--scope frappe` and the main scan answer it.
    if args.json
        && let Some(mode) = prose_only_mode(&args)
    {
        refuse(&format!(
            "--json is not supported with {mode}: that mode prints a human report and emits no JSON document, so the flag is refused instead of silently ignored (GB-703)."
        ));
    }

    // GB-165/GB-196: `--path release.sh` alone judges the order of that one script.
    if argv.len() <= 3
        && let Some(code) = release_file_gate::run_path(&args.path)
    {
        std::process::exit(code);
    }

    // ── Modo Deploy Automatizado (--deploy [target]) ────────────────────────
    if let Some(ref target) = args.deploy {
        match target.as_str() {
            "front" | "frontend" => {
                deploy::execute_front_deploy(&args.path, true)?;
                return Ok(());
            }
            "sync" | "sync-front" => {
                deploy::execute_front_deploy(&args.path, false)?;
                return Ok(());
            }
            other => {
                eprintln!(
                    "{} Unknown deploy target: '{}'. Available options: 'front' (build + sync), 'sync' (sync without build).",
                    "⚠️".yellow(),
                    other
                );
                std::process::exit(1);
            }
        }
    }

    // ── Rule Explanation Mode (--explain [RULE_ID]) ───────────────────────
    if let Some(ref rule_target) = args.explain {
        if rule_target == "all" || rule_target.is_empty() {
            println!("{}", explain::list_all_explanations());
        } else if let Some(exp) = explain::get_explanation(rule_target) {
            println!("{}", explain::format_explanation_cli(exp));
        } else {
            eprintln!(
                "{} No explanation found for rule '{}'.",
                "⚠️".yellow(),
                rule_target
            );
            println!("{}", explain::list_all_explanations());
            std::process::exit(1);
        }
        return Ok(());
    }

    // ── Learn mode: learn a new rule and persist it in steniocheck.toml ──
    if let Some(ref payload) = args.learn {
        if let Err(e) = learner::handle_learn(&args.path, payload) {
            refuse(&format!("--learn: {e:#}"));
        }
        return Ok(());
    }

    // ── Modo Raio-X de Infraestrutura (--health) ───────────────────────────
    if args.health {
        health::run_system_health()?;
        return Ok(());
    }

    // ── Modo Raio-X de Gaming Health (--gaming) ────────────────────────────
    if args.gaming {
        gaming::run_gaming_health()?;
        return Ok(());
    }

    // ── Modo Malha Tailscale Homelab (--mesh) ──────────────────────────────
    if args.mesh {
        let rt = tokio::runtime::Runtime::new()?;
        let start = std::time::Instant::now();
        let results = rt.block_on(mesh::audit_tailscale_mesh());
        mesh::print_mesh_report(&results, start.elapsed());
        return Ok(());
    }

    // ── Port Gatekeeper & Attack Surface Mode (--ports) ───────────────────
    if args.ports {
        let rt = tokio::runtime::Runtime::new()?;
        rt.block_on(ports::run_ports_audit(&args.path))?;
        return Ok(());
    }

    // ── Reconciliation Mode (--reconcile) ──────────────────────────────────
    //
    // Compares observed reality (read-only probes on the hosts, driven by the
    // `sources.toml` manifest) against the declared documents (the service
    // catalogue and the Tailscale policy). Emits REALITY-UNDECLARED,
    // DECLARATION-STALE, PURPOSE-MISSING and POLICY-UNDERIVABLE. Unreadable
    // sources are reported as skipped, never as violations.
    if args.reconcile {
        reconcile::run_reconcile(&args.path, args.sources.as_deref(), args.json)?;
        return Ok(());
    }

    // ── Operation Tools Mode (--tools) ──────────────────────────────────────
    //
    // Cross-checks tools installed in `/usr/local/bin` across homelab hosts
    // with versioned scripts in `provisioning/`. Source of truth is
    // `install-homelab-tools.sh`.
    if args.tools {
        tools::run_tools_audit(&args.path)?;
        return Ok(());
    }

    // ── Automated Rust → TypeScript Typegen Mode (--typegen) ──────────────
    if args.typegen {
        let target_dir = if args.path.join("app/frontend-v2").is_dir() {
            args.path.clone()
        } else if PathBuf::from("/mnt/NVME_PCI/homelab/sumaenimahub/sumaenima-hub").is_dir() {
            PathBuf::from("/mnt/NVME_PCI/homelab/sumaenimahub/sumaenima-hub")
        } else if PathBuf::from("/mnt/NVME_PCI/agentic-ai/sumaenimahub/sumaenima-hub").is_dir() {
            PathBuf::from("/mnt/NVME_PCI/agentic-ai/sumaenimahub/sumaenima-hub")
        } else {
            args.path.clone()
        };
        typegen::generate_typescript_bindings(&target_dir)?;
        return Ok(());
    }

    // ── LLM Knowledge Context Engine Mode (--context) ─────────────────────
    if args.context {
        context::generate_llm_context(&args.path);
        return Ok(());
    }

    // ── Smart Cleanup & Repository Hygiene Mode (--clean) ─────────────────
    if let Some(ref mode) = args.clean {
        let rep = clean::run_clean(&args.path, mode, args.dry_run)?;
        clean::print_clean_report(&rep);
        return Ok(());
    }

    // ── Pre-Commit Hook Mode (--pre-commit install / check) ───────────────
    if let Some(ref action) = args.pre_commit {
        match action.as_str() {
            "install" => {
                install_pre_commit_hook(&args.path)?;
                return Ok(());
            }
            "check" => {
                // Continue execution in diff mode with staged target
            }
            other => {
                eprintln!(
                    "Unknown action for --pre-commit: '{}'. Use 'install' or 'check'.",
                    other
                );
                std::process::exit(1);
            }
        }
    }

    // ── Guardian Anti-Tampering & Self-Preservation Mode (--guardian) ────────
    if args.guardian {
        let stenio_src = guardian::guardian_src_for_cli(&args.path);
        let rep = audit_stenio_integrity(&stenio_src);
        baseline::print_banner(
            "StenioSentinel — Guardian: Cryptographic Self-Defense & Anti-Tampering",
        );
        for m in &rep.messages {
            println!("   {}", m);
        }
        if !rep.tamper_alerts.is_empty() {
            println!();
            for a in &rep.tamper_alerts {
                println!("   {}", a.red().bold());
            }
        }
        println!();
        let code = guardian::exit_code(&rep);
        if code != 0 {
            std::process::exit(code);
        }
        return Ok(());
    }

    // ── Backlog scaffolder (--backlog-new <PREFIX> --path <dir>) ────────────
    if let Some(prefix) = args.backlog_new.as_deref() {
        match backlog::scaffold_queue(prefix, &args.path, args.backlog_name.as_deref()) {
            Ok(files) => {
                for file in &files {
                    println!("   ✅ created {}", file.display());
                }
                println!(
                    "   ℹ️ Register the queue in governance/stenio/backlog-queues.toml (name, prefix = \"{prefix}\", dir) and rebuild the engine."
                );
                return Ok(());
            }
            Err(reason) => {
                eprintln!("   ✗ {reason}");
                std::process::exit(2);
            }
        }
    }

    // ── Backlog Mode (--backlog [--search <term>]) ──────────────────────────
    //
    // Prints the active queue; with --search it greps the queue **and** the archive, so a
    // recurring problem is visible before it becomes a new item.
    if let Some(prefix) = args.next_id.as_deref() {
        match backlog::next_id(&args.path, prefix) {
            Ok(id) => println!("{id}"),
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
        return Ok(());
    }
    if args.backlog && args.fix {
        let (changed, manual) = backlog::fix_drift(&args.path);
        println!(
            "DOC-BACKLOG-DRIFT fix: {changed} document(s) updated, {} need a human",
            manual.len()
        );
        for m in &manual {
            println!("  manual: {m}");
        }
        return Ok(());
    }
    if args.summary {
        match backlog::summary::report(&args.path) {
            Ok(lines) => lines.iter().for_each(|line| println!("{line}")),
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
        return Ok(());
    }
    if args.backlog || args.search.is_some() {
        backlog::run_backlog_report(&args.path, args.search.as_deref());
        return Ok(());
    }

    // ── Knowledge Graph Mode (--graph [--graph-orphans] [--graph-dot]) ──────
    if args.graph || args.graph_orphans || args.graph_dot {
        let (vault_graph, analysis) = graph::build_vault_graph(&args.path);
        if args.graph_dot {
            print!("{}", graph::export_dot(&vault_graph));
        } else {
            graph::print_graph_report(&analysis, args.graph_orphans);
        }
        return Ok(());
    }

    // ── Semantic Search Mode (--semantic <QUERY> [--top-k <N>]) ─────────────
    if let Some(ref query) = args.semantic {
        semantic::run_semantic_search(&args.path, query, args.top_k);
        return Ok(());
    }

    // ── Docker Live Drift Inspector (--docker, --docker-drift) ─────────────
    if args.docker {
        let rt = tokio::runtime::Runtime::new()?;
        match rt.block_on(docker::audit_docker_live()) {
            Ok(report) => {
                docker::print_docker_report(&report);
                let error_count = report
                    .violations
                    .iter()
                    .filter(|v| v.severity == docker::DockerSeverity::Error)
                    .count();
                if error_count > 0 && !args.advisory {
                    std::process::exit(1);
                }
            }
            Err(e) => {
                eprintln!("❌ Docker Sentinel failed: {}", e);
                eprintln!(
                    "💡 Ensure Docker daemon is running and user has permission to access /var/run/docker.sock"
                );
                std::process::exit(1);
            }
        }
        return Ok(());
    }

    if (args.gate || args.dry) && (args.tag.is_some() || args.only.is_some() || args.diff.is_some())
    {
        refuse("--gate and --dry judge the whole tree: --tag, --only and --diff do not apply");
    }

    if (args.gate || args.dry) && (args.tag.is_some() || args.only.is_some() || args.diff.is_some())
    {
        refuse("--gate and --dry judge the whole tree: --tag, --only and --diff do not apply");
    }

    let request = pipeline::Request {
        path: args.path.clone(),
        path_explicit: argv
            .iter()
            .any(|a| a == "--path" || a.starts_with("--path=")),
        scope: args.scope.clone(),
        tag: args.tag.as_ref().map(|t| t.to_lowercase()),
        only: args.only.clone(),
        fast: args.fast,
        diff: if args.pre_commit.as_deref() == Some("check") {
            Some("staged".to_string())
        } else {
            args.diff.clone()
        },
        fix: args.fix,
        history: args.history,
        config: args.config.clone(),
        gate: args.gate,
    };
    let prepared = match pipeline::prepare(&request) {
        Ok(prepared) => prepared,
        Err(e) => refuse(&e),
    };
    if prepared.declared_scope.eq_ignore_ascii_case("frappe") {
        std::process::exit(run_frappe_scope(&args, &request, prepared));
    }

    // ── Pre-Delivery Quality Gate Mode (--gate) ─────────────────────────────
    if args.gate {
        run_quality_gate(&args, &request, prepared)?;
        return Ok(());
    }

    let whitelist = match Whitelist::load_from_file(
        &args.path.join(".steniocheck-whitelist-registry.json"),
        &args.path,
    ) {
        Ok(whitelist) => whitelist,
        Err(e) => refuse(&e),
    };

    // ── DRY Principle Detector Mode (--dry) ─────────────────────────────────
    if args.dry {
        let (violations, files_count, duration) = scan_dry_directory(&args.path, 6, &whitelist);
        print_dry_report(&violations, files_count, duration);
        if !violations.is_empty() && !args.advisory {
            std::process::exit(1);
        }
        return Ok(());
    }

    // ── MCP Server Mode (JSON-RPC 2.0 stdio protocol for OpenCode, Antigravity, Claude) ──
    if args.mcp {
        mcp::run_mcp_server(&args.path, whitelist)?;
        return Ok(());
    }

    // ── MCP Server SSE Mode (HTTP Server-Sent Events for remote agents) ──
    if args.mcp_sse {
        let rt = tokio::runtime::Runtime::new()?;
        rt.block_on(mcp_server::start_mcp_sse_server(
            args.path,
            &args.mcp_host,
            args.mcp_port,
            whitelist,
        ))?;
        return Ok(());
    }

    // ── Real-Time Watchdog Mode (--watch with inotify) ────────────────────
    if args.watch {
        let engine = Engine::new(prepared.rules, whitelist)?;
        watch::start_watch_mode(
            &args.path,
            &engine,
            request.tag.as_deref(),
            request.only.as_deref(),
        )?;
        return Ok(());
    }

    // ── Rules Catalog Listing Mode (--list) ───────────────────────────────
    if args.list {
        print_rule_list(&prepared.rules);
        return Ok(());
    }

    // ── Self-Test Mode (--self-test) ──────────────────────────────────────
    if args.self_test {
        // GB-303: every fixture writes under `std::env::temp_dir()`, so the run happens in a
        // child whose TMPDIR is private to it. The parent removes the tree even when the child
        // panics, aborts or is signalled.
        if !selftest_scratch::in_child() {
            std::process::exit(selftest_scratch::run_isolated(&argv, args.verbose));
        }
        run_self_tests(&prepared.rules)?;
        return Ok(());
    }

    let pipeline::Outcome {
        report,
        rules_run,
        scan_target,
        sections,
    } = match pipeline::run_prepared(&request, prepared) {
        Ok(outcome) => outcome,
        Err(e) => refuse(&e),
    };

    // A full scan that selected nothing proves nothing.
    if report.total_files_scanned == 0 && !args.fast && request.diff.is_none() {
        eprintln!(
            "stenio: nothing judged: no file was selected under {}",
            args.path.display()
        );
        std::process::exit(2);
    }

    // `--fix` that could not write fails the run in every mode.
    let fix_failed = report
        .violations
        .iter()
        .any(|v| v.rule_id == engine::FIX_FAILED_ID);
    // GB-306: an ERROR fails the run in every scope and selection; advisory mode is explicit.
    let blocking = !args.advisory;
    let strict_exit = fix_failed || (blocking && report.error_count > 0);

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        if strict_exit {
            std::process::exit(1);
        }
        return Ok(());
    }

    if args.compact {
        for v in &report.violations {
            let sev = crate::util::severity_label(v.severity);
            if let Some(ref sug) = v.suggestion {
                println!(
                    "[{}] {}:{}: [{}] {} - {} (💡 {})",
                    sev, v.file_path, v.line_number, v.rule_id, v.rule_name, v.message, sug
                );
            } else {
                println!(
                    "[{}] {}:{}: [{}] {} - {}",
                    sev, v.file_path, v.line_number, v.rule_id, v.rule_name, v.message
                );
            }
        }
        println!(
            "{}",
            compact_summary(
                rules_run,
                report.total_files_scanned,
                report.error_count,
                report.warning_count,
                blocking || fix_failed,
            )
        );
        if report.total_files_skipped > 0 {
            println!(
                "stenio: skipped={} (listed above, not judged)",
                report.total_files_skipped
            );
        }
        if strict_exit {
            std::process::exit(1);
        }
        return Ok(());
    }

    if args.github_format {
        for v in &report.violations {
            let level = match v.severity {
                Severity::Error => "error",
                Severity::Warning => "warning",
            };
            if let Some(ref sug) = v.suggestion {
                println!(
                    "::{} file={},line={},title=[{}] {}::{} (💡 Suggestion: {})",
                    level, v.file_path, v.line_number, v.rule_id, v.rule_name, v.message, sug
                );
            } else {
                println!(
                    "::{} file={},line={},title=[{}] {}::{}",
                    level, v.file_path, v.line_number, v.rule_id, v.rule_name, v.message
                );
            }
        }
        if strict_exit {
            std::process::exit(1);
        }
        return Ok(());
    }

    let banner_title = format!(
        "StenioSentinel (Rust Engine v{}) — Universal Governance System",
        env!("CARGO_PKG_VERSION")
    );
    let badge = format!("[{:.2?}]", report.duration);
    baseline::print_banner_with_badge(&banner_title, &badge);
    println!("Scan target: {}", scan_target.display());

    for (title, messages) in sections {
        println!("{}", format!("── {title} ──").dimmed());
        for msg in messages {
            println!("   {}", msg);
        }
        println!();
    }

    println!(
        "Scanned files: {} | Violations found: {}",
        report.total_files_scanned.to_string().bold(),
        report.total_violations.to_string().bold()
    );

    if report.total_fixed > 0 {
        println!(
            "{}",
            format!(
                "✨ Auto-fix: {} violation(s) automatically repaired!",
                report.total_fixed
            )
            .green()
            .bold()
        );
    }
    println!();

    if report.violations.is_empty() {
        println!(
            "{}",
            "✨ Zero violations detected! Repository is 100% compliant with governance rules."
                .green()
                .bold()
        );
        println!();
        return Ok(());
    }

    for v in &report.violations {
        let badge = crate::util::severity_badge(v.severity);

        println!(
            "{} {} {}: {}",
            badge,
            v.rule_id.cyan().bold(),
            v.rule_name.bold(),
            v.message
        );
        println!(
            "       Location: {}:{}",
            v.file_path.dimmed(),
            v.line_number.to_string().bold()
        );
        println!("       Snippet:  \"{}\"", v.snippet.trim().dimmed());
        if let Some(ref sug) = v.suggestion {
            println!("       💡 {}", sug.green().bold());
        }
        println!();
    }

    println!(
        "Summary: {} error(s), {} warning(s)",
        report.error_count.to_string().red().bold(),
        report.warning_count.to_string().yellow().bold()
    );
    println!();

    if strict_exit {
        std::process::exit(1);
    }

    Ok(())
}
