//! Sandboxed CI gates and worktree inspection for `stenio run publish` (GB-838).
//!
//! Checks execute code from the sandboxed branch (`cargo fmt --check`, `cargo build --release`,
//! `scripts/gate-self-check.sh`), so they always run inside a sandbox launched from the run's
//! `Plan`, never in the unsandboxed supervisor.

use super::plan::{self, Net, Plan};
use serde::{Deserialize, Serialize};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static NONCE: AtomicU64 = AtomicU64::new(0);

fn unique_suffix() -> String {
    let seq = NONCE.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!("{}-{nanos}-{seq}", std::process::id())
}

/// Mount path inside the verification sandbox for the branch snapshot git bundle.
pub const SNAPSHOT: &str = "/stenio/publish-snapshot.bundle";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorktreeState {
    pub branch: String,
    pub head: String,
    pub clean: bool,
    pub subject: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckReport {
    pub ok: bool,
    pub notes: Vec<String>,
    pub error: Option<String>,
}

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn combined_output(out: &Output) -> String {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    match (stdout.trim(), stderr.trim()) {
        ("", s) | (s, "") => s.to_string(),
        (o, e) => format!("{o}\n{e}"),
    }
}

fn resolve_release_binary(tree: &Path, target_dir: &Path) -> Result<PathBuf, String> {
    let release = target_dir.join("release");
    let default_bin = release.join("stenio");
    if default_bin.is_file() {
        return Ok(default_bin);
    }
    let out = Command::new("cargo")
        .args(["metadata", "--no-deps", "--format-version", "1"])
        .current_dir(tree)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run cargo metadata: {e}"))?;
    if !out.status.success() {
        return Err(format!("cargo metadata failed: {}", combined_output(&out)));
    }
    let meta: serde_json::Value = serde_json::from_slice(&out.stdout)
        .map_err(|e| format!("unreadable cargo metadata: {e}"))?;
    let bin_name = meta["packages"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|p| p["targets"].as_array().into_iter().flatten())
        .find(|t| {
            t["kind"]
                .as_array()
                .is_some_and(|k| k.iter().any(|v| v == "bin"))
        })
        .and_then(|t| t["name"].as_str());
    let Some(name) = bin_name else {
        return Err("Cargo.toml declares no binary target for gate-self-check.sh".to_string());
    };
    let built = release.join(name);
    if built.is_file() {
        Ok(built)
    } else {
        Err(format!(
            "cargo build --release did not produce {}",
            built.display()
        ))
    }
}

fn run_script(script: &Path, tree: &Path, bin: Option<&Path>) -> Result<Output, String> {
    let executable = std::fs::metadata(script).is_ok_and(|m| m.permissions().mode() & 0o111 != 0);
    let mut cmd = if executable {
        Command::new(script)
    } else {
        let mut c = Command::new("bash");
        c.arg(script);
        c
    };
    cmd.arg(".");
    if let Some(bin) = bin {
        cmd.arg(bin);
    }
    cmd.current_dir(tree)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run {}: {e}", script.display()))
}

fn check_fmt(tree: &Path, has_cargo: bool) -> Result<String, String> {
    if !has_cargo {
        return Ok("cargo fmt --check: skipped (no Cargo.toml)".to_string());
    }
    let out = Command::new("cargo")
        .args(["fmt", "--check"])
        .current_dir(tree)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run cargo fmt --check: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "cargo fmt --check failed (formatting diff):\n{}",
            combined_output(&out)
        ));
    }
    Ok("cargo fmt --check: ok".to_string())
}

fn check_self_gate(tree: &Path, target_dir: &Path, has_cargo: bool) -> Result<String, String> {
    let script = tree.join("scripts/gate-self-check.sh");
    if !script.is_file() {
        return Ok(
            "scripts/gate-self-check.sh: skipped (no scripts/gate-self-check.sh)".to_string(),
        );
    }
    let built_bin = if has_cargo {
        let build_args: &[&str] = if tree.join("Cargo.lock").is_file() {
            &["build", "--release", "--locked"]
        } else {
            &["build", "--release"]
        };
        let build = Command::new("cargo")
            .args(build_args)
            .current_dir(tree)
            .env("CARGO_TARGET_DIR", target_dir)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("cannot run cargo build --release: {e}"))?;
        if !build.status.success() {
            return Err(format!(
                "cargo build --release failed:\n{}",
                combined_output(&build)
            ));
        }
        Some(resolve_release_binary(tree, target_dir)?)
    } else {
        None
    };
    let gate = run_script(&script, tree, built_bin.as_deref())?;
    if !gate.status.success() {
        return Err(format!(
            "scripts/gate-self-check.sh failed:\n{}",
            combined_output(&gate)
        ));
    }
    Ok("scripts/gate-self-check.sh: ok".to_string())
}

/// Runs the applicable repository CI checks on an extracted snapshot tree inside the sandbox.
pub fn run_checks(tree: &Path, target_dir: &Path) -> CheckReport {
    let mut notes = Vec::new();
    let has_cargo = tree.join("Cargo.toml").is_file();
    let failed = |notes, err| CheckReport {
        ok: false,
        notes,
        error: Some(err),
    };
    match check_fmt(tree, has_cargo) {
        Ok(note) => notes.push(note),
        Err(err) => return failed(notes, err),
    }
    match check_self_gate(tree, target_dir, has_cargo) {
        Ok(note) => notes.push(note),
        Err(err) => return failed(notes, err),
    }
    CheckReport {
        ok: true,
        notes,
        error: None,
    }
}

/// Supervisor side: runs the publish CI checks inside a sandbox on a read-only git bundle snapshot.
pub fn execute_check(
    plan: &Plan,
    filter: &Path,
    snapshot: &Path,
    branch: &str,
) -> Result<CheckReport, String> {
    let mut check_plan = plan.clone();
    check_plan.writable.clear();
    check_plan.writable_provided.clear();
    check_plan
        .provided
        .push((snapshot.to_path_buf(), PathBuf::from(SNAPSHOT)));
    let argv: Vec<String> = [plan::BIN, "run", "publish-check", SNAPSHOT, branch]
        .into_iter()
        .map(String::from)
        .collect();
    let out = check_plan
        .launcher(filter, &argv)
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("cannot start the publish-check sandbox: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "the publish-check sandbox failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    serde_json::from_slice(&out.stdout).map_err(|e| format!("unreadable publish check report: {e}"))
}

/// Supervisor side: inspects the task worktree inside a networkless sandbox so host `git` never
/// runs inside the agent-controlled checkout.
pub fn inspect_worktree(plan: &Plan, filter: &Path) -> Result<WorktreeState, String> {
    let mut state_plan = plan.clone();
    state_plan.net = Net::None;
    state_plan.relays.clear();
    state_plan.writable.clear();
    state_plan.writable_provided.clear();
    let argv: Vec<String> = [plan::BIN, "run", "publish-state"]
        .into_iter()
        .map(String::from)
        .collect();
    let out = state_plan
        .launcher(filter, &argv)
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("cannot start the publish-state sandbox: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "the publish-state sandbox failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    serde_json::from_slice(&out.stdout).map_err(|e| format!("unreadable worktree state: {e}"))
}

/// Sandbox side of `execute_check`: clones the read-only bundle into a private `/tmp` directory,
/// runs the applicable gates, and prints the JSON `CheckReport` on stdout.
pub fn check_inner(argv: &[String]) -> Result<i32, String> {
    // SAFETY: a plain process attribute; it closes /proc access to child commands.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err("cannot protect the publish check".to_string());
    }
    let snapshot = argv.first().ok_or("no snapshot")?;
    let branch = argv.get(1).ok_or("no branch")?;
    let root = std::env::temp_dir().join(format!("stenio-publish-check-{}", unique_suffix()));
    let _ = std::fs::remove_dir_all(&root);
    let tree = root.join("tree");
    let target = root.join("target");
    std::fs::create_dir_all(&root).map_err(|e| format!("cannot create {}: {e}", root.display()))?;
    let _guard = TempDir(root);
    let clone = Command::new("git")
        .args([
            "clone",
            "--quiet",
            "--single-branch",
            "-b",
            branch,
            snapshot,
        ])
        .arg(&tree)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run git clone: {e}"))?;
    if !clone.status.success() {
        return Err(format!(
            "git clone of snapshot failed: {}",
            combined_output(&clone)
        ));
    }
    let report = run_checks(&tree, &target);
    let text = serde_json::to_string(&report).map_err(|e| e.to_string())?;
    println!("{text}");
    Ok(0)
}

/// Sandbox side of `inspect_worktree`: prints the worktree branch, HEAD, cleanliness and subject.
pub fn state_inner() -> Result<i32, String> {
    let branch_raw = super::command_output("git", &["rev-parse", "--abbrev-ref", "HEAD"])?;
    let branch = if branch_raw == "HEAD" {
        String::new()
    } else {
        branch_raw
    };
    let head = super::command_output("git", &["rev-parse", "HEAD"])?;
    let status = super::command_output("git", &["status", "--porcelain"])?;
    let subject =
        super::command_output("git", &["log", "-1", "--format=%s", "HEAD"]).unwrap_or_default();
    let state = WorktreeState {
        branch,
        head,
        clean: status.is_empty(),
        subject,
    };
    let text = serde_json::to_string(&state).map_err(|e| e.to_string())?;
    println!("{text}");
    Ok(0)
}
