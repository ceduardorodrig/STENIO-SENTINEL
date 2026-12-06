//! A replay receipt asked from inside a sandbox: the command and the fingerprint of the tree run in
//! a second sandbox with the same limits, so nothing the agent controls (commands, Git
//! configuration, hooks) runs on the host. The supervisor records the result.

use super::plan::{self, Plan};
use crate::hub::receipt::Snapshot;
use serde_json::Value;
use std::path::Path;
use std::process::{Command, Stdio};

/// Supervisor side.
pub fn execute(
    plan: &Plan,
    filter: &Path,
    dir: &Path,
    command: &[String],
) -> Result<Value, String> {
    let argv: Vec<String> = [plan::BIN, "run", "receipt-inner"]
        .iter()
        .map(|s| s.to_string())
        .chain([dir.display().to_string(), "--".to_string()])
        .chain(command.iter().cloned())
        .collect();
    let out = plan
        .launcher(filter, &argv)
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("cannot start the receipt sandbox: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "the receipt sandbox failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    serde_json::from_slice(&out.stdout).map_err(|e| format!("unreadable receipt: {e}"))
}

/// The fingerprint of a task tree, taken inside a sandbox that can only read it.
pub fn tree_of(dir: &Path) -> Result<Snapshot, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let dir = dir.display().to_string();
    let out = Command::new(exe)
        .args([
            "run",
            "--no-ledger",
            "--no-cache",
            "--net",
            "none",
            "--timeout",
            "300",
        ])
        .args(["--ro", &dir, "--", plan::BIN, "run", "receipt-tree", &dir])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot start the sandbox that reads {dir}: {e}"))?;
    let read: Value = serde_json::from_slice(&out.stdout).map_err(|_| {
        format!(
            "cannot read {dir}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )
    })?;
    let text = |k: &str| {
        read[k]
            .as_str()
            .map(str::to_string)
            .ok_or("unreadable tree")
    };
    Ok(Snapshot {
        vcs: read["vcs"]
            .as_str()
            .unwrap_or(crate::hub::receipt::VCS_GIT)
            .to_string(),
        commit: text("commit")?,
        tree: text("tree")?,
        // The sandbox reports the fingerprint; what it left out stays a host-side report.
        excluded: crate::hub::receipt::Excluded::default(),
    })
}

/// Sandbox side of `tree_of`.
pub fn tree_inner(argv: &[String]) -> Result<i32, String> {
    let dir = argv.first().ok_or("no directory")?;
    let found = crate::hub::receipt::snapshot(Path::new(dir)).map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::json!({"vcs": found.vcs, "commit": found.commit, "tree": found.tree})
    );
    Ok(0)
}

/// Sandbox side: prints the receipt of one command. The command may not write into this
/// process, so what is printed is what was measured.
pub fn inner(argv: &[String]) -> Result<i32, String> {
    // SAFETY: a plain process attribute; it closes /proc access to the command that follows.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err("cannot protect the receipt".to_string());
    }
    let (dir, rest) = argv.split_first().ok_or("no directory")?;
    let command = rest.strip_prefix(&["--".to_string()]).ok_or("no command")?;
    let payload =
        crate::hub::receipt::measure(Path::new(dir), command).map_err(|e| e.to_string())?;
    println!("{payload}");
    Ok(0)
}
