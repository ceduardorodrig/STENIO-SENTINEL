//! GB-550: `--scope homelab` reaches the fleet only where the log policy is declared.
//!
//! A live probe inside a scan must be gated on the declaration it audits: a fixture tree, another
//! repository or a stranger's checkout carries no `docker-log-rotation.md`, and a scan of it must
//! not shell out to `ssh`. The `ssh` here is a stand-in on `PATH`, so nothing leaves the machine.

#[path = "../src/scratch_dir.rs"]
mod scratch;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

struct Tree(PathBuf);

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn tree(label: &str, declare_policy: bool) -> std::io::Result<Tree> {
    let root =
        scratch::scratch_dir(&format!("stenio-logdrift-{label}")).expect("scratch directory");
    fs::create_dir_all(root.join("app/frontend-v2/src"))?;
    fs::write(root.join("app/frontend-v2/package.json"), "{}\n")?;
    if declare_policy {
        fs::create_dir_all(root.join("mnemocine/guides"))?;
        fs::write(
            root.join("mnemocine/guides/docker-log-rotation.md"),
            "---\ntags: [homelab]\n---\n\n# Docker Log Rotation\n",
        )?;
    }
    let calls = root.join("calls").display().to_string();
    fs::create_dir_all(root.join("bin"))?;
    let ssh = root.join("bin/ssh");
    fs::write(
        &ssh,
        format!("#!/bin/sh\nset -eu\necho ssh >>'{calls}'\necho '[]'\n"),
    )?;
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o755))?;
    Ok(Tree(root))
}

fn scan(t: &Tree) -> std::io::Result<std::process::Output> {
    let path = std::env::var("PATH").unwrap_or_default();
    Command::new(env!("CARGO_BIN_EXE_stenio"))
        .args(["--scope", "homelab", "--compact", "--path"])
        .arg(&t.0)
        .env("PATH", format!("{}:{path}", t.0.join("bin").display()))
        .current_dir(&t.0)
        .output()
}

fn calls(t: &Tree) -> String {
    fs::read_to_string(Path::new(&t.0).join("calls")).unwrap_or_default()
}

#[test]
fn a_tree_without_the_policy_guide_never_shells_out_to_ssh() {
    let fixture = tree("no-policy", false).expect("fixture");
    let out = scan(&fixture).expect("scan");
    assert!(
        calls(&fixture).is_empty(),
        "the scan reached the network: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn a_tree_that_declares_the_policy_is_probed() {
    let fixture = tree("with-policy", true).expect("fixture");
    scan(&fixture).expect("scan");
    assert!(
        calls(&fixture).contains("ssh"),
        "a tree that declares the policy must be probed"
    );
}
