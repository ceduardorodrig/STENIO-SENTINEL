//! The two refusals of the run network that must happen before any sandbox starts: an
//! infrastructure row without a live ledger claim, and a read-only declaration on a public
//! address (which the sandbox would reach directly). Both are checked against the real binary,
//! so a change that moves the refusal after bubblewrap fails here as well.

use std::path::{Path, PathBuf};
use std::process::Command;

const HEAD: &str = "| ID | Item | Ref | Sev | State | Origin | Recurrence |\n\
                    |---|---|---|---|---|---|---|\n";

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("stenio-run-net-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        assert!(std::fs::create_dir_all(&root).is_ok());
        Scratch(root)
    }

    fn write(&self, rel: &str, text: &str) {
        let path = self.0.join(rel);
        if let Some(parent) = path.parent() {
            assert!(std::fs::create_dir_all(parent).is_ok());
        }
        assert!(std::fs::write(path, text).is_ok());
    }

    fn home(name: &str) -> Self {
        let home =
            std::env::temp_dir().join(format!("stenio-run-net-home-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        assert!(std::fs::create_dir_all(&home).is_ok());
        Scratch(home)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(root: &Path, home: &Path, args: &[&str]) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_stenio"));
    command
        .args(["run"])
        .args(args)
        .arg("--")
        .arg("true")
        .current_dir(root)
        .env("HOME", home)
        .env_remove("STENIO_RUN_IPC")
        .env_remove("STENIO_HUB_DB")
        .env_remove("STENIO_HUB_CONFIG")
        .env_remove("XDG_STATE_HOME")
        .env_remove("XDG_CACHE_HOME")
        .env_remove("XDG_CONFIG_HOME");
    command.output().expect("the engine must start")
}

#[test]
fn infrastructure_row_without_the_ledger_is_refused_before_any_sandbox() {
    let root = Scratch::new("vault");
    root.write(
        "governance/backlog.md",
        &format!("{HEAD}| **GB-001** | **g** | — | 🟢 | open | o | — |\n"),
    );
    root.write(
        "mnemocine/backlog.md",
        &format!("{HEAD}| **HB-001** | **h** | — | 🟢 | open | o | — |\n"),
    );
    let home = Scratch::home("noclaim");

    let out = run(
        &root.0,
        &home.0,
        &[
            "--no-ledger",
            "--net",
            "public",
            "--row",
            "HB-001",
            "--timeout",
            "5",
        ],
    );
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "a run without a ledger claim must not start: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        said.contains("live ledger claim"),
        "the refusal must name the missing claim, not fail later: {said}"
    );
}

#[test]
fn infrastructure_row_that_does_not_exist_is_refused_before_any_sandbox() {
    let root = Scratch::new("missing");
    root.write(
        "governance/backlog.md",
        &format!("{HEAD}| **GB-001** | **g** | — | 🟢 | open | o | — |\n"),
    );
    root.write(
        "mnemocine/backlog.md",
        &format!("{HEAD}| **HB-001** | **h** | — | 🟢 | open | o | — |\n"),
    );
    let home = Scratch::home("missing");

    let out = run(
        &root.0,
        &home.0,
        &["--net", "public", "--row", "HB-999999", "--timeout", "5"],
    );
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "a nonexistent row must not get the infrastructure network: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        said.contains("not in an active queue"),
        "the refusal must name the missing row, not fail later: {said}"
    );
}

#[test]
fn read_only_public_endpoint_is_refused_before_any_sandbox() {
    let home = Scratch::home("public");
    home.write(
        ".config/stenio/run.toml",
        "[[internal_endpoint]]\nhost = \"1.1.1.1\"\nport = 9\nread_only = true\n",
    );
    let root = Scratch::new("empty");

    let out = run(
        &root.0,
        &home.0,
        &["--no-ledger", "--net", "none", "--timeout", "5"],
    );
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "a read-only public declaration must not start a run: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        said.contains("public address declared read-only"),
        "the refusal must name the public read-only declaration: {said}"
    );
}
