//! GB-508 / GB-523: a sandboxed run that ends or times out must leave no claim of its worker.
//!
//! A real sandbox needs nested user namespaces, which a runner or a container often refuses. This
//! test keeps the whole supervisor path — join, the broker, the ledger and the cleanup after the
//! child ends — and replaces only `bwrap` with a stand-in that runs the command after its final
//! `--`. The command claims a `repo:` through the broker, exactly as an agent would before a merge,
//! and then sleeps until `--timeout` kills it.

#[path = "../src/scratch_dir.rs"]
mod scratch;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// Runs the command the supervisor would have started inside bubblewrap. The real run exposes its
/// request socket at `/stenio/ipc`; here that mount is only an argument, so the stand-in copies the
/// source path into `STENIO_RUN_IPC`.
const FAKE_BWRAP: &str = r#"#!/bin/sh
ipc=""
i=1
while [ "$i" -le "$#" ]; do
  eval "arg=\${$i}"
  if [ "$arg" = "--" ]; then
    i=$((i+1))
    break
  fi
  if [ "$arg" = "--ro-bind" ]; then
    eval "src=\${$((i+1))}"
    eval "dst=\${$((i+2))}"
    if [ "$dst" = "/stenio/ipc" ]; then ipc=$src; fi
    i=$((i+3))
    continue
  fi
  i=$((i+1))
done
if [ -n "$ipc" ]; then
  STENIO_RUN_IPC=$ipc
  export STENIO_RUN_IPC
fi
while [ "$i" -gt 1 ]; do
  shift
  i=$((i-1))
done
exec "$@"
"#;

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        // Short on purpose: `stenio run` derives its broker socket from this path, and a UNIX
        // socket path holds 108 bytes (SUN_LEN). A long label here is paid twice.
        let root = scratch::scratch_dir(&format!("run-cleanup-{name}")).expect("scratch directory");
        assert!(fs::create_dir_all(&root).is_ok());
        Scratch(root)
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .expect("git must start");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A checkout whose origin names a repository, so the sandbox may claim `repo:probe/cleanup`.
fn source_checkout(root: &Path) -> PathBuf {
    let source = root.join("src");
    assert!(fs::create_dir_all(&source).is_ok());
    assert!(fs::write(source.join("README.md"), "probe\n").is_ok());
    git(&source, &["init", "--quiet"]);
    git(&source, &["add", "README.md"]);
    git(
        &source,
        &[
            "-c",
            "user.name=Probe",
            "-c",
            "user.email=probe@example.invalid",
            "commit",
            "--quiet",
            "-m",
            "probe",
        ],
    );
    git(
        &source,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/probe/cleanup.git",
        ],
    );
    source
}

fn run(root: &Path, home: &Path, source: &Path, db: &Path, marker: &Path) -> Output {
    let stand_in = home.join(".local/bin");
    assert!(fs::create_dir_all(&stand_in).is_ok());
    let bwrap = stand_in.join("bwrap");
    assert!(fs::write(&bwrap, FAKE_BWRAP).is_ok());
    assert!(fs::set_permissions(&bwrap, fs::Permissions::from_mode(0o755)).is_ok());
    let path = format!(
        "{}:{}",
        stand_in.display(),
        std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_string())
    );
    Command::new(env!("CARGO_BIN_EXE_stenio"))
        .args([
            "run",
            "--harness",
            "none",
            "--net",
            "none",
            "--repo",
            source.to_str().expect("a UTF-8 source path"),
            "--row",
            "GB-001",
            "--timeout",
            "3",
            "--pass-env",
            "STENIO_HUB_DB",
            "--pass-env",
            "STENIO_TEST_BIN",
            "--pass-env",
            "STENIO_CLAIM_MARKER",
            "--",
            "/bin/bash",
            "-c",
            "\"$STENIO_TEST_BIN\" hub claim repo:probe/cleanup \
             && printf claimed > \"$STENIO_CLAIM_MARKER\" \
             && exec sleep 60",
        ])
        .current_dir(root)
        .env("HOME", home)
        .env("PATH", path)
        .env("STENIO_HUB_DB", db)
        .env("STENIO_TEST_BIN", env!("CARGO_BIN_EXE_stenio"))
        .env("STENIO_CLAIM_MARKER", marker)
        .env_remove("STENIO_RUN_IPC")
        .env_remove("STENIO_HUB_CONFIG")
        .env_remove("XDG_STATE_HOME")
        .env_remove("XDG_CACHE_HOME")
        .env_remove("XDG_CONFIG_HOME")
        .stdin(Stdio::null())
        .output()
        .expect("the engine must start")
}

fn status(home: &Path, db: &Path) -> serde_json::Value {
    let out = Command::new(env!("CARGO_BIN_EXE_stenio"))
        .args(["hub", "status", "--json"])
        .env("HOME", home)
        .env("STENIO_HUB_DB", db)
        .env_remove("STENIO_RUN_IPC")
        .env_remove("STENIO_HUB_CONFIG")
        .env_remove("XDG_STATE_HOME")
        .env_remove("XDG_CACHE_HOME")
        .env_remove("XDG_CONFIG_HOME")
        .stdin(Stdio::null())
        .output()
        .expect("the engine must start");
    assert!(
        out.status.success(),
        "hub status failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("hub status must answer JSON")
}

#[test]
fn a_timed_out_run_leaves_no_claim_of_its_worker() {
    let scratch = Scratch::new("repo");
    let home = scratch.path("home");
    let root = scratch.path("root");
    let db = scratch.path("hub.db");
    let marker = scratch.path("claimed");
    for dir in [&home, &root] {
        assert!(fs::create_dir_all(dir).is_ok());
    }
    let source = source_checkout(&root);

    let out = run(&root, &home, &source, &db, &marker);
    assert_eq!(
        out.status.code(),
        Some(124),
        "the run must end by its timeout\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    // The claim happened; without this the empty status below would prove nothing.
    assert!(
        marker.is_file(),
        "the repo claim did not happen\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let status = status(&home, &db);
    let left: Vec<&serde_json::Value> = status["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|item| item["kind"] == "claim")
        .collect();
    assert!(
        left.is_empty(),
        "the timed-out run left live claims in hub status: {left:?}"
    );
}
