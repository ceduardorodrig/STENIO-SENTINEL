//! GB-515: `cargo test` is a CI step, so the sandbox probe must at least start there.
//!
//! `stenio run probe --check` parses the exact command line of every attempt with the same parser
//! `stenio run` uses. A probe that names a network which does not exist (the `--net infrastructure`
//! regression of PR 55) turns CI red on a runner that has no bubblewrap, pasta or nftables, without
//! pretending that the full sandbox limits were proven.

#[path = "../src/scratch_dir.rs"]
mod scratch;

use std::path::PathBuf;
use std::process::Command;

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let root =
            scratch::scratch_dir(&format!("stenio-run-probe-{name}")).expect("scratch directory");
        assert!(std::fs::create_dir_all(&root).is_ok());
        Scratch(root)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn the_sandbox_probe_can_start_on_a_runner_without_sandbox_tools() {
    let home = Scratch::new("home");
    let out = Command::new(env!("CARGO_BIN_EXE_stenio"))
        .args(["run", "probe", "--check"])
        .current_dir(&home.0)
        .env("HOME", &home.0)
        .env_remove("STENIO_RUN_IPC")
        .env_remove("STENIO_HUB_DB")
        .env_remove("STENIO_HUB_CONFIG")
        .env_remove("XDG_STATE_HOME")
        .env_remove("XDG_CACHE_HOME")
        .env_remove("XDG_CONFIG_HOME")
        .output()
        .expect("the engine must start");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "probe --check must accept every attempt it would start\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    for expected in [
        "PASS public-starts",
        "PASS proxy-starts",
        "PASS infrastructure-starts",
        "PASS infra-no-claim-arguments",
        "PASS infra-public-read-only-arguments",
        "probe-check: 6 passed, 0 failed",
    ] {
        assert!(
            stdout.contains(expected),
            "missing {expected:?}\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }
    assert!(!stdout.contains("FAIL "), "stdout:\n{stdout}");
}
