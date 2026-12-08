//! GB-545: Hermes refreshes `~/.hermes/auth.json` at start-up, so the sandbox must see a writable
//! credential. The run may write only a per-run copy; the host file is never mounted writable.
//!
//! A real sandbox needs nested user namespaces, which a runner or a container often refuses. This
//! test keeps the supervisor preparation path and replaces `bwrap` with a stand-in that records the
//! arguments it would have mounted.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const FAKE_BWRAP: &str = r#"#!/bin/sh
: > "$STENIO_CAPTURE"
for arg in "$@"; do
  printf '%s\n' "$arg" >> "$STENIO_CAPTURE"
done
exit 0
"#;

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("sh-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        assert!(
            fs::create_dir_all(&root).is_ok(),
            "create {}",
            root.display()
        );
        Scratch(root)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(root: &Path, home: &Path, capture: &Path) -> Output {
    // The planner puts `$HOME/.local/bin` on the sandbox PATH, so the stand-in is found there.
    let bin = home.join(".local/bin");
    assert!(fs::create_dir_all(&bin).is_ok());
    let bwrap = bin.join("bwrap");
    assert!(fs::write(&bwrap, FAKE_BWRAP).is_ok());
    assert!(fs::set_permissions(&bwrap, fs::Permissions::from_mode(0o755)).is_ok());
    Command::new(env!("CARGO_BIN_EXE_stenio"))
        .args([
            "run",
            "--harness",
            "hermes",
            "--with-credential",
            "--net",
            "none",
            "--no-ledger",
            "--pass-env",
            "STENIO_CAPTURE",
            "--",
            "true",
        ])
        .current_dir(root)
        .env("HOME", home)
        .env("STENIO_CAPTURE", capture)
        .env_remove("STENIO_RUN_IPC")
        .env_remove("STENIO_HUB_DB")
        .env_remove("STENIO_HUB_CONFIG")
        .env_remove("XDG_STATE_HOME")
        .env_remove("XDG_CACHE_HOME")
        .env_remove("XDG_CONFIG_HOME")
        .output()
        .expect("the engine must start")
}

/// The value of the third string of every `flag a b` triple in the captured arguments.
fn triples(args: &[String], flag: &str) -> Vec<(String, String)> {
    args.windows(3)
        .filter(|w| w[0] == flag)
        .map(|w| (w[1].clone(), w[2].clone()))
        .collect()
}

#[test]
fn hermes_gets_a_writable_copy_of_auth_json_and_never_the_host_file() {
    let scratch = Scratch::new("credential");
    let home = scratch.0.join("home");
    let auth = home.join(".hermes/auth.json");
    assert!(fs::create_dir_all(auth.parent().unwrap_or(&home)).is_ok());
    assert!(fs::write(&auth, "{\"token\":\"host\"}").is_ok());
    let capture = scratch.0.join("args");

    let out = run(&scratch.0, &home, &capture);
    assert!(
        out.status.success(),
        "the run must start\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains("can READ the provider credential of hermes"),
        "the credential warning must name hermes: {said}"
    );

    let text = fs::read_to_string(&capture).expect("the stand-in bwrap records its arguments");
    let args: Vec<String> = text.lines().map(str::to_string).collect();
    let bind = triples(&args, "--bind");
    let ro_bind = triples(&args, "--ro-bind");
    let host = auth.display().to_string();

    let copy = bind
        .iter()
        .find(|(_, target)| target == &host)
        .unwrap_or_else(|| panic!("no writable mount of {host}: {bind:?}"))
        .0
        .clone();
    assert_ne!(
        copy, host,
        "the host file must never be the writable source"
    );
    assert!(
        Path::new(&copy).starts_with(home.join(".local/state")),
        "the writable source must be the per-run state copy, not {copy}"
    );
    assert_eq!(
        fs::read_to_string(&copy).expect("the per-run copy exists"),
        "{\"token\":\"host\"}"
    );
    assert!(
        !bind.iter().any(|(source, _)| source == &host),
        "the host credential was mounted writable: {bind:?}"
    );
    assert!(
        !ro_bind.iter().any(|(source, _)| source == &host),
        "a refreshed credential is not a read-only mount: {ro_bind:?}"
    );
    assert_eq!(
        fs::read_to_string(&auth).expect("the host credential remains"),
        "{\"token\":\"host\"}",
        "the host credential must keep its bytes"
    );
}
