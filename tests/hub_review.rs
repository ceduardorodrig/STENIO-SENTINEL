//! GB-522: a blind diff-review (Goldfish) receipt binds a pull request, its exact head and the
//! diff the reviewer read. This exercises the stage through the built binary.

use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;

type Fallible = Result<(), Box<dyn std::error::Error>>;

struct Fixture {
    root: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// The embedded declaration without its quota sources, so a test runs no command of the host.
fn config_head() -> &'static str {
    let text = include_str!("../src/hub/defaults.toml");
    text.split("[[quota.source]]").next().unwrap_or(text)
}

impl Fixture {
    fn new(label: &str) -> std::io::Result<Self> {
        let root =
            std::env::temp_dir().join(format!("stenio-review-{}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("home"))?;
        fs::create_dir_all(root.join("state"))?;
        fs::write(root.join("hub.toml"), config_head())?;
        fs::write(root.join("change.diff"), "--- a/a\n+++ b/a\n+one line\n")?;
        // A forge that answers the reads `hub merge` makes before it refuses a protected file.
        let bin = root.join("bin");
        fs::create_dir_all(&bin)?;
        let gh = bin.join("gh");
        fs::write(
            &gh,
            r#"#!/bin/sh
case "$*" in
  *"pulls/7/files"*) echo '[{"filename":"src/gate/policy.toml"}]' ;;
  *"pulls/7"*) echo '{"state":"open","merged":false,"draft":false,"mergeable":true,"mergeable_state":"clean","changed_files":1,"title":"reviewed","html_url":"https://example/o/r/pull/7","base":{"ref":"main"},"head":{"sha":"aaaabbbbccccddddeeeeffff0000111122223333","repo":{"full_name":"o/r"}}}' ;;
  *"contents/.github/workflows"*) echo '[]' ;;
  *"hooks"*) echo '[]' ;;
  *"deployments"*) echo '[]' ;;
  *) echo '{}' ;;
esac
"#,
        )?;
        fs::set_permissions(&gh, fs::Permissions::from_mode(0o755))?;
        Ok(Fixture { root })
    }

    fn command(&self) -> Command {
        let path = std::env::var("PATH").unwrap_or_default();
        let mut c = Command::new(env!("CARGO_BIN_EXE_stenio"));
        c.env("STENIO_HUB_DB", self.root.join("state/hub.db"))
            .env("HOME", self.root.join("home"))
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_STATE_HOME")
            .env("STENIO_HUB_CONFIG", self.root.join("hub.toml"))
            .env_remove("STENIO_HUB_WORKER")
            .env(
                "PATH",
                format!("{}:{path}", self.root.join("bin").display()),
            )
            // The test speaks to its own throwaway ledger, not to the sandbox supervisor.
            .env_remove("STENIO_RUN_IPC")
            .current_dir(&self.root);
        c
    }

    fn hub(&self, args: &[&str]) -> Result<(i32, Value), Box<dyn std::error::Error>> {
        // `--json` must come before the `--` that starts a reviewer command.
        let mut argv: Vec<&str> = vec!["hub"];
        argv.extend_from_slice(args);
        let at = argv.iter().position(|a| *a == "--").unwrap_or(argv.len());
        argv.insert(at, "--json");
        let out = self.command().args(&argv).output()?;
        let text = String::from_utf8(out.stdout)?;
        if text.trim().is_empty() {
            return Err(format!(
                "no JSON for {argv:?}: stderr: {}",
                String::from_utf8_lossy(&out.stderr)
            )
            .into());
        }
        let value = serde_json::from_str(&text)?;
        Ok((out.status.code().unwrap_or(-1), value))
    }
}

#[test]
fn a_pr_diff_receipt_binds_the_head_and_the_reviewer_verdict() -> Fallible {
    let f = Fixture::new("stage")?;
    let (code, joined) = f.hub(&["join", "--harness", "test"])?;
    assert_eq!(code, 0, "{joined}");
    let worker = joined["worker"].as_str().ok_or("no worker")?.to_string();
    let (code, claimed) = f.hub(&["claim", "--worker", &worker, "repo:o/r"])?;
    assert_eq!(code, 0, "{claimed}");

    let head = "aaaabbbbccccddddeeeeffff0000111122223333";
    let diff = PathBuf::from(&f.root).join("change.diff");
    let diff = diff.to_str().ok_or("diff path")?;
    let receipt = [
        "receipt",
        "--worker",
        &worker,
        "--stage",
        "pr-diff",
        "--repo",
        "o/r",
        "--pr",
        "7",
        "--head",
        head,
        "--diff",
        diff,
        "--",
        "sh",
        "-c",
        "cat >/dev/null",
    ];
    let (code, passed) = f.hub(&receipt)?;
    assert_eq!(code, 0, "{passed}");
    assert_eq!(passed["stage"], serde_json::json!("pr-diff"));
    assert_eq!(passed["head"], serde_json::json!(head));
    assert_eq!(passed["verdict"], serde_json::json!("pass"));
    assert_eq!(passed["repo"], serde_json::json!("o/r"));
    assert_eq!(passed["pr"], serde_json::json!(7));
    assert_eq!(
        passed["diff_sha256"].as_str().map(str::len),
        Some(64),
        "{passed}"
    );

    // A reviewer that says fail is recorded as a failure even when it exits 0.
    let mut said = receipt.to_vec();
    let last = said.len() - 1;
    said[last] = "printf '{\"verdict\":\"fail\"}'";
    let (code, failed) = f.hub(&said)?;
    assert_eq!(code, 1, "{failed}");
    assert_eq!(failed["verdict"], serde_json::json!("fail"));

    // A reviewer that exits non-zero fails by default.
    let mut broke = receipt.to_vec();
    let last = broke.len() - 1;
    broke[last] = "false";
    let (code, broke) = f.hub(&broke)?;
    assert_eq!(code, 1, "{broke}");
    assert_eq!(broke["verdict"], serde_json::json!("fail"));
    Ok(())
}

#[test]
fn a_protected_pull_request_emits_the_grant_request_it_needs() -> Fallible {
    let f = Fixture::new("grant")?;
    let (_, joined) = f.hub(&["join", "--harness", "test"])?;
    let worker = joined["worker"].as_str().ok_or("no worker")?.to_string();
    let (code, claimed) = f.hub(&["claim", "--worker", &worker, "repo:o/r"])?;
    assert_eq!(code, 0, "{claimed}");

    let (code, refused) = f.hub(&["merge", "--worker", &worker, "--repo", "o/r", "--pr", "7"])?;
    assert_eq!(code, 1, "{refused}");
    assert_eq!(refused["code"], serde_json::json!("guards_itself"));
    let command = refused["grant_request"]["command"]
        .as_str()
        .ok_or("no grant request")?;
    assert!(
        command.contains(&format!(
            "stenio hub grant request --worker {worker} --act merge.approve \
             --pr o/r#7@aaaabbbbccccddddeeeeffff0000111122223333 --for 24h"
        )),
        "{command}"
    );
    assert_eq!(
        refused["grant_request"]["act"],
        serde_json::json!("merge.approve")
    );

    // Asking without an enrolled signer says so, and still names the exact command.
    let args = [
        "merge",
        "--worker",
        &worker,
        "--repo",
        "o/r",
        "--pr",
        "7",
        "--request-grant",
    ];
    let (code, auto) = f.hub(&args)?;
    assert_eq!(code, 1, "{auto}");
    assert_eq!(auto["grant_error"]["code"], serde_json::json!("grants_off"));
    assert_eq!(auto["grant_request"]["command"], serde_json::json!(command));
    Ok(())
}

#[test]
fn a_pr_diff_receipt_needs_the_repository_claim_and_a_head() -> Fallible {
    let f = Fixture::new("guard")?;
    let (_, joined) = f.hub(&["join", "--harness", "test"])?;
    let worker = joined["worker"].as_str().ok_or("no worker")?.to_string();
    let diff = PathBuf::from(&f.root).join("change.diff");
    let diff = diff.to_str().ok_or("diff path")?;
    let args = [
        "receipt",
        "--worker",
        &worker,
        "--stage",
        "pr-diff",
        "--repo",
        "o/r",
        "--pr",
        "7",
        "--head",
        "aaaabbbbccccddddeeeeffff0000111122223333",
        "--diff",
        diff,
        "--",
        "true",
    ];
    let (code, refused) = f.hub(&args)?;
    assert_eq!(code, 1, "{refused}");
    assert_eq!(refused["code"], serde_json::json!("not_holder"));
    Ok(())
}
