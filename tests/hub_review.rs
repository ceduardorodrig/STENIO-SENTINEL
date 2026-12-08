//! GB-522: a blind diff-review (Goldfish) receipt binds a pull request, its exact head and the
//! diff the reviewer read. This exercises the stage through the built binary.

#[path = "../src/scratch_dir.rs"]
mod scratch;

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
            scratch::scratch_dir(&format!("stenio-review-{label}")).expect("scratch directory");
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
    // The refusal when no signer is enrolled (`grants_off`) is proven in
    // `src/hub/merge_test.rs`, whose case pins an empty trust root explicitly. This test must
    // not read the host's `/etc/stenio/owner-signers.toml`: a host with a signer would answer
    // the request instead of refusing it, and a green suite would depend on the machine rather
    // than on the code.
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

#[test]
fn a_merge_with_only_a_client_config_names_the_missing_settings_file() -> Fallible {
    let f = Fixture::new("client-config")?;
    let (_, joined) = f.hub(&["join", "--harness", "test"])?;
    let worker = joined["worker"].as_str().ok_or("no worker")?.to_string();

    // The operator's environment points at the client declaration and no settings file exists.
    fs::remove_file(f.root.join("hub.toml"))?;
    let client = f.root.join("hub-remote.toml");
    fs::write(
        &client,
        "url = \"https://ledger.example\"\ntoken_file = \"/tmp/stenio-token\"\n",
    )?;
    let out = f
        .command()
        .env("STENIO_HUB_CONFIG", &client)
        .args([
            "hub", "--json", "merge", "--worker", &worker, "--repo", "o/r", "--pr", "7",
        ])
        .output()?;
    let body: Value = serde_json::from_str(String::from_utf8(out.stdout)?.trim())?;
    assert_eq!(out.status.code(), Some(2), "{body}");
    assert_eq!(body["code"], serde_json::json!("usage"));
    let message = body["message"].as_str().unwrap_or_default();
    assert!(message.contains("settings file not found at"), "{body}");
    let expected = f.root.join("home/.config/stenio/hub.toml");
    assert!(message.contains(&expected.display().to_string()), "{body}");
    Ok(())
}

#[test]
fn a_client_config_in_the_environment_does_not_poison_a_settings_verb() -> Fallible {
    let f = Fixture::new("client-skip")?;
    let (code, joined) = f.hub(&["join", "--harness", "test"])?;
    assert_eq!(code, 0, "{joined}");

    // The override names the client declaration; the settings file lives where it is documented.
    let settings = f.root.join("home/.config/stenio/hub.toml");
    fs::create_dir_all(f.root.join("home/.config/stenio"))?;
    fs::write(&settings, include_str!("../src/hub/defaults.toml"))?;
    let client = f.root.join("hub-remote.toml");
    fs::write(
        &client,
        "url = \"https://ledger.example\"\ntoken_file = \"/tmp/stenio-token\"\n",
    )?;
    let out = f
        .command()
        .env("STENIO_HUB_CONFIG", &client)
        .args(["hub", "--json", "status"])
        .output()?;
    let body: Value = serde_json::from_str(String::from_utf8(out.stdout)?.trim())?;
    assert_eq!(out.status.code(), Some(0), "{body}");
    assert_eq!(body["ok"], serde_json::json!(true), "{body}");
    Ok(())
}
