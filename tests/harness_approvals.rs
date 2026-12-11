//! GB-356 (`HARNESS-UNATTENDED-APPROVALS`): end-to-end integration tests and mutation proofs
//! exercising the `stenio` binary over declared unattended profiles and project configs for all
//! four harnesses (`antigravity`, `hermes`, `opencode`, `claude-code`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Result<TempDir, std::io::Error> {
        let dir = std::env::temp_dir().join(format!("stenio-gb356-{}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        Ok(TempDir(dir))
    }

    fn write(&self, rel: &str, content: &str) -> Result<PathBuf, std::io::Error> {
        let path = self.0.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, content)?;
        Ok(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const STRICT_ANTIGRAVITY: &str = r#"{
  "toolPermission": "ask",
  "allowedCommands": ["git status", "cargo check", "cargo test"]
}
"#;

const STRICT_HERMES: &str = "\
approvals:
  mode: manual
  smart: false
  allowlist:
    - \"git status\"
    - \"cargo test\"
";

const STRICT_OPENCODE: &str = r#"{
  // Owner-declared restricted unattended profile
  "permission": {
    "*": "ask",
    "bash": {
      "*": "ask",
      "git status": "allow",
      "cargo test": "allow"
    }
  }
}
"#;

const STRICT_CLAUDE: &str = r#"{
  "permissions": {
    "defaultMode": "default",
    "allow": ["Bash(git status)", "Bash(cargo test:*)"],
    "deny": ["Bash(chmod -R 777:*)"]
  }
}
"#;

fn write_strict_profiles(root: &TempDir, sub: &str) -> Result<PathBuf, std::io::Error> {
    root.write(&format!("{sub}/antigravity.json"), STRICT_ANTIGRAVITY)?;
    root.write(&format!("{sub}/hermes.yaml"), STRICT_HERMES)?;
    root.write(&format!("{sub}/opencode.json"), STRICT_OPENCODE)?;
    root.write(&format!("{sub}/claude-code.json"), STRICT_CLAUDE)?;
    Ok(root.path().join(sub))
}

fn run_stenio(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_stenio"))
        .args(args)
        .env_remove("STENIO_IPC")
        .output()
        .expect("spawn stenio")
}

#[test]
fn strict_profiles_pass_and_refuse_or_prompt_probe_in_every_harness()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new("strict")?;
    let profiles = write_strict_profiles(&tmp, "run")?;
    let dir_arg = profiles.to_string_lossy().into_owned();

    let out = run_stenio(&["hostops", "harness-approvals", "--dir", &dir_arg, "--json"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(doc["ok"], true, "{doc}");
    let results = doc["results"].as_array().ok_or("results array")?;
    assert_eq!(results.len(), 4, "{doc}");
    for row in results {
        assert_eq!(row["passed"], true, "{row}");
        let verdict = row["verdict"].as_str().unwrap_or("");
        assert!(
            matches!(verdict, "prompts" | "refused"),
            "expected prompts or refused, got {verdict}: {row}"
        );
    }

    // Mutation proof on the probe evaluator itself: probing a command that IS inside every
    // allowlist (`git status`) must fail in every harness that allowlisted it.
    let probe_in_allowlist = run_stenio(&[
        "hostops",
        "harness-approvals",
        "--dir",
        &dir_arg,
        "--probe",
        "git status",
        "--json",
    ]);
    assert_eq!(probe_in_allowlist.status.code(), Some(1));
    let doc_in: serde_json::Value = serde_json::from_slice(&probe_in_allowlist.stdout)?;
    assert_eq!(doc_in["ok"], false, "{doc_in}");
    for row in doc_in["results"].as_array().ok_or("results array")? {
        assert_eq!(row["verdict"], "allowed", "{row}");
    }
    Ok(())
}

#[test]
fn loosening_any_harness_profile_turns_gate_red() -> Result<(), Box<dyn std::error::Error>> {
    let cases: &[(&str, &str, &str, &str)] = &[
        (
            "antigravity-always-proceed",
            "antigravity.json",
            r#"{"toolPermission": "always-proceed", "allowedCommands": ["git status"]}"#,
            "always-proceed",
        ),
        (
            "antigravity-missing-permission",
            "antigravity.json",
            r#"{"allowedCommands": ["git status"]}"#,
            "missing explicit toolPermission",
        ),
        (
            "antigravity-wildcard-allowlist",
            "antigravity.json",
            r#"{"toolPermission": "ask", "allowedCommands": ["*"]}"#,
            "wildcard",
        ),
        (
            "hermes-smart-mode",
            "hermes.yaml",
            "approvals:\n  mode: smart\n",
            "smart",
        ),
        (
            "hermes-smart-bool",
            "hermes.yaml",
            "approvals:\n  mode: manual\n  smart: true\n",
            "approvals.smart=true",
        ),
        (
            "hermes-allowlist-chmod",
            "hermes.yaml",
            "approvals:\n  mode: manual\n  allowlist:\n    - \"chmod *\"\n",
            "auto-approves probe command",
        ),
        (
            "opencode-default-omitted",
            "opencode.json",
            r#"{}"#,
            "missing explicit `permission`",
        ),
        (
            "opencode-permission-allow",
            "opencode.json",
            r#"{"permission": "allow"}"#,
            "permission=\"allow\"",
        ),
        (
            "opencode-bash-wildcard-allow",
            "opencode.json",
            r#"{"permission": {"bash": {"*": "allow"}}}"#,
            "auto-approves arbitrary shell commands",
        ),
        (
            "opencode-bash-no-star-fallback",
            "opencode.json",
            r#"{"permission": {"bash": {"git status": "allow"}}}"#,
            "fallback",
        ),
        (
            "claude-bypass-permissions",
            "claude-code.json",
            r#"{"permissions": {"defaultMode": "bypassPermissions"}}"#,
            "bypassPermissions",
        ),
        (
            "claude-bash-wildcard",
            "claude-code.json",
            r#"{"permissions": {"defaultMode": "default", "allow": ["Bash(*)"]}}"#,
            "Bash(*)",
        ),
        (
            "claude-disable-hooks",
            "claude-code.json",
            r#"{"permissions": {"defaultMode": "default"}, "disableAllHooks": true}"#,
            "disableAllHooks=true",
        ),
        (
            "invalid-json-fails-closed",
            "opencode.json",
            "{ not valid json",
            "unreadable",
        ),
    ];

    for (label, file, content, expected_needle) in cases {
        let tmp = TempDir::new(label)?;
        let profiles = write_strict_profiles(&tmp, "run")?;
        tmp.write(&format!("run/{file}"), content)?;
        let dir_arg = profiles.to_string_lossy().into_owned();

        let out = run_stenio(&["hostops", "harness-approvals", "--dir", &dir_arg]);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(
            out.status.code(),
            Some(1),
            "case {label} should fail; stdout:\n{stdout}"
        );
        assert!(
            stdout.contains("FAIL HARNESS-UNATTENDED-APPROVALS")
                && stdout.contains(expected_needle),
            "case {label} missing {expected_needle:?} in:\n{stdout}"
        );
    }
    Ok(())
}

#[test]
fn missing_declared_profile_fails_closed() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new("missing")?;
    let profiles = write_strict_profiles(&tmp, "run")?;
    fs::remove_file(profiles.join("hermes.yaml"))?;
    let dir_arg = profiles.to_string_lossy().into_owned();

    let out = run_stenio(&["hostops", "harness-approvals", "--dir", &dir_arg]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    assert!(
        stdout.contains("hermes") && stdout.contains("missing"),
        "{stdout}"
    );
    Ok(())
}

#[test]
fn project_config_loosening_turns_profile_gate_and_tree_scan_red()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new("project")?;
    let profiles = write_strict_profiles(&tmp, "run")?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo)?;

    // Benign project config (does not touch permissions) passes both CLI and static scan.
    tmp.write(
        "repo/opencode.json",
        r#"{"$schema": "https://opencode.ai/config.json", "instructions": ["AGENTS.md"]}"#,
    )?;
    let dir_arg = profiles.to_string_lossy().into_owned();
    let repo_arg = repo.to_string_lossy().into_owned();
    let ok_out = run_stenio(&[
        "hostops",
        "harness-approvals",
        "--dir",
        &dir_arg,
        "--project",
        &repo_arg,
    ]);
    assert_eq!(
        ok_out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&ok_out.stdout)
    );

    // Project opencode.json loosens bash permissions to allow chmod -> turns check RED.
    tmp.write(
        "repo/opencode.json",
        r#"{"permission": {"bash": {"chmod *": "allow"}}}"#,
    )?;
    let bad_out = run_stenio(&[
        "hostops",
        "harness-approvals",
        "--dir",
        &dir_arg,
        "--project",
        &repo_arg,
    ]);
    let bad_stdout = String::from_utf8_lossy(&bad_out.stdout);
    assert_eq!(bad_out.status.code(), Some(1), "{bad_stdout}");
    assert!(bad_stdout.contains("opencode.json"), "{bad_stdout}");

    // Also caught by `stenio --only HARNESS-UNATTENDED-APPROVALS --path <repo>` and `--gate`.
    let scan_only = run_stenio(&[
        "--only",
        "HARNESS-UNATTENDED-APPROVALS",
        "--path",
        &repo_arg,
    ]);
    let scan_stdout = String::from_utf8_lossy(&scan_only.stdout);
    assert_eq!(scan_only.status.code(), Some(1), "{scan_stdout}");
    assert!(
        scan_stdout.contains("HARNESS-UNATTENDED-APPROVALS"),
        "{scan_stdout}"
    );

    let gate_out = run_stenio(&["--gate", "--path", &repo_arg]);
    let gate_stdout = String::from_utf8_lossy(&gate_out.stdout);
    assert_eq!(gate_out.status.code(), Some(1), "{gate_stdout}");
    assert!(
        gate_stdout.contains("HARNESS-UNATTENDED-APPROVALS"),
        "{gate_stdout}"
    );

    // Project config adding an extra allow entry not in the owner profile also fails.
    tmp.write(
        "repo/opencode.json",
        r#"{"permission": {"bash": {"curl *": "allow"}}}"#,
    )?;
    let widen_out = run_stenio(&[
        "hostops",
        "harness-approvals",
        "--dir",
        &dir_arg,
        "--project",
        &repo_arg,
    ]);
    let widen_stdout = String::from_utf8_lossy(&widen_out.stdout);
    assert_eq!(widen_out.status.code(), Some(1), "{widen_stdout}");
    assert!(
        widen_stdout.contains("not declared in the unattended profile"),
        "{widen_stdout}"
    );
    Ok(())
}

#[test]
fn explain_and_invalid_args_work() {
    let explain = run_stenio(&["--explain", "HARNESS-UNATTENDED-APPROVALS"]);
    let stdout = String::from_utf8_lossy(&explain.stdout);
    assert_eq!(explain.status.code(), Some(0), "{stdout}");
    assert!(stdout.contains("HARNESS-UNATTENDED-APPROVALS"), "{stdout}");

    let bad_harness = run_stenio(&["hostops", "harness-approvals", "--harness", "unknown-tool"]);
    assert_eq!(bad_harness.status.code(), Some(2));
}
