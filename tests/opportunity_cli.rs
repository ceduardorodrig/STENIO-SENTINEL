//! End-to-end cycle of `stenio opportunity add`: `--help` must advertise the subcommand, and the
//! command must insert exactly one row (or none, under `--dry-run`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BACKLOG: &str = "| ID | Item | Ref | Sev | State | Origin | Recurrence |\n\
|---|---|---|---|---|---|---|\n\
| **GB-001** | plain item | [`area.md`](area.md) | 🟡 | open | a | — |\n";

const ARCHIVE: &str = "| ID | Item | Ref | Sev | State | Closed | Recurred-by |\n\
|---|---|---|---|---|---|---|\n\
| **GB-002** | old | [`area.md`](area.md) | 🔵 | resolved | 2026-11-01 | — |\n";

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_stenio")
}

fn run(args: &[&str]) -> Output {
    spawn(None, args)
}

/// The same command from `dir`, so the vault has to be discovered from there (GB-339).
fn run_in(dir: &Path, args: &[&str]) -> Output {
    spawn(Some(dir), args)
}

fn spawn(dir: Option<&Path>, args: &[&str]) -> Output {
    let mut command = Command::new(bin());
    command
        .args(args)
        // This machine's ledger, local or served, must not decide the test.
        .env("HOME", std::env::temp_dir().join("stenio-cli-no-ledger"))
        .env_remove("STENIO_HUB_DB")
        .env_remove("STENIO_HUB_URL")
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("XDG_STATE_HOME");
    if let Some(dir) = dir {
        command.current_dir(dir);
    }
    command
        .output()
        .unwrap_or_else(|e| panic!("cannot run {}: {e}", bin()))
}

struct Vault(PathBuf);

impl Drop for Vault {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn vault(label: &str) -> Vault {
    let root = std::env::temp_dir().join(format!("stenio-cli-{}-{label}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let gov = root.join("governance");
    let ok = fs::create_dir_all(&gov).is_ok()
        && fs::write(gov.join("backlog.md"), BACKLOG).is_ok()
        && fs::write(gov.join("backlog-archive.md"), ARCHIVE).is_ok()
        && fs::write(
            gov.join("area.md"),
            "---\ntags: [gov]\npending: [GB-001]\n---\n# Area\n",
        )
        .is_ok();
    assert!(ok, "cannot seed the fixture vault");
    Vault(root)
}

fn add_args(root: &Path, title: &str, dry_run: bool) -> Vec<String> {
    let mut args = row_args(title, dry_run);
    args.insert(2, root.display().to_string());
    args.insert(2, "--path".to_string());
    args
}

/// The same command without `--path`: the vault has to be discovered (GB-339).
fn row_args(title: &str, dry_run: bool) -> Vec<String> {
    let mut args = vec![
        "opportunity".to_string(),
        "add".to_string(),
        "--title".to_string(),
        title.to_string(),
        "--evidence".to_string(),
        "seen".to_string(),
        "--desired".to_string(),
        "do it".to_string(),
        "--acceptance".to_string(),
        "fixture".to_string(),
        "--origin".to_string(),
        "test, harness".to_string(),
        "--ref".to_string(),
        "governance/area.md".to_string(),
    ];
    if dry_run {
        args.push("--dry-run".to_string());
    }
    args
}

/// A directory with no queue under it, so discovery from there finds nothing.
fn no_vault(label: &str) -> Vault {
    let root = std::env::temp_dir().join(format!("stenio-cli-{}-{label}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    assert!(fs::create_dir_all(&root).is_ok());
    Vault(root)
}

#[test]
fn help_advertises_the_opportunity_add_subcommand() {
    let out = run(&["--help"]);
    let help = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "stenio --help failed");
    assert!(
        help.contains("opportunity add"),
        "subcommand missing from --help:\n{help}"
    );

    let out = run(&["opportunity", "add", "--help"]);
    let sub = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "opportunity add --help must exit 0");
    for flag in [
        "--title",
        "--evidence",
        "--desired",
        "--acceptance",
        "--origin",
        "--dry-run",
    ] {
        assert!(sub.contains(flag), "{flag} missing from subcommand help");
    }
}

#[test]
fn cli_dry_run_writes_nothing_and_a_real_run_adds_one_row() {
    let v = vault("cycle");
    let before = fs::read(v.0.join("governance/backlog.md")).unwrap_or_default();

    let dry = run(&add_args(&v.0, "CLI-RULE", true)
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>());
    let stdout = String::from_utf8_lossy(&dry.stdout);
    assert!(
        dry.status.success(),
        "dry run failed: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    assert!(
        stdout.contains("GB-003") && stdout.contains("**Stenio: CLI-RULE.**"),
        "{stdout}"
    );
    assert_eq!(
        fs::read(v.0.join("governance/backlog.md")).unwrap_or_default(),
        before,
        "dry run must not write the backlog"
    );

    let real = run(&add_args(&v.0, "CLI-RULE", false)
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>());
    let stdout = String::from_utf8_lossy(&real.stdout);
    assert!(
        real.status.success(),
        "add failed: {}",
        String::from_utf8_lossy(&real.stderr)
    );
    assert!(
        stdout.contains("GB-003"),
        "the created id must be printed: {stdout}"
    );
    let after = fs::read_to_string(v.0.join("governance/backlog.md")).unwrap_or_default();
    assert_eq!(after.lines().count(), BACKLOG.lines().count() + 1);
    assert!(after.contains("| **GB-003** | **Stenio: CLI-RULE.**"));
    let doc = fs::read_to_string(v.0.join("governance/area.md")).unwrap_or_default();
    assert!(doc.contains("pending: [GB-001, GB-003]"), "{doc}");

    let again = run(&add_args(&v.0, "CLI-RULE", false)
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>());
    assert!(!again.status.success(), "duplicate title must be refused");
    let stderr = String::from_utf8_lossy(&again.stderr);
    assert!(
        stderr.contains("duplicate") && stderr.contains("GB-003"),
        "{stderr}"
    );
}

/// GB-520: `--ref egm-method-with-stenio.md` names a document that sits next to the queue file
/// (`governance/`), so the row must link `egm-method-with-stenio.md` and the backlog audit must
/// not report the row as drifted.
#[test]
fn bare_ref_links_the_document_beside_the_queue_and_drifts_in_neither_direction() {
    let v = vault("beside-ref");
    let doc_rel = "governance/egm-method-with-stenio.md";
    assert!(
        fs::write(
            v.0.join(doc_rel),
            "---\ntags: [gov]\npending: []\n---\n# EGM\n"
        )
        .is_ok(),
        "cannot seed the referenced document"
    );
    let mut args = add_args(&v.0, "REF-LINK", false);
    let at = args.iter().position(|a| a == "governance/area.md");
    assert!(at.is_some(), "the --ref value must be in the args");
    if let Some(i) = at {
        args[i] = "egm-method-with-stenio.md".to_string();
    }

    let added = run(&args.iter().map(String::as_str).collect::<Vec<_>>());
    assert!(
        added.status.success(),
        "add failed: {}",
        String::from_utf8_lossy(&added.stderr)
    );
    let queue = fs::read_to_string(v.0.join("governance/backlog.md")).unwrap_or_default();
    assert!(
        queue.contains("[`egm-method-with-stenio.md`](egm-method-with-stenio.md)"),
        "the link must be relative to the queue file:\n{queue}"
    );
    assert!(
        !queue.contains("](../egm-method-with-stenio.md)"),
        "the link must not climb out of the queue directory:\n{queue}"
    );
    assert!(
        fs::read_to_string(v.0.join(doc_rel))
            .unwrap_or_default()
            .contains("pending: [GB-003]"),
        "the referenced document must declare the new row"
    );

    let audit = || {
        run(&[
            "--path",
            &v.0.display().to_string(),
            "--scope",
            "vault",
            "--only",
            "DOC-BACKLOG-DRIFT",
        ])
    };
    let clean = audit();
    let text = String::from_utf8_lossy(&clean.stdout).to_string();
    assert!(
        !text.contains("DOC-BACKLOG-DRIFT"),
        "a row written by opportunity add must not drift:\n{text}"
    );

    // Mutation proof: the link the row used before the fix is what the same audit reports.
    let old = queue.replace(
        "](egm-method-with-stenio.md)",
        "](../egm-method-with-stenio.md)",
    );
    assert!(fs::write(v.0.join("governance/backlog.md"), old).is_ok());
    let drifted = audit();
    let text = String::from_utf8_lossy(&drifted.stdout).to_string();
    assert!(
        text.contains("DOC-BACKLOG-DRIFT") && text.contains("GB-003"),
        "the audit must report the old link, else the check above proves nothing:\n{text}"
    );
}

/// GB-339: the engine no longer assumes where the owner's vault is. Without `--path` and with no
/// queue reachable from the working directory, the command refuses, names `--path` and writes
/// nothing — it does not fall back to a path of its own.
#[test]
fn without_path_and_without_a_discoverable_vault_the_command_refuses() {
    let empty = no_vault("nowhere");
    let args = row_args("NO-VAULT-RULE", false);
    let out = run_in(
        &empty.0,
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "a refusal exits 1: {err}");
    assert!(
        err.contains("no backlog queue"),
        "the refusal must say what is missing: {err}"
    );
    assert!(
        err.contains("--path"),
        "the refusal must name --path: {err}"
    );
    assert!(
        !err.contains("agentic-ai"),
        "the engine must not name a host path: {err}"
    );
    assert_eq!(
        fs::read_dir(&empty.0).map(Iterator::count).unwrap_or(1),
        0,
        "nothing may be written when the vault is unknown"
    );
}

/// GB-339: the two ways the vault may be known — an explicit `--path` from an unrelated
/// directory, and discovery from inside the vault — both write the row into that vault.
#[test]
fn explicit_path_and_discovered_vault_both_add_the_row() {
    let v = vault("resolve");
    let elsewhere = no_vault("elsewhere");
    let explicit = add_args(&v.0, "EXPLICIT-RULE", false);
    let out = run_in(
        &elsewhere.0,
        &explicit.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    assert!(
        out.status.success(),
        "--path must be enough: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let discovered = row_args("DISCOVERED-RULE", false);
    let out = run_in(
        &v.0.join("governance"),
        &discovered.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    assert!(
        out.status.success(),
        "discovery from inside the vault must be enough: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let queue = fs::read_to_string(v.0.join("governance/backlog.md")).unwrap_or_default();
    assert!(
        queue.contains("EXPLICIT-RULE") && queue.contains("DISCOVERED-RULE"),
        "both rows must land in the vault:\\n{queue}"
    );
    assert_eq!(
        fs::read_dir(&elsewhere.0).map(Iterator::count).unwrap_or(1),
        0,
        "an explicit --path must not write into the working directory"
    );
}
