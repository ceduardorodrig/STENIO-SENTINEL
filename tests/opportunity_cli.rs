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
    Command::new(bin())
        .args(args)
        // This machine's ledger, local or served, must not decide the test.
        .env("HOME", std::env::temp_dir().join("stenio-cli-no-ledger"))
        .env_remove("STENIO_HUB_DB")
        .env_remove("STENIO_HUB_URL")
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("XDG_STATE_HOME")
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

fn base_args(root: &Path, title: &str) -> Vec<String> {
    vec![
        "opportunity".to_string(),
        "add".to_string(),
        "--path".to_string(),
        root.display().to_string(),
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
    ]
}

/// The base arguments plus a class; `S` by default, because most cases here are about the
/// writer, not about the class. `--dry-run` is appended last.
fn add_args(root: &Path, title: &str, dry_run: bool) -> Vec<String> {
    let mut args = base_args(root, title);
    args.push("--class".to_string());
    args.push("S".to_string());
    if dry_run {
        args.push("--dry-run".to_string());
    }
    args
}

/// The same arguments with another class letter.
fn with_class(args: &[String], class: &str) -> Vec<String> {
    let mut out = args.to_vec();
    if let Some(at) = out.iter().position(|a| a == "--class")
        && at + 1 < out.len()
    {
        out[at + 1] = class.to_string();
    }
    out
}

/// The same arguments without any class: the command an operator wrote before the gate.
fn without_class(args: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut skip = false;
    for arg in args {
        if skip {
            skip = false;
            continue;
        }
        if arg == "--class" {
            skip = true;
            continue;
        }
        out.push(arg.clone());
    }
    out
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
        "--class",
        "--pattern-ref",
        "--prove",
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
        stdout.contains("GB-003") && stdout.contains("**Stenio: CLI-RULE [S].**"),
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
    assert!(after.contains("| **GB-003** | **Stenio: CLI-RULE [S].**"));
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

/// Joins the ledger and returns its worker id, so a queue write is recorded where the outside-
/// engine check reads it.
fn join(root: &Path) -> String {
    let out = run_in(root, &["hub", "join", "--harness", "hermes", "--json"]);
    assert!(
        out.status.success(),
        "hub join: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let reply = String::from_utf8_lossy(&out.stdout).to_string();
    let start = reply.find("\"worker\":\"").map(|i| i + 10).unwrap_or(0);
    let tail = &reply[start..];
    tail[..tail.find('"').unwrap_or(tail.len())].to_string()
}

/// Runs the binary against a vault that has its own ledger, so `backlog_write` is recorded.
fn run_in(root: &Path, args: &[&str]) -> Output {
    fs::create_dir_all(root.join("home")).ok();
    Command::new(bin())
        .args(args)
        .env("HOME", root.join("home"))
        .env("STENIO_HUB_DB", root.join("hub.db"))
        .env_remove("STENIO_HUB_URL")
        .env_remove("STENIO_HUB_WORKER")
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("XDG_STATE_HOME")
        .output()
        .unwrap_or_else(|e| panic!("cannot run {}: {e}", bin()))
}

fn said(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// The command an operator wrote before the gate must be refused by name, never panic, and
/// nothing may be written: a row without a class is what made `backlog ghost` report `class:
/// null` for 87% of the queue.
#[test]
fn a_row_without_a_class_is_refused_naming_the_four_classes() {
    let v = vault("needs-class");
    let before = fs::read(v.0.join("governance/backlog.md")).unwrap_or_default();
    let args = without_class(&add_args(&v.0, "UNCLASSED", false));

    let out = run(&args.iter().map(String::as_str).collect::<Vec<_>>());
    let text = said(&out);
    assert!(
        !out.status.success(),
        "a row without a class was written: {text}"
    );
    for needle in ["--class is required", "D (", "R (", "O (", "S ("] {
        assert!(
            text.contains(needle),
            "the refusal must name {needle}: {text}"
        );
    }
    assert!(
        !text.contains("panicked"),
        "the old command must be refused, never panic: {text}"
    );
    assert_eq!(
        fs::read(v.0.join("governance/backlog.md")).unwrap_or_default(),
        before,
        "the refused add wrote the queue"
    );

    let json = run(&without_class(&add_args(&v.0, "UNCLASSED", false))
        .into_iter()
        .chain(["--json".to_string()])
        .collect::<Vec<_>>()
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>());
    assert!(!json.status.success(), "the JSON refusal exited 0");
    assert!(
        String::from_utf8_lossy(&json.stdout).contains("--class is required"),
        "a JSON caller must get the refusal on stdout: {}",
        said(&json)
    );
}

/// A catalogue whose second pattern was measured on three different days, the first on one.
const CATALOGUE: &str = "# Failure patterns\n\n\
    ## 1. The list that rots\n\n\
    **Evidence.** 2026-11-06, once.\n\n\
    ## 2. The rule that exists on paper only\n\n\
    2026-09-29 in the mirror; 2026-11-06 in the permissions; 2026-11-23 in the backups.\n";

fn seed_catalogue(v: &Vault) -> bool {
    fs::write(v.0.join("governance/failure-patterns.md"), CATALOGUE).is_ok()
}

/// `--class R` is the class that floods the queue, so it is the one that must be earned: the
/// pattern is named, and the file itself must carry three dated occurrences.
#[test]
fn a_rule_needs_a_pattern_with_three_dated_occurrences_read_from_the_file() {
    let v = vault("pattern");
    assert!(seed_catalogue(&v));
    let before = fs::read(v.0.join("governance/backlog.md")).unwrap_or_default();

    let no_ref = with_class(&add_args(&v.0, "RICH-RULE", false), "R");
    let out = run(&no_ref.iter().map(String::as_str).collect::<Vec<_>>());
    assert!(!out.status.success(), "--class R without a pattern passed");
    assert!(said(&out).contains("needs --pattern-ref"), "{}", said(&out));

    let thin = run(&no_ref
        .iter()
        .chain(
            [
                "--pattern-ref".to_string(),
                "the-list-that-rots".to_string(),
            ]
            .iter(),
        )
        .map(String::as_str)
        .collect::<Vec<_>>());
    let text = said(&thin);
    assert!(
        !thin.status.success(),
        "one dated occurrence passed: {text}"
    );
    assert!(text.contains("1 dated occurrence"), "{text}");
    assert_eq!(
        fs::read(v.0.join("governance/backlog.md")).unwrap_or_default(),
        before,
        "a refused rule wrote the queue"
    );

    let earned = run(&no_ref
        .iter()
        .chain(
            [
                "--pattern-ref".to_string(),
                "the-rule-that-exists-on-paper-only".to_string(),
            ]
            .iter(),
        )
        .map(String::as_str)
        .collect::<Vec<_>>());
    assert!(
        earned.status.success(),
        "three dated occurrences were refused: {}",
        said(&earned)
    );
    let queue = fs::read_to_string(v.0.join("governance/backlog.md")).unwrap_or_default();
    assert!(queue.contains("**Stenio: RICH-RULE [R].**"), "{queue}");
    assert!(
        queue.contains("Pattern: the-rule-that-exists-on-paper-only."),
        "the row must cite the pattern it answers: {queue}"
    );
}

/// A defect carries `[D]` and a date; `backlog ghost` reads both, and reads neither once they
/// are removed — the mutation proof that the gate is what makes them non-null.
#[test]
fn a_defect_is_written_with_its_marker_and_date_and_ghost_reads_both() {
    let v = vault("defect");
    let today = chrono::Local::now().format("%Y-%m-%d").to_string();
    let args: Vec<String> = with_class(&add_args(&v.0, "DEFECT-X", false), "D")
        .into_iter()
        .chain([
            "--prove".to_string(),
            "stenio backlog close GB-1 -> panic at close.rs:12".to_string(),
        ])
        .collect();
    let added = run(&args.iter().map(String::as_str).collect::<Vec<_>>());
    assert!(
        added.status.success(),
        "a defect was refused: {}",
        said(&added)
    );
    let queue = fs::read_to_string(v.0.join("governance/backlog.md")).unwrap_or_default();
    assert!(queue.contains("**Stenio: DEFECT-X [D].**"), "{queue}");
    assert!(
        queue.contains(&format!("Origin: test, harness, {today}.")),
        "the opening date must be stamped into the item: {queue}"
    );
    assert!(
        queue.contains(&format!("| test, harness — {today} |")),
        "the opening date must be stamped into the Origin cell: {queue}"
    );

    let facts = v.0.join("facts.json");
    assert!(
        fs::write(&facts, "{\"services\":[],\"hosts\":[]}").is_ok(),
        "cannot write the facts snapshot"
    );
    let ghost = |root: &Path| {
        run(&[
            "backlog",
            "ghost",
            "--path",
            root.to_str().unwrap_or_default(),
            "--queue",
            "GB",
            "--json",
            "--today",
            &today,
            "--facts",
            facts.to_str().unwrap_or_default(),
        ])
    };
    let clean = ghost(&v.0);
    let text = said(&clean);
    let row = text
        .lines()
        .find(|l| l.contains("\"GB-003\""))
        .unwrap_or_else(|| panic!("no GB-003 finding in {text}"));
    assert!(row.contains("\"class\":\"D\""), "{row}");
    assert!(row.contains("\"age_days\":0"), "{row}");

    // Mutation: the row the old command wrote — no marker, no date — is exactly the
    // `class: null` / `age: null` row the ghost audit used to report.
    let old = queue.replace(" [D]", "").replace(&today, "—");
    assert!(fs::write(v.0.join("governance/backlog.md"), old).is_ok());
    let mutated = said(&ghost(&v.0));
    let row = mutated
        .lines()
        .find(|l| l.contains("\"GB-003\""))
        .unwrap_or_else(|| panic!("no GB-003 finding after the mutation: {mutated}"));
    assert!(row.contains("\"class\":null"), "{row}");
    assert!(row.contains("\"age_days\":null"), "{row}");
}

/// The freeze that stops a close stops a filing: an archive edited by hand refuses the add,
/// with the same words and the same way out the close gives.
#[test]
fn an_add_is_refused_while_the_archive_is_drifted() {
    let v = vault("drift");
    let root = v.0.clone();
    let path = root.to_str().unwrap_or_default();
    // A keeper row stays open: the add inserts after the last GB row, and this case is about the
    // archive, not about an empty queue.
    let queue_file = root.join("governance/backlog.md");
    let mut opened = fs::read_to_string(&queue_file).unwrap_or_default();
    opened.push_str(
        "| **GB-010** | keeper | [`area.md`](area.md) | 🟡 | open | a, 2026-11-01 | — |\n",
    );
    assert!(
        fs::write(&queue_file, opened).is_ok(),
        "cannot seed the keeper row"
    );
    let _worker = join(&root);
    let seeded = run_in(
        &root,
        &[
            "backlog",
            "close",
            "GB-001",
            "--state",
            "discarded",
            "--note",
            "seed",
            "--path",
            path,
        ],
    );
    assert!(
        seeded.status.success(),
        "the seed close must record the archive hash: {}",
        said(&seeded)
    );
    let first = run_in(
        &root,
        &add_args(&root, "BEFORE-DRIFT", false)
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
    );
    assert!(
        first.status.success(),
        "an add on a clean archive must pass: {}",
        said(&first)
    );

    let archive = root.join("governance/backlog-archive.md");
    let mut text = fs::read_to_string(&archive).unwrap_or_default();
    text.push_str(
        "| **GB-009** | hand edit | [`area.md`](area.md) | 🔵 | resolved | 2026-12-01 | — |\n",
    );
    assert!(
        fs::write(&archive, text).is_ok(),
        "cannot hand-edit the archive"
    );

    let after = run_in(
        &root,
        &add_args(&root, "AFTER-DRIFT", false)
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
    );
    let words = said(&after);
    assert!(
        !after.status.success(),
        "a drifted archive took a row: {words}"
    );
    assert!(words.contains("outside the engine"), "{words}");
    assert!(words.contains("stenio backlog adopt"), "{words}");
    let queue = fs::read_to_string(root.join("governance/backlog.md")).unwrap_or_default();
    assert!(
        !queue.contains("AFTER-DRIFT"),
        "the row was written anyway:\n{queue}"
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
