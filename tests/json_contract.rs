//! GB-703, GB-704 and GB-695: `--json` is a contract, so these tests read it with a parser.
//!
//! A flag the engine accepts and then ignores cannot be detected by its caller: the caller reads
//! prose as if it were data. Here every `--json` run either prints one document a real parser
//! accepts, or is refused with the usage exit code; every finding states its rule class; and the
//! ghost footer counts the queue instead of the filter.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

type Fallible = Result<(), Box<dyn std::error::Error>>;

/// A throwaway tree, removed when the test ends whatever it does.
struct Tree(PathBuf);

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Tree {
    fn new(label: &str) -> std::io::Result<Self> {
        let root = std::env::temp_dir().join(format!("stenio-json-{}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("src"))?;
        Ok(Tree(root))
    }

    fn write(&self, relative: &str, body: &str) -> std::io::Result<()> {
        let path = self.0.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, body)
    }

    fn run(&self, args: &[&str]) -> Result<(i32, String, String), Box<dyn std::error::Error>> {
        let out = Command::new(env!("CARGO_BIN_EXE_stenio"))
            .current_dir(&self.0)
            .args(args)
            .output()?;
        Ok((
            out.status.code().ok_or("killed")?,
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ))
    }
}

/// Assembled so that this file holds no line a rule reports.
fn panicking() -> String {
    format!("fn a(x: Option<u8>) -> u8 {{ x.{}() }}\n", "unwrap")
}

/// Five open rows: two present objects, one classed-but-gone file, one class-X gone service (the
/// only closable row) and one row that names no object at all.
const QUEUE: &str = "| ID | Item | Ref | Sev | State | Origin | Recurrence |\n\
|---|---|---|---|---|---|---|\n\
| **GB-901** | **Script that still ships.** `scripts/live.sh` runs daily. | [`doc.md`](doc.md) | 🟡 | open | Owner, 2025-12-01 | — |\n\
| **GB-902** | **Old file row.** `scripts/gone.sh` was dropped. Classe: R | [`doc.md`](doc.md) | 🟡 | open | Owner, 2025-12-01 | — |\n\
| **GB-903** | **Live unit.** service: `live-svc` must expose metrics. | [`doc.md`](doc.md) | 🟡 | open | Owner, 2025-12-01 | — |\n\
| **GB-904** | **Retired unit.** service: `dead-svc` was removed. [X] | [`doc.md`](doc.md) | 🟡 | open | Owner, 2025-12-20 | — |\n\
| **GB-905** | **Loose note without an object.** Nothing to prove here. | [`doc.md`](doc.md) | 🟡 | open | Owner, 2025-12-01 | — |\n";

/// The number that follows `label` in the ghost footer (`alive 2` answers 2).
fn count_after(line: &str, label: &str) -> usize {
    line.split(&format!("{label} "))
        .nth(1)
        .map(|rest| {
            rest.chars()
                .take_while(char::is_ascii_digit)
                .collect::<String>()
        })
        .and_then(|digits| digits.parse().ok())
        .unwrap_or_default()
}

/// GB-703: one document, nothing else, and the same entries the text report numbers.
#[test]
fn gate_json_is_one_parsed_document_matching_the_text_report() -> Fallible {
    let tree = Tree::new("gate")?;
    tree.write("src/a.rs", &panicking())?;

    let (code, stdout, stderr) = tree.run(&["--gate", "--path", ".", "--json"])?;
    assert_eq!(code, 1, "a blocking finding fails the gate: {stderr}");
    let document: serde_json::Value = serde_json::from_str(&stdout)?;

    let entries = document["violations"]
        .as_array()
        .ok_or("violations must be an array")?;
    assert!(
        document["gate"] == serde_json::json!("rejected"),
        "{stdout}"
    );

    let (_, text, _) = tree.run(&["--gate", "--path", "."])?;
    let printed = text
        .split("Found ")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|count| count.parse::<usize>().ok())
        .ok_or("the text report states no blocking count")?;
    assert_eq!(
        entries.len(),
        printed,
        "one JSON entry per numbered text finding: {stdout}"
    );
    assert_eq!(document["blocking"].as_u64(), Some(printed as u64));

    let mut per_class = 0_u64;
    for entry in entries {
        let class = entry["class"]
            .as_str()
            .ok_or("a finding with class: null")?;
        assert!(!class.is_empty(), "a finding with an empty class");
        per_class += 1;
    }
    let totals = document["totals_per_class"]
        .as_object()
        .ok_or("totals_per_class must be an object")?;
    let summed: u64 = totals.values().filter_map(serde_json::Value::as_u64).sum();
    assert_eq!(summed, per_class, "the class totals add up to the findings");

    let classes: Vec<&str> = entries.iter().filter_map(|e| e["class"].as_str()).collect();
    assert!(
        classes.contains(&"RUST"),
        "RUST-NO-UNWRAP states its class: {classes:?}"
    );
    Ok(())
}

/// GB-704: the finding of a known rule carries that rule's class, never `null`.
#[test]
fn a_violation_states_its_rule_class_in_json() -> Fallible {
    let tree = Tree::new("class")?;
    tree.write("src/a.rs", &panicking())?;

    let (code, stdout, stderr) = tree.run(&[
        "--scope",
        "project",
        "--only",
        "RUST-NO-UNWRAP",
        "--path",
        ".",
        "--json",
    ])?;
    assert_eq!(code, 1, "{stderr}");
    let report: serde_json::Value = serde_json::from_str(&stdout)?;
    let first = report["violations"]
        .get(0)
        .ok_or("one finding for the selected rule")?;
    assert_eq!(first["rule_id"], serde_json::json!("RUST-NO-UNWRAP"));
    assert_eq!(first["class"], serde_json::json!("RUST"));
    Ok(())
}

/// GB-703: where the mode prints prose, `--json` is refused with exit 2 and says so.
#[test]
fn json_is_refused_where_the_mode_prints_prose() -> Fallible {
    let tree = Tree::new("refuse")?;
    for mode in ["--health", "--gaming", "--list", "--graph"] {
        let (code, stdout, stderr) = tree.run(&[mode, "--path", ".", "--json"])?;
        assert_eq!(code, 2, "{mode} --json refuses with the usage code");
        assert!(
            stdout.trim().is_empty(),
            "{mode}: nothing on stdout, got {stdout}"
        );
        assert!(
            stderr.contains("--json is not supported with"),
            "{mode}: {stderr}"
        );
        assert!(stderr.contains(mode), "{mode} must be named: {stderr}");
    }
    Ok(())
}

/// GB-695: `--only-obsolete` filters the rows printed, never the census.
#[test]
fn ghost_footer_counts_the_queue_not_the_filter() -> Fallible {
    let tree = Tree::new("ghost")?;
    tree.write("governance/backlog.md", QUEUE)?;
    tree.write("scripts/live.sh", "")?;
    tree.write(
        "facts.json",
        r#"{"services": ["live-svc"], "hosts": ["psicopompo"]}"#,
    )?;
    let facts = tree.0.join("facts.json");
    let facts = facts.to_str().ok_or("fixture facts path")?;

    let (code, stdout, stderr) = tree.run(&[
        "backlog",
        "ghost",
        "--queue",
        "GB",
        "--path",
        ".",
        "--facts",
        facts,
        "--today",
        "2026-01-12",
        "--only-obsolete",
    ])?;
    assert_eq!(code, 0, "{stderr}");
    let footer = stdout
        .lines()
        .find(|line| line.contains("open row(s)"))
        .ok_or("the ghost report states no footer")?;
    let counts = [
        "alive",
        "pending",
        "obsolete",
        "unclassed",
        "keep",
        "unproven",
        "no-object",
    ]
    .map(|label| count_after(footer, label));
    assert_eq!(
        counts.iter().sum::<usize>(),
        5,
        "the footer counts the 5 open rows, not the 1 shown: {footer}"
    );
    assert!(
        footer.starts_with("1 of 5 open row(s) shown"),
        "the footer states the queue and the printed subset: {footer}"
    );
    assert_eq!(
        stdout
            .lines()
            .filter(|line| line.starts_with("GB-"))
            .count(),
        1,
        "the filter printed the one closable row: {stdout}"
    );

    let (code, all, _) = tree.run(&[
        "backlog",
        "ghost",
        "--queue",
        "GB",
        "--path",
        ".",
        "--facts",
        facts,
        "--today",
        "2026-01-12",
    ])?;
    assert_eq!(code, 0);
    assert!(
        all.contains("5 of 5 open row(s) shown"),
        "unfiltered, the subset is the queue: {all}"
    );
    assert_eq!(
        all.lines().filter(|line| line.starts_with("GB-")).count(),
        5,
        "{all}"
    );
    Ok(())
}
