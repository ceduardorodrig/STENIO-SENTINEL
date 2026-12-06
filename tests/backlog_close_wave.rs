//! `stenio backlog close-wave`: many rows, one queue lock, one shared receipt.
//!
//! The five cases are the contract. A wave of three proved rows closes all three and records three
//! row events plus one wave event; a wave with one unproved row closes the other two and names the
//! third; the lock is gone the moment the wave returns, so a second worker writes at once; a
//! multi-row receipt refuses a row proved by another command; and a single close is still exactly
//! what it was.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Instant;

const BACKLOG: &str = "| ID | Item | Ref | Sev | State | Origin | Recurrence |\n\
|---|---|---|---|---|---|---|\n\
| **GB-001** | first work | [`area.md`](area.md) | 🟡 | open | a | — |\n\
| **GB-002** | second work | [`area.md`](area.md) | 🔵 | open | a | — |\n\
| **GB-003** | third work | [`area.md`](area.md) | 🟡 | open | a | — |\n\
| **GB-004** | fourth work | [`area.md`](area.md) | 🔵 | open | a | — |\n";

const ARCHIVE: &str = "| ID | Item | Ref | Sev | State | Closed | Recurred-by |\n\
|---|---|---|---|---|---|---|\n";

const AREA: &str = "---\ntags: [gov]\npending: [GB-001, GB-002, GB-003]\n---\n# area\n";

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_stenio")
}

/// A throwaway vault and ledger, removed when the test ends.
struct Place {
    root: PathBuf,
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl Place {
    fn new(label: &str) -> Self {
        let root = std::env::temp_dir().join(format!("stenio-wave-{}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for dir in ["home", "governance"] {
            fs::create_dir_all(root.join(dir)).expect("fixture directory");
        }
        let gov = root.join("governance");
        fs::write(gov.join("backlog.md"), BACKLOG).expect("backlog");
        fs::write(gov.join("backlog-archive.md"), ARCHIVE).expect("archive");
        fs::write(gov.join("area.md"), AREA).expect("area");
        Place { root }
    }

    fn gov(&self) -> PathBuf {
        self.root.join("governance")
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(bin())
            .args(args)
            .env("HOME", self.root.join("home"))
            .env("STENIO_HUB_DB", self.root.join("hub.db"))
            .env_remove("STENIO_HUB_URL")
            .env_remove("STENIO_HUB_WORKER")
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_STATE_HOME")
            .output()
            .unwrap_or_else(|e| panic!("cannot run {}: {e}", bin()))
    }

    /// Writes the wave file and returns its path.
    fn wave(&self, lines: &[(&str, &str, Option<&str>)]) -> PathBuf {
        let mut text = String::new();
        for (id, note, state) in lines {
            let mut line = format!("{{\"id\": \"{id}\", \"note\": \"{note}\"");
            if let Some(state) = state {
                line.push_str(&format!(", \"state\": \"{state}\""));
            }
            line.push('}');
            text.push_str(&line);
            text.push('\n');
        }
        let path = self.root.join("wave.jsonl");
        fs::write(&path, text).expect("wave file");
        path
    }

    fn close_wave(&self, file: &Path, worker: Option<&str>) -> Output {
        let mut args = vec![
            "backlog",
            "close-wave",
            "--from",
            file.to_str().expect("utf-8 wave"),
            "--path",
            self.root.to_str().expect("utf-8 root"),
            "--date",
            "2026-12-06",
        ];
        if let Some(worker) = worker {
            args.extend(["--worker", worker]);
        }
        self.run(&args)
    }

    fn backlog(&self) -> String {
        fs::read_to_string(self.gov().join("backlog.md")).expect("backlog")
    }

    fn archive(&self) -> String {
        fs::read_to_string(self.gov().join("backlog-archive.md")).expect("archive")
    }

    fn area(&self) -> String {
        fs::read_to_string(self.gov().join("area.md")).expect("area")
    }

    /// The ledger events, parsed from `hub export` (one JSON object per line).
    fn events(&self) -> Vec<serde_json::Value> {
        let out = self.run(&["hub", "export"]);
        assert!(out.status.success(), "hub export: {}", said(&out));
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|l| !l.trim().is_empty())
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect()
    }

    fn of_kind(&self, kind: &str) -> Vec<serde_json::Value> {
        self.events()
            .into_iter()
            .filter(|e| e["type"] == kind)
            .collect()
    }
}

fn said(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// Joins the ledger and returns its worker id.
fn join(place: &Place) -> String {
    let out = place.run(&["hub", "join", "--harness", "hermes", "--json"]);
    assert!(out.status.success(), "hub join: {}", said(&out));
    let reply = String::from_utf8_lossy(&out.stdout).to_string();
    let start = reply.find("\"worker\":\"").expect("worker in the join") + 10;
    let tail = &reply[start..];
    tail[..tail.find('"').expect("closing quote")].to_string()
}

/// Claims the rows and records one receipt that covers all of them.
fn prove(place: &Place, worker: &str, rows: &[&str]) {
    let resources: Vec<String> = rows.iter().map(|id| format!("row:{id}")).collect();
    let mut args = vec!["hub", "claim", "--worker", worker];
    args.extend(resources.iter().map(String::as_str));
    let claimed = place.run(&args);
    assert!(claimed.status.success(), "hub claim: {}", said(&claimed));
    let rows_arg = rows.join(",");
    let tree = place.gov();
    let args = [
        "hub",
        "receipt",
        "--worker",
        worker,
        "--rows",
        &rows_arg,
        "--tree",
        tree.to_str().expect("utf-8 tree"),
        "--",
        "true",
    ];
    let receipt = place.run(&args);
    assert!(receipt.status.success(), "hub receipt: {}", said(&receipt));
}

/// (1) three proved rows: all three close, three row events and one wave event are recorded.
#[test]
fn a_wave_of_three_closes_three_and_records_three_row_events_and_one_wave() {
    let place = Place::new("three");
    let worker = join(&place);
    prove(&place, &worker, &["GB-1", "GB-2", "GB-3"]);
    let file = place.wave(&[
        ("GB-1", "proved by the suite", None),
        ("GB-2", "proved by the suite", None),
        ("GB-3", "proved by the suite", None),
    ]);

    let out = place.close_wave(&file, Some(&worker));
    let text = said(&out);
    assert!(out.status.success(), "expected success: {text}");
    assert!(text.contains("closed GB-001"), "{text}");
    assert!(text.contains("closed GB-002"), "{text}");
    assert!(text.contains("closed GB-003"), "{text}");
    assert!(text.contains("wave: 3 of 3 row(s) closed"), "{text}");
    assert!(text.contains("lock: 1 write"), "{text}");
    let backlog = place.backlog();
    for id in ["GB-001", "GB-002", "GB-003"] {
        assert!(!backlog.contains(id), "{id} stayed open:\n{backlog}");
    }
    let archive = place.archive();
    for id in ["GB-001", "GB-002", "GB-003"] {
        assert!(archive.contains(id), "{id} is not archived:\n{archive}");
    }
    assert!(
        place.area().contains("pending: []"),
        "the ids stayed in the document: {}",
        place.area()
    );

    let rows = place.of_kind("backlog_row");
    assert_eq!(rows.len(), 3, "one event per row: {rows:?}");
    for id in ["GB-001", "GB-002", "GB-003"] {
        assert!(
            rows.iter().any(|e| e["payload"]["row"] == id),
            "{id} has no row event: {rows:?}"
        );
    }
    let waves = place.of_kind("backlog_wave");
    assert_eq!(waves.len(), 1, "one wave event: {waves:?}");
    let wave = &waves[0]["payload"];
    assert_eq!(wave["rows"].as_array().map(Vec::len), Some(3), "{wave}");
    assert_eq!(
        wave["skipped"].as_array().map(Vec::len),
        Some(0),
        "nothing was left open: {wave}"
    );
    assert_eq!(wave["lock"]["writes"], 1, "the lock was taken once: {wave}");
    assert!(
        wave["proof"]["tree_hash"].is_string(),
        "the shared proof is recorded: {wave}"
    );
}

/// (2) one unproved row: the other two close and the third is reported, never blocking them.
#[test]
fn a_wave_leaves_one_row_open_and_closes_the_others() {
    let place = Place::new("partial");
    let worker = join(&place);
    prove(&place, &worker, &["GB-1", "GB-2"]);
    let file = place.wave(&[
        ("GB-1", "proved by the suite", None),
        ("GB-2", "proved by the suite", None),
        ("GB-3", "no receipt for this one", None),
    ]);

    let out = place.close_wave(&file, Some(&worker));
    let text = said(&out);
    assert!(!out.status.success(), "a partial wave exits 1: {text}");
    assert!(text.contains("closed GB-001"), "{text}");
    assert!(text.contains("closed GB-002"), "{text}");
    assert!(text.contains("left open GB-003: no_receipt"), "{text}");
    assert!(
        text.contains("wave: 2 of 3 row(s) closed, 1 left open"),
        "{text}"
    );
    let backlog = place.backlog();
    assert!(backlog.contains("GB-003"), "the row closed anyway");
    assert!(!backlog.contains("GB-001"), "GB-001 stayed open");
    let archive = place.archive();
    assert!(archive.contains("GB-001") && archive.contains("GB-002"));
    assert!(
        !archive.contains("GB-003"),
        "the archive took an unproved row"
    );

    assert_eq!(place.of_kind("backlog_row").len(), 2);
    let waves = place.of_kind("backlog_wave");
    assert_eq!(waves.len(), 1);
    let skipped = waves[0]["payload"]["skipped"].to_string();
    assert!(skipped.contains("GB-003"), "{skipped}");
    assert!(skipped.contains("no_receipt"), "{skipped}");
}

/// (3) the lock is gone when the wave returns: a second worker writes at once.
#[test]
fn a_second_worker_writes_immediately_after_the_wave() {
    let place = Place::new("after");
    let first = join(&place);
    prove(&place, &first, &["GB-1", "GB-2"]);
    let file = place.wave(&[
        ("GB-1", "proved by the suite", None),
        ("GB-2", "proved by the suite", None),
    ]);
    let out = place.close_wave(&file, Some(&first));
    assert!(out.status.success(), "the wave failed: {}", said(&out));

    let second = join(&place);
    prove(&place, &second, &["GB-3"]);
    let started = Instant::now();
    let closed = place.run(&[
        "backlog",
        "close",
        "GB-003",
        "--note",
        "second worker, right after the wave",
        "--path",
        place.root.to_str().expect("utf-8 root"),
        "--date",
        "2026-12-06",
        "--worker",
        &second,
    ]);
    let took = started.elapsed();
    assert!(
        closed.status.success(),
        "the second worker was refused: {}",
        said(&closed)
    );
    // The queue lock waits 60 s before it refuses, so anything close to that is a lock left behind.
    assert!(
        took.as_secs() < 5,
        "the wave left the queue locked: {took:?}"
    );
    assert!(place.archive().contains("GB-003"));
    assert_eq!(place.of_kind("backlog_row").len(), 2, "only the wave rows");
}

/// (4) one proof, many rows: a row proved by another command is refused, and nothing is recorded.
#[test]
fn a_multi_row_receipt_refuses_rows_with_different_proving_commands() {
    let place = Place::new("mixed");
    let worker = join(&place);
    let claimed = place.run(&["hub", "claim", "--worker", &worker, "row:GB-1", "row:GB-2"]);
    assert!(claimed.status.success(), "hub claim: {}", said(&claimed));
    let tree = place.gov();
    let single = place.run(&[
        "hub",
        "receipt",
        "--worker",
        &worker,
        "--row",
        "GB-1",
        "--tree",
        tree.to_str().expect("utf-8 tree"),
        "--",
        "true",
    ]);
    assert!(single.status.success(), "hub receipt: {}", said(&single));

    let mixed = place.run(&[
        "hub",
        "receipt",
        "--worker",
        &worker,
        "--rows",
        "GB-1,GB-2",
        "--tree",
        tree.to_str().expect("utf-8 tree"),
        "--",
        "printf",
        "ok",
    ]);
    let text = said(&mixed);
    assert!(!mixed.status.success(), "a mixed receipt passed: {text}");
    assert!(text.contains("proof_command_differs"), "{text}");
    assert!(text.contains("proved by `true`"), "{text}");

    // The second row got nothing: the refusal came before the measurement.
    let closable = place.run(&["hub", "closable", "--row", "GB-2"]);
    assert!(
        !closable.status.success(),
        "GB-2 gained a receipt it should not have: {}",
        said(&closable)
    );
    assert!(
        said(&closable).contains("no_receipt"),
        "{}",
        said(&closable)
    );
}

/// (5) a single close is what it always was: one `backlog_write` event, no wave events.
#[test]
fn a_single_close_behaves_exactly_as_before() {
    let place = Place::new("single");
    let worker = join(&place);
    prove(&place, &worker, &["GB-1"]);

    let out = place.run(&[
        "backlog",
        "close",
        "GB-001",
        "--note",
        "proved by the suite",
        "--path",
        place.root.to_str().expect("utf-8 root"),
        "--date",
        "2026-12-06",
        "--worker",
        &worker,
    ]);
    let text = said(&out);
    assert!(out.status.success(), "{text}");
    assert!(text.contains("closed GB-001"), "{text}");
    assert!(text.contains("1 row(s) moved"), "{text}");
    assert!(place.archive().contains("GB-001"));
    assert!(!place.backlog().contains("GB-001"));
    assert!(
        place.area().contains("pending: [GB-002, GB-003]"),
        "{}",
        place.area()
    );
    assert_eq!(place.of_kind("backlog_write").len(), 1);
    assert!(place.of_kind("backlog_row").is_empty());
    assert!(place.of_kind("backlog_wave").is_empty());
}
