//! Proof of the remote anchor of the gate audit record, on a throwaway ledger and a local record
//! written by the same rules as the gate's own (its writer is injected, so this file needs no
//! write to the gate sources).

use serde_json::{Map, Value, json};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use super::{
    KIND, Record, compare, forward_with, note_failure, stream_with, unforwarded, verify_chain,
};
use crate::hub::server::{self, Client};

fn entry(verdict: &str) -> Map<String, Value> {
    json!({
        "tool": "bash",
        "verdict": verdict,
        "rules": [],
        "cwd": "/tmp",
        "session": "s-1",
        "command": "cargo test",
    })
    .as_object()
    .cloned()
    .unwrap_or_default()
}

/// One local line, written the way the gate writes it: the chain field, the anchor, the hash last.
fn write_line(
    dir: &Path,
    mut entry: Map<String, Value>,
) -> std::io::Result<(PathBuf, Map<String, Value>)> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join("host-20260101.jsonl");
    let previous = std::fs::read_to_string(&path)
        .map(|text| {
            text.lines()
                .rev()
                .filter_map(|l| serde_json::from_str::<Value>(l).ok())
                .find_map(|v| v["hash"].as_str().map(str::to_string))
                .unwrap_or_default()
        })
        .unwrap_or_default();
    entry.insert("at".into(), json!(chrono::Utc::now().to_rfc3339()));
    entry.insert("host".into(), json!("host"));
    entry.insert("prev".into(), json!(previous));
    entry.insert("anchored".into(), json!(true));
    let hash = super::entry_hash(&entry);
    entry.insert("hash".into(), json!(hash));
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)?;
    writeln!(file, "{}", Value::Object(entry.clone()))?;
    Ok((path, entry))
}

static COUNT: AtomicU32 = AtomicU32::new(0);

struct Fixture {
    dir: PathBuf,
    db: PathBuf,
    client: Client,
}

impl Fixture {
    fn new() -> Fixture {
        let dir = std::env::temp_dir().join(format!(
            "stenio-gate-audit-{}-{}",
            std::process::id(),
            COUNT.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch");
        let client = toml::from_str(&format!("name = \"c\"\nsha256 = \"{}\"\n", "0".repeat(64)))
            .expect("client");
        Fixture {
            db: dir.join("hub.db"),
            dir,
            client,
        }
    }

    fn call(&self, op: &str, args: Value) -> crate::hub::HubResult<Value> {
        server::dispatch(
            &self.db,
            &self.client,
            op,
            args.as_object().cloned().unwrap_or_default(),
        )
    }

    fn append(
        &self,
        dir: &Path,
        entry: Map<String, Value>,
    ) -> std::io::Result<(PathBuf, Map<String, Value>)> {
        write_line(dir, entry)
    }

    fn write(&self, entry: Map<String, Value>) -> Map<String, Value> {
        self.append(&self.dir, entry).expect("local write").1
    }

    fn stream(&self) -> Vec<Record> {
        stream_with(|op, args| self.call(op, args), 0).expect("stream")
    }

    fn forwarded(&self, entry: &Map<String, Value>) -> Value {
        forward_with(
            |op, args| self.call(op, args),
            &Value::Object(entry.clone()),
        )
        .expect("forward")
    }

    fn lines(&self) -> Vec<Value> {
        let mut files: Vec<PathBuf> = std::fs::read_dir(&self.dir)
            .expect("dir")
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
            .collect();
        files.sort();
        files
            .iter()
            .flat_map(|p| {
                std::fs::read_to_string(p)
                    .unwrap_or_default()
                    .lines()
                    .map(str::to_string)
                    .collect::<Vec<_>>()
            })
            .filter_map(|l| serde_json::from_str::<Value>(&l).ok())
            .collect()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A forwarded entry carries the hash of the one forwarded before it, and the ledger copy is the
/// entry the local record wrote.
#[test]
fn an_entry_is_forwarded_with_the_chain_field() {
    let f = Fixture::new();
    let first = f.write(entry("allow"));
    let first_answer = f.forwarded(&first);
    assert_eq!(first_answer["duplicate"], json!(false));

    let second = f.write(entry("deny"));
    let answer = f.forwarded(&second);
    // The chain the server keeps is its own: the link is the hash of the event it stored, which
    // is what the local side cannot rewrite.
    assert_eq!(answer["prev"], first_answer["hash"]);

    let records = f.stream();
    let gate: Vec<&Record> = records.iter().filter(|r| r.kind == KIND).collect();
    assert_eq!(gate.len(), 2, "both entries are on the server");
    assert_eq!(
        gate[1].remote_prev.as_deref(),
        Some(gate[0].hash.as_str()),
        "the second record follows the hash of the first"
    );
    assert_eq!(
        gate[1].audit_hash.as_deref(),
        second["hash"].as_str(),
        "the server holds the entry the local record wrote"
    );
    assert_eq!(
        gate[1].audit.as_ref().and_then(|a| a["command"].as_str()),
        Some("cargo test")
    );
    // The same entry sent twice is not a second link in the chain.
    let again = f.forwarded(&second);
    assert_eq!(again["duplicate"], json!(true));
    assert_eq!(f.stream().iter().filter(|r| r.kind == KIND).count(), 2);
}

/// A send that fails leaves the local entry where it is and adds `forward_failed` with the reason.
#[test]
fn a_failed_forward_keeps_the_entry_and_records_why() {
    let f = Fixture::new();
    let why = "the ledger server http://127.0.0.1:9 did not answer: connection refused";
    let (_, written) = f.append(&f.dir, entry("deny")).expect("local write");
    note_failure(&f.dir, &written, why, |d, n| f.append(d, n).map(|_| ())).expect("note");

    let lines = f.lines();
    assert_eq!(lines.len(), 2, "the entry and the note: {lines:?}");
    assert_eq!(lines[0]["verdict"], json!("deny"));
    assert_eq!(lines[1]["verdict"], json!("forward_failed"));
    assert_eq!(lines[1]["of"], lines[0]["hash"]);
    assert_eq!(lines[1]["because"], json!(why));
    assert_eq!(
        lines[1]["prev"], lines[0]["hash"],
        "the note is part of the same local chain"
    );
    assert!(
        f.stream().is_empty(),
        "nothing reached a server that did not answer"
    );

    // The entry is also what a later `--forward` would send, and no note is written for it twice.
    let missing = unforwarded(&f.dir, &f.stream()).expect("scan");
    assert_eq!(missing.len(), 1, "{missing:?}");
    assert_eq!(missing[0].entry["verdict"], json!("deny"));
}

/// A local entry that changes is reported by the comparison, and so is one that disappears.
#[test]
fn a_tampered_local_entry_is_reported() {
    let f = Fixture::new();
    let first = f.write(entry("allow"));
    f.forwarded(&first);
    let second = f.write(entry("deny"));
    f.forwarded(&second);

    let records = f.stream();
    let clean = compare(&f.dir, &records).expect("compare");
    assert!(clean.changed.is_empty(), "{:?}", clean.changed);
    assert!(clean.local_only.is_empty(), "{:?}", clean.local_only);
    assert!(clean.remote_only.is_empty(), "{:?}", clean.remote_only);
    assert_eq!(clean.local, 2);

    // The verdict of the first line changes; its hash field does not.
    let path = f.dir.join("host-20260101.jsonl");
    let text = std::fs::read_to_string(&path).expect("read");
    let mut lines: Vec<Value> = text
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .collect();
    lines[0]["verdict"] = json!("allow-and-nothing-happened");
    let rewritten: String = lines.iter().map(|v| format!("{v}\n")).collect();
    std::fs::write(&path, rewritten).expect("write");

    let broke = compare(&f.dir, &records).expect("compare");
    assert_eq!(broke.changed.len(), 1, "{:?}", broke.changed);
    assert!(broke.changed[0].ends_with(":1"), "{:?}", broke.changed);

    // A line that disappears is an entry the server holds and the local record does not.
    let text = std::fs::read_to_string(&path).expect("read");
    let kept: String = text.lines().take(1).map(|l| format!("{l}\n")).collect();
    std::fs::write(&path, kept).expect("write");
    let missing = compare(&f.dir, &records).expect("compare");
    assert_eq!(missing.remote_only.len(), 1, "{:?}", missing.remote_only);
}

/// The chain check holds an intact record and fails a broken one.
#[test]
fn verify_chain_fails_on_a_broken_remote_chain() {
    let f = Fixture::new();
    f.forwarded(&f.write(entry("allow")));
    f.forwarded(&f.write(entry("deny")));

    let records = f.stream();
    assert!(
        verify_chain(&records).is_empty(),
        "{:?}",
        verify_chain(&records)
    );

    // The second forwarded entry no longer points at the first.
    let mut broken = records.clone();
    let at = broken
        .iter()
        .position(|r| r.kind == KIND && r.remote_prev.is_some() && r.seq > 1)
        .expect("second forwarded record");
    broken[at].remote_prev = Some("0".repeat(64));
    assert!(!verify_chain(&broken).is_empty());

    // A stored entry whose content no longer hashes to the hash it names.
    let mut edited = records.clone();
    let at = edited
        .iter()
        .position(|r| r.kind == KIND)
        .expect("a forwarded");
    edited[at].audit = Some(json!({"tool": "bash", "verdict": "allow", "command": "true"}));
    assert!(!verify_chain(&edited).is_empty());

    // A record removed from the middle of the ledger.
    let mut cut = records.clone();
    cut.remove(0);
    assert!(!verify_chain(&cut).is_empty());
}
