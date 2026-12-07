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

/// The fixture's clock: one fixed day and a second per write. The hash of an entry is then the
/// same on every run, so a failure means the content moved and not that the test ran later.
fn at() -> String {
    format!(
        "2026-01-01T00:00:{:02}Z",
        CLOCK.fetch_add(1, Ordering::SeqCst) % 60
    )
}

/// A directory no other process can be holding. The name carries the pid, the counter and the
/// clock, and it is created with `create_dir`: an agent's sandboxes all report pid 1, so a name
/// built on the pid alone hands two test processes the same record and the same ledger, and the
/// chains of one get read as the broken chain of the other.
fn private_dir() -> PathBuf {
    let root = std::env::temp_dir();
    std::fs::create_dir_all(&root).expect("the scratch root");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    for _ in 0..64 {
        let name = format!(
            "stenio-gate-audit-{}-{}-{nanos}",
            std::process::id(),
            COUNT.fetch_add(1, Ordering::SeqCst)
        );
        let dir = root.join(name);
        match std::fs::create_dir(&dir) {
            Ok(()) => return dir,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => panic!("a private scratch dir: {e}"),
        }
    }
    panic!("a private scratch dir: 64 names were all taken");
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
    entry.insert("at".into(), json!(at()));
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
static CLOCK: AtomicU32 = AtomicU32::new(0);

struct Fixture {
    dir: PathBuf,
    db: PathBuf,
    client: Client,
}

impl Fixture {
    fn new() -> Fixture {
        let dir = private_dir();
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

/// The last line the gate itself wrote under `dir`, as the bytes a third party would read.
fn written_line(dir: &Path) -> (PathBuf, String) {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("dir")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
        .collect();
    files.sort();
    let path = files.pop().expect("the gate wrote a record");
    let text = std::fs::read_to_string(&path).expect("read");
    let line = text
        .lines()
        .next_back()
        .expect("a line was written")
        .to_string();
    (path, line)
}

/// The property the anchor rests on: the hash of a line is recomputed from the line alone. It is
/// read back as text, parsed by nobody but this test, and hashed again — with the keys inserted in
/// the opposite order, to show the rule is the sorted content and not the writer's key order.
#[test]
fn the_hash_of_a_written_line_is_recomputed_from_the_line_alone() {
    let f = Fixture::new();
    let dir = f.dir.join("record");
    crate::gate::append_record(&dir, entry("deny")).expect("the gate writes the line");
    let (_, line) = written_line(&dir);

    let parsed: Value = serde_json::from_str(&line).expect("a line is JSON");
    let object = parsed.as_object().expect("an entry is an object");
    let said = object
        .get("hash")
        .and_then(Value::as_str)
        .expect("the line carries its hash")
        .to_string();
    assert_eq!(
        super::entry_hash(object),
        said,
        "the hash is recomputed from the stored line: {line}"
    );

    let mut reversed = Map::new();
    for (key, value) in object.iter().rev() {
        reversed.insert(key.clone(), value.clone());
    }
    assert_eq!(
        super::entry_hash(&reversed),
        said,
        "the hash of the content does not move with the order the keys are put in"
    );
    let twice = super::entry_hash(object);
    assert_eq!(
        super::entry_hash(object),
        twice,
        "hashing the same line twice is the same hash, at any later date"
    );

    // Nothing the line does not carry is inside the hash: scanning the folder finds it intact.
    let scanned = super::scan(&dir).expect("scan");
    assert_eq!(scanned.len(), 1);
    assert!(scanned[0].intact, "the line hashes to the hash it carries");
}

/// One character anywhere in the line is enough: the content no longer hashes to the hash written.
#[test]
fn a_single_character_changed_in_the_line_breaks_it() {
    let f = Fixture::new();
    let dir = f.dir.join("record");
    crate::gate::append_record(&dir, entry("deny")).expect("the gate writes the line");
    let (path, line) = written_line(&dir);
    let said = serde_json::from_str::<Value>(&line).expect("a line is JSON")["hash"]
        .as_str()
        .expect("hash")
        .to_string();

    // One character of the command.
    let moved = line.replacen("cargo test", "cargo tess", 1);
    assert_ne!(moved, line, "the line was actually changed");
    let read_back: Value = serde_json::from_str(&moved).expect("still JSON");
    assert_ne!(
        super::entry_hash(read_back.as_object().expect("an object")),
        said,
        "a changed command no longer hashes to the hash the line carries"
    );

    // One character of the hash it carries.
    let mut digits: Vec<char> = said.chars().collect();
    digits[0] = if digits[0] == 'a' { 'b' } else { 'a' };
    let other: String = digits.into_iter().collect();
    let relabelled = line.replacen(&said, &other, 1);
    assert_ne!(relabelled, line, "the line was actually changed");
    let read_back: Value = serde_json::from_str(&relabelled).expect("still JSON");
    assert_ne!(
        super::entry_hash(read_back.as_object().expect("an object")),
        other,
        "a hash that does not belong to the content is not accepted"
    );

    // On disk, the record itself says so.
    std::fs::write(&path, format!("{moved}\n")).expect("write");
    let scanned = super::scan(&dir).expect("scan");
    assert_eq!(scanned.len(), 1);
    assert!(
        !scanned[0].intact,
        "the record reports a line whose content moved"
    );
    let compared = compare(&dir, &[]).expect("compare");
    assert_eq!(compared.changed.len(), 1, "{:?}", compared.changed);
}
