//! The gate audit record, anchored in the shared ledger.
//!
//! The local record is a hash chain in a folder the agent's own uid can write. This module ships
//! every entry to the ledger (`POST /v1/op`) as it is written, so a second chain — one the local
//! side cannot rewrite alone — holds the same entries. Local write first, forward second: a failed
//! send leaves the local entry in place and appends a `forward_failed` entry carrying the reason,
//! and it never changes the gate's decision.
//!
//! What that proves, and no more: with forwarding on and the remote chain intact, an entry that
//! disappears or changes locally is visible (`stenio gate audit --compare`). Nothing here lifts a
//! rule by itself; that stays the owner's call.

use clap::Parser;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use super::remote;
use super::server::Client;
use super::store::{self, NewEvent};
use super::{HubError, HubResult};

/// The event type of a forwarded entry.
pub const KIND: &str = "gate_audit";
/// The local entry a failed forward leaves behind.
pub const FAILED: &str = "forward_failed";
/// A hook runs after every tool call: the send must not hold the session.
pub const FORWARD_TIMEOUT_SECS: u64 = 3;
/// A reason is a line, not the entry it is about.
const REASON_LIMIT: usize = 300;
/// How many entries of each list a comparison prints.
pub const LIST_LIMIT: usize = 20;

/// Forwarding is on unless the environment turns it off; without a declared server it does
/// nothing at all.
pub fn enabled() -> bool {
    match std::env::var("STENIO_GATE_FORWARD") {
        Ok(v) => !matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "" | "0" | "off" | "no" | "false"
        ),
        Err(_) => true,
    }
}

/// The hash of a local audit entry: the JSON object without its own `hash`, hashed. This is the
/// one implementation of that rule; the local writer delegates to it, so both sides agree.
///
/// The bytes are canonical: the keys are put in sorted order here, not left to the map type. A
/// hash a third party recomputes months later must not depend on the order the writer happened to
/// insert fields in — `serde_json`'s `preserve_order` feature would turn insertion order into
/// hash input, and every line already written would stop hashing to what it carries.
pub fn entry_hash(entry: &Map<String, Value>) -> String {
    let sorted: BTreeMap<String, Value> = entry
        .iter()
        .filter(|(k, _)| k.as_str() != "hash")
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let bare: Map<String, Value> = sorted.into_iter().collect();
    let digest = Sha256::digest(Value::Object(bare).to_string().as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn short(text: &str) -> String {
    let kept: String = text.chars().take(12).collect();
    if kept.len() < text.len() {
        format!("{kept}…")
    } else {
        kept
    }
}

fn reason(text: &str) -> String {
    let line = text.lines().next().unwrap_or_default().trim();
    let kept: String = line.chars().take(REASON_LIMIT).collect();
    if kept.len() < line.len() {
        format!("{kept}…")
    } else {
        kept
    }
}

/// Ships one entry, through any caller: a declared server, or a test's direct dispatch.
pub fn forward_with<F>(call: F, entry: &Value) -> HubResult<Value>
where
    F: FnOnce(&str, Value) -> HubResult<Value>,
{
    let Some(object) = entry.as_object() else {
        return Err(HubError::Usage(
            "an audit entry is a JSON object and nothing else".to_string(),
        ));
    };
    let hash = object
        .get("hash")
        .and_then(Value::as_str)
        .filter(|h| !h.is_empty())
        .ok_or_else(|| {
            HubError::Usage("an audit entry without a hash is not forwarded".to_string())
        })?;
    call(
        "gate_audit_forward",
        json!({"entry": entry, "audit_hash": hash}),
    )
}

/// Ships one entry to the declared server.
pub fn forward(server: &remote::Remote, entry: &Value) -> HubResult<Value> {
    forward_with(|op, args| server.call(op, args), entry)
}

/// What became of a send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Send {
    /// The server holds it now.
    Sent,
    /// No server is declared, or forwarding is off: nothing was asked for, so nothing failed.
    Off,
    /// It was asked for and did not happen.
    Failed(String),
}

/// Sends one entry to the declared server, if there is one.
pub fn send_now(entry: &Map<String, Value>) -> Send {
    if !enabled() {
        return Send::Off;
    }
    match remote::declared() {
        Ok(None) => Send::Off,
        Ok(Some(server)) => match forward(
            &server.with_timeout(FORWARD_TIMEOUT_SECS),
            &Value::Object(entry.clone()),
        ) {
            Ok(_) => Send::Sent,
            Err(e) => Send::Failed(reason(&e.to_string())),
        },
        // A declaration that does not parse is a failure of the forward, and it is recorded.
        Err(e) => Send::Failed(reason(&e.to_string())),
    }
}

/// The local entry a failed forward leaves: what failed, and which entry it was about.
pub fn failure(entry: &Map<String, Value>, why: &str) -> Map<String, Value> {
    let mut note = Map::new();
    note.insert("verdict".to_string(), json!(FAILED));
    note.insert("tool".to_string(), json!("gate-audit-forward"));
    note.insert("because".to_string(), json!(reason(why)));
    note.insert(
        "of".to_string(),
        json!(
            entry
                .get("hash")
                .and_then(Value::as_str)
                .unwrap_or_default()
        ),
    );
    note
}

/// Writes the `forward_failed` entry that keeps a failed send in the local record. The reason is
/// a line of the entry's own chain: a forward that failed is never a forward that vanished.
pub fn note_failure<A>(
    dir: &Path,
    entry: &Map<String, Value>,
    why: &str,
    append: A,
) -> std::io::Result<()>
where
    A: FnOnce(&Path, Map<String, Value>) -> std::io::Result<()>,
{
    append(dir, failure(entry, why))
}

/// One record of the remote stream, as the server stored it.
#[derive(Debug, Clone)]
pub struct Record {
    pub seq: i64,
    pub at: i64,
    pub kind: String,
    pub hash: String,
    /// The hash the ledger record before it had: the chain of the whole stream.
    pub prev: String,
    pub audit: Option<Value>,
    pub audit_hash: Option<String>,
    /// The hash of the previous forwarded entry: the chain of the gate record alone.
    pub remote_prev: Option<String>,
}

impl Record {
    fn of(value: &Value) -> HubResult<Record> {
        let text = |k: &str| value.get(k).and_then(Value::as_str).map(str::to_string);
        let seq = value
            .get("seq")
            .and_then(Value::as_i64)
            .ok_or_else(|| HubError::Store("the stream carries a record without a seq".into()))?;
        Ok(Record {
            seq,
            at: value.get("at").and_then(Value::as_i64).unwrap_or_default(),
            kind: text("kind").unwrap_or_default(),
            hash: text("hash").ok_or_else(|| {
                HubError::Store(format!("the stream carries {seq} without a hash"))
            })?,
            prev: text("prev").unwrap_or_default(),
            audit: value.get("audit").filter(|v| v.is_object()).cloned(),
            audit_hash: text("audit_hash"),
            remote_prev: text("remote_prev"),
        })
    }
}

/// The remote stream from `since_ms`, through any caller.
pub fn stream_with<F>(call: F, since_ms: i64) -> HubResult<Vec<Record>>
where
    F: FnOnce(&str, Value) -> HubResult<Value>,
{
    let answer = call("gate_audit_stream", json!({"since_ms": since_ms}))?;
    let records = answer
        .get("records")
        .and_then(Value::as_array)
        .ok_or_else(|| HubError::Store("the stream carries no records".to_string()))?;
    records.iter().map(Record::of).collect()
}

/// The remote stream from `since_ms`.
pub fn stream(server: &remote::Remote, since_ms: i64) -> HubResult<Vec<Record>> {
    stream_with(|op, args| server.call(op, args), since_ms)
}

/// Every place where the remote record does not hold together, one line each; empty means it
/// does. The whole stream is expected: from the first record, so that a hole at either end shows.
pub fn verify_chain(records: &[Record]) -> Vec<String> {
    let mut problems = Vec::new();
    let mut last: Option<&Record> = None;
    let mut gate_prev = store::GENESIS.to_string();
    let mut forwarded = 0usize;
    for record in records {
        match last {
            Some(prev) if record.seq != prev.seq + 1 => problems.push(format!(
                "ledger: {} follows {} (a record is missing)",
                record.seq, prev.seq
            )),
            Some(prev) if record.prev != prev.hash => problems.push(format!(
                "ledger: {} does not follow the hash of {}",
                record.seq, prev.seq
            )),
            Some(_) => {}
            None if record.seq != 1 => problems.push(format!(
                "ledger: the stream starts at {} instead of the first record",
                record.seq
            )),
            None if record.prev != store::GENESIS => problems.push(format!(
                "ledger: the first record follows {} instead of nothing",
                record.prev
            )),
            None => {}
        }
        last = Some(record);
        if record.kind != KIND {
            continue;
        }
        forwarded += 1;
        match &record.remote_prev {
            Some(prev) if *prev != gate_prev => problems.push(format!(
                "gate: record {} follows {} instead of {}",
                record.seq,
                short(prev),
                short(&gate_prev)
            )),
            Some(_) => {}
            None => problems.push(format!(
                "gate: record {} carries no previous hash",
                record.seq
            )),
        }
        match (&record.audit, &record.audit_hash) {
            (Some(audit), Some(said)) => match audit.as_object() {
                Some(object) if entry_hash(object) == *said => {}
                _ => problems.push(format!(
                    "gate: record {} no longer hashes to the entry it names",
                    record.seq
                )),
            },
            _ => problems.push(format!(
                "gate: record {} carries no audit entry",
                record.seq
            )),
        }
        gate_prev = record.hash.clone();
    }
    if forwarded == 0 {
        problems.push("gate: the remote record holds no forwarded entry".to_string());
    }
    problems
}

/// The local record against the remote one.
#[derive(Debug, Default)]
pub struct Comparison {
    pub files: usize,
    pub local: usize,
    pub remote: usize,
    /// Local lines whose content no longer hashes to the hash they carry.
    pub changed: Vec<String>,
    /// Local entries the server does not hold.
    pub local_only: Vec<String>,
    /// Entries the server holds that no local line carries.
    pub remote_only: Vec<String>,
    /// Local entries older than the first forwarded one: forwarding was off then.
    pub predating: usize,
    /// Local notes of a send that failed: this host's remark, never sent.
    pub notes: usize,
}

/// One line of the local record, parsed.
#[derive(Debug, Clone)]
pub struct Local {
    pub path: PathBuf,
    pub line: usize,
    pub entry: Map<String, Value>,
    pub hash: String,
    /// The entry hashes to the hash it carries.
    pub intact: bool,
}

impl Local {
    /// This line is the host's own note about a send that did not happen, not a judgement.
    pub fn note(&self) -> bool {
        self.entry.get("verdict").and_then(Value::as_str) == Some(FAILED)
    }
}

/// Every line of every `*.jsonl` under `dir`, in file then line order.
pub fn scan(dir: &Path) -> std::io::Result<Vec<Local>> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
        .collect();
    files.sort();
    let mut out = Vec::new();
    for path in files {
        let text = std::fs::read_to_string(&path)?;
        for (index, line) in text.lines().enumerate() {
            let Ok(Value::Object(entry)) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            let hash = entry
                .get("hash")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let intact = entry_hash(&entry) == hash;
            out.push(Local {
                path: path.clone(),
                line: index + 1,
                entry,
                hash,
                intact,
            });
        }
    }
    Ok(out)
}

/// The local entries the server does not hold: what forwarding would send. A `forward_failed`
/// note is this host's own remark about a send that did not happen, never an entry to send.
pub fn unforwarded(dir: &Path, records: &[Record]) -> std::io::Result<Vec<Local>> {
    let held: BTreeSet<String> = records
        .iter()
        .filter(|r| r.kind == KIND)
        .filter_map(|r| r.audit_hash.clone())
        .collect();
    Ok(scan(dir)?
        .into_iter()
        .filter(|l| l.intact && !held.contains(&l.hash) && !l.note())
        .collect())
}

/// Reads every file under `dir` and compares it with the remote stream.
pub fn compare(dir: &Path, records: &[Record]) -> std::io::Result<Comparison> {
    let locals = scan(dir)?;
    let files: BTreeSet<&Path> = locals.iter().map(|l| l.path.as_path()).collect();
    let remote: Vec<&Record> = records.iter().filter(|r| r.kind == KIND).collect();
    // Entries written before the first forwarded one were never asked to be forwarded.
    let first = remote
        .iter()
        .filter_map(|r| r.audit.as_ref())
        .filter_map(|a| a.get("at"))
        .filter_map(Value::as_str)
        .min()
        .map(str::to_string);
    let held: BTreeSet<String> = remote.iter().filter_map(|r| r.audit_hash.clone()).collect();
    let mut out = Comparison {
        files: files.len(),
        remote: remote.len(),
        local: locals.len(),
        ..Comparison::default()
    };
    let mut claimed: BTreeSet<String> = BTreeSet::new();
    for local in &locals {
        if local.note() {
            out.notes += 1;
            continue;
        }
        if !local.intact {
            out.changed
                .push(format!("{}:{}", local.path.display(), local.line));
        }
        claimed.insert(local.hash.clone());
        if held.contains(&local.hash) {
            continue;
        }
        let at = local
            .entry
            .get("at")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if first.as_deref().is_some_and(|f| at < f) {
            out.predating += 1;
            continue;
        }
        out.local_only.push(format!(
            "{}:{} {}",
            local.path.display(),
            local.line,
            short(&local.hash)
        ));
    }
    let mut sorted: Vec<&String> = held.iter().collect();
    sorted.sort();
    for hash in sorted {
        if !claimed.contains(hash) {
            out.remote_only.push(short(hash));
        }
    }
    Ok(out)
}

/// What a read of the record asks for: the same fields the gate's own `audit` subcommand takes.
#[derive(Debug, Clone)]
pub struct Request {
    pub since: String,
    pub dir: Option<PathBuf>,
    pub show: usize,
    pub remote: bool,
    pub verify_chain: bool,
    pub compare: bool,
    pub send: bool,
}

/// `stenio gate-audit [--remote] [--verify-chain] [--compare]`: the local record, the server's,
/// or both.
pub fn cli(argv: &[String]) -> i32 {
    let mut full = vec!["stenio gate-audit".to_string()];
    full.extend_from_slice(argv);
    match Args::try_parse_from(full) {
        Ok(args) => run(&Request {
            since: args.since,
            dir: args.dir,
            show: args.show,
            remote: args.remote,
            verify_chain: args.verify_chain,
            compare: args.compare,
            send: args.forward,
        }),
        Err(e) => {
            let help = !e.use_stderr();
            if let Err(shown) = e.print() {
                eprintln!("stenio gate-audit: {shown}");
            }
            i32::from(!help) * 2
        }
    }
}

#[derive(Debug, clap::Parser)]
#[command(
    name = "stenio gate-audit",
    about = "Read the gate audit record: this host's, the ledger server's, or both"
)]
struct Args {
    /// How far back, such as 90m, 24h or 7d
    #[arg(long, default_value = "24h")]
    since: String,
    /// Read this folder instead of the configured one
    #[arg(long)]
    dir: Option<PathBuf>,
    /// How many entries that were not simply allowed are printed
    #[arg(long, default_value_t = 20)]
    show: usize,
    /// Read the entries forwarded to the ledger server
    #[arg(long)]
    remote: bool,
    /// Check the remote chain end to end
    #[arg(long = "verify-chain")]
    verify_chain: bool,
    /// List the local entries the server does not hold, and the other way round
    #[arg(long)]
    compare: bool,
    /// Forward the local entries the server does not hold yet
    #[arg(long = "forward")]
    forward: bool,
}

/// Runs a request and returns the exit code: 0 holds, 1 does not, 2 usage.
pub fn run(request: &Request) -> i32 {
    match answer(request) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("stenio gate-audit: {e}");
            1
        }
    }
}

fn since_ms(text: &str) -> Result<i64, String> {
    let text = text.trim();
    let (number, unit) = text.split_at(text.len().saturating_sub(1));
    let factor = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return Err(format!("{text}: use a number with s, m, h or d")),
    };
    let n: i64 = number
        .parse()
        .map_err(|_| format!("{text}: use a number with s, m, h or d"))?;
    Ok(n * factor * 1000)
}

fn from(request: &Request) -> Result<i64, String> {
    Ok(super::now_ms() - since_ms(&request.since)?)
}

fn dir_of(request: &Request) -> PathBuf {
    request
        .dir
        .clone()
        .unwrap_or_else(crate::gate::default_audit_dir)
}

/// The local record alone: what `stenio gate report` says, without a server.
fn local(request: &Request) -> Result<i32, String> {
    let dir = dir_of(request);
    let from = chrono::Utc::now() - chrono::Duration::milliseconds(since_ms(&request.since)?);
    let (notable, broken) = crate::gate::report_since(&dir, &from.to_rfc3339())
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    println!(
        "audit {} since {}: {} entries not simply allowed, {broken} chain problem(s)",
        dir.display(),
        request.since,
        notable.len()
    );
    for value in tail(&notable, request.show) {
        println!("  {}", line(value));
    }
    println!(
        "{}",
        if broken == 0 {
            "chain ok"
        } else {
            "chain FAIL"
        }
    );
    Ok(i32::from(broken != 0))
}

fn line(value: &Value) -> String {
    let said = |k: &str| value[k].as_str().unwrap_or_default().to_string();
    let what: String = value["command"]
        .as_str()
        .map_or_else(|| value["files"].to_string(), str::to_string)
        .replace('\n', " ")
        .chars()
        .take(160)
        .collect();
    format!(
        "{} {} {} {} {} | {what}",
        said("at"),
        said("host"),
        said("verdict"),
        value["rules"],
        said("tool")
    )
}

/// The last `show` of a list, in the order they were written: a report reads oldest to newest.
fn tail<T>(items: &[T], show: usize) -> &[T] {
    &items[items.len().saturating_sub(show)..]
}

fn capped(lines: &[String]) -> Vec<String> {
    let mut kept: Vec<String> = lines.iter().take(LIST_LIMIT).cloned().collect();
    if lines.len() > LIST_LIMIT {
        kept.push(format!("… and {} more", lines.len() - LIST_LIMIT));
    }
    kept
}

/// Sends what the local record holds and the server does not: the entries written while
/// forwarding was off, or while the server was away. Each failure keeps its `forward_failed`.
fn forward_missing(request: &Request, records: &[Record]) -> Result<bool, String> {
    if !enabled() {
        return Err("forwarding is off: STENIO_GATE_FORWARD is set to 0".to_string());
    }
    let dir = dir_of(request);
    let missing = unforwarded(&dir, records).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut sent = 0usize;
    let mut failed = 0usize;
    for local in &missing {
        match send_now(&local.entry) {
            Send::Sent => sent += 1,
            Send::Off => return Err("forwarding is off: no server is declared".to_string()),
            Send::Failed(why) => {
                failed += 1;
                if let Err(e) = note_failure(&dir, &local.entry, &why, crate::gate::append_record) {
                    eprintln!(
                        "stenio gate-audit: {}:{}: the failure could not be recorded: {e}",
                        local.path.display(),
                        local.line
                    );
                }
            }
        }
    }
    println!(
        "forwarded {sent} of {} entr(ies) the server did not hold, {failed} failed",
        missing.len()
    );
    Ok(failed > 0)
}

fn answer(request: &Request) -> Result<i32, String> {
    let wants = request.remote || request.verify_chain || request.compare || request.send;
    if !wants {
        return local(request);
    }
    let declared = remote::declared().map_err(|e| e.to_string())?;
    let Some(server) = declared else {
        return Err(
            "no ledger server is declared: set STENIO_HUB_URL and STENIO_HUB_TOKEN_FILE, or declare \
             one in ~/.config/stenio/hub-remote.toml"
                .to_string(),
        );
    };
    let server = server.with_timeout(60);
    // The chain is checked whole; a window would hide the hole it starts after.
    let whole = request.verify_chain || request.compare || request.send;
    let asked = if whole { 0 } else { from(request)? };
    let records = stream(&server, asked).map_err(|e| e.to_string())?;
    let forwarded: Vec<&Record> = records.iter().filter(|r| r.kind == KIND).collect();
    let mut failed = false;
    if request.send {
        failed |= forward_missing(request, &records)?;
    }
    if request.remote || request.verify_chain || request.compare {
        let from = from(request)?;
        let shown: Vec<&&Record> = forwarded.iter().filter(|r| r.at >= from).collect();
        println!(
            "audit remote since {}: records={} entries={} forwarded={}",
            request.since,
            records.len(),
            shown.len(),
            forwarded.len()
        );
        let mut verdicts: std::collections::BTreeMap<String, usize> = Default::default();
        let mut rules: std::collections::BTreeMap<String, usize> = Default::default();
        for record in &shown {
            let Some(audit) = &record.audit else { continue };
            *verdicts
                .entry(audit["verdict"].as_str().unwrap_or_default().to_string())
                .or_default() += 1;
            for rule in audit["rules"].as_array().into_iter().flatten() {
                if let Some(rule) = rule.as_str() {
                    *rules.entry(rule.to_string()).or_default() += 1;
                }
            }
        }
        for (verdict, n) in &verdicts {
            println!("  verdict {verdict}: {n}");
        }
        for (rule, n) in &rules {
            println!("  rule {rule}: {n}");
        }
        for record in tail(&shown, request.show) {
            if let Some(audit) = &record.audit
                && audit["verdict"] != json!("allow")
            {
                println!("  {}", line(audit));
            }
        }
    }
    if request.verify_chain {
        let problems = verify_chain(&records);
        for problem in &problems {
            println!("BROKEN {problem}");
        }
        println!(
            "{}",
            if problems.is_empty() {
                "chain ok"
            } else {
                "chain FAIL"
            }
        );
        failed |= !problems.is_empty();
    }
    if request.compare {
        let dir = dir_of(request);
        let found = compare(&dir, &records).map_err(|e| format!("{}: {e}", dir.display()))?;
        println!(
            "audit {}: local={} in {} file(s), remote={}",
            dir.display(),
            found.local,
            found.files,
            found.remote
        );
        for (label, lines) in [
            ("changed", &found.changed),
            ("local only", &found.local_only),
            ("remote only", &found.remote_only),
        ] {
            if lines.is_empty() {
                continue;
            }
            println!("  {label}: {}", lines.len());
            for line in capped(lines) {
                println!("    {line}");
            }
        }
        if found.predating > 0 {
            println!(
                "  {} entr(ies) older than the first forwarded one: written before forwarding was on",
                found.predating
            );
        }
        if found.notes > 0 {
            println!(
                "  {} forward_failed note(s): kept here, never sent",
                found.notes
            );
        }
        let clean =
            found.changed.is_empty() && found.local_only.is_empty() && found.remote_only.is_empty();
        println!(
            "{}",
            if clean {
                "the local record holds what the server holds"
            } else {
                "the local record and the server disagree"
            }
        );
        failed |= !clean;
    }
    Ok(i32::from(failed))
}

#[cfg(test)]
#[path = "gate_audit_test.rs"]
mod gate_audit_test;

/// The ops the server answers; kept beside the module that names them.
pub fn forward_op(
    store: &mut store::Store,
    client: &Client,
    args: &Map<String, Value>,
) -> HubResult<Value> {
    let entry = args
        .get("entry")
        .cloned()
        .ok_or_else(|| HubError::Usage("missing argument 'entry'".to_string()))?;
    let object = entry
        .as_object()
        .ok_or_else(|| HubError::Usage("'entry' is a JSON object".to_string()))?;
    let said = args
        .get("audit_hash")
        .and_then(Value::as_str)
        .ok_or_else(|| HubError::Usage("missing argument 'audit_hash'".to_string()))?;
    if entry_hash(object) != said {
        return Err(HubError::refused(
            "audit_hash",
            "the entry does not hash to the hash it was sent with; nothing was stored",
            "send the entry as the local record wrote it, or verify the local chain first",
        ));
    }
    let host = object
        .get("host")
        .and_then(Value::as_str)
        .filter(|h| !h.is_empty())
        .unwrap_or("unknown")
        .to_string();
    store.write(|tx| {
        if let Some(seq) = stored_at(tx, said)? {
            return Ok(json!({"ok": true, "seq": seq, "duplicate": true}));
        }
        let prev = head(tx)?.unwrap_or_else(|| store::GENESIS.to_string());
        let payload = json!({
            "audit": entry,
            "audit_hash": said,
            "remote_prev": prev,
            "host": host,
        });
        let seq = store::append(
            tx,
            NewEvent {
                worker: "gate-audit",
                run: None,
                kind: KIND,
                resource: &format!("gate-audit:{host}"),
                payload,
            },
        )?;
        let hash = store::meta(tx, "head_hash")?.unwrap_or_default();
        Ok(
            json!({"ok": true, "seq": seq, "hash": hash, "prev": prev, "duplicate": false,
            "client": client.name}),
        )
    })
}

/// The hash of the last forwarded entry, or `None` before the first.
fn head(conn: &rusqlite::Connection) -> HubResult<Option<String>> {
    let mut stmt =
        conn.prepare("SELECT hash FROM events WHERE type = ?1 ORDER BY seq DESC LIMIT 1")?;
    let mut rows = stmt.query([KIND])?;
    match rows.next()? {
        Some(row) => Ok(Some(row.get(0)?)),
        None => Ok(None),
    }
}

/// The sequence of the event that already holds this entry, if one does.
fn stored_at(conn: &rusqlite::Connection, audit_hash: &str) -> HubResult<Option<i64>> {
    let mut stmt = conn.prepare(
        "SELECT seq FROM events WHERE type = ?1 \
         AND json_extract(payload, '$.audit_hash') = ?2 LIMIT 1",
    )?;
    let mut rows = stmt.query([KIND, audit_hash])?;
    match rows.next()? {
        Some(row) => Ok(Some(row.get(0)?)),
        None => Ok(None),
    }
}

/// The stream the client reads: every record from `since_ms`, with the gate entries whole.
pub fn stream_op(store: &mut store::Store, since_ms: i64) -> HubResult<Value> {
    store.read(|conn| {
        let mut records = Vec::new();
        let mut forwarded = 0usize;
        for event in store::events(conn)? {
            if event.at < since_ms {
                continue;
            }
            let payload: Value = serde_json::from_str(&event.payload).unwrap_or(Value::Null);
            let mut record = json!({
                "seq": event.seq,
                "at": event.at,
                "kind": event.kind,
                "hash": event.hash,
                "prev": event.prev_hash,
            });
            if event.kind == KIND {
                forwarded += 1;
                if let Some(map) = record.as_object_mut() {
                    map.insert("audit".to_string(), payload["audit"].clone());
                    map.insert("audit_hash".to_string(), payload["audit_hash"].clone());
                    map.insert("remote_prev".to_string(), payload["remote_prev"].clone());
                }
            }
            records.push(record);
        }
        Ok(
            json!({"ok": true, "count": records.len(), "gate": forwarded,
            "records": records}),
        )
    })
}
