//! The append-only record of what the gate judged: one hash-chained JSON line per command or
//! edit, one file per host and day (so a synchronised folder never merges two writers), with
//! secrets removed before anything is written.

use regex::Regex;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

const TEXT_LIMIT: usize = 4000;
/// A verbatim field is not cut while a reader can still tell what ran; past this it says so.
const VERBATIM_LIMIT: usize = 1_000_000;
const TAIL: u64 = 64 * 1024;

fn patterns() -> &'static [(Regex, &'static str)] {
    static LIST: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    LIST.get_or_init(|| {
        [
            (
                r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)",
                "[redacted key]",
            ),
            (
                r"\b(?:gh[pousr]_|github_pat_|sk-|xox[abprs]-|hf_|glpat-|npm_|tskey-)[A-Za-z0-9_-]{8,}",
                "[redacted]",
            ),
            (r"\bAGE-SECRET-KEY-1[A-Za-z0-9]+", "[redacted]"),
            (r"\bAKIA[0-9A-Z]{16}\b", "[redacted]"),
            (
                r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+",
                "[redacted]",
            ),
            (
                r"(?i)\b((?:bearer|basic)\s+)[A-Za-z0-9._~+/=-]{8,}",
                "${1}[redacted]",
            ),
            (r"(://[^/\s:@'\x22]+:)[^@\s/'\x22]+@", "${1}[redacted]@"),
            (
                r"(?i)((?:token|secret|passwd|password|passphrase|api[_-]?key|private[_-]?key|credential|_key|authorization)[A-Za-z0-9_]*[\x22']?\s*[=:]\s*)(\x22[^\x22$]*\x22|'[^'$]*'|[^\s\x22'$;&|]+)",
                "${1}[redacted]",
            ),
            (
                r"(?i)(--?(?:password|passwd|token|secret|api-key|passphrase)[ =])(\x22[^\x22]*\x22|'[^']*'|[^\s$]+)",
                "${1}[redacted]",
            ),
            (r"\b(sshpass\s+-p\s*)\S+", "${1}[redacted]"),
            (
                r"\b((?:mysql|mariadb|mysqldump)\b[^|;&\n]*?\s-p)[^\s-]\S*",
                "${1}[redacted]",
            ),
        ]
        .into_iter()
        .filter_map(|(p, to)| Regex::new(p).ok().map(|r| (r, to)))
        .collect()
    })
}

/// Password flags that mean something only to their program: where the program's words begin,
/// and the flag with the value to remove. The kept groups come before the removed value.
fn flags() -> &'static [(Regex, Regex)] {
    static LIST: OnceLock<Vec<(Regex, Regex)>> = OnceLock::new();
    LIST.get_or_init(|| {
        const VALUE: &str = r"(?:\x22[^\x22\n]*\x22|'[^'\n]*'|[^\s\x22';&|]+)";
        // `user:password`: the user stays.
        let pair = r"((?:^|\s)(?:-[A-Za-z]*[uUa]|--user|--proxy-user|--auth)(?:\s+|=)?[\x22']?[^\s\x22':]*:)(?:[^\s\x22';&|]+)([\x22']?)";
        let spaced = r"((?:^|\s)(?:-[A-Za-z]*[uUa]|--user|--proxy-user|--auth)(?:\s+|=)?(?:\x22[^\x22\n:]*:|'[^'\n:]*:))[^\x22'\n]*([\x22'])";
        let whole = |flag: &str| format!(r"((?:^|\s){flag}){VALUE}()");
        [
            (r"\b(?:curl|xh|xhs|https?|wget)\b[^|\n]*", spaced.to_string()),
            (r"\b(?:curl|xh|xhs|https?|wget)\b[^|\n]*", pair.to_string()),
            (
                r"\b(?:redis-cli|valkey-cli)\b[^|\n]*",
                whole(r"(?:-a\s*|--pass(?:\s+|=))"),
            ),
            (
                r"\b(?:docker|podman)\s+login\b[^|\n]*",
                whole(r"-p(?:\s+|=)?"),
            ),
            (
                r"\bldap(?:search|modify|add|delete|passwd|whoami)\b[^|\n]*",
                whole(r"-w\s*"),
            ),
            (
                r"\bsmbclient\b[^|\n]*",
                r"((?:^|\s)(?:-U|--user)(?:\s+|=)?[\x22']?[^\s%\x22']*%)[^\s\x22';&|]+()".to_string(),
            ),
            (r"\bopenssl\b[^|\n]*", r"(\bpass:)[^\s\x22';&|]+()".to_string()),
        ]
        .into_iter()
        .filter_map(|(program, flag)| Some((Regex::new(program).ok()?, Regex::new(&flag).ok()?)))
        .collect()
    })
}

fn tool_passwords(text: &str) -> String {
    let mut out = text.to_string();
    for (program, flag) in flags() {
        out = program
            .replace_all(&out, |c: &regex::Captures<'_>| {
                flag.replace_all(&c[0], "${1}[redacted]${2}").into_owned()
            })
            .into_owned();
    }
    out
}

/// A long run of mixed characters with no path separator is treated as a key.
fn opaque(text: &str) -> String {
    static RUN: OnceLock<Option<Regex>> = OnceLock::new();
    let Some(run) = RUN.get_or_init(|| Regex::new(r"[A-Za-z0-9+=_-]{32,}").ok()) else {
        return text.to_string();
    };
    run.replace_all(text, |c: &regex::Captures<'_>| {
        let word = &c[0];
        let mixed = word.chars().any(|c| c.is_ascii_uppercase())
            && word.chars().any(|c| c.is_ascii_lowercase())
            && word.chars().any(|c| c.is_ascii_digit());
        if mixed {
            "[redacted]".to_string()
        } else {
            word.to_string()
        }
    })
    .into_owned()
}

/// The secret shapes removed; nothing else about the text changes.
fn scrub(text: &str) -> String {
    let mut out = text.to_string();
    for (re, to) in patterns() {
        out = re.replace_all(&out, *to).into_owned();
    }
    opaque(&tool_passwords(&out))
}

pub fn redact(text: &str) -> String {
    let out = scrub(text);
    match out.char_indices().nth(TEXT_LIMIT) {
        Some((at, _)) => format!("{}… [{} bytes]", &out[..at], out.len()),
        None => out,
    }
}

/// The same secrets removed, but the text is kept as it was given: the record of a command the
/// owner let run has to let a later reader tell what ran.
pub fn redact_verbatim(text: &str) -> String {
    let out = scrub(text);
    match out.char_indices().nth(VERBATIM_LIMIT) {
        Some((at, _)) => format!(
            "{}… [{} bytes in all; the text above was cut at {} bytes]",
            &out[..at],
            out.len(),
            VERBATIM_LIMIT
        ),
        None => out,
    }
}

pub fn host_name() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .unwrap_or_default()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect()
}

fn digest(entry: &Map<String, Value>) -> String {
    let mut bare = entry.clone();
    bare.remove("hash");
    Sha256::digest(Value::Object(bare).to_string().as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn hash_of(line: &str) -> Option<String> {
    serde_json::from_str::<Value>(line)
        .ok()
        .and_then(|v| v["hash"].as_str().map(str::to_string))
}

/// The hash of the last whole line, reading further back while a line is longer than the tail.
fn last_hash(file: &mut File) -> std::io::Result<String> {
    let len = file.metadata()?.len();
    let mut window = TAIL;
    loop {
        let start = len.saturating_sub(window);
        file.seek(SeekFrom::Start(start))?;
        let mut tail = Vec::new();
        file.read_to_end(&mut tail)?;
        let found = String::from_utf8_lossy(&tail)
            .lines()
            .rev()
            .find_map(hash_of);
        if found.is_some() || start == 0 {
            return Ok(found.unwrap_or_default());
        }
        window = window.saturating_mul(2);
    }
}

/// The anchor beside a record: how many lines it had and the hash of the last of them. A record
/// that lost its end no longer holds that line.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Head {
    lines: usize,
    hash: String,
}

fn head_file(record: &Path) -> PathBuf {
    record.with_extension("head")
}

/// `None` without an anchor; an unreadable one holds no line.
fn read_head(record: &Path) -> Option<Head> {
    let text = match std::fs::read_to_string(head_file(record)) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(_) => String::new(),
    };
    let mut parts = text.split_whitespace();
    Some(Head {
        lines: parts
            .next()
            .and_then(|n| n.parse().ok())
            .unwrap_or_default(),
        hash: parts.next().unwrap_or_default().to_string(),
    })
}

fn write_head(record: &Path, head: &Head) -> std::io::Result<()> {
    let next = record.with_extension("head.tmp");
    std::fs::write(&next, format!("{} {}\n", head.lines, head.hash))?;
    std::fs::rename(next, head_file(record))
}

/// Whether line number `head.lines` of the record is the anchored one.
fn holds(text: &str, head: &Head) -> bool {
    head.lines
        .checked_sub(1)
        .and_then(|at| text.lines().nth(at))
        .and_then(hash_of)
        .is_some_and(|hash| hash == head.hash)
}

fn anchored(line: &str) -> bool {
    serde_json::from_str::<Value>(line).is_ok_and(|v| v["anchored"] == json!(true))
}

/// The number of lines already in the record and, when its anchor does not agree with it, what
/// was expected.
fn before(path: &Path, previous: &str) -> std::io::Result<(usize, Option<String>)> {
    let head = read_head(path);
    // The usual case reads no more than the tail.
    if let Some(head) = &head
        && head.hash == previous
        && !previous.is_empty()
    {
        return Ok((head.lines, None));
    }
    let text = String::from_utf8_lossy(&std::fs::read(path)?).into_owned();
    let gap = match &head {
        Some(head) if !holds(&text, head) => Some(format!(
            "{} entries ending {} were expected",
            head.lines, head.hash
        )),
        None if text.lines().any(anchored) => Some("the anchor was missing".to_string()),
        _ => None,
    };
    Ok((text.lines().count(), gap))
}

/// Appends one entry to today's file of this host under `dir`.
pub fn append(dir: &Path, mut entry: Map<String, Value>) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    let now = chrono::Utc::now();
    let host = host_name();
    let path = dir.join(format!("{host}-{}.jsonl", now.format("%Y%m%d")));
    let mut file = OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .open(&path)?;
    // SAFETY: the descriptor belongs to `file`, which outlives the lock.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    entry.insert("at".into(), json!(now.to_rfc3339()));
    entry.insert("host".into(), json!(host));
    let previous = last_hash(&mut file)?;
    let (lines, gap) = before(&path, &previous)?;
    entry.insert("prev".into(), json!(previous));
    entry.insert("anchored".into(), json!(true));
    // The next anchor must not erase what this one shows: the entry carries it.
    if let Some(gap) = gap {
        entry.insert("gap".into(), json!(gap));
    }
    let hash = digest(&entry);
    entry.insert("hash".into(), json!(hash));
    let line = format!("{}\n", Value::Object(entry));
    file.write_all(line.as_bytes())?;
    write_head(
        &path,
        &Head {
            lines: lines + 1,
            hash,
        },
    )?;
    Ok(path)
}

#[derive(Debug, Default)]
pub struct Report {
    pub files: usize,
    pub entries: usize,
    pub verdicts: BTreeMap<String, usize>,
    pub rules: BTreeMap<String, usize>,
    /// Entries that were not simply allowed.
    pub notable: Vec<Value>,
    /// `file:line` of an entry whose hash or chain does not hold.
    pub broken: Vec<String>,
}

/// Reads every file under `dir` and keeps the entries at or after `since` (RFC 3339).
pub fn report(dir: &Path, since: &str) -> std::io::Result<Report> {
    let listed: Vec<PathBuf> = std::fs::read_dir(dir)?
        .flatten()
        .map(|e| e.path())
        .collect();
    let of_kind = |kind: &'static str| {
        listed
            .iter()
            .filter(move |p| p.extension().is_some_and(|x| x == kind))
    };
    let mut files: Vec<PathBuf> = of_kind("jsonl").cloned().collect();
    files.sort();
    let mut out = Report::default();
    for head in of_kind("head") {
        if !head.with_extension("jsonl").exists() {
            out.broken.push(format!(
                "{}: the record of this anchor is missing",
                head.display()
            ));
        }
    }
    if files.is_empty() {
        out.broken
            .push(format!("{}: no audit record to verify", dir.display()));
    }
    for path in files {
        out.files += 1;
        let text = std::fs::read_to_string(&path)?;
        match read_head(&path) {
            Some(head) if !holds(&text, &head) => out.broken.push(format!(
                "{}: cut, the anchor expects {} entries",
                path.display(),
                head.lines
            )),
            None if text.lines().any(anchored) => out
                .broken
                .push(format!("{}: the anchor is missing", path.display())),
            _ => {}
        }
        let mut previous = String::new();
        for (index, line) in text.lines().enumerate() {
            let Ok(Value::Object(entry)) = serde_json::from_str::<Value>(line) else {
                out.broken
                    .push(format!("{}:{} unreadable", path.display(), index + 1));
                continue;
            };
            let said = |k: &str| entry.get(k).and_then(Value::as_str).unwrap_or_default();
            if said("hash") != digest(&entry) || said("prev") != previous {
                out.broken
                    .push(format!("{}:{} chain", path.display(), index + 1));
            }
            if entry.contains_key("gap") {
                out.broken.push(format!(
                    "{}:{} entries before this one were removed",
                    path.display(),
                    index + 1
                ));
            }
            previous = said("hash").to_string();
            if said("at") < since {
                continue;
            }
            out.entries += 1;
            *out.verdicts.entry(said("verdict").to_string()).or_default() += 1;
            for rule in entry
                .get("rules")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Some(rule) = rule.as_str() {
                    *out.rules.entry(rule.to_string()).or_default() += 1;
                }
            }
            if said("verdict") != "allow" {
                out.notable.push(Value::Object(entry));
            }
        }
    }
    Ok(out)
}
