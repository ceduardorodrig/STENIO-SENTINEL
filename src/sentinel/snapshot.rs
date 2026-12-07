//! What one host observed about itself. The types are the allow list: a field that is not here
//! (an environment, a command line, a label, a log line) is never collected and is dropped when
//! a foreign snapshot is read.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const SCHEMA: &str = "stenio-sentinel/1";
const ENV: &str = "STENIO_SENTINEL_DIR";
const FILE_LIMIT: u64 = 4 * 1024 * 1024;
const FILES_LIMIT: usize = 64;

/// A list, and how much of the object it covers. `unknown` set means the list is not the whole
/// truth: absent items prove nothing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Section<T> {
    #[serde(default = "Vec::new")]
    pub items: Vec<T>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unknown: Vec<String>,
}

impl<T> Section<T> {
    pub fn of(items: Vec<T>) -> Self {
        Self {
            items,
            unknown: Vec::new(),
        }
    }

    pub fn blind(reason: impl Into<String>) -> Self {
        Self {
            items: Vec::new(),
            unknown: vec![reason.into()],
        }
    }
}

impl<T> Default for Section<T> {
    /// A section a snapshot does not carry was not observed.
    fn default() -> Self {
        Self::blind("not collected")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Node {
    pub name: String,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub online: Option<bool>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub last_seen: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Container {
    pub name: String,
    #[serde(default)]
    pub state: String,
    /// `healthy`, `unhealthy`, `starting` or `unverified` (no health check says nothing).
    pub health: String,
    #[serde(default)]
    pub image: String,
    #[serde(default)]
    pub stack: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Unit {
    pub name: String,
    /// `failed` or `timer`.
    pub kind: String,
    #[serde(default)]
    pub activates: Option<String>,
    #[serde(default)]
    pub last_run: Option<String>,
    #[serde(default)]
    pub next_run: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiptFact {
    pub name: String,
    /// When the receipt was last written.
    pub written_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Resource {
    /// A mount point, or `memory`.
    pub name: String,
    pub used_percent: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Port {
    pub port: u16,
    /// `loopback`, `wildcard`, `tailnet` or `network`; the address itself is not kept.
    pub bind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Checkout {
    pub path: String,
    #[serde(default)]
    pub remote: Option<String>,
    #[serde(default)]
    pub branch: Option<String>,
    /// A linked worktree or submodule shares another checkout's repository.
    #[serde(default)]
    pub linked: bool,
    #[serde(default)]
    pub workdir: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub schema: String,
    pub host: String,
    pub observed_at: String,
    pub engine_version: String,
    #[serde(default)]
    pub hosts: Section<Node>,
    #[serde(default)]
    pub containers: Section<Container>,
    #[serde(default)]
    pub units: Section<Unit>,
    #[serde(default)]
    pub receipts: Section<ReceiptFact>,
    #[serde(default)]
    pub resources: Section<Resource>,
    #[serde(default)]
    pub ports: Section<Port>,
    #[serde(default)]
    pub checkouts: Section<Checkout>,
}

impl Snapshot {
    /// An observation of `host` made now, with nothing observed yet.
    pub fn now(host: &str) -> Self {
        Self {
            schema: SCHEMA.to_string(),
            host: host.to_string(),
            observed_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            engine_version: env!("CARGO_PKG_VERSION").to_string(),
            hosts: Section::default(),
            containers: Section::default(),
            units: Section::default(),
            receipts: Section::default(),
            resources: Section::default(),
            ports: Section::default(),
            checkouts: Section::default(),
        }
    }

    /// Minutes since the observation; `None` when the time is unreadable or in the future.
    pub fn age_minutes(&self) -> Option<u64> {
        let seen = chrono::DateTime::parse_from_rfc3339(&self.observed_at).ok()?;
        let age = chrono::Utc::now().signed_duration_since(seen);
        // Five minutes of clock skew between hosts are tolerated.
        if age.num_minutes() < -5 {
            return None;
        }
        Some(age.num_minutes().max(0) as u64)
    }

    pub fn is_fresh(&self, max_age_minutes: u64) -> bool {
        self.age_minutes().is_some_and(|a| a <= max_age_minutes)
    }
}

pub fn directory(given: Option<&Path>) -> Option<PathBuf> {
    if let Some(dir) = given {
        return Some(dir.to_path_buf());
    }
    let var = |name: &str| std::env::var_os(name).map(PathBuf::from);
    var(ENV)
        .or_else(|| var("XDG_STATE_HOME").map(|d| d.join("stenio/sentinel")))
        .or_else(|| var("HOME").map(|d| d.join(".local/state/stenio/sentinel")))
}

fn read(path: &Path) -> Result<Snapshot, String> {
    let meta = std::fs::metadata(path).map_err(|e| e.kind().to_string())?;
    if !meta.is_file() || meta.len() > FILE_LIMIT {
        return Err("not a file within the size limit".to_string());
    }
    let content = std::fs::read_to_string(path).map_err(|e| e.kind().to_string())?;
    // The parser's message may quote the content, so it is not repeated.
    let snapshot: Snapshot =
        serde_json::from_str(&content).map_err(|_| "not a snapshot document".to_string())?;
    if snapshot.schema != SCHEMA {
        return Err("unknown snapshot schema".to_string());
    }
    Ok(snapshot)
}

/// Every snapshot of the directory, newest first per host, and what could not be read.
pub fn load_all(dir: &Path) -> (Vec<Snapshot>, Vec<(String, String)>) {
    let mut blind = Vec::new();
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => {
            let reason = format!(
                "no snapshot directory ({}): run `stenio sentinel collect`",
                e.kind()
            );
            return (Vec::new(), vec![("snapshots".to_string(), reason)]);
        }
    };
    let mut paths = Vec::new();
    for entry in entries {
        match entry {
            Ok(entry) => paths.push(entry.path()),
            Err(e) => blind.push(("snapshots".to_string(), e.kind().to_string())),
        }
    }
    paths.retain(|p| p.extension().is_some_and(|x| x == "json"));
    paths.sort();
    if paths.len() > FILES_LIMIT {
        blind.push((
            "snapshots".to_string(),
            format!(
                "{} files beyond the limit were not read",
                paths.len() - FILES_LIMIT
            ),
        ));
        paths.truncate(FILES_LIMIT);
    }
    let mut found: Vec<Snapshot> = Vec::new();
    for path in paths {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        match read(&path) {
            Ok(snapshot) => found.push(snapshot),
            Err(reason) => blind.push((format!("snapshot {name}"), reason)),
        }
    }
    found.sort_by(|a, b| {
        (a.host.to_lowercase(), &b.observed_at).cmp(&(b.host.to_lowercase(), &a.observed_at))
    });
    found.dedup_by(|later, first| later.host.eq_ignore_ascii_case(&first.host));
    (found, blind)
}

/// Writes `<dir>/<host>.json` atomically, readable by its owner only.
pub fn write(dir: &Path, snapshot: &Snapshot) -> Result<PathBuf, String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let safe = !snapshot.host.is_empty()
        && snapshot
            .host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if !safe {
        return Err("the host name is not usable as a file name".to_string());
    }
    let document = serde_json::to_value(snapshot).map_err(|e| e.to_string())?;
    let body = super::scrub::json(document).to_string();
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let path = dir.join(format!("{}.json", snapshot.host));
    let part = dir.join(format!(
        ".{}.{}.part",
        snapshot.host,
        crate::scratch::nonce()
    ));
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&part)
        .and_then(|mut f| f.write_all(body.as_bytes()))
        .and_then(|()| std::fs::rename(&part, &path))
        .map_err(|e| {
            drop(std::fs::remove_file(&part));
            format!("{}: {e}", path.display())
        })?;
    Ok(path)
}
