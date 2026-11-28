//! `stenio sentinel collect`: this host observes itself. Every source is local and read-only;
//! the commands ask for named fields only, so environments, command lines, labels and log lines
//! never enter the process.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::probe;
use super::registry::Registry;
use super::snapshot::{Container, Node, Port, ReceiptFact, Resource, Section, Snapshot, Unit};

/// One name, state, status, image and compose project per line.
const CONTAINER_FORMAT: &str =
    "{{.Names}}\t{{.State}}\t{{.Status}}\t{{.Image}}\t{{.Label \"com.docker.compose.project\"}}";
const RECEIPT_SUFFIX: &str = "-last-ok";

pub struct Options<'a> {
    pub host: String,
    pub registry: Option<&'a Registry>,
    /// Directories given on the command line, searched besides the declared ones.
    pub roots: Vec<PathBuf>,
    /// A saved host listing used instead of the local command.
    pub hosts_from: Option<PathBuf>,
    pub timeout: Duration,
}

fn text(value: &Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// The nodes of `tailscale status --json`. Addresses, keys and user names are not read.
pub fn parse_nodes(document: &str) -> Result<Vec<Node>, String> {
    let status: Value = serde_json::from_str(document)
        .map_err(|_| "the host listing is not a JSON document".to_string())?;
    let peers = status
        .get("Peer")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|m| m.values());
    let mut nodes: Vec<Node> = status
        .get("Self")
        .into_iter()
        .chain(peers)
        .filter_map(|n| {
            // The first DNS label is unique in the network; the reported host name may not be.
            let name = text(n, "DNSName")
                .and_then(|d| d.split('.').next().map(str::to_string))
                .filter(|s| !s.is_empty())
                .or_else(|| text(n, "HostName"))?;
            Some(Node {
                name: name.to_lowercase(),
                os: text(n, "OS").unwrap_or_default(),
                online: n.get("Online").and_then(Value::as_bool),
                tags: n
                    .get("Tags")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(|t| t.as_str().map(str::to_string))
                    .collect(),
                // The zero time means "never recorded".
                last_seen: text(n, "LastSeen").filter(|s| !s.starts_with("0001-")),
            })
        })
        .collect();
    if nodes.is_empty() {
        return Err("the host listing names no node".to_string());
    }
    nodes.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(nodes)
}

impl<T> From<Result<Vec<T>, String>> for Section<T> {
    fn from(result: Result<Vec<T>, String>) -> Self {
        match result {
            Ok(items) => Section::of(items),
            Err(reason) => Section::blind(reason),
        }
    }
}

/// Parses line by line; a line that does not fit makes the section partial.
fn lines<T>(output: &str, source: &str, parse: impl Fn(&str) -> Option<T>) -> Section<T> {
    let mut found = Section::of(Vec::new());
    let mut odd = 0usize;
    for line in output.lines().filter(|l| !l.trim().is_empty()) {
        match parse(line) {
            Some(item) => found.items.push(item),
            None => odd += 1,
        }
    }
    if odd > 0 {
        found
            .unknown
            .push(format!("{odd} lines of `{source}` were not understood"));
    }
    found
}

fn health_of(status: &str) -> &'static str {
    if status.contains("(unhealthy)") {
        "unhealthy"
    } else if status.contains("(healthy)") {
        "healthy"
    } else if status.contains("(health: starting)") {
        "starting"
    } else {
        "unverified"
    }
}

fn container(line: &str) -> Option<Container> {
    let mut f = line.split('\t');
    let (name, state, status, image) = (f.next()?, f.next()?, f.next()?, f.next()?);
    Some(Container {
        name: name.to_string(),
        state: state.to_string(),
        health: health_of(status).to_string(),
        image: image.to_string(),
        stack: f.next().filter(|s| !s.is_empty()).map(str::to_string),
    })
}

fn containers(timeout: Duration) -> Section<Container> {
    let args = [
        "--context",
        "default",
        "ps",
        "--all",
        "--format",
        CONTAINER_FORMAT,
    ];
    match probe::run("docker", &args, timeout) {
        Ok(out) => lines(&out, "docker ps", container),
        Err(reason) => Section::blind(reason),
    }
}

/// Microseconds since the epoch, as `systemctl --output=json` prints them.
fn moment(value: &Value, key: &str) -> Option<String> {
    let micros = value.get(key).and_then(Value::as_i64).filter(|m| *m > 0)?;
    chrono::DateTime::from_timestamp_micros(micros)
        .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
}

fn unit_list(output: &str, kind: &str) -> Result<Vec<Unit>, String> {
    let rows: Vec<Value> = serde_json::from_str(output)
        .map_err(|_| format!("the {kind} listing of `systemctl` is not a JSON list"))?;
    rows.iter()
        .map(|row| {
            Ok(Unit {
                name: text(row, "unit")
                    .ok_or_else(|| format!("a {kind} row of `systemctl` names no unit"))?,
                kind: kind.to_string(),
                activates: text(row, "activates"),
                last_run: moment(row, "last"),
                next_run: moment(row, "next"),
            })
        })
        .collect()
}

fn units(timeout: Duration) -> Section<Unit> {
    let mut found: Section<Unit> = Section::of(Vec::new());
    let queries = [
        ("failed", ["list-units", "--failed"]),
        ("timer", ["list-timers", "--all"]),
    ];
    for (kind, query) in queries {
        let args = [query[0], query[1], "--output=json", "--no-pager"];
        match probe::run("systemctl", &args, timeout).and_then(|o| unit_list(&o, kind)) {
            Ok(items) => found.items.extend(items),
            Err(reason) => found.unknown.push(format!("{kind} units: {reason}")),
        }
    }
    found
}

fn receipts(registry: Option<&Registry>) -> Section<ReceiptFact> {
    let Some(registry) = registry.filter(|r| !r.receipt_dirs.is_empty()) else {
        return Section::blind("no receipt directory is declared");
    };
    let mut found: Section<ReceiptFact> = Section::of(Vec::new());
    for dir in &registry.receipt_dirs {
        let unreadable =
            |e: std::io::Error| format!("{}: unreadable ({})", dir.display(), e.kind());
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(e) => {
                found.unknown.push(unreadable(e));
                continue;
            }
        };
        // Names and modification times only: the content of a receipt is never read.
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) => {
                    found.unknown.push(unreadable(e));
                    continue;
                }
            };
            let file = entry.file_name().to_string_lossy().into_owned();
            let Some(name) = file.strip_suffix(RECEIPT_SUFFIX) else {
                continue;
            };
            match entry.metadata().and_then(|m| m.modified()) {
                Ok(time) => found.items.push(ReceiptFact {
                    name: name.to_string(),
                    written_at: chrono::DateTime::<chrono::Utc>::from(time)
                        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                }),
                Err(e) => found
                    .unknown
                    .push(format!("receipt {name}: no time ({})", e.kind())),
            }
        }
    }
    found.items.sort_by(|a, b| a.name.cmp(&b.name));
    found
}

/// A `df -P` line: the use percentage and the mount point.
fn disk(line: &str) -> Option<Resource> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    let at = fields.iter().position(|f| f.ends_with('%'))?;
    let name = fields.get(at + 1..).filter(|r| !r.is_empty())?.join(" ");
    Some(Resource {
        name,
        used_percent: fields[at].trim_end_matches('%').parse().ok()?,
    })
}

fn memory(meminfo: &str) -> Option<Resource> {
    let value = |key: &str| {
        meminfo
            .lines()
            .find_map(|l| l.strip_prefix(key))
            .and_then(|v| v.split_whitespace().next())
            .and_then(|v| v.parse::<u64>().ok())
    };
    let (total, free) = (value("MemTotal:")?, value("MemAvailable:")?);
    let used = (total.saturating_sub(free) * 100).checked_div(total)?;
    Some(Resource {
        name: "memory".to_string(),
        used_percent: used as u8,
    })
}

fn resources(timeout: Duration) -> Section<Resource> {
    // Local file systems only: a dead network mount must not be asked.
    let args = ["-P", "-l", "-x", "tmpfs", "-x", "devtmpfs", "-x", "overlay"];
    let mut found = match probe::output("df", &args, timeout) {
        Ok((out, failure)) => {
            let body: String = out.lines().skip(1).collect::<Vec<_>>().join("\n");
            let mut listed = lines(&body, "df", disk);
            // One file system that cannot be asked fails the command; the others are listed.
            listed
                .unknown
                .extend(failure.map(|f| format!("{f}: the disk list may be incomplete")));
            listed
        }
        Err(reason) => Section::blind(reason),
    };
    match std::fs::read_to_string("/proc/meminfo") {
        Ok(content) => match memory(&content) {
            Some(m) => found.items.push(m),
            None => found.unknown.push("memory: not understood".to_string()),
        },
        Err(e) => found
            .unknown
            .push(format!("memory: unreadable ({})", e.kind())),
    }
    found
}

fn bind_class(address: &str) -> &'static str {
    let bare = address
        .split('%')
        .next()
        .unwrap_or(address)
        .trim_matches(['[', ']']);
    if bare == "*" {
        return "wildcard";
    }
    match bare.parse::<std::net::IpAddr>() {
        Ok(ip) if ip.is_unspecified() => "wildcard",
        Ok(ip) if ip.is_loopback() => "loopback",
        // The shared address space of RFC 6598 and the overlay's IPv6 prefix.
        Ok(std::net::IpAddr::V4(v4))
            if v4.octets()[0] == 100 && (64..128).contains(&v4.octets()[1]) =>
        {
            "tailnet"
        }
        Ok(std::net::IpAddr::V6(v6)) if v6.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0] => "tailnet",
        _ => "network",
    }
}

/// One line of `ss -H -t -l -n`: the fourth field is the local address.
fn port(line: &str) -> Option<Port> {
    let local = line.split_whitespace().nth(3)?;
    let (address, number) = local.rsplit_once(':')?;
    Some(Port {
        port: number.parse().ok()?,
        bind: bind_class(address).to_string(),
    })
}

fn ports(timeout: Duration) -> Section<Port> {
    match probe::run("ss", &["-H", "-t", "-l", "-n"], timeout) {
        Ok(out) => {
            let mut found = lines(&out, "ss", port);
            found
                .items
                .sort_by(|a, b| (a.port, &a.bind).cmp(&(b.port, &b.bind)));
            found
                .items
                .dedup_by(|a, b| a.port == b.port && a.bind == b.bind);
            found
        }
        Err(reason) => Section::blind(reason),
    }
}

pub fn host_listing(file: Option<&Path>, timeout: Duration) -> Result<Vec<Node>, String> {
    let document = match file {
        Some(path) => std::fs::read_to_string(path)
            .map_err(|e| format!("host listing {}: {}", path.display(), e.kind()))?,
        None => probe::run("tailscale", &["status", "--json"], timeout)?,
    };
    parse_nodes(&document)
}

/// What `check` needs of this host: the discovery and the checkouts, observed now.
pub fn discovery(options: &Options<'_>) -> Snapshot {
    let declared = options.registry.and_then(|r| r.roots_of(&options.host));
    let mut roots = options.roots.clone();
    roots.extend(declared.iter().flat_map(|d| d.repos.iter().cloned()));
    let workdirs = declared.map(|d| d.workdirs.clone()).unwrap_or_default();
    let mut snapshot = Snapshot::now(&options.host);
    snapshot.hosts = host_listing(options.hosts_from.as_deref(), options.timeout).into();
    snapshot.checkouts = super::checkouts::discover(&roots, &workdirs);
    snapshot
}

pub fn collect(options: &Options<'_>) -> Snapshot {
    let timeout = options.timeout;
    let mut snapshot = discovery(options);
    snapshot.containers = containers(timeout);
    snapshot.units = units(timeout);
    snapshot.receipts = receipts(options.registry);
    snapshot.resources = resources(timeout);
    snapshot.ports = ports(timeout);
    snapshot
}
