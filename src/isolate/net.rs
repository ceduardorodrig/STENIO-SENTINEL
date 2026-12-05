//! The default network of a run: the public internet, never the host's own networks. `pasta`
//! (from passt) gives the sandbox a network namespace of its own without privileges; a packet
//! filter loaded there before the sandbox starts refuses every internal destination, and the
//! sandbox, which holds no capability over that namespace, cannot change it.

use crate::backlog::NetworkProfile;
use serde_json::Value;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::process::{Command, Stdio};

/// The address inside the namespace where `pasta` answers DNS with the host's resolver.
pub const DNS: &str = "169.254.1.1";

/// Loopback, private, carrier-grade NAT (the tailnet), link-local (cloud metadata), benchmark,
/// multicast and reserved ranges.
const DENY4: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "224.0.0.0/4",
    "240.0.0.0/4",
];
/// Unspecified and loopback, the forms that carry an IPv4 address, unique local, link-local and
/// multicast.
const DENY6: &[&str] = &[
    "::/96",
    "::ffff:0:0/96",
    "64:ff9b::/96",
    "64:ff9b:1::/48",
    "2002::/16",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

/// No port is forwarded in either direction and the gateway address does not mean the host:
/// without these options `pasta` offers the host's loopback services to the namespace.
pub const PASTA: &[&str] = &[
    "--config-net",
    "--quiet",
    "--foreground",
    "--tcp-ports",
    "none",
    "--udp-ports",
    "none",
    "--tcp-ns",
    "none",
    "--udp-ns",
    "none",
    "--no-map-gw",
    "--dns-forward",
    DNS,
];

/// True when `ip` is inside `net` (as the packet filter would read it).
fn listed(ip: IpAddr, net: &str) -> bool {
    let Some((base, len)) = prefix(net) else {
        return false;
    };
    match (ip, base) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

/// True when the packet filter already refuses `ip`. A loopback address of the host is not the
/// loopback of the sandbox (the relay is the only path), and every private, link-local, metadata,
/// benchmark, multicast and reserved range is refused by the static lists.
fn filtered(ip: IpAddr) -> bool {
    if ip.is_loopback() {
        return true;
    }
    let list = if ip.is_ipv4() { DENY4 } else { DENY6 };
    list.iter().any(|net| listed(ip, net))
}

/// A read-only declaration on a public address is not enforceable: the sandbox reaches that
/// address directly, in front of the relay that filters the HTTP method. Such a declaration is
/// refused instead of being promised (a writable one is explicit and stays allowed).
fn read_only_public(ip: IpAddr) -> bool {
    !ip.is_loopback() && !filtered(ip)
}

/// A route or address as the packet filter may take it: `ip` or `ip/len`, nothing else, and never
/// so wide that it stands for the internet.
fn prefix(text: &str) -> Option<(IpAddr, u8)> {
    let (ip, len) = match text.split_once('/') {
        Some((ip, len)) => (ip.parse::<IpAddr>().ok()?, len.parse::<u8>().ok()?),
        None => {
            let ip = text.parse::<IpAddr>().ok()?;
            (ip, if ip.is_ipv4() { 32 } else { 128 })
        }
    };
    let (least, most) = if ip.is_ipv4() { (8, 32) } else { (16, 128) };
    (least..=most).contains(&len).then_some((ip, len))
}

/// The networks this host is attached to, from `ip -j addr` and `ip -j route`: a neighbour with a
/// public address is still a neighbour.
pub fn host_networks(addresses: &Value, routes: &Value) -> Vec<String> {
    let own = addresses
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|i| i["addr_info"].as_array().into_iter().flatten())
        .filter_map(|a| {
            Some(format!(
                "{}/{}",
                a["local"].as_str()?,
                a["prefixlen"].as_u64()?
            ))
        });
    let routed = routes
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| r["dst"].as_str().map(str::to_string));
    let mut found: Vec<String> = own
        .chain(routed)
        .filter_map(|t| prefix(&t))
        .map(|(ip, len)| format!("{ip}/{len}"))
        .collect();
    found.sort();
    found.dedup();
    found
}

/// The packet filter of the namespace. Declared endpoints are accepted before anything is refused.
pub fn rules(host: &[String], declared: &[SocketAddr]) -> String {
    let family = |v4: bool| if v4 { "ip" } else { "ip6" };
    let mut text = String::from(
        "table inet stenio {\n chain out {\n  type filter hook output priority 0; policy accept;\n  oifname \"lo\" accept\n",
    );
    text.push_str(&format!(
        "  ip daddr {DNS} meta l4proto {{ tcp, udp }} th dport 53 accept\n  icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit }} accept\n"
    ));
    for e in declared.iter().filter(|e| !e.ip().is_loopback()) {
        text.push_str(&format!(
            "  {} daddr {} tcp dport {} accept\n",
            family(e.is_ipv4()),
            e.ip(),
            e.port()
        ));
    }
    text.push_str(&format!(
        "  ip daddr {{ {} }} reject\n  ip6 daddr {{ {} }} reject\n",
        DENY4.join(", "),
        DENY6.join(", ")
    ));
    // One rule each: overlapping intervals are not allowed inside one set.
    for net in host {
        if let Some((ip, _)) = prefix(net) {
            text.push_str(&format!("  {} daddr {net} reject\n", family(ip.is_ipv4())));
        }
    }
    text.push_str(" }\n}\n");
    text
}

fn ip_json(what: &str, extra: &[&str]) -> Result<Value, String> {
    let out = Command::new("ip")
        .args(["-j", what, "show"])
        .args(extra)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run ip: {e}"))?;
    if !out.status.success() {
        return Err(format!("ip {what} show failed"));
    }
    serde_json::from_slice(&out.stdout).map_err(|e| format!("unreadable ip {what} answer: {e}"))
}

/// Writes the filter of one run, after checking that the tools it needs exist.
pub fn prepare(file: &Path, declared: &[SocketAddr]) -> Result<(), String> {
    for (program, argument) in [("pasta", "--version"), ("nft", "--version")] {
        let there = Command::new(program)
            .arg(argument)
            .stdin(Stdio::null())
            .output()
            .is_ok_and(|o| o.status.success());
        if !there {
            return Err(format!(
                "the public network needs `{program}` (packages passt and nftables); install it or use --net proxy"
            ));
        }
    }
    let host = host_networks(
        &ip_json("addr", &[])?,
        &ip_json("route", &["table", "all"])?,
    );
    std::fs::write(file, rules(&host, declared))
        .map_err(|e| format!("cannot write {}: {e}", file.display()))
}

/// First process inside the namespace: loads the filter, then becomes the sandbox. No filter, no
/// run.
pub fn enter(argv: &[String]) -> Result<i32, String> {
    use std::os::unix::process::CommandExt;
    let (file, rest) = argv.split_first().ok_or("no filter file")?;
    let (program, args) = rest
        .strip_prefix(&["--".to_string()])
        .and_then(<[String]>::split_first)
        .ok_or("no command")?;
    let loaded = Command::new("nft")
        .args(["-f", file])
        .stdin(Stdio::null())
        .status()
        .map_err(|e| format!("cannot run nft: {e}"))?;
    if !loaded.success() {
        return Err("the packet filter was not loaded: no run".to_string());
    }
    Err(format!(
        "cannot start {program}: {}",
        Command::new(program).args(args).exec()
    ))
}

/// Variables of one host file that the owner lets a run with `--with-credential` receive.
#[derive(serde::Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct CredentialEnv {
    pub file: String,
    pub names: Vec<String>,
}

/// An internal endpoint the owner declares for infrastructure work, in
/// `~/.config/stenio/run.toml`. It is reachable only by a run whose queue has the
/// `infrastructure` network profile; every other run keeps the internal network closed.
#[derive(serde::Deserialize, serde::Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Internal {
    /// An address, never a name: the packet filter and the relay must both see the same host,
    /// and a name would resolve twice, at different moments.
    pub host: IpAddr,
    pub port: u16,
    /// Only requests that cannot change the endpoint (plain HTTP `GET`, `HEAD`, `OPTIONS`).
    #[serde(default = "true_by_default")]
    pub read_only: bool,
}

const fn true_by_default() -> bool {
    true
}

/// One endpoint offered to the sandbox on its own loopback, through the supervisor.
#[derive(serde::Serialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct Relay {
    pub endpoint: SocketAddr,
    /// The supervisor refuses every request that could change the endpoint.
    pub read_only: bool,
}

/// What one run can reach, decided by its network profile and the owner's declarations.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Reach {
    /// Addresses the packet filter accepts; internal ones are listed here only when declared.
    pub accept: Vec<SocketAddr>,
    /// Endpoints the supervisor offers on the loopback of the sandbox.
    pub relays: Vec<Relay>,
}

/// The destinations of one run. The model endpoints the harness needs (`local_endpoints`) are
/// reachable in every profile — that is the shipped policy. The `[[internal_endpoint]]`
/// declarations are reached only under `Infrastructure`; with none declared the two profiles are
/// identical.
pub fn reach(
    profile: NetworkProfile,
    model: &[SocketAddr],
    internal: &[Internal],
) -> Result<Reach, String> {
    let mut found = Reach::default();
    for endpoint in model {
        if endpoint.ip().is_loopback() {
            found.relays.push(Relay {
                endpoint: *endpoint,
                read_only: false,
            });
        } else {
            found.accept.push(*endpoint);
        }
    }
    if profile == NetworkProfile::Infrastructure {
        let mut declared: Vec<(SocketAddr, bool)> = Vec::new();
        for e in internal {
            let endpoint = SocketAddr::new(e.host, e.port);
            if e.read_only && read_only_public(e.host) {
                return Err(format!(
                    "{} is a public address declared read-only: the sandbox would reach it directly, outside the read-only relay; declare read_only = false or omit it",
                    e.host
                ));
            }
            if let Some((_, other)) = declared.iter().find(|(a, _)| *a == endpoint) {
                if *other != e.read_only {
                    return Err(format!(
                        "{endpoint} is declared both read-only and writable: keep one declaration"
                    ));
                }
                continue;
            }
            declared.push((endpoint, e.read_only));
            if e.read_only && found.accept.contains(&endpoint) {
                return Err(format!(
                    "{endpoint} is a model endpoint (writable) and declared read-only: keep one"
                ));
            }
            // A loopback endpoint of the host is not the loopback of the sandbox: it is always
            // offered through the supervisor, as the model endpoints already are.
            if e.read_only || endpoint.ip().is_loopback() {
                found.relays.push(Relay {
                    endpoint,
                    read_only: e.read_only,
                });
            } else {
                found.accept.push(endpoint);
            }
        }
    }
    found.accept.sort_unstable();
    found.accept.dedup();
    found.relays.sort_unstable_by_key(|r| r.endpoint);
    found.relays.dedup();
    for relay in &found.relays {
        if relay.endpoint.port() < 1024 {
            return Err(format!(
                "{}: the sandbox cannot offer a privileged port, declare a port of 1024 or above",
                relay.endpoint
            ));
        }
    }
    for (n, relay) in found.relays.iter().enumerate() {
        if let Some(other) = found.relays.get(n + 1)
            && other.endpoint.port() == relay.endpoint.port()
        {
            return Err(format!(
                "{} and {} share one loopback port: declare distinct ports",
                relay.endpoint, other.endpoint
            ));
        }
    }
    Ok(found)
}

/// The network profile a run receives. The infrastructure one is granted only when the run joins
/// the ledger and works a row that exists and is open in a queue under `queues`; the live claim on
/// that row is checked after the claim is made (`execute`). No row, a closed row, an unknown row
/// and `--no-ledger` stay on the code profile (they are refused when the row belongs to an
/// infrastructure queue).
pub fn grant(
    row: Option<&str>,
    no_ledger: bool,
    queues: Option<&Path>,
) -> Result<NetworkProfile, String> {
    let profile = crate::backlog::network_profile(row);
    if profile != NetworkProfile::Infrastructure {
        return Ok(profile);
    }
    let raw = row.unwrap_or_default();
    if no_ledger {
        return Err(format!(
            "{raw}: the infrastructure network needs a live ledger claim on an open row; drop --no-ledger"
        ));
    }
    let queues = queues.ok_or_else(|| {
        format!(
            "{raw}: the infrastructure network needs the open row in a backlog queue, and no queue was found from here: run from the vault or pass --path <vault root>"
        )
    })?;
    let id = crate::hub::resource::row_id(raw).map_err(|e| e.to_string())?;
    match crate::backlog::active_row_state(queues, &id) {
        Some(state) if crate::backlog::is_active_state(&state) => Ok(profile),
        Some(state) => Err(format!(
            "{id} is '{state}', not an open row of the infrastructure queue: no infrastructure network"
        )),
        None => Err(format!(
            "{id} is not in an active queue under {}: no infrastructure network",
            queues.display()
        )),
    }
}

/// The values of the named variables of a `NAME=value` file; a missing one is an error. Values are
/// never printed.
pub fn pick(text: &str, names: &[String]) -> Result<Vec<(String, String)>, String> {
    names
        .iter()
        .map(|name| {
            text.lines()
                .map(str::trim)
                .map(|l| l.strip_prefix("export ").unwrap_or(l))
                .filter_map(|l| l.split_once('='))
                .filter(|(k, _)| k.trim() == name)
                .map(|(_, v)| v.trim().trim_matches(['"', '\'']).to_string())
                .next_back()
                .filter(|v| !v.is_empty())
                .map(|v| (name.clone(), v))
                .ok_or_else(|| format!("the declared file does not set {name}"))
        })
        .collect()
}

#[derive(serde::Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct HostFile {
    /// Model endpoints the harness needs; reachable in every network profile.
    #[serde(default)]
    local_endpoints: Vec<String>,
    /// Internal endpoints only an infrastructure run may reach.
    #[serde(default)]
    internal_endpoint: Vec<Internal>,
    /// Per harness name.
    #[serde(default)]
    credential_env: std::collections::BTreeMap<String, CredentialEnv>,
}

#[derive(Debug, Default)]
pub struct Declared {
    pub endpoints: Vec<SocketAddr>,
    pub internal: Vec<Internal>,
    pub credential_env: std::collections::BTreeMap<String, CredentialEnv>,
}

pub fn parse(text: &str) -> Result<Declared, String> {
    let file: HostFile = toml::from_str(text).map_err(|e| e.to_string())?;
    let endpoints = file
        .local_endpoints
        .iter()
        .map(|e| {
            e.parse::<SocketAddr>()
                .map_err(|_| format!("'{e}' is not an ip:port address"))
        })
        .collect::<Result<_, _>>()?;
    if let Some(e) = file.internal_endpoint.iter().find(|e| e.port == 0) {
        return Err(format!(
            "[[internal_endpoint]] {} has no port: declare one",
            e.host
        ));
    }
    if let Some(e) = file
        .internal_endpoint
        .iter()
        .find(|e| e.read_only && read_only_public(e.host))
    {
        return Err(format!(
            "[[internal_endpoint]] {} is a public address declared read-only: the sandbox would reach it directly, outside the read-only relay; declare read_only = false or omit it",
            e.host
        ));
    }
    Ok(Declared {
        endpoints,
        internal: file.internal_endpoint,
        credential_env: file.credential_env,
    })
}

/// What the host declares for sandboxed runs in `~/.config/stenio/run.toml` (a file the sandbox
/// cannot see and the gate protects): the model endpoints every run may reach, the internal
/// endpoints only an infrastructure run may reach, and the credential variables a run may be
/// given.
pub fn declared(home: &Path) -> Result<Declared, String> {
    let file = home.join(".config/stenio/run.toml");
    match std::fs::read_to_string(&file) {
        Ok(text) => parse(&text).map_err(|e| format!("{}: {e}", file.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Declared::default()),
        Err(e) => Err(format!("cannot read {}: {e}", file.display())),
    }
}
