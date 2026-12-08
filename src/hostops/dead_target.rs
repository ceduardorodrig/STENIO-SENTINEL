//! `MON-DEAD-TARGET` (GB-629): a monitoring target that no unit or compose file publishes.
//!
//! Two halves of the Kuma dead-target finding of 2026-12-04 (monitors #137 Glances and #139
//! Changedetection stayed `active=1` for hours after both services were removed from ybytu, pushing
//! priority 1 to ntfy every cycle). The live half — which address a process actually binds — is
//! `MONITOR-TARGET-LOOPBACK` (`stenio hostops kuma`), because only `ss` on the host can answer it.
//! This rule answers the declaration half without a host: a target whose host:port no
//! `ListenStream=`, no service `--port` and no compose `ports:`/`expose:` entry in the same tree
//! publishes is a target nobody publishes — exactly what a decommissioned service leaves behind.
//!
//! The monitor list is read as an exported JSON array (`{\"monitors\": [...]}`), not from `kuma.db`:
//! a static lint never opens a binary SQLite snapshot, and the live database is already read by
//! `hostops kuma --db <snapshot>`. Prometheus `targets:` lists are read from the YAML itself.
//!
//! Deliberately not judged, because a text check cannot know it:
//! - a single-label name (`loki:3100`): it is a compose service or a host name only DNS resolves,
//!   never a port a unit or compose file in the tree publishes;
//! - a service that binds a port from its own configuration file instead of a unit or compose
//!   declaration: the declaration is absent, not the listener.
//! A tree with no monitoring config has nothing to judge and stays silent.

use std::collections::BTreeSet;

use regex::Regex;

use super::{SourceFile, case, file_name, fixture, unit_entries, violation};
use crate::engine::Violation;
use crate::explain::RuleExplanation;
use crate::rule::Severity;

pub const RULE_ID: &str = "MON-DEAD-TARGET";

pub const EXPLAIN: RuleExplanation = RuleExplanation {
    id: RULE_ID,
    name: "Monitoring Target That Nothing Publishes",
    severity: "ERROR",
    tag: "homelab",
    summary: "Reads the monitoring targets the tree carries — Prometheus `targets:` lists and an exported Uptime Kuma monitor list (JSON) — and the publishers it also carries: systemd `ListenStream=`/`ListenDatagram=`, a service `--port`, and compose `ports:`/`expose:` mappings. A target whose host:port no publisher declares is reported with its file, line, host and port. ERROR with `--only` or `hostops lint`; reported as a warning inside the aggregate homelab scope. A target named by a compose service name is not judged.",
    rationale: "GB-629, 2026-12-04: monitors #137 Glances and #139 Changedetection stayed active after both services were removed from ybytu and alarmed every cycle. Finding them took a manual join of `kuma.db` (`monitor.url` host:port) against `ss -lntp` on each host; nothing deterministic crossed the two sources. The declaration left behind is static and can be compared without a host, which is what this rule does.",
    bad_example: "prometheus.yml: targets: ['100.115.253.109:61208']   # no unit and no compose file publishes 61208",
    good_example: "[Socket]\\nListenStream=100.115.253.109:61208   # or a compose ports: entry for 61208",
    remediation: "Retire the monitor (pause it in Kuma) or restore the service that published the port. Never leave an active monitor aimed at a port nothing in the tree declares, and export the monitor list when it must be checked offline.",
};

/// One monitoring target as the tree declares it.
struct Target {
    file: String,
    line: usize,
    host: String,
    port: u16,
    what: String,
}

/// Compose files of the tree; a single compose service's ports are declared there.
fn is_compose(path: &str) -> bool {
    let name = file_name(path);
    name.starts_with("compose") || name.starts_with("docker-compose")
}

/// Prometheus configuration, by conventional name or directory.
fn is_prometheus(path: &str, yaml: bool) -> bool {
    yaml && (file_name(path).starts_with("prometheus") || path.contains("/prometheus/"))
}

fn add_port(out: &mut BTreeSet<u16>, token: &str) {
    if let Ok(port) = token.parse::<u16>()
        && port > 0
    {
        out.insert(port);
    }
}

/// Ports the tree declares: unit sockets, service `--port` flags and compose mappings.
fn published(files: &[SourceFile]) -> BTreeSet<u16> {
    let mut out = BTreeSet::new();
    let flag = Regex::new(r"--port[ =](\d{1,5})").ok();
    for f in files {
        if f.path.ends_with(".service") || f.path.ends_with(".socket") {
            for (_, key, value, _) in unit_entries(&f.content) {
                if key == "ListenStream" || key == "ListenDatagram" {
                    add_port(&mut out, value.rsplit(':').next().unwrap_or(value.as_str()));
                } else if key == "ExecStart"
                    && let Some(pattern) = &flag
                {
                    for c in pattern.captures_iter(&value) {
                        add_port(&mut out, &c[1]);
                    }
                }
            }
        } else if is_compose(&f.path) {
            let mut in_ports = false;
            for line in f.content.lines() {
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                if t.starts_with("ports:") || t.starts_with("expose:") {
                    in_ports = true;
                    continue;
                }
                let Some(item) = t.strip_prefix('-') else {
                    in_ports = false;
                    continue;
                };
                if !in_ports {
                    continue;
                }
                let spec = item
                    .trim()
                    .trim_matches(['"', '\''])
                    .split('/')
                    .next()
                    .unwrap_or(item);
                for token in spec.split(':').rev().take(2) {
                    add_port(&mut out, token.trim());
                }
            }
            // A host-mode service publishes from its command line, not from `ports:`:
            // `--web.listen-address=100.82.51.112:9100` is a declaration like any other.
            const BIND: [&str; 5] = ["listen-address", "--listen", "--bind", "--port", "publish"];
            let colon = Regex::new(r":(\d{2,5})").ok();
            if let Some(colon) = &colon {
                for line in f.content.lines() {
                    let lower = line.to_ascii_lowercase();
                    if !BIND.iter().any(|marker| lower.contains(marker)) {
                        continue;
                    }
                    for c in colon.captures_iter(line) {
                        add_port(&mut out, &c[1]);
                    }
                }
            }
        }
    }
    out
}

/// A single-label name is a compose service, resolved inside the compose network, not a host port.
fn named_service(host: &str) -> bool {
    !host.contains('.') && host != "localhost"
}

/// `targets:` entries of a Prometheus configuration, with their line.
fn scrape_targets(f: &SourceFile) -> Vec<Target> {
    let mut out = Vec::new();
    let Ok(pair) = Regex::new(r#"['"]([A-Za-z0-9_.\[\]-]+):(\d{1,5})['"]"#) else {
        return out;
    };
    let mut in_targets = false;
    for (i, line) in f.content.lines().enumerate() {
        let t = line.trim_start();
        if t.starts_with('#') {
            continue;
        }
        if t.contains("targets:") {
            in_targets = true;
        } else if in_targets && !t.is_empty() && !t.starts_with('-') {
            in_targets = false;
        }
        if !in_targets {
            continue;
        }
        for c in pair.captures_iter(line) {
            let Ok(port) = c[2].parse::<u16>() else {
                continue;
            };
            let host = c[1].trim_matches(['[', ']']).to_string();
            out.push(Target {
                file: f.path.clone(),
                line: i + 1,
                what: format!("prometheus target {host}:{port}"),
                host,
                port,
            });
        }
    }
    out
}

/// host:port of a monitor URL, or the scheme default when the URL carries no port.
fn url_target(url: &str) -> Option<(String, u16)> {
    let (scheme, tail) = url.split_once("://")?;
    let endpoint = tail.split(['/', '?']).next()?.rsplit('@').next()?;
    if let Some((host, port)) = endpoint.rsplit_once(':')
        && !port.ends_with(']')
    {
        let port = port.parse::<u16>().ok()?;
        return Some((host.trim_matches(['[', ']']).to_string(), port));
    }
    let default = if scheme.eq_ignore_ascii_case("https") {
        443
    } else {
        80
    };
    Some((endpoint.trim_matches(['[', ']']).to_string(), default))
}

/// Active monitors of an exported Kuma list (`{\"monitors\": [{\"name\", \"url\"|\"hostname\"+\"port\", \"active\"}]}`).
fn kuma_targets(f: &SourceFile) -> Vec<Target> {
    let mut out = Vec::new();
    let Ok(doc) = serde_json::from_str::<serde_json::Value>(&f.content) else {
        return out;
    };
    let Some(list) = doc.get("monitors").and_then(serde_json::Value::as_array) else {
        return out;
    };
    for monitor in list {
        if monitor.get("active").and_then(serde_json::Value::as_bool) == Some(false) {
            continue;
        }
        let name = monitor
            .get("name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("monitor");
        let from_url = monitor
            .get("url")
            .and_then(serde_json::Value::as_str)
            .and_then(url_target);
        let pair = match from_url {
            Some(pair) => pair,
            None => {
                let host = monitor.get("hostname").and_then(serde_json::Value::as_str);
                let port = monitor.get("port").and_then(serde_json::Value::as_u64);
                match (host, port) {
                    (Some(host), Some(port)) => match u16::try_from(port) {
                        Ok(port) => (host.to_string(), port),
                        Err(_) => continue,
                    },
                    _ => continue,
                }
            }
        };
        let (host, port) = pair;
        let line = f
            .content
            .lines()
            .position(|l| l.contains(host.as_str()))
            .map_or(1, |i| i + 1);
        out.push(Target {
            file: f.path.clone(),
            line,
            what: format!("monitor '{name}' targets {host}:{port}"),
            host,
            port,
        });
    }
    out
}

pub fn lint(files: &[SourceFile]) -> Vec<Violation> {
    let mut targets = Vec::new();
    for f in files {
        let yaml = f.path.ends_with(".yml") || f.path.ends_with(".yaml");
        if is_prometheus(&f.path, yaml) {
            targets.extend(scrape_targets(f));
        } else if f.path.ends_with(".json")
            && (f.path.contains("kuma") || f.content.contains("\"monitors\""))
        {
            targets.extend(kuma_targets(f));
        }
    }
    if targets.is_empty() {
        return Vec::new();
    }
    let ports = published(files);
    let mut out = Vec::new();
    for t in targets {
        if named_service(&t.host) || ports.contains(&t.port) {
            continue;
        }
        out.push(violation(
            RULE_ID,
            Severity::Error,
            &t.file,
            t.line,
            &t.what,
            format!(
                "{} and no unit or compose file in the tree publishes port {}: a decommissioned service leaves its alarm behind",
                t.what, t.port
            ),
            "Retire the monitor, or restore the service that published the port.",
        ));
    }
    out
}

pub fn self_test_cases() -> Vec<(String, bool)> {
    let scrape = |target: &str| {
        [
            "scrape_configs:\n  - job_name: node\n    static_configs:\n      - targets: ['",
            target,
            "']\n",
        ]
        .concat()
    };
    let compose = "services:\n  web:\n    ports:\n      - \"100.0.0.9:8082:8082\"\n";
    let socket = "[Socket]\nListenStream=100.0.0.9:61208\n";
    let kuma = "{\"monitors\":[{\"id\":137,\"name\":\"Glances\",\"type\":\"http\",\"url\":\"http://100.0.0.9:61208\",\"active\":true}]}";
    let counts = |files: &[(&str, &str)]| lint(&fixture(files)).len();
    let dead = scrape("100.0.0.9:61208");
    let published_by_compose = scrape("100.0.0.9:8082");
    let published_by_socket = scrape("100.0.0.9:61208");
    let internal = scrape("loki:3100");
    let bind_command = scrape("100.1.1.1:9102");
    let host_mode = "services:\n  node:\n    network_mode: host\n    command:\n      - '--web.listen-address=100.1.1.1:9102'\n";
    vec![
        case(
            "mon-dead-target: a scrape target nothing publishes fires",
            counts(&[("m/prometheus/prometheus.yml", &dead)]) == 1,
        ),
        case(
            "mon-dead-target: a compose mapping publishes the same target",
            counts(&[
                ("m/prometheus/prometheus.yml", &published_by_compose),
                ("m/web/compose.yml", compose),
            ]) == 0,
        ),
        case(
            "mon-dead-target: a ListenStream port counts as a publisher",
            counts(&[
                ("m/prometheus/prometheus.yml", &published_by_socket),
                ("m/golden/glances.socket", socket),
            ]) == 0,
        ),
        case(
            "mon-dead-target: an exported monitor for a removed service fires",
            counts(&[("m/kuma/monitors.json", kuma)]) == 1,
        ),
        case(
            "mon-dead-target: a compose service name is not a host target",
            counts(&[("m/prometheus/prometheus.yml", &internal)]) == 0,
        ),
        case(
            "mon-dead-target: a host-mode command-line bind publishes the port",
            counts(&[
                ("m/prometheus/prometheus.yml", &bind_command),
                ("m/node/compose.yml", host_mode),
            ]) == 0,
        ),
    ]
}
