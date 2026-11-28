//! `stenio verify-host`: managed-file parity and container restart policies of one host.
//!
//! Parity compares the sha256 of a file on the host (fixed read-only command `sha256sum <path>`)
//! with the file in the repository that is meant to manage it, so a change made only on the host
//! is reported as DRIFT with both hashes instead of being overwritten blindly. Restart policies
//! come from `docker inspect` (fixed command) and follow `INFRA-COMPOSE-RESTART-POLICY`.

use clap::Parser;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use crate::config::{ParityFile, SteniocheckConfig};
use crate::verify_release::{Cmd, Ctx, Fake, SshTransport, Transport, safe};

#[derive(Parser, Debug)]
#[command(
    name = "stenio verify-host",
    about = "Managed-file parity and restart policies of a host (read-only)"
)]
struct HostArgs {
    #[arg(long)]
    host: String,
    #[arg(long, help = "steniocheck.toml with a [parity] table")]
    config: PathBuf,
    #[arg(
        long,
        default_value = ".",
        help = "Directory the `repo` paths of [parity] are relative to"
    )]
    repo_root: PathBuf,
    #[arg(long, default_value_t = 40)]
    timeout_secs: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    Fail,
    Drift,
}

pub struct Line {
    pub verdict: Verdict,
    pub name: String,
    pub detail: String,
}

fn line(verdict: Verdict, name: &str, detail: impl Into<String>) -> Line {
    Line {
        verdict,
        name: name.to_string(),
        detail: detail.into(),
    }
}

fn short(h: &str) -> &str {
    &h[..h.len().min(16)]
}

pub fn check_parity(t: &dyn Transport, f: &ParityFile, local: Option<String>) -> Line {
    let name = format!("parity {}", f.path);
    let ctx = Ctx {
        dir: "/".into(),
        site: String::new(),
    };
    let Some(local) = local else {
        return line(
            Verdict::Fail,
            &name,
            format!("repository file {} unreadable", f.repo),
        );
    };
    match t.run(&Cmd::Sha256(f.path.clone()), &ctx) {
        Ok(o) if o.code == 0 => {
            let remote = o.stdout.split_whitespace().next().unwrap_or("").to_string();
            if remote == local {
                line(
                    Verdict::Pass,
                    &name,
                    format!("sha256 {} identical", short(&local)),
                )
            } else {
                line(
                    Verdict::Drift,
                    &name,
                    format!(
                        "host {} != repo {}: review before deploying, do not overwrite blindly",
                        short(&remote),
                        short(&local)
                    ),
                )
            }
        }
        Ok(_) => line(
            Verdict::Fail,
            &name,
            "file missing or unreadable on the host",
        ),
        Err(e) => line(Verdict::Fail, &name, e),
    }
}

pub fn check_policies(t: &dyn Transport) -> Line {
    let ctx = Ctx {
        dir: "/".into(),
        site: String::new(),
    };
    let out = match t.run(&Cmd::ContainerPolicies, &ctx) {
        Ok(o) if o.code == 0 => o,
        Ok(_) => return line(Verdict::Fail, "restart-policies", "docker inspect failed"),
        Err(e) => return line(Verdict::Fail, "restart-policies", e),
    };
    let (mut total, mut bad) = (0, Vec::new());
    for l in out.stdout.lines().filter(|l| !l.trim().is_empty()) {
        let p: Vec<&str> = l.split('|').collect();
        if p.len() < 4 {
            continue;
        }
        total += 1;
        let (name, policy, state, exit) = (p[0].trim_start_matches('/'), p[1], p[2], p[3]);
        let exempt = p
            .get(4)
            .is_some_and(|x| !x.trim().is_empty() && *x != "<no value>");
        let one_shot = policy == "no" && state == "exited" && exit == "0";
        if !(policy == "unless-stopped" || policy == "always" || one_shot || exempt) {
            bad.push(format!(
                "{name}={}",
                if policy.is_empty() { "none" } else { policy }
            ));
        }
    }
    if bad.is_empty() {
        line(
            Verdict::Pass,
            "restart-policies",
            format!("{total} container(s): long-running ones are unless-stopped or always"),
        )
    } else {
        line(
            Verdict::Fail,
            "restart-policies",
            format!("{} of {total}: {}", bad.len(), bad.join(", ")),
        )
    }
}

fn host_output(t: &dyn Transport, cmd: &Cmd) -> Result<String, String> {
    let ctx = Ctx {
        dir: "/".into(),
        site: String::new(),
    };
    match t.run(cmd, &ctx) {
        Ok(o) if o.code == 0 => Ok(o.stdout),
        Ok(o) => Err(format!("systemctl exited {}", o.code)),
        Err(e) => Err(e),
    }
}

/// A service that restarted more than `max` times, or whose program could not be executed
/// (status 203, as for a missing `ExecStart` binary) (GB-424).
pub fn check_units(t: &dyn Transport, max: u64) -> Line {
    let name = "unit-health";
    let out = match host_output(t, &Cmd::ServiceHealth) {
        Ok(out) => out,
        Err(e) => return line(Verdict::Fail, name, e),
    };
    let (mut total, mut bad) = (0, Vec::new());
    for block in out.split("\n\n") {
        let property = |key: &str| {
            block
                .lines()
                .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
        };
        let Some(id) = property("Id") else {
            continue;
        };
        total += 1;
        let restarts: u64 = property("NRestarts")
            .and_then(|v| v.parse().ok())
            .unwrap_or_default();
        if restarts > max {
            bad.push(format!("{id} restarted {restarts} times"));
        }
        if property("ExecMainStatus") == Some("203") && property("ActiveState") != Some("active") {
            bad.push(format!("{id} cannot execute its program (status 203)"));
        }
    }
    if total == 0 {
        return line(Verdict::Fail, name, "no service unit was listed");
    }
    if bad.is_empty() {
        let said = format!("{total} service(s): none above {max} restarts or unable to start");
        line(Verdict::Pass, name, said)
    } else {
        line(Verdict::Fail, name, bad.join(", "))
    }
}

/// `session-12.scope` and `session-7.scope` are one pattern, `session-N.scope`.
fn unit_pattern(unit: &str) -> String {
    let mut out = String::new();
    for c in unit.chars() {
        match c.is_ascii_digit() {
            true if out.ends_with('N') => {}
            true => out.push('N'),
            false => out.push(c),
        }
    }
    out
}

/// More failed units than the host may have, grouped by unit pattern (GB-425).
pub fn check_failed_units(t: &dyn Transport, max: usize) -> Line {
    let name = "failed-units";
    let out = match host_output(t, &Cmd::FailedUnits) {
        Ok(out) => out,
        Err(e) => return line(Verdict::Fail, name, e),
    };
    let mut groups: BTreeMap<String, usize> = BTreeMap::new();
    for unit in out.lines().filter_map(|l| l.split_whitespace().next()) {
        *groups.entry(unit_pattern(unit)).or_default() += 1;
    }
    let total: usize = groups.values().sum();
    if total <= max {
        let said = format!("{total} failed unit(s), at most {max} declared");
        return line(Verdict::Pass, name, said);
    }
    let mut listed: Vec<(String, usize)> = groups.into_iter().collect();
    listed.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let said: Vec<String> = listed
        .iter()
        .take(10)
        .map(|(pattern, n)| format!("{n} x {pattern}"))
        .collect();
    line(
        Verdict::Fail,
        name,
        format!("{total} failed unit(s), above {max}: {}", said.join(", ")),
    )
}

/// Engine version parity (GB-030): the local binary against the container on the host, so an
/// install that reached one side only is a FAIL instead of a silent drift.
pub fn check_version(t: &dyn Transport, container: &str) -> Line {
    let name = "stenio-version";
    if container.is_empty() || !safe(container, "") {
        return line(
            Verdict::Pass,
            name,
            "no engine container configured ([parity] stenio_container): skipped",
        );
    }
    let local = env!("CARGO_PKG_VERSION");
    let ctx = Ctx {
        dir: "/".into(),
        site: String::new(),
    };
    match t.run(&Cmd::ContainerVersion(container.to_string()), &ctx) {
        Ok(o) if o.code == 0 => {
            let remote = o
                .stdout
                .split_whitespace()
                .last()
                .unwrap_or("")
                .trim()
                .to_string();
            if remote.is_empty() {
                line(
                    Verdict::Fail,
                    name,
                    format!("{container} printed no version"),
                )
            } else if remote == local {
                line(
                    Verdict::Pass,
                    name,
                    format!("{container} {remote} == local {local}"),
                )
            } else {
                line(
                    Verdict::Fail,
                    name,
                    format!("DRIFT {container} {remote} != local {local}: redeploy the container"),
                )
            }
        }
        Ok(_) => line(
            Verdict::Fail,
            name,
            format!("cannot read the version inside {container}"),
        ),
        Err(e) => line(Verdict::Fail, name, e),
    }
}

fn local_hash(path: &std::path::Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    Some(
        Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    )
}

pub fn run_cli(argv: &[String]) -> i32 {
    let a = match HostArgs::try_parse_from(argv) {
        Ok(a) => a,
        Err(e) => {
            return crate::util::usage_exit(&e);
        }
    };
    let cfg = match SteniocheckConfig::load_from_file(&a.config) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("stenio: {e}");
            return 2;
        }
    };
    let parity = cfg.parity.clone().unwrap_or_default();
    let container = parity.stenio_container.clone().unwrap_or_default();
    let files: Vec<ParityFile> = parity
        .files
        .clone()
        .into_iter()
        .filter(|f| f.host == a.host)
        .collect();
    if !safe(&a.host, "")
        || (!container.is_empty() && !safe(&container, ""))
        || files
            .iter()
            .any(|f| !safe(&f.path, "/") || !f.path.starts_with('/'))
    {
        eprintln!("unsafe host or path in [parity]: refusing to run");
        return 2;
    }
    let t = SshTransport {
        host: a.host.clone(),
        repo: a.repo_root.clone(),
        timeout: Duration::from_secs(a.timeout_secs),
    };
    println!(
        "stenio verify-host host={} ({} managed file(s))",
        a.host,
        files.len()
    );
    let mut lines: Vec<Line> = files
        .iter()
        .map(|f| check_parity(&t, f, local_hash(&a.repo_root.join(&f.repo))))
        .collect();
    lines.push(check_policies(&t));
    if let Some(max) = parity.unit_restarts_max {
        lines.push(check_units(&t, max));
    }
    if let Some(max) = parity.failed_units_max {
        lines.push(check_failed_units(&t, max));
    }
    if !container.is_empty() {
        lines.push(check_version(&t, &container));
    }
    for l in &lines {
        let tag = match l.verdict {
            Verdict::Pass => "PASS",
            Verdict::Fail => "FAIL",
            Verdict::Drift => "DRIFT",
        };
        println!("{tag} {:<44} {}", l.name, l.detail);
    }
    let bad = lines.iter().filter(|l| l.verdict != Verdict::Pass).count();
    println!("{} check(s): {} not PASS", lines.len(), bad);
    i32::from(bad > 0)
}

pub fn self_test_cases() -> Vec<(String, bool)> {
    let file = ParityFile {
        host: "h".into(),
        path: "/usr/local/bin/x".into(),
        repo: "x".into(),
    };
    let sha_cmd = Cmd::Sha256(file.path.clone());
    let version_cmd = Cmd::ContainerVersion("c".into());
    let fake = |hash: &str, policies: &str| {
        let mut m = BTreeMap::new();
        m.insert(sha_cmd.clone(), (0, format!("{hash}  /usr/local/bin/x\n")));
        m.insert(Cmd::ContainerPolicies, (0, policies.to_string()));
        m.insert(
            version_cmd.clone(),
            (0, format!("stenio {}\n", env!("CARGO_PKG_VERSION"))),
        );
        Fake(m)
    };
    let good = fake(
        "aaaa",
        "/web|unless-stopped|running|0|\n/init|no|exited|0|\n/vm|no|running|0|manual start\n",
    );
    let bad = fake("bbbb", "/web|on-failure|running|0|\n");
    let units = |health: &str, failed: &str| {
        let mut m = BTreeMap::new();
        m.insert(Cmd::ServiceHealth, (0, health.to_string()));
        m.insert(Cmd::FailedUnits, (0, failed.to_string()));
        Fake(m)
    };
    let healthy = units(
        "Id=a.service\nNRestarts=2\nExecMainStatus=0\nActiveState=active\n",
        "session-1.scope loaded failed failed x\n",
    );
    let looping = units(
        "Id=a.service\nNRestarts=16500\nExecMainStatus=1\nActiveState=activating\n",
        "",
    );
    let missing = units(
        "Id=a.service\nNRestarts=0\nExecMainStatus=0\nActiveState=active\n\n\
         Id=b.service\nNRestarts=0\nExecMainStatus=203\nActiveState=failed\n",
        "session-1.scope loaded failed failed x\nsession-22.scope loaded failed failed y\n",
    );
    let said = check_failed_units(&missing, 1);
    vec![
        (
            "verify-host healthy units pass".to_string(),
            check_units(&healthy, 50).verdict == Verdict::Pass
                && check_failed_units(&healthy, 1).verdict == Verdict::Pass,
        ),
        (
            "verify-host reports a restart loop".to_string(),
            check_units(&looping, 50).verdict == Verdict::Fail,
        ),
        (
            "verify-host reports a program that cannot be executed".to_string(),
            check_units(&missing, 50).detail.contains("b.service"),
        ),
        (
            "verify-host groups failed units above the declared number".to_string(),
            said.verdict == Verdict::Fail && said.detail.contains("2 x session-N.scope"),
        ),
        (
            "verify-host parity pass".to_string(),
            check_parity(&good, &file, Some("aaaa".into())).verdict == Verdict::Pass,
        ),
        (
            "verify-host parity drift".to_string(),
            check_parity(&bad, &file, Some("aaaa".into())).verdict == Verdict::Drift,
        ),
        (
            "verify-host policies pass".to_string(),
            check_policies(&good).verdict == Verdict::Pass,
        ),
        (
            "verify-host policies fail".to_string(),
            check_policies(&bad).verdict == Verdict::Fail,
        ),
        (
            "verify-host version parity pass".to_string(),
            check_version(&good, "c").verdict == Verdict::Pass,
        ),
        ("verify-host version parity drift".to_string(), {
            let mut m = BTreeMap::new();
            m.insert(version_cmd.clone(), (0, "stenio 0.0.1\n".into()));
            check_version(&Fake(m), "c").verdict == Verdict::Fail
        }),
        (
            "verify-host version parity unconfigured".to_string(),
            check_version(&bad, "").verdict == Verdict::Pass,
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixtures() {
        assert!(self_test_cases().iter().all(|(_, ok)| *ok));
    }
}
