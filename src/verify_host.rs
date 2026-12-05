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

use crate::config::{ParityFile, SteniocheckConfig, UnitTimeout};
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

const DEFAULT_MARK: &str = "@@@DEFAULT@@@";
const CAT_MARK: &str = "@@@CAT@@@";

/// A systemd time span, in microseconds, or one of the two states that are not a number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Span {
    Micros(u64),
    /// `infinity`, and the `0` systemd also reads as "no timeout".
    Infinite,
    /// An empty assignment, which resets the value to the manager default.
    Reset,
}

/// Parses the time spans `systemctl show` prints and unit files accept (`10s`, `1min 30s`,
/// `90`, `infinity`). Unit-less numbers are seconds (`systemd.service(5)`).
fn parse_span(raw: &str) -> Option<Span> {
    let text = raw.trim();
    if text.is_empty() {
        return Some(Span::Reset);
    }
    if text.eq_ignore_ascii_case("infinity") {
        return Some(Span::Infinite);
    }
    let (mut rest, mut micros, mut tokens) = (text, 0u128, 0u32);
    while !rest.trim_start().is_empty() {
        rest = rest.trim_start();
        let number_end = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(rest.len());
        if number_end == 0 {
            return None;
        }
        let number: f64 = rest[..number_end].parse().ok()?;
        let tail = &rest[number_end..];
        let unit_end = tail
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(tail.len());
        let factor = match tail[..unit_end].trim() {
            "" | "s" | "sec" | "secs" | "second" | "seconds" => 1_000_000.0,
            "ms" | "msec" | "msecs" => 1_000.0,
            "us" | "usec" | "usecs" => 1.0,
            "m" | "min" | "mins" | "minute" | "minutes" => 60_000_000.0,
            "h" | "hr" | "hrs" | "hour" | "hours" => 3_600_000_000.0,
            "d" | "day" | "days" => 86_400_000_000.0,
            "w" | "week" | "weeks" => 604_800_000_000.0,
            _ => return None,
        };
        micros = micros.saturating_add((number * factor).round() as u128);
        tokens += 1;
        rest = &tail[unit_end..];
    }
    if tokens == 0 {
        return None;
    }
    if micros == 0 {
        return Some(Span::Infinite);
    }
    Some(Span::Micros(u64::try_from(micros).unwrap_or(u64::MAX)))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TimeoutSetting {
    span: Span,
    /// `arquivo:linha` of the assignment that set it.
    origin: String,
}

/// Walks `systemctl cat` output in the order systemd merges it: the main unit file first, then
/// every drop-in by lexicographic name, so the last assignment of a scalar directive wins
/// (`systemd.unit(5)`, "Multiple drop-in files ... are applied in lexicographic order").
fn chain_timeouts(cat: &str) -> BTreeMap<String, TimeoutSetting> {
    let mut out = BTreeMap::new();
    let (mut path, mut line_no, mut section) = (String::new(), 0usize, String::new());
    let mut prev_blank = true;
    for raw in cat.lines() {
        // `systemctl cat` heads every file with a blank line and `# /absolute/path`.
        if prev_blank && raw.starts_with("# /") {
            path = raw[2..].trim().to_string();
            line_no = 0;
            section.clear();
            prev_blank = false;
            continue;
        }
        if !path.is_empty() {
            line_no += 1;
        }
        prev_blank = raw.trim().is_empty();
        let text = raw.trim();
        if text.is_empty() || text.starts_with('#') || text.starts_with(';') {
            continue;
        }
        if let Some(name) = text.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
            section = name.trim().to_string();
            continue;
        }
        if section != "Service" {
            continue;
        }
        let Some((key, value)) = text.split_once('=') else {
            continue;
        };
        let Some(span) = parse_span(value) else {
            continue;
        };
        let setting = TimeoutSetting {
            span,
            origin: format!("{path}:{line_no}"),
        };
        match key.trim() {
            // `TimeoutSec=` is the shorthand that sets both.
            "TimeoutSec" => {
                out.insert("TimeoutStartSec".to_string(), setting.clone());
                out.insert("TimeoutStopSec".to_string(), setting);
            }
            k @ ("TimeoutStartSec" | "TimeoutStopSec") => {
                out.insert(k.to_string(), setting);
            }
            _ => {}
        }
    }
    out
}

fn prop_map(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.trim().to_string(), value.trim().to_string()))
        .filter(|(key, _)| !key.is_empty())
        .collect()
}

/// Splits the one round trip into `systemctl show` values, manager defaults, and the chain.
fn timeout_report(out: &str) -> (BTreeMap<String, String>, BTreeMap<String, String>, &str) {
    let (head, cat) = match out.split_once(CAT_MARK) {
        Some(pair) => pair,
        None => (out, ""),
    };
    match head.split_once(DEFAULT_MARK) {
        Some((show, defaults)) => (prop_map(show), prop_map(defaults), cat),
        None => (prop_map(head), BTreeMap::new(), cat),
    }
}

struct TimeoutJudgement {
    ok: bool,
    said: String,
}

/// The three parsed slices a judgement reads: effective values, manager defaults, chain.
struct TimeoutView<'a> {
    shown: &'a BTreeMap<String, String>,
    defaults: &'a BTreeMap<String, String>,
    chain: &'a BTreeMap<String, TimeoutSetting>,
}

/// One property: the effective value `systemd show` reports, the minimum, and the assignment
/// that produced it. A chain that disagrees with `systemctl show` is a FAIL, never a guess.
fn judge_timeout(
    label: &str,
    property: &str,
    shown_key: &str,
    default_key: &str,
    minimum: Option<u64>,
    view: &TimeoutView<'_>,
) -> TimeoutJudgement {
    let raw = view.shown.get(shown_key).cloned().unwrap_or_default();
    let shown_span = parse_span(&raw);
    let default_raw = view.defaults.get(default_key).cloned().unwrap_or_default();
    let default_span = parse_span(&default_raw);
    let setting = view.chain.get(property);
    let (span, origin) = match setting {
        Some(s) if s.span == Span::Reset => (
            default_span,
            format!("{} (resets to {default_key}={default_raw})", s.origin),
        ),
        Some(s) => (Some(s.span), s.origin.clone()),
        None => (
            default_span,
            format!("default ({default_key}={default_raw})"),
        ),
    };
    if shown_span.is_none() {
        return TimeoutJudgement {
            ok: false,
            said: format!("{label} unreadable ({shown_key} missing)"),
        };
    }
    if let (Some(s), Some(effective)) = (setting, shown_span)
        && s.span != Span::Reset
        && s.span != effective
    {
        return TimeoutJudgement {
            ok: false,
            said: format!(
                "{label} {raw} from systemd but {} sets a different value: origin unresolved",
                s.origin
            ),
        };
    }
    let effective = span.or(shown_span);
    let below = match (minimum, effective) {
        (None, _) => false,
        (_, Some(Span::Infinite)) => false,
        (Some(min), Some(Span::Micros(micros))) => micros < min.saturating_mul(1_000_000),
        (Some(_), _) => true,
    };
    let comparison = match minimum {
        Some(min) if below => format!(" < {min}s"),
        Some(min) => format!(" >= {min}s"),
        None => String::new(),
    };
    let said = format!("{label} {raw}{comparison} from {origin}");
    TimeoutJudgement { ok: !below, said }
}

/// Effective `TimeoutStartSec`/`TimeoutStopSec` of one unit, from the whole drop-in chain, with
/// the `arquivo:linha` that produced each value (GB-315).
pub fn check_unit_timeouts(t: &dyn Transport, spec: &UnitTimeout) -> Line {
    let name = format!("unit-timeout {}", spec.unit);
    if spec.min_stop_secs.is_none() && spec.min_start_secs.is_none() {
        return line(
            Verdict::Fail,
            &name,
            "no min_stop_secs or min_start_secs declared",
        );
    }
    if !safe(&spec.unit, "@/") {
        return line(Verdict::Fail, &name, "unsafe unit name");
    }
    let out = match host_output(t, &Cmd::UnitTimeoutChain(spec.unit.clone())) {
        Ok(out) => out,
        Err(e) => return line(Verdict::Fail, &name, e),
    };
    let (shown, defaults, cat) = timeout_report(&out);
    let chain = chain_timeouts(cat);
    let view = TimeoutView {
        shown: &shown,
        defaults: &defaults,
        chain: &chain,
    };
    let stop = judge_timeout(
        "stop",
        "TimeoutStopSec",
        "TimeoutStopUSec",
        "DefaultTimeoutStopUSec",
        spec.min_stop_secs,
        &view,
    );
    let start = judge_timeout(
        "start",
        "TimeoutStartSec",
        "TimeoutStartUSec",
        "DefaultTimeoutStartUSec",
        spec.min_start_secs,
        &view,
    );
    let ok = stop.ok && start.ok;
    let detail = format!("{}; {}", stop.said, start.said);
    line(
        if ok { Verdict::Pass } else { Verdict::Fail },
        &name,
        detail,
    )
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
        || parity.unit_timeouts.iter().any(|u| !safe(&u.unit, "@/"))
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
    for spec in parity
        .unit_timeouts
        .iter()
        .filter(|u| u.host.as_deref().is_none_or(|h| h == a.host))
    {
        lines.push(check_unit_timeouts(&t, spec));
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
    let principal = "# /usr/lib/systemd/system/docker.service\n[Service]\nType=notify\nTimeoutStartSec=0\nTimeoutStopSec=5s\n";
    let dropin =
        "\n# /etc/systemd/system/docker.service.d/20-timeout.conf\n[Service]\nTimeoutStopSec=60s\n";
    let timeout_fake = |cat: &str, stop: &str| {
        let mut m = BTreeMap::new();
        let report = format!(
            "TimeoutStartUSec=infinity\nTimeoutStopUSec={stop}\n@@@DEFAULT@@@\nDefaultTimeoutStartUSec=1min 30s\nDefaultTimeoutStopUSec=10s\n@@@CAT@@@\n{cat}"
        );
        m.insert(Cmd::UnitTimeoutChain("docker.service".into()), (0, report));
        Fake(m)
    };
    let timeout_spec = UnitTimeout {
        host: None,
        unit: "docker.service".into(),
        min_stop_secs: Some(30),
        min_start_secs: None,
    };
    let overridden = timeout_fake(&format!("{principal}{dropin}"), "1min");
    let removed = timeout_fake(principal, "5s");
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
        (
            "verify-host effective timeout comes from the last drop-in".to_string(),
            {
                let l = check_unit_timeouts(&overridden, &timeout_spec);
                l.verdict == Verdict::Pass
                && l.detail.contains("stop 1min >= 30s from /etc/systemd/system/docker.service.d/20-timeout.conf:2")
            },
        ),
        (
            "verify-host fails when the timeout drop-in is removed".to_string(),
            {
                let l = check_unit_timeouts(&removed, &timeout_spec);
                l.verdict == Verdict::Fail
                    && l.detail
                        .contains("stop 5s < 30s from /usr/lib/systemd/system/docker.service:4")
            },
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

    #[test]
    fn chain_applies_drop_ins_in_lexicographic_order() {
        let cat = "# /usr/lib/systemd/system/docker.service\n[Service]\nTimeoutStopSec=10s\n\n\
                   # /etc/systemd/system/docker.service.d/10-first.conf\n[Service]\nTimeoutStopSec=20s\n\n\
                   # /etc/systemd/system/docker.service.d/20-last.conf\n[Service]\nTimeoutStopSec=60s\n";
        let chain = chain_timeouts(cat);
        let stop = chain.get("TimeoutStopSec");
        assert_eq!(
            stop.map(|s| (s.span, s.origin.as_str())),
            Some((
                Span::Micros(60_000_000),
                "/etc/systemd/system/docker.service.d/20-last.conf:2"
            ))
        );
    }

    #[test]
    fn timeout_sec_sets_both_and_zero_is_infinity() {
        let cat = "# /etc/systemd/system/x.service\n[Service]\nTimeoutSec=0\n";
        let chain = chain_timeouts(cat);
        assert_eq!(
            chain.get("TimeoutStartSec").map(|s| s.span),
            Some(Span::Infinite)
        );
        assert_eq!(
            chain.get("TimeoutStopSec").map(|s| s.span),
            Some(Span::Infinite)
        );
    }

    #[test]
    fn span_parser_reads_systemd_syntax() {
        assert_eq!(parse_span("90"), Some(Span::Micros(90_000_000)));
        assert_eq!(parse_span("1min 30s"), Some(Span::Micros(90_000_000)));
        assert_eq!(parse_span("1500ms"), Some(Span::Micros(1_500_000)));
        assert_eq!(parse_span("infinity"), Some(Span::Infinite));
        assert_eq!(parse_span("banana"), None);
    }

    /// The human-visible proof: run with `cargo test --bin stenio effective_timeout -- --nocapture`.
    #[test]
    fn effective_timeout_reports_the_drop_in_and_its_line() {
        let cat = "# /usr/lib/systemd/system/docker.service\n[Service]\nType=notify\n\
                   TimeoutStartSec=0\nTimeoutStopSec=5s\n\n\
                   # /etc/systemd/system/docker.service.d/20-timeout.conf\n[Service]\n\
                   TimeoutStopSec=60s\n";
        let report = format!(
            "TimeoutStartUSec=infinity\nTimeoutStopUSec=1min\n@@@DEFAULT@@@\n\
             DefaultTimeoutStartUSec=1min 30s\nDefaultTimeoutStopUSec=10s\n@@@CAT@@@\n{cat}"
        );
        let mut m = BTreeMap::new();
        m.insert(Cmd::UnitTimeoutChain("docker.service".into()), (0, report));
        let spec = UnitTimeout {
            host: None,
            unit: "docker.service".into(),
            min_stop_secs: Some(30),
            min_start_secs: None,
        };
        let l = check_unit_timeouts(&Fake(m), &spec);
        println!("{:?} {}: {}", l.verdict, l.name, l.detail);
        assert_eq!(l.verdict, Verdict::Pass);
        assert!(l.detail.contains("docker.service.d/20-timeout.conf:2"));
    }
}
