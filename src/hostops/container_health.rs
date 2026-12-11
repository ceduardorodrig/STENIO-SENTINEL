//! `HOST-CONTAINER-HEALTHCHECK-LOOP` (GB-847): fleet containers stuck unhealthy or restarted
//! repeatedly by autoheal, reported with host, container name and failing healthcheck output.
//!
//! Strictly report-only: one fixed read-only command reads each running container's health state
//! and recent autoheal logs over ssh (never touching `.Config.Env` or modifying any container).
//! An unreachable host is reported as `not observed`, never as healthy.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Serialize;

use crate::engine::Violation;
use crate::explain::RuleExplanation;
use crate::rule::Severity;

pub const RULE_ID: &str = "HOST-CONTAINER-HEALTHCHECK-LOOP";

/// Minimum autoheal restarts in the 24h observation window that indicate a restart loop.
pub const AUTOHEAL_RESTART_THRESHOLD: usize = 2;

/// Budget per host for `docker inspect` + bounded autoheal log tail on slow edge VMs.
pub const PROBE_TIMEOUT_SECS: u64 = 30;

const MAX_OUTPUT_CHARS: usize = 240;

pub const EXPLAIN: RuleExplanation = RuleExplanation {
    id: RULE_ID,
    name: "Container Unhealthy or in Autoheal Restart Loop",
    severity: "WARNING",
    tag: "homelab",
    summary: "Reads `docker inspect` health state/logs and recent autoheal restart logs on fleet Docker hosts and reports any container that is unhealthy or restarted repeatedly by autoheal, with host, name and failing healthcheck output. Run as `stenio hostops container-health [--host H|all] [--input FILE] [--json]`, `stenio --only HOST-CONTAINER-HEALTHCHECK-LOOP`, or via `--scope homelab`. Report-only; never modifies any container.",
    rationale: "GB-847: on 2026-12-10 glances auto-updated to 5.0.0 on psicopompo and kavure while the compose healthcheck still requested /api/4/status (404), so autoheal restarted it every few minutes for days and only manual inspection of the Homepage and docker inspect health log surfaced the loop.",
    bad_example: "psicopompo/glances: status=unhealthy failing_streak=3 healthcheck(exit=22)=\"curl: (22) The requested URL returned error: 404\"",
    good_example: "psicopompo/glances: status=healthy failing_streak=0",
    remediation: "Inspect the container healthcheck command and image version (`docker inspect --format '{{json .State.Health}}' <name>`), update the healthcheck endpoint or pin the image tag, and recreate the service.",
};

/// Fixed read-only command run on each Docker host.
///
/// Emits `##no-docker` when Docker is absent, `##none` when zero containers are running, one
/// compact JSON line per running container (reading only state, restart count, the `autoheal`
/// label and `.State.Health` — never `.Config.Env`), and `##autoheal|<line>` for recent autoheal
/// container log lines when an autoheal container exists.
pub const PROBE: &str = r#"if ! command -v docker >/dev/null 2>&1; then echo '##no-docker'; exit 0; fi
ids=$(docker ps -q) || exit 1
if [ -z "$ids" ]; then echo '##none'; exit 0; fi
printf '%s\n' "$ids" | xargs -r docker inspect -f '{"name":{{json .Name}},"status":{{json .State.Status}},"restart_count":{{.RestartCount}},"started_at":{{json .State.StartedAt}},"autoheal_label":{{if .Config.Labels}}{{json (index .Config.Labels "autoheal")}}{{else}}""{{end}},"health":{{json .State.Health}}}' || exit 1
ah=$(docker ps -q --filter 'name=autoheal' 2>/dev/null || true)
if [ -n "$ah" ]; then
  for c in $ah; do
    docker logs --since 24h --tail 500 "$c" 2>&1 | while IFS= read -r l; do printf '##autoheal|%s\n' "$l"; done || true
  done
fi"#;

const USAGE: &str = "usage: stenio hostops container-health [--host NAME|all|local] [--input FILE] [--path DIR] [--json]";

/// One entry from Docker's `.State.Health.Log`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HealthLogEntry {
    pub start: Option<String>,
    pub end: Option<String>,
    pub exit_code: i32,
    pub output: String,
}

/// Container health state from `.State.Health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HealthState {
    pub status: String,
    pub failing_streak: u32,
    pub log: Vec<HealthLogEntry>,
}

/// One running container as observed from `docker inspect` or a fixture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerObservation {
    pub name: String,
    pub status: String,
    pub restart_count: u32,
    pub started_at: Option<String>,
    pub autoheal_label: Option<String>,
    pub health: Option<HealthState>,
}

/// Parsed probe output for one host.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ParsedHost {
    pub no_docker: bool,
    pub containers: Vec<ContainerObservation>,
    pub autoheal_restarts: BTreeMap<String, usize>,
    pub notes: Vec<String>,
}

/// Structured report entry for one unhealthy or autoheal-looping container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub host: String,
    pub name: String,
    pub status: String,
    pub health_status: Option<String>,
    pub failing_streak: u32,
    pub restart_count: u32,
    pub autoheal_restarts: usize,
    pub healthcheck_exit_code: Option<i32>,
    pub healthcheck_output: Option<String>,
    pub reasons: Vec<String>,
}

/// Verdict for one host.
#[derive(Debug, Default)]
pub struct HostVerdict {
    pub checked: usize,
    pub findings: Vec<Finding>,
    pub violations: Vec<Violation>,
    pub notes: Vec<String>,
}

/// Aggregated report across all inspected hosts.
#[derive(Debug, Default, Serialize)]
pub struct FleetReport {
    pub checked: usize,
    pub hosts_read: usize,
    pub findings: Vec<Finding>,
    #[serde(skip_serializing)]
    pub violations: Vec<Violation>,
    pub notes: Vec<String>,
    pub unobserved: Vec<String>,
}

fn clean_name(raw: &str) -> String {
    raw.trim().trim_start_matches('/').to_string()
}

fn non_empty_str(val: Option<&serde_json::Value>) -> Option<String> {
    let s = val?.as_str()?.trim();
    if s.is_empty() || s == "<no value>" {
        None
    } else {
        Some(s.to_string())
    }
}

fn json_u32(val: Option<&serde_json::Value>) -> u32 {
    val.and_then(|v| v.as_u64())
        .and_then(|n| u32::try_from(n).ok())
        .unwrap_or(0)
}

fn json_i32(val: Option<&serde_json::Value>) -> i32 {
    val.and_then(|v| v.as_i64())
        .and_then(|n| i32::try_from(n).ok())
        .unwrap_or(0)
}

fn parse_health_value(val: &serde_json::Value) -> Option<HealthState> {
    let obj = val.as_object()?;
    let status = non_empty_str(obj.get("Status").or_else(|| obj.get("status")))
        .unwrap_or_else(|| "none".to_string());
    let failing_streak = json_u32(
        obj.get("FailingStreak")
            .or_else(|| obj.get("failing_streak")),
    );
    let log = obj
        .get("Log")
        .or_else(|| obj.get("log"))
        .and_then(|v| v.as_array())
        .map(|entries| {
            entries
                .iter()
                .filter_map(|entry| {
                    let e = entry.as_object()?;
                    Some(HealthLogEntry {
                        start: non_empty_str(e.get("Start").or_else(|| e.get("start"))),
                        end: non_empty_str(e.get("End").or_else(|| e.get("end"))),
                        exit_code: json_i32(e.get("ExitCode").or_else(|| e.get("exit_code"))),
                        output: e
                            .get("Output")
                            .or_else(|| e.get("output"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Some(HealthState {
        status,
        failing_streak,
        log,
    })
}

/// Parses either a compact probe JSON object or a raw `docker inspect` container JSON object.
fn parse_container_value(val: &serde_json::Value) -> Result<ContainerObservation, String> {
    let obj = val
        .as_object()
        .ok_or_else(|| "container record is not a JSON object".to_string())?;
    let name = non_empty_str(obj.get("name").or_else(|| obj.get("Name")))
        .map(|s| clean_name(&s))
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "container JSON missing name".to_string())?;

    let state_obj = obj.get("State").and_then(|v| v.as_object());
    let status = non_empty_str(
        obj.get("status")
            .or_else(|| state_obj.and_then(|s| s.get("Status"))),
    )
    .unwrap_or_else(|| "running".to_string());

    let restart_count = json_u32(obj.get("restart_count").or_else(|| obj.get("RestartCount")));
    let started_at = non_empty_str(
        obj.get("started_at")
            .or_else(|| state_obj.and_then(|s| s.get("StartedAt"))),
    );
    let autoheal_label = non_empty_str(obj.get("autoheal_label")).or_else(|| {
        non_empty_str(
            obj.get("Config")
                .and_then(|c| c.get("Labels"))
                .and_then(|l| l.get("autoheal")),
        )
    });
    let health_val = obj
        .get("health")
        .or_else(|| state_obj.and_then(|s| s.get("Health")));
    let health = health_val.and_then(parse_health_value);

    Ok(ContainerObservation {
        name,
        status,
        restart_count,
        started_at,
        autoheal_label,
        health,
    })
}

/// Extracts the restarted container name from an autoheal log line, if the line records a restart.
///
/// Supports `willfarrell/autoheal` lines such as:
/// - `10-12-2026 14:23:01 Container /glances (a1b2c3) found to be unhealthy - Restarting container now`
/// - `Restarting unhealthy container /glances`
pub fn extract_autoheal_restart_target(line: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    if !(lower.contains("restarting") || lower.contains("restarted")) {
        return None;
    }
    let marker = "container ";
    let mut offset = 0;
    while let Some(rel) = lower[offset..].find(marker) {
        let after = offset + rel + marker.len();
        let token = line[after..].split_whitespace().next()?;
        let trimmed = token
            .trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | ':' | '.' | '(' | ')'))
            .trim_start_matches('/');
        let lower_tok = trimmed.to_ascii_lowercase();
        if !trimmed.is_empty()
            && !matches!(
                lower_tok.as_str(),
                "now" | "with" | "for" | "is" | "was" | "to" | "found" | "unhealthy"
            )
        {
            return Some(trimmed.to_string());
        }
        offset = after;
    }
    None
}

/// Parses either a raw `docker inspect` JSON array or line-delimited [`PROBE`] output.
/// Malformed lines are recorded as notes rather than silently skipped or turned into false alarms.
pub fn parse_host_output(text: &str) -> ParsedHost {
    let mut parsed = ParsedHost::default();
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return parsed;
    }
    if trimmed.starts_with('[') && trimmed.ends_with(']') {
        match serde_json::from_str::<Vec<serde_json::Value>>(trimmed) {
            Ok(items) => {
                for (idx, item) in items.iter().enumerate() {
                    match parse_container_value(item) {
                        Ok(obs) => parsed.containers.push(obs),
                        Err(why) => parsed
                            .notes
                            .push(format!("inspect entry {}: {why}", idx + 1)),
                    }
                }
                return parsed;
            }
            Err(e) => {
                parsed
                    .notes
                    .push(format!("failed to parse docker inspect JSON array: {e}"));
                return parsed;
            }
        }
    }

    for (index, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line == "##none" {
            continue;
        }
        if line == "##no-docker" {
            parsed.no_docker = true;
            continue;
        }
        if let Some(ah_line) = line.strip_prefix("##autoheal|") {
            if let Some(target) = extract_autoheal_restart_target(ah_line) {
                *parsed.autoheal_restarts.entry(target).or_insert(0) += 1;
            }
            continue;
        }
        if line.starts_with("##") {
            continue;
        }
        if line.starts_with('{') {
            match serde_json::from_str::<serde_json::Value>(line)
                .map_err(|e| format!("invalid JSON: {e}"))
                .and_then(|v| parse_container_value(&v))
            {
                Ok(obs) => parsed.containers.push(obs),
                Err(why) => parsed
                    .notes
                    .push(format!("line {} of probe output: {why}", index + 1)),
            }
            continue;
        }
        parsed.notes.push(format!(
            "line {} of probe output is not a recognized container record",
            index + 1
        ));
    }
    parsed
}

fn sanitize_output(raw: &str) -> String {
    let collapsed: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut chars = collapsed.chars();
    let head: String = chars.by_ref().take(MAX_OUTPUT_CHARS).collect();
    if chars.next().is_some() {
        format!("{head}...")
    } else {
        head
    }
}

/// Returns the most recent failing healthcheck `(exit_code, sanitized_output)` from `.State.Health.Log`.
pub fn last_failing_healthcheck(health: &HealthState) -> Option<(i32, String)> {
    let entry = health
        .log
        .iter()
        .rev()
        .find(|e| e.exit_code != 0)
        .or_else(|| health.log.last())?;
    Some((entry.exit_code, sanitize_output(&entry.output)))
}

fn is_stopped_status(status: &str) -> bool {
    matches!(
        status.to_ascii_lowercase().as_str(),
        "exited" | "dead" | "created" | "removing" | "paused"
    )
}

fn build_violation(finding: &Finding) -> Violation {
    let health_label = finding.health_status.as_deref().unwrap_or("none");
    let hc_part = match (&finding.healthcheck_exit_code, &finding.healthcheck_output) {
        (Some(code), Some(out)) if !out.is_empty() => {
            format!("healthcheck(exit={code})=\"{out}\"")
        }
        (Some(code), _) => format!("healthcheck(exit={code})=\"(no output)\""),
        (None, Some(out)) if !out.is_empty() => format!("healthcheck=\"{out}\""),
        (None, _) => "healthcheck=\"(no healthcheck log output)\"".to_string(),
    };
    let autoheal_part = if finding.autoheal_restarts > 0 {
        format!(" autoheal_restarts={}", finding.autoheal_restarts)
    } else {
        String::new()
    };
    let snippet = match (&finding.healthcheck_exit_code, &finding.healthcheck_output) {
        (Some(code), Some(out)) if !out.is_empty() => format!("healthcheck(exit={code}): {out}"),
        _ => format!(
            "status={health_label} failing_streak={}{autoheal_part}",
            finding.failing_streak
        ),
    };
    Violation {
        rule_id: RULE_ID.to_string(),
        rule_name: EXPLAIN.name.to_string(),
        severity: Severity::Warning,
        file_path: format!("docker://{}/{}", finding.host, finding.name),
        line_number: 1,
        snippet: snippet.chars().take(160).collect(),
        message: format!(
            "{}/{}: status={health_label} failing_streak={}{autoheal_part} {hc_part} — {}",
            finding.host,
            finding.name,
            finding.failing_streak,
            finding.reasons.join("; ")
        ),
        suggestion: Some(format!(
            "Inspect health logs with `docker inspect --format '{{{{json .State.Health}}}}' {}` on {} and fix the healthcheck or pin the image tag.",
            finding.name, finding.host
        )),
    }
}

/// Evaluates one container against the unhealthy / autoheal-loop criteria.
/// Returns `None` for healthy containers and containers without a healthcheck loop.
pub fn judge_container(
    host: &str,
    c: &ContainerObservation,
    autoheal_restarts: usize,
) -> Option<(Finding, Violation)> {
    let autoheal_loop = autoheal_restarts >= AUTOHEAL_RESTART_THRESHOLD;
    if is_stopped_status(&c.status) && !autoheal_loop {
        return None;
    }

    let mut reasons = Vec::new();
    let health_status = c.health.as_ref().map(|h| h.status.clone());
    let failing_streak = c.health.as_ref().map_or(0, |h| h.failing_streak);

    let is_unhealthy = c
        .health
        .as_ref()
        .is_some_and(|h| h.status.eq_ignore_ascii_case("unhealthy"));
    if is_unhealthy {
        reasons.push(format!(
            "healthcheck status is unhealthy (failing_streak={failing_streak})"
        ));
    }

    if autoheal_loop {
        reasons.push(format!(
            "restarted {autoheal_restarts} time(s) by autoheal in the last 24h"
        ));
    }

    let restarting_with_failure = c.status.eq_ignore_ascii_case("restarting")
        && c.health
            .as_ref()
            .is_some_and(|h| h.failing_streak > 0 || h.log.iter().any(|e| e.exit_code != 0));
    if restarting_with_failure && !is_unhealthy {
        reasons.push(format!(
            "container is restarting with failing healthcheck (restart_count={})",
            c.restart_count
        ));
    }

    if reasons.is_empty() {
        return None;
    }

    let (healthcheck_exit_code, healthcheck_output) = c
        .health
        .as_ref()
        .and_then(last_failing_healthcheck)
        .map(|(code, out)| (Some(code), Some(out)))
        .unwrap_or((None, None));

    let finding = Finding {
        host: host.to_string(),
        name: c.name.clone(),
        status: c.status.clone(),
        health_status,
        failing_streak,
        restart_count: c.restart_count,
        autoheal_restarts,
        healthcheck_exit_code,
        healthcheck_output,
        reasons,
    };
    let violation = build_violation(&finding);
    Some((finding, violation))
}

/// Parses one host's output and reports every unhealthy or autoheal-looping container.
pub fn judge_host(host: &str, text: &str) -> HostVerdict {
    let parsed = parse_host_output(text);
    let mut verdict = HostVerdict {
        checked: parsed.containers.len(),
        notes: parsed.notes,
        ..HostVerdict::default()
    };

    if parsed.no_docker {
        verdict.notes.push(format!("{host}: no docker daemon"));
        return verdict;
    }

    let mut seen_names = BTreeSet::new();
    for c in &parsed.containers {
        seen_names.insert(c.name.clone());
        let ah_count = parsed.autoheal_restarts.get(&c.name).copied().unwrap_or(0);
        if let Some((finding, violation)) = judge_container(host, c, ah_count) {
            verdict.findings.push(finding);
            verdict.violations.push(violation);
        }
    }

    // Catch containers actively being restarted by autoheal even if momentarily absent from `docker ps -q`.
    for (name, &count) in &parsed.autoheal_restarts {
        if count >= AUTOHEAL_RESTART_THRESHOLD && !seen_names.contains(name) {
            let finding = Finding {
                host: host.to_string(),
                name: name.clone(),
                status: "unknown".to_string(),
                health_status: None,
                failing_streak: 0,
                restart_count: 0,
                autoheal_restarts: count,
                healthcheck_exit_code: None,
                healthcheck_output: None,
                reasons: vec![format!(
                    "restarted {count} time(s) by autoheal in the last 24h (container not running during inspect)"
                )],
            };
            let violation = build_violation(&finding);
            verdict.findings.push(finding);
            verdict.violations.push(violation);
        }
    }

    verdict.notes.push(format!(
        "{host}: {} unhealthy/looping container(s) over {} checked",
        verdict.findings.len(),
        verdict.checked
    ));
    verdict
}

/// Probes every host in parallel (read-only) and merges findings in host declaration order.
pub fn audit_fleet<S: AsRef<str>>(hosts: &[S]) -> FleetReport {
    let mut findings = Vec::new();
    let s = super::run_fleet_audit(
        RULE_ID,
        "issue(s)",
        hosts,
        PROBE,
        PROBE_TIMEOUT_SECS,
        |host, text| {
            let v = judge_host(host, text);
            findings.extend(v.findings);
            (v.checked, v.violations, v.notes)
        },
    );
    FleetReport {
        checked: s.checked,
        hosts_read: s.hosts_read,
        findings,
        violations: s.violations,
        notes: s.notes,
        unobserved: s.unobserved,
    }
}

/// Pipeline entry point for `--only HOST-CONTAINER-HEALTHCHECK-LOOP` and `--scope homelab`.
/// Stays completely offline on trees that declare no hosts unless `only` is true.
pub fn audit_for_pipeline(root: &Path, only: bool) -> Result<Option<FleetReport>, String> {
    let discovery = super::backup_src_coverage::discover(root, &[], None, None, None, only)?;
    let hosts: Vec<String> = if !discovery.hosts.is_empty() {
        discovery.hosts
    } else if only {
        super::log_drift::DOCKER_HOSTS
            .iter()
            .map(|h| (*h).to_string())
            .collect()
    } else {
        return Ok(None);
    };
    Ok(Some(audit_fleet(&hosts)))
}

fn print_report(report: &FleetReport, as_json: bool) -> i32 {
    if as_json {
        match serde_json::to_string_pretty(report) {
            Ok(rendered) => println!("{rendered}"),
            Err(e) => return super::unreadable(RULE_ID, format!("json render failed: {e}")),
        }
    } else {
        for v in &report.violations {
            println!("WARN {RULE_ID} {}", v.message);
        }
        for note in &report.notes {
            println!("{note}");
        }
    }
    super::fleet_exit(RULE_ID, report.hosts_read, !report.violations.is_empty())
}

pub fn run_cli(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{USAGE}");
        return 0;
    }
    let as_json = args.iter().any(|a| a == "--json");
    let raw_hosts = super::opts(args, "--host");
    for h in &raw_hosts {
        if h.starts_with('-') || !crate::verify_release::safe(h, "") {
            return super::unreadable(RULE_ID, format!("unsafe --host value '{h}'"));
        }
    }

    if let Some(input_path) = super::opt(args, "--input") {
        let host = raw_hosts
            .first()
            .cloned()
            .unwrap_or_else(|| "fixture".to_string());
        let content = match std::fs::read_to_string(&input_path) {
            Ok(c) => c,
            Err(e) => {
                return super::unreadable(RULE_ID, format!("cannot read '{input_path}': {e}"));
            }
        };
        let verdict = judge_host(&host, &content);
        let report = FleetReport {
            checked: verdict.checked,
            hosts_read: 1,
            findings: verdict.findings,
            violations: verdict.violations,
            notes: verdict.notes,
            unobserved: Vec::new(),
        };
        return print_report(&report, as_json);
    }

    let explicit_all = raw_hosts.is_empty() || raw_hosts.iter().any(|h| h == "all");
    let hosts: Vec<String> = if explicit_all {
        let root_str = super::opt(args, "--path").unwrap_or_else(|| ".".to_string());
        match super::backup_src_coverage::discover(
            Path::new(&root_str),
            &[],
            None,
            None,
            None,
            true,
        ) {
            Ok(d) if !d.hosts.is_empty() => d.hosts,
            Ok(_) => super::log_drift::DOCKER_HOSTS
                .iter()
                .map(|h| (*h).to_string())
                .collect(),
            Err(why) => return super::unreadable(RULE_ID, why),
        }
    } else {
        raw_hosts
    };

    let report = audit_fleet(&hosts);
    print_report(&report, as_json)
}

/// Offline fixture tests and mutation proofs for `stenio --self-test`.
pub fn self_test_cases() -> Vec<(String, bool)> {
    let glances_404 = r#"{"name":"/glances","status":"running","restart_count":0,"started_at":"2026-12-10T10:00:00Z","autoheal_label":"true","health":{"Status":"unhealthy","FailingStreak":4,"Log":[{"Start":"2026-12-10T10:02:00Z","End":"2026-12-10T10:02:01Z","ExitCode":22,"Output":"curl: (22) The requested URL returned error: 404 Not Found\n"}]}}"#;
    let glances_healthy = r#"{"name":"/glances","status":"running","restart_count":0,"started_at":"2026-12-10T10:00:00Z","autoheal_label":"true","health":{"Status":"healthy","FailingStreak":0,"Log":[{"Start":"2026-12-10T10:02:00Z","End":"2026-12-10T10:02:01Z","ExitCode":0,"Output":"OK\n"}]}}"#;
    let autoheal_loop = format!(
        "{}\n##autoheal|10-12-2026 14:20:01 Container /glances (a1b2c3) found to be unhealthy - Restarting container now\n##autoheal|10-12-2026 14:25:01 Container /glances (a1b2c3) found to be unhealthy - Restarting container now\n",
        r#"{"name":"/glances","status":"running","restart_count":0,"started_at":"2026-12-10T14:25:02Z","autoheal_label":"true","health":{"Status":"starting","FailingStreak":1,"Log":[{"Start":"2026-12-10T14:25:30Z","End":"2026-12-10T14:25:31Z","ExitCode":22,"Output":"HTTP/1.1 404 Not Found"}]}}"#
    );
    let raw_inspect_404 = r#"[{"Name":"/glances","RestartCount":0,"State":{"Status":"running","StartedAt":"2026-12-10T10:00:00Z","Health":{"Status":"unhealthy","FailingStreak":3,"Log":[{"ExitCode":22,"Output":"HTTP/1.1 404 Not Found"}]}},"Config":{"Labels":{"autoheal":"true"}}}]"#;

    let bad = judge_host("psicopompo", glances_404);
    let good = judge_host("psicopompo", glances_healthy);
    let loop_verdict = judge_host("kavure", &autoheal_loop);
    let raw_verdict = judge_host("psicopompo", raw_inspect_404);

    vec![
        super::case(
            "container-health: unhealthy 404 container reports host, name and healthcheck output",
            bad.violations.len() == 1
                && bad.violations[0].severity == Severity::Warning
                && bad.violations[0].message.contains("psicopompo/glances")
                && bad.violations[0].message.contains("404 Not Found")
                && bad.findings[0].host == "psicopompo"
                && bad.findings[0].name == "glances",
        ),
        super::case(
            "container-health: mutation to healthy container produces zero findings",
            good.violations.is_empty() && good.checked == 1,
        ),
        super::case(
            "container-health: repeated autoheal restarts fire even while container is starting",
            loop_verdict.violations.len() == 1
                && loop_verdict.findings[0].autoheal_restarts == 2
                && loop_verdict.violations[0]
                    .message
                    .contains("kavure/glances")
                && loop_verdict.violations[0].message.contains("404 Not Found"),
        ),
        super::case(
            "container-health: raw docker inspect JSON array fixture is parsed and judged",
            raw_verdict.violations.len() == 1
                && raw_verdict.violations[0]
                    .message
                    .contains("psicopompo/glances")
                && raw_verdict.violations[0].message.contains("404 Not Found"),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unhealthy_404_fixture_reports_host_name_and_output() {
        let fixture = r#"{"name":"/glances","status":"running","restart_count":0,"started_at":"2026-12-10T10:00:00Z","autoheal_label":"true","health":{"Status":"unhealthy","FailingStreak":3,"Log":[{"Start":"2026-12-10T10:01:00Z","End":"2026-12-10T10:01:01Z","ExitCode":22,"Output":"curl: (22) The requested URL returned error: 404\n"}]}}"#;
        let v = judge_host("psicopompo", fixture);
        assert_eq!(v.checked, 1);
        assert_eq!(v.findings.len(), 1);
        assert_eq!(v.violations.len(), 1);
        assert_eq!(v.violations[0].rule_id, RULE_ID);
        assert_eq!(v.violations[0].severity, Severity::Warning);
        assert_eq!(v.findings[0].host, "psicopompo");
        assert_eq!(v.findings[0].name, "glances");
        assert_eq!(v.findings[0].healthcheck_exit_code, Some(22));
        assert!(
            v.findings[0]
                .healthcheck_output
                .as_deref()
                .is_some_and(|o| o.contains("404"))
        );
        assert!(v.violations[0].message.contains("psicopompo/glances"));
        assert!(v.violations[0].message.contains("404"));
    }

    #[test]
    fn healthy_and_no_healthcheck_containers_are_silent() {
        let fixture = concat!(
            r#"{"name":"/glances","status":"running","restart_count":0,"started_at":"2026-12-10T10:00:00Z","autoheal_label":"true","health":{"Status":"healthy","FailingStreak":0,"Log":[{"ExitCode":1,"Output":"old failure"},{"ExitCode":0,"Output":"OK"}]}}"#,
            "\n",
            r#"{"name":"/caddy","status":"running","restart_count":0,"started_at":"2026-12-10T10:00:00Z","autoheal_label":"","health":null}"#,
            "\n"
        );
        let v = judge_host("kavure", fixture);
        assert_eq!(v.checked, 2);
        assert!(v.findings.is_empty());
        assert!(v.violations.is_empty());
    }

    #[test]
    fn autoheal_restart_extractor_matches_restart_lines_and_ignores_noise() {
        assert_eq!(
            extract_autoheal_restart_target(
                "10-12-2026 14:23:01 Container /glances (a1b2c3d4e5f6) found to be unhealthy - Restarting container now with 10s timeout"
            ),
            Some("glances".to_string())
        );
        assert_eq!(
            extract_autoheal_restart_target("Restarting unhealthy container /glances"),
            Some("glances".to_string())
        );
        assert_eq!(
            extract_autoheal_restart_target("Monitoring containers for unhealthy status"),
            None
        );
        assert_eq!(
            extract_autoheal_restart_target("Container /glances (a1b2c3) is now healthy"),
            None
        );
        assert_eq!(
            extract_autoheal_restart_target("Restarting container now"),
            None
        );
    }

    #[test]
    fn single_autoheal_restart_on_healthy_container_is_below_threshold() {
        let fixture = concat!(
            r#"{"name":"/glances","status":"running","restart_count":0,"started_at":"2026-12-10T10:00:00Z","autoheal_label":"true","health":{"Status":"healthy","FailingStreak":0,"Log":[{"ExitCode":0,"Output":"OK"}]}}"#,
            "\n",
            "##autoheal|10-12-2026 10:00:01 Container /glances (abc123) found to be unhealthy - Restarting container now\n"
        );
        let v = judge_host("kavure", fixture);
        assert!(v.findings.is_empty());
    }

    #[test]
    fn repeated_autoheal_restarts_combine_into_one_finding_with_unhealthy_status() {
        let fixture = concat!(
            r#"{"name":"/glances","status":"running","restart_count":0,"started_at":"2026-12-10T10:00:00Z","autoheal_label":"true","health":{"Status":"unhealthy","FailingStreak":5,"Log":[{"ExitCode":22,"Output":"HTTP/1.1 404 Not Found"}]}}"#,
            "\n",
            "##autoheal|10-12-2026 10:00:01 Container /glances (abc123) found to be unhealthy - Restarting container now\n",
            "##autoheal|10-12-2026 10:05:01 Container /glances (abc123) found to be unhealthy - Restarting container now\n",
            "##autoheal|10-12-2026 10:10:01 Container /glances (abc123) found to be unhealthy - Restarting container now\n"
        );
        let v = judge_host("psicopompo", fixture);
        assert_eq!(v.findings.len(), 1);
        assert_eq!(v.findings[0].autoheal_restarts, 3);
        assert_eq!(v.findings[0].reasons.len(), 2);
        assert!(v.violations[0].message.contains("autoheal_restarts=3"));
        assert!(v.violations[0].message.contains("404 Not Found"));
    }

    #[test]
    fn multiline_html_404_output_is_sanitized_and_truncated_safely() {
        let huge_html = format!(
            "<html>\n<head><title>404 Not Found</title></head>\n<body>{}</body>\n</html>",
            "é".repeat(300)
        );
        let health = HealthState {
            status: "unhealthy".to_string(),
            failing_streak: 2,
            log: vec![HealthLogEntry {
                start: None,
                end: None,
                exit_code: 1,
                output: huge_html,
            }],
        };
        let Some((code, out)) = last_failing_healthcheck(&health) else {
            panic!("expected failing healthcheck entry");
        };
        assert_eq!(code, 1);
        assert!(!out.contains('\n'));
        assert!(out.contains("404 Not Found"));
        assert!(out.ends_with("..."));
        assert!(out.chars().count() <= MAX_OUTPUT_CHARS + 3);
    }

    #[test]
    fn stopped_container_with_stale_unhealthy_status_is_not_reported_as_looping() {
        let fixture = r#"{"name":"/old-job","status":"exited","restart_count":0,"started_at":"2026-12-01T00:00:00Z","autoheal_label":"","health":{"Status":"unhealthy","FailingStreak":3,"Log":[{"ExitCode":1,"Output":"404"}]}}"#;
        let v = judge_host("kuaray", fixture);
        assert!(v.findings.is_empty());
    }

    #[test]
    fn non_json_probe_line_is_a_note_not_a_false_violation() {
        let v = judge_host(
            "host-1",
            "stack|/srv/data/stack|/srv/data/stack/compose.yml|meta\n",
        );
        assert!(v.findings.is_empty());
        assert!(
            v.notes
                .iter()
                .any(|n| n.contains("not a recognized container record"))
        );
    }
}
