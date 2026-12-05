//! `LOG-ROTATION-DRIFT` (GB-550): every container's effective Docker log configuration against
//! the policy of `mnemocine/guides/docker-log-rotation.md`.
//!
//! The declaration is one line of the guide — `json-file` + `max-size 10m` + `max-file 3`, never
//! the `local` driver (it writes a binary format that Promtail cannot tail) — and the observation
//! is `docker inspect` over ssh, because a container's `HostConfig.LogConfig` is fixed when it is
//! created: a `daemon.json` edited afterwards never reaches it. That is why the compose files
//! cannot answer this question and the live host must.
//!
//! Two rules of honesty:
//! - a host that cannot be read is `not observed`, never compliant and never a violation;
//! - a footprint that cannot be measured (no passwordless `sudo` to stat `/var/lib/docker`) is
//!   `not observed` for that container while its configuration is still judged.
//!
//! The probe is one fixed read-only command. The suggestion is a command the operator runs; the
//! engine never changes a host. `--fix` has no writer for this rule by design.

use std::collections::BTreeMap;

use crate::engine::Violation;
use crate::explain::RuleExplanation;
use crate::rule::Severity;

pub const RULE_ID: &str = "LOG-ROTATION-DRIFT";

pub const EXPLAIN: RuleExplanation = RuleExplanation {
    id: RULE_ID,
    name: "Container Log Rotation Differs From Policy",
    severity: "ERROR",
    tag: "homelab",
    summary: "Reads `docker inspect` on every Docker host and compares each container's `HostConfig.LogConfig` with the policy of `mnemocine/guides/docker-log-rotation.md`: driver `json-file`, `max-size 10m`, `max-file 3`, and a log footprint at or below 34 MiB (3 x 10 MiB plus slack). A host that cannot be read is reported as `not observed`, never as compliant.",
    rationale: "GB-550: 42 containers on kavure/psicopompo were checked by hand on 2026-12-04 and nothing re-checked them afterwards. `docker inspect` shows `{}` when a container was created before `daemon.json` gained its log options, and Docker never retrofits a running container, so the compose files and the daemon default both look right while the container writes an unbounded file. The `local` driver fixes disk use and silently breaks Promtail's `*-json.log` tail.",
    bad_example: "HostConfig.LogConfig.Type=json-file Config={}   # no max-size: the file grows without bound",
    good_example: "HostConfig.LogConfig.Type=json-file Config={max-file:3 max-size:10m}",
    remediation: "Recreate the container from its compose service (`docker compose up -d --force-recreate`) or force the Swarm service; for a footprint already above 34 MiB, truncate the file in place. Never switch to the `local` driver.",
};

/// The policy values, verbatim from the guide.
pub const POLICY_DRIVER: &str = "json-file";
pub const POLICY_MAX_SIZE: &str = "10m";
pub const POLICY_MAX_FILE: &str = "3";
/// 3 x 10 MiB plus room for the rotation boundary — the guide's audit threshold.
pub const FOOTPRINT_LIMIT_BYTES: u64 = 34 * 1024 * 1024;

/// Docker hosts of the fleet, in reporting order. `kururu` runs no Docker daemon.
pub const DOCKER_HOSTS: [&str; 5] = ["psicopompo", "kavure", "kuaray", "ybytu", "ybyra"];

/// A stalled edge VM (ybyra/ybytu on zram) takes tens of seconds to answer `docker ps`.
pub const PROBE_TIMEOUT_SECS: u64 = 30;

/// The one read-only command the rule sends. It prints one line per container:
/// `name|driver|opts-json|log-path|bytes|compose-files|compose-service|swarm-service`.
/// `bytes` is empty when `sudo -n` cannot stat the log directory, which is reported as
/// `not observed` instead of being assumed zero.
pub const PROBE: &str = r#"ids=$(docker ps -aq); if [ -z "$ids" ]; then echo '##none'; exit 0; fi
printf '%s\n' "$ids" | xargs -r docker inspect -f '{{.Name}}|{{.HostConfig.LogConfig.Type}}|{{json .HostConfig.LogConfig.Config}}|{{.LogPath}}|{{index .Config.Labels "com.docker.compose.project.config_files"}}|{{index .Config.Labels "com.docker.compose.service"}}|{{index .Config.Labels "com.docker.swarm.service.name"}}' | while IFS='|' read -r n t c p f s w; do
  b=""
  if [ -n "$p" ] && [ "$p" != "<no value>" ]; then
    b=$(sudo -n sh -c 'a=0; for x in "$1" "$1".*; do [ -f "$x" ] && a=$((a + $(stat -c %s "$x"))); done; printf %s "$a"' _ "$p" 2>/dev/null)
  fi
  printf '%s|%s|%s|%s|%s|%s|%s|%s\n' "${n#/}" "$t" "$c" "$p" "$b" "$f" "$s" "$w"
done"#;

/// One container as the probe observed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Container {
    pub name: String,
    pub driver: String,
    /// `false` when the options JSON could not be read: the configuration is then not judged.
    pub opts_known: bool,
    pub opts: BTreeMap<String, String>,
    pub log_path: Option<String>,
    /// `None` means "not observed", never zero.
    pub bytes: Option<u64>,
    pub compose_files: Option<String>,
    pub compose_service: Option<String>,
    pub swarm_service: Option<String>,
}

/// One host's verdict.
#[derive(Debug, Default)]
pub struct HostVerdict {
    pub checked: usize,
    pub violations: Vec<Violation>,
    pub notes: Vec<String>,
}

/// Outcome of the whole fleet.
#[derive(Debug, Default)]
pub struct FleetReport {
    pub checked: usize,
    pub hosts_read: usize,
    pub violations: Vec<Violation>,
    pub notes: Vec<String>,
    pub unobserved: Vec<String>,
}

fn opt_field(raw: &str) -> Option<String> {
    let text = raw.trim();
    if text.is_empty() || text == "<no value>" {
        None
    } else {
        Some(text.to_string())
    }
}

fn parse_opts(raw: &str) -> Result<BTreeMap<String, String>, String> {
    let text = raw.trim();
    if text.is_empty() {
        return Err("empty options JSON".to_string());
    }
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("invalid options JSON: {e}"))?;
    let object = value.as_object().ok_or("options JSON is not an object")?;
    let mut out = BTreeMap::new();
    for (key, value) in object {
        let rendered = value
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| value.to_string());
        out.insert(key.clone(), rendered);
    }
    Ok(out)
}

/// Parses the probe output. A malformed line is a note, never a silent skip.
pub fn parse_host_output(text: &str) -> (Vec<Container>, Vec<String>) {
    let mut containers = Vec::new();
    let mut notes = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() || line.starts_with("##") {
            continue;
        }
        let fields: Vec<&str> = line.split('|').collect();
        if fields.len() < 5 {
            notes.push(format!(
                "line {} of the probe output has {} field(s), expected at least 5",
                index + 1,
                fields.len()
            ));
            continue;
        }
        let name = fields[0].trim();
        if name.is_empty() {
            notes.push(format!(
                "line {} of the probe output has no name",
                index + 1
            ));
            continue;
        }
        let driver = fields[1].trim().to_ascii_lowercase();
        let (opts, opts_known) = match parse_opts(fields[2]) {
            Ok(opts) => (opts, true),
            Err(why) => {
                notes.push(format!(
                    "{name}: log options {why} — its driver is judged, its options are not"
                ));
                (BTreeMap::new(), false)
            }
        };
        let log_path = opt_field(fields[3]);
        let bytes = fields[4].trim().parse::<u64>().ok();
        let label = |i: usize| fields.get(i).and_then(|v| opt_field(v));
        containers.push(Container {
            name: name.to_string(),
            driver,
            opts_known,
            opts,
            log_path,
            bytes,
            compose_files: label(5),
            compose_service: label(6),
            swarm_service: label(7),
        });
    }
    (containers, notes)
}

/// The exact mismatches of a container, in a fixed order. Empty means it follows the policy.
pub fn drift_of(c: &Container) -> Vec<String> {
    let mut problems = Vec::new();
    if c.driver != POLICY_DRIVER {
        problems.push(format!(
            "driver {} (policy {POLICY_DRIVER}; the local driver breaks Promtail)",
            c.driver
        ));
    }
    if c.opts_known {
        match c.opts.get("max-size") {
            None => problems.push(format!("max-size absent (policy {POLICY_MAX_SIZE})")),
            Some(value) if !value.eq_ignore_ascii_case(POLICY_MAX_SIZE) => {
                problems.push(format!("max-size {value} (policy {POLICY_MAX_SIZE})"))
            }
            Some(_) => {}
        }
        match c.opts.get("max-file") {
            None => problems.push(format!("max-file absent (policy {POLICY_MAX_FILE})")),
            Some(value) if value != POLICY_MAX_FILE => {
                problems.push(format!("max-file {value} (policy {POLICY_MAX_FILE})"))
            }
            Some(_) => {}
        }
    }
    if let Some(bytes) = c.bytes
        && bytes > FOOTPRINT_LIMIT_BYTES
    {
        problems.push(format!(
            "footprint {:.1} MiB above the 34 MiB limit (max-file {POLICY_MAX_FILE} x max-size {POLICY_MAX_SIZE})",
            bytes as f64 / (1024.0 * 1024.0)
        ));
    }
    problems
}

fn is_local(host: &str) -> bool {
    let this = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    host == "local" || host.eq_ignore_ascii_case(this.trim())
}

/// The suggestion is a command to run on the host, or a command that reads the evidence when the
/// container carries no compose/swarm label to recreate it from. The engine never applies it.
pub fn fix_command(host: &str, c: &Container) -> String {
    let prefix = if is_local(host) {
        String::new()
    } else {
        format!("ssh {host} ")
    };
    let truncate = c
        .log_path
        .as_ref()
        .filter(|_| c.bytes.is_some_and(|b| b > FOOTPRINT_LIMIT_BYTES))
        .map(|path| format!("; then: {prefix}'sudo truncate -s 0 {path}'"))
        .unwrap_or_default();
    if let Some(service) = &c.swarm_service {
        return format!(
            "{prefix}'docker service update --force --log-driver {POLICY_DRIVER} --log-opt max-size={POLICY_MAX_SIZE} --log-opt max-file={POLICY_MAX_FILE} {service}'{truncate}"
        );
    }
    if let (Some(files), Some(service)) = (&c.compose_files, &c.compose_service) {
        return format!(
            "{prefix}'docker compose -f {files} up -d --force-recreate {service}'{truncate}"
        );
    }
    match &c.log_path {
        Some(path) if c.bytes.is_some_and(|b| b > FOOTPRINT_LIMIT_BYTES) => {
            format!("{prefix}'sudo truncate -s 0 {path}'")
        }
        _ => format!(
            "manual: {prefix}'docker inspect {} --format \"{{{{json .HostConfig}}}}\"' (no compose or swarm label: recreate it with {POLICY_DRIVER} max-size={POLICY_MAX_SIZE} max-file={POLICY_MAX_FILE})",
            c.name
        ),
    }
}

/// Judges one container against the policy. Returns `None` when it complies or when its
/// configuration was not observed.
pub fn judge_container(host: &str, c: &Container, severity: Severity) -> Option<Violation> {
    let problems = drift_of(c);
    if problems.is_empty() {
        return None;
    }
    // The line carries what was observed, not only the delta: the reader must be able to see the
    // container's driver, options and footprint without a second command.
    let observed_opt = |key: &str| {
        if c.opts_known {
            c.opts
                .get(key)
                .map(String::as_str)
                .unwrap_or("absent")
                .to_string()
        } else {
            "not observed".to_string()
        }
    };
    let footprint = match c.bytes {
        Some(bytes) => format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0)),
        None => "not observed".to_string(),
    };
    Some(Violation {
        rule_id: RULE_ID.to_string(),
        rule_name: "Container Log Rotation Differs From Policy".to_string(),
        severity,
        file_path: format!("docker://{host}/{}", c.name),
        line_number: 1,
        snippet: format!(
            "driver={} max-size={} max-file={}",
            c.driver,
            observed_opt("max-size"),
            observed_opt("max-file")
        ),
        message: format!(
            "{host}/{}: driver={} max-size={} max-file={} footprint={footprint} — {}",
            c.name,
            c.driver,
            observed_opt("max-size"),
            observed_opt("max-file"),
            problems.join("; ")
        ),
        suggestion: Some(fix_command(host, c)),
    })
}

/// Parses one host's output and judges every container. The footprint of a container whose log
/// file could not be stat'ed is a note, not a violation.
pub fn judge_host(host: &str, text: &str, severity: Severity) -> HostVerdict {
    let (containers, mut notes) = parse_host_output(text);
    let mut verdict = HostVerdict {
        checked: containers.len(),
        ..HostVerdict::default()
    };
    for c in &containers {
        if let Some(v) = judge_container(host, c, severity) {
            verdict.violations.push(v);
        }
        if c.bytes.is_none() && c.log_path.is_some() {
            notes.push(format!(
                "{host}/{}: footprint not observed (log files need passwordless sudo)",
                c.name
            ));
        }
    }
    let drifts = verdict.violations.len();
    notes.sort();
    notes.dedup();
    verdict.notes = notes;
    verdict.notes.push(format!(
        "{host}: {drifts} drift(s) over {} container(s)",
        verdict.checked
    ));
    verdict
}

/// Probes the whole fleet, each host in its own thread so one stalled edge VM does not hide the
/// others. Order of the report follows [`DOCKER_HOSTS`], never the thread that finished first.
pub fn audit_fleet(hosts: &[&str], severity: Severity) -> FleetReport {
    let results: Vec<(String, Option<Result<String, String>>)> = std::thread::scope(|scope| {
        let handles: Vec<_> = hosts
            .iter()
            .map(|host| {
                let name = (*host).to_string();
                let worker = name.clone();
                let handle =
                    scope.spawn(move || super::host_run_secs(&worker, PROBE, PROBE_TIMEOUT_SECS));
                (name, handle)
            })
            .collect();
        handles
            .into_iter()
            .map(|(name, handle)| match handle.join() {
                Ok(out) => (name, Some(out)),
                // A panicked worker is a host nobody read: never a silent gap.
                Err(_) => (name, None),
            })
            .collect()
    });
    let mut report = FleetReport::default();
    for (host, out) in results {
        match out {
            Some(Ok(text)) => {
                report.hosts_read += 1;
                let verdict = judge_host(&host, &text, severity);
                report.checked += verdict.checked;
                report.violations.extend(verdict.violations);
                report.notes.extend(verdict.notes);
            }
            Some(Err(why)) => {
                report.notes.push(format!("{host}: not observed ({why})"));
                report.unobserved.push(host);
            }
            None => {
                report
                    .notes
                    .push(format!("{host}: not observed (probe panicked)"));
                report.unobserved.push(host);
            }
        }
    }
    report.notes.push(format!(
        "LOG-ROTATION-DRIFT: {} container(s) checked on {}/{} host(s), {} drift(s), {} host(s) not observed",
        report.checked,
        report.hosts_read,
        hosts.len(),
        report.violations.len(),
        report.unobserved.len()
    ));
    report
}

pub fn run_cli(args: &[String]) -> i32 {
    // No `--host` means the whole Docker fleet; `--host all` says it explicitly.
    let requested = match super::opt(args, "--host") {
        Some(host) if !host.starts_with('-') && crate::verify_release::safe(&host, "") => host,
        Some(_) => return super::unreadable(RULE_ID, "unsafe --host value"),
        None => "all".to_string(),
    };
    let hosts: Vec<&str> = if requested == "all" {
        DOCKER_HOSTS.to_vec()
    } else {
        vec![requested.as_str()]
    };
    let report = audit_fleet(&hosts, Severity::Error);
    for v in &report.violations {
        println!("FAIL {RULE_ID} {}", v.message);
        if let Some(fix) = &v.suggestion {
            println!("  fix: {fix}");
        }
    }
    for note in &report.notes {
        println!("{note}");
    }
    if report.hosts_read == 0 {
        eprintln!("UNOBSERVED {RULE_ID}: no host could be read");
        return 2;
    }
    i32::from(!report.violations.is_empty())
}

/// Fixture rows for `--self-test`; no ssh leaves the process.
pub fn self_test_cases() -> Vec<(String, bool)> {
    let compliant = "n8n|json-file|{\"max-file\":\"3\",\"max-size\":\"10m\"}|/l/n8n-json.log|4096|/srv/n8n/compose.yml|n8n|";
    let no_opts = "pg|json-file|{}|/l/pg-json.log|4096|/srv/pg/compose.yml|db|";
    let local = "log|local|{}|/l/log|4096|/srv/log/compose.yml|log|";
    let big =
        "capture|json-file|{\"max-file\":\"3\",\"max-size\":\"10m\"}|/l/c-json.log|41943040|||";
    let unknown = "quiet|json-file|{\"max-file\":\"3\",\"max-size\":\"10m\"}|/l/q-json.log||||";
    let swarm = "core.1.abc|json-file|{}|/l/core-json.log|||core.1.abc|core";
    let judge = |text: &str| judge_host("h", text, Severity::Error);
    let seen = judge(compliant);
    let opts = judge(no_opts);
    let local_row = judge(local);
    let big_row = judge(big);
    let unknown_row = judge(unknown);
    let swarm_row = judge(swarm);
    vec![
        (
            "log-drift: policy-compliant container is silent".to_string(),
            seen.violations.is_empty() && seen.checked == 1,
        ),
        (
            "log-drift: empty options are reported as absent max-size and max-file".to_string(),
            opts.violations.len() == 1
                && opts.violations[0].message.contains("max-size absent")
                && opts.violations[0].message.contains("max-file absent"),
        ),
        (
            "log-drift: the local driver names Promtail".to_string(),
            local_row
                .violations
                .first()
                .is_some_and(|v| v.message.contains("breaks Promtail")),
        ),
        (
            "log-drift: a 40 MiB footprint is flagged".to_string(),
            big_row
                .violations
                .first()
                .is_some_and(|v| v.message.contains("above the 34 MiB limit")),
        ),
        (
            "log-drift: an unmeasurable footprint is not observed, not compliant".to_string(),
            unknown_row.violations.is_empty()
                && unknown_row
                    .notes
                    .iter()
                    .any(|n| n.contains("footprint not observed")),
        ),
        (
            "log-drift: a Swarm task is fixed through its service".to_string(),
            swarm_row
                .violations
                .first()
                .and_then(|v| v.suggestion.as_deref())
                .is_some_and(|s| s.contains("docker service update --force")),
        ),
        (
            "log-drift: a compose service is fixed with force-recreate".to_string(),
            opts.violations[0]
                .suggestion
                .as_deref()
                .is_some_and(|s| s.contains("--force-recreate db")),
        ),
        (
            "log-drift: a short line is a note, never a silent skip".to_string(),
            judge("broken|json-file")
                .notes
                .iter()
                .any(|n| n.contains("expected at least 5")),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host_report(text: &str) -> HostVerdict {
        judge_host("kavure", text, Severity::Error)
    }

    #[test]
    fn compliant_fleet_row_is_silent() {
        let text = "n8n|json-file|{\"max-file\":\"3\",\"max-size\":\"10m\"}|/l/n8n-json.log|1024|/srv/n8n/compose.yml|n8n|";
        let verdict = host_report(text);
        assert!(verdict.violations.is_empty());
        assert_eq!(verdict.checked, 1);
    }

    #[test]
    fn each_option_mismatch_is_named_with_its_value() {
        let text = "a|json-file|{\"max-file\":\"5\",\"max-size\":\"20m\"}|/l/a|1|||";
        let verdict = host_report(text);
        let message = &verdict.violations[0].message;
        assert!(message.contains("max-size 20m (policy 10m)"), "{message}");
        assert!(message.contains("max-file 5 (policy 3)"), "{message}");
    }

    #[test]
    fn local_driver_is_a_drift_even_with_rotation_options() {
        let text = "a|local|{\"max-file\":\"3\",\"max-size\":\"10m\"}|/l/a|1|||";
        let verdict = host_report(text);
        assert_eq!(verdict.violations.len(), 1);
        assert!(verdict.violations[0].message.contains("driver local"));
    }

    #[test]
    fn unreadable_options_do_not_produce_a_false_complaint() {
        let text = "a|json-file||/l/a|1|||";
        let verdict = host_report(text);
        assert!(verdict.violations.is_empty());
        assert!(
            verdict
                .notes
                .iter()
                .any(|n| n.contains("its driver is judged"))
        );
    }

    #[test]
    fn the_line_carries_the_observed_configuration_not_only_the_delta() {
        let text = "a|json-file|{\"max-file\":\"5\",\"max-size\":\"20m\"}|/l/a|2097152|||";
        let message = &host_report(text).violations[0].message;
        assert!(message.contains("driver=json-file"), "{message}");
        assert!(message.contains("max-size=20m"), "{message}");
        assert!(message.contains("max-file=5"), "{message}");
        assert!(message.contains("footprint=2.0 MiB"), "{message}");
    }

    #[test]
    fn footprint_threshold_is_exclusive() {
        assert!(
            drift_of(&Container {
                name: "x".into(),
                driver: "json-file".into(),
                opts_known: true,
                opts: BTreeMap::from([
                    ("max-size".to_string(), "10m".to_string()),
                    ("max-file".to_string(), "3".to_string()),
                ]),
                log_path: None,
                bytes: Some(FOOTPRINT_LIMIT_BYTES),
                compose_files: None,
                compose_service: None,
                swarm_service: None,
            })
            .is_empty()
        );
    }

    #[test]
    fn a_single_quote_in_a_label_cannot_break_the_suggestion() {
        let row = Container {
            name: "x".into(),
            driver: "json-file".into(),
            opts_known: true,
            opts: BTreeMap::new(),
            log_path: None,
            bytes: None,
            compose_files: Some("/srv/it's/compose.yml".into()),
            compose_service: Some("db".into()),
            swarm_service: None,
        };
        let command = fix_command("kavure", &row);
        assert!(command.contains("--force-recreate db"), "{command}");
        assert!(command.contains("/srv/it's/compose.yml"), "{command}");
    }
}
