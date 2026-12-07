//! `OPS-COLLECTOR-COST-BUDGET` (GB-202): the ceiling of a host collector against what its unit
//! declares and what its container really spends.
//!
//! The ceiling is data, never a constant: it lives in `mnemocine/network/collector-budgets.txt`
//! (one row per collector), the same shape as `gpu-consumers.txt` for `HOMELAB-GPU-UNIFIED`. A new
//! collector is a data edit; a collector present on the host with no row is a finding, because that
//! is precisely the hole GB-202 opened on ybytu: `node-exporter`, `promtail` and
//! `hl-container-metrics` could take a whole core of a 2 vCPU host and nothing read it.
//!
//! Two sources are read, both read-only:
//! - `systemctl list-unit-files` piped into `systemctl show` reports the *declared* cgroup limits
//!   (`CPUQuotaPerSecUSec`, `CPUWeight`, `MemoryMax`, `MemoryHigh`) and the state
//!   (`ActiveState`, `UnitFileState`) of every installed service unit;
//! - `docker stats --no-stream --format '{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}'` reports what the
//!   monitoring containers *spend* right now.
//!
//! A property block ends at the blank line systemd prints: the order of the properties is not a
//! contract (`Id` came last on every ybytu block).
//!
//! `CPUWeight=` is a proportional share, not a cap (systemd.resource-control(5)), so it is named in
//! the finding for context and never counted as a limit.

use super::{case, host_arg, host_run, opt, unreadable, verdict};
use crate::explain::RuleExplanation;

pub const RULE_ID: &str = "OPS-COLLECTOR-COST-BUDGET";

/// Relative path of the data file, resolved from the working directory (the vault root).
const DEFAULT_BUDGETS: &str = "mnemocine/network/collector-budgets.txt";

/// The declared limits of every installed service unit, as `systemctl show` prints them.
/// `list-unit-files` rather than a `'*.service'` glob: the glob only matches units currently
/// loaded in memory, so an inactive collector (a timer-driven service between runs) would vanish
/// from the inventory exactly when it is worth auditing.
///
/// Template units (`name@.service`) are skipped: `systemctl show` refuses the bare template.
const SHOW_COMMAND: &str = "systemctl list-unit-files --type=service --no-legend --plain | awk '{print $1}' | rg -v '@' | xargs -r systemctl show --property=Id --property=CPUQuotaPerSecUSec --property=CPUWeight --property=MemoryMax --property=MemoryHigh --property=ActiveState --property=UnitFileState --";

/// Live spend of every container. Bounded: `docker stats` itself stalled under load on ybytu.
const STATS_COMMAND: &str =
    "timeout 20 docker stats --no-stream --format '{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}'";

/// Tolerance for a ceiling comparison: a quota of exactly the ceiling is inside it.
const EPS: f64 = 0.01;

pub const EXPLAIN: RuleExplanation = RuleExplanation {
    id: RULE_ID,
    name: "Host Collector Above Its Declared Ceiling",
    severity: "ERROR",
    tag: "homelab",
    summary: "`stenio hostops collector-budget --host H [--budgets FILE] [--units-file F] [--stats-file F]` reads the declared ceiling of every collector from `mnemocine/network/collector-budgets.txt`, compares it with the `CPUQuota`/`MemoryMax` of its systemd unit and with the CPU and memory its container spends, and fails on a unit with no cap, a cap above the ceiling, spend above the ceiling, a declared collector that is gone, or a collector wired to run with no row in the file (a disabled, inactive unit is a note, not a finding).",
    rationale: "GB-202: on a 2 vCPU cloud host (`ybytu`, 952 MiB) the collector units and containers ran without a read budget; `kswapd0` reached 100 % under stacked collectors and nothing reported which collector was over. The ceiling must be editable without touching the engine.",
    bad_example: "ybytu: hl-container-metrics.service CPUQuotaPerSecUSec=infinity, budget 25 %",
    good_example: "ybytu: CPUQuotaPerSecUSec=200ms (20 %), within the 25 % ceiling",
    remediation: "Add the drop-in the finding names (`CPUQuota=`/`MemoryMax=`) on the host, or lower what the collector collects, or raise the ceiling in the data file with the measurement that justifies it.",
};

/// What a collector is measured against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Unit,
    Container,
}

impl Scope {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "unit" => Some(Self::Unit),
            "container" => Some(Self::Container),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unit => "unit",
            Self::Container => "container",
        }
    }
}

/// One row of the data file.
#[derive(Debug, Clone, PartialEq)]
pub struct Budget {
    pub host: String,
    pub scope: Scope,
    pub name: String,
    /// Percent of **one** core, as `CPUQuota=` counts it.
    pub cpu_pct: Option<f64>,
    /// Resident memory ceiling in MiB.
    pub mem_mib: Option<f64>,
}

/// One block of `systemctl show` output.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct UnitLimits {
    pub id: String,
    /// Percent of one core; `None` when the unit carries no `CPUQuota=`.
    pub cpu_quota_pct: Option<f64>,
    /// Proportional share; `None` when the unit leaves it at the default.
    pub cpu_weight: Option<u32>,
    pub memory_max_bytes: Option<u64>,
    pub memory_high_bytes: Option<u64>,
    /// `ActiveState=` as systemd reports it (`active`, `inactive`, `failed`, ...).
    pub active_state: String,
    /// `UnitFileState=` (`enabled`, `static`, `disabled`, ...).
    pub unit_file_state: String,
}

/// One line of `docker stats`.
#[derive(Debug, Clone, PartialEq)]
pub struct ContainerStat {
    pub name: String,
    pub cpu_pct: f64,
    pub mem_mib: f64,
}

/// Parses the data file. `#` starts a comment; blank lines are ignored.
pub fn parse_budgets(content: &str) -> Result<Vec<Budget>, String> {
    let mut out = Vec::new();
    for (i, raw) in content.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() != 5 {
            return Err(format!(
                "line {}: expected 'host scope name cpu_pct mem_mib', got {} field(s)",
                i + 1,
                f.len()
            ));
        }
        let scope = Scope::parse(f[1]).ok_or_else(|| {
            format!(
                "line {}: scope '{}' is not 'unit' or 'container'",
                i + 1,
                f[1]
            )
        })?;
        let name = match scope {
            Scope::Unit if !f[2].contains('.') => format!("{}.service", f[2]),
            _ => f[2].to_string(),
        };
        let cpu_pct = match f[3] {
            "-" => None,
            v => Some(
                v.trim_end_matches('%')
                    .parse::<f64>()
                    .map_err(|_| format!("line {}: cpu '{}' is not a number", i + 1, v))
                    .and_then(|n| {
                        (n.is_finite() && n > 0.0)
                            .then_some(n)
                            .ok_or_else(|| format!("line {}: cpu ceiling must be > 0", i + 1))
                    })?,
            ),
        };
        let mem_mib = match f[4] {
            "-" => None,
            v => Some(
                v.trim_end_matches(['M', 'i', 'B'])
                    .parse::<f64>()
                    .map_err(|_| format!("line {}: memory '{}' is not a number of MiB", i + 1, v))
                    .and_then(|n| {
                        (n.is_finite() && n > 0.0)
                            .then_some(n)
                            .ok_or_else(|| format!("line {}: memory ceiling must be > 0", i + 1))
                    })?,
            ),
        };
        if cpu_pct.is_none() && mem_mib.is_none() {
            return Err(format!(
                "line {}: both ceilings are '-', the row would catch nothing",
                i + 1
            ));
        }
        out.push(Budget {
            host: f[0].to_string(),
            scope,
            name,
            cpu_pct,
            mem_mib,
        });
    }
    Ok(out)
}

/// Rows that apply to `host`: its own name or the `*` wildcard.
pub fn for_host(budgets: &[Budget], host: &str) -> Vec<Budget> {
    budgets
        .iter()
        .filter(|b| b.host == "*" || b.host.eq_ignore_ascii_case(host))
        .cloned()
        .collect()
}

/// A systemd time span ("500ms", "1s", "1min 30s") in microseconds.
fn parse_duration_us(s: &str) -> Option<f64> {
    let s = s.trim();
    if s.is_empty() || s == "infinity" || s == "[not set]" {
        return None;
    }
    let mut total = 0.0;
    let mut seen = false;
    for part in s.split_whitespace() {
        let cut = match part.find(|c: char| !(c.is_ascii_digit() || c == '.')) {
            Some(i) => i,
            None => part.len(),
        };
        let (num, unit) = part.split_at(cut);
        let n: f64 = num.parse().ok()?;
        let mult = match unit {
            "" | "s" => 1_000_000.0,
            "us" => 1.0,
            "ms" => 1_000.0,
            "min" | "m" => 60_000_000.0,
            "h" => 3_600_000_000.0,
            "d" => 86_400_000_000.0,
            "w" => 604_800_000_000.0,
            "M" => 2_629_800_000_000.0,
            "y" => 31_557_600_000_000.0,
            _ => return None,
        };
        total += n * mult;
        seen = true;
    }
    seen.then_some(total)
}

/// `500ms` of quota is 50 % of one core; `infinity` and `[not set]` are no cap at all.
fn quota_pct(v: &str) -> Option<f64> {
    parse_duration_us(v).map(|us| us / 10_000.0)
}

/// A systemd byte setting ("268435456", "1G", "infinity") in bytes.
fn parse_size_bytes(v: &str) -> Option<u64> {
    let v = v.trim();
    if v.is_empty() || v == "infinity" || v == "[not set]" {
        return None;
    }
    let cut = match v.find(|c: char| !(c.is_ascii_digit() || c == '.')) {
        Some(i) => i,
        None => v.len(),
    };
    let (num, unit) = v.split_at(cut);
    let n: f64 = num.parse().ok()?;
    let mult = match unit.trim() {
        "" | "B" => 1.0,
        "K" | "k" | "KiB" => 1024.0,
        "M" | "MiB" => 1_048_576.0,
        "G" | "GiB" => 1_073_741_824.0,
        "T" | "TiB" => 1_099_511_627_776.0,
        _ => return None,
    };
    Some((n * mult).round() as u64)
}

/// Splits `systemctl show` output into one block per unit. The blocks are separated by the blank
/// line systemd prints after each unit, **not** by `Id=`: systemd does not promise the order of
/// the properties it prints (`Id` came last on every ybytu block on 2026-12-04), so a property
/// before it would be read as belonging to the previous unit.
pub fn parse_show(out: &str) -> Vec<UnitLimits> {
    let mut units: Vec<UnitLimits> = Vec::new();
    let mut current = UnitLimits::default();
    let mut open = false;
    for line in out.lines() {
        if line.trim().is_empty() {
            if open && !current.id.is_empty() {
                units.push(std::mem::take(&mut current));
            }
            current = UnitLimits::default();
            open = false;
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let (k, v) = (k.trim(), v.trim());
        open = true;
        match k {
            "Id" => current.id = v.to_string(),
            "CPUQuotaPerSecUSec" => current.cpu_quota_pct = quota_pct(v),
            "CPUWeight" => current.cpu_weight = v.parse::<u32>().ok(),
            "MemoryMax" => current.memory_max_bytes = parse_size_bytes(v),
            "MemoryHigh" => current.memory_high_bytes = parse_size_bytes(v),
            "ActiveState" => current.active_state = v.to_string(),
            "UnitFileState" => current.unit_file_state = v.to_string(),
            _ => {}
        }
    }
    if open && !current.id.is_empty() {
        units.push(current);
    }
    units
}

/// Parses `docker stats --no-stream` lines: `name|cpu%|used / limit`.
pub fn parse_stats(out: &str) -> Vec<ContainerStat> {
    let mut stats = Vec::new();
    for line in out.lines() {
        let f: Vec<&str> = line.split('|').collect();
        if f.len() < 3 {
            continue;
        }
        let name = f[0].trim();
        if name.is_empty() {
            continue;
        }
        let Ok(cpu) = f[1].trim().trim_end_matches('%').parse::<f64>() else {
            continue;
        };
        let used = f[2].split('/').next().unwrap_or("").trim();
        let Some(bytes) = parse_size_bytes(used) else {
            continue;
        };
        stats.push(ContainerStat {
            name: name.to_string(),
            cpu_pct: cpu,
            mem_mib: bytes as f64 / 1_048_576.0,
        });
    }
    stats
}

/// Percentages print as `25` or `12.5`, never as `25.0`.
fn pct(v: f64) -> String {
    if (v - v.round()).abs() < 0.05 {
        format!("{}", v.round() as i64)
    } else {
        format!("{v:.1}")
    }
}

fn mib(bytes: u64) -> String {
    pct(bytes as f64 / 1_048_576.0)
}

/// The declared ceiling of one unit against the limits it carries.
pub fn check_unit(b: &Budget, l: &UnitLimits) -> Vec<String> {
    let mut found = Vec::new();
    if let Some(cap) = b.cpu_pct {
        match l.cpu_quota_pct {
            None => found.push(format!(
                "unit {} has no CPUQuota (CPUWeight {}): the declared ceiling of {}% of a core is unenforced",
                b.name,
                match l.cpu_weight {
                    Some(w) => w.to_string(),
                    None => "default 100".to_string(),
                },
                pct(cap)
            )),
            Some(q) if q > cap + EPS => found.push(format!(
                "unit {} CPUQuota is {}% of a core, above the declared ceiling of {}%",
                b.name,
                pct(q),
                pct(cap)
            )),
            Some(_) => {}
        }
    }
    if let Some(cap) = b.mem_mib {
        match l.memory_max_bytes {
            None => found.push(format!(
                "unit {} has no MemoryMax: the declared ceiling of {} MiB is unenforced",
                b.name,
                pct(cap)
            )),
            Some(bytes) if bytes as f64 / 1_048_576.0 > cap + EPS => found.push(format!(
                "unit {} MemoryMax is {} MiB, above the declared ceiling of {} MiB",
                b.name,
                mib(bytes),
                pct(cap)
            )),
            Some(_) => {}
        }
    }
    found
}

/// The declared ceiling of one container against what it spends now.
pub fn check_container(b: &Budget, s: &ContainerStat) -> Vec<String> {
    let mut found = Vec::new();
    if let Some(cap) = b.cpu_pct
        && s.cpu_pct > cap + EPS
    {
        found.push(format!(
            "container {} spends {}% of a core, above the declared ceiling of {}%",
            b.name,
            pct(s.cpu_pct),
            pct(cap)
        ));
    }
    if let Some(cap) = b.mem_mib
        && s.mem_mib > cap + EPS
    {
        found.push(format!(
            "container {} spends {} MiB, above the declared ceiling of {} MiB",
            b.name,
            mib((s.mem_mib * 1_048_576.0).round() as u64),
            pct(cap)
        ));
    }
    found
}

/// Name classifier, not a budget: a unit or container whose name says it collects telemetry must
/// carry a row in the data file. The ceiling itself always comes from the file.
pub fn is_collector(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    ["metrics", "exporter", "collector", "promtail", "logship"]
        .iter()
        .any(|h| n.contains(h))
}

fn known(rows: &[Budget], name: &str) -> bool {
    rows.iter().any(|b| b.name.eq_ignore_ascii_case(name))
}

/// True when the unit can spend CPU now or later: it is active, or its unit file is wired to be
/// started (`enabled`, `enabled-runtime`, or `static` for the timer-driven services this fleet
/// uses). A `disabled`, inactive unit cannot spend anything, so it is not an unread ceiling.
fn scheduled(l: &UnitLimits) -> bool {
    if l.active_state.is_empty() && l.unit_file_state.is_empty() {
        // A dump without the state properties must not hide a collector: fail closed.
        return true;
    }
    l.active_state.starts_with("activ")
        || matches!(
            l.unit_file_state.as_str(),
            "enabled" | "enabled-runtime" | "static"
        )
}

/// Units that look like collectors, are wired to run, and carry no row.
fn undeclared<'a>(rows: &[Budget], units: &'a [UnitLimits]) -> Vec<&'a UnitLimits> {
    units
        .iter()
        .filter(|u| is_collector(&u.id) && !known(rows, &u.id) && scheduled(u))
        .collect()
}

/// Collector-looking units that cannot spend CPU (disabled and inactive): named in a note, not a
/// finding. On ybytu these are dead unit copies whose binary is absent; they are already tracked
/// as `systemd-analyze verify` noise and must not keep this rule red.
fn inert<'a>(rows: &[Budget], units: &'a [UnitLimits]) -> Vec<&'a UnitLimits> {
    units
        .iter()
        .filter(|u| is_collector(&u.id) && !known(rows, &u.id) && !scheduled(u))
        .collect()
}

/// The whole comparison, over one host.
pub fn audit(
    rows: &[Budget],
    units: &[UnitLimits],
    stats: &[ContainerStat],
) -> (Vec<String>, usize) {
    let mut found = Vec::new();
    let mut checked = 0;
    for b in rows.iter().filter(|b| b.scope == Scope::Unit) {
        checked += 1;
        match units.iter().find(|u| u.id.eq_ignore_ascii_case(&b.name)) {
            Some(u) => found.extend(check_unit(b, u)),
            None => found.push(format!(
                "declared collector {} {} is not loaded on this host: the row is stale",
                b.scope.as_str(),
                b.name
            )),
        }
    }
    for b in rows.iter().filter(|b| b.scope == Scope::Container) {
        checked += 1;
        match stats.iter().find(|s| s.name.eq_ignore_ascii_case(&b.name)) {
            Some(s) => found.extend(check_container(b, s)),
            None => found.push(format!(
                "declared collector {} {} is not running on this host: the row is stale",
                b.scope.as_str(),
                b.name
            )),
        }
    }
    for u in undeclared(rows, units) {
        let state = |v: &str| {
            if v.is_empty() {
                "unknown".to_string()
            } else {
                v.to_string()
            }
        };
        found.push(format!(
            "collector unit {} has no row in the budget file: its ceiling is unread (ActiveState={}, UnitFileState={})",
            u.id,
            state(&u.active_state),
            state(&u.unit_file_state)
        ));
    }
    for s in stats.iter().filter(|s| is_collector(&s.name)) {
        if !known(rows, &s.name) {
            found.push(format!(
                "collector container {} runs here with no row in the budget file: its ceiling is unread",
                s.name
            ));
        }
    }
    (found, checked)
}

fn read_or_probe(args: &[String], flag: &str, host: &str, command: &str) -> Result<String, String> {
    match opt(args, flag) {
        Some(path) => std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}")),
        None => host_run(host, command),
    }
}

pub fn run_cli(args: &[String]) -> i32 {
    let host = host_arg(args).unwrap_or_else(|| "local".to_string());
    let path = opt(args, "--budgets").unwrap_or_else(|| DEFAULT_BUDGETS.to_string());
    let content = match std::fs::read_to_string(&path) {
        Ok(c) => c,
        Err(e) => return unreadable(RULE_ID, format!("{path}: {e}")),
    };
    let budgets = match parse_budgets(&content) {
        Ok(b) => b,
        Err(e) => return unreadable(RULE_ID, format!("{path}: {e}")),
    };
    let rows = for_host(&budgets, &host);
    if rows.is_empty() {
        return unreadable(
            RULE_ID,
            format!("{path} declares no collector for host {host} (use '*' for every host)"),
        );
    }
    let show = match read_or_probe(args, "--units-file", &host, SHOW_COMMAND) {
        Ok(s) => s,
        Err(e) => return unreadable(RULE_ID, format!("systemctl on {host}: {e}")),
    };
    let stats_out = match read_or_probe(args, "--stats-file", &host, STATS_COMMAND) {
        Ok(s) => s,
        Err(e) => return unreadable(RULE_ID, format!("docker stats on {host}: {e}")),
    };
    let units = parse_show(&show);
    let stats = parse_stats(&stats_out);
    let (found, checked) = audit(&rows, &units, &stats);
    let skipped = inert(&rows, &units);
    if !skipped.is_empty() {
        let names: Vec<&str> = skipped.iter().map(|u| u.id.as_str()).collect();
        println!(
            "note: {} collector unit(s) can spend nothing here (disabled and inactive) and have no row: {}",
            names.len(),
            names.join(", ")
        );
    }
    verdict(RULE_ID, &host, checked, &found)
}

pub fn self_test_cases() -> Vec<(String, bool)> {
    let budgets = parse_budgets(
        "# ceilings, one collector per line\n\
         * unit hl-container-metrics 25 64\n\
         * unit hl-node-metrics 50 128\n\
         * unit hl-disk-metrics 25 128\n\
         * container node-exporter 10 48\n\
         * container promtail 10 96\n",
    )
    .unwrap_or_default();
    let show = parse_show(
        "Id=hl-container-metrics.service\nCPUQuotaPerSecUSec=infinity\nCPUWeight=[not set]\nMemoryMax=infinity\nActiveState=inactive\nUnitFileState=static\n\n\
         Id=hl-node-metrics.service\nCPUQuotaPerSecUSec=200ms\nCPUWeight=100\nMemoryMax=67108864\nActiveState=active\nUnitFileState=enabled\n\n\
         Id=hl-disk-metrics.service\nCPUQuotaPerSecUSec=500ms\nCPUWeight=100\nMemoryMax=134217728\nActiveState=inactive\nUnitFileState=static\n\n\
         Id=hl-fan-metrics.service\nCPUQuotaPerSecUSec=250ms\nCPUWeight=100\nMemoryMax=33554432\nActiveState=activating\nUnitFileState=static\n\n\
         Id=hl-dead-metrics.service\nCPUQuotaPerSecUSec=infinity\nCPUWeight=[not set]\nMemoryMax=infinity\nActiveState=inactive\nUnitFileState=disabled\n",
    );
    let stats = parse_stats(
        "node-exporter|0.31%|45.2MiB / 48MiB\n\
         promtail|1.80%|120MiB / 96MiB\n\
         process-exporter|0.10%|9MiB / 32MiB\n",
    );
    let (found, checked) = audit(&for_host(&budgets, "ybytu"), &show, &stats);
    vec![
        case(
            "collector-budget: a unit without a cap is named with its ceiling",
            found.iter().any(|f| {
                f.contains("hl-container-metrics.service")
                    && f.contains("no CPUQuota")
                    && f.contains("25%")
            }),
        ),
        case(
            "collector-budget: a unit inside its ceiling passes",
            found.iter().all(|f| !f.contains("hl-node-metrics.service")),
        ),
        case(
            "collector-budget: a quota above the ceiling names both numbers",
            found.iter().any(|f| {
                f.contains("hl-disk-metrics.service") && f.contains("50%") && f.contains("25%")
            }),
        ),
        case(
            "collector-budget: a container inside its ceiling passes and one above it fails",
            found
                .iter()
                .any(|f| f.contains("promtail") && f.contains("120 MiB"))
                && found.iter().all(|f| !f.contains("node-exporter")),
        ),
        case(
            "collector-budget: a disabled, inactive collector with no row is not a finding",
            found.iter().all(|f| !f.contains("hl-dead-metrics.service")),
        ),
        case(
            "collector-budget: a collector with no row is a finding",
            found
                .iter()
                .any(|f| f.contains("hl-fan-metrics.service") && f.contains("no row")),
        ),
        case(
            "collector-budget: every declared row is compared and an undeclared container is found",
            checked == 5
                && found
                    .iter()
                    .any(|f| f.contains("process-exporter") && f.contains("no row")),
        ),
        case(
            "collector-budget: a row with no ceiling is refused",
            parse_budgets("* unit x - -\n").is_err(),
        ),
        case(
            "collector-budget: a block whose Id prints last keeps its own limits",
            parse_show(
                "MemoryMax=33554432\nCPUQuotaPerSecUSec=250ms\nId=hl-alpha-metrics.service\n\n\
                 CPUQuotaPerSecUSec=infinity\nId=hl-beta-metrics.service\n",
            )
            .first()
            .is_some_and(|u| {
                u.id == "hl-alpha-metrics.service"
                    && u.memory_max_bytes == Some(33_554_432)
                    && u.cpu_quota_pct == Some(25.0)
            }),
        ),
        case(
            "collector-budget: a dump without state properties does not hide a collector",
            audit(
                &parse_budgets("* unit hl-kept-metrics 25 64\n").unwrap_or_default(),
                &parse_show("Id=hl-orphan-metrics.service\nCPUQuotaPerSecUSec=infinity\n"),
                &[],
            )
            .0
            .iter()
            .any(|f| f.contains("hl-orphan-metrics.service") && f.contains("ActiveState=unknown")),
        ),
        case(
            "collector-budget: a declared collector that is gone is a stale row",
            audit(
                &parse_budgets("* unit hl-gone-metrics 25 64\n").unwrap_or_default(),
                &show,
                &stats,
            )
            .0
            .iter()
            .any(|f| f.contains("hl-gone-metrics.service") && f.contains("stale")),
        ),
    ]
}
