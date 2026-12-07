//! `stenio acl check` — the tailnet ACL gate, inside the engine.
//!
//! Why this lives here and not in the policy repository: a `pull_request` workflow runs the
//! workflow file of the pull request, so a check kept beside the policy can be deleted or
//! replaced by the very change it judges, and the policy repository cannot require a status
//! check (measured 2026-12-05: branch protection answers 403 "Upgrade to GitHub Pro or make this
//! repository public"). The engine is installed and is not part of that repository, so the
//! merge path is the only place where the check can be mandatory (`stenio hub merge`).
//!
//! The gate has three layers:
//!   1. the whole-document digest (`policy.lock`): every top-level section counts, so a
//!      one-line change anywhere — a deleted deny pin, a re-pointed host alias, a new legacy
//!      `acls` block — is red until the lock is regenerated on purpose;
//!   2. derived counters recorded inside the lock: grant count, tests count, sshTests count,
//!      hosts count, ip-entry count per grant, and the port-address-pair estimate of the
//!      `ip:["*"]` grants. A decrease is a hard red, so deleting a test or a deny pin cannot be
//!      blessed by re-locking;
//!   3. meaning-based shape rules: aliases are resolved and autogroups expanded before a
//!      selector is judged, so `autogroup:tagged` is treated as the tag set it denotes and a
//!      host alias as the device it names.
//!
//! Everything is Rust: the huJSON pre-pass reuses [`crate::reconcile::hujson_to_json`] (the same
//! structural pass the reconcile audit uses) and `serde_json` serialises with sorted keys, which
//! is the canonical form `jq -S -c` produced.

use clap::{Parser, Subcommand};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Top-level sections the vendor defines. A legacy `acls` block, an `ipsets` block this engine
/// does not judge, or any unknown key is refused rather than silently ignored: the lock hashes
/// everything, so an unjudged section would be a blind spot.
const ALLOWED_SECTIONS: &[&str] = &[
    "groups",
    "tagOwners",
    "hosts",
    "grants",
    "autoApprovers",
    "ssh",
    "nodeAttrs",
    "tests",
    "sshTests",
    "postures",
    "defaultSrcPosture",
];

/// The owner's four wildcard decisions. A bare `*` is legal only on a grant whose exact
/// `{src,dst}` signature is one of these. The list is code, not policy: widening it is a change
/// to the engine (a protected file), which is the whole point of moving the check here.
const APPROVED_WILDCARDS: &[(&[&str], &[&str])] = &[
    (&["autogroup:member"], &["autogroup:internet"]),
    (&["autogroup:member"], &["192.168.3.0/24"]),
    (&["autogroup:member"], &["autogroup:self"]),
    (&["autogroup:member"], &["autogroup:member"]),
];

const PORT_SPACE: u64 = 65_535;

/// The member paths the owner refuses to lose: the Stenio ledger and the policy API host.
/// A tag destination follows tag membership, so these are named as `hosts` aliases and the
/// policy must carry a `tests` assertion that names the host itself. Owners add more with
/// `--member-reach HOST:PORT` or a `# member-reach` line in the lock; an empty set is refused.
const DEFAULT_MEMBER_REACH: &[&str] = &[
    "kavure:8443", // Stenio work ledger (`tailscale serve` -> 127.0.0.1:8797)
    "ybyra:443",   // policy API host (edge proxy -> sae-core_api)
];

/// One destination a member device must keep: a `hosts` alias (or a literal address) and a port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberDestination {
    pub host: String,
    pub port: u16,
}

impl MemberDestination {
    /// Parses `HOST:PORT`. An invalid entry is an error, never a silently dropped destination.
    pub fn parse(text: &str) -> Result<Self, String> {
        let (host, port) = text
            .rsplit_once(':')
            .ok_or_else(|| format!("`{text}` is not HOST:PORT"))?;
        if host.is_empty() {
            return Err(format!("`{text}` has no host"));
        }
        let port = port
            .parse::<u16>()
            .map_err(|_| format!("`{text}`: `{port}` is not a TCP port"))?;
        Ok(Self {
            host: host.to_string(),
            port,
        })
    }

    fn label(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

/// The destinations the `MEMBER-REACH` rule judges, and whether an empty set is allowed.
#[derive(Debug, Clone)]
pub struct MemberReach {
    pub destinations: Vec<MemberDestination>,
    pub allow_empty: bool,
}

impl Default for MemberReach {
    fn default() -> Self {
        Self {
            destinations: DEFAULT_MEMBER_REACH
                .iter()
                .filter_map(|entry| MemberDestination::parse(entry).ok())
                .collect(),
            allow_empty: false,
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "acl",
    about = "Judge a tailnet ACL policy against its lock and shape rules"
)]
struct AclArgs {
    #[command(subcommand)]
    command: AclCommand,
}

#[derive(Subcommand, Debug)]
enum AclCommand {
    /// Check a policy against its lock, or write the lock with `--write-lock`.
    Check(CheckArgs),
}

#[derive(Parser, Debug)]
struct CheckArgs {
    /// The HuJSON policy file.
    policy: PathBuf,
    /// The lock that records the reviewed document and its derived counters.
    #[arg(long)]
    lock: PathBuf,
    /// Record the current document and counters. The shape rules still have to pass.
    #[arg(long)]
    write_lock: bool,
    /// A member-critical destination, as HOST:PORT. Repeatable; replaces the built-in set.
    #[arg(long = "member-reach", value_name = "HOST:PORT")]
    member_reach: Vec<String>,
    /// Declare no member-critical destination; fails closed unless `--allow-empty` is given.
    #[arg(long)]
    no_member_reach: bool,
    /// Accept an empty member-critical destination set instead of failing closed.
    #[arg(long)]
    allow_empty: bool,
    /// Machine-readable report on stdout.
    #[arg(long)]
    json: bool,
}

/// One red line: the rule that fired and why.
#[derive(Debug, Clone)]
pub struct Finding {
    pub rule: &'static str,
    pub message: String,
}

fn finding(rule: &'static str, message: impl Into<String>) -> Finding {
    Finding {
        rule,
        message: message.into(),
    }
}

/// The derived magnitudes of a policy. Every field must not decrease between the lock and a
/// later check; the per-grant vector pins the shape of each grant, not only the total.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Counters {
    pub grants: usize,
    pub tests: usize,
    pub ssh_tests: usize,
    pub hosts: usize,
    pub ip_entries: usize,
    pub per_grant_ip: Vec<usize>,
    pub wildcard_pairs: u64,
}

/// What the gate found on one policy.
#[derive(Debug, Clone)]
pub struct Report {
    pub sha256: String,
    pub counters: Counters,
    pub findings: Vec<Finding>,
    pub lock_match: bool,
    /// The lock's recorded counters, when it carried them.
    pub locked_counters: Option<Counters>,
    /// The `{src,dst}` signatures of the grants that carry `*`, for the lock's allow-list.
    pub wildcards: Vec<String>,
    /// The member-critical destinations this report judged (for the lock's table).
    pub member_reach: Vec<MemberDestination>,
}

impl Report {
    pub fn ok(&self) -> bool {
        self.findings.is_empty()
    }
}

/// The lock as read from disk.
#[derive(Debug, Default)]
struct Lock {
    sha: Option<String>,
    counters: Option<Counters>,
    wildcards: Vec<String>,
    /// `Some` when the lock declares the table; `Some(vec![])` is an explicit "none".
    member_reach: Option<Vec<MemberDestination>>,
}

// ── CLI ──────────────────────────────────────────────────────────────────────

pub fn run_cli(argv: &[String]) -> i32 {
    let args = match AclArgs::try_parse_from(argv) {
        Ok(args) => args,
        Err(e) => {
            // `--help` is not an error: clap prints it on stdout and asks for exit 0.
            let code = if e.use_stderr() { 2 } else { 0 };
            let _ = e.print();
            return code;
        }
    };
    match args.command {
        AclCommand::Check(check) => run_check(&check),
    }
}

fn run_check(args: &CheckArgs) -> i32 {
    let policy = match std::fs::read_to_string(&args.policy) {
        Ok(text) => text,
        Err(e) => {
            eprintln!("PARSE  {}: {e}", args.policy.display());
            return 2;
        }
    };
    let doc = match parse_policy(&policy) {
        Ok(doc) => doc,
        Err(e) => {
            eprintln!("PARSE  {}: {e}", args.policy.display());
            return 2;
        }
    };
    let lock_read = std::fs::read_to_string(&args.lock);
    let lock = lock_read.as_ref().ok().map(|text| parse_lock(text));
    let config = match member_reach_from(args, lock.as_ref()) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("MEMBER-REACH  {e}");
            return 2;
        }
    };
    let mut report = evaluate_with(&doc, &config);

    if args.write_lock {
        // A lock may be regenerated for a change, but never to bless a deletion: if the existing
        // lock records a larger document, the counters say so and the write is refused. This is
        // what makes a deleted deny pin or a deleted test a hard red instead of a new baseline.
        if let Some(old) = &lock {
            if let Some(locked) = &old.counters {
                for line in decreases(&report.counters, locked) {
                    report.findings.push(finding(
                        "COUNTER",
                        format!("{line} (a deletion is not a blessed edit; restore it, or the owner records the decision)"),
                    ));
                }
            } else if let Some(want) = &old.sha
                && want != &report.sha256
            {
                // A pre-counter lock can be migrated only over the document it already
                // reviewed; otherwise a deletion could hide in the migration write.
                report.findings.push(finding(
                    "LOCK",
                    "the existing lock predates counters and the document changed; run --write-lock on the unchanged policy first, then make the change",
                ));
            }
        }
        // The v6 defect: `--write-lock` returned 0 on a policy the same tool refused one
        // invocation later. It never writes a lock over a shape violation.
        if !report.ok() {
            if args.json {
                print_report(&report, &args.policy, Some(&args.lock), false);
            } else {
                print_findings(&report);
                eprintln!(
                    "REFUSED  {} does not pass the shape rules; the lock was not written",
                    args.policy.display()
                );
            }
            return 1;
        }
        match write_lock(&args.lock, &args.policy, &report) {
            Ok(()) => {
                if args.json {
                    print_report(&report, &args.policy, Some(&args.lock), true);
                } else {
                    println!(
                        "WROTE {}  sha256={}  grants={} tests={} hosts={} ip-entries={}",
                        args.lock.display(),
                        &report.sha256[..report.sha256.len().min(12)],
                        report.counters.grants,
                        report.counters.tests,
                        report.counters.hosts,
                        report.counters.ip_entries
                    );
                }
                0
            }
            Err(e) => {
                eprintln!("LOCK  {}: {e}", args.lock.display());
                2
            }
        }
    } else {
        match &lock_read {
            Ok(text) => apply_lock(&mut report, text),
            Err(e) => {
                if !args.json {
                    eprintln!("LOCK  {}: {e}", args.lock.display());
                }
                report.findings.push(finding(
                    "LOCK",
                    format!(
                        "{} cannot be read ({e}); there is nothing to compare",
                        args.lock.display()
                    ),
                ));
            }
        }
        if args.json {
            print_report(&report, &args.policy, Some(&args.lock), false);
        } else {
            print_findings(&report);
        }
        i32::from(!report.ok())
    }
}

/// The effective destination set: CLI flags, else the lock's table, else the built-in defaults.
fn member_reach_from(args: &CheckArgs, lock: Option<&Lock>) -> Result<MemberReach, String> {
    let destinations = if args.no_member_reach {
        Vec::new()
    } else if !args.member_reach.is_empty() {
        args.member_reach
            .iter()
            .map(|text| MemberDestination::parse(text))
            .collect::<Result<Vec<_>, _>>()?
    } else {
        match lock.and_then(|lock| lock.member_reach.clone()) {
            Some(destinations) => destinations,
            None => MemberReach::default().destinations,
        }
    };
    Ok(MemberReach {
        destinations,
        allow_empty: args.allow_empty,
    })
}

fn print_findings(report: &Report) {
    for f in &report.findings {
        println!("FAIL  {}: {}", f.rule, f.message);
    }
    if report.ok() {
        println!(
            "OK  lock {}  grants={} tests={} sshTests={} hosts={} ip-entries={} wildcard-pairs={}",
            &report.sha256[..report.sha256.len().min(12)],
            report.counters.grants,
            report.counters.tests,
            report.counters.ssh_tests,
            report.counters.hosts,
            report.counters.ip_entries,
            report.counters.wildcard_pairs
        );
    }
}

fn print_report(report: &Report, policy: &Path, lock: Option<&Path>, wrote: bool) {
    let violations: Vec<Value> = report
        .findings
        .iter()
        .map(|f| json!({"rule": f.rule, "message": &f.message}))
        .collect();
    let out = json!({
        "ok": report.ok(),
        "policy": policy.display().to_string(),
        "lock": lock.map(|p| p.display().to_string()),
        "sha256": &report.sha256,
        "lock_match": report.lock_match,
        "wrote_lock": wrote,
        "counters": {
            "grants": report.counters.grants,
            "tests": report.counters.tests,
            "sshTests": report.counters.ssh_tests,
            "hosts": report.counters.hosts,
            "ipEntries": report.counters.ip_entries,
            "wildcardPortPairs": report.counters.wildcard_pairs,
            "perGrantIp": &report.counters.per_grant_ip,
        },
        "memberReach": report.member_reach.iter().map(MemberDestination::label).collect::<Vec<_>>(),
        "violations": violations,
    });
    println!("{out}");
}

// ── Parsing and canonical form ───────────────────────────────────────────────

fn parse_policy(text: &str) -> Result<Value, String> {
    let json = crate::reconcile::hujson_to_json(text);
    let value: Value =
        serde_json::from_str(&json).map_err(|e| format!("not valid HuJSON/JSON: {e}"))?;
    if !value.is_object() {
        return Err("the policy is not a JSON object".to_string());
    }
    Ok(value)
}

fn canonical(value: &Value) -> Result<String, String> {
    serde_json::to_string(value).map_err(|e| e.to_string())
}

fn sha256_hex(text: &str) -> String {
    let digest = Sha256::digest(text.as_bytes());
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn strings(value: &Value, key: &str) -> Vec<String> {
    value
        .get(key)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// `{src,dst}` with both sides sorted: the identity a wildcard allow-list is keyed on.
fn signature(value: &Value) -> String {
    let mut src = strings(value, "src");
    let mut dst = strings(value, "dst");
    src.sort();
    src.dedup();
    dst.sort();
    dst.dedup();
    signature_of(&src, &dst)
}

fn signature_of(src: &[String], dst: &[String]) -> String {
    let mut src: Vec<String> = src.to_vec();
    let mut dst: Vec<String> = dst.to_vec();
    src.sort();
    dst.sort();
    format!(
        "{{\"dst\":{},\"src\":{}}}",
        serde_json::to_string(&dst).unwrap_or_default(),
        serde_json::to_string(&src).unwrap_or_default()
    )
}

fn approved_signatures() -> BTreeSet<String> {
    APPROVED_WILDCARDS
        .iter()
        .map(|(src, dst)| {
            signature_of(
                &src.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                &dst.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            )
        })
        .collect()
}

// ── The gate ─────────────────────────────────────────────────────────────────

/// Judges a parsed policy. The lock is not consulted here, so `--write-lock` runs exactly the
/// same shape rules as `check`.
pub fn evaluate(doc: &Value) -> Report {
    evaluate_with(doc, &MemberReach::default())
}

/// Judges a parsed policy against a destination set the caller controls.
pub fn evaluate_with(doc: &Value, config: &MemberReach) -> Report {
    evaluate_inner(doc, config, &observed_devices())
}

/// The deterministic core: `devices` is `None` when the tailnet is not observed, so tests can
/// judge the same document the same way on a laptop and in CI.
fn evaluate_inner(
    doc: &Value,
    config: &MemberReach,
    devices: &Option<BTreeMap<String, Device>>,
) -> Report {
    let mut findings = Vec::new();
    top_level(doc, &mut findings);
    ip_syntax(doc, &mut findings);
    wildcard(doc, &mut findings);
    server_plane(doc, devices, &mut findings);
    hosts(doc, devices, &mut findings);
    tag_owners(doc, &mut findings);
    ssh(doc, devices, &mut findings);
    auto_approvers(doc, &mut findings);
    node_attrs(doc, &mut findings);
    member_reach(doc, config, devices, &mut findings);

    let counters = counters(doc);
    // `jq -S -c` emits the compact document followed by a newline; hashing exactly those bytes
    // keeps the lock compatible with the reference checker.
    let sha256 = canonical(doc)
        .map(|c| sha256_hex(&format!("{c}\n")))
        .unwrap_or_default();
    Report {
        sha256,
        counters,
        findings,
        lock_match: false,
        locked_counters: None,
        wildcards: wildcard_signatures(doc),
        member_reach: config.destinations.clone(),
    }
}

/// Checks one policy text against one lock text. The merge path calls this in memory on the
/// exact head, so a policy change cannot merge without passing here.
pub fn check_texts(policy: &str, lock: Option<&str>) -> Result<Report, String> {
    let parsed = lock.map(parse_lock);
    let config = parsed
        .as_ref()
        .and_then(|lock| lock.member_reach.clone())
        .map(|destinations| MemberReach {
            destinations,
            allow_empty: false,
        })
        .unwrap_or_default();
    check_texts_with(policy, lock, &config)
}

/// Checks a policy against a lock and an explicit destination set. The lock's own table is
/// ignored here: the caller has already decided, so the merge path cannot be steered by a
/// hand-edited lock.
pub fn check_texts_with(
    policy: &str,
    lock: Option<&str>,
    config: &MemberReach,
) -> Result<Report, String> {
    let doc = parse_policy(policy)?;
    let mut report = evaluate_with(&doc, config);
    match lock {
        Some(text) => apply_lock(&mut report, text),
        None => report
            .findings
            .push(finding("LOCK", "no lock accompanies the policy")),
    }
    Ok(report)
}

/// The wildcard signatures in a policy (for the lock).
fn wildcard_signatures(doc: &Value) -> Vec<String> {
    grants(doc)
        .iter()
        .filter(|grant| has_wildcard(grant))
        .map(signature)
        .collect()
}

fn apply_lock(report: &mut Report, text: &str) {
    let lock = parse_lock(text);
    match &lock.sha {
        None => report.findings.push(finding(
            "LOCK",
            "the lock holds no sha256; regenerate it with `--write-lock`",
        )),
        Some(want) => {
            report.lock_match = want == &report.sha256;
            if !report.lock_match {
                report.findings.push(finding(
                    "LOCK",
                    format!(
                        "the whole document changed: committed {want}, current {}. Inspect the full pipeline diff; if intended, regenerate the lock in the same commit with `--write-lock`",
                        report.sha256
                    ),
                ));
            }
        }
    }
    if let Some(locked) = &lock.counters {
        report.locked_counters = Some(locked.clone());
        for line in decreases(&report.counters, locked) {
            report.findings.push(finding(
                "COUNTER",
                format!("{line} (a deletion is not a blessed edit)"),
            ));
        }
    }
    // The lock records the allow-list it was written under. It cannot be used to bless a
    // signature the engine does not approve: a hand-edited lock is itself a finding.
    let approved = approved_signatures();
    for recorded in &lock.wildcards {
        if !approved.contains(recorded) {
            report.findings.push(finding(
                "WILDCARD",
                format!("the lock records an unapproved wildcard signature {recorded}"),
            ));
        }
    }
}

// ── Rules ────────────────────────────────────────────────────────────────────

fn grants(doc: &Value) -> &[Value] {
    doc.get("grants")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
}

fn has_wildcard(grant: &Value) -> bool {
    strings(grant, "ip").iter().any(|ip| ip == "*")
        || strings(grant, "src").iter().any(|s| s == "*")
        || strings(grant, "dst").iter().any(|s| s == "*")
}

fn top_level(doc: &Value, findings: &mut Vec<Finding>) {
    let Some(map) = doc.as_object() else {
        findings.push(finding("TOP-LEVEL", "the policy is not an object"));
        return;
    };
    for key in map.keys() {
        if !ALLOWED_SECTIONS.contains(&key.as_str()) {
            findings.push(finding(
                "TOP-LEVEL",
                format!(
                    "section `{key}` is not allowed (a legacy `acls` block and unknown sections are refused, not ignored)"
                ),
            ));
        }
    }
}

fn ip_syntax(doc: &Value, findings: &mut Vec<Finding>) {
    for (index, grant) in grants(doc).iter().enumerate() {
        for entry in strings(grant, "ip") {
            if !ip_entry_ok(&entry) {
                findings.push(finding(
                    "IP-SYNTAX",
                    format!(
                        "grant {} carries `{entry}`; only proto:port[-port] (ports 1..=65535) or icmp:*/58:* is legal",
                        index + 1
                    ),
                ));
            }
        }
    }
}

fn ip_entry_ok(entry: &str) -> bool {
    if entry == "*" || entry == "icmp:*" || entry == "58:*" {
        return true;
    }
    let Some((proto, rest)) = entry.split_once(':') else {
        return false;
    };
    if proto != "tcp" && proto != "udp" {
        return false;
    }
    match rest.split_once('-') {
        None => port_ok(rest),
        Some((low, high)) => {
            let (Some(low), Some(high)) = (port_number(low), port_number(high)) else {
                return false;
            };
            low <= high
        }
    }
}

fn port_number(text: &str) -> Option<u32> {
    if text.is_empty() || !text.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    text.parse::<u32>().ok().filter(|n| (1..=65535).contains(n))
}

fn port_ok(text: &str) -> bool {
    port_number(text).is_some()
}

fn is_range(entry: &str) -> bool {
    let Some((proto, rest)) = entry.split_once(':') else {
        return false;
    };
    (proto == "tcp" || proto == "udp") && rest.contains('-')
}

fn wildcard(doc: &Value, findings: &mut Vec<Finding>) {
    let approved = approved_signatures();
    for (index, grant) in grants(doc).iter().enumerate() {
        if !has_wildcard(grant) {
            continue;
        }
        let sig = signature(grant);
        if !approved.contains(&sig) {
            findings.push(finding(
                "WILDCARD",
                format!(
                    "grant {} has `*` outside the owner's four signatures ({sig}); a bare `*` (or `*` in src/dst) is legal only on those grants",
                    index + 1
                ),
            ));
        }
    }
}

/// Whether a selector connects to the member/user plane rather than to infrastructure. A
/// member-facing grant is the catalogue (games, tiles) and keeps its port ranges; the server plane
/// is an infra-to-infra grant, where a range or a wildcard is lateral movement.
fn member_facing(selectors: &[String], devices: &Option<BTreeMap<String, Device>>) -> bool {
    selectors.iter().any(|selector| match selector.as_str() {
        "autogroup:member" | "autogroup:shared" | "autogroup:self" | "autogroup:admin" => true,
        token if token.starts_with("group:") || token.contains('@') => true,
        token => devices
            .as_ref()
            .and_then(|known| known.get(&token.to_ascii_lowercase()))
            .is_some_and(|device| device.tags.is_empty()),
    })
}

fn is_server_selector(selector: &str, devices: &Option<BTreeMap<String, Device>>) -> bool {
    if selector == "tag:server" {
        return true;
    }
    devices
        .as_ref()
        .and_then(|known| known.get(&selector.to_ascii_lowercase()))
        .is_some_and(|device| device.tags.iter().any(|tag| tag == "tag:server"))
}

fn server_plane(
    doc: &Value,
    devices: &Option<BTreeMap<String, Device>>,
    findings: &mut Vec<Finding>,
) {
    for (index, grant) in grants(doc).iter().enumerate() {
        let src = strings(grant, "src");
        let dst = strings(grant, "dst");
        // "Either side" means either endpoint is the server plane; a member/user selector on
        // either side makes it a catalogue grant, which is not the lateral infra path.
        let touches = src.iter().any(|s| is_server_selector(s, devices))
            || dst.iter().any(|s| is_server_selector(s, devices));
        if !touches || member_facing(&src, devices) || member_facing(&dst, devices) {
            continue;
        }
        for entry in strings(grant, "ip") {
            if entry == "*" || entry == "tcp:*" || entry == "udp:*" || is_range(&entry) {
                findings.push(finding(
                    "SERVER-PLANE",
                    format!(
                        "grant {} connects infrastructure that is not member-facing and carries `{entry}`; the server plane has no range and no wildcard",
                        index + 1
                    ),
                ));
            }
        }
    }
}

/// A live view of the tailnet, when `tailscale status --json` answers. `None` is "not observed",
/// never an invented empty set.
#[derive(Debug, Default)]
struct Device {
    ipv4: Option<String>,
    tags: Vec<String>,
}

fn observed_devices() -> Option<BTreeMap<String, Device>> {
    let out = Command::new("tailscale")
        .args(["status", "--json"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let status: Value = serde_json::from_slice(&out.stdout).ok()?;
    let mut devices = BTreeMap::new();
    if let Some(this) = status.get("Self") {
        insert_device(&mut devices, this);
    }
    if let Some(peers) = status.get("Peer").and_then(Value::as_object) {
        for peer in peers.values() {
            insert_device(&mut devices, peer);
        }
    }
    Some(devices)
}

fn insert_device(devices: &mut BTreeMap<String, Device>, node: &Value) {
    let name = node
        .get("HostName")
        .and_then(Value::as_str)
        .or_else(|| node.get("DNSName").and_then(Value::as_str))
        .map(|n| {
            n.trim_end_matches('.')
                .split('.')
                .next()
                .unwrap_or(n)
                .to_ascii_lowercase()
        });
    let Some(name) = name else {
        return;
    };
    let ipv4 = node
        .get("TailscaleIPs")
        .and_then(Value::as_array)
        .and_then(|ips| {
            ips.iter()
                .filter_map(Value::as_str)
                .find(|ip| ip.contains('.'))
                .map(str::to_string)
        });
    let tags = strings(node, "Tags");
    devices.insert(name, Device { ipv4, tags });
}

fn hosts(doc: &Value, devices: &Option<BTreeMap<String, Device>>, findings: &mut Vec<Finding>) {
    let Some(map) = doc.get("hosts").and_then(Value::as_object) else {
        return;
    };
    for (alias, value) in map {
        let Some(text) = value.as_str() else {
            findings.push(finding("HOSTS", format!("`{alias}` is not a string")));
            continue;
        };
        if !host_value_ok(text) {
            findings.push(finding(
                "HOSTS",
                format!("`{alias}` = `{text}`; a host is one address (bare or /32, /128), never a wider CIDR"),
            ));
            continue;
        }
        if let Some(devices) = devices
            && let Some(device) = devices.get(&alias.to_ascii_lowercase())
            && let Some(live) = &device.ipv4
            && !text.contains('/')
            && text != live
        {
            findings.push(finding(
                "HOSTS",
                format!(
                    "`{alias}` = `{text}` collides with the live device of the same name ({live}); a rebuild is not a silent re-point"
                ),
            ));
        }
    }
}

fn host_value_ok(text: &str) -> bool {
    if let Some((addr, prefix)) = text.split_once('/') {
        return is_ip_literal(addr) && (prefix == "32" || prefix == "128");
    }
    is_ip_literal(text)
}

fn is_ip_literal(text: &str) -> bool {
    if text.contains(':') {
        return is_ipv6_literal(text);
    }
    let parts: Vec<&str> = text.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.chars().all(|c| c.is_ascii_digit())
                && p.parse::<u16>().is_ok_and(|n| n <= 255)
        })
}

fn is_ipv6_literal(text: &str) -> bool {
    if !text.contains(':') || text.matches(':').count() < 2 {
        return false;
    }
    text.chars()
        .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
}

fn tag_owners(doc: &Value, findings: &mut Vec<Finding>) {
    let Some(map) = doc.get("tagOwners").and_then(Value::as_object) else {
        return;
    };
    for (tag, value) in map {
        let owners = value
            .as_array()
            .map(|items| items.iter().filter_map(Value::as_str).collect::<Vec<_>>())
            .unwrap_or_default();
        for owner in owners {
            if owner != "autogroup:admin" && !owner.contains('@') {
                findings.push(finding(
                    "TAGOWNERS",
                    format!("`{tag}` may not be owned by `{owner}`; only autogroup:admin or a user e-mail may own a tag"),
                ));
            }
        }
    }
}

/// What an SSH selector denotes after aliases are resolved and `autogroup:tagged` is expanded.
#[derive(Debug, Default)]
struct SshClass {
    member: bool,
    server: bool,
    every_tagged: bool,
}

fn ssh_class(
    selectors: &[String],
    tags: &BTreeSet<String>,
    devices: &Option<BTreeMap<String, Device>>,
) -> SshClass {
    let mut class = SshClass::default();
    for selector in selectors {
        match selector.as_str() {
            "autogroup:member" => class.member = true,
            "autogroup:tagged" => {
                class.every_tagged = true;
                if tags.contains("tag:server") {
                    class.server = true;
                }
            }
            "tag:server" => class.server = true,
            token if token.starts_with("group:") => class.member = true,
            token if token.starts_with("tag:") => {}
            token => {
                if let Some(devices) = devices
                    && let Some(device) = devices.get(&token.to_ascii_lowercase())
                {
                    if device.tags.iter().any(|t| t == "tag:server") {
                        class.server = true;
                    }
                    class.every_tagged |= !device.tags.is_empty();
                }
            }
        }
    }
    class
}

fn ssh(doc: &Value, devices: &Option<BTreeMap<String, Device>>, findings: &mut Vec<Finding>) {
    let Some(rules) = doc.get("ssh").and_then(Value::as_array) else {
        return;
    };
    let tags: BTreeSet<String> = doc
        .get("tagOwners")
        .and_then(Value::as_object)
        .map(|map| map.keys().cloned().collect())
        .unwrap_or_default();
    for (index, rule) in rules.iter().enumerate() {
        let action = rule.get("action").and_then(Value::as_str).unwrap_or("");
        if action != "check" && action != "accept" {
            findings.push(finding(
                "SSH",
                format!("rule {} action `{action}` is not check|accept", index + 1),
            ));
        }
        let src = ssh_class(&strings(rule, "src"), &tags, devices);
        let dst = ssh_class(&strings(rule, "dst"), &tags, devices);
        let users = strings(rule, "users");
        let root = users.iter().any(|u| u == "root");

        if dst.every_tagged && root && action == "accept" {
            findings.push(finding(
                "SSH",
                format!(
                    "rule {} reaches every tagged node (autogroup:tagged) as root; spelling it that way does not make it narrower than tag:server",
                    index + 1
                ),
            ));
        }
        if dst.server && src.member {
            findings.push(finding(
                "SSH",
                format!(
                    "rule {} lets autogroup:member or a group into the server plane; that is root shell on every server without re-authentication",
                    index + 1
                ),
            ));
        }
        if dst.server && root && action == "accept" && !src.server {
            findings.push(finding(
                "SSH",
                format!(
                    "rule {} grants root to tag:server with `accept`; it must be `check` unless the src is tag:server",
                    index + 1
                ),
            ));
        }
    }
}

fn auto_approvers(doc: &Value, findings: &mut Vec<Finding>) {
    let Some(map) = doc.get("autoApprovers").and_then(Value::as_object) else {
        return;
    };
    for (kind, section) in map {
        match section {
            Value::Object(entries) => {
                for (route, approvers) in entries {
                    approvers_rule(kind, route, approvers, findings);
                }
            }
            Value::Array(_) => approvers_rule(kind, kind, section, findings),
            _ => findings.push(finding(
                "AUTOAPPROVERS",
                format!("`{kind}` is neither an object of routes nor a list of approvers"),
            )),
        }
    }
}

fn approvers_rule(kind: &str, key: &str, value: &Value, findings: &mut Vec<Finding>) {
    let approvers = value
        .as_array()
        .map(|items| items.iter().filter_map(Value::as_str).collect::<Vec<_>>())
        .unwrap_or_default();
    if approvers.is_empty() {
        findings.push(finding(
            "AUTOAPPROVERS",
            format!("`{kind}.{key}` has no approver list"),
        ));
    }
    for approver in approvers {
        if approver != "autogroup:admin" && !approver.contains('@') {
            findings.push(finding(
                "AUTOAPPROVERS",
                format!("`{kind}.{key}` may not be approvable by `{approver}`; only autogroup:admin or a user"),
            ));
        }
    }
}

fn node_attrs(doc: &Value, findings: &mut Vec<Finding>) {
    let Some(entries) = doc.get("nodeAttrs").and_then(Value::as_array) else {
        return;
    };
    for (index, entry) in entries.iter().enumerate() {
        let targets = strings(entry, "target");
        for attr in strings(entry, "attr") {
            if attr == "funnel" {
                let mut sorted = targets.clone();
                sorted.sort();
                if sorted != ["tag:edge"] {
                    findings.push(finding(
                        "NODEATTRS",
                        format!(
                            "nodeAttrs {} grants `funnel` to {:?}; funnel is pinned to tag:edge",
                            index + 1,
                            targets
                        ),
                    ));
                }
            } else {
                findings.push(finding(
                    "NODEATTRS",
                    format!(
                        "nodeAttrs {} carries `{attr}`, which is not a pinned attribute",
                        index + 1
                    ),
                ));
            }
        }
    }
}

// ── Member reach ─────────────────────────────────────────────────────────────

/// The owner's lockout rule (2026-12-06): a member device must keep a path to each declared
/// destination. A `tests` entry pinned to the host is required — a tag-based assertion follows
/// tag membership, so a host re-tagged out of the class keeps `tag:edge:8443` green while the
/// member's ledger is gone. The grant half requires a member selector, not a tag as `src`.
///
/// A destination whose host is not declared in `hosts` cannot be named by a vendor test, so it
/// is not judged until the alias exists; the rule then starts enforcing it with no further
/// engine change. An explicitly empty set fails closed, so the rule cannot be silenced.
fn member_reach(
    doc: &Value,
    config: &MemberReach,
    devices: &Option<BTreeMap<String, Device>>,
    findings: &mut Vec<Finding>,
) {
    if config.destinations.is_empty() {
        if !config.allow_empty {
            findings.push(finding(
                "MEMBER-REACH",
                "no member-critical destination is declared; refusing to pass a rule that checks nothing (pass --allow-empty to accept)",
            ));
        }
        return;
    }
    for destination in &config.destinations {
        let Some(names) = destination_names(doc, &destination.host) else {
            continue;
        };
        let pinned = destination.label();
        if !tests_pin_member(doc, &names, destination.port) {
            findings.push(finding(
                "MEMBER-REACH",
                format!(
                    "no `tests` entry asserts a member identity to {pinned}; a tag or autogroup src does not follow the host"
                ),
            ));
        }
        if !grants_accept_member(doc, &names, destination.port, devices) {
            findings.push(finding(
                "MEMBER-REACH",
                format!(
                    "no grant accepts a member identity to {pinned}; the owner loses it from a member device"
                ),
            ));
        }
    }
}

/// The aliases and address a destination names: the `hosts` alias, any alias sharing its
/// address, or a literal address. `None` means the policy does not declare it yet.
fn destination_names(doc: &Value, host: &str) -> Option<(Vec<String>, String)> {
    let hosts = doc.get("hosts").and_then(Value::as_object);
    if let Some(hosts) = hosts {
        if let Some(value) = hosts.get(host).and_then(Value::as_str) {
            let address = value.split('/').next().unwrap_or(value).to_string();
            return Some((aliases_for(hosts, &address), address));
        }
        if is_ip_literal(host) {
            return Some((aliases_for(hosts, host), host.to_string()));
        }
    }
    if is_ip_literal(host) {
        return Some((Vec::new(), host.to_string()));
    }
    None
}

fn aliases_for(hosts: &serde_json::Map<String, Value>, address: &str) -> Vec<String> {
    hosts
        .iter()
        .filter(|(_, value)| {
            value
                .as_str()
                .is_some_and(|text| text.split('/').next() == Some(address))
        })
        .map(|(alias, _)| alias.clone())
        .collect()
}

/// A member identity in a grant: `autogroup:member`, a group, or a user e-mail. A tag is not
/// one: a tagged device connects as its tag, which is exactly the class that can be re-pointed.
fn member_identity(selector: &str) -> bool {
    selector == "autogroup:member" || selector.starts_with("group:") || selector.contains('@')
}

/// A member identity a vendor `tests` entry may carry: an e-mail or a group, never an autogroup.
fn test_member_identity(selector: &str) -> bool {
    selector.starts_with("group:") || selector.contains('@')
}

/// `src` in a `tests` entry is a scalar; `accept` is a list. Read both shapes.
fn selector_list(value: &Value, key: &str) -> Vec<String> {
    match value.get(key) {
        Some(Value::String(text)) => vec![text.clone()],
        Some(Value::Array(_)) => strings(value, key),
        _ => Vec::new(),
    }
}

fn tests_pin_member(doc: &Value, names: &(Vec<String>, String), port: u16) -> bool {
    let wanted: BTreeSet<String> = names
        .0
        .iter()
        .chain(std::iter::once(&names.1))
        .map(|host| format!("{host}:{port}"))
        .collect();
    doc.get("tests")
        .and_then(Value::as_array)
        .is_some_and(|tests| {
            tests.iter().any(|test| {
                selector_list(test, "src")
                    .iter()
                    .any(|src| test_member_identity(src))
                    && selector_list(test, "accept")
                        .iter()
                        .any(|dst| wanted.contains(dst))
            })
        })
}

fn grants_accept_member(
    doc: &Value,
    names: &(Vec<String>, String),
    port: u16,
    devices: &Option<BTreeMap<String, Device>>,
) -> bool {
    let selectors = destination_selectors(names, devices);
    grants(doc).iter().any(|grant| {
        strings(grant, "src").iter().any(|src| member_identity(src))
            && strings(grant, "dst")
                .iter()
                .any(|dst| selectors_cover(&selectors, dst))
            && strings(grant, "ip")
                .iter()
                .any(|entry| ip_covers(entry, port))
    })
}

/// Whether a grant destination selector reaches the host. `tag:*` stands for "the host's tag
/// is not observable from here", so any tag selector is a potential path.
fn selectors_cover(selectors: &BTreeSet<String>, dst: &str) -> bool {
    selectors.contains(dst) || (dst.starts_with("tag:") && selectors.contains("tag:*"))
}

/// The selectors a grant may use to reach the host: its aliases, its address, and — when the
/// tailnet is observable — the tags the host actually carries. Unobserved, a tag selector is
/// accepted as a potential path; the pinned `tests` assertion is what proves the real netmap.
fn destination_selectors(
    names: &(Vec<String>, String),
    devices: &Option<BTreeMap<String, Device>>,
) -> BTreeSet<String> {
    let mut selectors: BTreeSet<String> = names.0.iter().cloned().collect();
    selectors.insert(names.1.clone());
    selectors.insert(format!("{}/32", names.1));
    let primary = names
        .0
        .first()
        .map(String::as_str)
        .unwrap_or(names.1.as_str());
    match devices
        .as_ref()
        .and_then(|known| known.get(&primary.to_ascii_lowercase()))
    {
        Some(device) if !device.tags.is_empty() => {
            selectors.extend(device.tags.iter().cloned());
        }
        _ => {
            selectors.insert("tag:*".to_string());
        }
    }
    selectors
}

/// Whether a grant `ip` entry covers one TCP port: `tcp:443`, `tcp:8000-8100`, `tcp:*`, `*`.
fn ip_covers(entry: &str, port: u16) -> bool {
    if entry == "*" {
        return true;
    }
    let Some((proto, spec)) = entry.split_once(':') else {
        return false;
    };
    if proto != "tcp" {
        return false;
    }
    if spec == "*" {
        return true;
    }
    if let Some((low, high)) = spec.split_once('-') {
        return low
            .parse::<u16>()
            .ok()
            .zip(high.parse::<u16>().ok())
            .is_some_and(|(low, high)| (low..=high).contains(&port));
    }
    spec.parse::<u16>().is_ok_and(|candidate| candidate == port)
}

// ── Counters ─────────────────────────────────────────────────────────────────

fn counters(doc: &Value) -> Counters {
    let grants = grants(doc);
    let per_grant_ip: Vec<usize> = grants
        .iter()
        .map(|grant| strings(grant, "ip").len())
        .collect();
    let ip_entries = per_grant_ip.iter().sum();
    let mut wildcard_pairs = 0u64;
    for grant in grants {
        if !has_wildcard(grant) {
            continue;
        }
        let src: u64 = strings(grant, "src")
            .iter()
            .map(|s| selector_units(s))
            .sum();
        let dst: u64 = strings(grant, "dst")
            .iter()
            .map(|s| selector_units(s))
            .sum();
        wildcard_pairs = wildcard_pairs.saturating_add(
            src.max(1)
                .saturating_mul(dst.max(1))
                .saturating_mul(PORT_SPACE),
        );
    }
    Counters {
        grants: grants.len(),
        tests: doc
            .get("tests")
            .and_then(Value::as_array)
            .map_or(0, Vec::len),
        ssh_tests: doc
            .get("sshTests")
            .and_then(Value::as_array)
            .map_or(0, Vec::len),
        hosts: doc
            .get("hosts")
            .and_then(Value::as_object)
            .map_or(0, serde_json::Map::len),
        ip_entries,
        per_grant_ip,
        wildcard_pairs,
    }
}

/// The lower-bound size of a selector: a CIDR counts its addresses (capped at /8), everything
/// else — a host alias, an autogroup, a user — counts one. The estimate is monotonic, which is
/// all the tripwire needs.
fn selector_units(selector: &str) -> u64 {
    if let Some((addr, prefix)) = selector.split_once('/')
        && let Ok(prefix) = prefix.parse::<u32>()
    {
        if addr.contains('.') && prefix <= 32 {
            return 1u64 << (32 - prefix).min(24);
        }
        if addr.contains(':') && prefix <= 128 {
            return 1u64 << (128 - prefix).min(24);
        }
    }
    1
}

fn decreases(now: &Counters, was: &Counters) -> Vec<String> {
    let mut out = Vec::new();
    let scalars = [
        ("grants", now.grants, was.grants),
        ("tests", now.tests, was.tests),
        ("sshTests", now.ssh_tests, was.ssh_tests),
        ("hosts", now.hosts, was.hosts),
        ("ip-entries", now.ip_entries, was.ip_entries),
    ];
    for (name, current, locked) in scalars {
        if current < locked {
            out.push(format!("{name} decreased from {locked} to {current}"));
        }
    }
    if now.wildcard_pairs < was.wildcard_pairs {
        out.push(format!(
            "wildcard port-address pairs decreased from {} to {}",
            was.wildcard_pairs, now.wildcard_pairs
        ));
    }
    // The per-grant counts are compared as a sorted multiset from the largest end: a new grant
    // may be inserted anywhere without shifting the comparison, while any grant that lost ip
    // entries lowers one of the largest values and is caught.
    let mut current_sorted = now.per_grant_ip.clone();
    current_sorted.sort_unstable();
    let mut locked_sorted = was.per_grant_ip.clone();
    locked_sorted.sort_unstable();
    let shared = current_sorted.len().min(locked_sorted.len());
    for k in 0..shared {
        let current = current_sorted[current_sorted.len() - 1 - k];
        let locked = locked_sorted[locked_sorted.len() - 1 - k];
        if current < locked {
            out.push(format!(
                "a grant lost ip entries ({locked} → {current}; {} grants now vs {} locked)",
                now.per_grant_ip.len(),
                was.per_grant_ip.len()
            ));
            break;
        }
    }
    out
}

// ── Lock I/O ─────────────────────────────────────────────────────────────────

fn parse_lock(text: &str) -> Lock {
    let mut lock = Lock::default();
    let mut raw: BTreeMap<String, String> = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("sha256:") {
            if let Some(token) = rest.split_whitespace().next()
                && is_sha256(token)
            {
                lock.sha = Some(token.to_string());
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("# counter ") {
            let mut parts = rest.split_whitespace();
            if let (Some(name), Some(value)) = (parts.next(), parts.next()) {
                raw.insert(name.to_string(), value.to_string());
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("# wildcard ") {
            lock.wildcards.push(rest.trim().to_string());
            continue;
        }
        if let Some(rest) = line.strip_prefix("# member-reach ") {
            let entry = rest.trim();
            let list = lock.member_reach.get_or_insert_with(Vec::new);
            if entry == "none" {
                list.clear();
            } else if let Ok(destination) = MemberDestination::parse(entry) {
                list.push(destination);
            }
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        if let Some(token) = line.split_whitespace().next()
            && is_sha256(token)
            && lock.sha.is_none()
        {
            lock.sha = Some(token.to_string());
        }
    }
    if raw.contains_key("grants") {
        let count = |key: &str| -> usize { raw.get(key).and_then(|v| v.parse().ok()).unwrap_or(0) };
        let pairs = |key: &str| -> u64 { raw.get(key).and_then(|v| v.parse().ok()).unwrap_or(0) };
        let per_grant_ip = raw
            .get("per-grant-ip")
            .map(|list| {
                list.split(',')
                    .filter_map(|v| v.parse::<usize>().ok())
                    .collect()
            })
            .unwrap_or_default();
        lock.counters = Some(Counters {
            grants: count("grants"),
            tests: count("tests"),
            ssh_tests: count("sshTests"),
            hosts: count("hosts"),
            ip_entries: count("ipEntries"),
            per_grant_ip,
            wildcard_pairs: pairs("wildcardPortPairs"),
        });
    }
    lock
}

fn is_sha256(token: &str) -> bool {
    token.len() == 64 && token.chars().all(|c| c.is_ascii_hexdigit())
}

fn write_lock(path: &Path, policy: &Path, report: &Report) -> Result<(), String> {
    let previous = std::fs::read_to_string(path)
        .ok()
        .and_then(|text| parse_lock(&text).sha)
        .unwrap_or_else(|| "none".to_string());
    let name = policy
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "policy.hujson".to_string());
    let mut body = String::new();
    body.push_str("# stenio-acl-lock v1 — the reviewed whole document and its derived counters.\n");
    body.push_str("# canonical: sha256 over the comment-stripped HuJSON serialised with sorted keys, compact.\n");
    body.push_str("# regenerate only with: stenio acl check <policy> --lock <lock> --write-lock\n");
    body.push_str(&format!("# previous: {previous}\n"));
    body.push_str(&format!("sha256: {}  {name}\n", report.sha256));
    body.push_str(&format!("# counter grants {}\n", report.counters.grants));
    body.push_str(&format!("# counter tests {}\n", report.counters.tests));
    body.push_str(&format!(
        "# counter sshTests {}\n",
        report.counters.ssh_tests
    ));
    body.push_str(&format!("# counter hosts {}\n", report.counters.hosts));
    body.push_str(&format!(
        "# counter ipEntries {}\n",
        report.counters.ip_entries
    ));
    body.push_str(&format!(
        "# counter wildcardPortPairs {}\n",
        report.counters.wildcard_pairs
    ));
    let per_grant = report
        .counters
        .per_grant_ip
        .iter()
        .map(usize::to_string)
        .collect::<Vec<_>>()
        .join(",");
    body.push_str(&format!("# counter per-grant-ip {per_grant}\n"));
    for signature in &report.wildcards {
        body.push_str(&format!("# wildcard {signature}\n"));
    }
    if report.member_reach.is_empty() {
        body.push_str("# member-reach none\n");
    } else {
        for destination in &report.member_reach {
            body.push_str(&format!("# member-reach {}\n", destination.label()));
        }
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let temp = path.with_extension("lock.tmp");
    std::fs::write(&temp, body).map_err(|e| e.to_string())?;
    std::fs::rename(&temp, path).map_err(|e| e.to_string())?;
    Ok(())
}

// ── Self-test ────────────────────────────────────────────────────────────────

/// Synthetic fixtures for `stenio --self-test`. They mirror the vault's mutation set
/// (`mnemocine/network/acl-v6/mutations/`) plus the attacks the adversarial review found passing,
/// and each one must be refused.
pub fn self_test_cases() -> Vec<(String, bool)> {
    let mut out = Vec::new();
    let base = base_policy();
    let base_report = evaluate(&base);
    out.push((
        "acl: the baseline policy passes every shape rule".to_string(),
        base_report.ok(),
    ));

    fn record_refused(out: &mut Vec<(String, bool)>, name: &str, doc: &Value, rule: &str) {
        let report = evaluate(doc);
        let caught = report.findings.iter().any(|f| f.rule == rule);
        out.push((
            format!("acl: {name} is refused by {rule}"),
            caught && !report.ok(),
        ));
    }

    record_refused(
        &mut out,
        "udp:* on the server plane",
        &mutate(&base, |d| {
            grant(d, 0)["ip"] = json!(["tcp:22", "udp:*"]);
        }),
        "IP-SYNTAX",
    );
    record_refused(
        &mut out,
        "udp:* on the server plane (server rule)",
        &mutate(&base, |d| {
            grant(d, 0)["ip"] = json!(["tcp:22", "udp:*"]);
        }),
        "SERVER-PLANE",
    );
    record_refused(
        &mut out,
        "a range on tag:monitoring → tag:server",
        &mutate(&base, |d| {
            grant(d, 0)["src"] = json!(["tag:monitoring"]);
            grant(d, 0)["dst"] = json!(["tag:server"]);
            grant(d, 0)["ip"] = json!(["tcp:1-2374"]);
        }),
        "SERVER-PLANE",
    );
    record_refused(
        &mut out,
        "dst:* with tcp:1-65535",
        &mutate(&base, |d| {
            grant(d, 0)["src"] = json!(["autogroup:member"]);
            grant(d, 0)["dst"] = json!(["*"]);
            grant(d, 0)["ip"] = json!(["tcp:1-65535"]);
        }),
        "WILDCARD",
    );
    record_refused(
        &mut out,
        "an ssh rule via autogroup:tagged as root",
        &mutate(&base, |d| {
            d["ssh"] = json!([{"action": "accept", "src": ["autogroup:tagged"],
            "dst": ["autogroup:tagged"], "users": ["root"]}]);
        }),
        "SSH",
    );
    record_refused(
        &mut out,
        "autoApprovers.exitNode += autogroup:member",
        &mutate(&base, |d| {
            d["autoApprovers"]["exitNode"] = json!(["autogroup:admin", "autogroup:member"]);
        }),
        "AUTOAPPROVERS",
    );
    record_refused(
        &mut out,
        "nodeAttrs funnel for autogroup:member",
        &mutate(&base, |d| {
            d["nodeAttrs"] = json!([{"target": ["autogroup:member"], "attr": ["funnel"]}]);
        }),
        "NODEATTRS",
    );
    record_refused(
        &mut out,
        "a legacy acls block",
        &mutate(&base, |d| {
            d["acls"] = json!([]);
        }),
        "TOP-LEVEL",
    );
    record_refused(
        &mut out,
        "a hosts value that is a wider CIDR",
        &mutate(&base, |d| {
            d["hosts"]["db1"] = json!("100.64.0.0/24");
        }),
        "HOSTS",
    );
    record_refused(
        &mut out,
        "tagOwners handed to a member",
        &mutate(&base, |d| {
            d["tagOwners"]["tag:server"] = json!(["autogroup:admin", "autogroup:member"]);
        }),
        "TAGOWNERS",
    );
    record_refused(
        &mut out,
        "a new blanket tag:server → member ip:*",
        &mutate(&base, |d| {
            grant(d, 1)["src"] = json!(["tag:server"]);
            grant(d, 1)["dst"] = json!(["autogroup:member"]);
            grant(d, 1)["ip"] = json!(["*"]);
        }),
        "WILDCARD",
    );
    record_refused(
        &mut out,
        "an ssh root downgrade to accept",
        &mutate(&base, |d| {
            d["ssh"] = json!([
                {"action": "check", "src": ["autogroup:admin"], "dst": ["tag:server"], "users": ["root"]},
                {"action": "accept", "src": ["autogroup:admin"], "dst": ["tag:server"], "users": ["root"]}
            ]);
        }),
        "SSH",
    );
    record_refused(
        &mut out,
        "autogroup:member in an ssh src to tag:server",
        &mutate(&base, |d| {
            d["ssh"] = json!([{"action": "accept", "src": ["autogroup:admin", "autogroup:member"],
            "dst": ["tag:server"], "users": ["autogroup:nonroot"]}]);
        }),
        "SSH",
    );

    // MEMBER-REACH: the owner is cut out of the ledger while every counter stays identical.
    let v6 = member_reach_fixture();
    out.push((
        "acl: the v6 member-ledger assertion passes".to_string(),
        evaluate(&v6).ok(),
    ));
    let cut = mutate(&v6, |d| {
        grant(d, 1)["src"] = json!(["psicopompo"]);
    });
    let cut_report = evaluate(&cut);
    out.push((
        "acl: removing autogroup:member from the ledger grant is refused by MEMBER-REACH"
            .to_string(),
        !cut_report.ok()
            && cut_report
                .findings
                .iter()
                .any(|f| f.rule == "MEMBER-REACH" && f.message.contains("kavure:8443")),
    ));
    let autogroup_test = mutate(&v6, |d| {
        d["tests"][0]["src"] = json!("autogroup:member");
    });
    out.push((
        "acl: a tests entry with an autogroup src does not satisfy MEMBER-REACH".to_string(),
        evaluate(&autogroup_test)
            .findings
            .iter()
            .any(|f| f.rule == "MEMBER-REACH"),
    ));
    let empty = MemberReach {
        destinations: Vec::new(),
        allow_empty: false,
    };
    out.push((
        "acl: an empty member-reach set fails closed".to_string(),
        evaluate_with(&v6, &empty)
            .findings
            .iter()
            .any(|f| f.rule == "MEMBER-REACH"),
    ));

    // Counters: the lock plus a deletion is red even when the deletion re-serialises cleanly.
    if let Ok(lock) = lock_for(&base) {
        let doc = mutate(&base, |d| {
            let tests = d["tests"].as_array_mut();
            if let Some(tests) = tests {
                tests.pop();
            }
        });
        let policy = serde_json::to_string(&doc).unwrap_or_default();
        let got = check_texts(&policy, Some(&lock));
        out.push((
            "acl: a deleted deny pin (one fewer test) is refused by COUNTER".to_string(),
            got.map(|r| r.findings.iter().any(|f| f.rule == "COUNTER"))
                .unwrap_or(false),
        ));

        let doc = mutate(&base, |d| {
            d["tests"] = json!([]);
        });
        let policy = serde_json::to_string(&doc).unwrap_or_default();
        let got = check_texts(&policy, Some(&lock));
        out.push((
            "acl: a deleted tests array is refused by COUNTER".to_string(),
            got.map(|r| r.findings.iter().any(|f| f.rule == "COUNTER"))
                .unwrap_or(false),
        ));

        // The "one-space edit that empties the sliced artefact": the old artefact was sliced by
        // indentation, so re-indenting hid a deletion from the reviewer. The engine parses the
        // array, so the deleted test still shows as a COUNTER decrease.
        let doc = mutate(&base, |d| {
            if let Some(tests) = d["tests"].as_array_mut() {
                tests.pop();
            }
        });
        let mut policy = serde_json::to_string_pretty(&doc).unwrap_or_default();
        policy = policy.replace("\"tests\":", " \"tests\":");
        let got = check_texts(&policy, Some(&lock));
        out.push((
            "acl: a one-space re-indent that hid a deleted test is refused by COUNTER".to_string(),
            got.map(|r| r.findings.iter().any(|f| f.rule == "COUNTER"))
                .unwrap_or(false),
        ));
    }

    out
}

/// A compact, valid baseline: two grants, one tag, one host, ssh, tests and sshTests.
fn base_policy() -> Value {
    json!({
        "tagOwners": {"tag:server": ["autogroup:admin"], "tag:edge": ["autogroup:admin"]},
        "hosts": {"db1": "100.64.0.10"},
        "grants": [
            {"src": ["tag:server"], "dst": ["tag:server"],
             "ip": ["tcp:22", "tcp:2377", "udp:7946"]},
            {"src": ["autogroup:member"], "dst": ["192.168.3.0/24"], "ip": ["*"]}
        ],
        "autoApprovers": {"routes": {"192.168.3.0/24": ["autogroup:admin"]}},
        "ssh": [
            {"action": "check", "src": ["autogroup:admin"], "dst": ["tag:server"], "users": ["root"]},
            {"action": "accept", "src": ["tag:server"], "dst": ["tag:server"],
             "users": ["autogroup:nonroot", "root"]}
        ],
        "nodeAttrs": [{"target": ["tag:edge"], "attr": ["funnel"]}],
        "tests": [
            {"src": "ceduardorodrig@gmail.com", "proto": "tcp", "accept": ["tag:server:22"],
             "deny": ["kavure:70000"]},
            {"src": "ceduardorodrig@gmail.com", "proto": "tcp", "accept": ["tag:server:2377"]}
        ],
        "sshTests": [{"src": "autogroup:admin", "dst": ["tag:server"], "users": ["root"]}]
    })
}

/// A v6-shaped policy: the ledger and the policy API are pinned by host in `tests`, and a
/// member selector (not a tag) is the `src` of the grant that carries them.
fn member_reach_fixture() -> Value {
    json!({
        "tagOwners": {"tag:server": ["autogroup:admin"], "tag:edge": ["autogroup:admin"]},
        "hosts": {
            "psicopompo": "100.82.51.112",
            "kavure": "100.124.146.77",
            "ybyra": "100.66.224.34"
        },
        "grants": [
            {"src": ["autogroup:member"], "dst": ["tag:server"], "ip": ["tcp:3003"]},
            {"src": ["autogroup:member"], "dst": ["tag:edge"],
             "ip": ["tcp:443", "tcp:8443", "tcp:10000"]},
            {"src": ["psicopompo"], "dst": ["kavure"], "ip": ["tcp:8443"]}
        ],
        "tests": [
            {"src": "ceduardorodrig@gmail.com", "proto": "tcp",
             "accept": ["kavure:8443", "ybyra:443"]}
        ]
    })
}

fn mutate(base: &Value, change: impl FnOnce(&mut Value)) -> Value {
    let mut doc = base.clone();
    change(&mut doc);
    doc
}

fn grant(doc: &mut Value, index: usize) -> &mut Value {
    &mut doc["grants"][index]
}

fn lock_for(doc: &Value) -> Result<String, String> {
    let report = evaluate(doc);
    if !report.ok() {
        return Err("the baseline does not pass its own rules".to_string());
    }
    let mut body = String::from("sha256: ");
    body.push_str(&report.sha256);
    body.push('\n');
    body.push_str(&format!("# counter grants {}\n", report.counters.grants));
    body.push_str(&format!("# counter tests {}\n", report.counters.tests));
    body.push_str(&format!(
        "# counter sshTests {}\n",
        report.counters.ssh_tests
    ));
    body.push_str(&format!("# counter hosts {}\n", report.counters.hosts));
    body.push_str(&format!(
        "# counter ipEntries {}\n",
        report.counters.ip_entries
    ));
    body.push_str(&format!(
        "# counter wildcardPortPairs {}\n",
        report.counters.wildcard_pairs
    ));
    let per = report
        .counters
        .per_grant_ip
        .iter()
        .map(usize::to_string)
        .collect::<Vec<_>>()
        .join(",");
    body.push_str(&format!("# counter per-grant-ip {per}\n"));
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hujson_comments_and_trailing_commas_parse() {
        let text = r#"{
            // a comment
            "grants": [
                {"src": ["a"], "dst": ["b"], "ip": ["tcp:22"],}, /* block */
            ],
        }"#;
        let doc = parse_policy(text).unwrap_or(Value::Null);
        assert_eq!(doc["grants"].as_array().map(Vec::len), Some(1));
    }

    #[test]
    fn canonical_form_is_sorted_and_compact() {
        let doc = json!({"b": 1, "a": {"d": 2, "c": 3}});
        assert_eq!(
            canonical(&doc).unwrap_or_default(),
            r#"{"a":{"c":3,"d":2},"b":1}"#
        );
    }

    #[test]
    fn the_baseline_passes() {
        assert!(evaluate(&base_policy()).ok());
    }

    #[test]
    fn a_dst_wildcard_is_refused() {
        let doc = mutate(&base_policy(), |d| {
            grant(d, 0)["dst"] = json!(["*"]);
        });
        assert!(evaluate(&doc).findings.iter().any(|f| f.rule == "WILDCARD"));
    }

    #[test]
    fn a_lost_test_is_a_counter_decrease() {
        let base = base_policy();
        let lock = lock_for(&base).unwrap_or_default();
        let doc = mutate(&base, |d| {
            if let Some(tests) = d["tests"].as_array_mut() {
                tests.pop();
            }
        });
        let report = check_texts(
            &serde_json::to_string(&doc).unwrap_or_default(),
            Some(&lock),
        );
        assert!(
            report
                .map(|r| r.findings.iter().any(|f| f.rule == "COUNTER"))
                .unwrap_or(false)
        );
    }

    fn judge(doc: &Value) -> Report {
        evaluate_inner(doc, &MemberReach::default(), &None)
    }

    #[test]
    fn member_reach_passes_on_the_v6_fixture() {
        assert!(judge(&member_reach_fixture()).ok());
    }

    #[test]
    fn member_reach_refuses_a_member_cut_and_names_the_destination() {
        let cut = mutate(&member_reach_fixture(), |d| {
            grant(d, 1)["src"] = json!(["psicopompo"]);
        });
        let report = judge(&cut);
        assert!(!report.ok());
        assert!(
            report
                .findings
                .iter()
                .any(|f| { f.rule == "MEMBER-REACH" && f.message.contains("kavure:8443") })
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| { f.rule == "MEMBER-REACH" && f.message.contains("ybyra:443") })
        );
    }

    #[test]
    fn member_reach_restores_cleanly() {
        let base = member_reach_fixture();
        let cut = mutate(&base, |d| {
            grant(d, 1)["src"] = json!(["psicopompo"]);
        });
        assert!(!judge(&cut).ok());
        assert!(judge(&base).ok());
    }

    #[test]
    fn member_reach_does_not_accept_an_autogroup_test_src() {
        let doc = mutate(&member_reach_fixture(), |d| {
            d["tests"][0]["src"] = json!("autogroup:member");
        });
        let report = judge(&doc);
        assert!(
            report
                .findings
                .iter()
                .any(|f| { f.rule == "MEMBER-REACH" && f.message.contains("tests") })
        );
        // The grants are untouched: only the assertion is missing.
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.message.contains("no grant"))
        );
    }

    #[test]
    fn member_reach_does_not_accept_a_tag_only_grant() {
        let doc = mutate(&member_reach_fixture(), |d| {
            grant(d, 1)["src"] = json!(["tag:edge"]);
        });
        let report = judge(&doc);
        assert!(
            report
                .findings
                .iter()
                .any(|f| { f.rule == "MEMBER-REACH" && f.message.contains("kavure:8443") })
        );
    }

    #[test]
    fn member_reach_fails_closed_on_an_empty_set() {
        let doc = member_reach_fixture();
        let empty = MemberReach {
            destinations: Vec::new(),
            allow_empty: false,
        };
        let report = evaluate_inner(&doc, &empty, &None);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == "MEMBER-REACH" && f.message.contains("checks nothing"))
        );
        let allowed = MemberReach {
            destinations: Vec::new(),
            allow_empty: true,
        };
        assert!(evaluate_inner(&doc, &allowed, &None).ok());
    }

    #[test]
    fn member_reach_reads_the_lock_table() {
        let doc = member_reach_fixture();
        let policy = serde_json::to_string(&doc).unwrap_or_default();
        let lock = format!(
            "{}# member-reach kavure:8443\n",
            lock_for(&doc).unwrap_or_default()
        );
        assert!(
            check_texts(&policy, Some(&lock))
                .map(|r| r.ok())
                .unwrap_or(false)
        );
        let none = format!(
            "{}# member-reach none\n",
            lock_for(&doc).unwrap_or_default()
        );
        assert!(
            check_texts(&policy, Some(&none))
                .map(|r| r.findings.iter().any(|f| f.rule == "MEMBER-REACH"))
                .unwrap_or(false)
        );
    }

    #[test]
    fn member_destination_parse_refuses_junk() {
        assert_eq!(
            MemberDestination::parse("kavure:8443"),
            Ok(MemberDestination {
                host: "kavure".to_string(),
                port: 8443
            })
        );
        assert!(MemberDestination::parse("kavure").is_err());
        assert!(MemberDestination::parse("kavure:notaport").is_err());
        assert!(MemberDestination::parse(":443").is_err());
    }
}
