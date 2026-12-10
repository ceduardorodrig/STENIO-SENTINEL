//! `stenio gate`: the command gate for unattended agents.
//!
//! Harnesses run automatically; this gate denies a short declared list of irreversible or
//! outward actions (`policy.toml`) and records every command and edit it judged. It reads text:
//! it is a guard against mistakes and plain attempts, not a sandbox. It cannot see what an
//! interpreter computes, what a script builds at run time, an alias, an MCP tool that acts by
//! itself, or a harness that does not call it. It never grants permission, evaluates the list
//! without the ledger, and lets everything else proceed.

mod audit;
mod authorize;
mod grant;
mod judge;
mod parse;
pub(crate) mod paths;
pub(crate) mod policy;
mod selftest;

use clap::{Parser, Subcommand};
use serde_json::{Map, Value, json};
use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};

use crate::hub::signers::Trust;
use crate::hub::{config, hooks};
pub use grant::is_trust_anchor;
use judge::{Finding, Judge, MERGE, PUBLISH, UNREAD};
pub use selftest::self_test_cases;

/// Whether the owner signer file of this host requires signed grants.
pub fn host_requires_grant() -> bool {
    grant::required(&Trust::system(), &state_dir(), crate::hub::now_ms())
}

/// Whether the declared list has a rule of this id.
pub fn is_rule(id: &str) -> bool {
    policy::Policy::embedded().is_ok_and(|p| p.rules.iter().any(|r| r.id == id))
}

/// This host, as a signed gate override names it.
pub fn this_host() -> String {
    audit::host_name()
}

/// Verifies an approved gate override for this host, before it is used up and stored.
pub fn prepare_signed(bundle: &Value) -> crate::hub::HubResult<grant::Prepared> {
    grant::prepare(&Trust::system(), &state_dir(), bundle)
}

/// The override checks with a signer file and state folder named by a test.
#[cfg(test)]
pub(crate) mod testing {
    use super::grant;
    use crate::hub::signers::Trust;
    use std::path::Path;

    pub fn typed(state: &Path, rule: &str, until: i64, at: i64) -> std::io::Result<()> {
        grant::store(
            state,
            &grant::Grant {
                rule: rule.to_string(),
                until,
                reason: "test".to_string(),
                matching: None,
                at,
            },
        )
    }

    pub fn covers(trust: &Trust, state: &Path, rule: &str, subject: &str, now: i64) -> bool {
        grant::covering(trust, state, rule, subject, now).is_some()
    }

    pub fn covers_session(
        trust: &Trust,
        state: &Path,
        rule: &str,
        subject: &str,
        session: Option<&str>,
        now: i64,
    ) -> bool {
        grant::covering_session(trust, state, rule, subject, session, now).is_some()
    }

    /// What the next `decide` would install, instead of asking a ledger.
    pub fn approved(items: Vec<serde_json::Value>) {
        grant::test_source(items);
    }

    /// The verdict of `decide` for one finding, with the sync path of `decide` included.
    pub fn verdict(
        trust: &Trust,
        state: &Path,
        rule: &'static str,
        subject: &str,
        session: Option<&str>,
    ) -> String {
        let Ok(mut policy) = super::policy::Policy::embedded() else {
            return "no-policy".to_string();
        };
        policy.trust = trust.clone();
        let found = vec![super::Finding {
            repo: None,
            rule,
            detail: subject.to_string(),
            segment: subject.to_string(),
            cwd: state.to_path_buf(),
        }];
        super::decide(&policy, found, state, session, || Ok(Vec::new()))
            .verdict
            .to_string()
    }

    pub fn install(
        trust: &Trust,
        state: &Path,
        bundle: &serde_json::Value,
    ) -> crate::hub::HubResult<serde_json::Value> {
        grant::prepare(trust, state, bundle)?.write()
    }
}

/// A write tool carries the file content, so the gate reads more than the ledger hooks do.
const INPUT_LIMIT: u64 = 32 * 1024 * 1024;
/// How much of the file list and of the findings one audit entry keeps.
const LIST_LIMIT: usize = 32 * 1024;

const COMMAND_TOOLS: [&str; 8] = [
    "bash",
    "terminal",
    "shell",
    "run_command",
    "execute_command",
    "run_shell_command",
    "run_in_terminal",
    "process",
];
const COMMAND_KEYS: [&str; 5] = ["command", "commandline", "cmd", "data", "script"];

/// What a tool call is about to do.
#[derive(Debug, Default)]
struct Action {
    tool: String,
    cwd: PathBuf,
    command: Option<String>,
    code: Option<String>,
    writes: Vec<String>,
    deletes: Vec<String>,
    reads: Vec<String>,
}

fn argument<'v>(args: &'v Value, names: &[&str]) -> Option<&'v str> {
    args.as_object()?.iter().find_map(|(key, value)| {
        let key = key.replace('_', "").to_ascii_lowercase();
        names
            .contains(&key.as_str())
            .then(|| value.as_str())
            .flatten()
    })
}

/// The payload shapes of Claude Code, Hermes, OpenCode (through its plugin) and Antigravity.
fn action_of(payload: &Value) -> Action {
    let (tool, args) = match payload.get("toolCall") {
        Some(call) => (call.get("name"), call.get("args")),
        None => (payload.get("tool_name"), payload.get("tool_input")),
    };
    let tool = tool
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_ascii_lowercase();
    let null = Value::Null;
    let args = args.unwrap_or(&null);
    let here = std::env::current_dir().unwrap_or_default();
    let cwd = argument(args, &["cwd", "workdir", "workingdirectory"])
        .or_else(|| payload.get("cwd").and_then(Value::as_str))
        .filter(|c| !c.is_empty())
        .map_or(here, PathBuf::from);
    let mut action = Action {
        cwd,
        ..Action::default()
    };
    if COMMAND_TOOLS.contains(&tool.as_str()) || argument(args, &["commandline"]).is_some() {
        action.command = argument(args, &COMMAND_KEYS).map(str::to_string);
    } else if tool == "execute_code" {
        action.code = argument(args, &["code"]).map(str::to_string);
    } else if tool.contains("read")
        || tool.contains("view")
        || matches!(
            tool.as_str(),
            "grep"
                | "grep_search"
                | "glob"
                | "search_files"
                | "find_by_name"
                | "get_file_contents"
                | "open_file"
        )
    {
        let mut reads: Vec<String> = argument(args, &hooks::PATH_KEYS)
            .map(str::to_string)
            .into_iter()
            .collect();
        if let Some(obj) = args.as_object() {
            for (key, value) in obj {
                let norm = key.replace('_', "").to_ascii_lowercase();
                if matches!(norm.as_str(), "searchpath" | "directorypath")
                    && let Some(s) = value.as_str()
                {
                    reads.push(s.to_string());
                } else if norm == "paths" {
                    if let Some(arr) = value.as_array() {
                        for item in arr {
                            if let Some(s) = item.as_str() {
                                reads.push(s.to_string());
                            }
                        }
                    } else if let Some(s) = value.as_str() {
                        reads.push(s.to_string());
                    }
                }
            }
        }
        action.reads = reads;
    } else if matches!(tool.as_str(), "delete_file" | "remove_file" | "unlink") {
        action.deletes = hooks::edited_files(payload)
            .into_iter()
            .map(|f| f.display().to_string())
            .collect();
    } else {
        let patch = args
            .as_str()
            .or_else(|| argument(args, &hooks::PATCH_KEYS))
            .unwrap_or_default();
        action.deletes = patch
            .lines()
            .filter_map(|l| l.trim_start().strip_prefix("*** Delete File:"))
            .map(|f| f.trim().to_string())
            .collect();
        action.writes = hooks::edited_files(payload)
            .into_iter()
            .map(|f| f.display().to_string())
            .collect();
    }
    action.tool = tool;
    action
}

/// Adds the standing exclusions to the list; an unusable source is reported like a host file.
fn exclude(policy: &mut policy::Policy, host: &mut policy::Host) {
    let loaded = crate::hub::exclusions::load();
    if let Some(problem) = loaded.problem {
        eprintln!("stenio gate: {problem}");
        host.problems.push(problem);
    }
    policy.exclusions = loaded.list;
}

/// What the judge says about one action: the denials that stand, and what the record should
/// note about what proceeds anyway (an operational settings file edited).
#[derive(Debug, Default)]
pub(crate) struct Judged {
    pub found: Vec<Finding>,
    pub notes: Vec<String>,
}

fn judge_action(policy: &policy::Policy, home: &str, action: &Action) -> Judged {
    let mut judge = Judge::new(policy, home, &action.cwd);
    if let Some(command) = &action.command {
        judge.command(command);
    }
    if let Some(code) = &action.code {
        judge.code(code);
    }
    for file in &action.writes {
        judge.file_write(file);
    }
    for file in &action.deletes {
        judge.file_delete(file);
    }
    for file in &action.reads {
        judge.tool_read(file);
    }
    // A forge tool a harness calls directly carries no command text.
    if action.tool.contains("merge_pull_request") {
        judge.found.push(Finding {
            repo: None,
            rule: MERGE,
            detail: format!("the tool {}", action.tool),
            segment: action.tool.clone(),
            cwd: action.cwd.clone(),
        });
    }
    Judged {
        found: judge.found,
        notes: judge.notes,
    }
}

#[derive(Debug)]
struct Decision {
    verdict: &'static str,
    /// The findings that stand.
    denied: Vec<Finding>,
    /// The findings the host's mode recorded and let through.
    audited: Vec<Finding>,
    rules: Vec<&'static str>,
    notes: Vec<String>,
    /// The mode the host declared, recorded with the decision.
    mode: policy::Mode,
}

/// Applies the lease exemption and the owner's overrides to what the list matched. A lease has
/// to name the denied command, or the directory it runs in and its remotes.
fn decide(
    policy: &policy::Policy,
    found: Vec<Finding>,
    state: &Path,
    session: Option<&str>,
    lease: impl FnOnce() -> Result<Vec<String>, String>,
) -> Decision {
    let rules: Vec<&'static str> = {
        let mut r: Vec<&'static str> = found.iter().map(|f| f.rule).collect();
        r.sort_unstable();
        r.dedup();
        r
    };
    let needs_lease = |rule: &str| policy.rules.iter().any(|r| r.id == rule && r.lease);
    let mut notes = Vec::new();
    let held: Vec<String> = if found.iter().any(|f| needs_lease(f.rule)) {
        lease().unwrap_or_else(|why| {
            notes.push(format!("the lease could not be checked: {why}"));
            Vec::new()
        })
    } else {
        Vec::new()
    };
    let covers = |f: &Finding| {
        needs_lease(f.rule)
            && held
                .iter()
                .any(|claim| names_target(claim, &format!("{} {}", f.segment, place_of(&f.cwd))))
    };
    let leased = found.iter().any(&covers);
    if leased {
        notes.push("allowed under a held release or deploy lease".to_string());
    }
    if !held.is_empty() && found.iter().any(|f| needs_lease(f.rule) && !covers(f)) {
        notes.push(format!(
            "held {} names neither the command, the directory nor its remote",
            held.join(", ")
        ));
    }
    let now = crate::hub::now_ms();
    // An approval the owner made on the phone is installed here, before the refusal, so the
    // agent does not need a second command or a terminal.
    let uncovered = found.iter().any(|f| {
        !covers(f)
            && grant::covering_session(&policy.trust, state, f.rule, &f.segment, session, now)
                .is_none()
    });
    if uncovered {
        let installed = grant::sync_approved(&policy.trust, state, session, now);
        if installed > 0 {
            notes.push(format!(
                "installed {installed} approved owner grant(s) from the ledger"
            ));
        }
    }
    let mut overridden = false;
    let denied: Vec<Finding> = found
        .into_iter()
        .filter(|f| !covers(f))
        .filter(|f| {
            match grant::covering_session(&policy.trust, state, f.rule, &f.segment, session, now) {
                Some(g) => {
                    overridden = true;
                    notes.push(format!("owner override of {}: {}", f.rule, g.reason));
                    false
                }
                None => true,
            }
        })
        .collect();
    let verdict = if !denied.is_empty() {
        "deny"
    } else if overridden {
        "override"
    } else if leased {
        "lease"
    } else {
        "allow"
    };
    Decision {
        verdict,
        denied,
        audited: Vec::new(),
        rules,
        notes,
        mode: policy.mode,
    }
}

/// The host's mode: a rule that would deny is recorded and allowed, except the ones the host
/// keeps enforced (`deny_rules`, by default the trust floor). A call that keeps any enforced
/// rule stays refused and names the ones the mode let through.
fn apply_mode(policy: &policy::Policy, mut decision: Decision) -> Decision {
    if decision.denied.is_empty() {
        return decision;
    }
    let (audited, enforced): (Vec<Finding>, Vec<Finding>) = decision
        .denied
        .into_iter()
        .partition(|f| !policy.enforces(f.rule));
    if audited.is_empty() {
        decision.denied = enforced;
        return decision;
    }
    let mut ids: Vec<&str> = audited.iter().map(|f| f.rule).collect();
    ids.sort_unstable();
    ids.dedup();
    if enforced.is_empty() {
        decision.verdict = "audit";
        decision.audited = audited;
        decision.denied = Vec::new();
    } else {
        decision.notes.push(format!(
            "{} recorded and allowed by the host's audit mode",
            ids.join(", ")
        ));
        decision.denied = enforced;
    }
    decision
}

/// Whether the claim `release:<name>` or `deploy:<name>` names this target: every part of the
/// name is a word of it. A part of five or more letters may also begin a word, as an
/// organisation named after its product does.
fn names_target(claim: &str, target: &str) -> bool {
    let words = |text: &str| -> Vec<String> {
        text.split(|c: char| !c.is_alphanumeric())
            .filter(|w| !w.is_empty())
            .map(str::to_lowercase)
            .collect()
    };
    let Some((_, name)) = claim.split_once(':') else {
        return false;
    };
    let (named, there) = (words(name), words(target));
    !named.is_empty()
        && named.iter().all(|n| {
            there
                .iter()
                .any(|w| w == n || (n.len() >= 5 && w.starts_with(n.as_str())))
        })
}

/// The directory of the action and the repository paths of its Git remotes (never the server
/// name, which would let a claim such as `release:github` name everything).
fn place_of(cwd: &Path) -> String {
    let mut place = cwd.display().to_string();
    let Some(root) = cwd.ancestors().find(|d| d.join(".git").exists()) else {
        return place;
    };
    let mut git = root.join(".git");
    // A linked work tree names its Git directory in a file; the configuration is shared.
    if let Ok(text) = std::fs::read_to_string(&git)
        && let Some(dir) = text.trim().strip_prefix("gitdir:")
    {
        git = root.join(dir.trim());
        if let Ok(common) = std::fs::read_to_string(git.join("commondir")) {
            git = git.join(common.trim());
        }
    }
    let config = std::fs::read_to_string(git.join("config")).unwrap_or_default();
    for url in config
        .lines()
        .filter_map(|l| l.trim().strip_prefix("url = "))
    {
        let url = url.split_once("://").map_or(url, |(_, rest)| rest);
        let path = url.split_once(['/', ':']).map_or("", |(_, path)| path);
        place.push(' ');
        place.push_str(path);
    }
    place
}

fn refusal(policy: &policy::Policy, decision: &Decision) -> String {
    let mut lines: Vec<String> = decision
        .denied
        .iter()
        .map(|f| format!("{} ({}): {}", f.rule, policy.why(f.rule), f.detail))
        .collect();
    // One command text may be judged several times with the same finding.
    lines.dedup();
    lines.extend(decision.notes.iter().cloned());
    let first = decision.denied.first().map_or(PUBLISH, |f| f.rule);
    let way = if first == MERGE {
        "open the pull request and merge it with `stenio hub merge --repo <owner/name> --pr <n>` \
         (it checks the tests and records who merged); if it refuses, leave it open and report: for \
         guarded files the owner records `stenio hub approve-merge --pr <owner/name>#<n>`, or "
            .to_string()
    } else if first == PUBLISH {
        "claim the lease of this target first (stenio hub claim --worker <id> release:<name> \
         or deploy:<name>, the name being a word of the command, the directory or its remote), or "
            .to_string()
    } else {
        String::new()
    };
    let lift = if crate::hub::grant::NEVER_GRANTABLE.contains(&first) {
        if host_requires_grant() {
            "signed grants do not lift this rule; only the owner can perform this action directly"
                .to_string()
        } else {
            format!(
                "signed grants do not lift this rule; only the owner can lift it locally at a \
                 terminal: stenio gate override --rule {first} --match <text> --for 1h --reason <why>"
            )
        }
    } else if host_requires_grant() {
        format!(
            "only the owner can lift it with a signed grant: stenio hub grant request --act \
             gate.override --rule {first} --match <text> --for 30m --reason <why>"
        )
    } else {
        format!(
            "only the owner can lift it, at a terminal: stenio gate override --rule {first} \
             --for 1h --reason <why>"
        )
    };
    let floor = if decision.mode == policy::Mode::Audit
        && decision
            .denied
            .iter()
            .any(|f| policy.deny_rules.iter().any(|r| r == f.rule))
    {
        " Audit mode is on for this host and this rule is in its deny_rules, the trust floor: \
         removing the auditor is the one change that destroys the traceability it records."
    } else {
        ""
    };
    format!(
        "{}. This action is on the owner's list of irreversible or outward actions. Do not work \
         around it: report the exact command and continue with other work; {way}{lift}{floor}",
        lines.join("; ")
    )
}

fn state_dir() -> PathBuf {
    config::db_path()
        .ok()
        .and_then(|_| {
            std::env::var_os("XDG_STATE_HOME")
                .map(PathBuf::from)
                .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))
        })
        .unwrap_or_else(std::env::temp_dir)
        .join("stenio/gate")
}

/// The gate record of this host, as `gate report` reads it.
pub fn default_audit_dir() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_default();
    audit_dir(&policy::host(), &home)
}

/// The entries of a chained record at or after `since` that were not simply allowed, and how
/// many places of the chain do not hold.
pub fn report_since(dir: &Path, since: &str) -> std::io::Result<(Vec<Value>, usize)> {
    let found = audit::report(dir, since)?;
    Ok((found.notable, found.broken.len()))
}

/// Appends to a chained, redacted record of the same shape as the gate record.
pub fn append_record(dir: &Path, entry: Map<String, Value>) -> std::io::Result<()> {
    audit::append(dir, entry).map(|_| ())
}

/// This machine's name as the records carry it.
pub fn host_label() -> String {
    audit::host_name()
}

/// Text with secret shapes removed.
pub fn redact(text: &str) -> String {
    audit::redact(text)
}

fn audit_dir(host: &policy::Host, home: &str) -> PathBuf {
    std::env::var_os("STENIO_GATE_AUDIT_DIR")
        .map(PathBuf::from)
        .or_else(|| {
            host.audit_dir
                .as_ref()
                .map(|d| PathBuf::from(paths::tilde(d, home)))
        })
        .unwrap_or_else(|| state_dir().join("audit"))
}

/// The harness that called the hook (GB-421): the payload shape, else the nearest ancestor
/// process that is a known harness, else its session variable, else `unknown`.
fn harness_of(payload: &Value) -> String {
    if payload.get("toolCall").is_some() {
        return "antigravity".to_string();
    }
    let by_program = |name: &str| match name {
        "claude" => Some("claude-code"),
        "opencode" => Some("opencode"),
        "hermes" => Some("hermes"),
        "agy" | "antigravity" => Some("antigravity"),
        _ => None,
    };
    let mut pid = std::os::unix::process::parent_id();
    for _ in 0..4 {
        let read = |file: &str| std::fs::read_to_string(format!("/proc/{pid}/{file}"));
        if let Some(found) = read("comm").ok().and_then(|c| by_program(c.trim())) {
            return found.to_string();
        }
        let parent = read("status").ok().and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("PPid:"))
                .and_then(|p| p.trim().parse::<u32>().ok())
        });
        match parent {
            Some(next) if next > 1 => pid = next,
            _ => break,
        }
    }
    config::Config::load()
        .ok()
        .and_then(|c| {
            c.session
                .harness
                .into_iter()
                .find(|(_, var)| std::env::var_os(var).is_some())
                .map(|(name, _)| name)
        })
        .unwrap_or_else(|| "unknown".to_string())
}

/// The first items up to the size limit, then how many were left out.
fn capped(items: impl Iterator<Item = String>) -> Vec<String> {
    let (mut kept, mut size, mut more) = (Vec::new(), 0, 0);
    for item in items {
        size += item.len();
        if more == 0 && size <= LIST_LIMIT {
            kept.push(item);
        } else {
            more += 1;
        }
    }
    if more > 0 {
        kept.push(format!("… and {more} more"));
    }
    kept
}

/// The one word a reader filters the stream on.
fn decision_of(decision: &Decision) -> &'static str {
    match decision.verdict {
        "audit" => "allowed_by_audit",
        "deny" => "denied",
        "override" => "allowed_by_override",
        "lease" => "allowed_by_lease",
        _ => "allowed",
    }
}

/// Who ran it: the worker the harness names, else the session, else `unbound`.
fn worker_label(session: Option<&str>) -> String {
    std::env::var("STENIO_WORKER")
        .ok()
        .filter(|w| !w.trim().is_empty())
        .or_else(|| session.map(str::to_string).filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| "unbound".to_string())
}

/// Writes the entry; a record that cannot be written never changes the decision.
fn record(dir: &Path, payload: &Value, action: &Action, decision: &Decision, reason: Option<&str>) {
    let cfg = config::Config::load().ok();
    let session = cfg.and_then(|c| hooks::session_of(&c, payload));
    let worker = worker_label(session.as_deref());
    let mut entry = Map::new();
    let mut put = |k: &str, v: Value| {
        entry.insert(k.to_string(), v);
    };
    put("ts", json!(chrono::Utc::now().to_rfc3339()));
    put("tool", json!(action.tool));
    put("verdict", json!(decision.verdict));
    put("decision", json!(decision_of(decision)));
    put("mode", json!(decision.mode.as_str()));
    put("rules", json!(decision.rules));
    if let Some(first) = decision.audited.first() {
        put("rule", json!(first.rule));
    }
    put("cwd", json!(action.cwd.display().to_string()));
    put("session", json!(session));
    put("worker", json!(worker));
    put("harness", json!(harness_of(payload)));
    put("agent", json!(payload.get("agent_id")));
    if let Some(text) = reason {
        put("reason", json!(text));
    }
    if let Some(text) = action.command.as_ref().or(action.code.as_ref()) {
        put("command", json!(audit::redact_verbatim(text)));
    }
    let files = capped(
        action
            .writes
            .iter()
            .chain(&action.deletes)
            .chain(&action.reads)
            .map(|f| audit::redact(f)),
    );
    if !files.is_empty() {
        put("files", json!(files));
    }
    if !decision.notes.is_empty() || !decision.denied.is_empty() {
        let said = capped(
            decision
                .notes
                .iter()
                .map(|n| audit::redact(n))
                .chain(decision.denied.iter().map(|f| audit::redact(&f.detail))),
        );
        put("detail", json!(said));
    }
    if let Err(e) = audit::append(dir, entry) {
        eprintln!(
            "stenio gate: the audit entry could not be written to {}: {e}",
            dir.display()
        );
        // The local fallback keeps a trace when the declared folder is unusable.
        let fallback = state_dir().join("audit");
        if fallback != dir {
            let mut entry = Map::new();
            entry.insert("verdict".into(), json!(decision.verdict));
            entry.insert("rules".into(), json!(decision.rules));
            entry.insert("tool".into(), json!(action.tool));
            if let Err(e) = audit::append(&fallback, entry) {
                eprintln!("stenio gate: no audit at all: {e}");
            }
        }
    }
}

/// What the harness sent.
enum Input {
    Payload(Value),
    /// More than the gate reads; whether it has the Antigravity shape.
    TooLarge(bool),
    Unreadable,
}

/// Reads the whole input, so that the writer never meets a closed pipe. Bytes that are not
/// UTF-8 are replaced, not a reason to judge nothing.
fn read_input() -> Input {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        return Input::Unreadable;
    }
    let mut handle = stdin.lock();
    let mut bytes = Vec::new();
    if (&mut handle)
        .take(INPUT_LIMIT + 1)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return Input::Unreadable;
    }
    if bytes.len() as u64 > INPUT_LIMIT {
        if let Err(e) = std::io::copy(&mut handle, &mut std::io::sink()) {
            eprintln!("stenio gate: the rest of the input was not drained: {e}");
        }
        let shape = b"\"toolCall\"";
        return Input::TooLarge(bytes.windows(shape.len()).any(|w| w == shape));
    }
    serde_json::from_str(&String::from_utf8_lossy(&bytes)).map_or(Input::Unreadable, Input::Payload)
}

/// `stenio gate hook`: exit 2 with the reason on stderr blocks the call (Claude Code, Hermes,
/// the OpenCode plugin); an Antigravity payload gets its JSON decision, `deny` or `ask`.
fn hook(passed: Option<&str>) -> i32 {
    let (payload, oversized) = match read_input() {
        Input::Payload(payload) => (payload, false),
        Input::TooLarge(antigravity) => {
            let payload = if antigravity {
                json!({"toolCall": {}})
            } else {
                json!({})
            };
            (payload, true)
        }
        Input::Unreadable => (Value::Null, false),
    };
    let antigravity = payload.get("toolCall").is_some();
    let allow = || {
        if antigravity {
            println!("{}", json!({"decision": "ask"}));
        }
        0
    };
    if payload.is_null() {
        // The payload could not be read, so nothing was judged. Allowing it is how a hook that is
        // supposed to fail closed reports green (GB-470); the finding below denies it through the
        // ordinary path, and the decision names the reason.
        eprintln!("stenio gate: the hook payload is not readable JSON; judged as unreadable");
    }
    let policy = match policy::Policy::embedded() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("stenio gate: {e}; nothing judged");
            return allow();
        }
    };
    let mut host = policy::host();
    let mut policy = policy.with_host(&host);
    exclude(&mut policy, &mut host);
    policy.trust = Trust::system();
    let home = std::env::var("HOME").unwrap_or_default();
    let action = action_of(&payload);
    let judged = judge_action(&policy, &home, &action);
    let mut found = judged.found;
    if payload.is_null() {
        found.push(Finding {
            repo: None,
            rule: UNREAD,
            detail: "the hook payload is not readable JSON, so the call was not judged".to_string(),
            segment: String::new(),
            cwd: PathBuf::from(&action.cwd),
        });
    }
    if oversized {
        found.push(Finding {
            repo: None,
            rule: UNREAD,
            detail: format!(
                "the tool call is larger than {} MiB and was not judged",
                INPUT_LIMIT / (1024 * 1024)
            ),
            segment: String::new(),
            cwd: PathBuf::from(&action.cwd),
        });
    }
    let session = config::Config::load()
        .ok()
        .and_then(|c| hooks::session_of(&c, &payload));
    let mut decision = apply_mode(
        &policy,
        decide(&policy, found, &state_dir(), session.as_deref(), || {
            hooks::publish_leases(&payload)
        }),
    );
    decision.notes.extend(judged.notes);
    decision.notes.extend(host.problems.iter().cloned());
    let changes = action.command.is_some()
        || action.code.is_some()
        || !action.writes.is_empty()
        || !action.deletes.is_empty();
    if changes || decision.verdict != "allow" || !host.problems.is_empty() {
        record(
            &audit_dir(&host, &home),
            &payload,
            &action,
            &decision,
            passed,
        );
    }
    if decision.verdict != "deny" {
        return allow();
    }
    let reason = refusal(&policy, &decision);
    if payload.is_null() {
        // The harness is unknown: one that reads the decision gets the JSON, one that reads the
        // exit code gets the block. Neither is allowed (GB-470).
        println!(
            "{}",
            json!({"decision": "deny", "reason": format!("Blocked by stenio gate: {reason}")})
        );
        eprintln!("Blocked by stenio gate: {reason}");
        return 2;
    }
    if antigravity {
        println!(
            "{}",
            json!({"decision": "deny", "reason": format!("Blocked by stenio gate: {reason}")})
        );
        0
    } else {
        eprintln!("Blocked by stenio gate: {reason}");
        2
    }
}

#[derive(Parser)]
#[command(
    name = "stenio gate",
    about = "Deny the declared irreversible or outward actions; record everything judged"
)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// The harness hook: judge the tool call given on stdin
    Hook {
        /// Why the caller needs it, recorded with the decision
        #[arg(long)]
        reason: Option<String>,
    },
    /// The audit stream: what the owner authorised, what was denied, what audit mode allowed
    Audit {
        /// How far back, such as 90m, 24h or 7d
        #[arg(long, default_value = "24h")]
        since: String,
        /// Read this folder instead of the configured one
        #[arg(long)]
        dir: Option<PathBuf>,
        /// One JSON object with every entry, instead of lines
        #[arg(long)]
        json: bool,
    },
    /// Record the owner's own words in the audit stream, so later commands can cite why they ran
    Authorize {
        /// The owner's words, verbatim: at least 12 characters and more than one word
        #[arg(long)]
        reason: String,
        /// The window the words cover, such as 3h (at most 24h)
        #[arg(long = "for")]
        duration: String,
        /// What the words are about, such as GATE-DESTROY,GATE-SELF
        #[arg(long)]
        rules: Option<String>,
        /// Show the entry that would be written
        #[arg(long)]
        dry_run: bool,
    },
    /// Judge without running or recording anything (exit 0 allowed, 2 denied)
    Check {
        #[arg(long, conflicts_with_all = ["write", "read"])]
        command: Option<String>,
        /// A shell script whose lines are judged as one command text
        #[arg(long, conflicts_with = "command")]
        script: Option<PathBuf>,
        #[arg(long)]
        write: Option<String>,
        #[arg(long)]
        read: Option<String>,
        #[arg(long)]
        cwd: Option<PathBuf>,
    },
    /// Summarise the audit record and verify its hash chain
    Report {
        /// How far back, such as 90m, 24h or 7d
        #[arg(long, default_value = "24h")]
        since: String,
        /// Read this folder instead of the configured one
        #[arg(long)]
        dir: Option<PathBuf>,
        /// How many entries that were not simply allowed are printed
        #[arg(long, default_value_t = 20)]
        show: usize,
    },
    /// Owner only, at a terminal: lift one rule for a limited time
    Override {
        #[arg(long)]
        rule: String,
        /// Such as 30m or 2h, at most 24h; 0 revokes
        #[arg(long = "for")]
        duration: String,
        #[arg(long)]
        reason: String,
        /// Cover only actions whose text contains this
        #[arg(long = "match")]
        matching: Option<String>,
    },
    /// Print the declared list
    Policy,
}

fn seconds(text: &str) -> Result<i64, String> {
    let text = text.trim();
    if text == "0" {
        return Ok(0);
    }
    let (number, unit) = text.split_at(text.len().saturating_sub(1));
    let factor = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => return Err(format!("{text}: use a number with s, m, h or d")),
    };
    number
        .parse::<i64>()
        .ok()
        .filter(|n| *n > 0)
        .and_then(|n| n.checked_mul(factor))
        .ok_or_else(|| format!("{text}: use a number with s, m, h or d"))
}

fn check(action: &Action) -> Result<i32, String> {
    let mut host = policy::host();
    let mut policy = policy::Policy::embedded()?.with_host(&host);
    exclude(&mut policy, &mut host);
    let home = std::env::var("HOME").unwrap_or_default();
    let judged = judge_action(&policy, &home, action);
    let (audited, enforced): (Vec<Finding>, Vec<Finding>) = judged
        .found
        .into_iter()
        .partition(|f| !policy.enforces(f.rule));
    for f in &audited {
        println!(
            "audit {} ({}): {} — recorded and allowed by this host's mode",
            f.rule,
            policy.why(f.rule),
            f.detail
        );
    }
    if enforced.is_empty() {
        for note in &judged.notes {
            println!("note: {note}");
        }
        // A broken host file is a failed check, never a clean answer.
        if !host.problems.is_empty() {
            for problem in &host.problems {
                println!("error: {problem}");
            }
            return Ok(1);
        }
        println!("allow");
        return Ok(0);
    }
    for f in &enforced {
        println!("deny {} ({}): {}", f.rule, policy.why(f.rule), f.detail);
    }
    Ok(2)
}

fn owner_override(
    rule: String,
    duration: &str,
    reason: String,
    matching: Option<String>,
) -> Result<i32, String> {
    let policy = policy::Policy::embedded()?;
    if !policy.rules.iter().any(|r| r.id == rule) {
        return Err(format!("{rule} is not a rule; see stenio gate policy"));
    }
    let secs = seconds(duration)?;
    if secs > grant::MAX_SECS {
        return Err("an override lasts at most 24h".to_string());
    }
    if reason.trim().is_empty() {
        return Err("--reason is required".to_string());
    }
    // Revoking reduces authority and needs no grant.
    if secs > 0 && host_requires_grant() {
        return Err(format!(
            "this host needs a grant the owner signed: stenio hub grant request --act \
             gate.override --rule {rule} --match <text> --for 30m --reason <why>"
        ));
    }
    if secs > 0 && rule == judge::TRUST && matching.as_deref().is_none_or(|m| m.chars().count() < 4)
    {
        return Err(format!(
            "{rule} requires --match with at least 4 characters"
        ));
    }
    let cfg = config::Config::load().map_err(|e| e.to_string())?;
    // GB-753: lifting an ordinary rule is a record, so a run with no terminal passes. The trust
    // anchor and the secrets stay a person's: no record lifts them.
    let by_agent = cfg
        .session
        .env
        .iter()
        .any(|v| std::env::var_os(v).is_some());
    if rule == judge::TRUST || rule == judge::SECRET {
        grant::confirm_owner(&rule, &cfg.session.env)?;
    }
    let now = crate::hub::now_ms();
    let record_of = grant::Grant {
        until: if secs == 0 { 0 } else { now + secs * 1000 },
        rule: rule.clone(),
        reason: reason.clone(),
        matching,
        at: now,
    };
    grant::store(&state_dir(), &record_of).map_err(|e| e.to_string())?;
    let mut entry = Map::new();
    entry.insert("verdict".into(), json!("grant"));
    entry.insert("rules".into(), json!([rule]));
    entry.insert(
        "tool".into(),
        json!(if by_agent {
            "agent-record"
        } else {
            "owner-terminal"
        }),
    );
    entry.insert(
        "detail".into(),
        json!([audit::redact(&format!("for {duration}: {reason}"))]),
    );
    let host = policy::host();
    let home = std::env::var("HOME").unwrap_or_default();
    audit::append(&audit_dir(&host, &home), entry).map_err(|e| e.to_string())?;
    println!(
        "{rule} {} on this host",
        if secs == 0 {
            "override revoked".to_string()
        } else {
            format!("lifted for {duration}")
        }
    );
    Ok(0)
}

/// The audit window both printers read: the directory resolved from the host and HOME, the
/// instant `since` names, and the report, with a parse error naming the file it failed on.
fn audit_window(
    since: &str,
    dir: Option<PathBuf>,
) -> Result<(PathBuf, chrono::DateTime<chrono::Utc>, audit::Report), String> {
    let host = policy::host();
    let home = std::env::var("HOME").unwrap_or_default();
    let dir = dir.unwrap_or_else(|| audit_dir(&host, &home));
    let from = chrono::Utc::now() - chrono::Duration::seconds(seconds(since)?);
    let report =
        audit::report(&dir, &from.to_rfc3339()).map_err(|e| format!("{}: {e}", dir.display()))?;
    Ok((dir, from, report))
}

fn show_report(since: &str, dir: Option<PathBuf>, show: usize) -> Result<i32, String> {
    let (dir, from, report) = audit_window(since, dir)?;
    println!(
        "audit {} since {since}: files={} entries={}",
        dir.display(),
        report.files,
        report.entries
    );
    for (verdict, n) in &report.verdicts {
        println!("  verdict {verdict}: {n}");
    }
    for (rule, n) in &report.rules {
        println!("  rule {rule}: {n}");
    }
    let skip = report.notable.len().saturating_sub(show);
    for e in report.notable.iter().skip(skip) {
        let said = |k: &str| e[k].as_str().unwrap_or_default().to_string();
        let what: String = e["command"]
            .as_str()
            .map_or_else(|| e["files"].to_string(), str::to_string)
            .replace('\n', " ")
            .chars()
            .take(160)
            .collect();
        println!(
            "{} {} {} {} {} | {what}",
            said("at"),
            said("host"),
            said("verdict"),
            e["rules"],
            said("tool")
        );
    }
    for b in &report.broken {
        println!("BROKEN {b}");
    }
    println!(
        "{}",
        if report.broken.is_empty() {
            "chain ok"
        } else {
            "chain FAIL"
        }
    );
    Ok(i32::from(!report.broken.is_empty()))
}

/// The stream `gate audit` prints: one line per authorization and per denial, with the
/// verbatim command below it.
fn show_audit(since: &str, dir: Option<PathBuf>, json: bool) -> Result<i32, String> {
    let (dir, from, report) = audit_window(since, dir)?;
    let chain_ok = report.broken.is_empty();
    if json {
        println!(
            "{}",
            json!({
                "since": from.to_rfc3339(),
                "dir": dir.display().to_string(),
                "entries": report.notable,
                "broken": report.broken,
                "chain_ok": chain_ok,
            })
        );
        return Ok(i32::from(!chain_ok));
    }
    println!(
        "audit {} since {since}: {} entries, {} not simply allowed",
        dir.display(),
        report.entries,
        report.notable.len()
    );
    for e in &report.notable {
        let said = |k: &str| e[k].as_str().unwrap_or_default();
        let rules = e["rule"]
            .as_str()
            .map_or_else(|| e["rules"].to_string(), str::to_string);
        println!(
            "{} {} {} mode={} worker={} {} | {}",
            said("at"),
            said("host"),
            said("decision"),
            said("mode"),
            said("worker"),
            rules,
            said("reason")
        );
        if let Some(command) = e["command"].as_str() {
            println!("    {command}");
        }
    }
    for b in &report.broken {
        println!("BROKEN {b}");
    }
    println!("{}", if chain_ok { "chain ok" } else { "chain FAIL" });
    Ok(i32::from(!chain_ok))
}

/// `stenio gate <command>`: exit 0, 1 on an error or a broken record, 2 on a denial or usage.
pub fn run_cli(argv: &[String]) -> i32 {
    let cli = match Cli::try_parse_from(argv) {
        Ok(cli) => cli,
        Err(e) => {
            let help = !e.use_stderr();
            if let Err(shown) = e.print() {
                eprintln!("stenio gate: {shown}");
            }
            // A hook wired with a wrong argument must not look like a denial.
            return match (help, argv.iter().any(|a| a == "hook")) {
                (true, _) => 0,
                (false, true) => 1,
                (false, false) => 2,
            };
        }
    };
    let outcome = match cli.command {
        Cmd::Hook { reason } => Ok(hook(reason.as_deref())),
        Cmd::Audit { since, dir, json } => show_audit(&since, dir, json),
        Cmd::Authorize {
            reason,
            duration,
            rules,
            dry_run,
        } => authorize::record(authorize::Words {
            reason,
            duration,
            rules,
            dry_run,
        }),
        Cmd::Check {
            command,
            script,
            write,
            read,
            cwd,
        } => {
            let command = match script {
                Some(file) => std::fs::read_to_string(&file)
                    .map(Some)
                    .map_err(|e| format!("{}: {e}", file.display())),
                None => Ok(command),
            };
            command.and_then(|command| {
                check(&Action {
                    cwd: cwd.unwrap_or_else(|| std::env::current_dir().unwrap_or_default()),
                    command,
                    writes: write.into_iter().collect(),
                    reads: read.into_iter().collect(),
                    ..Action::default()
                })
            })
        }
        Cmd::Report { since, dir, show } => show_report(&since, dir, show),
        Cmd::Override {
            rule,
            duration,
            reason,
            matching,
        } => owner_override(rule, &duration, reason, matching),
        Cmd::Policy => {
            print!("{}", policy::DEFAULTS);
            Ok(0)
        }
    };
    outcome.unwrap_or_else(|e| {
        eprintln!("stenio gate: {e}");
        1
    })
}
