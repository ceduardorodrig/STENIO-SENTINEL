//! The one sanctioned way for an agent to merge (`stenio hub merge`).
//!
//! Owner decision, 2026-11-28 (translated): "Yes, they may merge on their own if the tests pass.
//! As long as everything is documented and we know exactly what was done and by whom, it is safe
//! to be 100% automatic!" Refined 2026-11-29: the gate blocks only what cannot be undone;
//! everything else proceeds and is recorded. So a pull request that changes tests, scripts or
//! ordinary CI jobs merges when its checks are green on the exact head, and a waiting owner
//! question is recorded as a warning instead of holding the merge. What stays refused for
//! self-merge is a change to the protections themselves: the gate, the sandbox, the merge
//! verifier, the grant verifier, the engine's check configuration, or the workflow that provides
//! the checks (a repository without checks, a pending or skipped result, a deploy branch and an
//! unchecked head stay refused too).
//!
//! The engine verifies the facts itself, refuses on anything it cannot read, pins the merge to the
//! verified head, and records who merged what. Merging is not deploying. Raw merges stay denied by
//! GATE-MERGE.

use std::collections::BTreeMap;

use super::config::Config;
use super::ledger::{self, claims};
use super::resource::Resource;
use super::store::{self, NewEvent, Store, append};
use super::{HubError, HubResult, grant, now_ms, receipt, remote};
use serde_json::{Value, json};

/// The forge as the engine reads it. `Ok(None)` is "there is no such thing" (HTTP 404).
pub trait Forge {
    fn get(&self, path: &str) -> Result<Option<Value>, String>;
    fn raw(&self, path: &str) -> Result<String, String>;
    fn merge(&self, path: &str, head: &str) -> Result<Value, String>;
    /// The unified diff of a pull request; a forge that cannot answer falls back to `raw`.
    fn diff(&self, path: &str) -> Result<String, String> {
        self.raw(path)
    }
}

/// GitHub through the `gh` command of this machine.
pub struct Gh;

impl Gh {
    fn run(args: &[&str]) -> Result<(bool, String, String), String> {
        let out = std::process::Command::new("gh")
            .arg("api")
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|e| format!("cannot run gh: {e}"))?;
        Ok((
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ))
    }
}

impl Forge for Gh {
    fn get(&self, path: &str) -> Result<Option<Value>, String> {
        let (ok, out, err) = Self::run(&[path])?;
        if ok {
            return serde_json::from_str(&out)
                .map(Some)
                .map_err(|e| format!("{path}: not JSON: {e}"));
        }
        if err.contains("HTTP 404") {
            return Ok(None);
        }
        // A plan without branch protection has none to honour.
        if err.contains("Upgrade to GitHub Pro") {
            return Ok(None);
        }
        Err(format!("{path}: {err}"))
    }

    fn raw(&self, path: &str) -> Result<String, String> {
        let (ok, out, err) = Self::run(&["-H", "Accept: application/vnd.github.raw+json", path])?;
        if ok {
            Ok(out)
        } else {
            Err(format!("{path}: {err}"))
        }
    }

    fn merge(&self, path: &str, head: &str) -> Result<Value, String> {
        let sha = format!("sha={head}");
        let (ok, out, err) =
            Self::run(&["-X", "PUT", path, "-f", &sha, "-f", "merge_method=merge"])?;
        if !ok {
            return Err(err);
        }
        serde_json::from_str(&out).map_err(|e| format!("not JSON: {e}"))
    }

    fn diff(&self, path: &str) -> Result<String, String> {
        let (ok, out, err) = Self::run(&["-H", "Accept: application/vnd.github.diff", path])?;
        if ok {
            Ok(out)
        } else {
            Err(format!("{path}: {err}"))
        }
    }
}

fn refuse(code: &'static str, message: impl Into<String>) -> HubError {
    HubError::refused(
        code,
        message,
        "leave the pull request open and report this reason to the owner; do not merge another way",
    )
}

/// Reads that must exist: absence and failure both refuse.
fn need(forge: &dyn Forge, path: &str) -> HubResult<Value> {
    match forge.get(path) {
        Ok(Some(value)) => Ok(value),
        Ok(None) => Err(refuse("unreadable", format!("{path} was not found"))),
        Err(e) => Err(refuse("unreadable", e)),
    }
}

fn maybe(forge: &dyn Forge, path: &str) -> HubResult<Option<Value>> {
    forge.get(path).map_err(|e| refuse("unreadable", e))
}

/// Every item of a counted listing (`{total_count, <key>: [...]}`), or a refusal.
fn counted(forge: &dyn Forge, path: &str, key: &str) -> HubResult<Vec<Value>> {
    let mut all = Vec::new();
    for page in 1..=20 {
        let sep = if path.contains('?') { '&' } else { '?' };
        let body = need(forge, &format!("{path}{sep}per_page=100&page={page}"))?;
        let (Some(total), Some(items)) = (body["total_count"].as_u64(), body[key].as_array())
        else {
            return Err(refuse("unreadable", format!("{path}: no {key} listing")));
        };
        all.extend(items.iter().cloned());
        if all.len() as u64 >= total {
            return Ok(all);
        }
        if items.is_empty() {
            break;
        }
    }
    Err(refuse(
        "unreadable",
        format!("{path}: listing is incomplete"),
    ))
}

/// One run of a check name, as the forge reports it.
struct Attempt<'a> {
    name: &'a str,
    /// What makes two same-named runs one check: the workflow path when the forge names one.
    scope: Option<&'a str>,
    status: &'a str,
    conclusion: &'a str,
    /// When it finished; `None` while it runs, or when the forge did not record it.
    finished: Option<&'a str>,
}

/// Reads the runs into attempts; `stamp` is the field that carries the finish time, and `scope`
/// the field that separates two different workflows sharing a name.
fn attempts<'a>(runs: &'a [Value], stamp: &str, scope: Option<&str>) -> Vec<Attempt<'a>> {
    runs.iter()
        .map(|run| Attempt {
            name: run["name"].as_str().unwrap_or("?"),
            scope: scope.and_then(|field| run[field].as_str()),
            status: run["status"].as_str().unwrap_or("?"),
            conclusion: run["conclusion"].as_str().unwrap_or("none"),
            finished: run[stamp].as_str(),
        })
        .collect()
}

/// The order two runs of one name are compared by: a recorded finish time always outranks a null
/// one, so a run that never completed can never supersede a completed run.
fn finished_at<'a>(run: &Attempt<'a>) -> (bool, &'a str) {
    (run.finished.is_some(), run.finished.unwrap_or_default())
}

/// `23:46` of an RFC 3339 instant, as the merge report reads it.
fn hhmm(stamp: &str) -> String {
    stamp
        .split_once('T')
        .and_then(|(_, rest)| rest.get(..5))
        .unwrap_or(stamp)
        .to_string()
}

/// Folds the runs that share a check name into one check: a run still going blocks and is never
/// superseded; otherwise the run with the newest finish time speaks for the name. Returns the
/// names that passed and, for each one that superseded a failure, the line that records it.
fn judge(runs: &[Attempt<'_>], kind: &str, head: &str) -> HubResult<(Vec<String>, Vec<String>)> {
    let mut order: Vec<(&str, Option<&str>)> = Vec::new();
    let mut groups: BTreeMap<(&str, Option<&str>), Vec<usize>> = BTreeMap::new();
    for (i, run) in runs.iter().enumerate() {
        let key = (run.name, run.scope);
        if !groups.contains_key(&key) {
            order.push(key);
        }
        groups.entry(key).or_default().push(i);
    }
    let mut passed = Vec::new();
    let mut notes = Vec::new();
    for key in order {
        let name = key.0;
        let group = &groups[&key];
        if let Some(live) = group
            .iter()
            .map(|i| &runs[*i])
            .find(|run| run.status != "completed")
        {
            return Err(refuse(
                "check_failed",
                format!(
                    "{kind} '{name}' is {} / {} on {head}",
                    live.status, live.conclusion
                ),
            ));
        }
        let newest = group
            .iter()
            .copied()
            .max_by_key(|i| finished_at(&runs[*i]))
            .unwrap_or(group[0]);
        let run = &runs[newest];
        if run.conclusion != "success" {
            let when = run
                .finished
                .map(|stamp| format!(" at {}", hhmm(stamp)))
                .unwrap_or_default();
            return Err(refuse(
                "check_failed",
                format!(
                    "{kind} '{name}' finished {} on {head}{when}",
                    run.conclusion
                ),
            ));
        }
        passed.push(name.to_string());
        let beaten = group
            .iter()
            .copied()
            .filter(|i| *i != newest)
            .map(|i| &runs[i])
            .filter(|run| run.conclusion != "success")
            .max_by_key(|run| finished_at(run));
        if let Some(beaten) = beaten
            && let Some(passed_at) = run.finished
        {
            let failed_at = beaten
                .finished
                .map(hhmm)
                .unwrap_or_else(|| "an unrecorded time".to_string());
            notes.push(format!(
                "superseded: {name} {} at {failed_at}, passed at {}",
                if beaten.conclusion == "failure" {
                    "failed"
                } else {
                    beaten.conclusion
                },
                hhmm(passed_at)
            ));
        }
    }
    Ok((passed, notes))
}

struct Pull {
    head: String,
    base: String,
    title: String,
    url: String,
    files: u64,
}

fn read_pull(forge: &dyn Forge, repo: &str, pr: u64) -> HubResult<Pull> {
    let body = need(forge, &format!("repos/{repo}/pulls/{pr}"))?;
    if body["state"] != "open" || body["merged"] == true {
        return Err(refuse("not_open", format!("{repo}#{pr} is not open")));
    }
    if body["draft"] != false {
        return Err(refuse("draft", format!("{repo}#{pr} is a draft")));
    }
    if body["mergeable"] != true {
        return Err(refuse(
            "not_mergeable",
            format!("{repo}#{pr} is not known to be mergeable (try again in a minute if new)"),
        ));
    }
    let state = body["mergeable_state"].as_str().unwrap_or("unknown");
    if !["clean", "has_hooks"].contains(&state) {
        return Err(refuse(
            "not_clean",
            format!(
                "{repo}#{pr} is '{state}': a check, a review or the branch protection blocks it"
            ),
        ));
    }
    let from = body["head"]["repo"]["full_name"].as_str().unwrap_or("");
    if !from.eq_ignore_ascii_case(repo) {
        return Err(refuse(
            "fork",
            format!("{repo}#{pr} comes from another repository"),
        ));
    }
    let text = |v: &Value| v.as_str().filter(|s| !s.is_empty()).map(str::to_string);
    match (
        text(&body["head"]["sha"]),
        text(&body["base"]["ref"]),
        body["changed_files"].as_u64(),
    ) {
        (Some(head), Some(base), Some(files))
            if head.chars().all(|c| c.is_ascii_hexdigit()) && plain(&base) =>
        {
            Ok(Pull {
                head,
                base,
                files,
                title: text(&body["title"]).unwrap_or_default(),
                url: text(&body["html_url"]).unwrap_or_default(),
            })
        }
        _ => Err(refuse("unreadable", format!("{repo}#{pr}: head or base"))),
    }
}

/// A name that can go into an API path or query unchanged.
pub(crate) fn plain(name: &str) -> bool {
    !name.is_empty()
        && !name.contains("..")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./".contains(c))
}

/// The protections themselves (owner decision, 2026-11-29): a pull request may not change what
/// decides whether its own merge is safe. A pattern ending in `/` is a directory, anything else
/// is a file path suffix; the reason names the protection in the refusal.
const PROTECTIONS: &[(&str, &str)] = &[
    ("src/gate/", "the gate"),
    ("src/isolate/", "the sandbox"),
    ("scripts/agent-hooks/", "the sandbox"),
    ("scripts/agent-harness/", "the sandbox"),
    (".claude/", "the sandbox"),
    (".agents/", "the sandbox"),
    ("src/hub/hooks.rs", "the sandbox"),
    ("src/hub/guard.rs", "the sandbox"),
    ("src/hub/merge.rs", "the merge verifier"),
    ("src/hub/grant.rs", "the grant verifier"),
    ("src/hub/signers.rs", "the grant verifier"),
    ("src/hub/owner.rs", "the owner's recorded approvals"),
];

/// Why a changed file weakens the verification of its own pull request: it changes a protection
/// itself, the engine's check configuration, or `checks` — the base branch workflows that must
/// run for every pull request, whose runs are the checks this merge relies on. Everything else
/// (tests, scripts, ordinary CI jobs) is ordinary work the owner allowed on 2026-11-29: the gate
/// blocks only what cannot be undone, and a merge is undone with `git revert`.
fn guards_itself(path: &str, checks: &[String]) -> Option<&'static str> {
    guards_with(path, checks, PROTECTIONS)
}

/// The same match over a given protections list, so the self-test can prove on a broken copy
/// that every refusal is owed to one entry of the list.
fn guards_with(
    path: &str,
    checks: &[String],
    protections: &[(&'static str, &'static str)],
) -> Option<&'static str> {
    let lower = path.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or_default();
    for (pattern, why) in protections {
        let caught = match pattern.strip_suffix('/') {
            Some(dir) => lower.starts_with(dir) || lower.contains(&format!("/{dir}")),
            None => lower.ends_with(pattern),
        };
        if caught {
            return Some(why);
        }
    }
    if name.starts_with(".stenio") || (name.starts_with("stenio") && name.ends_with(".toml")) {
        return Some("the configuration of the checks");
    }
    if checks.iter().any(|w| w.eq_ignore_ascii_case(&lower)) {
        return Some("the workflow that provides the checks");
    }
    None
}

fn glob(pattern: &str, text: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == text,
        Some((head, tail)) => {
            let tail = tail.trim_start_matches('*');
            text.strip_prefix(head).is_some_and(|rest| {
                (0..=rest.len())
                    .filter(|i| rest.is_char_boundary(*i))
                    .any(|i| glob(tail, &rest[i..]))
            })
        }
    }
}

/// The events of a workflow with their filters.
fn triggers(doc: &serde_yaml::Value) -> Vec<(String, serde_yaml::Value)> {
    use serde_yaml::Value as Y;
    let on = doc.get("on").or_else(|| doc.get(Y::Bool(true)));
    match on {
        Some(Y::String(one)) => vec![(one.clone(), Y::Null)],
        Some(Y::Sequence(list)) => list
            .iter()
            .filter_map(|v| v.as_str().map(|s| (s.to_string(), Y::Null)))
            .collect(),
        Some(Y::Mapping(map)) => map
            .iter()
            .filter_map(|(k, v)| k.as_str().map(|s| (s.to_string(), v.clone())))
            .collect(),
        _ => Vec::new(),
    }
}

fn listed(filter: &serde_yaml::Value, key: &str) -> Option<Vec<String>> {
    filter.get(key)?.as_sequence().map(|list| {
        list.iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect()
    })
}

/// Whether the `branches` filters of an event let `base` through.
fn covers(filter: &serde_yaml::Value, base: &str) -> bool {
    if let Some(only) = listed(filter, "branches") {
        // A negated pattern is not worked out: it counts as covering.
        return only.iter().any(|p| p.starts_with('!') || glob(p, base));
    }
    if let Some(never) = listed(filter, "branches-ignore") {
        return !never.iter().any(|p| glob(p, base));
    }
    // A push filtered to tags only does not run for a branch.
    filter.get("tags").is_none() && filter.get("tags-ignore").is_none()
}

/// Marks of a workflow that ships something. A false mark only asks for the release claim.
const SHIPS: [&str; 22] = [
    "deploy",
    "publish",
    "release",
    "docker push",
    "push: true",
    "push: ${{",
    "build-push-action",
    "login-action",
    "packages: write",
    "contents: write",
    "id-token",
    "pages",
    "secrets.",
    "ssh ",
    "scp ",
    "rsync",
    "kubectl",
    "helm ",
    "terraform",
    "wrangler",
    "environment:",
    ".github/workflows/",
];

/// Why a merge into `base` would publish or deploy through this workflow, if it would.
fn ships_on_merge(text: &str, base: &str) -> Result<Option<String>, String> {
    let doc: serde_yaml::Value = serde_yaml::from_str(text).map_err(|e| e.to_string())?;
    let found = triggers(&doc);
    if found.is_empty() {
        return Err("no readable 'on'".to_string());
    }
    let runs = found.iter().any(|(event, filter)| match event.as_str() {
        "push" => covers(filter, base),
        "workflow_run" | "delete" => true,
        "pull_request" | "pull_request_target" => {
            listed(filter, "types").is_some_and(|t| t.iter().any(|t| t == "closed"))
        }
        _ => false,
    });
    if !runs {
        return Ok(None);
    }
    // Re-serialized, so comments do not count.
    let said = serde_yaml::to_string(&doc)
        .map_err(|e| e.to_string())?
        .to_ascii_lowercase();
    Ok(SHIPS
        .iter()
        .find(|mark| said.contains(*mark))
        .map(|mark| format!("it runs on the merge and holds '{}'", mark.trim())))
}

/// Whether a pull request into `base` must start this workflow, whatever it changes.
fn must_run(text: &str, base: &str) -> bool {
    serde_yaml::from_str::<serde_yaml::Value>(text).is_ok_and(|doc| {
        triggers(&doc).iter().any(|(event, filter)| {
            event == "pull_request"
                && covers(filter, base)
                && ["paths", "paths-ignore", "types"]
                    .iter()
                    .all(|k| filter.get(k).is_none())
        })
    })
}

/// A run path as GitHub reports it, comparable to the contents listing path.
fn run_path(path: &str) -> &str {
    path.trim_start_matches("./")
}

/// Whether a run reported for `path` is a run of the base-branch workflow file.
fn same_workflow(reported: &str, expected: &str) -> bool {
    let reported = run_path(reported);
    reported == expected || reported == run_path(expected)
}

/// The runs of one base-branch workflow on the exact head, asked of that workflow itself.
fn workflow_runs_at(
    forge: &dyn Forge,
    repo: &str,
    path: &str,
    head: &str,
) -> HubResult<Vec<Value>> {
    let file = path
        .rsplit('/')
        .next()
        .filter(|name| plain(name))
        .ok_or_else(|| refuse("unreadable", format!("workflow name {path}")))?;
    counted(
        forge,
        &format!("repos/{repo}/actions/workflows/{file}/runs?head_sha={head}"),
        "workflow_runs",
    )
}

/// One policy file judged at the head, and the whole-document hash it locked.
struct AclEvidence {
    path: String,
    lock_sha256: String,
}

/// What the engine verified about a pull request.
struct Verified {
    pull: Pull,
    checks: Vec<String>,
    files: Vec<String>,
    ships: Vec<String>,
    /// Every `policy.hujson` the pull request changes, with the lock hash computed on the exact
    /// head. The policy repository cannot require a status check, so the merge path is where the
    /// ACL gate becomes mandatory.
    acl: Vec<AclEvidence>,
}

/// `approved` is the head the owner approved: for exactly that head, files that guard the checks
/// are accepted. Every other condition still holds.
fn verify(forge: &dyn Forge, repo: &str, pr: u64, approved: Option<&str>) -> HubResult<Verified> {
    let pull = read_pull(forge, repo, pr)?;
    let (head, base) = (pull.head.clone(), pull.base.clone());

    let mut workflows: Vec<(String, String)> = Vec::new();
    if let Some(list) = maybe(
        forge,
        &format!("repos/{repo}/contents/.github/workflows?ref={base}"),
    )? {
        let Some(list) = list.as_array() else {
            return Err(refuse("unreadable", "the workflow directory"));
        };
        for item in list {
            let path = item["path"].as_str().unwrap_or_default();
            if path.ends_with(".yml") || path.ends_with(".yaml") {
                if !plain(path) {
                    return Err(refuse("unreadable", format!("workflow name {path}")));
                }
                let text = forge
                    .raw(&format!("repos/{repo}/contents/{path}?ref={base}"))
                    .map_err(|e| refuse("unreadable", e))?;
                workflows.push((path.to_string(), text));
            }
        }
    }
    // The workflows of the base branch that must run for every pull request provide the checks
    // this merge relies on; a pull request that changes one can make its own green checks mean
    // nothing, so it stays refused for self-merge. Ordinary CI jobs are not in this list.
    let checks: Vec<String> = workflows
        .iter()
        .filter(|(_, text)| must_run(text, &base))
        .map(|(path, _)| path.clone())
        .collect();

    let mut files = Vec::new();
    let mut seen = 0u64;
    for page in 1..=30 {
        let body = need(
            forge,
            &format!("repos/{repo}/pulls/{pr}/files?per_page=100&page={page}"),
        )?;
        let Some(items) = body.as_array() else {
            return Err(refuse("unreadable", "the changed files"));
        };
        for item in items {
            seen += 1;
            for key in ["filename", "previous_filename"] {
                let Some(path) = item[key].as_str() else {
                    continue;
                };
                if let Some(why) = guards_itself(path, &checks)
                    && approved != Some(head.as_str())
                {
                    return Err(refuse(
                        "guards_itself",
                        format!(
                            "{path} changes {why}: it needs the owner's recorded approval of head \
                             {head} (the owner runs, at a terminal on their workstation: stenio hub \
                             approve-merge --pr {repo}#{pr}@{head})"
                        ),
                    )
                    .with("head", head.clone())
                    .with("path", path.to_string()));
                }
                files.push(path.to_string());
            }
        }
        if items.len() < 100 {
            break;
        }
    }
    if seen != pull.files || seen == 0 {
        return Err(refuse(
            "unreadable",
            format!("{seen} of {} changed files could be read", pull.files),
        ));
    }

    // A path ending in `policy.hujson` is an ACL policy: the engine runs `stenio acl check`
    // itself, on the file at the exact head, with the lock beside it. The check is in the engine
    // because a `pull_request` workflow runs the pull request's own copy and the policy
    // repository cannot require a status check (branch protection answers 403 on the free plan).
    let mut acl = Vec::new();
    for path in files.iter().filter(|path| path.ends_with("policy.hujson")) {
        if !plain(path) {
            return Err(refuse("unreadable", format!("policy path {path}")));
        }
        let content = forge
            .raw(&format!("repos/{repo}/contents/{path}?ref={head}"))
            .map_err(|e| {
                refuse(
                    "acl_failed",
                    format!("{path} at {head} cannot be read: {e}"),
                )
            })?;
        let lock_path = match path.rsplit_once('/') {
            Some((dir, _)) => format!("{dir}/policy.lock"),
            None => "policy.lock".to_string(),
        };
        let lock_text = forge
            .raw(&format!("repos/{repo}/contents/{lock_path}?ref={head}"))
            .map_err(|e| {
                refuse(
                    "acl_failed",
                    format!("{lock_path} at {head} cannot be read: {e}"),
                )
            })?;
        let report = crate::acl::check_texts(&content, Some(&lock_text))
            .map_err(|e| refuse("acl_failed", format!("{path} at {head}: {e}")))?;
        if !report.ok() {
            let said: Vec<String> = report
                .findings
                .iter()
                .take(8)
                .map(|f| format!("{}: {}", f.rule, f.message))
                .collect();
            return Err(refuse(
                "acl_failed",
                format!(
                    "{path} does not pass `stenio acl check` on {head}: {}",
                    said.join("; ")
                ),
            ));
        }
        acl.push(AclEvidence {
            path: path.clone(),
            lock_sha256: report.sha256,
        });
    }

    let mut checks = Vec::new();
    let mut names = Vec::new();
    let listed = counted(
        forge,
        &format!("repos/{repo}/commits/{head}/check-runs?filter=latest"),
        "check_runs",
    )?;
    for run in &listed {
        if run["head_sha"] != head.as_str() {
            return Err(refuse(
                "check_failed",
                format!(
                    "check '{}' is {} / {} on {head}",
                    run["name"].as_str().unwrap_or("?"),
                    run["status"],
                    run["conclusion"]
                ),
            ));
        }
    }
    let (checked, notes) = judge(&attempts(&listed, "completed_at", None), "check", &head)?;
    for name in checked {
        checks.push(format!("{name}: success"));
        names.push(name);
    }
    checks.extend(notes);
    for status in counted(
        forge,
        &format!("repos/{repo}/commits/{head}/status"),
        "statuses",
    )? {
        let name = status["context"].as_str().unwrap_or("?").to_string();
        if status["state"] != "success" {
            return Err(refuse(
                "check_failed",
                format!("status '{name}' is {} on {head}", status["state"]),
            ));
        }
        checks.push(format!("{name}: success"));
        names.push(name);
    }
    if checks.is_empty() {
        return Err(refuse(
            "no_checks",
            format!("no check reported on {head}: nothing proves the tests passed"),
        ));
    }
    let runs = counted(
        forge,
        &format!("repos/{repo}/actions/runs?head_sha={head}"),
        "workflow_runs",
    )?;
    let (_, notes) = judge(
        &attempts(&runs, "updated_at", Some("path")),
        "workflow",
        &head,
    )?;
    checks.extend(notes);
    for (path, text) in &workflows {
        if !must_run(text, &base)
            || runs
                .iter()
                .any(|r| same_workflow(r["path"].as_str().unwrap_or_default(), path))
        {
            continue;
        }
        // The repository-wide listing is one snapshot of a filtered index. Before asserting
        // that the base workflow never ran on this head, ask that workflow itself: a run that
        // exists is never reported missing, and a listing that cannot be read refuses as
        // unreadable instead of masquerading as a missing run.
        let own = workflow_runs_at(forge, repo, path, &head)?;
        if let Some(run) = own
            .iter()
            .find(|r| r["status"] != "completed" || r["conclusion"] != "success")
        {
            return Err(refuse(
                "check_failed",
                format!(
                    "workflow '{}' is {} / {} on {head}",
                    run["name"].as_str().unwrap_or("?"),
                    run["status"],
                    run["conclusion"]
                ),
            ));
        }
        if own.is_empty() {
            return Err(refuse(
                "check_missing",
                format!("{path} has no run on {head}"),
            ));
        }
    }

    let mut required: Vec<String> = Vec::new();
    if let Some(protection) = maybe(
        forge,
        &format!("repos/{repo}/branches/{base}/protection/required_status_checks"),
    )? {
        required.extend(
            protection["contexts"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|c| c.as_str().map(str::to_string)),
        );
    }
    if let Some(rules) = maybe(forge, &format!("repos/{repo}/rules/branches/{base}"))? {
        for rule in rules.as_array().into_iter().flatten() {
            if rule["type"] == "required_status_checks" {
                required.extend(
                    rule["parameters"]["required_status_checks"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|c| c["context"].as_str().map(str::to_string)),
                );
            }
        }
    }
    if let Some(missing) = required.iter().find(|r| !names.contains(r)) {
        return Err(refuse(
            "check_missing",
            format!("required check '{missing}' did not succeed on {head}"),
        ));
    }

    let mut ships = Vec::new();
    for (path, text) in &workflows {
        match ships_on_merge(text, &base) {
            Ok(Some(why)) => ships.push(format!("{path}: {why}")),
            Ok(None) => {}
            Err(e) => ships.push(format!("{path}: cannot be judged ({e})")),
        }
    }
    if let Some(list) = maybe(
        forge,
        &format!("repos/{repo}/deployments?ref={base}&per_page=1"),
    )? && list.as_array().is_none_or(|l| !l.is_empty())
    {
        ships.push(format!("{base} has deployment records"));
    }
    if let Some(pages) = maybe(forge, &format!("repos/{repo}/pages"))?
        && pages["source"]["branch"] == base.as_str()
    {
        ships.push(format!("{base} is the source of the published pages"));
    }
    let hooks = need(forge, &format!("repos/{repo}/hooks?per_page=100"))?;
    if hooks
        .as_array()
        .is_none_or(|l| l.iter().any(|h| h["active"] != false))
    {
        ships.push("the repository calls a webhook, whose effect is unknown".to_string());
    }

    Ok(Verified {
        pull,
        checks,
        files,
        ships,
        acl,
    })
}

/// The worker as the ledger knows it, and whether it holds the claims a merge needs.
pub fn context(store: &mut Store, worker: &str, repo: &str) -> HubResult<Value> {
    ledger::sweep_now(store)?;
    let claim = Resource::parse(&format!("repo:{repo}"))?.name;
    let name = repo
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let asked = format!(
        "SELECT id, IFNULL(row, ''), text || ' ' || options FROM questions \
         WHERE state IN {} ORDER BY id",
        super::owner::HOLDING
    );
    store.read(|c| {
        let (harness, version, model, host): (
            String,
            Option<String>,
            Option<String>,
            Option<String>,
        ) = c
            .query_row(
                "SELECT harness, harness_version, model, host FROM workers WHERE id = ?1",
                [worker],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .map_err(|_| refuse("unknown_worker", format!("{worker} never joined")))?;
        let session = store::meta(c, &format!("session:{worker}"))?;
        let now = now_ms();
        let held: Vec<(String, i64)> =
            claims(c, "WHERE released IS NULL AND holder = ?1", [worker])?
                .into_iter()
                .filter(|c| c.live(now))
                .map(|c| (c.resource, c.fence))
                .collect();
        let Some((_, fence)) = held.iter().find(|(r, _)| r.eq_ignore_ascii_case(&claim)) else {
            return Err(HubError::refused(
                "no_claim",
                format!("{worker} does not hold {claim}"),
                format!("stenio hub claim --worker {worker} {claim}"),
            ));
        };
        let release = held.iter().any(|(r, _)| {
            r.eq_ignore_ascii_case(&format!("release:{name}"))
                || r.eq_ignore_ascii_case(&format!("deploy:{name}"))
        });
        let mut stmt = c.prepare(&asked)?;
        let approvals = super::owner::approvals(c, repo, now)?;
        let waiting = stmt
            .query_map([], |r| {
                Ok(
                    json!({"id": r.get::<_, i64>(0)?, "row": r.get::<_, String>(1)?,
                    "text": r.get::<_, String>(2)?}),
                )
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(
            json!({"ok": true, "fence": fence, "release_held": release, "waiting": waiting,
                "approvals": approvals,
            "who": {"worker": worker, "harness": harness, "harness_version": version,
                "model": model, "session": session, "host": host}}),
        )
    })
}

/// Records a merge event; who did it is read from the ledger, not taken from the caller.
pub fn record(
    store: &mut Store,
    worker: &str,
    repo: &str,
    kind: &str,
    body: &Value,
) -> HubResult<Value> {
    if !["merge_attempt", "merge"].contains(&kind) {
        return Err(HubError::Usage("unknown merge event".to_string()));
    }
    let who = context(store, worker, repo)?["who"].clone();
    let resource = Resource::parse(&format!("repo:{repo}"))?.name;
    let mut payload = body.clone();
    payload["who"] = who;
    store.write(|tx| {
        let seq = append(
            tx,
            NewEvent {
                worker,
                run: None,
                kind,
                resource: &resource,
                payload: payload.clone(),
            },
        )?;
        Ok(json!({"ok": true, "seq": seq}))
    })
}

/// "What was done and by whom": every recorded merge, newest first, in plain language.
pub fn history(store: &mut Store, repo: Option<&str>) -> HubResult<Value> {
    store.read(|c| {
        let events = store::events(c)?;
        let wanted = repo.map(str::to_ascii_lowercase);
        let mut done = Vec::new();
        for event in events.iter().rev() {
            if !["merge", "merge_attempt"].contains(&event.kind.as_str()) {
                continue;
            }
            let body: Value = serde_json::from_str(&event.payload).unwrap_or(Value::Null);
            let name = body["repo"].as_str().unwrap_or_default();
            if wanted.as_deref().is_some_and(|w| !name.eq_ignore_ascii_case(w)) {
                continue;
            }
            // An attempt is shown only while no result followed it.
            if event.kind == "merge_attempt"
                && done.iter().any(|d: &Value| d["repo"] == body["repo"] && d["pr"] == body["pr"])
            {
                continue;
            }
            let who = &body["who"];
            let text = |v: &Value| v.as_str().unwrap_or("unknown").to_string();
            let when = super::iso(event.at);
            let warnings = body["warnings"]
                .as_array()
                .map_or(String::new(), |l| {
                    l.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join("; ")
                });
            let said = if event.kind == "merge" {
                format!(
                    "{when}: {} ({}, model {}, session {}, host {}) merged {}#{} \"{}\" into {}: head {}, merge {}, {} file(s), checks: {}.{}. Undo: {}",
                    text(&who["worker"]), text(&who["harness"]), text(&who["model"]),
                    text(&who["session"]), text(&who["host"]), name, body["pr"],
                    text(&body["title"]), text(&body["base"]), text(&body["head"]),
                    text(&body["merge_sha"]), body["files"],
                    body["checks"].as_array().map_or(String::new(), |l| l.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")),
                    if warnings.is_empty() {
                        String::new()
                    } else {
                        format!(" Warnings: {warnings}.")
                    },
                    text(&body["revert"])
                )
            } else {
                format!(
                    "{when}: {} started to merge {}#{} and no result is recorded: check the pull request",
                    text(&who["worker"]), name, body["pr"]
                )
            };
            done.push(json!({"repo": name, "pr": body["pr"], "when": when, "said": said,
                "record": body}));
        }
        Ok(json!({"ok": true, "merges": done}))
    })
}

/// Where the claim is checked and the record kept.
pub enum Ledger {
    Local(Box<Store>),
    Served(remote::Remote),
}

impl Ledger {
    /// The declared server, else the existing ledger of this machine.
    pub fn declared() -> HubResult<Ledger> {
        if let Some(server) = remote::declared()? {
            return Ok(Ledger::Served(server));
        }
        let path = super::config::db_path()?;
        if !path.exists() {
            return Err(HubError::Store("no ledger on this host".to_string()));
        }
        Ok(Ledger::Local(Box::new(Store::open(&path)?)))
    }

    fn context(&mut self, worker: &str, repo: &str) -> HubResult<Value> {
        match self {
            Ledger::Local(store) => context(store, worker, repo),
            Ledger::Served(s) => s.call("merge_context", json!({"worker": worker, "repo": repo})),
        }
    }

    fn record(&mut self, worker: &str, repo: &str, kind: &str, body: &Value) -> HubResult<Value> {
        match self {
            Ledger::Local(store) => record(store, worker, repo, kind, body),
            Ledger::Served(s) => s.call(
                "merge_record",
                json!({"worker": worker, "repo": repo, "kind": kind, "body": body}),
            ),
        }
    }

    pub fn history(&mut self, repo: Option<&str>) -> HubResult<Value> {
        match self {
            Ledger::Local(store) => history(store, repo),
            Ledger::Served(s) => s.call("merges", json!({"repo": repo})),
        }
    }

    /// The newest blind review of a pull request, `None` when it has none.
    fn review(&mut self, repo: &str, pr: u64) -> HubResult<Option<Value>> {
        let found = match self {
            Ledger::Local(store) => receipt::latest_pr(store, repo, pr)?,
            Ledger::Served(s) => s.call("pr_receipt_latest", json!({"repo": repo, "pr": pr}))?,
        };
        Ok(Some(found["receipt"].clone()).filter(|r| !r.is_null()))
    }

    /// Asks the owner for a signed grant, on this ledger or the declared one.
    fn grant_request(&mut self, args: Value) -> HubResult<Value> {
        match self {
            Ledger::Local(store) => {
                let args = args.as_object().cloned().unwrap_or_default();
                grant::request_at(store, &args, now_ms())
            }
            Ledger::Served(s) => s.call("grant_request", args),
        }
    }
}

/// The waiting owner questions about this work: they name the pull request number, or its row
/// (owner decision, 2026-11-29). A question no longer holds the merge: the merge proceeds and
/// each one is recorded in the merge record as a warning, so `stenio hub merges` shows the owner
/// what was still open when the pull request merged. Only the owner settles the question itself.
fn owner_warnings(held: &Value, pr: u64, row: Option<&str>) -> Vec<String> {
    let mut out = Vec::new();
    for question in held["waiting"].as_array().into_iter().flatten() {
        let text = question["text"]
            .as_str()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let words: Vec<&str> = text
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '#')
            .collect();
        let named = words.iter().any(|w| *w == format!("#{pr}"))
            || words
                .windows(2)
                .any(|w| ["pr", "prs"].contains(&w[0]) && w[1] == pr.to_string());
        let same_row = row.is_some_and(|r| {
            question["row"]
                .as_str()
                .is_some_and(|q| q.eq_ignore_ascii_case(r))
        });
        if named || same_row {
            let said: String = question["text"]
                .as_str()
                .unwrap_or_default()
                .chars()
                .take(160)
                .collect();
            out.push(format!(
                "question {0} about this work was still open for the owner when it merged: {said}",
                question["id"]
            ));
        }
    }
    out
}

/// What the caller asks of this merge beyond the verified facts.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Refuse a pull request without a passing blind review (also `[merge] require_diff_review`).
    pub require_review: bool,
    /// Ask the owner for the signed grant that lifts a protection or publish refusal.
    pub request_grant: bool,
    /// Lifetime of the requested `merge.approve` grant, in seconds.
    pub grant_for_secs: Option<u64>,
    /// The same lifetime as the owner reads it in the request command.
    pub grant_for: Option<String>,
}

fn human_secs(secs: u64) -> String {
    if secs > 0 && secs % 3600 == 0 {
        format!("{}h", secs / 3600)
    } else if secs > 0 && secs % 60 == 0 {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}

/// The exact command the caller (or the agent that reads the refusal) can run to ask the owner
/// for the approval of this head. Nothing in it is a permission by itself.
fn grant_suggestion(
    worker: &str,
    repo: &str,
    pr: u64,
    head: &str,
    duration: &str,
    why: &str,
) -> Value {
    let pin = format!("{repo}#{pr}@{head}");
    let reason = format!("merge {repo}#{pr} at {head}: {why}")
        .replace(['"', '\n', '\r'], "'")
        .chars()
        .take(400)
        .collect::<String>();
    let command = format!(
        "stenio hub grant request --worker {worker} --act merge.approve --pr {pin} --for {duration} --reason \"{reason}\""
    );
    json!({"act": grant::MERGE, "pull": pin, "head": head, "for": duration,
        "reason": reason, "command": command})
}

/// A refusal that a signed owner grant can lift carries the exact request, and requests it when
/// the caller asked (`--request-grant`). The merge still does not happen until the owner signs.
fn with_grant(
    ledger: &mut Ledger,
    mut error: HubError,
    worker: &str,
    repo: &str,
    pr: u64,
    head: &str,
    why: &str,
    options: &Options,
) -> HubError {
    let code = error.code().to_string();
    if !["guards_itself", "publishes"].contains(&code.as_str()) {
        return error;
    }
    let secs = options.grant_for_secs.unwrap_or(24 * 3600);
    let duration = options
        .grant_for
        .clone()
        .unwrap_or_else(|| human_secs(secs));
    let mut request = grant_suggestion(worker, repo, pr, head, &duration, why);
    if code == "guards_itself"
        && let Some(command) = request["command"].as_str()
        && let HubError::Refused(refusal) = &mut error
    {
        // The approval lifts exactly this refusal. A publish refusal also gets the request,
        // but the merge still needs its release: or deploy: claim.
        refusal.next = command.to_string();
    }
    if code == "publishes" {
        request["note"] = json!(
            "a merge approval records the owner's approval of this head; a merge that publishes \
             still needs the release: or deploy: claim of the repository"
        );
    }
    error = error.with("grant_request", request);
    if options.request_grant {
        let args = json!({"worker": worker, "act": grant::MERGE,
            "reason": format!("merge {repo}#{pr} at {head}: {why}"),
            "for_secs": secs, "pulls": [format!("{repo}#{pr}@{head}")]});
        match ledger.grant_request(args) {
            Ok(reply) => error = error.with("grant", reply),
            Err(e) => error = error.with("grant_error", e.to_json()),
        }
    }
    error
}

fn next_of(error: HubError, text: impl Into<String>) -> HubError {
    match error {
        HubError::Refused(mut refusal) => {
            refusal.next = text.into();
            HubError::Refused(refusal)
        }
        other => other,
    }
}

/// Verify, merge the verified head, record.
pub fn run(
    ledger: &mut Ledger,
    forge: &dyn Forge,
    worker: &str,
    repo: &str,
    pr: u64,
    row: Option<&str>,
    options: &Options,
) -> HubResult<Value> {
    if !(plain(repo) && repo.matches('/').count() == 1 && pr > 0) {
        return Err(HubError::Usage(
            "give --repo owner/name and --pr N".to_string(),
        ));
    }
    let require_review = options.require_review || Config::load()?.merge.require_diff_review;
    let held = ledger.context(worker, repo)?;
    let approval = held["approvals"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|a| a["pr"].as_u64() == Some(pr))
        .cloned();
    let approved = approval.as_ref().and_then(|a| a["head"].as_str());
    let seen = match verify(forge, repo, pr, approved) {
        Ok(seen) => seen,
        Err(e) => {
            if e.code() == "guards_itself" {
                let head = match &e {
                    HubError::Refused(r) => r
                        .extra
                        .get("head")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    _ => String::new(),
                };
                let why = match &e {
                    HubError::Refused(r) => r
                        .extra
                        .get("path")
                        .and_then(Value::as_str)
                        .map(|p| format!("{p} changes a protection"))
                        .unwrap_or_else(|| "changes a protection".to_string()),
                    _ => "changes a protection".to_string(),
                };
                return Err(with_grant(
                    ledger, e, worker, repo, pr, &head, &why, options,
                ));
            }
            return Err(e);
        }
    };
    // An approval of an older head settles nothing.
    let approval = approval
        .as_ref()
        .filter(|a| a["head"].as_str() == Some(seen.pull.head.as_str()));
    if !seen.ships.is_empty() && held["release_held"] != true {
        let error = refuse(
            "publishes",
            format!(
                "merging into {} publishes or deploys, or that cannot be ruled out ({}); it needs the release: or deploy: claim of this repository",
                seen.pull.base,
                seen.ships.join("; ")
            ),
        );
        return Err(with_grant(
            ledger,
            error,
            worker,
            repo,
            pr,
            &seen.pull.head,
            "the merge publishes or deploys",
            options,
        ));
    }
    // The blind review is judged when it exists (a stale or failed one blocks) and, when the
    // gate is required, it must exist for this exact head.
    let review = ledger.review(repo, pr)?;
    if let Some(found) = &review {
        receipt::judge_pr(found, repo, pr, &seen.pull.head)?;
    } else if require_review {
        let command = format!(
            "stenio hub receipt --stage pr-diff --repo {repo} --pr {pr} -- <reviewer that reads the diff>"
        );
        return Err(next_of(
            refuse(
                "review_missing",
                format!(
                    "{repo}#{pr} has no blind diff-review receipt for head {}",
                    seen.pull.head
                ),
            ),
            command,
        ));
    }
    let again = read_pull(forge, repo, pr)?;
    if again.head != seen.pull.head || again.base != seen.pull.base {
        return Err(refuse(
            "head_moved",
            format!("{repo}#{pr} changed while it was verified"),
        ));
    }
    // The claim may have expired while the forge was read.
    let held = ledger.context(worker, repo)?;
    // The approval may have run out while the forge was read.
    if let Some(used) = approval
        && !held["approvals"]
            .as_array()
            .is_some_and(|l| l.iter().any(|a| a["seq"] == used["seq"]))
    {
        return Err(refuse("approval_expired", "the owner's approval ran out"));
    }
    // A waiting owner question no longer holds the merge (owner decision, 2026-11-29): the
    // freshest questions are recorded with the merge, so the owner reads what was still open.
    let warnings = owner_warnings(&held, pr, row);
    let evidence = review.as_ref().map(|r| {
        json!({"stage": r["stage"], "repo": r["repo"], "pr": r["pr"], "head": r["head"],
            "diff_sha256": r["diff_sha256"], "verdict": r["verdict"], "command": r["command"],
            "output_sha256": r["output_sha256"]})
    });
    let mut body = json!({"repo": repo, "pr": pr, "row": row, "title": seen.pull.title,
        "url": seen.pull.url, "base": seen.pull.base, "head": seen.pull.head,
        "files": seen.pull.files, "paths": seen.files.iter().take(50).collect::<Vec<_>>(),
        "checks": seen.checks, "published_under_claim": seen.ships, "fence": held["fence"],
        "owner_approval": approval, "review": evidence, "warnings": warnings,
        "acl": seen.acl.iter().map(|a| json!({"path": a.path, "lock_sha256": a.lock_sha256}))
            .collect::<Vec<_>>()});
    ledger.record(worker, repo, "merge_attempt", &body)?;
    let answer = forge
        .merge(&format!("repos/{repo}/pulls/{pr}/merge"), &seen.pull.head)
        .map_err(|e| refuse("forge_refused", format!("GitHub refused the merge: {e}")))?;
    let Some(sha) = answer["sha"].as_str().filter(|_| answer["merged"] == true) else {
        return Err(refuse("forge_refused", format!("not merged: {answer}")));
    };
    body["merge_sha"] = json!(sha);
    body["revert"] = json!(format!(
        "on a new branch from {}: git revert -m 1 {sha}; open a pull request and merge it with stenio hub merge",
        seen.pull.base
    ));
    if let Err(e) = ledger.record(worker, repo, "merge", &body) {
        return Err(HubError::Store(format!(
            "{repo}#{pr} WAS MERGED as {sha} but the record failed ({e}); report this to the owner now"
        )));
    }
    Ok(json!({"ok": true, "merged": true, "record": body}))
}

pub use self_test::cases as self_test_cases;

#[path = "merge_test.rs"]
mod self_test;
