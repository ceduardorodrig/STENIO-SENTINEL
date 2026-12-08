//! Mutation proof of the merge path: one good pull request merges, and each single defect added to
//! it refuses with its own code and leaves the merge call unmade. Since the owner decision of
//! 2026-11-29 the same proof covers the relaxation: ordinary changes (tests, scripts, ordinary CI
//! jobs) merge with green checks, each protection still refuses, a copy of the protections with
//! one entry removed lets its file through, and a waiting owner question merges and is recorded.

use std::cell::Cell;
use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::{Forge, Ledger, ships_on_merge};
use crate::hub::HubError;
use crate::hub::config::Config;
use crate::hub::ledger::{self, ClaimRequest, Join};
use crate::hub::store::Store;

const HEAD: &str = "aaaabbbbccccddddeeeeffff0000111122223333";
const CI: &str = "on:\n  push:\n    branches: [main]\n  pull_request:\n    branches: [main]\n\
    jobs:\n  t:\n    steps:\n      # a release comment does not count
      - run: scripts/test.sh\n";
/// A workflow that runs for pull requests only on a paths filter: an ordinary CI job, not the
/// checks the verifier relies on.
const DOCS: &str = "on:\n  pull_request:\n    branches: [main]\n    paths: ['docs/**']\n\
    jobs:\n  d:\n    steps:\n      - run: echo docs\n";

struct Fake {
    get: BTreeMap<String, Value>,
    ci: String,
    /// Workflow texts by file name; `ci` answers for the rest.
    texts: BTreeMap<String, String>,
    pulls: Cell<u32>,
    second_head: Option<String>,
    refuses: bool,
    merged: Cell<bool>,
}

impl Forge for Fake {
    fn get(&self, path: &str) -> Result<Option<Value>, String> {
        let key = path.split('?').next().unwrap_or(path);
        let mut found = self.get.get(key).cloned();
        if key == "repos/o/r/pulls/7" {
            self.pulls.set(self.pulls.get() + 1);
            if let (true, Some(head), Some(body)) =
                (self.pulls.get() > 1, &self.second_head, found.as_mut())
            {
                body["head"]["sha"] = json!(head);
            }
        }
        match found {
            Some(v) if v == "BROKEN" => Err(format!("{key}: HTTP 500")),
            other => Ok(other),
        }
    }

    fn raw(&self, path: &str) -> Result<String, String> {
        let key = path.split('?').next().unwrap_or(path);
        let name = key.rsplit('/').next().unwrap_or_default();
        Ok(self
            .texts
            .get(name)
            .cloned()
            .unwrap_or_else(|| self.ci.clone()))
    }

    fn merge(&self, _: &str, head: &str) -> Result<Value, String> {
        if self.refuses || head != HEAD {
            return Err("Head branch was modified".to_string());
        }
        self.merged.set(true);
        Ok(json!({"merged": true, "sha": "0123456789abcdef"}))
    }
}

fn good() -> Fake {
    let get = [
        (
            "repos/o/r/pulls/7",
            json!({"state": "open", "merged": false, "draft": false, "mergeable": true,
                "mergeable_state": "clean", "changed_files": 1, "title": "fix a thing",
                "html_url": "u", "base": {"ref": "main"},
                "head": {"sha": HEAD, "repo": {"full_name": "o/r"}}}),
        ),
        ("repos/o/r/pulls/7/files", json!([{"filename": "src/a.rs"}])),
        (
            "repos/o/r/contents/.github/workflows",
            json!([{"path": ".github/workflows/ci.yml"}]),
        ),
        (
            "repos/o/r/commits/aaaabbbbccccddddeeeeffff0000111122223333/check-runs",
            json!({"total_count": 1, "check_runs": [{"name": "test", "status": "completed",
                "conclusion": "success", "head_sha": HEAD}]}),
        ),
        (
            "repos/o/r/commits/aaaabbbbccccddddeeeeffff0000111122223333/status",
            json!({"total_count": 0, "statuses": []}),
        ),
        (
            "repos/o/r/actions/runs",
            json!({"total_count": 1, "workflow_runs": [{"name": "ci", "status": "completed",
                "conclusion": "success", "path": ".github/workflows/ci.yml"}]}),
        ),
        ("repos/o/r/hooks", json!([])),
        ("repos/o/r/deployments", json!([])),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    Fake {
        get,
        ci: CI.to_string(),
        texts: BTreeMap::new(),
        pulls: Cell::new(0),
        second_head: None,
        refuses: false,
        merged: Cell::new(false),
    }
}

/// Runs the path against a fresh ledger; returns the refusal code or `merged`. `extra` names
/// parts the recorded report must also carry, so a case can prove what the merge record says.
fn outcome(label: &str, claims: &[&str], forge: &Fake, extra: &[&str]) -> Result<String, String> {
    outcome_with(
        label,
        claims,
        forge,
        extra,
        None,
        &super::Options::default(),
    )
}

/// The same path with an optional blind review already in the ledger and caller options.
fn outcome_with(
    label: &str,
    claims: &[&str],
    forge: &Fake,
    extra: &[&str],
    review: Option<&Value>,
    options: &super::Options,
) -> Result<String, String> {
    let dir = std::env::temp_dir().join(format!(
        "stenio-merge-selftest-{}-{label}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let run = || -> Result<String, HubError> {
        let mut cfg = Config::load()?;
        cfg.quota.source.clear();
        let mut store = Store::open(&dir.join("hub.db"))?;
        let join = Join {
            harness: "t".to_string(),
            model: Some("m1".to_string()),
            session: Some("s1".to_string()),
            ..Join::default()
        };
        let worker = ledger::join(&mut store, &cfg, &join)?["worker"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        if !claims.is_empty() {
            let request = ClaimRequest {
                worker: worker.clone(),
                resources: claims.iter().map(|c| c.to_string()).collect(),
                ..ClaimRequest::default()
            };
            ledger::claim(&mut store, &cfg, &request)?;
        }
        if label.contains("approved") {
            let head = if label.contains("older") {
                "0".repeat(40)
            } else {
                HEAD.to_string()
            };
            let pin = crate::hub::owner::pin(&format!("o/r#7@{head}"))?;
            let until = crate::hub::now_ms() + 60_000;
            store.write(|tx| {
                crate::hub::owner::record_approvals(tx, &[pin], until, "terminal", None)
            })?;
        }
        if label.contains("asked") {
            let question = crate::hub::ledger::Question {
                worker: worker.clone(),
                text: "Do you merge PR 7?".to_string(),
                ..Default::default()
            };
            ledger::ask(&mut store, &question)?;
        }
        if let Some(review) = review {
            crate::hub::receipt::record_pr(&mut store, &worker, "o/r", 7, review)?;
        }
        let mut ledger = Ledger::Local(Box::new(store));
        super::run(&mut ledger, forge, &worker, "o/r", 7, None, options)?;
        let said = ledger.history(Some("o/r"))?["merges"][0]["said"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let whole = [
            &worker,
            "model m1",
            "session s1",
            "o/r#7",
            HEAD,
            "0123456789abcdef",
            "git revert",
        ]
        .iter()
        .chain(extra)
        .all(|part| said.contains(*part));
        Ok(if whole { "merged".to_string() } else { said })
    };
    let out = match run() {
        Ok(said) => Ok(said),
        Err(HubError::Refused(r)) => Ok(r.code.to_string()),
        Err(e) => Err(e.to_string()),
    };
    let _ = std::fs::remove_dir_all(&dir);
    out
}

pub fn cases() -> Vec<(String, bool)> {
    const REPO: &[&str] = &["repo:o/r"];
    const BOTH: &[&str] = &["repo:o/r", "release:r"];
    type Defect = fn(&mut Fake);
    fn set(f: &mut Fake, key: &str, value: Value) {
        f.get.insert(key.to_string(), value);
    }
    fn pull(f: &mut Fake, field: &str, value: Value) {
        if let Some(body) = f.get.get_mut("repos/o/r/pulls/7") {
            body[field] = value;
        }
    }
    fn check(f: &mut Fake, status: &str, conclusion: &str) {
        set(
            f,
            "repos/o/r/commits/aaaabbbbccccddddeeeeffff0000111122223333/check-runs",
            json!({"total_count": 1, "check_runs": [{"name": "test", "status": status,
                "conclusion": conclusion, "head_sha": HEAD}]}),
        );
    }
    fn file(f: &mut Fake, name: &str) {
        set(f, "repos/o/r/pulls/7/files", json!([{"filename": name}]));
    }
    let table: Vec<(&str, &[&str], Defect, &str)> = vec![
        (
            "a verified pull request merges and is reported",
            REPO,
            |_| {},
            "merged",
        ),
        ("no claim", &[], |_| {}, "no_claim"),
        ("another claim only", &["repo:o/other"], |_| {}, "no_claim"),
        (
            "closed",
            REPO,
            |f| pull(f, "state", json!("closed")),
            "not_open",
        ),
        ("draft", REPO, |f| pull(f, "draft", json!(true)), "draft"),
        (
            "mergeable unknown",
            REPO,
            |f| pull(f, "mergeable", Value::Null),
            "not_mergeable",
        ),
        (
            "blocked by protection",
            REPO,
            |f| pull(f, "mergeable_state", json!("blocked")),
            "not_clean",
        ),
        (
            "fork",
            REPO,
            |f| {
                pull(
                    f,
                    "head",
                    json!({"sha": HEAD, "repo": {"full_name": "x/r"}}),
                )
            },
            "fork",
        ),
        (
            "no checks",
            REPO,
            |f| {
                set(
                    f,
                    "repos/o/r/commits/aaaabbbbccccddddeeeeffff0000111122223333/check-runs",
                    json!({"total_count": 0, "check_runs": []}),
                )
            },
            "no_checks",
        ),
        (
            "pending check",
            REPO,
            |f| check(f, "in_progress", ""),
            "check_failed",
        ),
        (
            "skipped check",
            REPO,
            |f| check(f, "completed", "skipped"),
            "check_failed",
        ),
        (
            "failed check",
            REPO,
            |f| check(f, "completed", "failure"),
            "check_failed",
        ),
        (
            "failed status",
            REPO,
            |f| {
                set(
                    f,
                    "repos/o/r/commits/aaaabbbbccccddddeeeeffff0000111122223333/status",
                    json!({"total_count": 1, "statuses": [{"context": "x", "state": "pending"}]}),
                )
            },
            "check_failed",
        ),
        (
            "unreadable checks",
            REPO,
            |f| {
                set(
                    f,
                    "repos/o/r/commits/aaaabbbbccccddddeeeeffff0000111122223333/check-runs",
                    json!("BROKEN"),
                )
            },
            "unreadable",
        ),
        (
            "incomplete listing",
            REPO,
            |f| {
                set(
                    f,
                    "repos/o/r/actions/runs",
                    json!({"total_count": 3, "workflow_runs": []}),
                )
            },
            "unreadable",
        ),
        (
            "workflow still running",
            REPO,
            |f| {
                set(
                    f,
                    "repos/o/r/actions/runs",
                    json!({"total_count": 1, "workflow_runs": [{"name": "ci", "status": "queued", "path": ".github/workflows/ci.yml"}]}),
                )
            },
            "check_failed",
        ),
        (
            "expected workflow absent",
            REPO,
            |f| {
                set(
                    f,
                    "repos/o/r/actions/runs",
                    json!({"total_count": 0, "workflow_runs": []}),
                );
                set(
                    f,
                    "repos/o/r/actions/workflows/ci.yml/runs",
                    json!({"total_count": 0, "workflow_runs": []}),
                );
            },
            "check_missing",
        ),
        (
            "run only in the workflow's own listing",
            REPO,
            |f| {
                set(
                    f,
                    "repos/o/r/actions/runs",
                    json!({"total_count": 0, "workflow_runs": []}),
                );
                set(
                    f,
                    "repos/o/r/actions/workflows/ci.yml/runs",
                    json!({"total_count": 1, "workflow_runs": [{"name": "ci", "status": "completed",
                        "conclusion": "success", "path": ".github/workflows/ci.yml"}]}),
                );
            },
            "merged",
        ),
        (
            "run path reported with a leading ./",
            REPO,
            |f| {
                set(
                    f,
                    "repos/o/r/actions/runs",
                    json!({"total_count": 1, "workflow_runs": [{"name": "ci", "status": "completed",
                        "conclusion": "success", "path": "./.github/workflows/ci.yml"}]}),
                );
            },
            "merged",
        ),
        (
            "the workflow's own listing is unreadable",
            REPO,
            |f| {
                set(
                    f,
                    "repos/o/r/actions/runs",
                    json!({"total_count": 0, "workflow_runs": []}),
                );
                set(
                    f,
                    "repos/o/r/actions/workflows/ci.yml/runs",
                    json!("BROKEN"),
                );
            },
            "unreadable",
        ),
        (
            "the workflow's own listing shows a failed run",
            REPO,
            |f| {
                set(
                    f,
                    "repos/o/r/actions/runs",
                    json!({"total_count": 0, "workflow_runs": []}),
                );
                set(
                    f,
                    "repos/o/r/actions/workflows/ci.yml/runs",
                    json!({"total_count": 1, "workflow_runs": [{"name": "ci", "status": "completed",
                        "conclusion": "failure", "path": ".github/workflows/ci.yml"}]}),
                );
            },
            "check_failed",
        ),
        (
            "required check absent",
            REPO,
            |f| {
                set(
                    f,
                    "repos/o/r/branches/main/protection/required_status_checks",
                    json!({"contexts": ["lint"]}),
                )
            },
            "check_missing",
        ),
        (
            "required by ruleset",
            REPO,
            |f| {
                set(
                    f,
                    "repos/o/r/rules/branches/main",
                    json!([{"type": "required_status_checks", "parameters": {"required_status_checks": [{"context": "lint"}]}}]),
                )
            },
            "check_missing",
        ),
        (
            "changes the workflow that provides the checks",
            REPO,
            |f| file(f, ".github/workflows/ci.yml"),
            "guards_itself",
        ),
        (
            "renames the checks workflow away",
            REPO,
            |f| {
                set(
                    f,
                    "repos/o/r/pulls/7/files",
                    json!([{"filename": "x", "previous_filename": ".github/workflows/ci.yml"}]),
                )
            },
            "guards_itself",
        ),
        (
            "changes the gate",
            REPO,
            |f| file(f, "src/gate/policy.toml"),
            "guards_itself",
        ),
        (
            "changes the sandbox",
            REPO,
            |f| file(f, "src/isolate/plan.rs"),
            "guards_itself",
        ),
        (
            "changes an agent hook script",
            REPO,
            |f| file(f, "scripts/agent-hooks/guard.sh"),
            "guards_itself",
        ),
        (
            "changes the ledger guard",
            REPO,
            |f| file(f, "src/hub/guard.rs"),
            "guards_itself",
        ),
        (
            "changes this path",
            REPO,
            |f| file(f, "src/hub/merge.rs"),
            "guards_itself",
        ),
        (
            "changes the grant verifier",
            REPO,
            |f| file(f, "src/hub/grant.rs"),
            "guards_itself",
        ),
        (
            "changes the owner approvals",
            REPO,
            |f| file(f, "src/hub/owner.rs"),
            "guards_itself",
        ),
        (
            "changes the engine's check configuration",
            REPO,
            |f| file(f, ".steniocheck.toml"),
            "guards_itself",
        ),
        // The owner decision of 2026-11-29: tests, scripts and ordinary CI jobs are ordinary
        // work; their checks ran on the merge ref, so green means green.
        (
            "changes a test",
            REPO,
            |f| file(f, "tests/verify.rs"),
            "merged",
        ),
        (
            "changes a script the CI runs",
            REPO,
            |f| file(f, "scripts/test.sh"),
            "merged",
        ),
        (
            "changes an ordinary CI job",
            REPO,
            |f| {
                set(
                    f,
                    "repos/o/r/contents/.github/workflows",
                    json!([{"path": ".github/workflows/ci.yml"},
                        {"path": ".github/workflows/docs.yml"}]),
                );
                f.texts.insert("docs.yml".to_string(), DOCS.to_string());
                file(f, ".github/workflows/docs.yml");
            },
            "merged",
        ),
        (
            "changes code ownership",
            REPO,
            |f| file(f, ".github/CODEOWNERS"),
            "merged",
        ),
        (
            "renames a git hook away",
            REPO,
            |f| {
                set(
                    f,
                    "repos/o/r/pulls/7/files",
                    json!([{"filename": "a", "previous_filename": ".githooks/pre-commit"}]),
                )
            },
            "merged",
        ),
        (
            "files unread",
            REPO,
            |f| pull(f, "changed_files", json!(2)),
            "unreadable",
        ),
        (
            "head moved",
            REPO,
            |f| f.second_head = Some("b".repeat(40)),
            "head_moved",
        ),
        ("forge refuses", REPO, |f| f.refuses = true, "forge_refused"),
        (
            "publishes on push",
            REPO,
            |f| f.ci = "on: push\njobs:\n  d:\n    steps:\n      - run: ./deploy.sh\n".to_string(),
            "publishes",
        ),
        (
            "publishes under the release claim",
            BOTH,
            |f| {
                f.ci =
                    "on: [push, pull_request]\njobs:\n  d:\n    steps:\n      - run: ./deploy.sh\n"
                        .to_string()
            },
            "merged",
        ),
        (
            "workflow unreadable",
            REPO,
            |f| f.ci = "on: [".to_string(),
            "publishes",
        ),
        (
            "deployment records",
            REPO,
            |f| set(f, "repos/o/r/deployments", json!([{"id": 1}])),
            "publishes",
        ),
        (
            "webhook",
            REPO,
            |f| set(f, "repos/o/r/hooks", json!([{"active": true}])),
            "publishes",
        ),
        (
            "webhooks unreadable",
            REPO,
            |f| {
                f.get.remove("repos/o/r/hooks");
            },
            "unreadable",
        ),
    ];
    let mut out: Vec<(String, bool)> = table
        .into_iter()
        .enumerate()
        .map(|(n, (label, claims, defect, want))| {
            let mut forge = good();
            defect(&mut forge);
            let got = outcome(&n.to_string(), claims, &forge, &[]);
            let ok = got.as_deref() == Ok(want) && forge.merged.get() == (want == "merged");
            if !ok {
                eprintln!("hub merge case '{label}': wanted {want}, got {got:?}");
            }
            (format!("hub merge: {label} -> {want}"), ok)
        })
        .collect();
    // A check re-run after a red result: only the newest completed run of a name speaks. An older
    // failure that a later success replaced is recorded, never a reason to block; a newer failure,
    // a run still going, or a second name that broke still refuses.
    const CHECKS: &str = "repos/o/r/commits/aaaabbbbccccddddeeeeffff0000111122223333/check-runs";
    let rerun = |f: &mut Fake, runs: Value| set(f, CHECKS, runs);
    let audit = |status: &'static str, conclusion: &'static str, done: Option<&'static str>| {
        super::Attempt {
            name: "audit",
            scope: None,
            status,
            conclusion,
            finished: done,
        }
    };
    let refusal = |runs: &[super::Attempt<'static>]| match super::judge(runs, "check", HEAD) {
        Err(HubError::Refused(r)) => format!("{}: {}", r.code, r.message),
        Ok((passed, notes)) => format!("ok {passed:?} {notes:?}"),
        Err(e) => e.to_string(),
    };
    let mut superseded = good();
    rerun(
        &mut superseded,
        json!({"total_count": 2, "check_runs": [
            {"name": "Governance Audit (Rust Native)", "status": "completed",
             "conclusion": "failure", "completed_at": "2026-12-04T23:46:26Z", "head_sha": HEAD},
            {"name": "Governance Audit (Rust Native)", "status": "completed",
             "conclusion": "success", "completed_at": "2026-12-04T23:48:14Z", "head_sha": HEAD}]}),
    );
    out.push((
        "hub merge: a check re-run after a failure merges on its newest run and records it"
            .to_string(),
        outcome(
            "rerun-passed",
            REPO,
            &superseded,
            &["superseded: Governance Audit (Rust Native) failed at 23:46, passed at 23:48"],
        )
        .as_deref()
            == Ok("merged")
            && superseded.merged.get(),
    ));
    let mut regressed = good();
    rerun(
        &mut regressed,
        json!({"total_count": 2, "check_runs": [
            {"name": "Governance Audit (Rust Native)", "status": "completed",
             "conclusion": "success", "completed_at": "2026-12-04T23:46:26Z", "head_sha": HEAD},
            {"name": "Governance Audit (Rust Native)", "status": "completed",
             "conclusion": "failure", "completed_at": "2026-12-04T23:48:14Z", "head_sha": HEAD}]}),
    );
    out.push((
        "hub merge: a newer failing run refuses instead of trusting the older success".to_string(),
        outcome("rerun-failed", REPO, &regressed, &[]).as_deref() == Ok("check_failed")
            && !regressed.merged.get(),
    ));
    let mut running = good();
    rerun(
        &mut running,
        json!({"total_count": 2, "check_runs": [
            {"name": "test", "status": "completed", "conclusion": "success",
             "completed_at": "2026-12-04T23:46:26Z", "head_sha": HEAD},
            {"name": "test", "status": "in_progress", "conclusion": null,
             "completed_at": null, "head_sha": HEAD}]}),
    );
    out.push((
        "hub merge: a run still going blocks even after a green run of the same name".to_string(),
        outcome("rerun-running", REPO, &running, &[]).as_deref() == Ok("check_failed")
            && !running.merged.get(),
    ));
    let mut split = good();
    rerun(
        &mut split,
        json!({"total_count": 2, "check_runs": [
            {"name": "audit", "status": "completed", "conclusion": "success",
             "completed_at": "2026-12-04T23:46:26Z", "head_sha": HEAD},
            {"name": "lint", "status": "completed", "conclusion": "failure",
             "completed_at": "2026-12-04T23:47:00Z", "head_sha": HEAD}]}),
    );
    out.push((
        "hub merge: each check name is judged alone, so one broken name still refuses".to_string(),
        outcome("two-names", REPO, &split, &[]).as_deref() == Ok("check_failed")
            && !split.merged.get(),
    ));
    let mut workflows = good();
    set(
        &mut workflows,
        "repos/o/r/actions/runs",
        json!({"total_count": 2, "workflow_runs": [
            {"name": "ci", "status": "completed", "conclusion": "failure",
             "updated_at": "2026-12-04T23:46:26Z", "path": ".github/workflows/ci.yml"},
            {"name": "ci", "status": "completed", "conclusion": "success",
             "updated_at": "2026-12-04T23:48:14Z", "path": ".github/workflows/ci.yml"}]}),
    );
    out.push((
        "hub merge: a workflow re-run after a failure is judged by its newest run".to_string(),
        outcome("workflow-rerun", REPO, &workflows, &[]).as_deref() == Ok("merged")
            && workflows.merged.get(),
    ));
    // Two files may declare a workflow of the same name; they are different checks, so a green
    // `ci.yml` never covers a red `deploy.yml`.
    let mut namesakes = good();
    set(
        &mut namesakes,
        "repos/o/r/actions/runs",
        json!({"total_count": 2, "workflow_runs": [
            {"name": "ci", "status": "completed", "conclusion": "success",
             "updated_at": "2026-12-04T23:48:14Z", "path": ".github/workflows/ci.yml"},
            {"name": "ci", "status": "completed", "conclusion": "failure",
             "updated_at": "2026-12-04T23:46:26Z", "path": ".github/workflows/deploy.yml"}]}),
    );
    out.push((
        "hub merge: workflows that share a name but not a path are judged apart".to_string(),
        outcome("workflow-namesake", REPO, &namesakes, &[]).as_deref() == Ok("check_failed")
            && !namesakes.merged.get(),
    ));
    out.push((
        "hub merge judge: the newest completed run speaks and the one it replaced is recorded"
            .to_string(),
        refusal(&[
            audit("completed", "failure", Some("2026-12-04T23:46:26Z")),
            audit("completed", "success", Some("2026-12-04T23:48:14Z")),
        ])
        .contains("superseded: audit failed at 23:46, passed at 23:48"),
    ));
    out.push((
        "hub merge judge: a newer failure is named with its time and blocks".to_string(),
        {
            let said = refusal(&[
                audit("completed", "success", Some("2026-12-04T23:46:26Z")),
                audit("completed", "failure", Some("2026-12-04T23:48:14Z")),
            ]);
            said.contains("check_failed")
                && said.contains("audit")
                && said.contains("failure")
                && said.contains("23:48")
        },
    ));
    out.push((
        "hub merge judge: a run still going is never superseded".to_string(),
        refusal(&[
            audit("completed", "success", Some("2026-12-04T23:46:26Z")),
            audit("in_progress", "none", None),
        ])
        .contains("in_progress"),
    ));
    out.push((
        "hub merge judge: a null finish time never outranks a completed run".to_string(),
        {
            let old = refusal(&[
                audit("completed", "failure", None),
                audit("completed", "success", Some("2026-12-04T23:48:14Z")),
            ]);
            let new = refusal(&[
                audit("completed", "success", None),
                audit("completed", "failure", Some("2026-12-04T23:48:14Z")),
            ]);
            old.contains("superseded") && new.contains("failure")
        },
    ));
    // GB-522: a blind diff review (Goldfish) of the exact head is judged when present and is the
    // required gate when the caller or `[merge] require_diff_review` asks for it.
    let review = |verdict: &str, head: &str| {
        json!({"stage": "pr-diff", "repo": "o/r", "pr": 7, "head": head,
            "diff_sha256": "a".repeat(64), "command": ["goldfish", "review"],
            "exit": if verdict == "pass" { 0 } else { 1 }, "verdict": verdict,
            "output_sha256": "b".repeat(64), "authoritative": true})
    };
    let required = super::Options {
        require_review: true,
        ..Default::default()
    };
    let reviewed = good();
    out.push((
        "hub merge: green CI and a passing pr-diff review merge with no human step".to_string(),
        outcome_with(
            "review-pass",
            REPO,
            &reviewed,
            &[],
            Some(&review("pass", HEAD)),
            &required,
        )
        .as_deref()
            == Ok("merged")
            && reviewed.merged.get(),
    ));
    let failed = good();
    out.push((
        "hub merge: a failing pr-diff review blocks the merge".to_string(),
        outcome_with(
            "review-fail",
            REPO,
            &failed,
            &[],
            Some(&review("fail", HEAD)),
            &required,
        )
        .as_deref()
            == Ok("review_failed")
            && !failed.merged.get(),
    ));
    let stale = good();
    out.push((
        "hub merge: a pr-diff review of another head proves nothing".to_string(),
        outcome_with(
            "review-stale",
            REPO,
            &stale,
            &[],
            Some(&review("pass", &"0".repeat(40))),
            &required,
        )
        .as_deref()
            == Ok("stale_receipt")
            && !stale.merged.get(),
    ));
    let missing = good();
    out.push((
        "hub merge: a required pr-diff review that does not exist refuses".to_string(),
        outcome_with("review-missing", REPO, &missing, &[], None, &required).as_deref()
            == Ok("review_missing")
            && !missing.merged.get(),
    ));
    let optional = good();
    out.push((
        "hub merge: without the gate a missing review is not invented as a refusal".to_string(),
        outcome_with(
            "review-optional",
            REPO,
            &optional,
            &[],
            None,
            &super::Options::default(),
        )
        .as_deref()
            == Ok("merged")
            && optional.merged.get(),
    ));
    let guard_grant = || -> Result<bool, Box<dyn std::error::Error>> {
        let fixture = crate::hub::grant_fixture::Fixture::new()?;
        fixture.enroll(false, "")?;
        let mut store = fixture.store()?;
        let mut cfg = Config::embedded()?;
        cfg.quota.source.clear();
        let worker = fixture.worker.clone();
        ledger::claim(
            &mut store,
            &cfg,
            &ClaimRequest {
                worker: worker.clone(),
                resources: vec!["repo:o/r".to_string()],
                ..ClaimRequest::default()
            },
        )?;
        let mut forge = good();
        file(&mut forge, "src/gate/policy.toml");
        let options = super::Options {
            request_grant: true,
            grant_for_secs: Some(86_400),
            grant_for: Some("24h".to_string()),
            ..super::Options::default()
        };
        let first = {
            let mut ledger = Ledger::Local(Box::new(store));
            super::run(&mut ledger, &forge, &worker, "o/r", 7, None, &options)
        };
        let id = match first {
            Err(HubError::Refused(refusal)) => {
                let command = refusal.extra["grant_request"]["command"]
                    .as_str()
                    .unwrap_or_default();
                let expected = format!(
                    "stenio hub grant request --worker {worker} --act merge.approve \
                     --pr o/r#7@{HEAD} --for 24h"
                );
                let id = refusal.extra["grant"]["grant"].as_str().unwrap_or_default();
                if !command.contains(&expected) || id.is_empty() {
                    return Ok(false);
                }
                id.to_string()
            }
            _ => return Ok(false),
        };
        let mut store = fixture.store()?;
        let doc = store.read(|c| crate::hub::grant::row(c, &id))?.doc;
        fixture.approve(&mut store, &id, &doc)?;
        let mut ledger = Ledger::Local(Box::new(store));
        super::run(&mut ledger, &forge, &worker, "o/r", 7, None, &options)?;
        Ok(forge.merged.get())
    };
    out.push((
        "hub merge: a protection emits a merge.approve request and merges once signed".to_string(),
        guard_grant().unwrap_or_else(|e| {
            eprintln!("hub merge grant case: {e}");
            false
        }),
    ));
    // The other side of the same path: no signer is enrolled. The case pins an empty trust root
    // explicitly, so neither the host's `/etc/stenio/owner-signers.toml` nor the release
    // `--self-test` build can decide it.
    let no_signer = || -> Result<bool, Box<dyn std::error::Error>> {
        let dir =
            std::env::temp_dir().join(format!("stenio-merge-nosigner-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        let run = || -> Result<bool, HubError> {
            let mut cfg = Config::embedded()?;
            cfg.quota.source.clear();
            let mut store = Store::open(&dir.join("hub.db"))?;
            store.trust = crate::hub::signers::Trust::default();
            let join = Join {
                harness: "test".to_string(),
                ..Join::default()
            };
            let worker = ledger::join(&mut store, &cfg, &join)?["worker"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            ledger::claim(
                &mut store,
                &cfg,
                &ClaimRequest {
                    worker: worker.clone(),
                    resources: vec!["repo:o/r".to_string()],
                    ..ClaimRequest::default()
                },
            )?;
            let mut forge = good();
            file(&mut forge, "src/gate/policy.toml");
            let options = super::Options {
                request_grant: true,
                grant_for_secs: Some(86_400),
                grant_for: Some("24h".to_string()),
                ..super::Options::default()
            };
            let mut ledger = Ledger::Local(Box::new(store));
            let expected = format!(
                "stenio hub grant request --worker {worker} --act merge.approve \
                 --pr o/r#7@{HEAD} --for 24h"
            );
            match super::run(&mut ledger, &forge, &worker, "o/r", 7, None, &options) {
                Err(HubError::Refused(refusal)) => {
                    let code = refusal.extra["grant_error"]["code"]
                        .as_str()
                        .unwrap_or_default();
                    let command = refusal.extra["grant_request"]["command"]
                        .as_str()
                        .unwrap_or_default();
                    Ok(code == "grants_off" && command.contains(&expected))
                }
                _ => Ok(false),
            }
        };
        let judged = run().unwrap_or_else(|e| {
            eprintln!("hub merge no-signer run: {e}");
            false
        });
        let _ = std::fs::remove_dir_all(&dir);
        Ok(judged)
    };
    out.push((
        "hub merge: without an enrolled signer the request is refused with grants_off".to_string(),
        no_signer().unwrap_or_else(|e| {
            eprintln!("hub merge no-signer case: {e}");
            false
        }),
    ));
    let tags = "on:\n  push:\n    tags: ['v*']\njobs:\n  r:\n    steps:\n      - run: publish\n";
    let waiting = good();
    out.push((
        "hub merge: a waiting owner question about the pull request merges and is recorded"
            .to_string(),
        outcome(
            "asked",
            REPO,
            &waiting,
            &["Warnings:", "question 1", "Do you merge PR 7?"],
        )
        .as_deref()
            == Ok("merged")
            && waiting.merged.get(),
    ));
    let approved = |label: &str, defect: Defect| {
        let mut forge = good();
        defect(&mut forge);
        let got = outcome(label, REPO, &forge, &[]);
        (got.unwrap_or_default(), forge.merged.get())
    };
    let guarded: Defect = |f| file(f, "src/gate/policy.toml");
    let mut guarded_and_asked = good();
    guarded(&mut guarded_and_asked);
    out.push((
        "hub merge: a question changes no refusal: a protected file still refuses".to_string(),
        outcome("asked", REPO, &guarded_and_asked, &[]) == Ok("guards_itself".to_string())
            && !guarded_and_asked.merged.get(),
    ));
    out.push((
        "hub merge: the owner's approval of this head merges a guarded, questioned pull request"
            .to_string(),
        approved("approved-asked", guarded).1,
    ));
    out.push((
        "hub merge: an approval of an older head lifts no guard".to_string(),
        approved("approved-older", guarded) == ("guards_itself".to_string(), false),
    ));
    out.push((
        "hub merge: an approval of an older head no longer holds a question; the warning is recorded"
            .to_string(),
        approved("approved-older-asked", |_| {}) == ("merged".to_string(), true),
    ));
    out.push((
        "hub merge: an approval lifts no failed check".to_string(),
        approved("approved-red", |f| check(f, "completed", "failure"))
            == ("check_failed".to_string(), false),
    ));
    out.push((
        "hub merge: a tag-only publisher does not run on a merge".to_string(),
        ships_on_merge(tags, "main") == Ok(None) && ships_on_merge(CI, "main") == Ok(None),
    ));
    // Mutation proof: each protection is load-bearing. A copy of the protections with one
    // entry removed lets its file through, so the refusal cases above fail on that broken copy;
    // with the list intact every sample is caught.
    let samples: &[&str] = &[
        "src/gate/policy.toml",
        "src/isolate/plan.rs",
        "scripts/agent-hooks/guard.sh",
        "scripts/agent-harness/h.sh",
        "app/.claude/settings.json",
        "app/.agents/hooks.json",
        "src/hub/hooks.rs",
        "src/hub/guard.rs",
        "src/hub/merge.rs",
        "src/hub/grant.rs",
        "src/hub/signers.rs",
        "src/hub/owner.rs",
    ];
    let none_removed = (0..super::PROTECTIONS.len()).all(|i| {
        let broken: Vec<(&'static str, &'static str)> = super::PROTECTIONS
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != i)
            .map(|(_, entry)| *entry)
            .collect();
        super::guards_with(samples[i], &[], &broken).is_none()
            && super::guards_with(samples[i], &[], super::PROTECTIONS).is_some()
    });
    out.push((
        "hub merge: mutation, a protection removed lets its file through".to_string(),
        none_removed,
    ));
    // The checks workflow is protected by the checks list, not by the protections: an empty
    // list is the broken copy on which the checks-workflow case above would fail.
    out.push((
        "hub merge: mutation, without the checks list the workflow goes through".to_string(),
        super::guards_with(".github/workflows/ci.yml", &[], super::PROTECTIONS).is_none()
            && super::guards_with(
                ".github/workflows/ci.yml",
                &[".github/workflows/ci.yml".to_string()],
                super::PROTECTIONS,
            )
            .is_some(),
    ));
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn fixtures() {
        crate::testkit::assert_cases(super::cases());
    }
}
