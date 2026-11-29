//! Mutation proof of the merge path: one good pull request merges, and each single defect added to
//! it refuses with its own code and leaves the merge call unmade.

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
    jobs:\n  t:\n    steps:\n      # a release comment does not count\n      - run: scripts/test.sh\n";

struct Fake {
    get: BTreeMap<String, Value>,
    ci: String,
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

    fn raw(&self, _: &str) -> Result<String, String> {
        Ok(self.ci.clone())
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
        pulls: Cell::new(0),
        second_head: None,
        refuses: false,
        merged: Cell::new(false),
    }
}

/// Runs the path against a fresh ledger; returns the refusal code or `merged`.
fn outcome(label: &str, claims: &[&str], forge: &Fake) -> Result<String, String> {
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
        let mut ledger = Ledger::Local(Box::new(store));
        super::run(&mut ledger, forge, &worker, "o/r", 7, None)?;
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
                )
            },
            "check_missing",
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
            "changes a workflow",
            REPO,
            |f| file(f, ".github/workflows/ci.yml"),
            "guards_itself",
        ),
        (
            "changes the gate",
            REPO,
            |f| file(f, "src/gate/policy.toml"),
            "guards_itself",
        ),
        (
            "changes this path",
            REPO,
            |f| file(f, "src/hub/merge.rs"),
            "guards_itself",
        ),
        (
            "changes a script the CI runs",
            REPO,
            |f| file(f, "scripts/test.sh"),
            "guards_itself",
        ),
        (
            "renames a hook away",
            REPO,
            |f| {
                set(
                    f,
                    "repos/o/r/pulls/7/files",
                    json!([{"filename": "a", "previous_filename": ".githooks/pre-commit"}]),
                )
            },
            "guards_itself",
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
            let got = outcome(&n.to_string(), claims, &forge);
            let ok = got.as_deref() == Ok(want) && forge.merged.get() == (want == "merged");
            if !ok {
                eprintln!("hub merge case '{label}': wanted {want}, got {got:?}");
            }
            (format!("hub merge: {label} -> {want}"), ok)
        })
        .collect();
    let tags = "on:\n  push:\n    tags: ['v*']\njobs:\n  r:\n    steps:\n      - run: publish\n";
    let waiting = good();
    out.push((
        "hub merge: a waiting owner question about the pull request -> owner_question".to_string(),
        outcome("asked", REPO, &waiting).as_deref() == Ok("owner_question")
            && !waiting.merged.get(),
    ));
    let approved = |label: &str, defect: Defect| {
        let mut forge = good();
        defect(&mut forge);
        let got = outcome(label, REPO, &forge);
        (got.unwrap_or_default(), forge.merged.get())
    };
    let guarded: Defect = |f| file(f, "src/gate/policy.toml");
    out.push((
        "hub merge: the owner's approval of this head merges a guarded, questioned pull request"
            .to_string(),
        approved("approved-asked", guarded).1,
    ));
    out.push((
        "hub merge: an approval of an older head releases neither the guard nor the question"
            .to_string(),
        approved("approved-older", guarded) == ("guards_itself".to_string(), false)
            && approved("approved-older-asked", |_| {}) == ("owner_question".to_string(), false),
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
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn fixtures() {
        crate::testkit::assert_cases(super::cases());
    }
}
