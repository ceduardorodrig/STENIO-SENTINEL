//! `--self-test` of the sentinel: each check on a good input and on a broken one. Everything is
//! in memory or in a scratch directory that is removed.

use serde_json::json;
use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;

use super::facts::{self, Filter, Question, World};
use super::registry::Registry;
use super::snapshot::{Checkout, Container, Node, Section, Snapshot};
use super::{checkouts, probe, scrub, topology};

fn checkout(path: &str, remote: &str) -> Checkout {
    Checkout {
        path: path.to_string(),
        remote: Some(checkouts::normalize_remote(remote)),
        branch: None,
        linked: false,
        workdir: false,
    }
}

fn snapshot(host: &str) -> Snapshot {
    let mut s = Snapshot::now(host);
    s.hosts = Section::of(vec![Node {
        name: host.to_string(),
        os: "linux".to_string(),
        online: Some(true),
        tags: Vec::new(),
        last_seen: None,
    }]);
    s.containers = Section::of(Vec::new());
    s
}

fn world(registry: Option<&Registry>, snapshots: Vec<Snapshot>) -> World<'_> {
    World {
        registry,
        snapshots,
        blind: Vec::new(),
    }
}

fn services(world: &World<'_>) -> serde_json::Value {
    facts::answer(Question::Services, world, &Filter::default())
}

fn duplicate_cases() -> bool {
    let one = checkout("/r/app", "https://forge.invalid/team/app.git");
    let two = checkout("/r/app-copy", "git@forge.invalid:team/app");
    let mut linked = two.clone();
    linked.linked = true;
    let ids = |list: &[Checkout]| {
        checkouts::judge("node-a", list, None)
            .iter()
            .filter(|v| v.rule_id == checkouts::DUPLICATE_ID)
            .count()
    };
    ids(&[one.clone(), two]) == 1 && ids(&[one.clone(), linked]) == 0 && ids(&[one]) == 0
}

fn coverage_cases() -> bool {
    let Ok(registry) = toml::from_str::<Registry>("[[host]]\nname = \"node-b\"\n") else {
        return false;
    };
    let mut stale = snapshot("node-a");
    stale.observed_at = "2000-01-01T00:00:00Z".to_string();
    let mut partial = snapshot("node-a");
    partial.containers = Section::blind("no answer");
    let is = |w: World<'_>, expected: &str| services(&w)["verdict"] == expected;
    is(world(None, vec![snapshot("node-a")]), "OK")
        && is(
            world(Some(&registry), vec![snapshot("node-a")]),
            "INCOMPLETE",
        )
        && is(world(None, vec![stale]), "INCOMPLETE")
        && is(world(None, vec![partial]), "INCOMPLETE")
        && is(world(None, Vec::new()), "INCOMPLETE")
}

/// Assembled so that this file holds no token-shaped literal.
fn planted() -> [String; 4] {
    [
        format!("ghp_{}", "a1B2c3D4e5".repeat(4)),
        format!("DB_{}=Zk39sLm4Qp7vRt8z", "PASSWORD"),
        format!("https://bot:{}@forge.invalid/x", "Zk39sLm4Qp7v"),
        format!("SIGNING_{}", "KEY"),
    ]
}

fn scrub_cases() -> bool {
    let mut s = snapshot("node-a");
    s.containers = Section::of(
        planted()
            .into_iter()
            .map(|image| Container {
                name: "web".to_string(),
                state: "running".to_string(),
                health: "healthy".to_string(),
                image,
                stack: None,
            })
            .collect(),
    );
    let out = services(&world(None, vec![s])).to_string();
    planted().iter().all(|p| !out.contains(p.as_str()))
        && out.contains(scrub::WITHHELD)
        && scrub::json(json!({"n": "nginx:1.27"}))["n"] == "nginx:1.27"
}

/// Whether a new literal fires, and whether the baseline refuses growth and accepts shrinking.
fn literal_cases(dir: &Path) -> Option<(bool, bool)> {
    let names = BTreeSet::from(["node-a".to_string()]);
    let source = dir.join("main.sh");
    std::fs::write(&source, "ping node-a\n").ok()?;
    topology::write_baseline(dir, &names).ok()?;
    let errors = || {
        topology::audit(dir, &names, None).map(|f| {
            f.iter()
                .filter(|v| v.rule_id == topology::LITERAL_ID)
                .count()
        })
    };
    let clean = errors() == Ok(0);
    std::fs::write(&source, "ping node-a\nssh node-a\n").ok()?;
    let fires = errors() == Ok(1);
    let refused = matches!(
        topology::write_baseline(dir, &names),
        Err((super::FINDINGS, _))
    );
    std::fs::write(&source, "true\n").ok()?;
    let shrinks = topology::write_baseline(dir, &names) == Ok(0);
    Some((clean && fires, refused && shrinks))
}

pub fn self_test_cases() -> Vec<(String, bool)> {
    let dir = std::env::temp_dir().join(format!("stenio-sentinel-selftest-{}", std::process::id()));
    let literals = std::fs::create_dir_all(&dir)
        .ok()
        .and_then(|()| literal_cases(&dir));
    let removed = std::fs::remove_dir_all(&dir).is_ok();
    let (new_literal, ratchet) = literals.unwrap_or((false, false));
    let slow = probe::run("sleep", &["5"], Duration::from_millis(100));
    vec![
        (
            "sentinel: a second checkout of one remote is found; a worktree is not one".to_string(),
            duplicate_cases(),
        ),
        (
            "sentinel: an unseen, stale, partial or empty fleet is incomplete, never OK"
                .to_string(),
            coverage_cases(),
        ),
        (
            "sentinel: secret fixtures never reach an answer".to_string(),
            scrub_cases(),
        ),
        (
            "sentinel: a new host literal is an error against the baseline".to_string(),
            new_literal && removed,
        ),
        (
            "sentinel: the topology baseline shrinks and refuses to grow".to_string(),
            ratchet,
        ),
        (
            "sentinel: a local command is cut off at its limit".to_string(),
            slow.is_err_and(|e| e.contains("timed out")),
        ),
    ]
}
