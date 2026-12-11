//! Mutation proof of the dispatcher, on a throwaway ledger with shell stand-ins for the runner
//! and the harness: one good setup starts one session, and each single defect starts none or ends
//! it.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use serde_json::{Value, json};

use super::{
    Dispatcher, Harness, IsolationRunner, Runner, Session, Settings, proven, resume, stop,
};
use crate::hub::store::Store;
use crate::hub::{ledger, mcp, now_ms};

const GOOD_PROBE: &str = "probe: 40 passed, 0 failed, complete: true";

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Runs the declared program directly, after leaving a mark that it was the one to start it.
struct Fake {
    probe: Result<(), String>,
    mark: PathBuf,
}

impl Runner for Fake {
    fn probe(&self) -> Result<(), String> {
        self.probe.clone()
    }

    fn command(&self, _: &Session<'_>, argv: &[String]) -> Command {
        let _ = std::fs::write(&self.mark, argv.join("\n"));
        let mut command = Command::new(&argv[0]);
        command.args(&argv[1..]);
        command
    }
}

#[derive(Clone)]
struct Case {
    enabled: bool,
    probe: bool,
    inside: bool,
    stopped: bool,
    used: Option<f64>,
    unknown_ok: bool,
    script: &'static str,
    timeout: u64,
    question: bool,
    /// Fleet slots already held by somebody else.
    taken: u32,
    /// Somebody claimed the row, then vanished: its lease expired with no result.
    abandoned: bool,
}

fn base() -> Case {
    Case {
        enabled: true,
        probe: true,
        inside: false,
        stopped: false,
        used: Some(10.0),
        unknown_ok: false,
        script: "exit 0",
        timeout: 30,
        question: false,
        abandoned: false,
        taken: 0,
    }
}

#[derive(Debug, Default)]
struct Seen {
    /// The refusal code of the pass, if it was refused.
    code: String,
    started: bool,
    outcome: String,
    argv: String,
    recorded: usize,
    broken: usize,
    held: usize,
    secs: u64,
}

fn run(label: &str, case: &Case) -> Result<Seen, String> {
    let dir = Scratch(std::env::temp_dir().join(format!(
        "stenio-dispatch-selftest-{}-{label}-{}",
        std::process::id(),
        now_ms()
    )));
    let root = &dir.0;
    let queue = root.join("governance");
    std::fs::create_dir_all(&queue).map_err(|e| e.to_string())?;
    std::fs::write(
        queue.join("backlog.md"),
        "| **GB-001** | one | a | b | open | n |\n",
    )
    .map_err(|e| e.to_string())?;
    std::fs::create_dir_all(root.join(".git")).map_err(|e| e.to_string())?;
    let db = root.join("hub.db");
    let call = |op: &str, args: Value| {
        let map = args.as_object().cloned().unwrap_or_default();
        mcp::call_local(op, &map, &db).map_err(|e| e.to_string())
    };
    let other = call("hub_join", json!({"harness": "other", "account": "acme"}))?["worker"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    {
        let mut store = Store::open(&db).map_err(|e| e.to_string())?;
        let cfg = crate::hub::config::Config::embedded().map_err(|e| e.to_string())?;
        ledger::run_start(
            &mut store,
            &cfg,
            root,
            &["GB-001".to_string()],
            None,
            "self-test",
        )
        .map_err(|e| e.to_string())?;
        if let Some(used) = case.used {
            let window = crate::hub::quota::Window {
                window: "five_hour".to_string(),
                used_pct: used,
                resets_at: None,
            };
            crate::hub::quota::put(&mut store, &cfg.quota, "acme", "self-test", &[window])
                .map_err(|e| e.to_string())?;
        }
    }
    if case.abandoned {
        let status = call("hub_status", json!({}))?;
        let run = status["items"]
            .as_array()
            .and_then(|items| items.iter().find(|i| i["row"] == "GB-001"))
            .and_then(|i| i["run"].as_str())
            .unwrap_or_default()
            .to_string();
        call(
            "hub_claim",
            json!({"worker": other, "run": run, "ttl_secs": 1, "resources": ["row:GB-001"]}),
        )?;
        std::thread::sleep(Duration::from_millis(1500));
    }
    for _ in 0..case.taken {
        call(
            "hub_claim",
            json!({"worker": other, "resources": ["fleet:slot"]}),
        )?;
    }
    if case.question {
        call(
            "hub_ask",
            json!({"worker": other, "row": "GB-001", "text": "which?"}),
        )?;
    }
    let raw = format!(
        "enabled = {}\nrepo = '{}'\ntimeout_secs = {}\n[[harness]]\nname = 'sh'\n\
         account = 'acme'\nallow_unknown_quota = {}\n\
         command = ['/bin/sh', '-c', '''{}''', 'sh', '{{row}}', '{{prompt}}']\n",
        case.enabled,
        root.display(),
        case.timeout,
        case.unknown_ok,
        case.script
            .replace("STATE", &root.join("state").display().to_string()),
    );
    let runner = Fake {
        probe: if case.probe {
            Ok(())
        } else {
            Err("absent".to_string())
        },
        mark: root.join("mark"),
    };
    let dispatcher = Dispatcher {
        settings: Settings::parse(&raw).map_err(|e| e.to_string())?,
        state: root.join("state"),
        db: Some(db.clone()),
        runner: &runner,
        inside: case.inside.then(|| "HARNESS_SESSION".to_string()),
        poll: Duration::from_millis(20),
        grace: Duration::from_millis(200),
        lease: Duration::from_secs(60),
        refresh_quota: false,
    };
    if case.stopped {
        stop(&dispatcher.state, "self-test").map_err(|e| e.to_string())?;
    }
    let began = std::time::Instant::now();
    let passed = dispatcher.once();
    let mut seen = Seen {
        secs: began.elapsed().as_secs(),
        ..Seen::default()
    };
    match passed {
        Ok(v) => {
            seen.outcome = v["sessions"][0]["outcome"]
                .as_str()
                .unwrap_or_default()
                .to_string();
        }
        Err(e) => seen.code = e.code().to_string(),
    }
    seen.argv = std::fs::read_to_string(&runner.mark).unwrap_or_default();
    seen.started = !seen.argv.is_empty();
    if let Ok((entries, broken)) = crate::gate::report_since(&dispatcher.state.join("record"), "") {
        seen.recorded = entries.len();
        seen.broken = broken;
    }
    let status = call("hub_status", json!({}))?;
    seen.held = status["items"].as_array().map_or(0, |items| {
        items
            .iter()
            .filter(|i| i["kind"] == "claim" && i["holder"] != other.as_str())
            .count()
    });
    Ok(seen)
}

/// The real runner against stand-ins for the engine binary; only `run probe` answers.
fn probe_of(label: &str, body: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    let dir = Scratch(std::env::temp_dir().join(format!(
        "stenio-dispatch-probe-{}-{label}-{}",
        std::process::id(),
        now_ms()
    )));
    let engine = dir.0.join("engine");
    let script = format!("#!/bin/sh\n[ \"$1 $2\" = 'run probe' ] || exit 2\n{body}\n");
    let written = std::fs::create_dir_all(&dir.0)
        .and_then(|()| std::fs::write(&engine, script))
        .and_then(|()| std::fs::set_permissions(&engine, std::fs::Permissions::from_mode(0o700)));
    // A just written file can be busy for a moment.
    written.is_ok()
        && (0..5).any(|_| {
            let runner = IsolationRunner {
                engine: engine.clone(),
            };
            let ok = runner.probe().is_ok();
            if !ok {
                std::thread::sleep(Duration::from_millis(20));
            }
            ok
        })
}

fn settings_refused(extra: &str, command: &str) -> bool {
    Settings::parse(&format!(
        "repo = '/w'\n{extra}\n[[harness]]\nname = 'x'\naccount = 'a'\ncommand = {command}\n"
    ))
    .is_err()
}

pub fn cases() -> Vec<(String, bool)> {
    let mut out: Vec<(String, bool)> = Vec::new();
    type Check = fn(&Seen) -> bool;
    let table: Vec<(&str, fn(&mut Case), Check)> = vec![
        (
            "a good setup starts one session through the runner, records it and frees the slot",
            |_| {},
            |s| {
                s.outcome == "exited"
                    && s.argv.contains("GB-001")
                    && s.argv.contains("work only row GB-001 of run")
                    && s.recorded == 2
                    && s.broken == 0
                    && s.held == 0
            },
        ),
        (
            "disabled starts nothing",
            |c| c.enabled = false,
            |s| s.code == "dispatch_disabled" && !s.started,
        ),
        (
            "without the isolation runner nothing starts",
            |c| c.probe = false,
            |s| s.code == "runner_absent" && !s.started && s.held == 0 && s.recorded == 1,
        ),
        (
            "a harness session cannot dispatch",
            |c| c.inside = true,
            |s| s.code == "inside_session" && !s.started,
        ),
        (
            "the stop switch starts nothing",
            |c| c.stopped = true,
            |s| s.code == "dispatch_stopped" && !s.started,
        ),
        (
            "an account over the limit starts nothing",
            |c| c.used = Some(80.0),
            |s| !s.started && s.held == 0 && s.recorded == 1,
        ),
        (
            "an unknown quota starts nothing",
            |c| c.used = None,
            |s| !s.started,
        ),
        (
            "an unknown quota starts when the harness declares it",
            |c| {
                c.used = None;
                c.unknown_ok = true;
            },
            |s| s.outcome == "exited",
        ),
        (
            "an abandoned row (lease expired, no result) is taken over",
            |c| c.abandoned = true,
            |s| s.outcome == "exited" && s.argv.contains("GB-001") && s.held == 0,
        ),
        (
            "a row with a waiting question is not started",
            |c| c.question = true,
            |s| !s.started && s.code.is_empty(),
        ),
        (
            "no free fleet slot starts nothing",
            |c| c.taken = 5,
            |s| !s.started && s.held == 0,
        ),
        (
            "the time limit ends the session and its children",
            |c| {
                c.script = "sleep 30 & sleep 30";
                c.timeout = 1;
            },
            |s| s.outcome == "timeout" && s.secs < 10 && s.held == 0,
        ),
        (
            "the stop switch ends a running session",
            |c| c.script = "mkdir -p 'STATE'; : > 'STATE/stop'; sleep 30",
            |s| s.outcome == "stopped" && s.secs < 10 && s.held == 0,
        ),
        (
            "a failing session is reported",
            |c| c.script = "exit 3",
            |s| s.outcome == "failed" && s.recorded == 2,
        ),
    ];
    for (n, (label, defect, check)) in table.into_iter().enumerate() {
        let mut case = base();
        defect(&mut case);
        let seen = run(&n.to_string(), &case);
        let ok = seen.as_ref().is_ok_and(check);
        if !ok {
            eprintln!("dispatch case '{label}': {seen:?}");
        }
        out.push((format!("dispatch: {label}"), ok));
    }
    out.push((
        "dispatch: only a runner that proves its limits passes the probe".to_string(),
        probe_of("good", &format!("echo PASS x; echo '{GOOD_PROBE}'"))
            && !probe_of("silent", "exit 0")
            && !probe_of("error", &format!("echo '{GOOD_PROBE}'; exit 1"))
            && !proven("probe: 3 passed, 1 failed, complete: true")
            && !proven("probe: 3 passed, 0 failed, complete: false")
            && !proven("probe: 0 passed, 0 failed, complete: true")
            && !proven("probe: 40 passed, 10 failed, complete: true"),
    ));
    let runner = IsolationRunner {
        engine: PathBuf::from("/e/stenio"),
    };
    let harness = Harness {
        name: "opencode".to_string(),
        account: "acme".to_string(),
        command: vec!["agent".to_string()],
        allow_hosts: Vec::new(),
        with_credential: false,
        allow_unknown_quota: false,
    };
    let session = Session {
        harness: &harness,
        repo: Path::new("/r"),
        row: "GB-001",
        timeout_secs: 100,
    };
    let built = runner.command(&session, &["agent".to_string()]);
    let wanted = "run --harness opencode --repo /r --row GB-001 --account acme \
                  --timeout 160 -- agent";
    out.push((
        "dispatch: the program of a session always stands behind `stenio run`".to_string(),
        built.get_program() == "/e/stenio"
            && built
                .get_args()
                .filter_map(|a| a.to_str())
                .eq(wanted.split_whitespace()),
    ));
    out.push((
        "dispatch: the shipped example is valid and disabled".to_string(),
        Settings::parse(include_str!("../../templates/dispatch.toml.example"))
            .is_ok_and(|s| !s.enabled && !s.harness.is_empty()),
    ));
    out.push((
        "dispatch: enabled is false unless written".to_string(),
        Settings::parse("repo = '/w'").is_ok_and(|s| !s.enabled),
    ));
    out.push((
        "dispatch: a bad configuration is refused".to_string(),
        !settings_refused("", "['a', '{prompt}']")
            && settings_refused("", "['a']")
            && settings_refused("", "['{prompt}']")
            && settings_refused("", "['/usr/bin/hermes', '{prompt}']")
            && settings_refused("runner = '/bin/env'", "['a', '{prompt}']")
            && settings_refused("net = 'host'", "['a', '{prompt}']")
            && settings_refused("slots = 9", "['a', '{prompt}']")
            && settings_refused("timeout_secs = 0", "['a', '{prompt}']"),
    ));
    out.push((
        "dispatch: resume is a record, not a gate".to_string(),
        resume_case(),
    ));
    out
}

/// `resume` clears the stop file with no terminal and leaves one line naming reason and stop time.
fn resume_case() -> bool {
    let dir = Scratch(std::env::temp_dir().join(format!(
        "stenio-dispatch-resume-{}-{}",
        std::process::id(),
        now_ms()
    )));
    let state = dir.0.join("state");
    let stopped = stop(&state, "night").is_ok() && state.join("stop").exists();
    let done = resume(&state, "morning check");
    let log = std::fs::read_to_string(state.join("resume.jsonl")).unwrap_or_default();
    stopped
        && done.is_ok_and(|v| v["stopped"] == false)
        && !state.join("stop").exists()
        && log.contains("morning check")
        && log.contains("night")
        && log.contains("\"was_stopped\":true")
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_case_holds() {
        let failed: Vec<String> = super::cases()
            .into_iter()
            .filter(|(_, ok)| !ok)
            .map(|(label, _)| label)
            .collect();
        assert!(failed.is_empty(), "{failed:?}");
    }
}
