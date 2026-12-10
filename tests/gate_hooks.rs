//! `stenio gate hook` as a harness runs it: payload on stdin, decision by exit code or JSON.
//! Every command here is only text in a payload; nothing is executed.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

struct Home(PathBuf);

impl Home {
    fn new(label: &str) -> Home {
        let dir = std::env::temp_dir().join(format!("stenio-gt-{}-{label}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temporary home");
        // The tests in this file pin the declared refusals; the default mode is audit.
        let config = dir.join(".config/stenio");
        std::fs::create_dir_all(&config).expect("config folder");
        std::fs::write(config.join("gate.toml"), "mode = \"enforce\"\n").expect("gate mode");
        Home(dir)
    }

    fn stenio(&self, args: &[&str], stdin: &str, ledger: &Path) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_stenio"))
            .args(args)
            .env_clear()
            .env("HOME", &self.0)
            .env("STENIO_HUB_DB", ledger)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn stenio");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(stdin.as_bytes())
            .expect("write payload");
        child.wait_with_output().expect("wait")
    }

    fn hook(&self, payload: &str) -> Output {
        self.stenio(&["gate", "hook"], payload, &self.0.join("hub.db"))
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const FORCE: &str =
    r#"{"tool_name":"terminal","tool_input":{"command":"git push --force"},"session_id":"s1"}"#;
const PLAIN: &str =
    r#"{"tool_name":"Bash","tool_input":{"command":"git status"},"session_id":"s1"}"#;
const DEPLOY: &str = r#"{"tool_name":"shell","tool_input":{"command":"docker stack deploy -c s.yml a"},"session_id":"s1"}"#;

#[test]
fn deny_exits_two_and_ordinary_work_is_silent() {
    let home = Home::new("deny");
    let denied = home.hook(FORCE);
    assert_eq!(denied.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&denied.stderr).contains("GATE-HISTORY"));
    let allowed = home.hook(PLAIN);
    assert_eq!(allowed.status.code(), Some(0));
    assert!(allowed.stdout.is_empty() && allowed.stderr.is_empty());
}

#[test]
fn a_payload_that_is_not_json_is_denied_not_ignored() {
    let home = Home::new("unreadable");
    let out = home.hook("{this is not json");
    assert_eq!(
        out.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("GATE-UNREAD"), "{said}");
    let decision = String::from_utf8_lossy(&out.stdout);
    assert!(decision.contains("\"deny\""), "{decision}");
    let plain = home.hook(PLAIN);
    assert_eq!(
        plain.status.code(),
        Some(0),
        "an ordinary call stays allowed"
    );
}

#[test]
fn antigravity_gets_deny_or_ask_never_allow() {
    let home = Home::new("agy");
    let call = |command: &str| {
        let payload = format!(
            r#"{{"toolCall":{{"name":"run_command","args":{{"CommandLine":"{command}"}}}},"conversationId":"c"}}"#
        );
        let out = home.hook(&payload);
        assert_eq!(out.status.code(), Some(0));
        String::from_utf8_lossy(&out.stdout).to_string()
    };
    assert!(call("reboot").contains(r#""decision":"deny""#));
    assert_eq!(call("ls").trim(), r#"{"decision":"ask"}"#);
}

#[test]
fn an_unusable_ledger_keeps_the_list_and_never_locks_out_work() {
    let home = Home::new("broken");
    let ledger = home.0.join("not-a-database");
    std::fs::write(&ledger, "garbage, not sqlite").expect("write");
    let run = |p: &str| home.stenio(&["gate", "hook"], p, &ledger).status.code();
    assert_eq!(run(FORCE), Some(2));
    assert_eq!(run(DEPLOY), Some(2));
    assert_eq!(run(PLAIN), Some(0));
    // GB-470: an unreadable payload was the one gap in "an unusable ledger never locks work out":
    // the list still applies, and the payload that cannot be read is judged, not ignored.
    assert_eq!(run("not json"), Some(2));
}

#[test]
fn a_held_lease_allows_publishing_only_to_its_holder() {
    let home = Home::new("lease");
    let ledger = home.0.join("hub.db");
    let hub = |args: &[&str]| home.stenio(args, "", &ledger);
    let joined = hub(&[
        "hub",
        "join",
        "--harness",
        "hermes",
        "--account",
        "t",
        "--session",
        "s1",
        "--json",
    ]);
    let text = String::from_utf8_lossy(&joined.stdout).to_string();
    let reply: serde_json::Value = serde_json::from_str(&text).expect("join answers JSON");
    let worker = reply["worker"].as_str().expect("worker id");
    assert_eq!(home.hook(DEPLOY).status.code(), Some(2));
    // A claim of another target lifts nothing.
    let unrelated = hub(&["hub", "claim", "--worker", worker, "release:nothing-at-all"]);
    assert_eq!(unrelated.status.code(), Some(0));
    assert_eq!(home.hook(DEPLOY).status.code(), Some(2));
    let claimed = hub(&["hub", "claim", "--worker", worker, "deploy:a"]);
    assert_eq!(claimed.status.code(), Some(0));
    assert_eq!(home.hook(DEPLOY).status.code(), Some(0));
    // The directory and the repository path of its remote name a target too.
    let repo = home.0.join("work");
    std::fs::create_dir_all(repo.join(".git")).expect("work tree");
    std::fs::write(
        repo.join(".git/config"),
        "[remote \"origin\"]\n\turl = git@example.com:org/Productive.git\n",
    )
    .expect("config");
    let push = format!(
        r#"{{"tool_name":"shell","tool_input":{{"command":"git push origin v1.2.3"}},"cwd":"{}","session_id":"s1"}}"#,
        repo.display()
    );
    assert_eq!(home.hook(&push).status.code(), Some(2));
    let named = hub(&["hub", "claim", "--worker", worker, "release:product"]);
    assert_eq!(named.status.code(), Some(0));
    assert_eq!(home.hook(&push).status.code(), Some(0));
    // A `cd` before the command moves the target with it.
    let moved = DEPLOY.replace(
        "docker stack deploy -c s.yml a",
        &format!("cd {} && git push origin v1.2.3", repo.display()),
    );
    assert_eq!(home.hook(&moved).status.code(), Some(0));
    // No lease lifts a teardown.
    let teardown = DEPLOY.replace("stack deploy -c s.yml a", "stack rm a");
    let refused = home.hook(&teardown);
    assert_eq!(refused.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("GATE-TEARDOWN"));
    let other = DEPLOY.replace("s1", "s2");
    assert_eq!(home.hook(&other).status.code(), Some(2));
    assert_eq!(home.hook(FORCE).status.code(), Some(2));
}

#[test]
fn every_judged_call_is_recorded_and_redacted() {
    let home = Home::new("audit");
    home.hook(PLAIN);
    home.hook(r#"{"tool_name":"Bash","tool_input":{"command":"API_TOKEN=hunter2value reboot"}}"#);
    let ledger = home.0.join("hub.db");
    let report = home.stenio(&["gate", "report"], "", &ledger);
    let text = String::from_utf8_lossy(&report.stdout).to_string();
    assert_eq!(report.status.code(), Some(0), "{text}");
    assert!(
        text.contains("entries=2") && text.contains("chain ok"),
        "{text}"
    );
    assert!(!text.contains("hunter2value"), "{text}");
}

#[test]
fn an_override_of_an_ordinary_rule_is_a_record_and_the_trust_anchor_stays_a_persons() {
    let home = Home::new("owner");
    let ledger = home.0.join("hub.db");
    // GB-753: no terminal and no typed word; the lift is recorded.
    let lift = home.stenio(
        &[
            "gate",
            "override",
            "--rule",
            "GATE-POWER",
            "--for",
            "1h",
            "--reason",
            "x",
        ],
        "",
        &ledger,
    );
    // A host that enforces signed grants (GB-834 shape) answers with the grant line instead, and
    // never with the terminal refusal this row removed.
    let said = String::from_utf8_lossy(&lift.stderr).to_string();
    assert!(
        lift.status.code() == Some(0) || said.contains("needs a grant the owner signed"),
        "{lift:?}"
    );
    assert!(
        !said.contains("interactive terminal") && !said.contains("agent session"),
        "{said}"
    );
    // The trust anchor still needs a person at a terminal: a pipe is refused.
    let trust = home.stenio(
        &[
            "gate",
            "override",
            "--rule",
            "GATE-TRUST",
            "--for",
            "1h",
            "--reason",
            "x",
            "--match",
            "abcdef",
        ],
        "GATE-TRUST\n",
        &ledger,
    );
    assert_eq!(trust.status.code(), Some(1), "{trust:?}");
}

#[test]
fn gb421_every_audit_entry_names_the_harness() {
    let home = Home::new("harness");
    home.hook(r#"{"toolCall":{"name":"run_command","args":{"CommandLine":"git status"}}}"#);
    home.hook(PLAIN);
    let dir = home.0.join(".local/state/stenio/gate/audit");
    let mut text = String::new();
    for entry in std::fs::read_dir(&dir).expect("audit dir") {
        let path = entry.expect("entry").path();
        // Beside each record lies its anchor.
        if path.extension().is_none_or(|x| x != "jsonl") {
            continue;
        }
        text.push_str(&std::fs::read_to_string(path).expect("audit file"));
    }
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "{text}");
    assert!(lines[0].contains(r#""harness":"antigravity""#), "{text}");
    // The test runner is no harness and the environment is empty.
    assert!(
        lines[1].contains(r#""harness":""#) && !lines[1].contains(r#""harness":null"#),
        "{text}"
    );
}

#[test]
fn a_small_host_gets_no_unbounded_journal_read() {
    let home = Home::new("small");
    let config = home.0.join(".config/stenio");
    std::fs::create_dir_all(&config).expect("config folder");
    std::fs::write(
        config.join("gate.toml"),
        "mode = \"enforce\"\nsmall_hosts = [\"tiny\"]\n",
    )
    .expect("config");
    let run = |command: &str| {
        let payload = format!(
            r#"{{"tool_name":"Bash","tool_input":{{"command":"{command}"}},"session_id":"s1"}}"#
        );
        home.hook(&payload)
    };
    let denied = run("ssh me@tiny journalctl -u x");
    assert_eq!(denied.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&denied.stderr).contains("GATE-LOAD"));
    assert_eq!(
        run("ssh tiny 'journalctl --since today | tail'")
            .status
            .code(),
        Some(2)
    );
    for bounded in [
        "ssh tiny journalctl --since today -n 200 -u x",
        "ssh tiny 'journalctl -S -1h --lines=50'",
        "ssh tiny journalctl --disk-usage",
        "ssh big journalctl -u x",
        "journalctl -u x",
    ] {
        assert_eq!(run(bounded).status.code(), Some(0), "{bounded}");
    }
}
