//! The host's `mode`: `audit` (the default) records and lets a command run, `enforce` denies as
//! the list reads, and the trust floor keeps the auditor out of an agent's reach.
//! Every command here is only text in a payload; nothing in it is executed.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

struct Home(PathBuf);

impl Home {
    fn new(label: &str) -> Home {
        let dir = std::env::temp_dir().join(format!("stenio-gm-{}-{label}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temporary home");
        Home(dir)
    }

    /// The host file. Written after `new`, so a test that names no mode gets the default.
    fn config(&self, text: &str) {
        let dir = self.0.join(".config/stenio");
        std::fs::create_dir_all(&dir).expect("config folder");
        std::fs::write(dir.join("gate.toml"), text).expect("host file");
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

    fn ledger(&self) -> PathBuf {
        self.0.join("hub.db")
    }

    fn hook(&self, command: &str) -> Output {
        let payload = format!(
            r#"{{"tool_name":"Bash","tool_input":{{"command":"{command}"}},"cwd":"/tmp/work","session_id":"s1"}}"#
        );
        self.stenio(&["gate", "hook"], &payload, &self.ledger())
    }

    fn write_hook(&self, file: &str) -> Output {
        let payload = format!(
            r#"{{"tool_name":"Write","tool_input":{{"file_path":"{file}","content":"x"}},"cwd":"/tmp/work","session_id":"s1"}}"#
        );
        self.stenio(&["gate", "hook"], &payload, &self.ledger())
    }

    /// Every record of this host, as one text.
    fn audit(&self) -> String {
        let dir = self.0.join(".local/state/stenio/gate/audit");
        let mut text = String::new();
        let entries = std::fs::read_dir(&dir).expect("audit dir");
        for entry in entries {
            let path = entry.expect("entry").path();
            if path.extension().is_some_and(|x| x == "jsonl") {
                text.push_str(&std::fs::read_to_string(path).expect("audit file"));
            }
        }
        text
    }

    fn audit_json(&self, since: &str) -> Output {
        self.stenio(
            &["gate", "audit", "--since", since, "--json"],
            "",
            &self.ledger(),
        )
    }
}

const DESTROY: &str = "rm -rf /mnt/BACKUP/audit-mode-check";

#[test]
fn an_absent_mode_records_the_command_and_lets_it_run() {
    let home = Home::new("default");
    // No host file at all: the default is audit.
    let out = home.hook(DESTROY);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = home.audit();
    assert!(text.contains(r#""decision":"allowed_by_audit""#), "{text}");
    assert!(text.contains(r#""rule":"GATE-DESTROY""#), "{text}");
    assert!(
        text.contains(&format!(r#""command":"{DESTROY}""#)),
        "the record carries the command as it was given: {text}"
    );
    // The owner reads the same record through one command, with the command text intact.
    let listed = home.audit_json("24h");
    let said = String::from_utf8_lossy(&listed.stdout).to_string();
    assert_eq!(listed.status.code(), Some(0), "{said}");
    assert!(
        said.contains("allowed_by_audit") && said.contains(DESTROY),
        "{said}"
    );
    assert!(said.contains(r#""chain_ok":true"#), "{said}");
}

#[test]
fn enforce_mode_refuses_exactly_as_before() {
    let home = Home::new("enforce");
    home.config("mode = \"enforce\"\n");
    let out = home.hook(DESTROY);
    assert_eq!(out.status.code(), Some(2));
    let why = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(why.contains("GATE-DESTROY"), "{why}");
    let text = home.audit();
    assert!(text.contains(r#""decision":"denied""#), "{text}");
    assert!(!text.contains("allowed_by_audit"), "{text}");
    // The check answers the same way.
    let checked = home.stenio(&["gate", "check", "--command", DESTROY], "", &home.ledger());
    assert_eq!(checked.status.code(), Some(2));
}

#[test]
fn deny_rules_keeps_one_rule_enforced_in_audit_mode() {
    let home = Home::new("deny-rules");
    home.config("deny_rules = [\"GATE-POWER\"]\n");
    let power = home.hook("reboot");
    assert_eq!(power.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&power.stderr).contains("GATE-POWER"));
    assert_eq!(home.hook(DESTROY).status.code(), Some(0));
}

#[test]
fn the_trust_floor_survives_audit_mode() {
    let home = Home::new("floor");
    // Audit is the default, and the floor is the one rule it does not cover.
    home.config("# audit is the default; the trust anchor is the floor\n");
    let anchor = "/mnt/NVME_PCI/work/STENIO-SENTINEL/src/gate/policy.rs";
    let out = home.write_hook(anchor);
    assert_eq!(
        out.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("GATE-TRUST"));
    // An ordinary write in the same mode proceeds and is recorded.
    assert_eq!(home.write_hook("/tmp/work/notes.md").status.code(), Some(0));
}

#[test]
fn authorize_records_the_owners_words_and_lifts_nothing() {
    let home = Home::new("authorize");
    home.config("mode = \"enforce\"\n");
    let words = "pode rodar o backup do cliente, eu confiro depois";
    let out = home.stenio(
        &[
            "gate",
            "authorize",
            "--reason",
            words,
            "--for",
            "3h",
            "--rules",
            "GATE-SELF",
        ],
        "",
        &home.ledger(),
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = home.audit();
    assert!(text.contains(words), "the owner's words verbatim: {text}");
    assert!(text.contains(r#""source":"owner-message""#), "{text}");
    assert!(text.contains(r#""decision":"authorized""#), "{text}");
    // It recorded nothing that unlocks a rule: the same command is still refused here.
    let command = "stenio gate override --rule GATE-POWER --for 1h --reason x";
    assert_eq!(home.hook(command).status.code(), Some(2));
    // A one-word reason is not the owner's sentence.
    let short = home.stenio(
        &["gate", "authorize", "--reason", "ok", "--for", "3h"],
        "",
        &home.ledger(),
    );
    assert_eq!(short.status.code(), Some(1));
    let single = home.stenio(
        &["gate", "authorize", "--reason", "autorizado", "--for", "3h"],
        "",
        &home.ledger(),
    );
    assert_eq!(single.status.code(), Some(1));
}

#[test]
fn the_audit_stream_lists_authorizations_and_denials_together() {
    let home = Home::new("stream");
    home.config("mode = \"enforce\"\n");
    let words = "libera as limpezas de hoje, eu acompanho";
    let granted = home.stenio(
        &["gate", "authorize", "--reason", words, "--for", "2h"],
        "",
        &home.ledger(),
    );
    assert_eq!(granted.status.code(), Some(0));
    assert_eq!(home.hook(DESTROY).status.code(), Some(2));
    let listed = home.audit_json("24h");
    let said = String::from_utf8_lossy(&listed.stdout).to_string();
    assert!(said.contains(r#""decision":"authorized""#), "{said}");
    assert!(said.contains(r#""decision":"denied""#), "{said}");
    assert!(said.contains(words), "{said}");
    assert!(said.contains(DESTROY), "{said}");
}
