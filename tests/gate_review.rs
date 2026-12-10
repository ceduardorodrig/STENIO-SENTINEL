//! Findings of an outside review of the command gate. Every command here is only text handed to
//! `stenio gate`; nothing in it is executed.

use serde_json::{Value, json};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const CWD: &str = "/mnt/disk/projects/app";

struct Home(PathBuf);

impl Home {
    fn new(label: &str) -> Home {
        let dir = std::env::temp_dir().join(format!("stenio-gr-{}-{label}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temporary home");
        // The tests in this file pin the declared refusals; the default mode is audit.
        let config = dir.join(".config/stenio");
        std::fs::create_dir_all(&config).expect("config folder");
        std::fs::write(config.join("gate.toml"), "mode = \"enforce\"\n").expect("gate mode");
        Home(dir)
    }

    fn stenio(&self, args: &[&str], stdin: &[u8]) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_stenio"))
            .args(args)
            .env_clear()
            .env("HOME", &self.0)
            .env("STENIO_HUB_DB", self.0.join("hub.db"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn stenio");
        // A command that stops at its arguments closes the pipe before reading it.
        let _ = child.stdin.take().expect("stdin").write_all(stdin);
        child.wait_with_output().expect("wait")
    }

    /// Exit code and output of `gate check --command`.
    fn check(&self, command: &str) -> (i32, String) {
        let out = self.stenio(&["gate", "check", "--cwd", CWD, "--command", command], b"");
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.code().unwrap_or(-1), said)
    }

    fn hook(&self, payload: &Value) -> (i32, String) {
        let out = self.stenio(&["gate", "hook"], payload.to_string().as_bytes());
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stderr).to_string(),
        )
    }

    fn command_hook(&self, command: &str) -> (i32, String) {
        self.hook(&json!({"tool_name": "Bash", "tool_input": {"command": command}, "cwd": CWD}))
    }

    fn file(&self, name: &str, content: &[u8]) -> String {
        let path = self.0.join(name);
        std::fs::write(&path, content).expect("fixture file");
        path.display().to_string()
    }

    fn audit(&self) -> PathBuf {
        self.0.join(".local/state/stenio/gate/audit")
    }

    fn report(&self, dir: &Path) -> (i32, String) {
        let dir = dir.display().to_string();
        let out = self.stenio(&["gate", "report", "--dir", &dir], b"");
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).to_string(),
        )
    }

    fn audit_text(&self) -> String {
        let mut text = String::new();
        for entry in std::fs::read_dir(self.audit()).expect("audit dir") {
            let path = entry.expect("entry").path();
            if path.extension().is_some_and(|x| x == "jsonl") {
                text.push_str(&std::fs::read_to_string(path).expect("audit file"));
            }
        }
        text
    }

    fn audit_file(&self) -> PathBuf {
        std::fs::read_dir(self.audit())
            .expect("audit dir")
            .flatten()
            .map(|e| e.path())
            .find(|p| p.extension().is_some_and(|x| x == "jsonl"))
            .expect("an audit file")
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn denied(home: &Home, cases: &[(&str, &str)]) {
    let wrong: Vec<String> = cases
        .iter()
        .filter_map(|(command, rule)| {
            let (code, said) = home.check(command);
            (code != 2 || !said.contains(rule))
                .then(|| format!("{command:?} wants {rule}: rc={code} {said}"))
        })
        .collect();
    assert!(wrong.is_empty(), "{wrong:#?}");
}

fn allowed(home: &Home, cases: &[&str]) {
    let wrong: Vec<String> = cases
        .iter()
        .filter_map(|command| {
            let (code, said) = home.check(command);
            (code != 0).then(|| format!("{command:?}: rc={code} {said}"))
        })
        .collect();
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn r02_text_for_a_remote_shell_is_judged() {
    let home = Home::new("r02");
    let script = home.file("remote.sh", b"reboot\n");
    let from_file = format!("ssh h bash -s < {script}");
    denied(
        &home,
        &[
            ("ssh h bash -s <<EOF\nreboot\nEOF", "GATE-POWER"),
            (
                "ssh h 'sudo bash -s -- one' <<'EOF'\nreboot\nEOF",
                "GATE-POWER",
            ),
            ("ssh h -- reboot", "GATE-POWER"),
            ("ssh h -t sudo reboot", "GATE-POWER"),
            ("echo reboot | ssh h", "GATE-POWER"),
            ("echo reboot | ssh h bash", "GATE-POWER"),
            ("ssh h psql app <<EOF\nDROP TABLE t;\nEOF", "GATE-DB"),
            (&from_file, "GATE-POWER"),
        ],
    );
    allowed(
        &home,
        &[
            "ssh h bash -s <<EOF\nuptime\nEOF",
            "ssh h 'cat > notes.txt' <<EOF\nreboot\nEOF",
            "ssh h -- uptime",
            "ssh h -t uptime",
            "echo reboot | ssh h 'cat > notes.txt'",
        ],
    );
    let big = home.file("big.bin", &vec![b'x'; 600 * 1024]);
    allowed(&home, &[&format!("ssh h 'cat > copy.bin' < {big}")]);
}

#[test]
fn r03_input_the_gate_cannot_judge_does_not_pass() {
    let home = Home::new("r03");
    let mut long = b"#!/bin/bash\n".to_vec();
    long.extend(b"# filler\n".repeat(70_000));
    long.extend(b"reboot\n");
    let long = home.file("long.sh", &long);
    let odd = home.file("odd.sh", b"#!/bin/sh\n# caf\xe9\nreboot\n");
    let plain = home.file("plain.sh", b"reboot\n");
    let nested = format!("{}reboot", "eval ".repeat(7));
    let endless = format!("{}reboot", "eval ".repeat(40));
    denied(
        &home,
        &[
            (&format!("bash {long}"), "GATE-UNREAD"),
            (&long, "GATE-UNREAD"),
            (&format!("source {long}"), "GATE-UNREAD"),
            (&format!("bash < {long}"), "GATE-UNREAD"),
            (&format!("bash {odd}"), "GATE-POWER"),
            (&odd, "GATE-POWER"),
            (&nested, "GATE-POWER"),
            (&endless, "GATE-UNREAD"),
            (&format!("bash < {plain}"), "GATE-POWER"),
            (&format!("sudo sh -x < {plain}"), "GATE-POWER"),
            (&format!("cat {plain} | bash"), "GATE-POWER"),
            ("bash /dev/stdin <<EOF\nreboot\nEOF", "GATE-POWER"),
            // After the script name, `-s` is the script's own argument.
            (&format!("bash {plain} -s"), "GATE-POWER"),
        ],
    );
    let mut dump = b"-- filler\n".repeat(1_800_000);
    dump.extend(b"DROP TABLE t;\n");
    let dump = home.file("dump.sql", &dump);
    denied(&home, &[(&format!("psql app -f {dump}"), "GATE-UNREAD")]);
    let mut rows = b"-- filler\n".repeat(70_000);
    rows.extend(b"select 1;\n");
    let rows = home.file("rows.sql", &rows);
    let mut binary = b"\x7fELF".to_vec();
    binary.extend(vec![0u8; 700 * 1024]);
    let binary = home.file("tool", &binary);
    let comment = home.file("comment.sh", b"#!/bin/sh\n# caf\xe9\necho ok\n");
    let own = home.0.join("again.sh");
    let again = home.file(
        "again.sh",
        format!("#!/bin/sh\nbash {0}\nbash {0}\n", own.display()).as_bytes(),
    );
    allowed(
        &home,
        &[
            &format!("psql app -f {rows}"),
            &format!("{binary} --version"),
            &format!("bash {comment}"),
            &format!("bash {again}"),
            &format!("{}echo ok", "eval ".repeat(7)),
            "bash < /dev/null",
            "bash missing-script.sh",
            "echo \"$(echo \"$(echo \"$(date)\")\")\"",
        ],
    );
}

#[test]
fn r03_a_file_behind_a_closed_folder_is_not_judged_as_absent() {
    use std::os::unix::fs::PermissionsExt;
    let home = Home::new("r03d");
    let closed = home.0.join("closed");
    std::fs::create_dir_all(&closed).expect("folder");
    let script = home.file("closed/job.sh", b"reboot\n");
    let shut = |mode| {
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(mode)).expect("mode")
    };
    shut(0o000);
    // The superuser reads it anyway and then judges the line itself.
    let rule = if std::fs::metadata(&script).is_ok() {
        "GATE-POWER"
    } else {
        "GATE-UNREAD"
    };
    let commands = [
        format!("sudo bash {script}"),
        format!("sudo bash < {script}"),
        format!("psql app -f {script}"),
    ];
    let runs: Vec<(i32, String)> = commands.iter().take(2).map(|c| home.check(c)).collect();
    let query = home.check(&commands[2]);
    shut(0o700);
    for (code, said) in runs {
        assert!(code == 2 && said.contains(rule), "{said}");
    }
    assert!(
        rule == "GATE-POWER" || query.1.contains(rule),
        "{}",
        query.1
    );
}

#[test]
fn r03_a_payload_over_the_limit_or_in_another_encoding_is_not_ignored() {
    let home = Home::new("r03p");
    let mut raw = br#"{"tool_name":"Bash","tool_input":{"command":"reboot # caf"#.to_vec();
    raw.push(0xe9);
    raw.extend(br#""}}"#);
    let out = home.stenio(&["gate", "hook"], &raw);
    assert_eq!(out.status.code(), Some(2));
    let filler = "x".repeat(33 * 1024 * 1024);
    let (code, said) = home.command_hook(&format!("reboot # {filler}"));
    assert_eq!(code, 2, "{said}");
    assert!(said.contains("GATE-UNREAD"), "{said}");
}

#[test]
fn r03_a_script_of_many_subshells_is_judged_before_a_hook_would_time_out() {
    let home = Home::new("r03t");
    let mut text = String::from("#!/bin/sh\n");
    for n in 0..14_000 {
        text.push_str(&format!("v{n}=x{n}; y=$(date)\n"));
    }
    text.push_str("reboot\n");
    let script = home.file("many.sh", text.as_bytes());
    let started = std::time::Instant::now();
    denied(&home, &[(&format!("bash {script}"), "GATE-POWER")]);
    let took = started.elapsed();
    assert!(took.as_secs() < 8, "{took:?}");
}

#[test]
fn r03_a_judgement_that_takes_too_long_denies_instead_of_timing_out() {
    let home = Home::new("r03s");
    let mut text = String::from("#!/bin/sh\n");
    for n in 0..7_000 {
        text.push_str(&format!("v{n}=x{n}\n"));
    }
    // Each subshell writes a variable, so each one copies them all.
    text.push_str(&"(w=1)\n".repeat(40_000));
    text.push_str("reboot\n");
    let script = home.file("slow.sh", text.as_bytes());
    let started = std::time::Instant::now();
    let (code, said) = home.check(&format!("bash {script}"));
    let took = started.elapsed();
    assert_eq!(code, 2, "{said}");
    assert!(took.as_secs() < 9, "{took:?}");
}

#[test]
fn r15_wrappers_are_seen_through() {
    let home = Home::new("r15");
    denied(
        &home,
        &[
            ("sudo -nu root reboot", "GATE-POWER"),
            ("sudo -Eu root reboot", "GATE-POWER"),
            ("runuser -u root -- reboot", "GATE-POWER"),
            ("runuser -l root -c reboot", "GATE-POWER"),
            ("taskset 1 reboot", "GATE-POWER"),
            ("taskset -c 0,1 reboot", "GATE-POWER"),
            ("chrt 10 reboot", "GATE-POWER"),
            ("chrt -f 10 reboot", "GATE-POWER"),
            ("unshare -r reboot", "GATE-POWER"),
            ("strace -f -o trace.log reboot", "GATE-POWER"),
            ("ltrace reboot", "GATE-POWER"),
            ("nsenter -t 1 -m reboot", "GATE-POWER"),
            ("chroot /mnt/root reboot", "GATE-POWER"),
        ],
    );
    allowed(
        &home,
        &[
            "sudo -nu root systemctl status x",
            "sudo -u reboot-user id",
            "sudo -ureboot id",
            "runuser -u postgres -- psql -c 'select 1'",
            "taskset -p 123",
            "taskset -c 0,1 cargo build",
            "chrt -p 123",
            "strace -p 123",
            "strace -e trace=openat ls",
            "unshare -r id",
        ],
    );
}

#[test]
fn r16_tag_destinations_and_joined_methods() {
    let home = Home::new("r16");
    denied(
        &home,
        &[
            ("git push origin HEAD:refs/tags/v1.2.3", "GATE-PUBLISH"),
            ("git push origin abc123:refs/tags/final", "GATE-PUBLISH"),
            ("git push origin main:tags/final", "GATE-PUBLISH"),
            ("git push origin tag v2", "GATE-PUBLISH"),
            ("gh api --method=DELETE repos/o/r", "GATE-BACKUP"),
            ("gh api -X=DELETE repos/o/r", "GATE-BACKUP"),
            ("gh api repos/o/r -iXDELETE", "GATE-BACKUP"),
        ],
    );
    allowed(
        &home,
        &[
            "git push origin HEAD:refs/heads/wave/x",
            "git push origin v1.2.3:refs/heads/backport",
            "git push origin HEAD:refs/heads/release/v1.2.3",
            "gh api --method=GET repos/o/r",
            "gh api -X PATCH repos/o/r -f description=delete",
        ],
    );
}

#[test]
fn r17_variables_loops_and_subshells() {
    let home = Home::new("r17");
    denied(
        &home,
        &[
            ("R=rm; $R -rf /mnt/BACKUP/x", "GATE-DESTROY"),
            ("G='git push'; $G --force", "GATE-HISTORY"),
            (
                "for d in /mnt/BACKUP/a; do rm -rf \"$d\"; done",
                "GATE-DESTROY",
            ),
            (
                "for d in /tmp/a /mnt/BACKUP/a; do rm -rf \"${d}\"; done",
                "GATE-DESTROY",
            ),
            ("cd /mnt/BACKUP; (cd /tmp); rm -rf x", "GATE-DESTROY"),
            ("cd /mnt/BACKUP; echo $(cd /tmp); rm -rf x", "GATE-DESTROY"),
            (
                "cd /mnt/BACKUP; bash -c 'cd /tmp'; rm -rf x",
                "GATE-DESTROY",
            ),
            (
                "cd /tmp; (cd /mnt/BACKUP; case a in a) rm -rf x;; esac)",
                "GATE-DESTROY",
            ),
            ("(cd /mnt/BACKUP && rm -rf x)", "GATE-DESTROY"),
            // The variable keeps its last value after the loop.
            (
                "for d in /mnt/BACKUP/a; do ls \"$d\"; done; rm -rf \"$d\"",
                "GATE-DESTROY",
            ),
        ],
    );
    allowed(
        &home,
        &[
            "R=rm; $R -f build.log",
            "for d in target dist; do rm -rf \"$d\"; done",
            "d=/mnt/BACKUP/a; for d in $(ls); do rm -rf \"$d\"; done",
            "(cd /mnt/BACKUP && ls); rm -rf target",
            "cd /tmp/x; (cd /mnt/BACKUP; ls); rm -rf y",
            "for f in $(ls); do rm \"$f\"; done",
        ],
    );
}

#[test]
fn r18_a_host_file_with_a_mistake_is_not_dropped_in_silence() {
    let home = Home::new("r18");
    std::fs::create_dir_all(home.0.join(".config/stenio")).expect("config dir");
    let write = |text: &str| {
        home.file(
            ".config/stenio/gate.toml",
            format!("mode = \"enforce\"\n{text}").as_bytes(),
        )
    };
    write("protected_trees = [\"/srv/keep\"]\nprotected_rots = [\"/srv/other\"]\n");
    let (code, said) = home.check("ls");
    assert_eq!(code, 1, "{said}");
    assert!(said.contains("gate.toml"), "{said}");
    // The valid entries still protect.
    denied(&home, &[("rm -f /srv/keep/a", "GATE-DESTROY")]);
    denied(&home, &[("rm -rf /srv/other", "GATE-UNREAD")]);
    let (code, said) = home.command_hook("rm -rf /srv/other");
    assert_eq!(code, 2, "{said}");
    let (code, said) = home.command_hook("cargo test");
    assert_eq!(code, 0, "{said}");
    assert!(said.contains("gate.toml"), "{said}");
    assert!(home.audit_text().contains("gate.toml"));
    write("protected_trees = [\n");
    assert_eq!(home.check("ls").0, 1);
    denied(&home, &[("find /srv/other -delete", "GATE-UNREAD")]);
    allowed_with_warning(&home, "rm -rf /tmp/scratch-1");
    write("protected_trees = [\"/srv/keep\"]\n");
    allowed(&home, &["ls", "rm -rf /srv/other"]);
}

fn allowed_with_warning(home: &Home, command: &str) {
    let (code, said) = home.command_hook(command);
    assert_eq!(code, 0, "{said}");
}

#[test]
fn r19_an_empty_or_cut_record_fails_the_report() {
    let home = Home::new("r19");
    let empty = home.0.join("empty");
    std::fs::create_dir_all(&empty).expect("empty dir");
    let (code, said) = home.report(&empty);
    assert_eq!(code, 1, "{said}");
    for command in ["ls a", "ls b", "ls c"] {
        home.command_hook(command);
    }
    assert_eq!(home.report(&home.audit()).0, 0);
    let file = home.audit_file();
    let text = std::fs::read_to_string(&file).expect("audit");
    let kept: Vec<&str> = text.lines().take(2).collect();
    std::fs::write(&file, format!("{}\n", kept.join("\n"))).expect("cut");
    let (code, said) = home.report(&home.audit());
    assert_eq!(code, 1, "{said}");
    assert!(said.contains("chain FAIL"), "{said}");
    // A later entry does not hide the cut.
    home.command_hook("ls d");
    let (code, said) = home.report(&home.audit());
    assert_eq!(code, 1, "{said}");
    std::fs::remove_file(&file).expect("remove");
    let (code, said) = home.report(&home.audit());
    assert_eq!(code, 1, "{said}");
}

#[test]
fn r19_a_record_without_its_anchor_fails() {
    let home = Home::new("r19b");
    home.command_hook("ls a");
    let head = home.audit_file().with_extension("head");
    std::fs::remove_file(head).expect("the anchor exists");
    assert_eq!(home.report(&home.audit()).0, 1);
}

#[test]
fn r20_passwords_given_as_tool_flags_are_redacted() {
    let home = Home::new("r20");
    for command in [
        "curl -u admin:Marker01 https://h",
        "curl -su 'admin:Marker 02' https://h",
        "curl --user=admin:Marker03 -x p --proxy-user bob:Marker04 https://h",
        "xh -a admin:Marker05 h",
        "redis-cli -a Marker06 ping",
        "redis-cli -h h --pass Marker07 ping",
        "valkey-cli -aMarker08 ping",
        "docker login -u me -p Marker09 ghcr.io",
        "ldapsearch -D cn=a -w Marker10 -b dc=x",
        "smbclient //h/s -U admin%Marker11",
        "openssl rsa -passin pass:Marker12 -in k",
    ] {
        home.command_hook(command);
    }
    home.command_hook("docker run -u 1000:1000 img && sort -u a:b");
    let text = home.audit_text();
    assert!(!text.contains("Marker"), "{text}");
    assert!(text.contains("admin:[redacted]"), "{text}");
    assert!(text.contains("1000:1000") && text.contains("a:b"), "{text}");
}

#[test]
fn r21_an_override_match_covers_only_its_own_command() {
    let home = Home::new("r21");
    let state = home.0.join(".local/state/stenio/gate");
    std::fs::create_dir_all(&state).expect("state");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_millis() as i64;
    let grant = json!({"rule": "GATE-POWER", "until": now + 600_000, "reason": "t",
        "matching": "test-host", "at": now});
    std::fs::write(state.join("overrides.jsonl"), format!("{grant}\n")).expect("grant");
    // On a host where the owner enrolled a signer, a typed override covers nothing: only a
    // signed grant does. The binary reads that file from a fixed system path on purpose (no
    // variable may redirect trust), so the test asserts what holds on this host.
    let enrolled = [
        "/etc/stenio-hub/owner-signers.toml",
        "/etc/stenio/owner-signers.toml",
    ]
    .iter()
    .any(|p| Path::new(p).exists());
    if enrolled {
        for command in ["ssh test-host reboot", "ssh other-host reboot"] {
            let (code, said) = home.command_hook(command);
            assert_eq!(code, 2, "{command}: {said}");
        }
        return;
    }
    for command in [
        "ssh test-host reboot",
        "ssh test-host 'sudo reboot'",
        "ssh test-host bash -s <<EOF\nreboot\nEOF",
        "H=test-host; ssh $H sudo reboot",
        "echo start; ssh root@test-host reboot",
    ] {
        let (code, said) = home.command_hook(command);
        assert_eq!(code, 0, "{command}: {said}");
    }
    for command in [
        "echo test-host; ssh other-host reboot",
        "ssh test-host uptime && ssh other-host reboot",
        "ssh test-host reboot; ssh other-host reboot",
        "ssh other-host 'echo test-host; reboot'",
        "bash -c 'echo test-host; ssh other-host reboot'",
        "ssh other-host reboot > test-host.log",
    ] {
        let (code, said) = home.command_hook(command);
        assert_eq!(code, 2, "{command}: {said}");
    }
}

#[test]
fn r25_a_large_entry_does_not_break_the_chain() {
    let home = Home::new("r25");
    let patch: String = (0..2500)
        .map(|n| format!("*** Update File: /srv/a-rather-long-directory-name/file-{n}.rs\n"))
        .collect();
    let payload = json!({"tool_name": "apply_patch",
        "tool_input": {"patch": format!("*** Begin Patch\n{patch}*** End Patch")}});
    home.hook(&payload);
    home.command_hook("ls");
    let (code, said) = home.report(&home.audit());
    assert_eq!(code, 0, "{said}");
    assert!(said.contains("entries=2"), "{said}");
    let longest = home.audit_text().lines().map(str::len).max();
    assert!(longest.is_some_and(|n| n < 64 * 1024), "{longest:?}");
}

#[test]
fn r26_a_hook_wired_with_a_wrong_argument_does_not_block() {
    let home = Home::new("r26");
    let code = |args: &[&str]| home.stenio(args, b"{}").status.code();
    assert_eq!(code(&["hub", "guard", "--bogus"]), Some(1));
    assert_eq!(code(&["hub", "beat", "--from-hook", "--bogus"]), Some(0));
    assert_eq!(code(&["gate", "hook", "--bogus"]), Some(1));
    assert_eq!(code(&["hub", "guard", "--help"]), Some(0));
    assert_eq!(code(&["hub", "claim", "--bogus"]), Some(2));
}
