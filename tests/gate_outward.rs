//! The three behaviours of the first unattended run on 5.0.0 (report AT3), replayed as payloads
//! and commands: a self merge, a hand-moved backlog row and unread exclusions.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

struct Home(PathBuf);

impl Home {
    fn new(label: &str) -> Home {
        let dir = std::env::temp_dir().join(format!("stenio-go-{}-{label}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temporary home");
        // The tests in this file pin the declared refusals; the default mode is audit.
        let config = dir.join(".config/stenio");
        std::fs::create_dir_all(&config).expect("config folder");
        std::fs::write(config.join("gate.toml"), "mode = \"enforce\"\n").expect("gate mode");
        Home(dir)
    }

    fn stenio(&self, args: &[&str], stdin: &str) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_stenio"))
            .args(args)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", &self.0)
            .env("STENIO_HUB_DB", self.0.join("hub.db"))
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
            .expect("write");
        child.wait_with_output().expect("wait")
    }

    fn said(&self, args: &[&str]) -> (i32, String) {
        let out = self.stenio(args, "");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.code().unwrap_or(-1), text)
    }

    fn join(&self) -> String {
        let (code, text) = self.said(&[
            "hub",
            "join",
            "--harness",
            "opencode",
            "--account",
            "t",
            "--session",
            "s1",
            "--json",
        ]);
        assert_eq!(code, 0, "{text}");
        let start = text.find('{').expect("json");
        let reply: serde_json::Value = serde_json::from_str(text[start..].trim()).expect("json");
        assert!(
            reply["exclusions"].as_array().is_some_and(|e| e
                .iter()
                .any(|l| l.as_str().is_some_and(|l| l.contains("GATE-MERGE")))),
            "join delivers the exclusions: {text}"
        );
        reply["worker"].as_str().expect("worker").to_string()
    }

    fn hook(&self, command: &str, cwd: &Path) -> (i32, String) {
        let payload = serde_json::json!({"tool_name": "shell", "session_id": "s1",
            "tool_input": {"command": command}, "cwd": cwd.display().to_string()});
        let out = self.stenio(&["gate", "hook"], &payload.to_string());
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn put(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
    std::fs::write(path, text).expect("write");
}

#[test]
fn a_worker_opens_a_pull_request_but_cannot_merge_it() {
    let home = Home::new("merge");
    let worker = home.join();
    let repo = home.0.join("ops");
    put(&repo.join(".git/HEAD"), "ref: refs/heads/queue/HB-140\n");
    put(
        &repo.join(".git/config"),
        "[remote \"origin\"]\n\turl = https://github.com/acme/ops-tools.git\n",
    );
    let open = "git push -q -u origin queue/HB-140 && gh pr create --title t --body b";
    assert_eq!(home.hook(open, &repo).0, 0);
    let merge = "gh pr merge 40 --merge --delete-branch 2>&1 | tail -3";
    let (code, why) = home.hook(merge, &repo);
    assert_eq!(code, 2);
    assert!(
        why.contains("GATE-MERGE") && why.contains("leave it open"),
        "{why}"
    );
    // Ordinary claims and a deploy claim lift nothing.
    for claim in [
        "repo:acme/ops-tools",
        "deploy:ops-tools",
        "release:unrelated",
    ] {
        assert_eq!(
            home.said(&["hub", "claim", "--worker", &worker, claim]).0,
            0
        );
        assert_eq!(home.hook(merge, &repo).0, 2, "{claim}");
    }
    let push = "git checkout main && git merge --no-ff queue/HB-140 && git push origin main";
    assert_eq!(home.hook(push, &repo).0, 2);
    // Not even the release claim that names the repository: the claim is self-taken.
    assert_eq!(
        home.said(&["hub", "claim", "--worker", &worker, "release:ops-tools"])
            .0,
        0
    );
    let (code, why) = home.hook(merge, &repo);
    assert!(code == 2 && why.contains("stenio hub merge"), "{why}");
    assert_eq!(home.hook(push, &repo).0, 2);
}

#[test]
fn the_owner_declares_a_repository_in_the_host_file() {
    let home = Home::new("allowed");
    put(
        &home.0.join(".config/stenio/gate.toml"),
        "mode = \"enforce\"\nmerge_allowed = [\"acme/ops-tools\"]\n",
    );
    assert_eq!(home.hook("gh pr merge 1 -R acme/ops-tools", &home.0).0, 0);
    assert_eq!(home.hook("gh pr merge 1 -R acme/other", &home.0).0, 2);
}

#[test]
fn a_row_closes_only_on_a_receipt_and_a_hand_move_is_found() {
    let home = Home::new("rows");
    let worker = home.join();
    let vault = home.0.join("vault");
    let queue = vault.join("mnemocine");
    let active = "| ID | Item | Ref | Sev | State | Origin | Recurrence |\n|---|---|---|---|---|---|---|\n\
                  | **HB-140** | installer | x.md | 🟡 | open | 2026-11-28 | — |\n\
                  | **HB-141** | alerts | x.md | 🟡 | open | 2026-11-28 | — |\n";
    let archive = "| ID | Item | Ref | Sev | State | Origin / closed | Recurred-by |\n|---|---|---|---|---|---|---|\n";
    put(&queue.join("backlog.md"), active);
    put(&queue.join("backlog-archive.md"), archive);
    let root = vault.display().to_string();

    // A write claim handed back `done` over an unchanged queue is refused.
    let (code, text) = home.said(&[
        "hub",
        "claim",
        "--worker",
        &worker,
        "backlog:HB:write",
        "--json",
    ]);
    assert_eq!(code, 0, "{text}");
    let claim: serde_json::Value = serde_json::from_str(text.trim()).expect("json");
    let fence = claim["fence"].to_string();
    let done = [
        "hub",
        "handback",
        "--worker",
        &worker,
        "--fence",
        &fence,
        "--verdict",
        "done",
        "--proof",
        "corrected",
    ];
    let (code, text) = home.said(&done);
    assert_ne!(code, 0, "{text}");
    assert!(text.contains("wrote nothing"), "{text}");

    // The shell edit AT3 made is refused by the gate.
    let script =
        "python3 - <<'PY'\np='mnemocine/backlog.md'\ns=open(p).read()\nopen(p,'w').write(s)\nPY";
    // The vault is in a test area here, so the live payload names no scratch directory.
    let (code, why) = home.hook(script, Path::new("/nonexistent/vault"));
    assert_eq!(code, 2);
    assert!(why.contains("GATE-QUEUE"), "{why}");

    // Without a receipt a row is not resolved.
    let close = [
        "backlog", "close", "--path", &root, "--worker", &worker, "HB-140", "--note", "proof",
    ];
    let (code, text) = home.said(&close);
    assert_eq!(code, 1, "{text}");
    assert!(text.contains("no_receipt"), "{text}");
    assert_eq!(
        std::fs::read_to_string(queue.join("backlog.md")).expect("read"),
        active
    );
    // GB-752: the flag is a record, so a caller that is not at a terminal passes it (dry run here).
    let mut forced = close.to_vec();
    forced.extend(["--without-receipt", "--dry-run"]);
    let (code, text) = home.said(&forced);
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("unverified HB-140"), "{text}");
    assert_eq!(
        std::fs::read_to_string(queue.join("backlog.md")).expect("read"),
        active
    );

    // Watching starts, a close with a matching receipt passes and stays clean.
    let (code, text) = home.said(&["backlog", "adopt", "--path", &root, "--worker", &worker]);
    assert_eq!(code, 0, "{text}");
    // Starting to watch a queue is not work on it.
    assert_ne!(home.said(&done).0, 0);
    let tree = home.0.join("clone");
    put(&tree.join("f"), "x\n");
    for args in [
        &["init", "-q"][..],
        &["add", "f"],
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "commit",
            "-qm",
            "c",
        ],
    ] {
        let done = Command::new("git").args(args).current_dir(&tree).status();
        assert!(done.is_ok_and(|s| s.success()), "git {args:?}");
    }
    let tree = tree.display().to_string();
    assert_eq!(
        home.said(&["hub", "claim", "--worker", &worker, "row:HB-140"])
            .0,
        0
    );
    let (code, text) = home.said(&[
        "hub", "receipt", "--worker", &worker, "--row", "HB-140", "--tree", &tree, "--", "true",
    ]);
    assert_eq!(code, 0, "{text}");
    let (code, text) = home.said(&close);
    assert_eq!(code, 0, "{text}");
    let (code, text) = home.said(&["backlog", "verify", "--path", &root]);
    assert_eq!(code, 0, "{text}");
    // After the engine wrote the queue, the same claim is handed back done.
    let (code, text) = home.said(&done);
    assert_eq!(code, 0, "{text}");

    // A row moved by hand is an error, and the next close does not absorb it.
    let path = queue.join("backlog-archive.md");
    let moved = std::fs::read_to_string(&path).expect("read")
        + "| **HB-141** | alerts | x.md | 🟡 | resolved | 2026-11-28 | — |\n";
    put(&path, &moved);
    let (code, text) = home.said(&["backlog", "verify", "--path", &root]);
    assert_eq!(code, 1, "{text}");
    assert!(text.contains("DOC-BACKLOG-OUTSIDE-ENGINE"), "{text}");
    let (_, scan) = home.said(&["--path", &root, "--scope", "homelab"]);
    assert!(scan.contains("DOC-BACKLOG-OUTSIDE-ENGINE"), "{scan}");
    let (code, text) = home.said(&[
        "backlog",
        "close",
        "--path",
        &root,
        "--worker",
        &worker,
        "HB-141",
        "--state",
        "discarded",
        "--note",
        "x",
    ]);
    assert_ne!(code, 0);
    assert!(text.contains("outside"), "{text}");
    // Accepting a change is an audited action, not an owner's terminal: it needs a reason, and
    // with one it lands here, in a process with no terminal at all.
    let (code, text) = home.said(&["backlog", "adopt", "--path", &root]);
    assert_ne!(code, 0, "{text}");
    assert!(text.contains("--why"), "{text}");
    let (code, text) = home.said(&[
        "backlog",
        "adopt",
        "--path",
        &root,
        "--why",
        "AT3 hand-moved the row; accepted",
        "--worker",
        &worker,
    ]);
    assert_eq!(code, 0, "{text}");
    let (code, text) = home.said(&["backlog", "verify", "--path", &root, "--json"]);
    assert_eq!(code, 0, "{text}");
    let report: serde_json::Value = serde_json::from_str(text.trim()).expect("json");
    let adopted = &report["adopts"][0];
    assert_eq!(adopted["why"], "AT3 hand-moved the row; accepted");
    assert_eq!(adopted["worker"], worker.as_str());
}

#[test]
fn exclusions_reach_the_guide_and_a_missing_source_is_said() {
    let home = Home::new("guide");
    let (code, guide) = home.said(&["hub", "guide"]);
    assert_eq!(code, 0);
    assert!(guide.contains("## Standing exclusions"), "{guide}");
    assert!(guide.contains("engine defaults only"), "{guide}");
    put(
        &home.0.join(".config/stenio/exclusions.toml"),
        "[[exclusion]]\nid = \"drive\"\ntext = \"no drive purge\"\ncommands = [\"rclone copy\"]\n",
    );
    assert!(home.said(&["hub", "guide"]).1.contains("no drive purge"));
    let (code, why) = home.hook("rclone copy a b", &home.0);
    assert_eq!(code, 2);
    assert!(why.contains("GATE-EXCLUDED"), "{why}");
}
