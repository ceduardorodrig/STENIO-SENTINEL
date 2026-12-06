//! GB-684: `stenio backlog repair-text` is the sanctioned way to rewrite the Item cell of a row
//! written in the wrong language, open or archived, without discarding the item.
//!
//! The fixture is a real vault plus a real local ledger, because the acceptance is about the row
//! staying in its file and about the `backlog_write` event the outside-engine check reads afterwards.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const ACTIVE: &str = "| ID | Item | Ref | Sev | State | Origin | Recurrence |\n\
|---|---|---|---|---|---|---|\n\
| **GB-001** | Corrigir o texto em português do item | `area.md` | 🟡 | open | test | — |\n\
| **GB-002** | Second row stays as it is | `area.md` | 🔵 | blocked | test | — |\n";

const ARCHIVE: &str = "| ID | Item | Ref | Sev | State | Closed | Recurred-by |\n\
|---|---|---|---|---|---|---|\n\
| **GB-900** | Texto antigo em português | `area.md` | 🟡 | resolved | 2026-12-04 | — |\n";

struct Home(PathBuf);

impl Home {
    fn new(label: &str) -> Home {
        let dir = std::env::temp_dir().join(format!("stenio-rt-{}-{label}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temporary home");
        Home(dir)
    }

    fn said(&self, args: &[&str]) -> (i32, String) {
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
            .write_all(b"")
            .expect("write");
        let out: Output = child.wait_with_output().expect("wait");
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
        reply["worker"].as_str().expect("worker").to_string()
    }

    /// The `backlog_write` events of the local ledger, oldest first.
    fn writes(&self) -> Vec<serde_json::Value> {
        let (code, text) = self.said(&["hub", "export"]);
        assert_eq!(code, 0, "{text}");
        text.lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .filter(|event| event["type"] == "backlog_write")
            .collect()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn seed(home: &Home) -> PathBuf {
    let vault = home.0.join("vault");
    let queue = vault.join("governance");
    std::fs::create_dir_all(&queue).expect("queue dir");
    std::fs::write(queue.join("backlog.md"), ACTIVE).expect("backlog");
    std::fs::write(queue.join("backlog-archive.md"), ARCHIVE).expect("archive");
    std::fs::write(
        queue.join("area.md"),
        "---\ntags: [gov]\npending: [GB-001, GB-002]\n---\n# Area\n",
    )
    .expect("area");
    vault
}

fn repair_args(vault: &Path, queue: &str, id: &str, text: &str, dry: bool) -> Vec<String> {
    let mut args = vec![
        "backlog".to_string(),
        "repair-text".to_string(),
        id.to_string(),
        "--queue".to_string(),
        queue.to_string(),
        "--text".to_string(),
        text.to_string(),
        "--by".to_string(),
        "tester".to_string(),
        "--date".to_string(),
        "2026-12-05".to_string(),
        "--path".to_string(),
        vault.display().to_string(),
    ];
    if dry {
        args.push("--dry-run".to_string());
    }
    args
}

fn run(home: &Home, args: &[String]) -> (i32, String) {
    home.said(&args.iter().map(String::as_str).collect::<Vec<_>>())
}

#[test]
fn repairs_an_open_row_in_place_and_keeps_the_outside_check_silent() {
    let home = Home::new("open");
    let vault = seed(&home);
    home.join();
    let active = vault.join("governance/backlog.md");
    let archive = vault.join("governance/backlog-archive.md");
    let before = std::fs::read_to_string(&active).expect("read");
    assert_eq!(
        home.said(&["backlog", "adopt", "--path", vault.to_str().expect("utf8")])
            .0,
        0
    );
    let baseline = home.writes().len();

    // The dry run prints the cell before and after and writes nothing.
    let (code, text) = run(
        &home,
        &repair_args(&vault, "GB", "GB-001", "Fix the item text in English", true),
    );
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("would repair GB-001"), "{text}");
    assert!(
        text.contains("before: Corrigir o texto em português do item"),
        "{text}"
    );
    assert!(
        text.contains("after:  Fix the item text in English"),
        "{text}"
    );
    assert_eq!(std::fs::read_to_string(&active).expect("read"), before);
    assert_eq!(home.writes().len(), baseline, "a dry run records nothing");

    // The real run rewrites one cell, keeps the id and the open state, and keeps the row in place.
    let (code, text) = run(
        &home,
        &repair_args(
            &vault,
            "GB",
            "gb-001",
            "Fix the item text in English",
            false,
        ),
    );
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("repaired GB-001"), "{text}");
    let after = std::fs::read_to_string(&active).expect("read");
    assert!(
        after.contains(
            "| **GB-001** | Fix the item text in English; 2026-12-05: text translated to English by tester | `area.md` | 🟡 | open | test | — |"
        ),
        "{after}"
    );
    assert!(
        after.contains(
            "| **GB-002** | Second row stays as it is | `area.md` | 🔵 | blocked | test | — |"
        ),
        "the other row must not move: {after}"
    );
    assert!(
        !after.contains("português"),
        "the old text is gone: {after}"
    );
    assert_eq!(after.lines().count(), before.lines().count());
    assert_eq!(
        std::fs::read_to_string(&archive).expect("read"),
        ARCHIVE,
        "an open row is not archived"
    );

    let writes = home.writes();
    assert_eq!(
        writes.len(),
        baseline + 1,
        "exactly one backlog_write event"
    );
    let last = writes.last().expect("event");
    assert_eq!(last["payload"]["rows"], serde_json::json!(["GB-001"]));
    assert_eq!(
        last["payload"]["files"][0]["path"],
        active.display().to_string()
    );

    // The recorded hash is the file just written: both the receipt and the scan stay silent.
    let (code, text) = home.said(&["backlog", "verify", "--path", vault.to_str().expect("utf8")]);
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("backlog.md: same"), "{text}");
    let (code, text) = home.said(&[
        "--scope",
        "vault",
        "--only",
        "DOC-BACKLOG-OUTSIDE-ENGINE",
        "--compact",
        "--path",
        vault.to_str().expect("utf8"),
    ]);
    assert_eq!(code, 0, "{text}");
    assert!(!text.contains("DOC-BACKLOG-OUTSIDE-ENGINE"), "{text}");
}

#[test]
fn repairs_a_row_that_is_already_archived() {
    let home = Home::new("archived");
    let vault = seed(&home);
    home.join();
    let active = vault.join("governance/backlog.md");
    let archive = vault.join("governance/backlog-archive.md");
    assert_eq!(
        home.said(&["backlog", "adopt", "--path", vault.to_str().expect("utf8")])
            .0,
        0
    );
    let before_active = std::fs::read_to_string(&active).expect("read");

    let (code, text) = run(
        &home,
        &repair_args(&vault, "GB", "GB-900", "Old text, now in English", false),
    );
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("archived row"), "{text}");
    let after = std::fs::read_to_string(&archive).expect("read");
    assert!(
        after.contains(
            "| **GB-900** | Old text, now in English; 2026-12-05: text translated to English by tester | `area.md` | 🟡 | resolved | 2026-12-04 | — |"
        ),
        "{after}"
    );
    assert!(!after.contains("português"), "{after}");
    assert_eq!(
        std::fs::read_to_string(&active).expect("read"),
        before_active,
        "the active queue is untouched"
    );

    let last = home.writes().pop().expect("event");
    assert_eq!(last["payload"]["rows"], serde_json::json!(["GB-900"]));
    assert_eq!(
        last["payload"]["files"][0]["path"],
        archive.display().to_string(),
        "the event hashes the archive it wrote"
    );
    let (code, text) = home.said(&["backlog", "verify", "--path", vault.to_str().expect("utf8")]);
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("backlog-archive.md: same"), "{text}");
}

#[test]
fn an_unknown_id_is_refused_and_nothing_is_written() {
    let home = Home::new("unknown");
    let vault = seed(&home);
    home.join();
    let active = vault.join("governance/backlog.md");
    let archive = vault.join("governance/backlog-archive.md");
    let before_active = std::fs::read_to_string(&active).expect("read");
    let before_archive = std::fs::read_to_string(&archive).expect("read");

    let (code, text) = run(
        &home,
        &repair_args(&vault, "GB", "GB-404", "No such row", false),
    );
    assert_eq!(code, 1, "{text}");
    assert!(text.contains("GB-404 is in neither"), "{text}");
    assert_eq!(
        std::fs::read_to_string(&active).expect("read"),
        before_active
    );
    assert_eq!(
        std::fs::read_to_string(&archive).expect("read"),
        before_archive
    );

    // A queue that does not match the id is refused before any file is read.
    let (code, text) = run(&home, &repair_args(&vault, "HB", "GB-001", "Text", false));
    assert_eq!(code, 1, "{text}");
    assert!(text.contains("not a HB-"), "{text}");
}
