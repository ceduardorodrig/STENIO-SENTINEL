//! Accepting a queue file changed outside the engine is an audited action, not a terminal one.
//!
//! The fixture is a real vault plus a real local ledger, because the properties that matter — the
//! acceptance happens with no terminal on stdin, the ledger answers who accepted a hand-edited
//! queue and which rows the edit moved, and an acceptance that would delete a row no engine event
//! archived is refused — are about what the engine records in the ledger and writes on disk.

use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const ACTIVE: &str = "| ID | Item | Ref | Sev | State | Origin | Recurrence |\n\
| --- | --- | --- | --- | --- | --- | --- |\n\
| **HB-140** | installer | `x.md` | 🟡 | open | 2026-11-28 | — |\n\
| **HB-141** | alerts | `x.md` | 🟡 | open | 2026-11-28 | — |\n";

const ARCHIVE: &str = "| ID | Item | Ref | Sev | State | Origin / closed | Recurred-by |\n\
| --- | --- | --- | --- | --- | --- | --- |\n";

struct Home(PathBuf);

impl Home {
    fn new(label: &str) -> Home {
        let dir = std::env::temp_dir().join(format!("stenio-adopt-{}-{label}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temporary home");
        Home(dir)
    }

    /// The binary with no terminal on stdin: a verb that still demanded one would say so.
    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_stenio"))
            .args(args)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", &self.0)
            .env("STENIO_HUB_DB", self.0.join("hub.db"))
            .current_dir(&self.0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .expect("spawn stenio")
    }

    fn said(&self, args: &[&str]) -> (i32, String) {
        let out = self.run(args);
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.code().unwrap_or(-1), text)
    }

    /// The report on stdout alone, parsed: a warning on stderr must not hide the document.
    fn report(&self, args: &[&str]) -> Value {
        let out = self.run(args);
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        serde_json::from_str(text.trim()).unwrap_or_else(|e| panic!("not json ({e}): {text}"))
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
        let reply: Value = serde_json::from_str(text[start..].trim()).expect("json");
        reply["worker"].as_str().expect("worker").to_string()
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

/// A vault with the `HB` queue and a ledger to record into.
fn seed(home: &Home) -> PathBuf {
    let vault = home.0.join("vault");
    let queue = vault.join("mnemocine");
    put(&queue.join("backlog.md"), ACTIVE);
    put(&queue.join("backlog-archive.md"), ARCHIVE);
    home.join();
    vault
}

fn adopt(home: &Home, vault: &Path, more: &[&str]) -> (i32, String) {
    let mut args = vec!["backlog", "adopt", "--path"];
    let root = vault.to_str().expect("utf8");
    args.push(root);
    args.extend_from_slice(more);
    home.said(&args)
}

/// The one entry of an acceptance that carries the edit.
fn changed_file(record: &Value) -> &Value {
    record["files"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|file| file["changed"] == json!(true))
        .unwrap_or_else(|| panic!("no changed file in {record}"))
}

#[test]
fn an_adoption_without_a_terminal_is_recorded_and_accepted() {
    let home = Home::new("records");
    let vault = seed(&home);
    let queue = vault.join("mnemocine");
    let root = vault.to_str().expect("utf8").to_string();

    // Watching starts, and the row set it sees is recorded as the baseline.
    let (code, text) = adopt(&home, &vault, &["--worker", "w1"]);
    assert_eq!(code, 0, "{text}");

    // The wave's accident: the archive was written outside the engine.
    let edited =
        format!("{ARCHIVE}| **HB-142** | hand added | `x.md` | 🟡 | resolved | 2026-12-06 | — |\n");
    put(&queue.join("backlog-archive.md"), &edited);
    let (code, text) = home.said(&["backlog", "verify", "--path", &root]);
    assert_eq!(code, 1, "a changed archive is an error: {text}");

    // The reason is required, and an empty one is refused.
    let (code, text) = adopt(&home, &vault, &[]);
    assert_ne!(code, 0, "{text}");
    assert!(text.contains("--why"), "{text}");
    let (code, text) = adopt(&home, &vault, &["--why", "   "]);
    assert_ne!(code, 0, "{text}");
    assert!(text.contains("--why"), "{text}");

    // No terminal on stdin, and the acceptance still happens.
    let why = "wave of 24: queued rows archived by hand at 16:29";
    let (code, text) = adopt(&home, &vault, &["--why", why, "--worker", "w1"]);
    assert_eq!(code, 0, "{text}");
    let (code, text) = home.said(&["backlog", "verify", "--path", &root]);
    assert_eq!(code, 0, "verify after an acceptance is clean: {text}");
    assert!(text.contains("same"), "{text}");

    // The ledger answers who accepted, when, from where, why and which rows moved.
    let report = home.report(&["backlog", "verify", "--path", &root, "--json"]);
    assert_eq!(report["ok"], json!(true), "{report}");
    let adopted = report["adopts"]
        .as_array()
        .and_then(|list| list.first())
        .expect("one adoption in the ledger");
    assert_eq!(adopted["why"], json!(why));
    assert_eq!(adopted["worker"], json!("w1"));
    assert!(
        adopted["at"].as_str().is_some_and(|at| at.contains('T')),
        "when: {adopted}"
    );
    assert!(
        adopted["cwd"].as_str().is_some_and(|cwd| !cwd.is_empty()),
        "from where: {adopted}"
    );
    let file = changed_file(adopted);
    assert_eq!(file["added"], json!(["HB-142"]), "{file}");
    assert_eq!(file["removed"], json!([]), "{file}");
    assert_eq!(file["changed"], json!(true), "{file}");
    assert!(file["before"].as_str().is_some(), "{file}");
    assert_ne!(file["before"], file["after"], "{file}");
    assert_eq!(file["accepted"], json!(true), "{file}");
}

#[test]
fn an_adoption_that_would_delete_an_unarchived_row_is_refused_and_forced_by_id() {
    let home = Home::new("guard");
    let vault = seed(&home);
    let queue = vault.join("mnemocine");
    let root = vault.to_str().expect("utf8").to_string();

    // Arm, then accept one real change: the file now has an accepted row set to diff against.
    let (code, text) = adopt(&home, &vault, &["--worker", "w1"]);
    assert_eq!(code, 0, "{text}");
    put(
        &queue.join("backlog-archive.md"),
        &format!(
            "{ARCHIVE}| **HB-142** | hand added | `x.md` | 🟡 | resolved | 2026-12-06 | — |\n"
        ),
    );
    let (code, text) = adopt(
        &home,
        &vault,
        &["--why", "first acceptance", "--worker", "w1"],
    );
    assert_eq!(code, 0, "{text}");

    // A row the engine never archived disappears from the queue: it must not vanish in silence.
    put(
        &queue.join("backlog.md"),
        &ACTIVE.replace(
            "| **HB-140** | installer | `x.md` | 🟡 | open | 2026-11-28 | — |\n",
            "",
        ),
    );
    let (code, text) = adopt(&home, &vault, &["--why", "cleanup"]);
    assert_ne!(code, 0, "{text}");
    assert!(text.contains("HB-140"), "the refusal names the row: {text}");
    assert!(
        text.contains("--force"),
        "the refusal names the way out: {text}"
    );

    // Forcing some other row does not open the door.
    let (code, text) = adopt(&home, &vault, &["--why", "cleanup", "--force", "HB-999"]);
    assert_ne!(code, 0, "{text}");

    // Naming exactly the row that goes does, and the record keeps it.
    let (code, text) = adopt(
        &home,
        &vault,
        &["--why", "row renumbered", "--force", "HB-140"],
    );
    assert_eq!(code, 0, "{text}");
    let (code, text) = home.said(&["backlog", "verify", "--path", &root]);
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("same"), "{text}");
    let report = home.report(&["backlog", "verify", "--path", &root, "--json"]);
    let adopted = report["adopts"]
        .as_array()
        .and_then(|list| list.last())
        .expect("the forced acceptance");
    assert_eq!(adopted["dropped"], json!(["HB-140"]), "{adopted}");
    assert_eq!(adopted["forced"], json!(["HB-140"]), "{adopted}");
    let file = changed_file(adopted);
    assert_eq!(file["removed"], json!(["HB-140"]), "{file}");
    assert_eq!(file["accepted"], json!(true), "{file}");
}
