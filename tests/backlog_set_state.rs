//! GB-559: `stenio backlog set-state` is the only verb that rewrites the State cell of an open
//! row in place, and `backlog close` refuses every state that is not a closing one.
//!
//! The fixture is a real vault plus a real local ledger, because the acceptance is about the
//! queue file staying in the active queue and about the `backlog_write` event the outside-engine
//! check reads afterwards.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const ACTIVE: &str = "| ID | Item | Ref | Sev | State | Origin | Recurrence |\n\
|---|---|---|---|---|---|---|\n\
| GB-001 | First | `area.md` | 🟡 | open | test | — |\n\
| GB-002 | Second | `area.md` | 🔵 | open | test | — |\n";

const ARCHIVE: &str = "| ID | Item | Ref | Sev | State | Closed | Recurred-by |\n\
|---|---|---|---|---|---|---|\n";

struct Home(PathBuf);

impl Home {
    fn new(label: &str) -> std::io::Result<Home> {
        let dir = std::env::temp_dir().join(format!("stenio-ss-{}-{label}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        Ok(Home(dir))
    }

    fn said(&self, args: &[&str]) -> std::io::Result<(i32, String)> {
        let mut child = Command::new(env!("CARGO_BIN_EXE_stenio"))
            .args(args)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", &self.0)
            .env("STENIO_HUB_DB", self.0.join("hub.db"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(b"")?;
        }
        let out: Output = child.wait_with_output()?;
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        Ok((out.status.code().unwrap_or(-1), text))
    }

    fn join(&self) -> Result<String, Box<dyn std::error::Error>> {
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
        ])?;
        assert_eq!(code, 0, "{text}");
        let start = text
            .find('{')
            .ok_or_else(|| format!("hub join printed no JSON: {text}"))?;
        let reply: serde_json::Value = serde_json::from_str(text[start..].trim())?;
        let worker = reply["worker"]
            .as_str()
            .ok_or("hub join returned no worker")?;
        Ok(worker.to_string())
    }

    /// The `backlog_write` events of the local ledger, oldest first.
    fn writes(&self) -> Result<Vec<serde_json::Value>, Box<dyn std::error::Error>> {
        let (code, text) = self.said(&["hub", "export"])?;
        assert_eq!(code, 0, "{text}");
        Ok(text
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .filter(|event| event["type"] == "backlog_write")
            .collect())
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn seed(home: &Home) -> std::io::Result<PathBuf> {
    let vault = home.0.join("vault");
    let queue = vault.join("governance");
    std::fs::create_dir_all(&queue)?;
    std::fs::write(queue.join("backlog.md"), ACTIVE)?;
    std::fs::write(queue.join("backlog-archive.md"), ARCHIVE)?;
    std::fs::write(
        queue.join("area.md"),
        "---\ntags: [gov]\npending: [GB-001, GB-002]\n---\n# Area\n",
    )?;
    Ok(vault)
}

fn set_state(vault: &Path, id: &str, state: &str, note: &str, dry: bool) -> Vec<String> {
    let mut args = vec![
        "backlog".to_string(),
        "set-state".to_string(),
        id.to_string(),
        "--state".to_string(),
        state.to_string(),
        "--note".to_string(),
        note.to_string(),
        "--path".to_string(),
        vault.display().to_string(),
    ];
    if dry {
        args.push("--dry-run".to_string());
    }
    args
}

#[test]
fn set_state_rewrites_only_the_cell_and_records_one_event() -> Result<(), Box<dyn std::error::Error>>
{
    let home = Home::new("cell")?;
    let vault = seed(&home)?;
    home.join()?;
    let root = vault.to_str().ok_or("vault path is not UTF-8")?;
    let active = vault.join("governance/backlog.md");
    let before = std::fs::read_to_string(&active)?;
    // Start watching both queue files, so the sanctioned write must keep the check silent.
    let (code, text) = home.said(&["backlog", "adopt", "--path", root])?;
    assert_eq!(code, 0, "{text}");
    let baseline = home.writes()?.len();

    // A dry run prints the cell before and after and writes nothing.
    let dry = set_state(&vault, "GB-001", "blocked", "waiting on GB-409", true);
    let (code, text) = home.said(&dry.iter().map(String::as_str).collect::<Vec<_>>())?;
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("State: open -> blocked"), "{text}");
    assert!(
        text.contains("| GB-001 | First | `area.md` | 🟡 | blocked | test | — |"),
        "{text}"
    );
    assert_eq!(std::fs::read_to_string(&active)?, before);
    assert_eq!(home.writes()?.len(), baseline, "a dry run records nothing");

    // The real run replaces exactly one cell and keeps the row in the active queue.
    let real = set_state(&vault, "gb-001", "blocked", "waiting on GB-409", false);
    let (code, text) = home.said(&real.iter().map(String::as_str).collect::<Vec<_>>())?;
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("State: open -> blocked"), "{text}");
    let after = std::fs::read_to_string(&active)?;
    assert!(after.contains("| GB-001 | First | `area.md` | 🟡 | blocked | test | — |"));
    assert!(after.contains("| GB-002 | Second | `area.md` | 🔵 | open | test | — |"));
    assert_eq!(after.lines().count(), before.lines().count());
    assert_eq!(
        std::fs::read_to_string(vault.join("governance/backlog-archive.md"))?,
        ARCHIVE,
        "the row was not archived"
    );
    let writes = home.writes()?;
    assert_eq!(
        writes.len(),
        baseline + 1,
        "exactly one backlog_write event"
    );
    let last = &writes[writes.len() - 1];
    assert_eq!(last["payload"]["rows"], serde_json::json!(["GB-001"]));
    assert_eq!(
        last["payload"]["files"][0]["path"],
        active.display().to_string()
    );

    // The recorded hash is the file just written: the outside check stays silent.
    let (code, text) = home.said(&["backlog", "verify", "--path", root])?;
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("backlog.md: same"), "{text}");
    Ok(())
}

#[test]
fn close_refuses_an_active_state_and_names_the_allowed_values()
-> Result<(), Box<dyn std::error::Error>> {
    let home = Home::new("close")?;
    let vault = seed(&home)?;
    let root = vault.to_str().ok_or("vault path is not UTF-8")?;
    let active = vault.join("governance/backlog.md");
    let before = std::fs::read_to_string(&active)?;

    for state in ["blocked", "open", "in-progress"] {
        let args = [
            "backlog", "close", "GB-001", "--state", state, "--note", "nope", "--path", root,
        ];
        let (code, text) = home.said(&args)?;
        assert_ne!(code, 0, "{state} must be refused: {text}");
        assert!(
            text.contains("resolved") && text.contains("discarded"),
            "the refusal must name the allowed values: {text}"
        );
        assert_eq!(std::fs::read_to_string(&active)?, before);
    }
    Ok(())
}

#[test]
fn a_hand_edit_after_a_sanctioned_write_still_trips_the_outside_check()
-> Result<(), Box<dyn std::error::Error>> {
    let home = Home::new("outside")?;
    let vault = seed(&home)?;
    let root = vault.to_str().ok_or("vault path is not UTF-8")?;
    home.join()?;
    let (code, text) = home.said(&["backlog", "adopt", "--path", root])?;
    assert_eq!(code, 0, "{text}");
    let args = set_state(&vault, "GB-001", "blocked", "waiting", false);
    let (code, text) = home.said(&args.iter().map(String::as_str).collect::<Vec<_>>())?;
    assert_eq!(code, 0, "{text}");
    let (code, text) = home.said(&["backlog", "verify", "--path", root])?;
    assert_eq!(code, 0, "{text}");

    // A synthetic hand edit of the archive is the change no engine write recorded.
    let path = vault.join("governance/backlog-archive.md");
    let mut moved = std::fs::read_to_string(&path)?;
    moved.push_str("| GB-002 | hand | `x.md` | 🔵 | resolved | 2026-12-05 | — |\n");
    std::fs::write(&path, moved)?;
    let (code, text) = home.said(&["backlog", "verify", "--path", root])?;
    assert_eq!(code, 1, "{text}");
    assert!(text.contains("DOC-BACKLOG-OUTSIDE-ENGINE"), "{text}");

    // The next in-place write refuses rather than absorbing the hand edit.
    let next = set_state(&vault, "GB-002", "in-progress", "started", false);
    let (code, text) = home.said(&next.iter().map(String::as_str).collect::<Vec<_>>())?;
    assert_eq!(code, 1, "{text}");
    assert!(text.contains("outside the engine"), "{text}");
    Ok(())
}
