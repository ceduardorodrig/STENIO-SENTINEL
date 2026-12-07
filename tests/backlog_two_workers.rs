//! GB-7xx: two workers on one queue. The engine's write lock serialises the writes; the invariant
//! here is about staleness — a row another worker wrote is never dropped by my write, and a plan
//! whose own row moved refuses by name instead of writing.
//!
//! The fixture is a real vault and a real local ledger (`STENIO_HUB_DB`), because the acceptance is
//! about two worker identities writing the same queue file and about what survives on disk.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const ACTIVE: &str = "| ID | Item | Ref | Sev | State | Origin | Recurrence |\n\
|---|---|---|---|---|---|---|\n\
| GB-001 | First | `area.md` | 🟡 | open | test | — |\n\
| GB-002 | Second | `area.md` | 🔵 | open | test | — |\n\
| GB-003 | Third | `area.md` | 🟡 | open | test | — |\n";

const ARCHIVE: &str = "| ID | Item | Ref | Sev | State | Closed | Recurred-by |\n\
|---|---|---|---|---|---|---|\n";

const AREA: &str = "---\ntags: [gov]\npending: [GB-001, GB-002, GB-003]\n---\n# Area\n";

struct Home(PathBuf);

impl Home {
    fn new(label: &str) -> std::io::Result<Home> {
        let dir = std::env::temp_dir().join(format!("stenio-2w-{}-{label}", std::process::id()));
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

    /// A second, distinct worker: a different harness session is a different worker id.
    fn join(&self, session: &str) -> Result<String, Box<dyn std::error::Error>> {
        let (code, text) = self.said(&[
            "hub",
            "join",
            "--harness",
            "opencode",
            "--account",
            "t",
            "--session",
            session,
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
    std::fs::write(queue.join("area.md"), AREA)?;
    Ok(vault)
}

fn text_of(vault: &Path, name: &str) -> String {
    std::fs::read_to_string(vault.join("governance").join(name)).unwrap_or_default()
}

/// The incident: four notes were written at 15:47Z and a peer's `close --file` rewrote the queue
/// from its own earlier read at 16:08Z, and the notes were gone. The note here must survive.
#[test]
fn a_note_survives_a_peer_close_with_file() -> Result<(), Box<dyn std::error::Error>> {
    let home = Home::new("survive")?;
    let vault = seed(&home)?;
    let root = vault.to_str().ok_or("vault path is not UTF-8")?;
    let writer = home.join("session-a")?;
    let closer = home.join("session-b")?;
    assert_ne!(writer, closer, "two sessions are two workers");

    let (code, text) = home.said(&[
        "backlog",
        "note",
        "GB-001",
        "--note",
        "checked the logs",
        "--date",
        "2026-12-06",
        "--path",
        root,
        "--worker",
        &writer,
    ])?;
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("updated GB-001"), "{text}");

    let batch = home.0.join("batch.txt");
    std::fs::write(
        &batch,
        "GB-002\tdiscarded\tobsolete: superseded by GB-003\n",
    )?;
    let (code, text) = home.said(&[
        "backlog",
        "close",
        "--file",
        batch.to_str().ok_or("batch path is not UTF-8")?,
        "--path",
        root,
        "--worker",
        &closer,
    ])?;
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("closed GB-002"), "{text}");

    let active = text_of(&vault, "backlog.md");
    assert!(
        active.contains("2026-12-06: checked the logs"),
        "the peer's close dropped the note: {active}"
    );
    assert!(active.contains("| GB-001 |"), "{active}");
    assert!(active.contains("| GB-003 |"), "{active}");
    assert!(
        !active.contains("| GB-002 |"),
        "the closed row is gone: {active}"
    );

    let archive = text_of(&vault, "backlog-archive.md");
    assert!(archive.contains("| GB-002 |"), "{archive}");

    // The pending list of the area document follows the queue, and GB-001 stays.
    let area = text_of(&vault, "area.md");
    assert!(area.contains("GB-001"), "{area}");
    assert!(!area.contains("GB-002"), "{area}");

    let writes = home.writes()?;
    assert_eq!(
        writes.len(),
        2,
        "one event per sanctioned write: {writes:?}"
    );
    Ok(())
}

/// The closing verb reads the row it moves, so a note written on that row before the close travels
/// with it into the archive instead of being lost by the move.
#[test]
fn a_note_on_the_row_being_closed_travels_into_the_archive()
-> Result<(), Box<dyn std::error::Error>> {
    let home = Home::new("archive-note")?;
    let vault = seed(&home)?;
    let root = vault.to_str().ok_or("vault path is not UTF-8")?;
    let writer = home.join("session-a")?;
    let closer = home.join("session-b")?;

    let (code, text) = home.said(&[
        "backlog",
        "note",
        "GB-002",
        "--note",
        "reproduced on the third host",
        "--date",
        "2026-12-06",
        "--path",
        root,
        "--worker",
        &writer,
    ])?;
    assert_eq!(code, 0, "{text}");

    let (code, text) = home.said(&[
        "backlog",
        "close",
        "GB-002",
        "--state",
        "discarded",
        "--note",
        "obsolete: gone",
        "--path",
        root,
        "--worker",
        &closer,
    ])?;
    assert_eq!(code, 0, "{text}");

    let archive = text_of(&vault, "backlog-archive.md");
    assert!(
        archive.contains("reproduced on the third host"),
        "the close lost the note it moved: {archive}"
    );
    assert!(!text_of(&vault, "backlog.md").contains("| GB-002 |"));
    Ok(())
}
