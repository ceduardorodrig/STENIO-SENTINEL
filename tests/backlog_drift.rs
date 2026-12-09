//! `stenio backlog drift`: the disagreements between the queue files and the ledger that a file
//! hash cannot see.
//!
//! The fixture is a real vault and a real local ledger (`STENIO_HUB_DB`), because each acceptance
//! is about a row the ledger recorded and a file that says otherwise.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const ACTIVE: &str = "| ID | Item | Ref | Sev | State | Origin | Recurrence |\n\
|---|---|---|---|---|---|---|\n\
| GB-001 | First | `area.md` | 🟡 | in progress | test | — |\n\
| GB-002 | Second | `area.md` | 🔵 | open | test | — |\n";

const ARCHIVE: &str = "| ID | Item | Ref | Sev | State | Closed | Recurred-by |\n\
|---|---|---|---|---|---|---|\n";

const AREA: &str = "---\ntags: [gov]\npending: [GB-001, GB-002]\n---\n# Area\n";

struct Home(PathBuf);

impl Home {
    fn new(label: &str) -> std::io::Result<Home> {
        let dir = std::env::temp_dir().join(format!("stenio-drift-{}-{label}", std::process::id()));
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

    /// The first JSON object printed by a command.
    fn json(&self, args: &[&str]) -> Result<(i32, serde_json::Value), Box<dyn std::error::Error>> {
        let (code, text) = self.said(args)?;
        let line = text
            .lines()
            .find(|line| line.trim_start().starts_with('{'))
            .ok_or_else(|| format!("{args:?} printed no JSON: {text}"))?;
        Ok((code, serde_json::from_str(line)?))
    }

    fn join(&self) -> Result<String, Box<dyn std::error::Error>> {
        let (code, reply) = self.json(&[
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
        assert_eq!(code, 0, "{reply}");
        reply["worker"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| "hub join returned no worker".into())
    }

    fn claim(&self, worker: &str, row: &str, ttl: &str) -> Result<i64, Box<dyn std::error::Error>> {
        let resource = format!("row:{row}");
        let (code, reply) = self.json(&[
            "hub", "claim", &resource, "--worker", worker, "--ttl", ttl, "--json",
        ])?;
        assert_eq!(code, 0, "{reply}");
        reply["fence"]
            .as_i64()
            .ok_or_else(|| "hub claim returned no fence".into())
    }

    fn handback(
        &self,
        worker: &str,
        row: &str,
        fence: i64,
        verdict: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let fence = fence.to_string();
        let (code, text) = self.said(&[
            "hub",
            "handback",
            "--worker",
            worker,
            "--row",
            row,
            "--fence",
            &fence,
            "--verdict",
            verdict,
            "--proof",
            "tests/backlog_drift.rs",
            "--lesson",
            "none",
        ])?;
        assert_eq!(code, 0, "{text}");
        Ok(())
    }

    /// The ledger event count, read through the engine: a read that sweeps would add one.
    fn events(&self) -> Result<usize, Box<dyn std::error::Error>> {
        let (code, text) = self.said(&["hub", "export"])?;
        assert_eq!(code, 0, "{text}");
        Ok(text.lines().filter(|l| l.starts_with('{')).count())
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

fn root(vault: &Path) -> Result<&str, Box<dyn std::error::Error>> {
    vault
        .to_str()
        .ok_or_else(|| "vault path is not UTF-8".into())
}

fn counted(reply: &serde_json::Value, field: &str) -> usize {
    reply["counts"][field].as_u64().unwrap_or(0) as usize
}

/// The incident: four rows were handed back as done on 2026-11-30 and were still open on
/// 2026-12-06. The files never changed, so `verify` said `same` all week.
#[test]
fn a_handback_with_the_row_still_open_is_reported() -> Result<(), Box<dyn std::error::Error>> {
    let home = Home::new("handback")?;
    let vault = seed(&home)?;
    let worker = home.join()?;
    let (code, text) = home.said(&["backlog", "adopt", "--path", root(&vault)?])?;
    assert_eq!(code, 0, "{text}");
    let fence = home.claim(&worker, "GB-001", "60s")?;
    home.handback(&worker, "GB-001", fence, "done")?;

    let (code, reply) = home.json(&["backlog", "drift", "--path", root(&vault)?, "--json"])?;
    assert_eq!(code, 1, "a disagreement is not exit 0: {reply}");
    assert_eq!(counted(&reply, "done_not_closed"), 1, "{reply}");
    let queue = &reply["queues"][0];
    assert_eq!(queue["done_not_closed"][0]["id"], "GB-001", "{reply}");
    assert_eq!(queue["done_not_closed"][0]["verdict"], "done", "{reply}");
    assert_eq!(counted(&reply, "closed_no_event"), 0, "{reply}");
    assert_eq!(counted(&reply, "claimed_abandoned"), 0, "{reply}");
    assert_eq!(counted(&reply, "orphan_events"), 0, "{reply}");

    let (code, text) = home.said(&["backlog", "drift", "--path", root(&vault)?])?;
    assert_eq!(code, 1, "{text}");
    assert!(text.contains("done_not_closed GB-001"), "{text}");
    assert!(!text.contains("clean"), "{text}");

    // `verify` sees the same bytes and must not stay silent about the rows.
    let (code, text) = home.said(&["backlog", "verify", "--path", root(&vault)?])?;
    assert_eq!(code, 0, "the file hashes are unchanged: {text}");
    assert!(text.contains("backlog.md: same"), "{text}");
    assert!(
        text.contains("stenio backlog drift: 1 row-level disagreement(s)"),
        "verify must point at drift: {text}"
    );
    Ok(())
}

/// The wave: rows were written into the files and the engine could not write their events.
#[test]
fn an_archived_row_with_no_write_event_is_reported() -> Result<(), Box<dyn std::error::Error>> {
    let home = Home::new("archive")?;
    let vault = seed(&home)?;
    home.join()?;
    let (code, text) = home.said(&["backlog", "adopt", "--path", root(&vault)?])?;
    assert_eq!(code, 0, "{text}");
    // The engine's record reaches GB-001; GB-003 enters the archive with no event at all.
    let (code, text) = home.said(&[
        "backlog",
        "set-state",
        "GB-001",
        "--state",
        "blocked",
        "--note",
        "started",
        "--path",
        root(&vault)?,
    ])?;
    assert_eq!(code, 0, "{text}");
    let archive = vault.join("governance/backlog-archive.md");
    let mut text = std::fs::read_to_string(&archive)?;
    text.push_str("| GB-003 | Wave | `area.md` | 🟡 | resolved | 2026-12-01 | — |\n");
    std::fs::write(&archive, text)?;

    let (code, reply) = home.json(&["backlog", "drift", "--path", root(&vault)?, "--json"])?;
    assert_eq!(code, 1, "{reply}");
    assert_eq!(counted(&reply, "closed_no_event"), 1, "{reply}");
    assert_eq!(reply["queues"][0]["closed_no_event"][0]["id"], "GB-003");
    assert_eq!(reply["queues"][0]["horizon"], 1, "{reply}");
    Ok(())
}

/// A claim whose lease ran out and nobody ended: the row is neither held nor free.
#[test]
fn an_expired_claim_without_a_release_is_reported() -> Result<(), Box<dyn std::error::Error>> {
    let home = Home::new("abandoned")?;
    let vault = seed(&home)?;
    let worker = home.join()?;
    let (code, text) = home.said(&["backlog", "adopt", "--path", root(&vault)?])?;
    assert_eq!(code, 0, "{text}");
    home.claim(&worker, "GB-002", "1s")?;
    std::thread::sleep(std::time::Duration::from_millis(1_100));
    let before = home.events()?;

    let (code, reply) = home.json(&["backlog", "drift", "--path", root(&vault)?, "--json"])?;
    assert_eq!(code, 1, "{reply}");
    assert_eq!(counted(&reply, "claimed_abandoned"), 1, "{reply}");
    assert_eq!(reply["queues"][0]["claimed_abandoned"][0]["id"], "GB-002");
    assert_eq!(
        home.events()?,
        before,
        "drift is read-only: it reports the expired claim and does not sweep it"
    );
    Ok(())
}

/// A ledger that cannot be read is not a clean pair: exit 3, and the word `clean` never appears.
#[test]
fn an_unreadable_ledger_is_exit_three_and_never_clean() -> Result<(), Box<dyn std::error::Error>> {
    let home = Home::new("unreadable")?;
    let vault = seed(&home)?;
    home.join()?;
    std::fs::write(home.0.join("hub.db"), b"this is not a ledger\n")?;

    let (code, text) = home.said(&["backlog", "drift", "--path", root(&vault)?])?;
    assert_eq!(code, 3, "{text}");
    assert!(!text.contains("clean"), "{text}");
    assert!(text.contains("not compared"), "{text}");

    let (code, text) = home.said(&["backlog", "drift", "--path", root(&vault)?, "--json"])?;
    assert_eq!(code, 3, "{text}");
    assert!(
        !text.contains('{'),
        "exit 3 must print no report, so nothing reads as a result: {text}"
    );
    assert!(!text.contains("clean"), "{text}");
    Ok(())
}

/// Work the ledger remembers under an id that neither file holds.
#[test]
fn an_event_for_a_row_in_neither_file_is_an_orphan() -> Result<(), Box<dyn std::error::Error>> {
    let home = Home::new("orphan")?;
    let vault = seed(&home)?;
    let worker = home.join()?;
    let (code, text) = home.said(&["backlog", "adopt", "--path", root(&vault)?])?;
    assert_eq!(code, 0, "{text}");
    let fence = home.claim(&worker, "GB-002", "60s")?;
    home.handback(&worker, "GB-002", fence, "done")?;
    // The row leaves the file without the engine: the record still has its events.
    let active = vault.join("governance/backlog.md");
    let kept: String = std::fs::read_to_string(&active)?
        .lines()
        .filter(|line| !line.contains("| GB-002 |"))
        .map(|line| format!("{line}\n"))
        .collect();
    std::fs::write(&active, kept)?;

    let (code, reply) = home.json(&["backlog", "drift", "--path", root(&vault)?, "--json"])?;
    assert_eq!(code, 1, "{reply}");
    assert_eq!(counted(&reply, "orphan_events"), 1, "{reply}");
    assert_eq!(reply["queues"][0]["orphan_events"][0]["id"], "GB-002");
    Ok(())
}

/// A clean comparison: the rows and the record agree.
#[test]
fn a_clean_pair_is_exit_zero() -> Result<(), Box<dyn std::error::Error>> {
    let home = Home::new("clean")?;
    let vault = seed(&home)?;
    home.join()?;
    let (code, text) = home.said(&["backlog", "adopt", "--path", root(&vault)?])?;
    assert_eq!(code, 0, "{text}");
    let active = std::fs::read(vault.join("governance/backlog.md"))?;
    let archive = std::fs::read(vault.join("governance/backlog-archive.md"))?;

    let (code, reply) = home.json(&["backlog", "drift", "--path", root(&vault)?, "--json"])?;
    assert_eq!(code, 0, "{reply}");
    assert_eq!(reply["total"], 0, "{reply}");
    assert_eq!(reply["unjudged"], 0, "{reply}");

    let (code, text) = home.said(&["backlog", "drift", "--path", root(&vault)?])?;
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("stenio backlog drift: clean"), "{text}");
    assert_eq!(std::fs::read(vault.join("governance/backlog.md"))?, active);
    assert_eq!(
        std::fs::read(vault.join("governance/backlog-archive.md"))?,
        archive
    );
    Ok(())
}
