//! GB-1 and GB-001 are one row for every verb that takes an id, and an absent id names the rows
//! that do exist. The fixture is a real vault and the real binary, because the bug was measured at
//! the CLI: `backlog close GB-1` denied a row that `GB-001` closed.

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
        let dir = std::env::temp_dir().join(format!("stenio-idc-{}-{label}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        Ok(Home(dir))
    }

    fn join(&self) -> std::io::Result<()> {
        let (code, text) = self.said(&[
            "hub",
            "join",
            "--harness",
            "opencode",
            "--account",
            "t",
            "--session",
            "s1",
        ])?;
        assert_eq!(code, 0, "{text}");
        Ok(())
    }

    fn said(&self, args: &[&str]) -> std::io::Result<(i32, String)> {
        let out: Output = Command::new(env!("CARGO_BIN_EXE_stenio"))
            .args(args)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", &self.0)
            .env("STENIO_HUB_DB", self.0.join("hub.db"))
            .stdin(Stdio::null())
            .output()?;
        Ok((
            out.status.code().unwrap_or(-1),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        ))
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

fn close(vault: &Path, id: &str) -> Vec<String> {
    [
        "backlog",
        "close",
        id,
        "--state",
        "discarded",
        "--note",
        "obsolete",
        "--path",
        vault.to_str().unwrap_or_default(),
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect()
}

#[test]
fn close_reads_gb_1_as_gb_001() -> Result<(), Box<dyn std::error::Error>> {
    let home = Home::new("close")?;
    let vault = seed(&home)?;
    home.join()?;
    let args = close(&vault, "GB-1");
    let (code, text) = home.said(&args.iter().map(String::as_str).collect::<Vec<_>>())?;
    assert_eq!(code, 0, "{text}");
    assert!(
        text.contains("GB-001"),
        "the canonical id is what it reports: {text}"
    );
    let active = std::fs::read_to_string(vault.join("governance/backlog.md"))?;
    assert!(!active.contains("GB-001"), "{active}");
    assert!(active.contains("GB-002"), "{active}");
    let archive = std::fs::read_to_string(vault.join("governance/backlog-archive.md"))?;
    assert!(archive.contains("GB-001"), "{archive}");
    Ok(())
}

#[test]
fn note_reads_gb_1_as_gb_001() -> Result<(), Box<dyn std::error::Error>> {
    let home = Home::new("note")?;
    let vault = seed(&home)?;
    home.join()?;
    let root = vault.to_str().unwrap_or_default();
    let (code, text) = home.said(&[
        "backlog", "note", "gb-1", "--note", "checked", "--path", root,
    ])?;
    assert_eq!(code, 0, "{text}");
    let active = std::fs::read_to_string(vault.join("governance/backlog.md"))?;
    assert!(
        active.contains("GB-001") && active.contains("checked"),
        "{active}"
    );
    Ok(())
}

#[test]
fn an_absent_id_names_the_nearest_rows() -> Result<(), Box<dyn std::error::Error>> {
    let home = Home::new("absent")?;
    let vault = seed(&home)?;
    home.join()?;
    let args = close(&vault, "GB-9");
    let (code, text) = home.said(&args.iter().map(String::as_str).collect::<Vec<_>>())?;
    assert_eq!(code, 1, "{text}");
    assert!(text.contains("GB-009"), "{text}");
    assert!(text.contains("Nearest existing ids"), "{text}");
    assert!(text.contains("GB-002"), "{text}");
    Ok(())
}
