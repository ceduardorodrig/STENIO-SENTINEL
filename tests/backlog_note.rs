//! GB-691: `stenio backlog note` appends the text verbatim with exactly one date prefix, and
//! `--repair-dates` takes one duplicated prefix back out of the rows the earlier verb damaged.
//!
//! The fixture is a real vault plus a real local ledger, because the two properties that matter —
//! the proof command stays replayable from the row, and `backlog verify` answers `same` after the
//! repair — are about what the engine wrote on disk.

use std::path::{Path, PathBuf};
use std::process::Command;

const ACTIVE: &str = "| ID | Item | Ref | Sev | State | Acceptance | Notes |\n\
| --- | --- | --- | --- | --- | --- | --- |\n\
| **GB-001** | Row that receives a note | `area.md` | 🟡 | open | Must pass | — |\n\
| **GB-002** | Row the verb doubled a date on | `area.md` | 🟡 | open | Must pass | Status: open.; 2026-12-06: 2026-12-06: probed \\|\\| true |\n\
| **GB-003** | Row that carries one date only | `area.md` | 🔵 | open | Must pass | 2026-12-06: single date |\n";

/// The proof command the row exists for: pipes, a doubled pipe, a backslash, backticks, quotes.
const PROOF: &str = "printf '%s\\n' a b | rg -c \"a|b\" || echo `none` 'seen'";

/// `PROOF` as it lands in the cell: the backslash first, then the pipe, each doubled.
fn escaped(text: &str) -> String {
    text.replace('\\', "\\\\").replace('|', "\\|")
}

struct Home(PathBuf);

impl Home {
    fn new(label: &str) -> Home {
        let dir = std::env::temp_dir().join(format!("stenio-bn-{}-{label}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temporary home");
        Home(dir)
    }

    fn said(&self, args: &[&str]) -> (i32, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_stenio"))
            .args(args)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", &self.0)
            .env("STENIO_HUB_DB", self.0.join("hub.db"))
            .output()
            .expect("spawn stenio");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.code().unwrap_or(-1), text)
    }

    fn join(&self) {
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
    vault
}

fn note(home: &Home, vault: &Path, id: &str, text: &str, date: &str) -> (i32, String) {
    home.said(&[
        "backlog",
        "note",
        id,
        "--note",
        text,
        "--date",
        date,
        "--path",
        vault.to_str().expect("utf8"),
    ])
}

fn repair(home: &Home, vault: &Path, dry: bool) -> (i32, String) {
    let mut args = vec!["backlog", "note", "--repair-dates", "--path"];
    args.push(vault.to_str().expect("utf8"));
    if dry {
        args.push("--dry-run");
    }
    home.said(&args)
}

fn verify_is_same(home: &Home, vault: &Path) {
    let (code, text) = home.said(&["backlog", "verify", "--path", vault.to_str().expect("utf8")]);
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("backlog.md: same"), "{text}");
}

#[test]
fn the_note_is_written_verbatim_with_one_date_and_verifies() {
    let home = Home::new("verbatim");
    let vault = seed(&home);
    home.join();
    let backlog = vault.join("governance/backlog.md");
    let before = std::fs::read_to_string(&backlog).expect("read");
    assert_eq!(
        home.said(&["backlog", "adopt", "--path", vault.to_str().expect("utf8")])
            .0,
        0
    );

    // The dry run reports the row and writes nothing.
    let (code, text) = note(&home, &vault, "GB-001", PROOF, "2026-12-06");
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("updated GB-001"), "{text}");
    assert!(text.contains(&escaped(PROOF)), "{text}");
    let after = std::fs::read_to_string(&backlog).expect("read");
    assert_ne!(after, before);
    assert!(
        after.contains(&format!("| 2026-12-06: {} |", escaped(PROOF))),
        "one dated entry, escaped for the cell: {after}"
    );
    assert!(
        after.contains("| **GB-002** | Row the verb doubled a date on"),
        "the other rows keep their bytes: {after}"
    );
    verify_is_same(&home, &vault);

    // A note that carries its own date is not given a second one.
    let (code, text) = note(
        &home,
        &vault,
        "GB-001",
        "2026-12-07: second probe",
        "2026-12-07",
    );
    assert_eq!(code, 0, "{text}");
    let after = std::fs::read_to_string(&backlog).expect("read");
    assert!(after.contains("2026-12-07: second probe"), "{after}");
    assert!(!after.contains("2026-12-07: 2026-12-07:"), "{after}");
    verify_is_same(&home, &vault);
}

#[test]
fn the_repair_removes_one_prefix_in_dry_run_and_for_real() {
    let home = Home::new("repair");
    let vault = seed(&home);
    home.join();
    let backlog = vault.join("governance/backlog.md");
    let before = std::fs::read_to_string(&backlog).expect("read");
    assert_eq!(
        home.said(&["backlog", "adopt", "--path", vault.to_str().expect("utf8")])
            .0,
        0
    );

    let (code, text) = repair(&home, &vault, true);
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("would repair 1 row"), "{text}");
    assert!(text.contains("GB-002: removed 2026-12-06:"), "{text}");
    assert_eq!(
        std::fs::read_to_string(&backlog).expect("read"),
        before,
        "a dry run writes nothing"
    );

    let (code, text) = repair(&home, &vault, false);
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("repaired 1 row"), "{text}");
    let after = std::fs::read_to_string(&backlog).expect("read");
    assert_eq!(
        after,
        before.replace("2026-12-06: 2026-12-06: probed", "2026-12-06: probed"),
        "exactly one prefix leaves, every other byte stays"
    );
    assert!(after.contains("| 2026-12-06: single date |"), "{after}");
    verify_is_same(&home, &vault);

    // A second run finds nothing: the repair is idempotent.
    let (code, text) = repair(&home, &vault, false);
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("nothing to repair"), "{text}");
    assert_eq!(std::fs::read_to_string(&backlog).expect("read"), after);
}
