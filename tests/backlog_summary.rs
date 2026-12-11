//! GB-842: `stenio backlog --summary` on a fixture vault with known rows, under several locales.

use std::fs;
use std::process::Command;

const HEAD: &str = "| ID | Item | Ref | Sev | State |\n|---|---|---|---|---|\n";

const EXPECTED: &str = "\
homelab (HB-)
  open: 1
    priority: 🔴 critical 0, 🟠 high 0, 🟡 medium 0, 🟢 low 1, 🔵 info 0, 💡 idea 0, unknown 0
    state: open 0, in progress 0, resolved 0, discarded 0, blocked 1, unknown 0
  archived: 0
    priority: 🔴 critical 0, 🟠 high 0, 🟡 medium 0, 🟢 low 0, 🔵 info 0, 💡 idea 0, unknown 0
    state: open 0, in progress 0, resolved 0, discarded 0, blocked 0, unknown 0
governance (GB-)
  open: 5
    priority: 🔴 critical 2, 🟠 high 1, 🟡 medium 1, 🟢 low 0, 🔵 info 0, 💡 idea 0, unknown 1
    state: open 3, in progress 1, resolved 0, discarded 0, blocked 0, unknown 1
  archived: 3
    priority: 🔴 critical 1, 🟠 high 0, 🟡 medium 0, 🟢 low 0, 🔵 info 1, 💡 idea 1, unknown 0
    state: open 0, in progress 0, resolved 2, discarded 1, blocked 0, unknown 0
total
  open: 6
    priority: 🔴 critical 2, 🟠 high 1, 🟡 medium 1, 🟢 low 1, 🔵 info 0, 💡 idea 0, unknown 1
    state: open 3, in progress 1, resolved 0, discarded 0, blocked 1, unknown 1
  archived: 3
    priority: 🔴 critical 1, 🟠 high 0, 🟡 medium 0, 🟢 low 0, 🔵 info 1, 💡 idea 1, unknown 0
    state: open 0, in progress 0, resolved 2, discarded 1, blocked 0, unknown 0
critical open rows: 2
  GB-001 [open] First critical
  GB-002 [in progress] Second critical
uncovered rows: 2
  GB-005 (open): unknown priority, unknown state
  GB-009 (open): row not parsed, not counted
";

#[test]
fn summary_counts_a_known_vault_exactly_under_any_locale() -> std::io::Result<()> {
    let root = std::env::temp_dir().join(format!("stenio-summary-{}", std::process::id()));
    let (gov, lab) = (root.join("governance"), root.join("mnemocine"));
    fs::create_dir_all(&gov)?;
    fs::create_dir_all(&lab)?;
    // GB-009 sits above the table header, so no count can include it.
    fs::write(
        gov.join("backlog.md"),
        format!(
            "| GB-009 | stray | - | 🔴 | open |\n\n{HEAD}\
             | **GB-001** | **First critical** and detail | - | 🔴 | open |\n\
             | GB-002 | Second critical | - | 🔴 | 🏗 |\n\
             | GB-003 | c | - | 🟠 | open |\n\
             | GB-004 | d | - | 🟡 | ⏳ |\n\
             | GB-005 | e | - | ?? | someday |\n"
        ),
    )?;
    fs::write(
        gov.join("backlog-archive.md"),
        format!(
            "{HEAD}| GB-006 | f | - | 🔴 | resolved |\n\
             | GB-007 | g | - | 🔵 | ✅ |\n\
             | GB-008 | h | - | 💡 | discarded |\n"
        ),
    )?;
    fs::write(
        lab.join("backlog.md"),
        format!("{HEAD}| HB-001 | i | - | 🟢 | blocked |\n"),
    )?;

    let mut seen = Vec::new();
    for locale in ["C", "POSIX", "pt_BR.UTF-8"] {
        let out = Command::new(env!("CARGO_BIN_EXE_stenio"))
            .args(["backlog", "--summary", "--path"])
            .arg(&root)
            .env("LC_ALL", locale)
            .output()?;
        seen.push((
            locale,
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        ));
    }
    fs::remove_dir_all(&root)?;
    for (locale, ok, stdout) in seen {
        assert!(ok, "{locale}");
        assert_eq!(stdout, EXPECTED, "{locale}");
    }
    Ok(())
}
