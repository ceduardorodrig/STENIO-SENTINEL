//! The short skill every harness installs: it only points to the operator guide. The engine owns
//! its text, prints it, and reports an installed copy that differs. It writes nothing: installing
//! a harness file stays a visible write of whoever is allowed to make it.

use std::path::{Path, PathBuf};

pub const SKILL: &str = include_str!("operator-skill.md");

/// Where each harness reads its skills, below the home directory.
const TARGETS: [(&str, &str); 4] = [
    ("Claude Code", ".claude"),
    ("Hermes", ".hermes"),
    ("OpenCode", ".config/opencode"),
    ("Antigravity", ".gemini/config"),
];

fn installed(home: &Path, dir: &str) -> PathBuf {
    home.join(dir).join("skills/stenio-operator/SKILL.md")
}

/// One line per harness present on this machine whose copy is missing or differs.
pub fn drift(home: &Path) -> Vec<String> {
    TARGETS
        .iter()
        .filter(|(_, dir)| home.join(dir).is_dir())
        .filter_map(|(harness, dir)| {
            let path = installed(home, dir);
            match std::fs::read_to_string(&path) {
                Ok(text) if text == SKILL => None,
                Ok(_) => Some(format!("{harness}: {} differs", path.display())),
                Err(e) => Some(format!("{harness}: {}: {e}", path.display())),
            }
        })
        .collect()
}

/// The drift of this machine.
pub fn drift_here() -> Vec<String> {
    std::env::var_os("HOME").map_or_else(Vec::new, |home| drift(Path::new(&home)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_or_edited_copy_is_reported() -> std::io::Result<()> {
        let home = std::env::temp_dir().join(format!("stenio-skill-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(home.join(".claude/skills/stenio-operator"))?;
        assert_eq!(drift(&home).len(), 1, "present harness without the skill");
        std::fs::write(installed(&home, ".claude"), SKILL)?;
        assert!(drift(&home).is_empty());
        std::fs::write(installed(&home, ".claude"), format!("{SKILL}x"))?;
        assert!(drift(&home)[0].contains("differs"));
        std::fs::remove_dir_all(&home)
    }
}
