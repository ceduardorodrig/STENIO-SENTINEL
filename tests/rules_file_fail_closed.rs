//! GB-790: a rule file that exists and cannot be parsed refuses the run (exit 2, naming
//! `file:line`); the embedded copy stands in only when no file exists at all.
//!
//! Each case drives the real binary, because the exit code is the contract: a library call that
//! returns `Err` proves nothing about what the process does with it.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

type Fallible = Result<(), Box<dyn std::error::Error>>;

struct Tree(PathBuf);

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Tree {
    /// A source file that no rule reports, so the only reason for a non-zero exit is the rule file.
    fn new(label: &str) -> std::io::Result<Self> {
        let root =
            std::env::temp_dir().join(format!("stenio-rules-{}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("src"))?;
        fs::write(root.join("src/a.rs"), "fn a() -> u8 { 1 }\n")?;
        Ok(Tree(root))
    }

    fn rules(&self, name: &str, text: &str) -> std::io::Result<PathBuf> {
        let path = self.0.join(name);
        fs::write(&path, text)?;
        Ok(path)
    }

    /// Runs the engine on the tree with `rules` as the rule file, and returns the exit code,
    /// stdout and stderr.
    fn run(&self, rules: &Path, extra: &[&str]) -> std::io::Result<(i32, String, String)> {
        let out = Command::new(env!("CARGO_BIN_EXE_stenio"))
            .current_dir(&self.0)
            .env("STENIO_RULES_FILE", rules)
            .arg("--path")
            .arg(&self.0)
            .args(extra)
            .output()?;
        Ok((
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ))
    }
}

/// A rule file whose only entry is refused by the parser. The `[[rules]]` header is on line 3, which
/// is where the refusal has to point.
fn broken(pattern: &str, severity: &str) -> String {
    format!(
        "# generated for GB-790\n\
         \n\
         [[rules]]\n\
         id = \"TEST-REFUSED\"\n\
         tags = [\"x\"]\n\
         severity = \"{severity}\"\n\
         message = \"m\"\n\
         pattern = \"{pattern}\"\n\
         extensions = [\"rs\"]\n"
    )
}

/// A rule file that parses, carrying one rule the embedded copy does not have.
fn overriding() -> String {
    "# generated for GB-790\n\
     \n\
     [[rules]]\n\
     id = \"TEST-OVERRIDE-RULE\"\n\
     tags = [\"x\"]\n\
     severity = \"warning\"\n\
     message = \"override rule fired\"\n\
     pattern = \"fn a\\\\(\\\\)\"\n\
     extensions = [\"rs\"]\n"
        .to_string()
}

#[test]
fn an_invalid_regex_refuses_the_run_naming_the_file_and_line() -> Fallible {
    let tree = Tree::new("bad-regex")?;
    let path = tree.rules("rules.toml", &broken("(", "warning"))?;
    let (code, stdout, stderr) = tree.run(&path, &["--json"])?;

    assert_eq!(code, 2, "stderr: {stderr}");
    assert!(stdout.is_empty(), "nothing may be judged: {stdout}");
    assert!(
        stderr.contains("rules.toml:3:"),
        "the refusal must name file:line, got: {stderr}"
    );
    assert!(
        stderr.contains("invalid pattern"),
        "the refusal must say what is wrong, got: {stderr}"
    );
    Ok(())
}

#[test]
fn an_unknown_severity_refuses_the_run_naming_the_file_and_line() -> Fallible {
    let tree = Tree::new("bad-severity")?;
    let path = tree.rules("rules.toml", &broken("fn a", "fatal"))?;
    let (code, stdout, stderr) = tree.run(&path, &["--json"])?;

    assert_eq!(code, 2, "stderr: {stderr}");
    assert!(stdout.is_empty(), "nothing may be judged: {stdout}");
    assert!(
        stderr.contains("rules.toml:3:"),
        "the refusal must name file:line, got: {stderr}"
    );
    assert!(
        stderr.contains("unknown severity"),
        "the refusal must say what is wrong, got: {stderr}"
    );
    Ok(())
}

#[test]
fn a_file_that_does_not_exist_uses_the_embedded_rules_and_scans() -> Fallible {
    let tree = Tree::new("absent")?;
    let missing = tree.0.join("no-such-rules.toml");
    let (code, stdout, stderr) = tree.run(&missing, &["--json"])?;

    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        stdout.contains("\"total_files_scanned\""),
        "the scan must run on the embedded copy: {stdout}"
    );
    Ok(())
}

#[test]
fn a_valid_file_replaces_the_embedded_rules() -> Fallible {
    let tree = Tree::new("override")?;
    let path = tree.rules("rules.toml", &overriding())?;
    let (code, stdout, stderr) = tree.run(&path, &["--json"])?;

    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        stdout.contains("TEST-OVERRIDE-RULE"),
        "the rule from the file must be the one that fires: {stdout}"
    );
    for embedded in ["SEC-EXCEPT", "FRONT-LOGS", "INFRA-WS-BUFFERING"] {
        assert!(
            !stdout.contains(embedded),
            "{embedded} comes from the embedded copy and must not be loaded: {stdout}"
        );
    }
    Ok(())
}
