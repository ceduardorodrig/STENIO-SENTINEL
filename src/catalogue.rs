//! Catalogue parity of one diff (GB-772).
//!
//! A rule batch edits two shared catalogues: `src/registry.rs` (`IDS`) and `src/cli_help.rs`
//! (`SUBCOMMANDS`). When several builders push at once, a new rule id, a dispatch arm or a policy
//! pattern can enter the tree without its catalogue entry and the branch goes red only after the
//! PR exists. This module reads the *added* lines of a diff and refuses the missing entry by name,
//! before the commit is made.
//!
//! `stenio catalogue --staged` prints every missing name with the file it belongs in and
//! exits non-zero; the pre-commit hook written by `stenio --pre-commit install` runs it.
//!
//! The catalogue of this diff is the compiled one plus what the same diff adds to `registry.rs`
//! and `cli_help.rs`, so a branch that stages the entry and the use together passes, and an
//! installed binary that predates the staged `registry.rs` still answers correctly.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::cli_help;
use crate::registry::{IDS, NOT_RULES};

/// One entry the diff adds without the catalogue that must name it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Finding {
    /// The catalogue file that has to gain the entry.
    pub catalogue: &'static str,
    /// The literal that is missing.
    pub name: String,
    /// Where the diff adds it.
    pub origin: String,
    /// What it is, in the words of the file that carries it.
    pub kind: &'static str,
}

/// An added line, with the file and line the diff gives it.
struct Change {
    file: String,
    line: usize,
    text: String,
}

impl Change {
    fn origin(&self) -> String {
        format!("{}:{}", self.file, self.line)
    }
}

/// Judge the diff against the catalogues compiled into this binary.
pub fn judge(diff: &str) -> Vec<Finding> {
    judge_with(diff, cli_help::SUBCOMMANDS, IDS)
}

/// Judge the diff against the given catalogues; the tests call this directly.
pub fn judge_with(diff: &str, subcommands: &[&str], ids: &[&str]) -> Vec<Finding> {
    let changes = added_lines(diff);
    let test_start = test_sections(&changes);

    let mut known_ids: BTreeSet<String> = ids.iter().map(|id| (*id).to_string()).collect();
    let mut known_subcommands: BTreeSet<String> =
        subcommands.iter().map(|name| (*name).to_string()).collect();
    for change in &changes {
        if in_test(change, &test_start) {
            continue;
        }
        match change.file.as_str() {
            "src/registry.rs" => known_ids.extend(id_literals(&change.text)),
            "src/cli_help.rs" => known_subcommands.extend(subcommand_literals(&change.text)),
            _ => {}
        }
    }

    let mut findings: BTreeMap<(&'static str, String), Finding> = BTreeMap::new();
    let not_rules = regex::Regex::new(NOT_RULES).ok();
    for change in &changes {
        if in_test(change, &test_start) {
            continue;
        }
        if change.file == "src/main.rs" && is_dispatch_arm(&change.text) {
            for name in subcommand_literals(&change.text) {
                if !known_subcommands.contains(&name) {
                    record(
                        &mut findings,
                        "src/cli_help.rs",
                        name,
                        change.origin(),
                        "dispatch arm",
                    );
                }
            }
        }
        if change.file.ends_with(".rs")
            && change.file.starts_with("src/")
            && change.file != "src/registry.rs"
            && change.file != "src/cli_help.rs"
        {
            for name in id_literals(&change.text) {
                if not_rules.as_ref().is_some_and(|skip| skip.is_match(&name))
                    || known_ids.contains(&name)
                {
                    continue;
                }
                let kind = if change.file.ends_with("explain.rs") {
                    "explain entry"
                } else {
                    "rule id"
                };
                record(
                    &mut findings,
                    "src/registry.rs",
                    name,
                    change.origin(),
                    kind,
                );
            }
        }
        if change.file == "src/gate/policy.toml"
            && let Some(name) = policy_id(&change.text)
            && !known_ids.contains(&name)
        {
            record(
                &mut findings,
                "src/registry.rs",
                name,
                change.origin(),
                "policy pattern",
            );
        }
    }
    findings.into_values().collect()
}

/// Read the diff of `root` and print every finding. Returns the exit code.
fn check(root: Option<&Path>, staged: bool) -> i32 {
    let root = root
        .map(Path::to_path_buf)
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."));
    let diff = match git_diff(&root, staged) {
        Ok(diff) => diff,
        Err(reason) => {
            eprintln!("stenio catalogue: {reason}");
            return 2;
        }
    };
    let findings = judge(&diff);
    if findings.is_empty() {
        println!("stenio catalogue: every entry the diff adds has its catalogue");
        return 0;
    }
    for finding in &findings {
        println!(
            "{}: missing \"{}\" — the {} added at {} has no entry",
            finding.catalogue, finding.name, finding.kind, finding.origin
        );
    }
    println!(
        "stenio catalogue: {} missing entr{}; add each one to the file named before the dash",
        findings.len(),
        if findings.len() == 1 { "y" } else { "ies" }
    );
    1
}

const HELP: &str =
    "Refuse a diff whose new rule id, dispatch arm or policy pattern has no catalogue entry.

Usage: stenio catalogue [--staged] [--root <dir>]

  --staged   read the index (what a commit would take); without it, the working tree
  --root     the checkout to read; default is the current directory

Exit 0 when every entry the diff adds has its catalogue, 1 naming each missing entry,
2 when git cannot answer.";

/// `stenio catalogue [--staged] [--root <dir>]`.
pub fn run_cli(argv: &[String]) -> i32 {
    let mut staged = false;
    let mut root: Option<PathBuf> = None;
    let mut args = argv.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--staged" => staged = true,
            "--root" => match args.next() {
                Some(value) => root = Some(PathBuf::from(value)),
                None => {
                    eprintln!("stenio catalogue: --root needs a directory");
                    return 2;
                }
            },
            "--help" | "-h" => {
                println!("{HELP}");
                return 0;
            }
            other => {
                eprintln!(
                    "stenio catalogue: unknown argument '{other}'; see `stenio catalogue --help`"
                );
                return 2;
            }
        }
    }
    check(root.as_deref(), staged)
}

fn git_diff(root: &Path, staged: bool) -> Result<String, String> {
    let mut command = std::process::Command::new("git");
    command
        .arg("-C")
        .arg(root)
        .arg("diff")
        .arg("--unified=0")
        .arg("--no-color")
        .arg("--no-ext-diff");
    if staged {
        command.arg("--cached");
    }
    let out = command.output().map_err(|e| format!("git diff: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!("git diff failed: {}", stderr.trim()));
    }
    String::from_utf8(out.stdout).map_err(|e| format!("git diff: {e}"))
}

/// Added lines only: a removed entry is not a new one.
fn added_lines(diff: &str) -> Vec<Change> {
    let mut changes = Vec::new();
    let mut file: Option<String> = None;
    let mut line = 0usize;
    for raw in diff.lines() {
        if let Some(target) = raw.strip_prefix("+++ ") {
            file = target_path(target);
            line = 0;
            continue;
        }
        if raw.starts_with("@@") {
            line = hunk_start(raw);
            continue;
        }
        let Some(current) = file.as_deref() else {
            continue;
        };
        if let Some(text) = raw.strip_prefix('+') {
            changes.push(Change {
                file: current.to_string(),
                line,
                text: text.to_string(),
            });
            line += 1;
        } else if !raw.starts_with('-') {
            line += 1;
        }
    }
    changes
}

/// A `#[cfg(test)]` block is not a catalogue: an id it names is a fixture, not a rule.
fn test_sections(changes: &[Change]) -> BTreeMap<String, usize> {
    let mut starts: BTreeMap<String, usize> = BTreeMap::new();
    for change in changes {
        if change.text.contains("#[cfg(test)]") {
            starts.entry(change.file.clone()).or_insert(change.line);
        }
    }
    starts
}

/// Whether the line sits inside the `#[cfg(test)]` block of its file.
fn in_test(change: &Change, starts: &BTreeMap<String, usize>) -> bool {
    starts
        .get(&change.file)
        .is_some_and(|start| change.line >= *start)
}

fn target_path(target: &str) -> Option<String> {
    let target = target.trim();
    let target = target.strip_prefix('"').unwrap_or(target);
    let target = target.strip_suffix('"').unwrap_or(target);
    if target == "/dev/null" {
        return None;
    }
    Some(target.strip_prefix("b/").unwrap_or(target).to_string())
}

fn hunk_start(header: &str) -> usize {
    let mut parts = header.split('+');
    parts.next();
    let tail = parts.next().unwrap_or_default();
    let digits: String = tail.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().unwrap_or(1)
}

/// `Some("name") =>` in the top-level dispatch of `main`.
fn is_dispatch_arm(text: &str) -> bool {
    let text = text.trim_start();
    text.starts_with("Some(") && text.contains("=>")
}

fn id_literals(text: &str) -> BTreeSet<String> {
    literals(text, r#""([A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+)""#)
}

fn subcommand_literals(text: &str) -> BTreeSet<String> {
    literals(text, r#""([a-z][a-z0-9-]+)""#)
}

/// The first capture of every match of `pattern` in the added line.
fn literals(text: &str, pattern: &str) -> BTreeSet<String> {
    let Ok(pattern) = regex::Regex::new(pattern) else {
        return BTreeSet::new();
    };
    pattern
        .captures_iter(text)
        .map(|hit| hit[1].to_string())
        .collect()
}

fn policy_id(text: &str) -> Option<String> {
    let pattern = regex::Regex::new(r#"^\s*id\s*=\s*"([^"]+)""#).ok()?;
    let hit = pattern.captures(text)?;
    Some(hit[1].to_string())
}

/// One finding per (catalogue, name): a rule named twice in a diff is one missing entry.
fn record(
    findings: &mut BTreeMap<(&'static str, String), Finding>,
    catalogue: &'static str,
    name: String,
    origin: String,
    kind: &'static str,
) {
    findings.insert(
        (catalogue, name.clone()),
        Finding {
            catalogue,
            name,
            origin,
            kind,
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    const DISPATCH: &str = "diff --git a/src/main.rs b/src/main.rs\n\
--- a/src/main.rs\n\
+++ b/src/main.rs\n\
@@ -2398,0 +2399,1 @@\n\
+        Some(\"land\") => std::process::exit(land::run_cli(&argv[2..])),\n";

    const SUBCOMMAND: &str = "diff --git a/src/cli_help.rs b/src/cli_help.rs\n\
--- a/src/cli_help.rs\n\
+++ b/src/cli_help.rs\n\
@@ -20,0 +21,1 @@\n\
+    \"land\",\n";

    // The fixtures name no real rule, and each fragment is split so the id scan of the sources in
    // `registry.rs` does not read them as a rule the catalogue forgot.
    const TAIL_GUARD: &str = concat!("TAIL-", "GUARD");
    const DOC_THING: &str = concat!("DOC-", "NEW-", "THING");
    const GATE_THING: &str = concat!("GATE-", "NEWTHING");
    const FAKE_THING: &str = concat!("FAKE-", "RULE");

    fn names(findings: &[Finding]) -> Vec<&str> {
        findings.iter().map(|f| f.name.as_str()).collect()
    }

    fn rule_diff(id: &str) -> String {
        format!(
            "diff --git a/src/rule.rs b/src/rule.rs\n\
--- a/src/rule.rs\n\
+++ b/src/rule.rs\n\
@@ -10,0 +11,1 @@\n\
+    Rule {{ id: \"{id}\", ..Default::default() }},\n"
        )
    }

    fn registry_entry(id: &str) -> String {
        format!(
            "diff --git a/src/registry.rs b/src/registry.rs\n\
--- a/src/registry.rs\n\
+++ b/src/registry.rs\n\
@@ -300,0 +301,1 @@\n\
+    \"{id}\",\n"
        )
    }

    fn explain_diff(id: &str) -> String {
        format!(
            "diff --git a/src/explain.rs b/src/explain.rs\n\
--- a/src/explain.rs\n\
+++ b/src/explain.rs\n\
@@ -20,0 +21,2 @@\n\
+    RuleExplanation {{\n\
+        id: \"{id}\",\n"
        )
    }

    fn policy_diff(id: &str) -> String {
        format!(
            "diff --git a/src/gate/policy.toml b/src/gate/policy.toml\n\
--- a/src/gate/policy.toml\n\
+++ b/src/gate/policy.toml\n\
@@ -40,0 +41,2 @@\n\
+[[rule]]\n\
+id = \"{id}\"\n"
        )
    }

    #[test]
    fn a_dispatch_arm_alone_is_refused() {
        let findings = judge(DISPATCH);
        assert_eq!(names(&findings), ["land"]);
        assert_eq!(findings[0].catalogue, "src/cli_help.rs");
        assert_eq!(findings[0].kind, "dispatch arm");
    }

    #[test]
    fn a_dispatch_arm_with_its_subcommand_passes() {
        assert!(judge(&format!("{DISPATCH}{SUBCOMMAND}")).is_empty());
    }

    #[test]
    fn a_rule_literal_without_ids_is_refused() {
        let findings = judge(&rule_diff(TAIL_GUARD));
        assert_eq!(names(&findings), [TAIL_GUARD]);
        assert_eq!(findings[0].catalogue, "src/registry.rs");
        assert_eq!(findings[0].kind, "rule id");
    }

    #[test]
    fn a_rule_literal_with_its_ids_entry_passes() {
        let diff = format!("{}{}", rule_diff(TAIL_GUARD), registry_entry(TAIL_GUARD));
        assert!(judge(&diff).is_empty(), "{:?}", judge(&diff));
    }

    #[test]
    fn a_policy_pattern_for_an_unknown_rule_is_refused() {
        let findings = judge(&policy_diff(GATE_THING));
        assert_eq!(names(&findings), [GATE_THING]);
        assert_eq!(findings[0].catalogue, "src/registry.rs");
        assert_eq!(findings[0].kind, "policy pattern");
    }

    #[test]
    fn an_explain_entry_for_an_unknown_rule_is_refused() {
        let findings = judge(&explain_diff(DOC_THING));
        assert_eq!(names(&findings), [DOC_THING]);
        assert_eq!(findings[0].catalogue, "src/registry.rs");
        assert_eq!(findings[0].kind, "explain entry");
    }

    #[test]
    fn an_unrelated_diff_passes() {
        let diff = "diff --git a/README.md b/README.md\n\
--- a/README.md\n\
+++ b/README.md\n\
@@ -3,0 +4,1 @@\n\
+A clearer sentence.\n";
        assert!(judge(diff).is_empty());
    }

    #[test]
    fn a_removed_rule_is_not_a_new_one() {
        let diff = format!(
            "diff --git a/src/rule.rs b/src/rule.rs\n\
--- a/src/rule.rs\n\
+++ b/src/rule.rs\n\
@@ -10,1 +10,0 @@\n\
-    Rule {{ id: \"{TAIL_GUARD}\", ..Default::default() }},\n"
        );
        assert!(judge(&diff).is_empty());
    }

    #[test]
    fn a_test_fixture_is_not_a_rule() {
        let diff = format!(
            "diff --git a/src/doc.rs b/src/doc.rs\n\
--- a/src/doc.rs\n\
+++ b/src/doc.rs\n\
@@ -400,0 +401,2 @@\n\
+#[cfg(test)]\n\
+const FAKE: &str = \"{FAKE_THING}\";\n"
        );
        assert!(judge(&diff).is_empty());
    }
}
