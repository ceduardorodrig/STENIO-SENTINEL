//! Runtime rule file: pattern-shaped built-in rules read from TOML at run time, so retuning a
//! pattern is an edit plus a scan instead of a rebuild.
//!
//! Search order: `$STENIO_RULES_FILE`, `$XDG_CONFIG_HOME/stenio/rules.toml`
//! (`~/.config/stenio/rules.toml`), then the copy embedded with `include_str!`. A file that is
//! found but cannot be used is reported on stderr and the embedded copy is used, so a typo never
//! silently leaves a rule off.

use crate::rule::{Rule, Severity};
use serde::Deserialize;
use std::fs;
use std::path::PathBuf;

/// The default rule file, compiled into the binary.
pub const EMBEDDED: &str = include_str!("../rules.toml");

/// Ids this module owns. `registry.rs` refuses an unknown `--only` from its `IDS` list, and its
/// drift test reads the literal of every id from the sources; naming them here keeps the file and
/// the registry one list instead of two.
pub const IDS_MOVED_TO_FILE: &[&str] = &["SEC-EXCEPT", "FRONT-LOGS", "INFRA-WS-BUFFERING"];

#[derive(Debug, Deserialize)]
struct File {
    #[serde(default)]
    rules: Vec<Entry>,
}

/// One `[[rules]]` entry. It carries what `Rule::new` carries, plus the two context fields.
#[derive(Debug, Deserialize)]
struct Entry {
    id: String,
    #[serde(default)]
    tags: Vec<String>,
    severity: String,
    message: String,
    #[serde(default)]
    description: String,
    pattern: String,
    extensions: Vec<String>,
    requires_pattern: Option<String>,
    severity_without_requires: Option<String>,
    suggestion: Option<String>,
}

fn severity(text: &str) -> Result<Severity, String> {
    match text.trim().to_ascii_lowercase().as_str() {
        "error" => Ok(Severity::Error),
        "warning" | "warn" => Ok(Severity::Warning),
        other => Err(format!("unknown severity '{other}' (error, warning)")),
    }
}

impl Entry {
    fn build(&self) -> Result<Rule, String> {
        if self.id.trim().is_empty() {
            return Err("a rule with an empty id".to_string());
        }
        let Some(tag) = self.tags.first() else {
            return Err(format!("rule '{}': empty `tags`", self.id));
        };
        if self.tags.len() > 1 {
            return Err(format!(
                "rule '{}': `Rule` carries one tag, so `tags` must hold exactly one",
                self.id
            ));
        }
        if self.extensions.is_empty() {
            return Err(format!(
                "rule '{}': empty `extensions` can never match a file",
                self.id
            ));
        }
        if self.message.trim().is_empty() {
            return Err(format!("rule '{}': empty `message`", self.id));
        }
        regex::Regex::new(&self.pattern)
            .map_err(|e| format!("rule '{}': invalid pattern: {e}", self.id))?;
        let exts: Vec<&str> = self.extensions.iter().map(String::as_str).collect();
        let mut rule = Rule::new(
            &self.id,
            tag,
            severity(&self.severity).map_err(|e| format!("rule '{}': {e}", self.id))?,
            &self.message,
            &self.description,
            &self.pattern,
            &exts,
            self.suggestion.as_deref(),
        );
        match (&self.requires_pattern, &self.severity_without_requires) {
            (Some(req), Some(without)) => {
                regex::Regex::new(req)
                    .map_err(|e| format!("rule '{}': invalid requires_pattern: {e}", self.id))?;
                rule.requires_pattern = Some(req.clone());
                rule.severity_without_requires =
                    Some(severity(without).map_err(|e| format!("rule '{}': {e}", self.id))?);
            }
            (None, None) => {}
            (Some(_), None) => {
                return Err(format!(
                    "rule '{}': `requires_pattern` without `severity_without_requires` would drop the finding silently",
                    self.id
                ));
            }
            (None, Some(_)) => {
                return Err(format!(
                    "rule '{}': `severity_without_requires` without `requires_pattern`",
                    self.id
                ));
            }
        }
        Ok(rule)
    }
}

/// Parses a rule file, refusing every entry that would weaken a rule without saying so.
pub fn parse(text: &str) -> Result<Vec<Rule>, String> {
    let file: File = toml::from_str(text).map_err(|e| e.to_string().trim_end().to_string())?;
    let mut rules: Vec<Rule> = Vec::new();
    for entry in &file.rules {
        if rules
            .iter()
            .any(|r| r.id.eq_ignore_ascii_case(entry.id.trim()))
        {
            return Err(format!("rule '{}' is declared twice", entry.id));
        }
        rules.push(entry.build()?);
    }
    Ok(rules)
}

/// The first rule file that exists, in search order.
pub fn search_path() -> Option<PathBuf> {
    if let Some(named) = std::env::var_os("STENIO_RULES_FILE") {
        let path = PathBuf::from(named);
        return path.is_file().then_some(path);
    }
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))?;
    let path = base.join("stenio").join("rules.toml");
    path.is_file().then_some(path)
}

fn source_text() -> String {
    let Some(path) = search_path() else {
        return EMBEDDED.to_string();
    };
    match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) => {
            eprintln!(
                "stenio: rules file {}: {e}; using the embedded copy",
                path.display()
            );
            EMBEDDED.to_string()
        }
    }
}

/// The rules this module contributes to a run, in declaration order.
pub fn builtin_rules() -> Vec<Rule> {
    let rules = match parse(&source_text()) {
        Ok(rules) => rules,
        Err(e) => {
            eprintln!("stenio: rules file: {e}; using the embedded copy");
            parse(EMBEDDED).unwrap_or_default()
        }
    };
    for id in IDS_MOVED_TO_FILE {
        if !rules.iter().any(|r| r.id == *id) {
            eprintln!("stenio: rules file does not carry {id}: that rule is off for this run");
        }
    }
    rules
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_embedded_file_parses_and_owns_the_declared_ids() -> Result<(), String> {
        let rules = parse(EMBEDDED)?;
        let ids: Vec<&str> = rules.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, IDS_MOVED_TO_FILE);
        Ok(())
    }

    #[test]
    fn every_moved_id_is_in_the_registry() {
        for id in IDS_MOVED_TO_FILE {
            assert!(
                crate::registry::IDS.iter().any(|known| known == id),
                "{id} is not in registry::IDS"
            );
        }
    }

    #[test]
    fn a_context_rule_keeps_both_context_fields() -> Result<(), String> {
        let text = r#"
[[rules]]
id = "RUST-ASYNC-SLEEP"
tags = ["rust"]
severity = "error"
severity_without_requires = "warning"
message = "x"
pattern = "\\bstd::thread::sleep\\("
requires_pattern = "async fn"
extensions = ["rs"]
"#;
        let rules = parse(text)?;
        let rule = rules.first().ok_or("no rule parsed")?;
        assert_eq!(rule.severity, Severity::Error);
        assert_eq!(rule.requires_pattern.as_deref(), Some("async fn"));
        assert_eq!(rule.severity_without_requires, Some(Severity::Warning));
        Ok(())
    }

    #[test]
    fn a_silent_gap_is_refused() {
        let text = r#"
[[rules]]
id = "X"
tags = ["x"]
severity = "error"
message = "x"
pattern = "a"
requires_pattern = "b"
extensions = ["rs"]
"#;
        let err = match parse(text) {
            Ok(_) => String::new(),
            Err(e) => e,
        };
        assert!(err.contains("silently"), "{err}");
    }

    #[test]
    fn a_bad_regex_or_severity_is_refused() {
        for text in [
            "[[rules]]\nid = \"X\"\ntags = [\"x\"]\nseverity = \"error\"\nmessage = \"x\"\npattern = \"(\"\nextensions = [\"rs\"]\n",
            "[[rules]]\nid = \"X\"\ntags = [\"x\"]\nseverity = \"fatal\"\nmessage = \"x\"\npattern = \"a\"\nextensions = [\"rs\"]\n",
            "[[rules]]\nid = \"X\"\ntags = [\"x\"]\nseverity = \"error\"\nmessage = \"x\"\npattern = \"a\"\nextensions = []\n",
            "[[rules]]\nid = \"X\"\ntags = [\"x\", \"y\"]\nseverity = \"error\"\nmessage = \"x\"\npattern = \"a\"\nextensions = [\"rs\"]\n",
        ] {
            assert!(parse(text).is_err(), "accepted: {text}");
        }
    }
}
