//! Runtime rule file: pattern-shaped built-in rules read from TOML at run time, so retuning a
//! pattern is an edit plus a scan instead of a rebuild.
//!
//! Search order: `$STENIO_RULES_FILE`, `$XDG_CONFIG_HOME/stenio/rules.toml`
//! (`~/.config/stenio/rules.toml`), then the copy embedded with `include_str!`. The embedded copy
//! stands in only when no file exists at all: a file that exists and cannot be parsed refuses the
//! run with `file:line` and exit 2 (GB-790), because silently restoring the old patterns is the
//! one failure mode a fail-closed engine must never have.

use crate::rule::{Rule, Severity};
use serde::Deserialize;
use std::fs;
use std::ops::Range;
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
    rules: Vec<toml::Spanned<Entry>>,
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

/// The 1-based line an offset falls on, so a refusal can name `file:line`.
fn line_of(text: &str, offset: usize) -> usize {
    text.as_bytes()[..offset.min(text.len())]
        .iter()
        .filter(|b| **b == b'\n')
        .count()
        + 1
}

/// `where:line: message` for the span a refusal came from.
fn at(where_: &str, text: &str, span: &Range<usize>, message: &str) -> String {
    format!("{where_}:{}: {message}", line_of(text, span.start))
}

/// Parses a rule file, refusing every entry that would weaken a rule without saying so, and
/// naming the place each refusal came from.
pub fn parse_in(text: &str, where_: &str) -> Result<Vec<Rule>, String> {
    let file: File = toml::from_str(text).map_err(|e| match e.span() {
        Some(span) => at(where_, text, &span, e.message()),
        None => format!("{where_}: {}", e.message()),
    })?;
    let mut rules: Vec<Rule> = Vec::new();
    for spanned in &file.rules {
        let entry = spanned.get_ref();
        let span = spanned.span();
        if rules
            .iter()
            .any(|r| r.id.eq_ignore_ascii_case(entry.id.trim()))
        {
            let twice = format!("rule '{}' is declared twice", entry.id);
            return Err(at(where_, text, &span, &twice));
        }
        rules.push(entry.build().map_err(|m| at(where_, text, &span, &m))?);
    }
    Ok(rules)
}

/// Parses a rule file, refusing every entry that would weaken a rule without saying so.
#[cfg(test)]
pub fn parse(text: &str) -> Result<Vec<Rule>, String> {
    parse_in(text, "rules")
}

/// `$STENIO_RULES_FILE`, when set and existing. A name that does not exist means no file exists,
/// so the embedded copy stands in, as the row's acceptance requires.
fn named() -> Option<PathBuf> {
    std::env::var_os("STENIO_RULES_FILE")
        .map(PathBuf::from)
        .filter(|path| path.is_file())
}

/// The default location, used only when it is already a file.
fn default_path() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))?;
    let path = base.join("stenio").join("rules.toml");
    path.is_file().then_some(path)
}

/// The first rule file that exists, in search order.
pub fn search_path() -> Option<PathBuf> {
    named().or_else(default_path)
}

/// The text to judge with and the file it came from: `None` means no file exists and the embedded
/// copy stands in.
fn source() -> Result<(String, Option<PathBuf>), String> {
    let Some(path) = search_path() else {
        return Ok((EMBEDDED.to_string(), None));
    };
    let text =
        fs::read_to_string(&path).map_err(|e| format!("rules file {}: {e}", path.display()))?;
    Ok((text, Some(path)))
}

/// The rules this module contributes to a run, in declaration order.
///
/// A file that exists and cannot be parsed refuses the run with `file:line` (GB-790): the embedded
/// copy stands in only when no file exists at all, so a typo in the retune surface can never
/// restore the old patterns silently.
pub fn builtin_rules() -> Vec<Rule> {
    let (text, path) = match source() {
        Ok(found) => found,
        Err(e) => crate::refuse(&e),
    };
    let where_ = match &path {
        Some(path) => path.display().to_string(),
        None => "embedded rules".to_string(),
    };
    let rules = match parse_in(&text, &where_) {
        Ok(rules) => rules,
        Err(e) => crate::refuse(&e),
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
