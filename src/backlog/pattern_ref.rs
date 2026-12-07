//! The failure-pattern catalogue as a gate for `--class R` (backlog-method.md section 9).
//!
//! A row of class `R` asks for a rule that does not exist yet. That is only worth a rule when
//! the *shape* it would catch has already been observed three times: one incident is an
//! anecdote, and a rule written from a single incident encodes one machine on one day.
//!
//! The count is read from `governance/failure-patterns.md`, never from the flag: each level-2
//! heading is a pattern, its slug is the heading without the number (`## 3. The rule that exists
//! on paper and not in practice` → `the-rule-that-exists-on-paper-and-not-in-practice`), and an
//! occurrence is a distinct `YYYY-MM-DD` date inside that section. Three different days the
//! shape was measured is three occurrences.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use super::ghost;

/// The catalogue, relative to the vault root.
pub const CATALOGUE_REL: &str = "governance/failure-patterns.md";

/// The minimum dated occurrences a pattern needs before a rule may be written for it.
pub const MIN_OCCURRENCES: usize = 3;

/// A slug: lower-case alphanumeric runs joined by one `-`.
pub(crate) fn slug(text: &str) -> String {
    let mut out = String::new();
    let mut gap = false;
    for c in text.chars() {
        if c.is_alphanumeric() {
            if gap && !out.is_empty() {
                out.push('-');
            }
            gap = false;
            out.push(c.to_ascii_lowercase());
        } else {
            gap = true;
        }
    }
    out
}

/// The two names a heading answers to: with its number (`3-the-rule-...`) and without it.
fn names(heading: &str) -> [String; 2] {
    let bare = heading
        .trim_start_matches(|c: char| c.is_ascii_digit() || c == '.' || c.is_whitespace())
        .to_string();
    [slug(heading), slug(&bare)]
}

/// The heading and the number of distinct dated occurrences of the pattern `wanted`.
///
/// An unknown slug and an unreadable catalogue are distinct refusals: the first is a typo, the
/// second means the gate cannot judge and must not pass.
pub fn occurrences(file: &Path, wanted: &str) -> Result<(String, usize), String> {
    let target = slug(wanted);
    if target.is_empty() {
        return Err("--pattern-ref must name a slug of a pattern".to_string());
    }
    let text =
        fs::read_to_string(file).map_err(|e| format!("cannot read {}: {e}", file.display()))?;
    let mut found: Option<String> = None;
    let mut body = String::new();
    for line in text.lines() {
        match line.strip_prefix("## ") {
            Some(heading) => {
                if found.is_some() {
                    break;
                }
                if names(heading).contains(&target) {
                    found = Some(heading.trim().to_string());
                }
            }
            None if found.is_some() => {
                body.push_str(line);
                body.push('\n');
            }
            None => {}
        }
    }
    let Some(heading) = found else {
        return Err(format!(
            "no pattern '{wanted}' in {}: the slug is a level-2 heading of that file without its \
             number (e.g. the-rule-that-exists-on-paper-and-not-in-practice)",
            file.display()
        ));
    };
    let dates: BTreeSet<_> = ghost::dates_in(&body).into_iter().collect();
    Ok((heading, dates.len()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SEQ: AtomicUsize = AtomicUsize::new(0);

    const CATALOGUE: &str = "# Failure patterns\n\n\
        ## 1. The hand-written list that rots\n\n\
        **Evidence.** Observed 2026-11-06 once.\n\n\
        ## 3. The rule that exists on paper and not in practice\n\n\
        **Evidence.** 2026-09-29 in the mirror; 2026-11-06 in the permissions; 2026-11-23 in the backups.\n\n\
        ## Adding an entry\n\n\
        Appended 2026-12-01 by hand.\n";

    fn catalogue() -> PathBuf {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("stenio-patterns-{}-{n}.md", std::process::id()));
        assert!(
            fs::write(&path, CATALOGUE).is_ok(),
            "cannot seed the catalogue"
        );
        path
    }

    #[test]
    fn a_slug_with_three_distinct_dates_passes() {
        let path = catalogue();
        let got = occurrences(&path, "the-rule-that-exists-on-paper-and-not-in-practice");
        let _ = fs::remove_file(&path);
        let Ok((heading, count)) = got else {
            panic!("the three-occurrence pattern was not found");
        };
        assert!(heading.starts_with("3. The rule"), "{heading}");
        assert_eq!(count, 3);
    }

    #[test]
    fn the_numbered_form_of_the_slug_is_the_same_pattern() {
        let path = catalogue();
        let got = occurrences(
            &path,
            "3. The rule that exists on paper and not in practice",
        );
        let _ = fs::remove_file(&path);
        assert_eq!(
            got.map(|(_, n)| n),
            Ok(3),
            "the heading with its number must match"
        );
    }

    #[test]
    fn one_date_is_one_occurrence_not_three() {
        let path = catalogue();
        let got = occurrences(&path, "the-hand-written-list-that-rots");
        let _ = fs::remove_file(&path);
        assert_eq!(got.map(|(_, n)| n), Ok(1));
    }

    #[test]
    fn an_unknown_slug_says_how_a_slug_is_built() {
        let path = catalogue();
        let got = occurrences(&path, "no-such-pattern");
        let _ = fs::remove_file(&path);
        let Err(err) = got else {
            panic!("an unknown slug was accepted");
        };
        assert!(err.contains("level-2 heading"), "{err}");
    }

    #[test]
    fn a_missing_catalogue_is_a_refusal_not_a_pass() {
        let path = std::env::temp_dir().join("stenio-patterns-absent.md");
        let Err(err) = occurrences(&path, "any") else {
            panic!("a missing catalogue passed the gate");
        };
        assert!(err.contains("cannot read"), "{err}");
    }
}
