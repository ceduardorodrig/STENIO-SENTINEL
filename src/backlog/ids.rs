//! One spelling per row id: `<PREFIX>-<number>`, upper-cased and zero-padded to the three digits
//! the queue tables use.
//!
//! Every verb that takes a row id normalises it here, so `gb-1`, `GB-1` and `GB-001` name the same
//! row. Before this module `backlog close` upper-cased but did not pad, so a short id silently
//! looked absent while `GB-001` worked.
//!
//! The canonical form is also what `hub` stores in a resource name (`row:GB-001`); `hub` delegates
//! to [`canonical`] through `crate::hub::resource::row_id`, so the fleet has one normaliser.

use std::collections::BTreeSet;
use std::fmt;

use super::queue_index::declared_prefixes;

/// Why a spelling is not a row id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdError {
    raw: String,
    reason: String,
}

impl IdError {
    /// The reason without the offending spelling, for a caller that prefixes its own.
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

impl fmt::Display for IdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.raw, self.reason)
    }
}

fn reject(raw: &str, reason: String) -> IdError {
    IdError {
        raw: raw.trim().to_string(),
        reason,
    }
}

/// The canonical `<PREFIX>-<NNN>` of a row id. Accepts any case, an unpadded number and the
/// `row:` form the ledger uses; refuses a prefix no queue declares.
pub fn canonical(raw: &str) -> Result<String, IdError> {
    let spelling = raw
        .trim()
        .trim_start_matches("row:")
        .trim()
        .to_ascii_uppercase();
    let prefixes = declared_prefixes();
    let shape = || {
        format!(
            "a row id is <PREFIX>-<number> with a declared prefix ({})",
            prefixes.join(", ")
        )
    };
    let Some((prefix, number)) = spelling.split_once('-') else {
        return Err(reject(&spelling, shape()));
    };
    let digits = !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit());
    let Some(n) = number.parse::<u32>().ok().filter(|_| digits) else {
        return Err(reject(&spelling, shape()));
    };
    if !prefixes.iter().any(|p| p == prefix) {
        return Err(reject(
            &spelling,
            format!(
                "no queue has this prefix (backlog-queues.toml); declared: {}",
                prefixes.join(", ")
            ),
        ));
    }
    Ok(format!("{prefix}-{n:03}"))
}

fn number(id: &str) -> Option<(&str, u64)> {
    let (prefix, digits) = id.split_once('-')?;
    Some((prefix, digits.parse::<u64>().ok()?))
}

/// Distance between two ids of the same prefix: how many numbers apart they are.
fn distance(wanted: &str, id: &str) -> u64 {
    match (number(wanted), number(id)) {
        (Some((wanted_prefix, a)), Some((prefix, b))) if wanted_prefix == prefix => a.abs_diff(b),
        _ => u64::MAX,
    }
}

/// The existing ids nearest to `wanted` (at most three), read from the tables in `texts`. Used by
/// a refusal so a typo names the rows that do exist instead of only denying the one that does not.
pub fn nearest(wanted: &str, texts: &[&str]) -> Vec<String> {
    let Some((prefix, _)) = wanted.split_once('-') else {
        return Vec::new();
    };
    let dashed = format!("{prefix}-");
    let mut ids: BTreeSet<String> = BTreeSet::new();
    for text in texts {
        for line in text.lines() {
            if let Some(id) = super::split_row(line)
                .first()
                .and_then(|cell| super::extract_id(cell, &dashed))
            {
                ids.insert(id);
            }
        }
    }
    let mut ranked: Vec<(u64, String)> = ids
        .into_iter()
        .map(|id| (distance(wanted, &id), id))
        .collect();
    ranked.sort();
    ranked.into_iter().take(3).map(|(_, id)| id).collect()
}

/// The refusal for an id absent from `file`, naming the nearest ids that do exist.
pub fn absent(wanted: &str, file: &str, texts: &[&str]) -> String {
    let near = nearest(wanted, texts);
    if near.is_empty() {
        format!("{wanted} is not in {file}; nothing written (the queue has no rows)")
    } else {
        format!(
            "{wanted} is not in {file}; nothing written. Nearest existing ids: {}.",
            near.join(", ")
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padded_unpadded_and_lowercase_are_one_id() {
        for raw in ["GB-1", "GB-01", "GB-001", "gb-1", "gb-001", " row:GB-1 "] {
            assert_eq!(canonical(raw).ok().as_deref(), Some("GB-001"), "{raw}");
        }
    }

    #[test]
    fn a_number_is_padded_to_three_digits_and_never_truncated() {
        assert_eq!(canonical("GB-42").ok().as_deref(), Some("GB-042"));
        assert_eq!(canonical("GB-1234").ok().as_deref(), Some("GB-1234"));
    }

    #[test]
    fn an_unknown_prefix_or_a_word_is_not_a_row() {
        assert!(canonical("XX-001").is_err());
        assert!(canonical("backlog").is_err());
        assert!(canonical("GB-").is_err());
        assert!(canonical("GB-12a").is_err());
    }

    #[test]
    fn nearest_ranks_by_number_within_the_prefix() {
        let table = "| ID | Item |\n|---|---|\n| GB-001 | a |\n| GB-002 | b |\n| GB-010 | c |\n";
        assert_eq!(
            nearest("GB-009", &[table]),
            vec!["GB-010", "GB-002", "GB-001"]
        );
        assert!(nearest("GB-009", &[]).is_empty());
    }
}
