//! Duplicate candidates by the artefact a row cites (GB-716/GB-718, GB-725).
//!
//! The title guard (`opportunity::similar_rows`) answers "do these two rows say the same thing":
//! it needs two shared title tokens covering 60% of the shorter title, or six shared evidence
//! words covering half. Two agents filing minutes apart wrote `BACKLOG-GHOST-REPO-NAME-AS-RULE`
//! and `BACKLOG-GHOST-OBJECT-CLASS`, which share BACKLOG and GHOST — 2 of 4, 50% — and the pair
//! went unseen. Both rows named `src/backlog/ghost.rs` and the same subcommand, which is a fact of
//! the row text: no wording hides it and no judgement is needed to read it.
//!
//! This module extracts those citations and pairs the rows that share one. It does not decide
//! meaning: a shared `file:line`, function, file/module or subcommand is the whole signal. A row
//! appeal to "the same area" is never inferred.
//!
//! Three limits are deliberate:
//!
//! - an artefact cited by more open rows than [`MAX_FANOUT`] is a **hub** — `src/hub/`, the queue
//!   document, the engine itself — and identifies the file everyone touches, not a pair. It is
//!   reported as a hub and never paired, so the signal stays discriminative;
//! - a directory citation is its own artefact and does not absorb the files under it: pairing
//!   `src/backlog/` with `src/backlog/ghost.rs` would pair every row of the folder;
//! - a call with arguments (`engine_text.contains(object)`) is not a citation of the callee; the
//!   row is talking about the argument.

use std::collections::{BTreeMap, BTreeSet};

use super::ghost::path_like;
use crate::opportunity::similarity;

/// A citation held by more open rows than this identifies the file everyone touches, not a pair.
pub const MAX_FANOUT: usize = 3;

/// What the row points at, most specific first: a pair sharing several artefacts is reported
/// against the strongest one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// A `file:line`: two rows measured the same statement.
    Line,
    /// A function or method by name: `rule_like`, `object_of`.
    Function,
    /// A file or a module: `src/backlog/ghost.rs` and `src/backlog/ghost` are one module.
    File,
    /// A subcommand: one code path, `stenio backlog ghost`.
    Command,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Line => "line",
            Kind::Function => "function",
            Kind::File => "file",
            Kind::Command => "command",
        }
    }
}

/// One artefact a row cites.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Citation {
    pub kind: Kind,
    /// Comparable identity: the extension is dropped, so `ghost.rs` and `ghost` are one module.
    pub key: String,
    /// What a refusal and a listing print: the artefact as the row wrote it.
    pub label: String,
}

/// A row as the duplicate signals see it.
#[derive(Clone, Debug)]
pub struct Candidate {
    pub id: String,
    pub title: String,
    /// The item cell: title, evidence, desired behaviour and acceptance in one string.
    pub text: String,
}

/// Two open rows that cite the same artefact.
#[derive(Clone, Debug)]
pub struct Pair {
    pub left: String,
    pub right: String,
    pub left_title: String,
    pub right_title: String,
    /// Containment ratio of the two titles, the score the title guard itself uses.
    pub similarity: f64,
    /// Every shared artefact, strongest first.
    pub shared: Vec<Citation>,
}

impl Pair {
    /// The artefact the pair is reported against.
    pub fn strongest(&self) -> Option<&Citation> {
        self.shared.first()
    }

    /// A file or a line, when one is shared: this is the value a panorama line can carry.
    pub fn path(&self) -> Option<&Citation> {
        self.shared
            .iter()
            .find(|c| matches!(c.kind, Kind::Line | Kind::File))
    }
}

/// What one pass over a set of rows found.
#[derive(Clone, Debug, Default)]
pub struct Report {
    pub pairs: Vec<Pair>,
    /// Artefacts dropped as hubs: the label and how many rows cite it.
    pub hubs: Vec<(String, usize)>,
}

/// Every artefact one row cites, deduplicated and sorted strongest first.
pub fn citations(text: &str) -> Vec<Citation> {
    let mut found: BTreeMap<(Kind, String), String> = BTreeMap::new();
    path_citations(text, &mut found);
    function_citations(text, &mut found);
    command_citations(text, &mut found);
    found
        .into_iter()
        .map(|((kind, key), label)| Citation { kind, key, label })
        .collect()
}

/// Pairs every two rows that share an artefact, and reports the hubs it refused to pair.
pub fn report(rows: &[Candidate]) -> Report {
    let mut index: BTreeMap<(Kind, String), (String, BTreeSet<usize>)> = BTreeMap::new();
    for (at, row) in rows.iter().enumerate() {
        for cite in citations(&row.text) {
            let slot = index
                .entry((cite.kind, cite.key))
                .or_insert_with(|| (cite.label, BTreeSet::new()));
            slot.1.insert(at);
        }
    }
    let mut merged: BTreeMap<(String, String), Pair> = BTreeMap::new();
    let mut hubs = Vec::new();
    for ((kind, key), (label, holders)) in &index {
        if holders.len() > MAX_FANOUT {
            hubs.push((label.clone(), holders.len()));
            continue;
        }
        let at: Vec<usize> = holders.iter().copied().collect();
        for (n, a) in at.iter().enumerate() {
            for b in &at[n + 1..] {
                let (left, right) = (&rows[*a], &rows[*b]);
                let cite = Citation {
                    kind: *kind,
                    key: key.clone(),
                    label: label.clone(),
                };
                merged
                    .entry((left.id.clone(), right.id.clone()))
                    .or_insert_with(|| Pair {
                        left: left.id.clone(),
                        right: right.id.clone(),
                        left_title: left.title.clone(),
                        right_title: right.title.clone(),
                        similarity: similarity(&left.title, &right.title),
                        shared: Vec::new(),
                    })
                    .shared
                    .push(cite);
            }
        }
    }
    for pair in merged.values_mut() {
        pair.shared.sort();
        pair.shared.dedup();
    }
    hubs.sort();
    let mut pairs: Vec<Pair> = merged.into_values().collect();
    // Strongest textual agreement first, then ids: the coordinator reads the top, and a pair that
    // also shares words is the likeliest duplicate of the list. `similarity` is a ratio of counts,
    // so the comparison only falls back to the ids when it cannot order two pairs.
    pairs.sort_by(|a, b| {
        b.similarity
            .partial_cmp(&a.similarity)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.left.cmp(&b.left))
            .then_with(|| a.right.cmp(&b.right))
    });
    Report { pairs, hubs }
}

/// The `file:line`, `file` and module citations of a row.
fn path_citations(text: &str, out: &mut BTreeMap<(Kind, String), String>) {
    let pieces = text.split(|c: char| {
        c.is_whitespace() || matches!(c, '`' | '(' | ')' | '[' | ']' | ',' | ';' | '"' | '\'')
    });
    for raw in pieces {
        let token = raw.trim_matches(|c: char| matches!(c, '*' | '.' | ':' | '|' | '—'));
        if token.is_empty() {
            continue;
        }
        let (path, line) = match token.split_once(':') {
            Some((head, tail)) => (head, leading_number(tail)),
            None => (token, None),
        };
        let Some(key) = module_key(path) else {
            continue;
        };
        let label = display_path(path);
        out.entry((Kind::File, key.clone()))
            .or_insert_with(|| label.clone());
        if let Some(number) = line {
            out.entry((Kind::Line, format!("{key}:{number}")))
                .or_insert_with(|| format!("{label}:{number}"));
        }
    }
}

/// The comparable identity of a cited path: the extension is dropped, so a row that writes
/// `ghost.rs` and a row that writes `ghost` name the same module.
fn module_key(path: &str) -> Option<String> {
    if !path_like(path) {
        return None;
    }
    let trimmed = path.trim_end_matches('/');
    let (head, tail) = trimmed.rsplit_once('/').unwrap_or(("", trimmed));
    let stem = tail.rsplit_once('.').map_or(tail, |(stem, _)| stem);
    if stem.is_empty() {
        return None;
    }
    Some(if head.is_empty() {
        stem.to_string()
    } else {
        format!("{head}/{stem}")
    })
}

/// The path as the row wrote it, without a trailing slash.
fn display_path(path: &str) -> String {
    path.trim_end_matches('/').to_string()
}

/// The number a `file:line` citation attaches, including the first half of a range
/// (`opportunity.rs:335-357` cites line 335).
fn leading_number(text: &str) -> Option<u32> {
    let digits: String = text.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

/// Identifiers the row names as a call: `` `rule_like` (line 372) ``, `fn decode(`, `parse()`.
fn function_citations(text: &str, out: &mut BTreeMap<(Kind, String), String>) {
    let chars: Vec<char> = text.chars().collect();
    let mut at = 0;
    while at < chars.len() {
        if !(chars[at].is_ascii_alphabetic() || chars[at] == '_') {
            at += 1;
            continue;
        }
        let start = at;
        while at < chars.len() && (chars[at].is_ascii_alphanumeric() || chars[at] == '_') {
            at += 1;
        }
        let word: String = chars[start..at].iter().collect();
        // A rule id or a type is upper-case; a name shorter than four characters is not worth a
        // pair. `fn ` in front of it is the strongest form and is taken as written.
        if word.chars().count() < 4 || !word.chars().any(|c| c.is_ascii_lowercase()) {
            continue;
        }
        if is_call(&chars, at) || after_fn(&chars, start) {
            out.entry((Kind::Function, word.clone())).or_insert(word);
        }
    }
}

/// Follows the identifier past backticks and spaces: `` `probe` (line 559) `` and `parse()` are
/// calls; `contains(object)` is not, because the row is talking about the argument.
fn is_call(chars: &[char], mut at: usize) -> bool {
    while at < chars.len() && matches!(chars[at], '`' | ' ') {
        at += 1;
    }
    if chars.get(at) != Some(&'(') {
        return false;
    }
    let mut head = at + 1;
    while head < chars.len() && chars[head] == ' ' {
        head += 1;
    }
    if chars.get(head) == Some(&')') {
        return true;
    }
    chars[head..].iter().take(5).collect::<String>() == "line "
}

/// True when the identifier is introduced by `fn `.
fn after_fn(chars: &[char], start: usize) -> bool {
    start >= 3 && chars[start - 1] == ' ' && chars[start - 3..start] == ['f', 'n', ' ']
}

/// The subcommand a row names. A flag right after `stenio` (`stenio --diff`) names no subcommand:
/// every row runs the engine, and that is not an artefact.
fn command_citations(text: &str, out: &mut BTreeMap<(Kind, String), String>) {
    let words: Vec<&str> = text.split_whitespace().collect();
    for (at, word) in words.iter().enumerate() {
        if word.trim_matches('`').trim_end_matches(':') != "stenio" {
            continue;
        }
        let mut parts = vec!["stenio".to_string()];
        for next in words.iter().skip(at + 1).take(2) {
            let plain = next.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-');
            if plain.is_empty()
                || plain.starts_with('-')
                || !plain.chars().all(|c| c.is_ascii_lowercase() || c == '-')
            {
                break;
            }
            parts.push(plain.to_string());
        }
        if parts.len() > 1 {
            let name = parts.join(" ");
            out.entry((Kind::Command, name.clone())).or_insert(name);
        }
    }
}
