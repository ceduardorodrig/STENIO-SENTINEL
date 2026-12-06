//! Resource names: `kind:value`, normalised so that two spellings cannot both be claimed.

use std::path::{Component, Path, PathBuf};

use super::{HubError, HubResult};
use crate::backlog::queue_index::declared_prefixes;

pub const KINDS: [&str; 10] = [
    "row", "tree", "repo", "branch", "merge", "host", "release", "deploy", "backlog", "fleet",
];
/// The fleet resource without a number: the ledger assigns the first free slot.
pub const ANY_SLOT: &str = "fleet:slot";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resource {
    pub kind: &'static str,
    pub name: String,
}

fn bad(raw: &str, why: &str) -> HubError {
    HubError::Usage(format!("invalid resource '{raw}': {why}"))
}

/// The canonical id of a declared queue: upper-cased and padded, so that `gb-7` and `GB-007`
/// name the same row.
pub fn row_id(raw: &str) -> HubResult<String> {
    let id = raw.trim().to_uppercase();
    let canonical = id.split_once('-').and_then(|(prefix, number)| {
        let digits = !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit());
        let n = number.parse::<u32>().ok().filter(|_| digits)?;
        declared_prefixes()
            .iter()
            .any(|p| p == prefix)
            .then(|| format!("{prefix}-{n:03}"))
    });
    canonical.ok_or_else(|| {
        bad(
            raw,
            &format!(
                "a row id is <PREFIX>-<number> with a declared prefix ({})",
                declared_prefixes().join(", ")
            ),
        )
    })
}

/// An absolute path without `..`; symlinks of its existing part are resolved.
fn tree_path(raw: &str, value: &str) -> HubResult<String> {
    let path = Path::new(value);
    if !path.is_absolute() {
        return Err(bad(raw, "a tree is an absolute path"));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(bad(raw, "'..' is not allowed"));
    }
    let clean: PathBuf = path.components().collect();
    let resolved = clean
        .ancestors()
        .find_map(|existing| {
            let rest = clean.strip_prefix(existing).ok()?;
            let real = existing.canonicalize().ok()?;
            Some(
                real.components()
                    .chain(rest.components())
                    .collect::<PathBuf>(),
            )
        })
        .unwrap_or_else(|| clean.clone());
    resolved
        .to_str()
        .map(str::to_string)
        .ok_or_else(|| bad(raw, "the path is not UTF-8"))
}

/// The spelling a `tree:` claim of this path would have: `..` folded, symlinks of the existing
/// part resolved. `None` when it is not an absolute UTF-8 path.
pub fn resolved_path(path: &Path) -> Option<String> {
    if !path.is_absolute() {
        return None;
    }
    let mut folded = PathBuf::new();
    for part in path.components() {
        match part {
            Component::ParentDir => {
                folded.pop();
            }
            other => folded.push(other),
        }
    }
    let text = folded.to_str()?;
    tree_path(text, text).ok()
}

/// A pull request is the unit that conflicts: `merge:<owner/name>#<number>`.
fn merge_target(raw: &str, value: &str) -> HubResult<String> {
    let (repo, number) = value
        .rsplit_once('#')
        .ok_or_else(|| bad(raw, "expected merge:<owner/name>#<pull request number>"))?;
    let named = repo.matches('/').count() == 1
        && !repo.starts_with('/')
        && !repo.ends_with('/')
        && repo
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.'));
    let pr = number
        .bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| number.parse::<u64>().ok())
        .flatten()
        .filter(|n| *n > 0);
    match (named, pr) {
        (true, Some(pr)) => Ok(format!("{}#{pr}", repo.to_ascii_lowercase())),
        _ => Err(bad(
            raw,
            "expected merge:<owner/name>#<positive pull request number>",
        )),
    }
}

/// The repository and pull request number of a canonical `merge:` name.
pub fn merge_parts(name: &str) -> Option<(&str, u64)> {
    let (repo, number) = name.strip_prefix("merge:")?.rsplit_once('#')?;
    number.parse::<u64>().ok().map(|pr| (repo, pr))
}

/// Two different names that cannot be live at once: the repository-wide claim and every
/// pull-request merge claim of that repository. Two merge claims of different pull requests do
/// not conflict; equal names are left to the unique index.
pub fn exclusive(a: &str, b: &str) -> bool {
    match (a.strip_prefix("repo:"), b.strip_prefix("repo:")) {
        (Some(left), Some(right)) => left.eq_ignore_ascii_case(right),
        (Some(left), None) => {
            merge_parts(b).is_some_and(|(right, _)| left.eq_ignore_ascii_case(right))
        }
        (None, Some(right)) => {
            merge_parts(a).is_some_and(|(left, _)| left.eq_ignore_ascii_case(right))
        }
        (None, None) => false,
    }
}

impl Resource {
    pub fn parse(raw: &str) -> HubResult<Self> {
        let raw = raw.trim();
        let Some((kind, value)) = raw.split_once(':') else {
            return Err(bad(raw, "expected kind:value"));
        };
        let Some(kind) = KINDS.into_iter().find(|k| *k == kind) else {
            return Err(bad(raw, &format!("unknown kind; use {}", KINDS.join(", "))));
        };
        if value.is_empty() || value.chars().any(|c| c.is_control() || c == ',') {
            return Err(bad(raw, "empty value or forbidden character"));
        }
        if kind != "tree" && value.chars().any(char::is_whitespace) {
            return Err(bad(raw, "spaces are only allowed in tree paths"));
        }
        let value = match kind {
            "row" => row_id(value)?,
            "tree" => tree_path(raw, value)?,
            // Names that are case-insensitive where they are used.
            "repo" | "host" | "release" | "deploy" => value.to_lowercase(),
            "merge" => merge_target(raw, value)?,
            "backlog" => {
                let prefix = value
                    .strip_suffix(":write")
                    .map(|p| p.trim_end_matches('-').to_uppercase())
                    .filter(|p| declared_prefixes().contains(p))
                    .ok_or_else(|| bad(raw, "expected backlog:<declared prefix>:write"))?;
                format!("{prefix}:write")
            }
            "fleet" => {
                let ok = value == "slot"
                    || value
                        .strip_prefix("slot/")
                        .and_then(|n| n.parse::<u32>().ok())
                        .is_some_and(|n| n > 0 && value == format!("slot/{n}"));
                if !ok {
                    return Err(bad(raw, "expected fleet:slot or fleet:slot/<n>"));
                }
                value.to_string()
            }
            _ => value.to_string(),
        };
        Ok(Resource {
            kind,
            name: format!("{kind}:{value}"),
        })
    }

    /// Claiming it starts new work, so the quota gate applies.
    pub fn starts_work(&self) -> bool {
        matches!(self.kind, "row" | "fleet")
    }

    pub fn value(&self) -> &str {
        self.name.split_once(':').map_or("", |(_, v)| v)
    }
}

/// Parses a list given as separate items or comma-separated, without duplicates.
pub fn parse_list(raw: &[String]) -> HubResult<Vec<Resource>> {
    let mut out: Vec<Resource> = Vec::new();
    for part in raw.iter().flat_map(|r| r.split(',')) {
        if part.trim().is_empty() {
            continue;
        }
        let resource = Resource::parse(part)?;
        if resource.name != ANY_SLOT && out.contains(&resource) {
            return Err(bad(part, "listed twice"));
        }
        out.push(resource);
    }
    if out.is_empty() {
        return Err(HubError::Usage("no resource to claim".to_string()));
    }
    Ok(out)
}

/// True when one tree contains the other (exact equality is left to the unique constraint).
pub fn nested(a: &str, b: &str) -> bool {
    let (a, b) = (Path::new(a), Path::new(b));
    a != b && (a.starts_with(b) || b.starts_with(a))
}

#[cfg(test)]
mod tests {
    use super::{Resource, exclusive, merge_parts};

    #[test]
    fn a_merge_claim_names_exactly_one_pull_request() {
        let one = Resource::parse("merge:CeduardoRodrig/Stenio-Sentinel#007").expect("parse");
        assert_eq!(one.name, "merge:ceduardorodrig/stenio-sentinel#7");
        assert_eq!(
            merge_parts(&one.name),
            Some(("ceduardorodrig/stenio-sentinel", 7))
        );
        // The repository-wide claim and every merge claim of that repository exclude each other;
        // two pull requests of one repository do not.
        assert!(exclusive("repo:o/r", "merge:o/r#1"));
        assert!(exclusive("merge:o/r#2", "repo:O/R"));
        assert!(!exclusive("merge:o/r#1", "merge:o/r#2"));
        assert!(!exclusive("merge:o/r#1", "merge:o/other#1"));
        assert!(!exclusive("release:r", "merge:o/r#1"));
    }

    #[test]
    fn a_merge_claim_refuses_a_malformed_or_empty_number() {
        for raw in [
            "merge:o/r",
            "merge:o#1",
            "merge:o/r#0",
            "merge:o/r#-1",
            "merge:/r#1",
            "merge:o/r#x",
            "merge:o/r#1#2",
        ] {
            assert!(Resource::parse(raw).is_err(), "{raw} was accepted");
        }
    }
}
