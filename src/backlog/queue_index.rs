//! Read-only index of the registered queues, for callers that must find rows or lock queue
//! directories (the shared work ledger) without auditing them.

use std::path::{Path, PathBuf};

/// One queue present under an audited root.
#[derive(Clone, Debug)]
pub struct QueueFiles {
    /// Id prefix without the dash, e.g. `GB`.
    pub prefix: String,
    pub dir: PathBuf,
}

impl QueueFiles {
    pub fn active(&self) -> PathBuf {
        self.dir.join(super::BACKLOG_REL)
    }

    pub fn archive(&self) -> PathBuf {
        self.dir.join(super::ARCHIVE_REL)
    }
}

/// Prefixes (without the dash) of every queue declared in the registry.
pub fn declared_prefixes() -> Vec<String> {
    super::registry()
        .into_iter()
        .map(|q| q.prefix.trim_end_matches('-').to_uppercase())
        .collect()
}

/// The declared queues that exist under `root`.
pub fn present_queues(root: &Path) -> Vec<QueueFiles> {
    super::registry()
        .into_iter()
        .filter_map(|q| {
            let dir = super::resolve_queue_dir(root, &q)?;
            dir.join(super::BACKLOG_REL).is_file().then(|| QueueFiles {
                prefix: q.prefix.trim_end_matches('-').to_uppercase(),
                dir,
            })
        })
        .collect()
}

/// [`present_queues`], limited to `wanted` (a prefix without the dash) when one is given. Every
/// caller that reads one queue at a time asks here, so the filter exists once.
pub fn present_for(root: &Path, wanted: Option<&str>) -> Vec<QueueFiles> {
    present_queues(root)
        .into_iter()
        .filter(|q| wanted.is_none_or(|wanted| wanted == q.prefix))
        .collect()
}

/// Directories under `root` that are mirrored to a public repository.
pub fn published_dirs(root: &Path) -> Vec<PathBuf> {
    super::registry()
        .into_iter()
        .filter(|q| q.published)
        .filter_map(|q| super::resolve_queue_dir(root, &q))
        .filter(|dir| dir.join(super::BACKLOG_REL).is_file())
        .collect()
}

/// True when `path` lies inside a queue directory declared `published = true` in
/// `backlog-queues.toml` (resolved from `root`, or from `root`'s parent when scanning a single
/// file directly).
pub fn is_in_published_queue(root: &Path, path: &Path) -> bool {
    let base = if root.is_file() {
        root.parent().unwrap_or(root)
    } else {
        root
    };
    let canon_base = std::fs::canonicalize(base).unwrap_or_else(|_| base.to_path_buf());
    let canon_path = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    published_dirs(&canon_base)
        .into_iter()
        .any(|dir| canon_path.starts_with(dir))
}

/// True when the queue of `prefix` (without the dash) traces rows and documents both ways.
pub fn is_linked(prefix: &str) -> bool {
    super::registry()
        .into_iter()
        .any(|q| q.linked && q.prefix.trim_end_matches('-').eq_ignore_ascii_case(prefix))
}

/// The table line of `id` in a queue file (the row whose first cell is the id).
/// Matches both exact and canonical zero-padded spellings (e.g. `GB-2` and `GB-002`).
pub fn row_line<'a>(text: &'a str, id: &str) -> Option<&'a str> {
    let want = super::ids::canonical(id).ok();
    let (prefix, _) = id.split_once('-')?;
    let prefix = format!("{prefix}-");
    text.lines().find(|line| {
        super::split_row(line)
            .first()
            .and_then(|cell| super::extract_id(cell, &prefix))
            .is_some_and(|found| {
                found == id
                    || want
                        .as_deref()
                        .is_some_and(|w| super::ids::canonical(&found).ok().as_deref() == Some(w))
            })
    })
}

/// The Item cell (second column) of a markdown backlog row, if present.
pub fn item_cell(line: &str) -> Option<String> {
    super::split_row(line).into_iter().nth(1)
}

/// Finds the active backlog row for `id` across every declared queue present under `root`.
/// Returns the queue that holds it and the raw table line.
pub fn find_row(root: &Path, id: &str) -> Option<(QueueFiles, String)> {
    for queue in present_queues(root) {
        let Ok(text) = std::fs::read_to_string(queue.active()) else {
            continue;
        };
        if let Some(line) = row_line(&text, id) {
            return Some((queue, line.to_string()));
        }
    }
    None
}
