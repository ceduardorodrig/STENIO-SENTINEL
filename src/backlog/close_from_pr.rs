//! `stenio backlog close-from-pr`: the merged pull request that cites a row closes it — and only
//! the rows a receipt already proves.
//!
//! `hub merge` records the merge and stops there, so a pull request merged with `Closes GB-NNN` in
//! its body left the row open until someone remembered to close it by hand: finished work read as
//! pending, and the queue grew. This command is the missing link, and it is deliberately not a
//! hook inside `src/hub/merge.rs` — that file decides whether a merge is safe, and nothing gains
//! a second reason to write there:
//!
//! 1. it reads the pull request from the forge and refuses unless it is **merged**, taking the
//!    `merge_commit_sha` from the forge rather than from the caller;
//! 2. it extracts the ids the body asks to close (`Close(s|d)`, `Fix(es|ed)`, `Resolve(s|d)`,
//!    one or a list per line), ignoring fenced code and HTML comments;
//! 3. **the text is a request, never a permission**: an id closes only when the ledger holds an
//!    authoritative replay receipt for `row:<ID>` that still matches its tree
//!    (`receipt::refuse_invalid`, the same gate `backlog close` uses), and the archive of its
//!    queue is not drifted from the engine's own last write (`outside::refuse_changed`, which
//!    names `stenio backlog adopt`);
//! 4. an id without a receipt stays open and is reported with the reason, so the command can
//!    never turn a body of text into a closed row.
//!
//! The archive row carries the closing date and the note cites the merge commit, so the history
//! says which merge closed the row and when.

use std::path::{Path, PathBuf};

use clap::Parser;
use serde_json::{Value, json};
use std::collections::BTreeMap;

use super::close::{self, CloseItem};
use super::{BACKLOG_REL, extract_id, registry, resolve_queue_dir};
use crate::hub::merge::{Forge, Gh};
use crate::hub::{HubError, HubResult, guard, receipt, resource};

/// A pull request as the forge reports it, once it is merged.
struct Merged {
    repo: String,
    pr: u64,
    sha: String,
    title: String,
    body: String,
}

fn refuse(code: &'static str, message: impl Into<String>) -> HubError {
    HubError::refused(
        code,
        message,
        "nothing was closed; fix the reason and run the command again",
    )
}

/// Reads the merged pull request; absence, failure and an unmerged head all refuse.
fn merged_pull(forge: &dyn Forge, repo: &str, pr: u64) -> HubResult<Merged> {
    if !(crate::hub::merge::plain(repo) && repo.matches('/').count() == 1 && pr > 0) {
        return Err(HubError::Usage(
            "give --repo owner/name and --pr N".to_string(),
        ));
    }
    let path = format!("repos/{repo}/pulls/{pr}");
    let found = match forge.get(&path) {
        Ok(Some(value)) => value,
        Ok(None) => {
            return Err(refuse(
                "unreadable",
                format!("{path} was not found on the forge"),
            ));
        }
        Err(e) => return Err(refuse("unreadable", e)),
    };
    if found["merged"] != json!(true) {
        return Err(refuse(
            "not_merged",
            format!("{repo}#{pr} is not merged, so it closes nothing"),
        ));
    }
    let sha = found["merge_commit_sha"]
        .as_str()
        .filter(|sha| (7..=64).contains(&sha.len()) && sha.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| {
            refuse(
                "unreadable",
                format!("{repo}#{pr} names no merge commit on the forge"),
            )
        })?;
    Ok(Merged {
        repo: repo.to_string(),
        pr,
        sha: sha.to_ascii_lowercase(),
        title: found["title"].as_str().unwrap_or_default().to_string(),
        body: found["body"].as_str().unwrap_or_default().to_string(),
    })
}

/// The body without HTML comments: a template comment is not an instruction, and GitHub does not
/// read one either. An unterminated comment hides the rest, which can only under-close.
fn without_comments(body: &str) -> String {
    let mut out = String::new();
    let mut rest = body;
    while let Some(open) = rest.find("<!--") {
        out.push_str(&rest[..open]);
        match rest[open..].find("-->") {
            Some(close) => rest = &rest[open + close + 3..],
            None => return out,
        }
    }
    out.push_str(rest);
    out
}

/// The lines a keyword is read from: a fenced block is an example, not a request.
fn prose(body: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut fence: Option<&str> = None;
    for line in without_comments(body).lines() {
        let trimmed = line.trim_start();
        if let Some(mark) = ["```", "~~~"].into_iter().find(|m| trimmed.starts_with(m)) {
            fence = match fence {
                None => Some(mark),
                Some(open) if open == mark => None,
                Some(open) => Some(open),
            };
            continue;
        }
        if fence.is_none() {
            lines.push(line.to_string());
        }
    }
    lines
}

/// The words GitHub itself reads as a closing keyword.
const KEYWORDS: [&str; 9] = [
    "close", "closes", "closed", "fix", "fixes", "fixed", "resolve", "resolves", "resolved",
];

/// A word without the punctuation around it (`**GB-1**,` → `GB-1`).
fn bare(word: &str) -> &str {
    word.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-')
}

/// A `<PREFIX>-<number>` token, before the registry says whether that prefix is a queue.
fn is_row(word: &str) -> bool {
    match word.split_once('-') {
        Some((prefix, number)) => {
            (2..=4).contains(&prefix.len())
                && prefix.bytes().all(|b| b.is_ascii_alphabetic())
                && !number.is_empty()
                && number.bytes().all(|b| b.is_ascii_digit())
        }
        None => false,
    }
}

/// The ids listed after the keyword at `words[index]`, e.g. `GB-1, HB-2 and SB-3`. The list ends
/// at the first word that is neither an id nor a connector, so `Closes GB-1 when the tests pass`
/// ends at `when`.
fn listed(words: &[&str], index: usize) -> Vec<String> {
    let mut out = Vec::new();
    for word in &words[index + 1..] {
        let word = bare(word);
        if word.is_empty() || word.eq_ignore_ascii_case("and") {
            continue;
        }
        if !is_row(word) {
            break;
        }
        out.push(word.to_string());
    }
    out
}

/// The canonical rows a body asks to close, in the order they appear. A token whose prefix no
/// queue declares is not a row and is left out; `resource::row_id` is the one normaliser, so
/// `GB-1` in the body and the queue's `GB-001` name the same row.
pub fn cited(body: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in prose(body) {
        let words: Vec<&str> = line.split_whitespace().collect();
        for (index, word) in words.iter().enumerate() {
            let word = bare(word);
            if !KEYWORDS.iter().any(|k| k.eq_ignore_ascii_case(word)) {
                continue;
            }
            for token in listed(&words, index) {
                if let Ok(id) = resource::row_id(&token)
                    && !out.contains(&id)
                {
                    out.push(id);
                }
            }
        }
    }
    out
}

/// Whether the ledger proves `id`: an authoritative replay receipt that still matches its tree.
/// A proven row answers with the proof its archive row carries: who reviewed, and what.
fn receipt_state(batch: &receipt::Batch, id: &str) -> Result<Option<String>, String> {
    match receipt::refuse_invalid_in(batch, &[id.to_string()]) {
        Ok(Some(gate)) if gate.unverified.is_empty() => Ok(gate.proofs.get(id).cloned()),
        Ok(Some(_)) => Err(format!(
            "no authoritative replay receipt in the ledger for {id}: the pull request asks for \
             the close, the receipt is what proves it (run `stenio hub receipt --row {id} --tree \
             <dir> -- <command>` on the tree that holds the work)"
        )),
        Ok(None) => Err(format!(
            "this host has no work ledger, so no receipt can prove {id}; nothing was closed"
        )),
        Err(e) => Err(e.to_string()),
    }
}

/// The queue directory whose active file holds exactly one row for `id`, or why it cannot close.
fn where_open(root: &Path, id: &str) -> Result<PathBuf, String> {
    let queue = registry()
        .into_iter()
        .find(|q| extract_id(id, &q.prefix).is_some())
        .ok_or_else(|| format!("{id}: no queue declares its prefix (backlog-queues.toml)"))?;
    let dir = resolve_queue_dir(root, &queue).ok_or_else(|| {
        format!(
            "{id}: queue {} not found under {}",
            queue.name,
            root.display()
        )
    })?;
    let path = dir.join(BACKLOG_REL);
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("{id}: cannot read {}: {e}", path.display()))?;
    let lines: Vec<String> = text.split('\n').map(str::to_string).collect();
    match close::rows_of(&lines, id, &queue.prefix).as_slice() {
        [] => {
            let near = super::ids::nearest(id, &[&text]);
            let hint = if near.is_empty() {
                String::new()
            } else {
                format!("; nearest existing ids: {}", near.join(", "))
            };
            Err(format!(
                "{id} is not in {BACKLOG_REL}: already closed, or never opened{hint}"
            ))
        }
        [_] => Ok(dir),
        many => Err(format!(
            "{id} identifies {} rows of {BACKLOG_REL}: renumber before closing",
            many.len()
        )),
    }
}

/// The ids to close, the proof each one carries, and the reason each row that stays open stays.
fn split(cited: &[String], root: &Path) -> (Vec<String>, BTreeMap<String, String>, Vec<Value>) {
    let mut close_now = Vec::new();
    let mut proofs = BTreeMap::new();
    let mut left = Vec::new();
    // One batch for the run: every cited row is judged against the same tree, read once.
    let batch = receipt::Batch::new();
    for id in cited {
        let state = receipt_state(&batch, id).and_then(|proof| where_open(root, id).map(|_| proof));
        match state {
            Ok(proof) => {
                if let Some(proof) = proof {
                    proofs.insert(id.clone(), proof);
                }
                close_now.push(id.clone());
            }
            Err(why) => left.push(json!({"id": id, "why": why})),
        }
    }
    (close_now, proofs, left)
}

/// What one run did.
struct Report {
    rows: Vec<(String, String)>,
    files: Vec<PathBuf>,
    warnings: Vec<String>,
}

/// The note the archive keeps: it names the merge, and the archive row carries the date.
fn note(repo: &str, pr: u64, sha: &str) -> String {
    format!("Resolved by the merge of {repo}#{pr}, merge commit {sha}")
}

/// Closes `ids` under `root`: plan, then write, all under the queue guard.
fn commit(
    root: &Path,
    ids: &[String],
    proofs: &BTreeMap<String, String>,
    merged: &Merged,
    date: &str,
    worker: Option<&str>,
    dry_run: bool,
) -> Result<Report, String> {
    let items: Vec<CloseItem> = ids
        .iter()
        .map(|id| CloseItem {
            id: id.clone(),
            state: "resolved".to_string(),
            note: note(&merged.repo, merged.pr, &merged.sha),
            proof: proofs.get(id).cloned(),
        })
        .collect();
    let mut prefixes: Vec<String> = ids
        .iter()
        .filter_map(|id| id.split_once('-'))
        .map(|(prefix, _)| prefix.trim().to_ascii_uppercase())
        .collect();
    prefixes.sort();
    prefixes.dedup();
    // An archive changed outside the engine is refused before anything is written: the owner
    // repairs it with `stenio backlog adopt`, and the refusal says so. A dry run reports the same
    // refusal, as `guard::guarded` promises.
    if let Err(e) = super::outside::refuse_changed(root, &prefixes) {
        return Err(guard::failure_text(&e));
    }
    let plan = guard::guarded(root, &prefixes, worker, dry_run, || {
        let mut plan = close::plan(root, &items, date)?;
        if !dry_run {
            // The merge reports what another worker changed on the way; it is not an error.
            let notes = close::apply(&plan)?;
            plan.warnings.extend(notes);
        }
        let written = guard::Written {
            rows: plan.rows.iter().map(|(id, _)| id.clone()).collect(),
            files: plan
                .changes
                .iter()
                .filter(|c| c.before != c.after)
                .map(|c| c.path.clone())
                .collect(),
        };
        Ok((plan, written))
    })
    .map_err(|e| guard::failure_text(&e))?;
    Ok(Report {
        rows: plan.rows,
        files: plan
            .changes
            .iter()
            .filter(|c| c.before != c.after)
            .map(|c| c.path.clone())
            .collect(),
        warnings: plan.warnings,
    })
}

/// Reads the merged pull request, then closes what a receipt proves.
fn run(
    root: &Path,
    repo: &str,
    pr: u64,
    date: &str,
    worker: Option<&str>,
    dry_run: bool,
) -> HubResult<Value> {
    let merged = merged_pull(&Gh, repo, pr)?;
    let asked = cited(&merged.body);
    if asked.is_empty() {
        return Ok(json!({"ok": true, "merged": true, "merge_sha": merged.sha,
            "title": merged.title, "closed": [], "left_open": [],
            "note": format!("{repo}#{pr} cites no backlog row: nothing to close")}));
    }
    let (close_now, proofs, left_open) = split(&asked, root);
    if close_now.is_empty() {
        return Ok(json!({"ok": false, "merged": true, "merge_sha": merged.sha,
            "title": merged.title, "closed": [], "left_open": left_open,
            "note": "no cited row was closed: nothing here is proven"}));
    }
    let report = commit(root, &close_now, &proofs, &merged, date, worker, dry_run)
        .map_err(|why| refuse("close_failed", why))?;
    let said = format!(
        "{} {} row(s)",
        if dry_run { "would close" } else { "closed" },
        report.rows.len()
    );
    Ok(
        json!({"ok": left_open.is_empty(), "merged": true, "merge_sha": merged.sha,
        "title": merged.title, "closed": report.rows.iter().map(|(id, _)| id.clone())
            .collect::<Vec<_>>(), "left_open": left_open,
        "queue_rows": report.rows.iter().map(|(id, row)| json!({"id": id, "archive_row": row}))
            .collect::<Vec<_>>(),
        "files": report.files.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
        "warnings": report.warnings, "note": said}),
    )
}

#[derive(Parser, Debug)]
#[command(
    name = "stenio backlog close-from-pr",
    about = "Close the backlog rows a merged pull request cites — only the ones a receipt proves",
    after_help = "The text of the pull request is a request, never a permission: an id closes \
                  only with an authoritative replay receipt for that row (`stenio hub receipt`) \
                  and an archive that is not drifted from the engine's last write (`stenio \
                  backlog verify`; the owner repairs a drift with `stenio backlog adopt`)."
)]
struct Args {
    /// The repository of the merged pull request, owner/name
    #[arg(long)]
    repo: String,
    /// The merged pull request number
    #[arg(long)]
    pr: u64,
    /// Closing date YYYY-MM-DD (default: today)
    #[arg(long)]
    date: Option<String>,
    /// Vault or repository root (default: the vault found from the cwd)
    #[arg(long)]
    path: Option<PathBuf>,
    /// Ledger worker id (or $STENIO_HUB_WORKER)
    #[arg(long)]
    worker: Option<String>,
    /// Report what would close, write nothing
    #[arg(long)]
    dry_run: bool,
}

/// Entry point. Exit codes: 0 every cited row closed (or none cited), 1 a cited row stayed open,
/// 2 usage, 3 ledger unavailable.
pub fn run_cli(argv: &[String]) -> i32 {
    let a = match Args::try_parse_from(argv) {
        Ok(a) => a,
        Err(e) => return crate::util::usage_exit(&e),
    };
    let root = crate::opportunity::vault_root(a.path.as_deref());
    let date = a
        .date
        .clone()
        .unwrap_or_else(|| chrono::Local::now().format("%Y-%m-%d").to_string());
    match run(&root, &a.repo, a.pr, &date, a.worker.as_deref(), a.dry_run) {
        Ok(answer) => {
            let closed = answer["closed"].as_array().cloned().unwrap_or_default();
            if closed.is_empty()
                && let Some(said) = answer["note"].as_str()
            {
                println!("{said}");
            }
            for id in &closed {
                println!(
                    "{} {}",
                    if a.dry_run { "would close" } else { "closed" },
                    id.as_str().unwrap_or_default()
                );
            }
            for file in answer["files"].as_array().into_iter().flatten() {
                println!(
                    "{} {}",
                    if a.dry_run { "would write" } else { "wrote" },
                    file.as_str().unwrap_or_default()
                );
            }
            for left in answer["left_open"].as_array().into_iter().flatten() {
                println!(
                    "left open {}: {}",
                    left["id"].as_str().unwrap_or_default(),
                    left["why"].as_str().unwrap_or_default()
                );
            }
            for warning in answer["warnings"].as_array().into_iter().flatten() {
                println!("warning: {}", warning.as_str().unwrap_or_default());
            }
            i32::from(answer["ok"] == json!(false))
        }
        Err(e) => {
            eprintln!("{e}");
            e.exit_code()
        }
    }
}

/// The pure half, for `stenio --self-test`.
pub fn self_test_cases() -> Vec<(String, bool)> {
    let plain = "This closes GB-1.\nFixes: HB-2\nResolves SB-3 and MB-4.\n";
    let noisy = "We should fix the bug in GB-9 someday.\n\n```\nCloses GB-9\n```\n\n\
                 <!-- Closes GB-8 -->\nA note about GB-7 and GB-6.\n";
    let list = "Closes GB-1, GB-2 and GB-3\n";
    vec![
        (
            "close-from-pr reads the closing keywords".to_string(),
            cited(plain) == vec!["GB-001", "HB-002", "SB-003", "MB-004"],
        ),
        (
            "close-from-pr ignores prose, code and comments".to_string(),
            cited(noisy).is_empty(),
        ),
        (
            "close-from-pr reads one list and keeps the order".to_string(),
            cited(list) == vec!["GB-001", "GB-002", "GB-003"]
                && cited("Closes GB-2\nCloses GB-1\n").len() == 2,
        ),
        (
            "close-from-pr cites the merge in the note".to_string(),
            note("o/r", 7, "abc123").contains("o/r#7")
                && note("o/r", 7, "abc123").contains("abc123"),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_keyword_list_is_read_in_order() {
        assert_eq!(
            cited("Closes GB-1\nfixes HB-2 and SB-3\n"),
            vec!["GB-001", "HB-002", "SB-003"]
        );
        // A sentence that merely mentions a row closes nothing.
        assert!(cited("we should close the gap around GB-1 later").is_empty());
        // The list ends at the first word that is neither a separator nor an id.
        assert_eq!(cited("Closes GB-1 when the tests pass"), vec!["GB-001"]);
    }

    #[test]
    fn duplicates_collapse_to_one_row() {
        assert_eq!(cited("Closes GB-1, GB-1"), vec!["GB-001"]);
        assert_eq!(cited("Closes GB-1\nFixes GB-1"), vec!["GB-001"]);
    }

    #[test]
    fn an_undeclared_prefix_is_not_a_row() {
        assert!(cited("Closes ZZ-4").is_empty());
    }

    #[test]
    fn an_unterminated_comment_hides_the_rest() {
        assert!(cited("<!-- Closes GB-1").is_empty());
        assert_eq!(cited("Closes GB-1\n<!-- note"), vec!["GB-001"]);
    }

    #[test]
    fn a_note_names_the_merge() {
        assert_eq!(
            note("o/r", 7, "abc123"),
            "Resolved by the merge of o/r#7, merge commit abc123"
        );
    }
}
