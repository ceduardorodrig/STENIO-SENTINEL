//! Replay receipts (GB-354): a proof bound to the tree it ran on. The engine runs the command,
//! records commit, tree fingerprint, exit and output hash, and a later check refuses the receipt
//! when the tree moved. A command that changes the tree proves nothing about it. A tree that is
//! not a Git checkout (GB-519, the Obsidian vault) is fingerprinted by the content hash of its
//! delivered files, so a changed file turns the receipt stale just as a moved HEAD does.

use rusqlite::{Connection, OptionalExtension};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::Command;

use super::remote::{self, Remote};
use super::store::{NewEvent, Store, append};
use super::{HubError, HubResult, config, ledger, resource};

pub const KIND: &str = "receipt";
/// A Git checkout: HEAD plus every difference from it.
pub const VCS_GIT: &str = "git";
/// A plain directory: the content hash of its delivered files.
pub const VCS_CONTENT: &str = "content";
/// Files above this total are not hashed: the receipt is refused instead.
const UNTRACKED_LIMIT: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    /// `git` for a checkout, `content` for a plain directory such as the Obsidian vault.
    pub vcs: String,
    pub commit: String,
    pub tree: String,
}

fn git(dir: &Path, args: &[&str]) -> HubResult<Vec<u8>> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .map_err(|e| HubError::Usage(format!("cannot run git: {e}")))?;
    if !out.status.success() {
        return Err(HubError::Usage(format!(
            "git {} failed in {}",
            args.join(" "),
            dir.display()
        )));
    }
    Ok(out.stdout)
}

/// The fingerprint of a tree: a Git checkout by HEAD and its differences, a plain directory
/// (the Obsidian vault) by the content hash of its delivered files.
pub fn snapshot(dir: &Path) -> HubResult<Snapshot> {
    if is_git_tree(dir)? {
        git_snapshot(dir)
    } else {
        content_snapshot(dir)
    }
}

fn is_git_tree(dir: &Path) -> HubResult<bool> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["rev-parse", "--is-inside-work-tree"])
        .output()
        .map_err(|e| HubError::Usage(format!("cannot run git: {e}")))?;
    Ok(out.status.success() && String::from_utf8_lossy(&out.stdout).trim() == "true")
}

/// HEAD plus a hash of every difference from it: status, staged and unstaged changes and the
/// content of untracked files. Ignored files (build output) are left out.
fn git_snapshot(dir: &Path) -> HubResult<Snapshot> {
    refuse_hidden(dir)?;
    let commit = String::from_utf8_lossy(&git(dir, &["rev-parse", "HEAD"])?)
        .trim()
        .to_string();
    let mut hash = Sha256::new();
    for args in [
        &["status", "--porcelain=v1", "-z", "--untracked-files=all"][..],
        &["diff", "HEAD", "--binary", "--no-ext-diff", "--no-color"][..],
    ] {
        let part = git(dir, args)?;
        hash.update(part.len().to_le_bytes());
        hash.update(part);
    }
    let top = String::from_utf8_lossy(&git(dir, &["rev-parse", "--show-toplevel"])?)
        .trim_end()
        .to_string();
    let top = Path::new(&top);
    let listed = git(top, &["ls-files", "-o", "--exclude-standard", "-z"])?;
    let mut total = 0u64;
    for name in listed.split(|b| *b == 0).filter(|n| !n.is_empty()) {
        let path = top.join(String::from_utf8_lossy(name).as_ref());
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|e| HubError::Usage(format!("cannot read {}: {e}", path.display())))?;
        if !meta.is_file() {
            continue;
        }
        total += meta.len();
        if total > UNTRACKED_LIMIT {
            return Err(HubError::refused(
                "tree_too_large",
                "untracked files exceed 64 MiB, so the tree cannot be fingerprinted",
                "commit them or add them to .gitignore",
            ));
        }
        let body = std::fs::read(&path)
            .map_err(|e| HubError::Usage(format!("cannot read {}: {e}", path.display())))?;
        hash.update(name);
        hash.update(Sha256::digest(&body));
    }
    Ok(Snapshot {
        vcs: VCS_GIT.to_string(),
        commit,
        tree: hex(&hash.finalize()),
    })
}

/// A tree without Git: every delivered file by its relative path and content hash, in a stable
/// order. Hidden entries (`.git`, `.obsidian` and other editor state) are not delivered content
/// and are left out; symlinks are hashed by their target, never followed outside the tree.
fn content_snapshot(dir: &Path) -> HubResult<Snapshot> {
    let mut files = collect_files(dir)?;
    files.sort();
    let mut hash = Sha256::new();
    let mut total = 0u64;
    for path in files {
        let name = path
            .strip_prefix(dir)
            .unwrap_or(&path)
            .as_os_str()
            .as_encoded_bytes();
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|e| HubError::Usage(format!("cannot read {}: {e}", path.display())))?;
        hash.update(name.len().to_le_bytes());
        hash.update(name);
        if meta.file_type().is_symlink() {
            let target = std::fs::read_link(&path)
                .map_err(|e| HubError::Usage(format!("cannot read {}: {e}", path.display())))?;
            let target = target.as_os_str().as_encoded_bytes();
            hash.update(b"link");
            hash.update(target.len().to_le_bytes());
            hash.update(target);
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        total += meta.len();
        if total > UNTRACKED_LIMIT {
            return Err(HubError::refused(
                "tree_too_large",
                "the delivered files exceed 64 MiB, so the tree cannot be fingerprinted",
                "fingerprint a smaller directory",
            ));
        }
        let body = std::fs::read(&path)
            .map_err(|e| HubError::Usage(format!("cannot read {}: {e}", path.display())))?;
        hash.update(b"file");
        hash.update(Sha256::digest(&body));
    }
    Ok(Snapshot {
        vcs: VCS_CONTENT.to_string(),
        commit: String::new(),
        tree: hex(&hash.finalize()),
    })
}

/// Every regular file and symlink below `dir`, in a tree without hidden (editor or VCS) state.
fn collect_files(dir: &Path) -> HubResult<Vec<PathBuf>> {
    let mut files = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(current) = pending.pop() {
        let entries = std::fs::read_dir(&current)
            .map_err(|e| HubError::Usage(format!("cannot read {}: {e}", current.display())))?;
        for entry in entries {
            let entry = entry
                .map_err(|e| HubError::Usage(format!("cannot read {}: {e}", current.display())))?;
            if entry.file_name().as_encoded_bytes().starts_with(b".") {
                continue;
            }
            let path = entry.path();
            let kind = entry
                .file_type()
                .map_err(|e| HubError::Usage(format!("cannot read {}: {e}", path.display())))?;
            if kind.is_dir() {
                pending.push(path);
            } else {
                files.push(path);
            }
        }
    }
    Ok(files)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn row_name(row: &str) -> HubResult<String> {
    let id = resource::row_id(row.trim().trim_start_matches("row:"))?;
    Ok(format!("row:{id}"))
}

/// The worker must hold the row: a receipt is part of working on it.
fn require_holder(conn: &Connection, worker: &str, name: &str) -> HubResult<()> {
    ledger::worker(conn, worker)?;
    let held = ledger::claims(conn, "WHERE released IS NULL AND resource = ?1", [name])?;
    if held.iter().any(|c| c.holder == worker) {
        return Ok(());
    }
    Err(not_holder(worker, name))
}

fn not_holder(worker: &str, name: &str) -> HubError {
    HubError::refused(
        "not_holder",
        format!("{worker} does not hold {name}"),
        "claim the row first",
    )
}

/// Where receipts are recorded. The command and its tree always stay on this machine.
pub enum Ledger<'a> {
    Local(&'a mut Store),
    Served(&'a Remote),
}

impl Ledger<'_> {
    fn check_holder(&mut self, worker: &str, name: &str) -> HubResult<()> {
        match self {
            Ledger::Local(store) => {
                ledger::sweep_now(store)?;
                store.read(|conn| require_holder(conn, worker, name))
            }
            Ledger::Served(server) => {
                let found = server.call("claim_holder", json!({"resource": name}))?;
                if found["holder"] == json!(worker) {
                    return Ok(());
                }
                Err(not_holder(worker, name))
            }
        }
    }

    fn put(&mut self, worker: &str, name: &str, payload: &Value) -> HubResult<()> {
        match self {
            Ledger::Local(store) => record(store, worker, name, payload),
            Ledger::Served(server) => server
                .call(
                    "receipt_put",
                    json!({"worker": worker, "row": name, "payload": payload}),
                )
                .map(|_| ()),
        }
    }

    fn latest(&mut self, name: &str) -> HubResult<Option<Value>> {
        match self {
            Ledger::Local(store) => store.read(|conn| latest(conn, name)),
            Ledger::Served(server) => {
                let found = server.call("receipt_latest", json!({"row": name}))?;
                Ok(Some(found["receipt"].clone()).filter(|r| !r.is_null()))
            }
        }
    }
}

/// Stores a receipt of a row its worker holds.
pub fn record(store: &mut Store, worker: &str, row: &str, payload: &Value) -> HubResult<()> {
    let name = row_name(row)?;
    store.write(|tx| {
        require_holder(tx, worker, &name)?;
        append(
            tx,
            NewEvent {
                worker,
                run: None,
                kind: KIND,
                resource: &name,
                payload: payload.clone(),
            },
        )?;
        Ok(())
    })
}

/// The newest receipt of a row, `null` when it has none.
pub fn latest_of(store: &mut Store, row: &str) -> HubResult<Value> {
    let name = row_name(row)?;
    let receipt = store.read(|conn| latest(conn, &name))?;
    Ok(json!({"ok": true, "receipt": receipt}))
}

/// Runs `command` in `dir` and records the receipt of that run for the row. `stage` and
/// `verdict` name a Goldfish review stage; `spec` pins the receipt to one spec file (otherwise
/// the spec named by the row's `requires_spec` metadata is used when it is visible here).
pub fn run(
    book: &mut Ledger<'_>,
    worker: &str,
    row: &str,
    dir: &Path,
    command: &[String],
    stage: Option<&str>,
    verdict: Option<&str>,
    spec: Option<&Path>,
) -> HubResult<Value> {
    let name = row_name(row)?;
    book.check_holder(worker, &name)?;
    let dir = dir
        .canonicalize()
        .map_err(|e| HubError::Usage(format!("--tree {}: {e}", dir.display())))?;
    if command.is_empty() {
        return Err(HubError::Usage("give a command after `--`".to_string()));
    }
    // A command that must not be stored is refused before it runs.
    super::hygiene::check(&json!({"command": command}))?;
    let mut payload = measure(&dir, command)?;
    if let Some(stage) = stage {
        let stage = stage.trim();
        if stage.is_empty() {
            return Err(HubError::Usage("--stage must not be empty".to_string()));
        }
        payload["stage"] = json!(stage);
        let verdict = match verdict {
            Some(verdict) => verdict.trim().to_string(),
            None if payload["exit"] == json!(0) => "pass".to_string(),
            None => "fail".to_string(),
        };
        if verdict.is_empty() {
            return Err(HubError::Usage("--verdict must not be empty".to_string()));
        }
        payload["verdict"] = json!(verdict);
    } else if let Some(verdict) = verdict {
        payload["verdict"] = json!(verdict.trim());
    }
    let spec_path = match spec {
        Some(path) => Some(path.to_path_buf()),
        None => super::spec::discover(row, None)
            .ok()
            .flatten()
            .map(|found| found.spec_path),
    };
    if let Some(path) = spec_path {
        let (sha, _) = super::spec::sha256(&path)?;
        payload["spec_sha256"] = json!(sha);
        payload["spec"] = json!(path.display().to_string());
    }
    finish(book, worker, &name, payload)
}

fn finish(book: &mut Ledger<'_>, worker: &str, name: &str, payload: Value) -> HubResult<Value> {
    book.put(worker, name, &payload)?;
    let ok = payload["authoritative"] == json!(true) && payload["exit"] == json!(0);
    let mut answer = payload;
    answer["ok"] = json!(ok);
    answer["row"] = json!(name);
    Ok(answer)
}

/// A receipt whose command ran in a sandbox: the same holder rule, the measurement done by
/// `execute` where the tree's own configuration cannot reach the host.
pub fn run_with(
    worker: &str,
    row: &str,
    dir: &Path,
    command: &[String],
    execute: impl FnOnce() -> Result<Value, String>,
) -> HubResult<Value> {
    let name = row_name(row)?;
    let server = remote::declared()?;
    let mut store;
    let mut book = match &server {
        Some(server) => Ledger::Served(server),
        None => {
            store = Store::open(&config::db_path()?)?;
            Ledger::Local(&mut store)
        }
    };
    book.check_holder(worker, &name)?;
    super::hygiene::check(&json!({"command": command}))?;
    let mut payload = execute().map_err(HubError::Usage)?;
    check_shape(&payload)?;
    // The supervisor names the tree and the command; the sandbox only reports the results.
    payload["clone"] = json!(dir.display().to_string());
    payload["command"] = json!(command);
    payload["sandboxed"] = json!(true);
    finish(&mut book, worker, &name, payload)
}

/// Runs `command` in `dir` between two fingerprints of the tree.
pub fn measure(dir: &Path, command: &[String]) -> HubResult<Value> {
    let Some((program, args)) = command.split_first() else {
        return Err(HubError::Usage("give a command after `--`".to_string()));
    };
    let before = snapshot(dir)?;
    let out = Command::new(program)
        .args(args)
        .current_dir(dir)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| HubError::Usage(format!("cannot run {program}: {e}")))?;
    let after = snapshot(dir)?;
    let mut output = Sha256::new();
    output.update(out.stdout.len().to_le_bytes());
    output.update(&out.stdout);
    output.update(&out.stderr);
    let exit = out.status.code().unwrap_or(-1);
    let authoritative = before == after;
    Ok(json!({
        "clone": dir.display().to_string(), "vcs": after.vcs, "commit": after.commit,
        "tree_hash": after.tree, "hash_before": before.tree, "command": command, "exit": exit,
        "output_sha256": hex(&output.finalize()), "authoritative": authoritative,
    }))
}

fn latest(conn: &Connection, name: &str) -> HubResult<Option<Value>> {
    let found: Option<String> = conn
        .query_row(
            "SELECT payload FROM events WHERE type = ?1 AND resource = ?2 \
             ORDER BY seq DESC LIMIT 1",
            [KIND, name],
            |r| r.get(0),
        )
        .optional()?;
    found
        .map(|p| serde_json::from_str(&p).map_err(|e| HubError::Store(e.to_string())))
        .transpose()
}

/// A receipt names its command, the tree it ran on and what came out.
pub fn check_shape(receipt: &Value) -> HubResult<()> {
    let text = |key: &str| receipt[key].as_str().is_some_and(|v| !v.is_empty());
    // A receipt without `vcs` was recorded before content receipts existed: it is a Git one.
    let vcs = receipt["vcs"].as_str().unwrap_or(VCS_GIT);
    let complete = matches!(vcs, VCS_GIT | VCS_CONTENT)
        && text("clone")
        && (vcs == VCS_CONTENT || text("commit"))
        && text("tree_hash")
        && text("output_sha256")
        && receipt["command"].as_array().is_some_and(|c| !c.is_empty())
        && receipt["exit"].is_i64()
        && receipt["authoritative"].is_boolean();
    if !complete {
        return Err(HubError::refused(
            "incomplete_receipt",
            "the receipt lacks its command, tree, exit or output hash",
            "run `stenio hub receipt` again",
        ));
    }
    for key in ["stage", "verdict"] {
        if receipt.get(key).is_some() && !text(key) {
            return Err(HubError::refused(
                "incomplete_receipt",
                format!("the receipt has an empty {key}"),
                "run `stenio hub receipt` again",
            ));
        }
    }
    Ok(())
}

/// Files Git was told not to compare would hide a change from the fingerprint.
fn refuse_hidden(dir: &Path) -> HubResult<()> {
    let listed = git(dir, &["ls-files", "-v", "-z"])?;
    // `ls-files -v`: a lower case tag is assume-unchanged, `S` is skip-worktree.
    let hidden = listed.split(|b| *b == 0).any(|l| {
        l.first()
            .is_some_and(|t| t.is_ascii_lowercase() || *t == b'S')
    });
    if !hidden {
        return Ok(());
    }
    Err(HubError::refused(
        "hidden_changes",
        "the checkout holds assume-unchanged or skip-worktree files, so it cannot be fingerprinted",
        "clear the flags (git update-index --no-assume-unchanged --no-skip-worktree)",
    ))
}

/// Whether the newest receipt still proves its tree.
fn judge(receipt: &Value) -> HubResult<()> {
    check_shape(receipt)?;
    let text = |key: &str| receipt[key].as_str().unwrap_or_default().to_string();
    let again = "run `stenio hub receipt` again on the final tree";
    if receipt["authoritative"] != json!(true) {
        return Err(HubError::refused(
            "unauthoritative_receipt",
            "the command changed the tree it ran on, so the receipt proves nothing",
            again,
        ));
    }
    if receipt["exit"] != json!(0) {
        return Err(HubError::refused(
            "failed_receipt",
            format!("the command of the receipt exited {}", receipt["exit"]),
            again,
        ));
    }
    let clone = text("clone");
    let vcs = receipt["vcs"].as_str().unwrap_or(VCS_GIT);
    let now = if receipt["sandboxed"] == json!(true) {
        // Git is not run on the host in a task directory: its configuration is the agent's.
        crate::isolate::tree_of(Path::new(&clone)).map_err(HubError::Usage)?
    } else {
        snapshot(Path::new(&clone))?
    };
    if now.vcs != vcs {
        return Err(HubError::refused(
            "stale_receipt",
            format!(
                "the tree changed kind ({} -> {}) since the receipt",
                vcs, now.vcs
            ),
            again,
        ));
    }
    if now.commit != text("commit") || now.tree != text("tree_hash") {
        if vcs == VCS_CONTENT {
            return Err(HubError::refused(
                "stale_receipt",
                "the delivered files changed since the receipt",
                again,
            ));
        }
        let what = if now.commit == text("commit") {
            "the working tree changed"
        } else {
            "HEAD moved"
        };
        return Err(HubError::refused(
            "stale_receipt",
            format!("{what} since the receipt (commit {})", text("commit")),
            again,
        ));
    }
    Ok(())
}

/// `stenio hub closable --row R`: the newest receipt of the row, still valid.
pub fn closable(book: &mut Ledger<'_>, row: &str) -> HubResult<Value> {
    let name = row_name(row)?;
    let Some(receipt) = book.latest(&name)? else {
        return Err(HubError::refused(
            "no_receipt",
            format!("{name} has no replay receipt"),
            "stenio hub receipt --row <ID> --tree <dir> -- <command>",
        ));
    };
    judge(&receipt)?;
    Ok(
        json!({"ok": true, "row": name, "vcs": receipt["vcs"], "commit": receipt["commit"],
        "tree_hash": receipt["tree_hash"], "command": receipt["command"]}),
    )
}

/// For `backlog close`: a row that has a receipt in the ledger closes only while it is valid.
/// Returns the ids that have no receipt, or `None` on a machine without a ledger.
pub fn refuse_invalid(ids: &[String]) -> HubResult<Option<Vec<String>>> {
    let server = remote::declared()?;
    let mut store = None;
    let mut book = match &server {
        Some(server) => Ledger::Served(server),
        None => {
            let path = config::db_path()?;
            if !path.exists() {
                return Ok(None);
            }
            Ledger::Local(store.insert(Store::open(&path)?))
        }
    };
    let mut unverified = Vec::new();
    for id in ids {
        let name = row_name(id)?;
        match book.latest(&name)? {
            Some(receipt) => judge(&receipt).map_err(|e| e.with("row", name.clone()))?,
            None => unverified.push(id.clone()),
        }
    }
    Ok(Some(unverified))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(label: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let dir = std::env::temp_dir().join(format!(
            "stenio-receipt-{}-{label}-{nanos}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch directory");
        dir
    }

    #[test]
    fn a_non_git_tree_is_fingerprinted_by_its_delivered_files() {
        let dir = scratch("content");
        std::fs::create_dir_all(dir.join("notes")).expect("notes");
        std::fs::create_dir_all(dir.join(".obsidian")).expect(".obsidian");
        std::fs::write(dir.join("notes/note.md"), "one\n").expect("note");
        std::fs::write(dir.join(".obsidian/workspace.json"), "panel one").expect("workspace");
        let first = snapshot(&dir).expect("content snapshot");
        assert_eq!(first.vcs, VCS_CONTENT);
        assert!(first.commit.is_empty());

        // Editor state is not delivered content: opening the vault keeps the receipt valid.
        std::fs::write(dir.join(".obsidian/workspace.json"), "panel two").expect("workspace");
        assert_eq!(snapshot(&dir).expect("again").tree, first.tree);

        // A delivered file that changes makes the fingerprint differ, so the receipt goes stale.
        std::fs::write(dir.join("notes/note.md"), "two\n").expect("note");
        assert_ne!(snapshot(&dir).expect("changed").tree, first.tree);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_content_receipt_is_complete_without_a_commit() {
        let content = json!({
            "clone": "/vault", "vcs": VCS_CONTENT, "commit": "", "tree_hash": "aa",
            "output_sha256": "bb", "command": ["true"], "exit": 0, "authoritative": true,
        });
        assert!(check_shape(&content).is_ok());

        // A receipt recorded before content receipts existed stays a Git one.
        let older = json!({
            "clone": "/clone", "commit": "abc", "tree_hash": "aa",
            "output_sha256": "bb", "command": ["true"], "exit": 0, "authoritative": true,
        });
        assert!(check_shape(&older).is_ok());
        let mut thin = content;
        thin["output_sha256"] = json!("");
        assert!(check_shape(&thin).is_err());
    }
}
