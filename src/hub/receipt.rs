//! Replay receipts (GB-354): a proof bound to the tree it ran on. The engine runs the command,
//! records commit, tree fingerprint, exit and output hash, and a later check refuses the receipt
//! when the tree moved. A command that changes the tree proves nothing about it. A tree that is
//! not a Git checkout (GB-519, the Obsidian vault) is fingerprinted by the content hash of its
//! delivered files, so a changed file turns the receipt stale just as a moved HEAD does.
//!
//! The engine's own bookkeeping is not delivered work: the queue files (`backlog.md`,
//! `backlog-archive.md`) and the `pending:` index line of every document are written by
//! `backlog close` and `opportunity add`, so hashing them made the act of closing a row stale the
//! proof of every earlier close in that tree. They are left out here and their bytes are bound
//! instead by the `backlog_write` events in the ledger, which `stenio backlog verify` and the next
//! close compare (`DOC-BACKLOG-OUTSIDE-ENGINE`). A hand edit of the queue is caught there; a
//! change to a document body is still caught by this fingerprint.
//!
//! `--stage pr-diff` (GB-522) records a blind diff review instead: the reviewer reads only the
//! pull request diff on its input, and the receipt binds the repository, pull request, exact head
//! and diff hash. `hub merge` judges that receipt, so a passing review of the verified head is the
//! gate an ordinary pull request crosses without a human step.

use rusqlite::{Connection, OptionalExtension};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::merge::Forge;
use super::remote::{self, Remote};
use super::store::{NewEvent, Store, append};
use super::{HubError, HubResult, config, ledger, resource};

pub const KIND: &str = "receipt";
/// The blind review stage; the replay proof of a tree is the `tree` stage.
pub const PR_DIFF: &str = "pr-diff";
/// A Git checkout: HEAD plus every difference from it.
pub const VCS_GIT: &str = "git";
/// A plain directory: the content hash of its delivered files.
pub const VCS_CONTENT: &str = "content";
/// Files above this total are not hashed: the receipt is refused instead. Build output and VCS
/// state never count: they are left out of the fingerprint and reported.
const UNTRACKED_LIMIT: u64 = 64 * 1024 * 1024;
/// Directories whose content is produced, not delivered: a build tree, a dependency cache or
/// VCS state is not the work the receipt proves. They are skipped at any depth and the volume
/// left out is reported with the receipt, so a vault with a 32 GiB `target/` still closes.
const ARTIFACT_DIRS: [&str; 7] = [
    "target",
    "node_modules",
    ".git",
    "dist",
    ".venv",
    ".cache",
    "__pycache__",
];
/// The engine's own bookkeeping files, by name at any depth: the active queue and its archive.
/// `backlog close` and `opportunity add` rewrite them as the act of bookkeeping, so hashing them
/// would stale every receipt in the tree on the next close. Their bytes are pinned by the
/// `backlog_write` events instead (`DOC-BACKLOG-OUTSIDE-ENGINE`).
const QUEUE_FILES: [&str; 2] = ["backlog.md", "backlog-archive.md"];
/// The frontmatter key the engine maintains in every linked document: closing a row removes its
/// id from the list, and adding one inserts it. It is an index, not delivered content.
const PENDING_KEY: &[u8] = b"pending:";

/// What a fingerprint left out, so the reader sees the tree it did not prove.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Excluded {
    /// The artifact directory names that were skipped, sorted and deduplicated.
    pub dirs: Vec<String>,
    pub files: u64,
    pub bytes: u64,
    /// Queue files left out of the fingerprint (the ledger verifies their bytes).
    pub queue: u64,
    /// Documents whose engine-maintained `pending:` line was left out of its digest.
    pub pending: u64,
}

impl Excluded {
    fn record(&mut self, name: &'static str, files: u64, bytes: u64) {
        if !self.dirs.iter().any(|known| known == name) {
            self.dirs.push(name.to_string());
            self.dirs.sort();
        }
        self.files += files;
        self.bytes += bytes;
    }

    /// Whether no build output was left out. Queue and `pending:` bookkeeping live in their own
    /// counters: their absence is not a volume a reader has to be warned about.
    pub fn is_empty(&self) -> bool {
        self.files == 0 && self.bytes == 0
    }

    pub fn to_json(&self) -> Value {
        json!({"dirs": self.dirs, "files": self.files, "bytes": self.bytes,
            "queue": self.queue, "pending": self.pending})
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    /// `git` for a checkout, `content` for a plain directory such as the Obsidian vault.
    pub vcs: String,
    pub commit: String,
    pub tree: String,
    /// Build output and VCS state the fingerprint did not read.
    pub excluded: Excluded,
}

/// The name of an artifact directory, in a file path or a single directory name.
fn artifact(name: &[u8]) -> Option<&'static str> {
    name.split(|b| *b == b'/').find_map(|part| {
        ARTIFACT_DIRS
            .iter()
            .copied()
            .find(|known| known.as_bytes() == part)
    })
}

/// Whether a path names one of the engine's queue files, by its last component.
fn queue_file(name: &[u8]) -> bool {
    let last = name.rsplit(|b| *b == b'/').next().unwrap_or(name);
    QUEUE_FILES.iter().any(|known| known.as_bytes() == last)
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

/// HEAD plus the bytes of every file Git delivers: the paths in the index and the untracked files
/// Git does not ignore. The fingerprint is never taken from `git status` or `git diff`: those
/// answer from the index's stat cache, so a file whose mtime moved is only a hint to Git and a
/// tree rewritten by a sync tool (Syncthing preserves bytes and rewrites mtime) must not lose a
/// proof whose bytes are identical. A tracked path that vanished from the worktree is hashed as a
/// deletion. Ignored files (build output) are left out, and so is any file inside an artifact
/// directory: it is counted in `excluded`, never hashed.
fn git_snapshot(dir: &Path) -> HubResult<Snapshot> {
    refuse_hidden(dir)?;
    let commit = String::from_utf8_lossy(&git(dir, &["rev-parse", "HEAD"])?)
        .trim()
        .to_string();
    let top = String::from_utf8_lossy(&git(dir, &["rev-parse", "--show-toplevel"])?)
        .trim_end()
        .to_string();
    let top = Path::new(&top);
    let mut listed: Vec<(Vec<u8>, bool)> = Vec::new();
    for (args, untracked) in [
        (&["ls-files", "--cached", "-z"][..], false),
        (
            &["ls-files", "--others", "--exclude-standard", "-z"][..],
            true,
        ),
    ] {
        let found = git(top, args)?;
        for name in found.split(|b| *b == 0).filter(|n| !n.is_empty()) {
            listed.push((name.to_vec(), untracked));
        }
    }
    let mut excluded = Excluded::default();
    let mut kept: Vec<Vec<u8>> = Vec::new();
    let mut total = 0u64;
    for (name, untracked) in listed {
        let path = top.join(OsStr::from_bytes(&name));
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(meta) => Some(meta),
            // A tracked path deleted from the worktree is a change, not a failure to read.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                return Err(HubError::Usage(format!(
                    "cannot read {}: {e}",
                    path.display()
                )));
            }
        };
        if let Some(known) = artifact(&name) {
            if untracked
                && let Some(meta) = meta.as_ref()
                && meta.is_file()
            {
                excluded.record(known, 1, meta.len());
            }
            continue;
        }
        if queue_file(&name) {
            // Bookkeeping, not delivered work: the ledger records its bytes on every engine write.
            excluded.queue += 1;
            continue;
        }
        if untracked
            && let Some(meta) = meta.as_ref()
            && meta.is_file()
        {
            total += meta.len();
            if total > UNTRACKED_LIMIT {
                return Err(HubError::refused(
                    "tree_too_large",
                    "untracked files exceed 64 MiB, so the tree cannot be fingerprinted",
                    "commit them or add them to .gitignore",
                )
                .with("excluded", excluded.to_json()));
            }
        }
        kept.push(name);
    }
    kept.sort();
    kept.dedup();
    let mut hash = Sha256::new();
    for name in kept {
        let path = top.join(OsStr::from_bytes(&name));
        // A submodule is a directory in the index: its working HEAD is the content it delivers.
        if std::fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_dir()) {
            hash.update(name.len().to_le_bytes());
            hash.update(&name);
            hash.update(b"gitlink");
            hash.update(git(&path, &["rev-parse", "HEAD"]).unwrap_or_default());
            continue;
        }
        hash_path(
            &mut hash,
            &name,
            &path,
            true,
            Vanished::Deleted,
            &mut excluded,
        )?;
    }
    Ok(Snapshot {
        vcs: VCS_GIT.to_string(),
        commit,
        tree: hex(&hash.finalize()),
        excluded,
    })
}

/// A tree without Git: every delivered file by its relative path and content hash, in a stable
/// order. Hidden entries (`.git`, `.obsidian` and other editor state) are not delivered content
/// and are left out; symlinks are hashed by their target, never followed outside the tree.
fn content_snapshot(dir: &Path) -> HubResult<Snapshot> {
    content_snapshot_limited(dir, UNTRACKED_LIMIT)
}

/// The same fingerprint, refusing a tree above `limit` bytes of delivered files. The tree is
/// measured before a byte is read, so a refusal names the limit, the volume seen and the three
/// largest files: the reader learns what to leave out instead of guessing. The bound is a
/// parameter so a test proves the refusal without writing 64 MiB. Artifact directories are not
/// delivered files: they are left out of both the measurement and the hash, and reported.
fn content_snapshot_limited(dir: &Path, limit: u64) -> HubResult<Snapshot> {
    let (mut files, mut excluded) = collect_files(dir)?;
    files.sort();
    let mut sizes: Vec<(u64, &Path)> = Vec::new();
    let mut total = 0u64;
    for path in &files {
        let meta = std::fs::symlink_metadata(path)
            .map_err(|e| HubError::Usage(format!("cannot read {}: {e}", path.display())))?;
        if meta.is_file() {
            total += meta.len();
            sizes.push((meta.len(), path.as_path()));
        }
    }
    if total > limit {
        sizes.sort_by_key(|(size, _)| std::cmp::Reverse(*size));
        let largest: Vec<Value> = sizes
            .iter()
            .take(3)
            .map(|(size, path)| json!({"path": relative(dir, path), "bytes": size}))
            .collect();
        let named = sizes
            .iter()
            .take(3)
            .map(|(size, path)| format!("{} ({})", relative(dir, path), size_label(*size)))
            .collect::<Vec<_>>()
            .join(", ");
        let after = if excluded.is_empty() {
            String::new()
        } else {
            format!(
                " (build output was already left out: {} files, {})",
                excluded.files,
                size_label(excluded.bytes)
            )
        };
        return Err(HubError::refused(
            "tree_too_large",
            format!(
                "the delivered files total {} over {} files, above the {} limit, so the tree \
                 cannot be fingerprinted{after}; largest: {named}",
                size_label(total),
                sizes.len(),
                size_label(limit)
            ),
            "fingerprint a smaller directory (a subdirectory of that tree), or move its largest \
             files out",
        )
        .with("limit_bytes", json!(limit))
        .with("total_bytes", json!(total))
        .with("largest", json!(largest))
        .with("excluded", excluded.to_json()));
    }
    let mut hash = Sha256::new();
    for path in files {
        let name = path
            .strip_prefix(dir)
            .unwrap_or(&path)
            .as_os_str()
            .as_encoded_bytes();
        hash_path(
            &mut hash,
            name,
            &path,
            false,
            Vanished::Error,
            &mut excluded,
        )?;
    }
    Ok(Snapshot {
        vcs: VCS_CONTENT.to_string(),
        commit: String::new(),
        tree: hex(&hash.finalize()),
        excluded,
    })
}

/// `path` as the reader names it: relative to the tree it was found in.
fn relative(dir: &Path, path: &Path) -> String {
    path.strip_prefix(dir).unwrap_or(path).display().to_string()
}

/// A byte count a person reads without converting it.
fn size_label(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    const GIB: u64 = 1024 * MIB;
    if bytes >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.1} MiB", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{:.1} KiB", bytes as f64 / KIB as f64)
    } else {
        format!("{bytes} B")
    }
}

/// How a fingerprint treats a path that is no longer in the tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Vanished {
    /// A plain directory is walked and hashed at once: a path that disappeared is a race to report.
    Error,
    /// A checkout lists its index: a tracked path missing from the worktree is a deletion.
    Deleted,
}

/// Feeds one path into `hash`: its name, then its content. A symlink is hashed by its target, a
/// file by its bytes, a path the checkout still tracks but the worktree no longer has as a
/// deletion. `git` adds the executable bit, which Git tracks, and marks a submodule; a plain
/// directory keeps the exact byte stream it had before, so its receipts survive this change. In a
/// Markdown file the engine-maintained `pending:` line is left out (see [`PENDING_KEY`]).
fn hash_path(
    hash: &mut Sha256,
    name: &[u8],
    path: &Path,
    git: bool,
    vanished: Vanished,
    excluded: &mut Excluded,
) -> HubResult<()> {
    use std::os::unix::fs::PermissionsExt;
    hash.update(name.len().to_le_bytes());
    hash.update(name);
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && vanished == Vanished::Deleted => {
            hash.update(b"deleted");
            return Ok(());
        }
        Err(e) => {
            return Err(HubError::Usage(format!(
                "cannot read {}: {e}",
                path.display()
            )));
        }
    };
    if meta.file_type().is_symlink() {
        let target = std::fs::read_link(path)
            .map_err(|e| HubError::Usage(format!("cannot read {}: {e}", path.display())))?;
        let target = target.as_os_str().as_encoded_bytes();
        hash.update(b"link");
        hash.update(target.len().to_le_bytes());
        hash.update(target);
    } else if meta.is_file() {
        hash.update(b"file");
        if git {
            let exec = meta.permissions().mode() & 0o111 != 0;
            hash.update(if exec { b"x" } else { b"-" });
        }
        let (digest, normalised) = file_digest(name, path)?;
        if normalised {
            excluded.pending += 1;
        }
        hash.update(digest);
    } else if git {
        // A directory Git tracks is a gitlink; git_snapshot hashes its HEAD before reaching here.
        hash.update(b"other");
    }
    Ok(())
}

/// The SHA-256 of a file's bytes, read in fixed chunks so a large delivered file never lands in
/// memory whole. A Markdown file is fed line by line with its frontmatter `pending:` line left
/// out: the engine rewrites that index on every close, and it is not delivered content. The flag
/// says whether a line was left out, so the receipt reports the documents it did not prove whole.
fn file_digest(name: &[u8], path: &Path) -> HubResult<([u8; 32], bool)> {
    let file = std::fs::File::open(path)
        .map_err(|e| HubError::Usage(format!("cannot read {}: {e}", path.display())))?;
    let mut digest = Sha256::new();
    let mut normalised = false;
    if name.ends_with(b".md") {
        use std::io::{BufRead, BufReader};
        let mut reader = BufReader::new(file);
        let mut line = Vec::new();
        let mut front = false;
        let mut first = true;
        loop {
            line.clear();
            let read = reader
                .read_until(b'\n', &mut line)
                .map_err(|e| HubError::Usage(format!("cannot read {}: {e}", path.display())))?;
            if read == 0 {
                break;
            }
            let body = line.trim_ascii_end();
            if first {
                first = false;
                front = body == b"---".as_slice();
            } else if front && (body == b"---".as_slice() || body == b"...".as_slice()) {
                front = false;
            } else if front && body.starts_with(PENDING_KEY) {
                normalised = true;
                continue;
            }
            digest.update(&line);
        }
    } else {
        let mut reader = std::io::BufReader::new(file);
        let mut buffer = [0u8; 64 * 1024];
        loop {
            let read = reader
                .read(&mut buffer)
                .map_err(|e| HubError::Usage(format!("cannot read {}: {e}", path.display())))?;
            if read == 0 {
                break;
            }
            digest.update(&buffer[..read]);
        }
    }
    let out = digest.finalize();
    let mut sha = [0u8; 32];
    sha.copy_from_slice(&out);
    Ok((sha, normalised))
}

/// Every regular file and symlink below `dir`, in a tree without hidden (editor or VCS) state.
/// Artifact directories are skipped whole and their volume returned: a 32 GiB `target/` is not
/// delivered work and must not spend the receipt's budget.
fn collect_files(dir: &Path) -> HubResult<(Vec<PathBuf>, Excluded)> {
    let mut files = Vec::new();
    let mut excluded = Excluded::default();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(current) = pending.pop() {
        let entries = std::fs::read_dir(&current)
            .map_err(|e| HubError::Usage(format!("cannot read {}: {e}", current.display())))?;
        for entry in entries {
            let entry = entry
                .map_err(|e| HubError::Usage(format!("cannot read {}: {e}", current.display())))?;
            let name = entry.file_name();
            let path = entry.path();
            let kind = entry
                .file_type()
                .map_err(|e| HubError::Usage(format!("cannot read {}: {e}", path.display())))?;
            if kind.is_dir() {
                if let Some(known) = artifact(name.as_encoded_bytes()) {
                    let (files, bytes) = skipped_size(&path)?;
                    excluded.record(known, files, bytes);
                    continue;
                }
                if name.as_encoded_bytes().starts_with(b".") {
                    continue;
                }
                pending.push(path);
            } else if !name.as_encoded_bytes().starts_with(b".") {
                if queue_file(name.as_encoded_bytes()) {
                    excluded.queue += 1;
                    continue;
                }
                files.push(path);
            }
        }
    }
    Ok((files, excluded))
}

/// Regular files and their bytes below a directory the fingerprint leaves out.
fn skipped_size(dir: &Path) -> HubResult<(u64, u64)> {
    let (mut files, mut bytes) = (0u64, 0u64);
    let mut pending = vec![dir.to_path_buf()];
    while let Some(current) = pending.pop() {
        let entries = std::fs::read_dir(&current)
            .map_err(|e| HubError::Usage(format!("cannot read {}: {e}", current.display())))?;
        for entry in entries {
            let entry = entry
                .map_err(|e| HubError::Usage(format!("cannot read {}: {e}", current.display())))?;
            let path = entry.path();
            let kind = entry
                .file_type()
                .map_err(|e| HubError::Usage(format!("cannot read {}: {e}", path.display())))?;
            if kind.is_dir() {
                pending.push(path);
                continue;
            }
            let meta = std::fs::symlink_metadata(&path)
                .map_err(|e| HubError::Usage(format!("cannot read {}: {e}", path.display())))?;
            files += 1;
            bytes += meta.len();
        }
    }
    Ok((files, bytes))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn row_name(row: &str) -> HubResult<String> {
    let id = resource::row_id(row.trim().trim_start_matches("row:"))?;
    Ok(format!("row:{id}"))
}

/// The ledger name of the blind review of one pull request. It is not a claimable resource: the
/// worker holds `repo:<owner/name>` while it reviews, and `hub merge` reads this name back.
pub fn pr_resource(repo: &str, pr: u64) -> String {
    format!("pr:{}#{pr}", repo.to_ascii_lowercase())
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
            Ledger::Served(server) => {
                // This engine checked the receipt it is about to send: a server that refuses it
                // for its shape is running an older one (GB-536).
                let local = check_shape(payload);
                let sent = server.call(
                    "receipt_put",
                    json!({"worker": worker, "row": name, "payload": payload}),
                );
                durable_shape(sent, local).map(|_| ())
            }
        }
    }

    fn put_pr(&mut self, worker: &str, repo: &str, pr: u64, payload: &Value) -> HubResult<()> {
        match self {
            Ledger::Local(store) => record_pr(store, worker, repo, pr, payload),
            Ledger::Served(server) => server
                .call(
                    "pr_receipt_put",
                    json!({"worker": worker, "repo": repo, "pr": pr, "payload": payload}),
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

/// The answer of a served ledger to a receipt this engine judged well formed. A refusal about its
/// shape can only come from an older engine on the server, so that reason is named instead of the
/// receipt: the agent then upgrades the ledger host rather than rewriting a valid receipt (GB-536).
fn durable_shape(sent: HubResult<Value>, local: HubResult<()>) -> HubResult<Value> {
    match sent {
        Ok(answer) => Ok(answer),
        Err(e) if local.is_ok() && e.code() == "incomplete_receipt" => {
            let said = match &e {
                HubError::Refused(r) => r.message.clone(),
                _ => String::new(),
            };
            Err(HubError::refused(
                "server_outdated",
                format!("the ledger server refused a receipt this engine accepts: {said}"),
                "the ledger host runs an older engine: stenio release-engine",
            )
            .with("server_code", e.code()))
        }
        Err(e) => Err(e),
    }
}

/// Stores a receipt of a row its worker holds.
pub fn record(store: &mut Store, worker: &str, row: &str, payload: &Value) -> HubResult<()> {
    // A receipt that proves nothing is refused before the transaction opens, so a served ledger
    // and a local one refuse the same payload at the same point (GB-536).
    check_shape(payload)?;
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

/// Stores a receipt of a pull request its worker's repository claim covers.
pub fn record_pr(
    store: &mut Store,
    worker: &str,
    repo: &str,
    pr: u64,
    payload: &Value,
) -> HubResult<()> {
    check_shape(payload)?;
    let held = format!("repo:{}", repo.to_ascii_lowercase());
    let name = pr_resource(repo, pr);
    store.write(|tx| {
        require_holder(tx, worker, &held)?;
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

/// The newest blind review of a pull request, `null` when it has none.
pub fn latest_pr(store: &mut Store, repo: &str, pr: u64) -> HubResult<Value> {
    let name = pr_resource(repo, pr);
    let receipt = store.read(|conn| latest(conn, &name))?;
    Ok(json!({"ok": true, "receipt": receipt}))
}

/// The tree and the command a receipt is about, refused before anything runs: a command that must
/// not be stored never runs, and a tree that does not resolve names itself.
fn prepared(dir: &Path, command: &[String]) -> HubResult<PathBuf> {
    let dir = dir
        .canonicalize()
        .map_err(|e| HubError::Usage(format!("--tree {}: {e}", dir.display())))?;
    if command.is_empty() {
        return Err(HubError::Usage("give a command after `--`".to_string()));
    }
    super::hygiene::check(&json!({"command": command}))?;
    Ok(dir)
}

/// Adds the stage, its verdict and the spec pin to a measured payload. `spec` is the file the
/// receipt is pinned to, already resolved by the caller (one row, or the spec several rows share).
fn annotated(
    mut payload: Value,
    stage: Option<&str>,
    verdict: Option<&str>,
    spec: Option<&Path>,
) -> HubResult<Value> {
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
    if let Some(path) = spec {
        let (sha, _) = super::spec::sha256(path)?;
        payload["spec_sha256"] = json!(sha);
        payload["spec"] = json!(path.display().to_string());
    }
    Ok(payload)
}

/// The spec one row is pinned to, when the row declares `requires_spec`.
fn row_spec(row: &str) -> Option<PathBuf> {
    super::spec::discover(row, None)
        .ok()
        .flatten()
        .map(|found| found.spec_path)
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
    let dir = prepared(dir, command)?;
    let spec = spec.map(Path::to_path_buf).or_else(|| row_spec(row));
    let payload = annotated(measure(&dir, command)?, stage, verdict, spec.as_deref())?;
    finish(book, worker, &name, payload)
}

/// One measurement, many rows: the honest form of running the same proof N times.
///
/// The command runs **once** in `dir`; the fingerprint it was authoritative on and the hash of its
/// output are recorded for every listed row. A row that already carries a receipt for another
/// command is refused, because re-recording it here would silently move what that row's proof
/// means — the ledger could no longer say what was proved. Nothing is measured or recorded until
/// every row has a holder and an agreeing command.
#[allow(clippy::too_many_arguments)]
pub fn run_rows(
    book: &mut Ledger<'_>,
    worker: &str,
    rows: &[String],
    dir: &Path,
    command: &[String],
    stage: Option<&str>,
    verdict: Option<&str>,
    spec: Option<&Path>,
) -> HubResult<Value> {
    let mut names: Vec<String> = Vec::new();
    for row in rows {
        let name = row_name(row)?;
        if names.contains(&name) {
            return Err(HubError::Usage(format!("{name} is listed twice")));
        }
        names.push(name);
    }
    if names.is_empty() {
        return Err(HubError::Usage("--rows needs at least one row".to_string()));
    }
    let dir = prepared(dir, command)?;
    let wanted = json!(command);
    for name in &names {
        book.check_holder(worker, name)?;
        if let Some(previous) = book.latest(name)?
            && previous["command"] != wanted
        {
            return Err(HubError::refused(
                "proof_command_differs",
                format!(
                    "{name} was proved by `{}`, not by `{}`: this receipt would not be the same \
                     proof; nothing recorded",
                    said_command(&previous["command"]),
                    said_command(&wanted)
                ),
                "record the row on its own with its own command, or prove every row with one command",
            )
            .with("row", name.clone())
            .with("recorded_command", previous["command"].clone()));
        }
    }
    let shared = match spec {
        Some(path) => Some(path.to_path_buf()),
        None => shared_spec(rows)?,
    };
    let payload = annotated(measure(&dir, command)?, stage, verdict, shared.as_deref())?;
    let ok = passed(&payload);
    for (recorded, name) in names.iter().enumerate() {
        if let Err(e) = book.put(worker, name, &payload) {
            return Err(HubError::Store(format!(
                "{recorded} of {} receipt(s) were recorded before the failure: {e}",
                names.len()
            )));
        }
    }
    let mut answer = payload;
    answer["ok"] = json!(ok);
    answer["rows"] = json!(names);
    Ok(answer)
}

/// The one spec the listed rows are pinned to. Two rows pinned to different specs cannot share a
/// receipt: its `spec_sha256` would name one row's spec for the other.
fn shared_spec(rows: &[String]) -> HubResult<Option<PathBuf>> {
    let mut found: Vec<PathBuf> = Vec::new();
    for row in rows {
        if let Some(spec) = row_spec(row)
            && !found.contains(&spec)
        {
            found.push(spec);
        }
    }
    match found.len() {
        0 => Ok(None),
        1 => Ok(found.pop()),
        many => Err(HubError::refused(
            "spec_conflict",
            format!(
                "the listed rows are pinned to {many} different specs ({}); one receipt cannot \
                 carry them all: record each group separately",
                found
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            "stenio hub receipt --rows <ids of one spec> --tree <dir> -- <command>, once per spec",
        )),
    }
}

/// A recorded command as one line, for a refusal that has to show what differs.
fn said_command(command: &Value) -> String {
    command
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Whether the measured payload is a proof that passed.
fn passed(payload: &Value) -> bool {
    let passed = if payload["stage"] == json!(PR_DIFF) {
        payload["verdict"] == json!("pass")
    } else {
        payload["exit"] == json!(0)
    };
    payload["authoritative"] == json!(true) && passed
}

fn finish(book: &mut Ledger<'_>, worker: &str, name: &str, payload: Value) -> HubResult<Value> {
    book.put(worker, name, &payload)?;
    let ok = passed(&payload);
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

/// A blind review of one pull request diff (GB-522). The reviewer runs with the diff on its
/// input, so it sees the change and nothing about the author. The receipt binds the repository,
/// pull request, exact head and diff hash; `hub merge` judges it before merging.
pub fn run_pr_diff(
    book: &mut Ledger<'_>,
    worker: &str,
    repo: &str,
    pr: u64,
    tree: Option<&Path>,
    head: Option<&str>,
    diff: Option<&Path>,
    forced: Option<&str>,
    command: &[String],
) -> HubResult<Value> {
    if !(super::merge::plain(repo) && repo.matches('/').count() == 1 && pr > 0) {
        return Err(HubError::Usage(
            "give --repo owner/name and --pr N".to_string(),
        ));
    }
    if command.is_empty() {
        return Err(HubError::Usage("give a command after `--`".to_string()));
    }
    super::hygiene::check(&json!({"command": command}))?;
    book.check_holder(worker, &format!("repo:{}", repo.to_ascii_lowercase()))?;
    let head = match head {
        Some(head) => checked_head(head)?,
        None => forge_head(repo, pr)?,
    };
    let diff = match diff {
        Some(path) if path == Path::new("-") => {
            let mut text = String::new();
            std::io::stdin()
                .read_to_string(&mut text)
                .map_err(|e| HubError::Usage(format!("cannot read stdin: {e}")))?;
            text
        }
        Some(path) => std::fs::read_to_string(path)
            .map_err(|e| HubError::Usage(format!("cannot read {}: {e}", path.display())))?,
        None => forge_diff(repo, pr)?,
    };
    let payload = measure_review(tree, command, &diff, forced)?;
    let mut payload = payload;
    payload["stage"] = json!(PR_DIFF);
    payload["repo"] = json!(repo.to_ascii_lowercase());
    payload["pr"] = json!(pr);
    payload["head"] = json!(head);
    payload["diff_sha256"] = json!(hex(&Sha256::digest(diff.as_bytes())));
    finish_pr(book, worker, repo, pr, payload)
}

fn finish_pr(
    book: &mut Ledger<'_>,
    worker: &str,
    repo: &str,
    pr: u64,
    payload: Value,
) -> HubResult<Value> {
    book.put_pr(worker, repo, pr, &payload)?;
    let ok = payload["authoritative"] == json!(true)
        && payload["verdict"] == json!("pass")
        && payload["exit"] == json!(0);
    let mut answer = payload;
    answer["ok"] = json!(ok);
    answer["resource"] = json!(pr_resource(repo, pr));
    Ok(answer)
}

fn checked_head(head: &str) -> HubResult<String> {
    let head = head.trim();
    if (7..=64).contains(&head.len()) && head.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(head.to_ascii_lowercase());
    }
    Err(HubError::Usage(
        "--head must be a commit hash of 7 to 64 hexadecimal digits".to_string(),
    ))
}

fn forge_head(repo: &str, pr: u64) -> HubResult<String> {
    let path = format!("repos/{repo}/pulls/{pr}");
    match super::merge::Gh.get(&path) {
        Ok(Some(body)) => body["head"]["sha"]
            .as_str()
            .map(checked_head)
            .transpose()?
            .ok_or_else(|| {
                HubError::refused(
                    "unreadable",
                    format!("{path} has no head commit"),
                    "give --head with the full commit",
                )
            }),
        Ok(None) => Err(HubError::refused(
            "unreadable",
            format!("{path} was not found"),
            "give --head and --diff, or read the pull request with gh",
        )),
        Err(e) => Err(HubError::refused("unreadable", e, "give --head and --diff")),
    }
}

fn forge_diff(repo: &str, pr: u64) -> HubResult<String> {
    let path = format!("repos/{repo}/pulls/{pr}");
    super::merge::Gh
        .diff(&path)
        .map_err(|e| HubError::refused("unreadable", e, "give --diff <file> or --diff -"))
}

/// The reviewer's verdict: an explicit `--verdict`, else a JSON `verdict` on its output, else its
/// exit code. A reviewer that says fail but exits 0 still fails the review.
fn review_verdict(exit: i32, stdout: &[u8], forced: Option<&str>) -> &'static str {
    if let Some(word) = forced {
        if word.eq_ignore_ascii_case("pass") {
            return "pass";
        }
        if word.eq_ignore_ascii_case("fail") {
            return "fail";
        }
    }
    if let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(stdout) {
        if let Some(word) = map.get("verdict").and_then(Value::as_str) {
            if word.eq_ignore_ascii_case("pass") {
                return "pass";
            }
            if word.eq_ignore_ascii_case("fail") {
                return "fail";
            }
        }
    }
    if exit == 0 { "pass" } else { "fail" }
}

/// Runs the reviewer with the diff on its input and hashes what came out.
fn measure_review(
    dir: Option<&Path>,
    command: &[String],
    diff: &str,
    forced: Option<&str>,
) -> HubResult<Value> {
    let Some((program, args)) = command.split_first() else {
        return Err(HubError::Usage("give a command after `--`".to_string()));
    };
    let mut runner = Command::new(program);
    runner
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(dir) = dir {
        runner.current_dir(dir);
    }
    let mut child = runner
        .spawn()
        .map_err(|e| HubError::Usage(format!("cannot run {program}: {e}")))?;
    if let Some(mut input) = child.stdin.take() {
        input
            .write_all(diff.as_bytes())
            .map_err(|e| HubError::Usage(format!("cannot write the diff to {program}: {e}")))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| HubError::Usage(format!("cannot wait for {program}: {e}")))?;
    let mut output = Sha256::new();
    output.update(out.stdout.len().to_le_bytes());
    output.update(&out.stdout);
    output.update(&out.stderr);
    let exit = out.status.code().unwrap_or(-1);
    let verdict = review_verdict(exit, &out.stdout, forced);
    Ok(json!({
        "command": command, "exit": exit, "output_sha256": hex(&output.finalize()),
        "verdict": verdict, "authoritative": true, "reviewer": program,
    }))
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
    // Only the fingerprint decides: a command may fill or clean a build directory, and the
    // exclusion report moves with it, but the delivered tree it proved is unchanged.
    let authoritative =
        before.vcs == after.vcs && before.commit == after.commit && before.tree == after.tree;
    Ok(json!({
        "clone": dir.display().to_string(), "vcs": after.vcs, "commit": after.commit,
        "tree_hash": after.tree, "hash_before": before.tree, "command": command, "exit": exit,
        "output_sha256": hex(&output.finalize()), "authoritative": authoritative,
        "excluded": after.excluded.to_json(),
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

/// Whether a receipt of `name` was ever recorded, valid or not. A row handed back as `done`
/// without one can be claimed once more to record it; once it exists the row is final again.
pub(super) fn recorded(conn: &Connection, name: &str) -> HubResult<bool> {
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM events WHERE type = ?1 AND resource = ?2",
        [KIND, name],
        |r| r.get(0),
    )?;
    Ok(count > 0)
}

/// The fields a receipt needs and does not carry, by their JSON names. An empty list means the
/// receipt has its shape: the caller that refuses names what is missing instead of guessing.
pub fn missing_fields(receipt: &Value) -> Vec<&'static str> {
    let text = |key: &str| receipt[key].as_str().is_some_and(|v| !v.trim().is_empty());
    let hex = |key: &str| {
        receipt[key]
            .as_str()
            .is_some_and(|v| v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit()))
    };
    let command = |key: &str| receipt[key].as_array().is_some_and(|c| !c.is_empty());
    let mut absent = Vec::new();
    if receipt["stage"] == json!(PR_DIFF) {
        for (present, key) in [
            (text("repo"), "repo"),
            (receipt["pr"].as_u64().is_some_and(|n| n > 0), "pr"),
            (
                receipt["head"].as_str().is_some_and(|h| {
                    (7..=64).contains(&h.len()) && h.bytes().all(|b| b.is_ascii_hexdigit())
                }),
                "head",
            ),
            (hex("diff_sha256"), "diff_sha256"),
            (command("command"), "command"),
            (receipt["exit"].is_i64(), "exit"),
            (
                ["pass", "fail"].contains(&receipt["verdict"].as_str().unwrap_or_default()),
                "verdict",
            ),
            (receipt["authoritative"].is_boolean(), "authoritative"),
        ] {
            if !present {
                absent.push(key);
            }
        }
        return absent;
    }
    // A receipt without `vcs` was recorded before content receipts existed: it is a Git one.
    let vcs = receipt["vcs"].as_str().unwrap_or(VCS_GIT);
    for (present, key) in [
        (matches!(vcs, VCS_GIT | VCS_CONTENT), "vcs (git or content)"),
        (text("clone"), "clone"),
        (vcs == VCS_CONTENT || text("commit"), "commit"),
        (text("tree_hash"), "tree_hash"),
        (text("output_sha256"), "output_sha256"),
        (command("command"), "command"),
        (receipt["exit"].is_i64(), "exit"),
        (receipt["authoritative"].is_boolean(), "authoritative"),
    ] {
        if !present {
            absent.push(key);
        }
    }
    // Present but empty is not a value: the ledger would store a receipt that proves nothing.
    for key in ["stage", "verdict"] {
        if receipt.get(key).is_some() && !text(key) {
            absent.push(key);
        }
    }
    absent
}

/// A receipt names its command, what it ran on and what came out.
pub fn check_shape(receipt: &Value) -> HubResult<()> {
    let absent = missing_fields(receipt);
    if absent.is_empty() {
        return Ok(());
    }
    let again = if receipt["stage"] == json!(PR_DIFF) {
        "run `stenio hub receipt --stage pr-diff` again"
    } else {
        "run `stenio hub receipt` again"
    };
    Err(HubError::refused(
        "incomplete_receipt",
        format!("the receipt lacks {}", absent.join(", ")),
        again,
    )
    .with("missing", json!(absent)))
}

/// Whether a blind review proves exactly this pull request head (GB-522). A review of another
/// head proves nothing; a failed one blocks the merge until a new review is recorded.
pub fn judge_pr(receipt: &Value, repo: &str, pr: u64, head: &str) -> HubResult<()> {
    check_shape(receipt)?;
    let again = format!(
        "run `stenio hub receipt --stage pr-diff --repo {repo} --pr {pr}` again on the final head"
    );
    if receipt["stage"] != json!(PR_DIFF) {
        return Err(HubError::refused(
            "review_unreadable",
            format!("the newest receipt of {repo}#{pr} is not a blind diff review"),
            again,
        ));
    }
    let same = receipt["repo"]
        .as_str()
        .is_some_and(|r| r.eq_ignore_ascii_case(repo))
        && receipt["pr"].as_u64() == Some(pr);
    if !same {
        return Err(HubError::refused(
            "review_scope",
            format!("the review receipt names another pull request than {repo}#{pr}"),
            again,
        ));
    }
    if receipt["head"].as_str() != Some(head) {
        return Err(HubError::refused(
            "stale_receipt",
            format!(
                "the review is for head {}, not the verified head {head}",
                receipt["head"].as_str().unwrap_or("unknown")
            ),
            again,
        ));
    }
    if receipt["verdict"] != json!("pass") || receipt["exit"] != json!(0) {
        return Err(HubError::refused(
            "review_failed",
            format!(
                "the blind review of {repo}#{pr} at {head} did not pass (verdict {})",
                receipt["verdict"].as_str().unwrap_or("unknown")
            ),
            again,
        ));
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

/// What one row's newest receipt says: the receipt itself when it still proves the row, `None`
/// when there is none at all, or the refusal that leaves this row open.
pub type Verdict = HubResult<Option<Value>>;

/// The per-row verdict behind [`refuse_invalid`]: `Ok(Some(receipt))` a receipt that still proves
/// its row, `Ok(None)` no receipt at all, `Err` a receipt the ledger holds and this engine refuses.
///
/// One ledger read per row, in the order the ids were given, so a caller that closes many rows can
/// leave one row open instead of refusing the batch.
pub fn judge_rows(ids: &[String]) -> HubResult<Option<Vec<(String, Verdict)>>> {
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
    let mut verdicts = Vec::new();
    for id in ids {
        let name = row_name(id)?;
        let verdict = match book.latest(&name)? {
            Some(receipt) => judge(&receipt)
                .map(|()| Some(receipt))
                .map_err(|e| e.with("row", name.clone())),
            None => Ok(None),
        };
        verdicts.push((id.clone(), verdict));
    }
    Ok(Some(verdicts))
}

/// For `backlog close`: a row that has a receipt in the ledger closes only while it is valid.
/// Returns the ids that have no receipt, or `None` on a machine without a ledger.
pub fn refuse_invalid(ids: &[String]) -> HubResult<Option<Vec<String>>> {
    let Some(verdicts) = judge_rows(ids)? else {
        return Ok(None);
    };
    let mut unverified = Vec::new();
    for (id, verdict) in verdicts {
        match verdict {
            Ok(Some(_)) => {}
            Ok(None) => unverified.push(id),
            Err(e) => return Err(e),
        }
    }
    Ok(Some(unverified))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &str = "aaaabbbbccccddddeeeeffff0000111122223333";

    fn review(verdict: &str, head: &str) -> Value {
        json!({"stage": PR_DIFF, "repo": "o/r", "pr": 7, "head": head,
            "diff_sha256": "a".repeat(64), "command": ["goldfish", "review"],
            "exit": if verdict == "pass" { 0 } else { 1 }, "verdict": verdict,
            "output_sha256": "b".repeat(64), "authoritative": true})
    }

    #[test]
    fn a_review_verdict_comes_from_the_flag_json_or_exit() {
        assert_eq!(review_verdict(0, b"", None), "pass");
        assert_eq!(review_verdict(1, b"", None), "fail");
        assert_eq!(review_verdict(0, br#"{"verdict":"fail"}"#, None), "fail");
        assert_eq!(review_verdict(1, br#"{"verdict":"pass"}"#, None), "pass");
        assert_eq!(review_verdict(0, b"", Some("fail")), "fail");
    }

    #[test]
    fn a_pr_review_receipt_has_its_own_shape() {
        assert!(check_shape(&review("pass", HEAD)).is_ok());
        let mut thin = review("pass", HEAD);
        thin["diff_sha256"] = json!("");
        assert_eq!(code(check_shape(&thin)), "incomplete_receipt");
        // An old tree receipt is still valid under its own shape.
        assert!(
            check_shape(&json!({"clone": "/t", "commit": HEAD, "tree_hash": "c",
            "output_sha256": "d", "command": ["true"], "exit": 0,
            "authoritative": true}))
            .is_ok()
        );
    }

    #[test]
    fn a_review_proves_only_its_exact_head_and_a_pass() {
        assert!(judge_pr(&review("pass", HEAD), "o/r", 7, HEAD).is_ok());
        assert_eq!(
            code(judge_pr(&review("pass", HEAD), "o/r", 7, &"0".repeat(40))),
            "stale_receipt"
        );
        assert_eq!(
            code(judge_pr(&review("fail", HEAD), "o/r", 7, HEAD)),
            "review_failed"
        );
        assert_eq!(
            code(judge_pr(&review("pass", HEAD), "o/other", 7, HEAD)),
            "review_scope"
        );
    }

    fn code(outcome: HubResult<()>) -> String {
        match outcome {
            Ok(()) => "ok".to_string(),
            Err(e) => e.code().to_string(),
        }
    }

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
    fn the_engines_bookkeeping_does_not_move_a_content_fingerprint() {
        let dir = scratch("bookkeeping");
        std::fs::create_dir_all(dir.join("mnemocine/servers")).expect("queue");
        std::fs::write(
            dir.join("mnemocine/backlog.md"),
            "| ID | Item |\n|---|---|\n| HB-1 | one |\n",
        )
        .expect("queue");
        let archive = dir.join("mnemocine/backlog-archive.md");
        std::fs::write(&archive, "| ID | Item |\n|---|---|\n").expect("archive");
        let area = dir.join("mnemocine/servers/ybytu.md");
        std::fs::write(
            &area,
            "---\ntags: [server]\npending: [HB-1, HB-2]\n---\n# ybytu\nbody\n",
        )
        .expect("area");
        let first = snapshot(&dir).expect("first");
        assert_eq!(first.excluded.queue, 2, "{first:?}");
        assert_eq!(first.excluded.pending, 1, "{first:?}");

        // Closing a row: the archive gains a row, the queue loses one, the index loses the id.
        std::fs::write(
            dir.join("mnemocine/backlog.md"),
            "| ID | Item |\n|---|---|\n",
        )
        .expect("closed");
        std::fs::write(&archive, "| ID | Item |\n|---|---|\n| HB-1 | one |\n").expect("archive");
        std::fs::write(
            &area,
            "---\ntags: [server]\npending: [HB-2]\n---\n# ybytu\nbody\n",
        )
        .expect("pending");
        assert_eq!(snapshot(&dir).expect("closed").tree, first.tree);

        // A change to the document body is delivered work and still moves the fingerprint.
        std::fs::write(
            &area,
            "---\ntags: [server]\npending: [HB-2]\n---\n# ybytu\nanother body\n",
        )
        .expect("body");
        assert_ne!(snapshot(&dir).expect("edited").tree, first.tree);

        // A change outside the frontmatter that looks like the index is delivered content.
        std::fs::write(&area, "---\ntags: [server]\n---\nbody\npending: [HB-3]\n").expect("body");
        assert_ne!(snapshot(&dir).expect("body").tree, first.tree);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_checkout_leaves_out_the_same_bookkeeping() {
        let dir = scratch("bookkeeping-git");
        checkout(&dir);
        std::fs::write(dir.join("backlog.md"), "| ID | Item |\n|---|---|\n").expect("queue");
        std::fs::write(dir.join("backlog-archive.md"), "| ID | Item |\n|---|---|\n")
            .expect("archive");
        std::fs::write(
            dir.join("area.md"),
            "---\npending: [GB-1]\n---\n# area\nbody\n",
        )
        .expect("area");
        git_ok(&dir, &["add", "-A"]);
        git_ok(&dir, &["commit", "-qm", "queue"]);
        let first = snapshot(&dir).expect("first");
        assert_eq!(first.excluded.queue, 2, "{first:?}");

        // The queue moves as it does after a close; the fingerprint does not.
        std::fs::write(
            dir.join("backlog.md"),
            "| ID | Item |\n|---|---|\n| GB-1 | x |\n",
        )
        .expect("queue");
        std::fs::write(dir.join("area.md"), "---\npending: []\n---\n# area\nbody\n")
            .expect("pending");
        assert_eq!(snapshot(&dir).expect("closed").tree, first.tree);

        std::fs::write(
            dir.join("area.md"),
            "---\npending: []\n---\n# area\nedited\n",
        )
        .expect("body");
        assert_ne!(snapshot(&dir).expect("edited").tree, first.tree);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Moves a path's mtime, the way Syncthing does when it rewrites a file it received.
    fn touch(path: &Path) {
        let out = Command::new("touch")
            .args(["-d", "2001-02-03 04:05:06"])
            .arg(path)
            .output()
            .expect("touch");
        assert!(out.status.success(), "touch failed");
    }

    fn git_ok(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .current_dir(dir)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn checkout(dir: &Path) {
        git_ok(dir, &["init", "-q"]);
        std::fs::write(dir.join("a.txt"), "one\n").expect("a");
        git_ok(dir, &["add", "-A"]);
        git_ok(dir, &["commit", "-qm", "init"]);
    }

    #[test]
    fn a_touched_tree_keeps_its_fingerprint_and_an_edit_still_moves_it() {
        let dir = scratch("mtime-content");
        std::fs::create_dir_all(dir.join("notes")).expect("notes");
        std::fs::write(dir.join("notes/note.md"), "one\n").expect("note");
        let first = snapshot(&dir).expect("first");

        // Syncthing preserves bytes and rewrites mtime: the proof must survive it.
        touch(&dir.join("notes/note.md"));
        touch(&dir.join("notes"));
        assert_eq!(snapshot(&dir).expect("touched").tree, first.tree);

        // One byte is a content change, whatever the timestamps say.
        std::fs::write(dir.join("notes/note.md"), "two\n").expect("note");
        assert_ne!(snapshot(&dir).expect("edited").tree, first.tree);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_checkout_is_fingerprinted_by_bytes_not_by_gits_stat_cache() {
        let dir = scratch("mtime-git");
        checkout(&dir);
        let first = snapshot(&dir).expect("first");
        assert_eq!(first.vcs, VCS_GIT);

        // A mtime-only change: git status says clean and so must the fingerprint, but for the
        // content reason, not because an index entry matched.
        touch(&dir.join("a.txt"));
        assert_eq!(snapshot(&dir).expect("touched").tree, first.tree);

        // A same-size edit is detected from the bytes even when Git's stat cache is told to
        // trust what it has. This is the class the fingerprint no longer delegates to Git.
        git_ok(&dir, &["config", "core.ignoreStat", "true"]);
        std::fs::write(dir.join("a.txt"), "two\n").expect("edit");
        assert_ne!(snapshot(&dir).expect("edited").tree, first.tree);
        git_ok(&dir, &["config", "core.ignoreStat", "false"]);

        // A new file is delivered content; a deleted tracked file is a deletion marker.
        let before_new = snapshot(&dir).expect("before new");
        std::fs::write(dir.join("new.txt"), "n\n").expect("new");
        let with_new = snapshot(&dir).expect("new");
        assert_ne!(with_new.tree, before_new.tree);
        std::fs::remove_file(dir.join("a.txt")).expect("remove");
        assert_ne!(snapshot(&dir).expect("deleted").tree, with_new.tree);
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

    #[test]
    fn a_refused_receipt_names_the_fields_it_lacks() {
        let thin = json!({"clone": "/t", "commit": HEAD, "command": ["true"], "exit": 0,
            "authoritative": true});
        assert_eq!(missing_fields(&thin), ["tree_hash", "output_sha256"]);
        let refused = check_shape(&thin).err();
        assert_eq!(
            refused.as_ref().map(HubError::code),
            Some("incomplete_receipt")
        );
        let said = refused.as_ref().map(|e| e.to_string()).unwrap_or_default();
        assert!(said.contains("lacks tree_hash, output_sha256"), "{said}");

        // A content receipt needs no commit, and a `vcs` this engine cannot read is named.
        let content = json!({"clone": "/v", "vcs": VCS_CONTENT, "commit": "", "tree_hash": "aa",
            "output_sha256": "bb", "command": ["true"], "exit": 0, "authoritative": true});
        assert!(missing_fields(&content).is_empty());
        let mut foreign = content;
        foreign["vcs"] = json!("svn");
        // An unreadable `vcs` falls back to the Git rules, so the commit it cannot vouch for is
        // named too: the receipt does not say which kind of tree it came from.
        assert_eq!(missing_fields(&foreign), ["vcs (git or content)", "commit"]);

        // A blind review names its own fields.
        let mut review = review("pass", HEAD);
        review["head"] = json!("zz");
        assert_eq!(missing_fields(&review), ["head"]);
    }

    #[test]
    fn a_tree_above_the_limit_names_the_limit_and_the_largest_files() {
        let dir = scratch("large");
        std::fs::write(dir.join("notes.md"), "a").expect("small");
        std::fs::write(dir.join("heavy.bin"), vec![0u8; 4096]).expect("heavy");
        std::fs::write(dir.join("medium.bin"), vec![0u8; 2048]).expect("medium");

        let refused = content_snapshot_limited(&dir, 1024).err();
        assert_eq!(refused.as_ref().map(HubError::code), Some("tree_too_large"));
        let said = refused.as_ref().map(|e| e.to_string()).unwrap_or_default();
        assert!(said.contains("above the 1.0 KiB limit"), "{said}");
        assert!(said.contains("heavy.bin"), "{said}");
        assert!(said.contains("medium.bin"), "{said}");

        // The same tree under a limit it fits still gets its fingerprint.
        let fitted = content_snapshot_limited(&dir, 64 * 1024);
        assert!(fitted.is_ok(), "a tree below the limit was refused");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A sparse file: the size is real to the walk, and no page is written for it.
    fn sparse(path: &Path, bytes: u64) {
        std::fs::File::create(path)
            .and_then(|file| file.set_len(bytes))
            .expect("sparse file");
    }

    #[test]
    fn build_output_is_left_out_of_the_fingerprint_and_reported() {
        let dir = scratch("artifact");
        std::fs::create_dir_all(dir.join("notes")).expect("notes");
        std::fs::create_dir_all(dir.join("target/debug")).expect("target");
        std::fs::create_dir_all(dir.join("node_modules/pkg")).expect("node_modules");
        std::fs::write(dir.join("notes/note.md"), "one\n").expect("note");
        sparse(&dir.join("target/debug/blob"), 100 * 1024 * 1024);
        std::fs::write(dir.join("node_modules/pkg/index.js"), "x\n").expect("dependency");

        // 100 MiB of build output no longer refuses the tree: it is reported, not hashed.
        let first = snapshot(&dir).expect("a tree with a 100 MiB target still fingerprints");
        assert_eq!(first.vcs, VCS_CONTENT);
        assert_eq!(first.excluded.dirs, ["node_modules", "target"]);
        assert_eq!(first.excluded.files, 2);
        assert_eq!(first.excluded.bytes, 100 * 1024 * 1024 + 2);

        // A build that rewrites its output does not move the fingerprint of the delivered tree.
        std::fs::write(dir.join("target/debug/blob"), "small").expect("rebuild");
        let rebuilt = snapshot(&dir).expect("after the build");
        assert_eq!(rebuilt.tree, first.tree);
        assert_eq!(rebuilt.excluded.bytes, 7);

        // The command that filled the build output is still authoritative for the tree.
        let command = [
            "sh".to_string(),
            "-c".to_string(),
            "mkdir -p target/release && echo hi > target/release/out".to_string(),
        ];
        let measured = measure(&dir, &command).expect("measure");
        assert_eq!(measured["authoritative"], json!(true), "{measured}");
        assert_eq!(measured["excluded"]["files"], json!(3), "{measured}");

        // A delivered note that changes still moves the fingerprint.
        std::fs::write(dir.join("notes/note.md"), "two\n").expect("note");
        assert_ne!(snapshot(&dir).expect("changed").tree, first.tree);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_delivered_file_above_the_limit_is_still_refused() {
        let dir = scratch("delivered-large");
        std::fs::write(dir.join("notes.md"), "one\n").expect("note");
        sparse(&dir.join("media.bin"), 65 * 1024 * 1024);

        // The bound did not move: only artifact directories are left out, not delivered files.
        let refused = snapshot(&dir).err();
        assert_eq!(refused.as_ref().map(HubError::code), Some("tree_too_large"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_receipt_is_checked_before_the_ledger_is_touched() {
        let dir = scratch("precheck");
        let mut store = Store::open(&dir.join("hub.db")).expect("ledger");
        let thin = json!({"clone": "/t", "commit": HEAD, "command": ["true"], "exit": 0,
            "authoritative": true});
        assert_eq!(
            code(record(&mut store, "w", "GB-001", &thin)),
            "incomplete_receipt"
        );
        let stored: i64 = store
            .read(|conn| Ok(conn.query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))?))
            .expect("count");
        assert_eq!(stored, 0, "a refused receipt wrote an event");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_server_that_refuses_a_sound_receipt_is_named_outdated() {
        let sound = json!({"clone": "/t", "commit": HEAD, "tree_hash": "aa",
            "output_sha256": "bb", "command": ["true"], "exit": 0, "authoritative": true});
        assert!(missing_fields(&sound).is_empty());
        let older = HubError::refused("incomplete_receipt", "the receipt lacks commit", "…");
        let refused = durable_shape(Err(older), check_shape(&sound));
        assert_eq!(
            refused.as_ref().err().map(HubError::code),
            Some("server_outdated")
        );
        let said = refused
            .as_ref()
            .err()
            .map(std::string::ToString::to_string)
            .unwrap_or_default();
        assert!(said.contains("stenio release-engine"), "{said}");

        // A thin receipt keeps the refusal it earned here, and an unrelated one is not renamed.
        let thin = json!({"clone": "/t", "command": ["true"], "exit": 0, "authoritative": true});
        let local = check_shape(&thin);
        let same = durable_shape(
            Err(HubError::refused("incomplete_receipt", "x", "y")),
            local,
        );
        assert_eq!(
            same.as_ref().err().map(HubError::code),
            Some("incomplete_receipt")
        );
        let other = durable_shape(
            Err(HubError::refused("lease_lost", "expired", "claim again")),
            check_shape(&sound),
        );
        assert_eq!(other.as_ref().err().map(HubError::code), Some("lease_lost"));
    }
}
