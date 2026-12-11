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
//!
//! A tree that moves is not a tree that changed: a merge on `main` rewrote the fingerprint of
//! every open row, and rows closed per merged pull request fell from 4.1 to 0.28 while a row sat
//! open a median of 28 days (GB-663). So a receipt is **anchored to a commit** and **scoped to
//! the paths the row touches**. `--commit <sha>` records the fingerprint of that commit instead
//! of the working tree, and the judgement is a diff: the receipt stays valid while no covered
//! path differs between that commit and the working tree, and the refusal names the paths that
//! do. `--paths <dir/glob>` limits both the fingerprint and that diff, so an unrelated vault
//! edit or a rebuilt `target/` cannot void a proof of the rows that were touched.
//!
//! The invariant survives every shortcut here: **a receipt never proves content its author did
//! not see**. Something is covered only if it was in the commit when the receipt was recorded,
//! and the recording refuses when the working tree of a covered path differs from that commit.
//! A permissive receipt is worse than a slow one, so nothing is ever exempted from the diff by
//! age, size or a guess.

use rusqlite::{Connection, OptionalExtension};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::ffi::OsStr;
use std::io::{BufRead, BufReader, Read, Write};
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

/// What a receipt's command can prove about the row's acceptance (GB-776).
///
/// A citation once protected a false close. Five disproved closes carried `git log --grep=<id>`
/// receipts, which exit 0 whether or not the acceptance holds, so `backlog reopen` refused all
/// five: the check built to stop an arbitrary reopen was holding a wrong close shut. A command
/// that only *looks up* a commit, a pull request or an id in prose can say where a claim was
/// written and never that the acceptance is true. Only a command that *exercises* the acceptance —
/// a test run, a probe of the live service, an `--explain`, a `gate` check — is a replay, and only
/// a replay may refuse a reopen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// The command exercises the acceptance: it runs and can fail on it.
    Replay,
    /// The command only reads a reference: a commit, a pull request, an id in prose.
    Citation,
}

impl Class {
    /// The word stored with the receipt and printed in a record.
    pub fn as_str(self) -> &'static str {
        match self {
            Class::Replay => "replay",
            Class::Citation => "citation",
        }
    }

    /// The class a stored word names, `None` for anything else (an older engine's receipt).
    pub fn named(word: &str) -> Option<Self> {
        match word.trim().to_ascii_lowercase().as_str() {
            "replay" => Some(Class::Replay),
            "citation" => Some(Class::Citation),
            _ => None,
        }
    }

    /// Whether this receipt may refuse a reopen: only a replay proves the acceptance holds.
    pub fn blocks(self) -> bool {
        matches!(self, Class::Replay)
    }
}

/// Programs whose run is a lookup of something already written: history, a forge page, a file's
/// text. `git log --grep`, `git show` and `gh pr view` all exit 0 for the wrong commit as readily
/// as for the right one.
const LOOKUPS: [&str; 18] = [
    "git", "gh", "rg", "grep", "ag", "ack", "fd", "bat", "cat", "head", "tail", "sed", "awk", "jq",
    "yq", "ls", "eza", "glow",
];
/// Programs that carry a test suite as an argument: `cargo test`, `npm test`, `go test ./...`.
const RUNNERS: [&str; 9] = [
    "cargo", "npm", "pnpm", "yarn", "bun", "go", "dotnet", "mvn", "mix",
];
/// Interpreters that carry the runner as an argument: `python -m pytest`, `node --test`.
const INTERPRETERS: [&str; 8] = [
    "python", "python3", "uv", "poetry", "pipenv", "ruby", "node", "bundle",
];
/// Programs that are a test suite on their own.
const TESTERS: [&str; 12] = [
    "pytest",
    "py.test",
    "tox",
    "nox",
    "jest",
    "vitest",
    "mocha",
    "rspec",
    "phpunit",
    "bats",
    "ctest",
    "playwright",
];
/// A probe of the live acceptance: what it prints is the acceptance, not a note about it.
const PROBES: [&str; 6] = ["curl", "xh", "http", "nc", "dig", "ping"];
/// The `stenio` verbs and flags that run the engine's own checks against what is on disk.
const EXERCISES: [&str; 13] = [
    "gate",
    "--gate",
    "scan",
    "--scan",
    "diff",
    "--diff",
    "--explain",
    "--self-test",
    "verify",
    "verify-host",
    "verify-release",
    "health",
    "--health",
];
/// Programs that only add context to the command they wrap.
const WRAPPERS: [&str; 6] = ["sudo", "env", "time", "nohup", "nice", "command"];

/// True for `NAME=value` in front of a command, which adds nothing to what the command proves.
fn is_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
    })
}

/// True when the arguments name a test suite: `test`, `nextest`, `--test`, `-m pytest`,
/// `test:unit`. A subcommand such as `build` or `run` does not.
fn mentions_test(args: &[&str]) -> bool {
    args.iter()
        .any(|arg| arg.to_ascii_lowercase().contains("test"))
}

/// The class of one command, from its argv alone (GB-776).
///
/// The rule is positive: a command earns `replay` by being a test run, a probe, a `stenio` check
/// or a `--explain`; everything else is a `citation`. The default is deliberate — blocking a
/// reopen requires evidence that the command exercises the acceptance, and a script the engine
/// cannot read (`bash scripts/check.sh`) is unprovable by its name, so it is a citation and never
/// holds a close shut.
pub fn classify(command: &[String]) -> Class {
    let words: Vec<&str> = command
        .iter()
        .map(|word| word.trim())
        .filter(|word| !word.is_empty())
        .collect();
    let mut at = 0;
    while let Some(word) = words.get(at) {
        if !(is_assignment(word) || WRAPPERS.contains(word)) {
            break;
        }
        at += 1;
    }
    let Some(program) = words.get(at) else {
        return Class::Citation;
    };
    let program = program.rsplit('/').next().unwrap_or(program);
    let rest = words.get(at + 1..).unwrap_or_default();
    if LOOKUPS.contains(&program) {
        return Class::Citation;
    }
    if program == "stenio" {
        return if rest.iter().any(|word| EXERCISES.contains(word)) {
            Class::Replay
        } else {
            Class::Citation
        };
    }
    if PROBES.contains(&program) || TESTERS.contains(&program) {
        return Class::Replay;
    }
    if RUNNERS.contains(&program) || INTERPRETERS.contains(&program) {
        return if mentions_test(rest) {
            Class::Replay
        } else {
            Class::Citation
        };
    }
    if ["make", "just", "task"].contains(&program) && mentions_test(rest) {
        return Class::Replay;
    }
    Class::Citation
}

/// The command a receipt stored, as argv.
pub fn command_of(receipt: &Value) -> Vec<String> {
    receipt["command"]
        .as_array()
        .map(|parts| {
            parts
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// The class a stored receipt carries. A receipt recorded before the class existed is classified
/// by its command here, so the citations already in the ledger read as citations instead of being
/// trusted: the five closes GB-776 is about are exactly that case.
pub fn class_of(receipt: &Value) -> Class {
    receipt["class"]
        .as_str()
        .and_then(Class::named)
        .unwrap_or_else(|| classify(&command_of(receipt)))
}

/// What a fingerprint left out, so the reader sees the tree it did not prove.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Excluded {
    /// The artifact directory names that were skipped, sorted and deduplicated.
    pub dirs: Vec<String>,
    /// The top-level entries of those directories. An excluded directory is named and counted
    /// with one `read_dir`; it is never walked. The walk that summed its bytes read every file
    /// under `target/`, `.git/` and `node_modules/` to print a total no caller read (GB-663).
    pub files: u64,
    /// Queue files left out of the fingerprint (the ledger verifies their bytes).
    pub queue: u64,
    /// Documents whose engine-maintained `pending:` line was left out of its digest.
    pub pending: u64,
}

impl Excluded {
    /// Names an artifact directory, once, without reading it.
    fn name(&mut self, name: &'static str) {
        if !self.dirs.iter().any(|known| known == name) {
            self.dirs.push(name.to_string());
            self.dirs.sort();
        }
    }

    /// Names an artifact directory and counts its top-level entries: one read, no recursion.
    fn record(&mut self, name: &'static str, entries: u64) {
        self.name(name);
        self.files += entries;
    }

    /// Whether no build output was left out. Queue and `pending:` bookkeeping live in their own
    /// counters: their absence is not a volume a reader has to be warned about.
    pub fn is_empty(&self) -> bool {
        self.files == 0
    }

    pub fn to_json(&self) -> Value {
        json!({"dirs": self.dirs, "files": self.files,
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
    snapshot_of(dir, &[])
}

/// The same fingerprint, limited to the paths `scope` names: Git pathspecs in a checkout,
/// patterns ([`in_scope`]) in a plain directory. An empty scope is the whole tree.
pub fn snapshot_of(dir: &Path, scope: &[String]) -> HubResult<Snapshot> {
    if is_git_tree(dir)? {
        git_snapshot(dir, scope)
    } else {
        content_snapshot(dir, scope)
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
/// directory: it is counted in `excluded`, never hashed. `scope` is a list of Git pathspecs.
fn git_snapshot(dir: &Path, scope: &[String]) -> HubResult<Snapshot> {
    let top = toplevel(dir)?;
    refuse_hidden(&top)?;
    let commit = String::from_utf8_lossy(&git(&top, &["rev-parse", "HEAD"])?)
        .trim()
        .to_string();
    let mut listed: Vec<(Vec<u8>, bool)> = Vec::new();
    for (args, untracked) in [
        (&["ls-files", "--cached", "-z"][..], false),
        (
            &["ls-files", "--others", "--exclude-standard", "-z"][..],
            true,
        ),
    ] {
        let found = git(&top, &pathspec(args, scope))?;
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
                excluded.record(known, 1);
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

/// `args` followed by `--` and the scope, so Git itself resolves the patterns of `--paths`.
fn pathspec<'a>(args: &'a [&'a str], scope: &'a [String]) -> Vec<&'a str> {
    let mut argv = args.to_vec();
    if !scope.is_empty() {
        argv.push("--");
        argv.extend(scope.iter().map(String::as_str));
    }
    argv
}

/// The fingerprint of one commit: the paths it delivers and the objects Git already stores for
/// them. Nothing in the working tree is read, so the proof survives every later commit that
/// leaves those paths alone, whichever machine judges it.
fn commit_snapshot(dir: &Path, commit: &str, scope: &[String]) -> HubResult<Snapshot> {
    let top = toplevel(dir)?;
    let listed = git(
        &top,
        &pathspec(&["ls-tree", "-r", "-z", "--full-tree", commit], scope),
    )?;
    let mut excluded = Excluded::default();
    let mut entries: Vec<&[u8]> = listed
        .split(|b| *b == 0)
        .filter(|record| !record.is_empty())
        .collect();
    entries.sort();
    let mut hash = Sha256::new();
    for record in entries {
        // `<mode> SP <type> SP <object> TAB <path>`
        let Some(tab) = record.iter().position(|b| *b == b'\t') else {
            continue;
        };
        let (meta, name) = (&record[..tab], &record[tab + 1..]);
        if let Some(known) = artifact(name) {
            excluded.name(known);
            continue;
        }
        if queue_file(name) {
            excluded.queue += 1;
            continue;
        }
        hash.update(name.len().to_le_bytes());
        hash.update(name);
        hash.update(meta);
    }
    Ok(Snapshot {
        vcs: VCS_GIT.to_string(),
        commit: commit.to_string(),
        tree: hex(&hash.finalize()),
        excluded,
    })
}

/// A tree without Git: every delivered file by its relative path and content hash, in a stable
/// order. Hidden entries (`.git`, `.obsidian` and other editor state) are not delivered content
/// and are left out; symlinks are hashed by their target, never followed outside the tree.
fn content_snapshot(dir: &Path, scope: &[String]) -> HubResult<Snapshot> {
    content_snapshot_limited(dir, UNTRACKED_LIMIT, scope)
}

/// The same fingerprint, refusing a tree above `limit` bytes of delivered files. The tree is
/// measured before a byte is read, so a refusal names the limit, the volume seen and the three
/// largest files: the reader learns what to leave out instead of guessing. The bound is a
/// parameter so a test proves the refusal without writing 64 MiB. Artifact directories are not
/// delivered files: they are left out of both the measurement and the hash, and reported.
fn content_snapshot_limited(dir: &Path, limit: u64, scope: &[String]) -> HubResult<Snapshot> {
    let (mut files, mut excluded) = collect_files(dir, scope)?;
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
                " (build output was already left out: {} files)",
                excluded.files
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
        let mut reader = BufReader::new(file);
        normalised = digest_lines(&mut digest, &mut reader)
            .map_err(|e| HubError::Usage(format!("cannot read {}: {e}", path.display())))?;
    } else {
        let mut reader = BufReader::new(file);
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

/// Feeds a Markdown document into `hash` line by line, without the frontmatter `pending:` lines
/// the engine rewrites, and reports whether it left one out. One reader for the fingerprint of a
/// file and for the comparison of a document against its committed version ([`pending_only`]).
fn digest_lines(hash: &mut Sha256, reader: &mut impl BufRead) -> std::io::Result<bool> {
    let mut line = Vec::new();
    let mut front = false;
    let mut first = true;
    let mut normalised = false;
    loop {
        line.clear();
        if reader.read_until(b'\n', &mut line)? == 0 {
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
        hash.update(&line);
    }
    Ok(normalised)
}

/// Every regular file and symlink below `dir` that `scope` names, in a tree without hidden
/// (editor or VCS) state. Artifact directories are skipped whole and named: a 32 GiB `target/`
/// is not delivered work and must not spend the receipt's budget. Counting its entries is one
/// `read_dir`, never a walk — the walk existed only to total bytes nobody read (GB-663).
fn collect_files(dir: &Path, scope: &[String]) -> HubResult<(Vec<PathBuf>, Excluded)> {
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
                    let entries = std::fs::read_dir(&path).map_or(0, |found| found.count()) as u64;
                    excluded.record(known, entries);
                    continue;
                }
                if name.as_encoded_bytes().starts_with(b".") {
                    continue;
                }
                pending.push(path);
            } else if !name.as_encoded_bytes().starts_with(b".")
                && in_scope(&relative(dir, &path), scope)
            {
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

/// Whether a relative path is inside the patterns a receipt names. A pattern without a wildcard
/// names a file or a whole directory; `*` and `?` stay inside one segment and `**` crosses them,
/// the reading Git gives a pathspec, so a checkout and a plain directory scope alike.
fn in_scope(path: &str, scope: &[String]) -> bool {
    scope.is_empty()
        || scope.iter().any(|pattern| {
            let pattern = pattern.trim_start_matches("./").trim_end_matches('/');
            path == pattern
                || path
                    .strip_prefix(pattern)
                    .is_some_and(|rest| rest.starts_with('/'))
                || glob(pattern.as_bytes(), path.as_bytes())
        })
}

/// A minimal glob: `*` and `?` inside a segment, `**` across segments.
fn glob(pattern: &[u8], text: &[u8]) -> bool {
    match pattern.first() {
        None => text.is_empty(),
        Some(b'*') if pattern.get(1) == Some(&b'*') => {
            let rest = pattern.get(2..).unwrap_or_default();
            let rest = rest.strip_prefix(b"/").unwrap_or(rest);
            (0..=text.len())
                .filter(|at| *at == 0 || text[at - 1] == b'/')
                .any(|at| glob(rest, &text[at..]))
        }
        Some(b'*') => (0..=text.len())
            .take_while(|at| *at == 0 || text[at - 1] != b'/')
            .any(|at| glob(&pattern[1..], &text[at..])),
        Some(b'?') => !text.is_empty() && text[0] != b'/' && glob(&pattern[1..], &text[1..]),
        Some(c) => text.first() == Some(c) && glob(&pattern[1..], &text[1..]),
    }
}

/// The root of the checkout that holds `dir`, so a fingerprint of a subdirectory and a diff
/// against a commit name the same repository-relative paths.
fn toplevel(dir: &Path) -> HubResult<PathBuf> {
    let raw = git(dir, &["rev-parse", "--show-toplevel"])?;
    Ok(PathBuf::from(
        String::from_utf8_lossy(&raw).trim_end().to_string(),
    ))
}

/// Whether the checkout still holds `commit`. A rewritten history is not a moved tree, but a
/// receipt anchored to a commit that is gone cannot be judged at all, and says so.
fn holds_commit(dir: &Path, commit: &str) -> bool {
    let spec = format!("{commit}^{{commit}}");
    git(dir, &["rev-parse", "--verify", "--quiet", &spec]).is_ok()
}

/// The paths a receipt covers, as it recorded them. A receipt from before scopes covers its
/// whole tree.
fn scope_of(receipt: &Value) -> Vec<String> {
    receipt["scope"]
        .as_array()
        .map(|list| {
            list.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// The paths a person reads in one line of a refusal.
fn listing(paths: &[String]) -> String {
    const SHOWN: usize = 8;
    let mut said = paths
        .iter()
        .take(SHOWN)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if paths.len() > SHOWN {
        said.push_str(&format!(" and {} more", paths.len() - SHOWN));
    }
    said
}

/// The covered paths that differ between `commit` and the working tree, sorted: every tracked
/// change (staged or not, a deletion included) and every untracked file Git does not ignore.
/// Artifact directories and the engine's queue files are not delivered work, and a Markdown
/// document whose only difference is its `pending:` index line is not a change.
///
/// Git's index stat cache is never trusted alone (GB-441): after `git diff`, every remaining
/// tracked entry in `commit` is verified against the working tree's actual bytes/target/mode so a
/// same-size edit with a preserved timestamp or `core.ignoreStat=true` still produces a change.
fn changed_paths(dir: &Path, commit: &str, scope: &[String]) -> HubResult<Vec<String>> {
    let top = toplevel(dir)?;
    refuse_hidden(&top)?;
    let mut raw: Vec<String> = Vec::new();
    for args in [
        &[
            "-c",
            "core.ignoreStat=false",
            "diff",
            "--name-only",
            "-z",
            commit,
        ][..],
        &["ls-files", "--others", "--exclude-standard", "-z"][..],
    ] {
        let found = git(&top, &pathspec(args, scope))?;
        raw.extend(
            found
                .split(|b| *b == 0)
                .filter(|name| !name.is_empty())
                .map(|name| String::from_utf8_lossy(name).to_string()),
        );
    }
    raw.extend(drifted_tracked_paths(&top, commit, scope, &raw)?);
    let mut changed = Vec::new();
    for name in raw {
        if artifact(name.as_bytes()).is_some() || queue_file(name.as_bytes()) {
            continue;
        }
        if pending_only(&top, commit, &name)? {
            continue;
        }
        changed.push(name);
    }
    changed.sort();
    changed.dedup();
    Ok(changed)
}

/// Checks every tracked path in `commit` (within `scope`, skipping paths already in `known`,
/// artifact directories, and queue files) directly against the working tree without relying on
/// Git's stat cache (GB-441). Catches same-size edits with restored mtime/ctime or
/// `core.ignoreStat=true` that `git diff` misses.
fn drifted_tracked_paths(
    top: &Path,
    commit: &str,
    scope: &[String],
    known: &[String],
) -> HubResult<Vec<String>> {
    use std::collections::HashSet;
    use std::os::unix::fs::PermissionsExt;

    let seen: HashSet<&str> = known.iter().map(String::as_str).collect();
    let listed = git(
        top,
        &pathspec(&["ls-tree", "-r", "-z", "--full-tree", commit], scope),
    )?;
    let mut drifted = Vec::new();
    let mut batch: Vec<(String, String)> = Vec::new();
    for record in listed.split(|b| *b == 0).filter(|r| !r.is_empty()) {
        let Some(tab) = record.iter().position(|b| *b == b'\t') else {
            continue;
        };
        let header = String::from_utf8_lossy(&record[..tab]);
        let mut parts = header.split_whitespace();
        let (Some(mode), Some(_kind), Some(oid)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let name_bytes = &record[tab + 1..];
        if artifact(name_bytes).is_some() || queue_file(name_bytes) {
            continue;
        }
        let name = String::from_utf8_lossy(name_bytes).to_string();
        if seen.contains(name.as_str()) {
            continue;
        }
        let full = top.join(OsStr::from_bytes(name_bytes));
        let meta = match std::fs::symlink_metadata(&full) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                drifted.push(name);
                continue;
            }
            Err(e) => {
                return Err(HubError::Usage(format!(
                    "cannot read {}: {e}",
                    full.display()
                )));
            }
        };
        match mode {
            "120000" => {
                if !meta.file_type().is_symlink() {
                    drifted.push(name);
                    continue;
                }
                let target = std::fs::read_link(&full)
                    .map_err(|e| HubError::Usage(format!("cannot read {}: {e}", full.display())))?;
                let committed = git(top, &["cat-file", "blob", oid])?;
                if target.as_os_str().as_encoded_bytes() != committed.as_slice() {
                    drifted.push(name);
                }
            }
            "160000" => {
                if !meta.is_dir() {
                    drifted.push(name);
                    continue;
                }
                let head = git(&full, &["rev-parse", "HEAD"])
                    .ok()
                    .map(|raw| String::from_utf8_lossy(&raw).trim().to_string());
                if head.as_deref() != Some(oid) {
                    drifted.push(name);
                }
            }
            "100644" | "100755" => {
                if !meta.is_file() {
                    drifted.push(name);
                    continue;
                }
                let exec = meta.permissions().mode() & 0o111 != 0;
                if (mode == "100755") != exec {
                    drifted.push(name);
                    continue;
                }
                if name.contains(['\n', '\r', '"', '\\']) || name.starts_with(' ') {
                    let raw = git(top, &["hash-object", "--", &name])?;
                    if String::from_utf8_lossy(&raw).trim() != oid {
                        drifted.push(name);
                    }
                } else {
                    batch.push((name, oid.to_string()));
                }
            }
            _ => {}
        }
    }
    if batch.is_empty() {
        return Ok(drifted);
    }
    let mut child = Command::new("git")
        .arg("-C")
        .arg(top)
        .args(["hash-object", "--stdin-paths"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| HubError::Usage(format!("cannot run git hash-object: {e}")))?;
    let mut input = child.stdin.take();
    let (write_res, out) = std::thread::scope(|scope_guard| {
        let paths: Vec<&str> = batch.iter().map(|(p, _)| p.as_str()).collect();
        let writer = scope_guard.spawn(move || -> std::io::Result<()> {
            if let Some(mut stdin) = input.take() {
                for path in paths {
                    stdin.write_all(path.as_bytes())?;
                    stdin.write_all(b"\n")?;
                }
            }
            Ok(())
        });
        let out = child.wait_with_output();
        (writer.join(), out)
    });
    match write_res {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            return Err(HubError::Usage(format!("cannot feed git hash-object: {e}")));
        }
        Err(_) => {
            return Err(HubError::Usage(
                "git hash-object writer thread panicked".to_string(),
            ));
        }
    }
    let out = out.map_err(|e| HubError::Usage(format!("cannot wait for git hash-object: {e}")))?;
    if !out.status.success() {
        return Err(HubError::Usage(format!(
            "git hash-object failed in {}: {}",
            top.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let actual: Vec<&str> = stdout.lines().map(str::trim).collect();
    if actual.len() != batch.len() {
        return Err(HubError::Usage(format!(
            "git hash-object returned {} hash(es) for {} path(s)",
            actual.len(),
            batch.len()
        )));
    }
    for ((name, expected), got) in batch.into_iter().zip(actual) {
        if got != expected {
            drifted.push(name);
        }
    }
    Ok(drifted)
}

/// Whether a document differs from its committed version only in the `pending:` index line the
/// engine rewrites. Closing a row inside a covered path must not stale the proof of the row.
fn pending_only(top: &Path, commit: &str, path: &str) -> HubResult<bool> {
    if !path.ends_with(".md") {
        return Ok(false);
    }
    let spec = format!("{commit}:{path}");
    let Ok(at) = git(top, &["show", &spec]) else {
        // Absent at the commit, or unreadable there: a change, not an exemption.
        return Ok(false);
    };
    let Ok(now) = std::fs::read(top.join(path)) else {
        return Ok(false);
    };
    Ok(markdown_digest(&at)? == markdown_digest(&now)?)
}

/// The digest of a Markdown document without its `pending:` index lines.
fn markdown_digest(bytes: &[u8]) -> HubResult<[u8; 32]> {
    let mut hash = Sha256::new();
    let mut reader = std::io::Cursor::new(bytes);
    digest_lines(&mut hash, &mut reader)
        .map_err(|e| HubError::Usage(format!("cannot read a Markdown blob: {e}")))?;
    let out = hash.finalize();
    let mut sha = [0u8; 32];
    sha.copy_from_slice(&out);
    Ok(sha)
}

/// The `--paths` patterns as a receipt records them: relative, without a trailing slash.
fn cleaned_scope(paths: &[String]) -> HubResult<Vec<String>> {
    let mut scope = Vec::new();
    for pattern in paths {
        let path = pattern.trim().trim_end_matches('/');
        if path.is_empty()
            || path.starts_with('/')
            || path.split('/').any(|part| part == ".." || part == ".")
        {
            return Err(HubError::Usage(format!(
                "--paths {pattern}: give a path or glob relative to the tree"
            )));
        }
        scope.push(path.to_string());
    }
    scope.sort();
    scope.dedup();
    Ok(scope)
}

/// `--commit` as the full commit it names.
fn resolve_commit(dir: &Path, sha: &str) -> HubResult<String> {
    let sha = checked_head(sha)?;
    let spec = format!("{sha}^{{commit}}");
    let found = git(dir, &["rev-parse", "--verify", &spec])?;
    let full = String::from_utf8_lossy(&found).trim().to_string();
    if full.is_empty() {
        return Err(HubError::Usage(format!(
            "--commit {sha}: this checkout does not hold that commit"
        )));
    }
    Ok(full)
}

/// The commit a tree receipt is anchored to, or `None` when it stays a proof of the working tree.
///
/// `--commit` names it, and the covered paths must match it: otherwise the receipt would prove
/// content its author never ran the command on. Without `--commit`, a covered tree that is
/// already clean anchors to HEAD — the bytes proved are the bytes of the commit, so a later merge
/// that leaves them alone cannot void the proof, which is the collapse this repairs. A dirty
/// covered tree stays a working-tree proof: it is refused the moment anything moves, never
/// accepted for content that was not there when the command ran.
fn anchored_commit(
    dir: &Path,
    scope: &[String],
    asked: Option<&str>,
    head: &str,
) -> HubResult<Option<String>> {
    if !is_git_tree(dir)? {
        return match asked {
            Some(_) => Err(HubError::Usage(
                "--commit needs a Git checkout: a plain directory has no commit to anchor to"
                    .to_string(),
            )),
            None => Ok(None),
        };
    }
    let commit = match asked {
        Some(sha) => resolve_commit(dir, sha)?,
        None => head.to_string(),
    };
    let changed = changed_paths(dir, &commit, scope)?;
    if changed.is_empty() {
        return Ok(Some(commit));
    }
    if asked.is_none() {
        return Ok(None);
    }
    Err(HubError::refused(
        "dirty_scope",
        format!(
            "the working tree differs from {commit} at {} covered path(s): {}",
            changed.len(),
            listing(&changed)
        ),
        "commit or stash them and record the receipt again, or keep them out of --paths",
    )
    .with("changed", json!(changed)))
}

/// The tree fingerprints of one command invocation. `backlog close`, `close-from-pr` and
/// `hub closable` judge many rows against the same tree, and each row used to read it again:
/// twenty rows over a vault hashed the same bytes twenty times. One read per tree per run, and
/// the memo dies with the run — a longer-lived one would judge a later row against bytes that
/// had already moved.
#[derive(Debug, Default)]
pub struct Batch {
    memo: RefCell<HashMap<String, Snapshot>>,
    reads: Cell<u64>,
}

impl Batch {
    pub fn new() -> Self {
        Self::default()
    }

    /// The fingerprint of `dir` over `scope`, read once per run.
    pub fn snapshot(&self, dir: &Path, scope: &[String]) -> HubResult<Snapshot> {
        let key = format!("{}\u{1}{}", dir.display(), scope.join("\u{1}"));
        if let Some(found) = self.memo.borrow().get(&key) {
            return Ok(found.clone());
        }
        let found = snapshot_of(dir, scope)?;
        self.reads.set(self.reads.get() + 1);
        self.memo.borrow_mut().insert(key, found.clone());
        Ok(found)
    }

    /// How many trees this run actually read: the counter a test asserts instead of a clock.
    #[cfg(test)]
    pub fn reads(&self) -> u64 {
        self.reads.get()
    }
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

/// Who may record a receipt of `name`: the worker that holds it, or — for a row handed back as
/// `done` and not closed since — any other worker, as the reviewer of that hand-back. The
/// hand-back it reviews is returned so the stored receipt names both who proved it and what it
/// reviewed; holding the row stays the only way to prove one's own work.
fn admit(conn: &Connection, worker: &str, name: &str) -> HubResult<Option<Value>> {
    ledger::worker(conn, worker)?;
    let held = ledger::claims(conn, "WHERE released IS NULL AND resource = ?1", [name])?;
    if held.iter().any(|c| c.holder == worker) {
        return Ok(None);
    }
    match name.strip_prefix("row:") {
        Some(row) => ledger::review_basis(conn, row)?
            .map_or_else(|| Err(not_holder(worker, name)), |basis| Ok(Some(basis))),
        None => Err(not_holder(worker, name)),
    }
}

/// The worker must hold the resource: a pull-request review is part of working on it.
fn require_holder(conn: &Connection, worker: &str, name: &str) -> HubResult<()> {
    admit(conn, worker, name).map(|_| ())
}

fn not_holder(worker: &str, name: &str) -> HubError {
    HubError::refused(
        "not_holder",
        format!("{worker} does not hold {name}"),
        "claim the row first; a row already handed back as done takes a receipt from any worker, \
         which records the hand-back it reviews",
    )
}

/// A receipt recorded by a reviewer carries the hand-back it reviews and names itself, written by
/// the ledger and not by the caller: the closure then names both. Fields a client sends under
/// those two names are dropped, so nobody can name a hand-back it did not review.
fn stamped(payload: &Value, worker: &str, basis: Option<Value>) -> Value {
    let mut out = payload.clone();
    let Some(map) = out.as_object_mut() else {
        return out;
    };
    map.remove("reviewer");
    map.remove("reviews");
    if let Some(basis) = basis {
        map.insert("reviewer".to_string(), json!(worker));
        map.insert(
            "reviews".to_string(),
            json!({"worker": basis["by"], "fence": basis["fence"],
                "handed_back": basis["handed_back"]}),
        );
    }
    out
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
                store.read(|conn| admit(conn, worker, name).map(|_| ()))
            }
            Ledger::Served(server) => {
                let found = server.call("claim_holder", json!({"resource": name}))?;
                if found["holder"] == json!(worker) || found["review"].is_object() {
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

    /// The receipt `--reuse` cites, with the resource that holds it: a row id names that row's
    /// newest receipt, anything else is an `output_sha256` already in the ledger.
    fn find(&mut self, cited: &str) -> HubResult<Option<(String, Value)>> {
        match self {
            Ledger::Local(store) => store.read(|conn| find_of(conn, cited)),
            Ledger::Served(server) => {
                let found = server.call("receipt_find", json!({"cited": cited}))?;
                let receipt = found["receipt"].clone();
                if receipt.is_null() {
                    return Ok(None);
                }
                let resource = found["resource"].as_str().unwrap_or_default().to_string();
                Ok(Some((resource, receipt)))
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

/// Stores a receipt of a row its worker holds, or of a row it reviews.
pub fn record(store: &mut Store, worker: &str, row: &str, payload: &Value) -> HubResult<()> {
    // A receipt that proves nothing is refused before the transaction opens, so a served ledger
    // and a local one refuse the same payload at the same point (GB-536).
    check_shape(payload)?;
    let name = row_name(row)?;
    store.write(|tx| {
        let basis = admit(tx, worker, &name)?;
        append(
            tx,
            NewEvent {
                worker,
                run: None,
                kind: KIND,
                resource: &name,
                payload: stamped(payload, worker, basis),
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
        // A pull-request review is not a row: only the repository claim opens it.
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

/// The newest receipt of a row from the ledger this host reads, `None` when it holds none.
/// A host without a ledger answers `None` instead of creating one: reading a proof must not
/// write a store (GB-769: `backlog reopen` asks what a close claimed before re-running it).
pub fn newest(row: &str) -> HubResult<Option<Value>> {
    let name = row_name(row)?;
    if let Some(server) = remote::declared()? {
        let found = server.call("receipt_latest", json!({"row": name}))?;
        return Ok(Some(found["receipt"].clone()).filter(|receipt| !receipt.is_null()));
    }
    let path = config::db_path()?;
    if !path.is_file() {
        return Ok(None);
    }
    let mut store = Store::open(&path)?;
    store.read(|conn| latest(conn, &name))
}

/// The newest blind review of a pull request, `null` when it has none.
pub fn latest_pr(store: &mut Store, repo: &str, pr: u64) -> HubResult<Value> {
    let name = pr_resource(repo, pr);
    let receipt = store.read(|conn| latest(conn, &name))?;
    Ok(json!({"ok": true, "receipt": receipt}))
}

/// What a tree receipt records beyond the command: the paths it covers, the commit it is anchored
/// to, the CI run that produced it and where the command runs (GB-663, GB-682).
#[derive(Debug, Clone, Default)]
pub struct Anchor {
    /// The commit the receipt is anchored to. Without it, a covered tree that is already clean
    /// anchors to HEAD, and a dirty one stays a proof of the working tree.
    pub commit: Option<String>,
    /// The CI run that produced the proof, recorded as provenance.
    pub ci_run: Option<String>,
    /// The paths the receipt covers: Git pathspecs in a checkout, patterns in a plain directory.
    pub paths: Vec<String>,
    /// Where the command runs (GB-682): a repository root whose script the tree does not hold.
    pub cwd: Option<PathBuf>,
    /// Vault or repository root that holds the backlog queue (GB-441).
    pub queue_root: Option<PathBuf>,
}

/// What a backlog row explicitly binds its replay receipt to (GB-441): the repository it must
/// prove (`receipt_repo=<owner/name>` or `Repo <owner/name>`) and the exact command that proves
/// it (`receipt_cmd=` / `receipt_cmd:`). A row declaring neither is judged by its tree alone.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RowBinding {
    /// Canonical lowercase `owner/name` repository slug the row declares.
    pub repo: Option<String>,
    /// Exact argv the row declares as its proof command.
    pub command: Option<Vec<String>>,
}

/// True when `slug` is a plain `owner/name` repository slug with non-empty owner and name.
fn valid_repo_slug(slug: &str) -> bool {
    let s = slug.trim();
    super::merge::plain(s)
        && s.matches('/').count() == 1
        && s.split_once('/')
            .is_some_and(|(owner, name)| !owner.is_empty() && !name.is_empty())
}

/// Normalises a Git remote URL (GitHub or generic HTTPS/SSH/SCP) to a lowercase `owner/name` slug.
pub fn parse_repo_slug(url: &str) -> Option<String> {
    if let Some(gh) = crate::backlog::covers::parse_github_slug(url) {
        return Some(gh.to_ascii_lowercase());
    }
    let trimmed = url.trim().trim_end_matches('/').trim_end_matches(".git");
    let rest = if let Some(after) = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .or_else(|| trimmed.strip_prefix("ssh://"))
    {
        after.split_once('/').map(|(_, path)| path)?
    } else if let Some((left, path)) = trimmed.split_once(':') {
        if left.contains('@') && !left.contains('/') {
            path
        } else {
            return None;
        }
    } else {
        return None;
    };
    valid_repo_slug(rest).then(|| rest.to_ascii_lowercase())
}

/// Canonical lowercase `owner/name` slug of the Git checkout holding `dir`, read from `origin`.
pub fn tree_repo(dir: &Path) -> Option<String> {
    if !is_git_tree(dir).unwrap_or(false) {
        return None;
    }
    let top = toplevel(dir).ok()?;
    let raw = git(&top, &["config", "--get", "remote.origin.url"]).ok()?;
    parse_repo_slug(&String::from_utf8_lossy(&raw))
}

/// True when `byte_index` in `text` is preceded by start-of-string or a non-identifier character.
fn word_start(text: &str, byte_index: usize) -> bool {
    match text[..byte_index].chars().next_back() {
        None => true,
        Some(c) => !(c.is_ascii_alphanumeric() || c == '_' || c == '-'),
    }
}

/// Finds the slice immediately after `<marker>` followed by optional spaces and `:` or `=`.
fn find_kv_marker<'a>(text: &'a str, marker: &str) -> Option<&'a str> {
    let mut offset = 0;
    while let Some(pos) = text[offset..].find(marker) {
        let abs = offset + pos;
        let end = abs + marker.len();
        if word_start(text, abs) {
            let after = text[end..].trim_start();
            if let Some(rest) = after.strip_prefix(':').or_else(|| after.strip_prefix('=')) {
                return Some(rest);
            }
        }
        offset = end;
    }
    None
}

/// Reads the first whitespace/punctuation-delimited repository token from `rest`.
fn extract_repo_token(rest: &str) -> &str {
    rest.trim_start()
        .split(|c: char| c.is_whitespace() || matches!(c, '|' | ')' | ']' | ',' | ';'))
        .next()
        .unwrap_or("")
        .trim_matches(|c: char| matches!(c, '`' | '"' | '\''))
        .trim_end_matches('.')
}

/// Extracts a `Repo <owner/name>` handover declaration from a row cell without matching lowercase
/// `repo:` claim prose (e.g. `holding repo:o/r`).
fn find_handover_repo(text: &str) -> Option<String> {
    let mut offset = 0;
    while let Some(pos) = text[offset..].find("Repo") {
        let abs = offset + pos;
        let end = abs + 4;
        if word_start(text, abs) {
            let after = &text[end..];
            let sep = after
                .strip_prefix(':')
                .or_else(|| after.strip_prefix('='))
                .or_else(|| after.strip_prefix(' '));
            if let Some(rest) = sep {
                let raw = extract_repo_token(rest);
                if valid_repo_slug(raw) {
                    return Some(raw.to_ascii_lowercase());
                }
            }
        }
        offset = end;
    }
    None
}

/// Splits a declared command string into argv words, supporting single and double quotes.
/// Fails closed on empty commands or unclosed quotes.
fn split_command(raw: &str) -> HubResult<Vec<String>> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_word = false;
    let mut quote: Option<char> = None;
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some('\'') => {
                if c == '\'' {
                    quote = None;
                } else {
                    current.push(c);
                }
            }
            Some('"') => {
                if c == '"' {
                    quote = None;
                } else if c == '\\' {
                    if let Some(next) = chars.next() {
                        current.push(next);
                    } else {
                        return Err(invalid_binding("receipt_cmd has a trailing escape"));
                    }
                } else {
                    current.push(c);
                }
            }
            None => match c {
                '\'' | '"' => {
                    quote = Some(c);
                    in_word = true;
                }
                c if c.is_ascii_whitespace() => {
                    if in_word {
                        words.push(std::mem::take(&mut current));
                        in_word = false;
                    }
                }
                _ => {
                    current.push(c);
                    in_word = true;
                }
            },
            Some(_) => {}
        }
    }
    if quote.is_some() {
        return Err(invalid_binding("receipt_cmd has an unclosed quote"));
    }
    if in_word {
        words.push(current);
    }
    if words.is_empty() {
        return Err(invalid_binding("receipt_cmd must name a non-empty command"));
    }
    Ok(words)
}

fn invalid_binding(detail: impl Into<String>) -> HubError {
    HubError::refused(
        "invalid_receipt_binding",
        detail,
        "fix `receipt_repo=<owner/name>` or `receipt_cmd=` in the backlog row",
    )
}

/// Extracts the raw command text after `receipt_cmd=` or `receipt_cmd:`.
fn extract_command_literal(rest: &str) -> HubResult<String> {
    let trimmed = rest.trim_start();
    if let Some(after) = trimmed.strip_prefix('`') {
        let Some(end) = after.find('`') else {
            return Err(invalid_binding("receipt_cmd has an unclosed backtick"));
        };
        return Ok(after[..end].to_string());
    }
    if let Some(after) = trimmed.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = after.chars();
        while let Some(c) = chars.next() {
            if c == '"' {
                return Ok(out);
            }
            if c == '\\' {
                let Some(next) = chars.next() else {
                    return Err(invalid_binding("receipt_cmd has a trailing escape"));
                };
                out.push(next);
            } else {
                out.push(c);
            }
        }
        return Err(invalid_binding("receipt_cmd has an unclosed double quote"));
    }
    if let Some(after) = trimmed.strip_prefix('\'') {
        let Some(end) = after.find('\'') else {
            return Err(invalid_binding("receipt_cmd has an unclosed single quote"));
        };
        return Ok(after[..end].to_string());
    }
    let token = trimmed
        .split(|c: char| c.is_whitespace() || matches!(c, '|' | ';' | ','))
        .next()
        .unwrap_or("");
    Ok(token.to_string())
}

/// Parses a backlog row's declared repository and proof command bindings (GB-441).
/// Fails closed if `receipt_repo` or `receipt_cmd` is present but malformed.
pub fn parse_binding(line: &str) -> HubResult<RowBinding> {
    let cell = crate::backlog::queue_index::item_cell(line);
    let text = cell.as_deref().unwrap_or(line);
    let repo = if let Some(rest) = find_kv_marker(text, "receipt_repo") {
        let raw = extract_repo_token(rest);
        if !valid_repo_slug(raw) {
            return Err(invalid_binding(format!(
                "receipt_repo '{raw}' is not a valid owner/name repository slug"
            )));
        }
        Some(raw.to_ascii_lowercase())
    } else {
        find_handover_repo(text)
    };
    let command = if let Some(rest) = find_kv_marker(text, "receipt_cmd") {
        let literal = extract_command_literal(rest)?;
        Some(split_command(&literal)?)
    } else {
        None
    };
    Ok(RowBinding { repo, command })
}

/// Resolves the queue root for reading a row's bindings: explicit `--path`, else discovered from
/// cwd, else walking up from the receipt tree.
fn resolve_queue_root(root: Option<&Path>, tree: Option<&Path>) -> Option<PathBuf> {
    if let Some(given) = root {
        return super::config::discover_root(Some(given));
    }
    super::config::discover_root(None)
        .or_else(|| tree.and_then(|dir| super::config::discover_root(Some(dir))))
}

/// Discovers the repository and command bindings declared on `row`, if its queue is visible.
pub fn discover_binding(
    row: &str,
    root: Option<&Path>,
    tree: Option<&Path>,
) -> HubResult<RowBinding> {
    let id = resource::row_id(row.trim().trim_start_matches("row:"))?;
    let Some(queue_root) = resolve_queue_root(root, tree) else {
        return Ok(RowBinding::default());
    };
    let Some((_, line)) = crate::backlog::queue_index::find_row(&queue_root, &id) else {
        return Ok(RowBinding::default());
    };
    parse_binding(&line)
}

/// Enforces a row's declared repository and command bindings (GB-441).
fn check_binding(
    row: &str,
    binding: &RowBinding,
    actual_repo: Option<&str>,
    actual_command: &[String],
) -> HubResult<()> {
    if let Some(expected) = binding.repo.as_deref()
        && !actual_repo.is_some_and(|got| got.eq_ignore_ascii_case(expected))
    {
        let got = actual_repo.unwrap_or("none");
        return Err(HubError::refused(
            "wrong_repo",
            format!("{row} requires repository {expected}, but the receipt is for {got}"),
            format!("record the receipt on a checkout of {expected}"),
        )
        .with("expected_repo", expected)
        .with("actual_repo", got));
    }
    if let Some(expected) = binding.command.as_deref()
        && actual_command != expected
    {
        let expected_line = expected.join(" ");
        let actual_line = actual_command.join(" ");
        return Err(HubError::refused(
            "wrong_command",
            format!("{row} requires declared command `{expected_line}`, not `{actual_line}`"),
            format!("run `stenio hub receipt --row {row} --tree <dir> -- {expected_line}`"),
        )
        .with("expected_command", json!(expected))
        .with("actual_command", json!(actual_command)));
    }
    Ok(())
}

/// One tree receipt: the tree it proves, the command, the Goldfish stage and the anchor.
pub struct Proof<'a> {
    pub dir: &'a Path,
    pub command: &'a [String],
    pub stage: Option<&'a str>,
    pub verdict: Option<&'a str>,
    pub spec: Option<&'a Path>,
    pub anchor: &'a Anchor,
}

/// Runs `command` in `dir` and records the receipt of that run for the row. `stage` and
/// `verdict` name a Goldfish review stage; `spec` pins the receipt to one spec file (otherwise
/// the spec named by the row's `requires_spec` metadata is used when it is visible here).
pub fn run(book: &mut Ledger<'_>, worker: &str, row: &str, proof: &Proof<'_>) -> HubResult<Value> {
    let name = row_name(row)?;
    book.check_holder(worker, &name)?;
    let binding = discover_binding(row, proof.anchor.queue_root.as_deref(), Some(proof.dir))?;
    let actual_repo = tree_repo(proof.dir);
    check_binding(row, &binding, actual_repo.as_deref(), proof.command)?;
    let spec = proof
        .spec
        .map(Path::to_path_buf)
        .or_else(|| row_spec(row, proof.anchor.queue_root.as_deref()));
    let payload = measured(proof, spec.as_deref())?;
    finish(book, worker, &name, payload)
}

/// One measurement, many rows: the honest form of running the same proof N times.
///
/// The command runs **once** in `dir`; the fingerprint it was authoritative on and the hash of its
/// output are recorded for every listed row. A row that already carries a receipt for another
/// command is refused, because re-recording it here would silently move what that row's proof
/// means — the ledger could no longer say what was proved. Nothing is measured or recorded until
/// every row has a holder and an agreeing command.
pub fn run_rows(
    book: &mut Ledger<'_>,
    worker: &str,
    rows: &[String],
    proof: &Proof<'_>,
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
    let actual_repo = tree_repo(proof.dir);
    let wanted = json!(proof.command);
    for (row, name) in rows.iter().zip(&names) {
        book.check_holder(worker, name)?;
        let binding = discover_binding(row, proof.anchor.queue_root.as_deref(), Some(proof.dir))?;
        check_binding(row, &binding, actual_repo.as_deref(), proof.command)?;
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
    let shared = match proof.spec {
        Some(path) => Some(path.to_path_buf()),
        None => shared_spec(rows, proof.anchor.queue_root.as_deref())?,
    };
    let payload = measured(proof, shared.as_deref())?;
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
fn shared_spec(rows: &[String], root: Option<&Path>) -> HubResult<Option<PathBuf>> {
    let mut found: Vec<PathBuf> = Vec::new();
    for row in rows {
        if let Some(spec) = row_spec(row, root)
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

/// The spec one row is pinned to, when the row declares `requires_spec`.
fn row_spec(row: &str, root: Option<&Path>) -> Option<PathBuf> {
    super::spec::discover(row, root)
        .ok()
        .flatten()
        .map(|found| found.spec_path)
}

/// The measured payload of one proof, before it is recorded on any row: `run` records it for one
/// row, `run_rows` records the same measurement for every row that shares it. `spec` is the file
/// the receipt is pinned to, already resolved by the caller.
fn measured(proof: &Proof<'_>, spec: Option<&Path>) -> HubResult<Value> {
    let dir = proof
        .dir
        .canonicalize()
        .map_err(|e| HubError::Usage(format!("--tree {}: {e}", proof.dir.display())))?;
    if proof.command.is_empty() {
        return Err(HubError::Usage("give a command after `--`".to_string()));
    }
    let cwd = match &proof.anchor.cwd {
        Some(cwd) => cwd
            .canonicalize()
            .map_err(|e| HubError::Usage(format!("--cwd {}: {e}", cwd.display())))?,
        None => dir.clone(),
    };
    if !cwd.is_dir() {
        return Err(HubError::Usage(format!(
            "--cwd {}: not a directory",
            cwd.display()
        )));
    }
    // A command that must not be stored is refused before it runs.
    super::hygiene::check(&json!({"command": proof.command}))?;
    let scope = cleaned_scope(&proof.anchor.paths)?;
    let mut payload = measure_with(&dir, &cwd, proof.command, &scope)?;
    if let Some(stage) = proof.stage {
        let stage = stage.trim();
        if stage.is_empty() {
            return Err(HubError::Usage("--stage must not be empty".to_string()));
        }
        payload["stage"] = json!(stage);
        let verdict = match proof.verdict {
            Some(verdict) => verdict.trim().to_string(),
            None if payload["exit"] == json!(0) => "pass".to_string(),
            None => "fail".to_string(),
        };
        if verdict.is_empty() {
            return Err(HubError::Usage("--verdict must not be empty".to_string()));
        }
        payload["verdict"] = json!(verdict);
    } else if let Some(verdict) = proof.verdict {
        payload["verdict"] = json!(verdict.trim());
    }
    // A command that changed its own tree proves nothing about it, so it claims no anchor: the
    // receipt keeps the reason it will be refused for.
    if payload["authoritative"] == json!(true) {
        let head = payload["commit"].as_str().unwrap_or_default().to_string();
        if let Some(commit) = anchored_commit(&dir, &scope, proof.anchor.commit.as_deref(), &head)?
        {
            payload["tree_hash"] = json!(commit_snapshot(&dir, &commit, &scope)?.tree);
            payload["commit"] = json!(commit);
            payload["anchored"] = json!(true);
        }
    }
    if !scope.is_empty() {
        payload["scope"] = json!(scope);
    }
    if let Some(ci_run) = proof
        .anchor
        .ci_run
        .as_deref()
        .map(str::trim)
        .filter(|run| !run.is_empty())
    {
        payload["ci_run"] = json!(ci_run);
    }
    if let Some(path) = spec {
        let (sha, _) = super::spec::sha256(path)?;
        payload["spec_sha256"] = json!(sha);
        payload["spec"] = json!(path.display().to_string());
    }
    Ok(payload)
}

fn finish(book: &mut Ledger<'_>, worker: &str, name: &str, payload: Value) -> HubResult<Value> {
    let mut payload = payload;
    // The class travels with the receipt: what its command can prove is decided once, where the
    // command is recorded, and read back by `backlog close` and `backlog reopen` (GB-776).
    payload["class"] = json!(classify(&command_of(&payload)).as_str());
    book.put(worker, name, &payload)?;
    let ok = passed(&payload);
    let mut answer = payload;
    answer["ok"] = json!(ok);
    answer["row"] = json!(name);
    Ok(answer)
}

/// The receipt `--reuse` cites: a row id names that row's newest receipt; any other word is an
/// `output_sha256` of a receipt already in the ledger. `None` when neither matches.
fn find_of(conn: &Connection, cited: &str) -> HubResult<Option<(String, Value)>> {
    let cited = cited.trim();
    if let Ok(id) = resource::row_id(cited) {
        let name = format!("row:{id}");
        return Ok(latest(conn, &name)?.map(|receipt| (name, receipt)));
    }
    let mut stmt =
        conn.prepare("SELECT resource, payload FROM events WHERE type = ?1 ORDER BY seq DESC")?;
    let mut rows = stmt.query([KIND])?;
    while let Some(row) = rows.next()? {
        let resource: String = row.get(0)?;
        let payload: String = row.get(1)?;
        let receipt: Value =
            serde_json::from_str(&payload).map_err(|e| HubError::Store(e.to_string()))?;
        if receipt["output_sha256"].as_str() == Some(cited) {
            return Ok(Some((resource, receipt)));
        }
    }
    Ok(None)
}

/// The answer of a served ledger to `receipt_find`: the receipt `--reuse` cites, or null.
pub fn find_reuse(store: &mut Store, cited: &str) -> HubResult<Value> {
    let found = store.read(|conn| find_of(conn, cited))?;
    Ok(match found {
        Some((resource, receipt)) => {
            json!({"ok": true, "resource": resource, "receipt": receipt})
        }
        None => json!({"ok": true, "resource": null, "receipt": null}),
    })
}

/// `hub receipt --row B --tree DIR --reuse SHA`: file a receipt for a row that cites a run already
/// recorded for another row. The cited receipt is judged against `dir` first, so the new receipt
/// can never be born stale; the tree fingerprint, command, exit and output hash are carried over
/// unchanged, and `shared_with` names the row the run is shared with.
pub fn reuse(
    book: &mut Ledger<'_>,
    worker: &str,
    row: &str,
    dir: &Path,
    cited: &str,
    root: Option<&Path>,
) -> HubResult<Value> {
    let name = row_name(row)?;
    book.check_holder(worker, &name)?;
    let Some((resource, receipt)) = book.find(cited)? else {
        return Err(HubError::refused(
            "cited_missing",
            format!(
                "no receipt matches `{cited}`: it is neither a row with a receipt nor an \
                 output_sha256 in the ledger"
            ),
            "record the receipt that proves this tree, then cite its row or output_sha256",
        ));
    };
    let cited_row = resource
        .strip_prefix("row:")
        .unwrap_or(&resource)
        .to_string();
    let dir = dir
        .canonicalize()
        .map_err(|e| HubError::Usage(format!("--tree {}: {e}", dir.display())))?;
    let binding = discover_binding(row, root, Some(&dir))?;
    let actual_repo = tree_repo(&dir);
    check_binding(row, &binding, actual_repo.as_deref(), &command_of(&receipt))?;
    let payload = reuse_payload(&receipt, &cited_row, &dir, actual_repo.as_deref())?;
    let ok = passed(&payload);
    book.put(worker, &name, &payload)?;
    let mut answer = payload;
    answer["ok"] = json!(ok);
    answer["row"] = json!(name);
    answer["note"] = json!(format!(
        "execution shared with row {cited_row}: cited `{cited}`, not re-run"
    ));
    Ok(answer)
}

/// The payload a reused receipt carries: the cited proof, re-judged against `dir` before it is
/// filed. A failed or unauthoritative citation is refused; a citation that does not describe the
/// tree standing at `dir` is refused as stale. The class travels with the proof unchanged.
fn reuse_payload(
    cited: &Value,
    cited_row: &str,
    dir: &Path,
    actual_repo: Option<&str>,
) -> HubResult<Value> {
    if cited["stage"] == json!(PR_DIFF) {
        return Err(HubError::refused(
            "cited_missing",
            "the cited receipt is a pull-request review, not a tree proof to share",
            "cite the tree receipt that proves this directory",
        ));
    }
    check_shape(cited)?;
    if cited["exit"] != json!(0) {
        return Err(HubError::refused(
            "cited_failed",
            format!(
                "the cited receipt's command exited {}: a failed run proves nothing to share",
                cited["exit"]
            ),
            "record a receipt whose command passed, or run it on this tree",
        ));
    }
    if cited["authoritative"] != json!(true) {
        return Err(HubError::refused(
            "cited_unauthoritative",
            "the cited command changed the tree it ran on, so its receipt cannot be shared",
            "run the command on this tree and record a fresh receipt",
        ));
    }
    let mut probe = cited.clone();
    probe["clone"] = json!(dir.display().to_string());
    match judge_in(&Batch::new(), &probe) {
        Ok(()) => {}
        Err(e) if e.code() == "stale_receipt" => {
            return Err(HubError::refused(
                "stale_reuse",
                format!(
                    "the cited receipt proves another tree: its tree_hash is not the tree \
                     standing at {}",
                    dir.display()
                ),
                "run the command on this tree and record its own receipt",
            )
            .with("tree", json!(dir.display().to_string())));
        }
        Err(e) => return Err(e),
    }
    let mut payload = cited.clone();
    payload["clone"] = json!(dir.display().to_string());
    if let Some(repo) = actual_repo {
        payload["repo"] = json!(repo);
    }
    payload["shared_with"] = json!(cited_row);
    payload["class"] = json!(class_of(cited).as_str());
    Ok(payload)
}

/// A receipt whose command ran in a sandbox: the same holder rule, the measurement done by
/// `execute` where the tree's own configuration cannot reach the host. `repo` is the supervisor's
/// trusted repository slug for the task clone, never read from the agent's `.git/config`.
pub fn run_with(
    worker: &str,
    row: &str,
    dir: &Path,
    command: &[String],
    repo: Option<&str>,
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
    let binding = discover_binding(row, None, Some(dir))?;
    check_binding(row, &binding, repo, command)?;
    super::hygiene::check(&json!({"command": command}))?;
    let mut payload = execute().map_err(HubError::Usage)?;
    check_shape(&payload)?;
    // The supervisor names the tree, repository and command; the sandbox only reports the results.
    payload["clone"] = json!(dir.display().to_string());
    payload["command"] = json!(command);
    payload["sandboxed"] = json!(true);
    if let Some(map) = payload.as_object_mut() {
        match repo {
            Some(slug) => {
                map.insert("repo".to_string(), json!(slug.to_ascii_lowercase()));
            }
            None => {
                map.remove("repo");
            }
        }
    }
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
    measure_with(dir, dir, command, &[])
}

/// The same measurement with the command run in `cwd` (GB-682): `--tree docs --cwd <repo>` runs
/// a repository-root script while fingerprinting the docs tree, and every refusal names the
/// directory the command ran in. `scope` limits both fingerprints the same way the receipt does.
fn measure_with(dir: &Path, cwd: &Path, command: &[String], scope: &[String]) -> HubResult<Value> {
    let Some((program, args)) = command.split_first() else {
        return Err(HubError::Usage("give a command after `--`".to_string()));
    };
    let before = snapshot_of(dir, scope)?;
    let out = Command::new(program)
        .args(args)
        .current_dir(cwd)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| HubError::Usage(format!("cannot run {program} in {}: {e}", cwd.display())))?;
    let after = snapshot_of(dir, scope)?;
    let mut output = Sha256::new();
    output.update(out.stdout.len().to_le_bytes());
    output.update(&out.stdout);
    output.update(&out.stderr);
    let exit = out.status.code().unwrap_or(-1);
    // Only the fingerprint decides: a command may fill or clean a build directory, and the
    // exclusion report moves with it, but the delivered tree it proved is unchanged.
    let authoritative =
        before.vcs == after.vcs && before.commit == after.commit && before.tree == after.tree;
    let mut payload = json!({
        "clone": dir.display().to_string(), "cwd": cwd.display().to_string(),
        "vcs": after.vcs, "commit": after.commit,
        "tree_hash": after.tree, "hash_before": before.tree, "command": command, "exit": exit,
        "output_sha256": hex(&output.finalize()), "authoritative": authoritative,
        "excluded": after.excluded.to_json(),
    });
    if after.vcs == VCS_GIT
        && let Some(repo) = tree_repo(dir)
    {
        payload["repo"] = json!(repo);
    }
    Ok(payload)
}

pub(super) fn latest(conn: &Connection, name: &str) -> HubResult<Option<Value>> {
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
#[cfg(test)]
fn judge(receipt: &Value) -> HubResult<()> {
    judge_in(&Batch::new(), receipt)
}

/// Whether the newest receipt of `row` still proves its tree and honours the row's bindings.
pub(super) fn judge_row(row: &str, receipt: &Value) -> HubResult<()> {
    judge_row_in(&Batch::new(), Some(row), None, receipt)
}

/// The same judgement, reading each tree once for the whole run ([`Batch`]).
pub(super) fn judge_in(batch: &Batch, receipt: &Value) -> HubResult<()> {
    judge_row_in(batch, None, None, receipt)
}

/// Judges a receipt against both its tree and, when `row` is given, the repository and command
/// bindings declared on that backlog row (GB-441).
fn judge_row_in(
    batch: &Batch,
    row: Option<&str>,
    root: Option<&Path>,
    receipt: &Value,
) -> HubResult<()> {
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
    let dir = Path::new(&clone);
    let vcs = receipt["vcs"].as_str().unwrap_or(VCS_GIT);
    let scope = scope_of(receipt);
    // Git is not run on the host in a task directory: its configuration is the agent's.
    let sandboxed = receipt["sandboxed"] == json!(true);
    let recorded_repo = receipt["repo"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let live_repo = if !sandboxed && vcs == VCS_GIT {
        tree_repo(dir)
    } else {
        None
    };
    if !sandboxed
        && let Some(expected) = recorded_repo
        && !live_repo
            .as_deref()
            .is_some_and(|got| got.eq_ignore_ascii_case(expected))
    {
        let got = live_repo.as_deref().unwrap_or("none");
        return Err(HubError::refused(
            "wrong_repo",
            format!(
                "the receipt was recorded for repository {expected}, but {} now points to {got}",
                dir.display()
            ),
            again,
        )
        .with("expected_repo", expected)
        .with("actual_repo", got));
    }
    if let Some(row) = row {
        let binding = discover_binding(row, root, Some(dir))?;
        let effective_repo = if sandboxed {
            recorded_repo
        } else {
            recorded_repo.filter(|recorded| {
                live_repo
                    .as_deref()
                    .is_some_and(|got| got.eq_ignore_ascii_case(recorded))
            })
        };
        check_binding(row, &binding, effective_repo, &command_of(receipt))?;
    }
    if !sandboxed && vcs == VCS_GIT && receipt["anchored"] == json!(true) {
        return judge_anchored(dir, receipt, &scope, again);
    }
    let now = if sandboxed {
        crate::isolate::tree_of(dir).map_err(HubError::Usage)?
    } else {
        batch.snapshot(dir, &scope)?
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
    if now.commit == text("commit") && now.tree == text("tree_hash") {
        return Ok(());
    }
    if vcs == VCS_CONTENT {
        return Err(HubError::refused(
            "stale_receipt",
            "the delivered files changed since the receipt",
            again,
        ));
    }
    // A whole-tree proof says only that something moved; the paths that moved are named (GB-663).
    let moved = changed_paths(dir, &text("commit"), &scope).unwrap_or_default();
    let what = if now.commit == text("commit") {
        "the working tree changed"
    } else {
        "HEAD moved"
    };
    let said = if moved.is_empty() {
        format!("{what} since the receipt (commit {})", text("commit"))
    } else {
        format!(
            "{what} since the receipt (commit {}): {}",
            text("commit"),
            listing(&moved)
        )
    };
    Err(HubError::refused("stale_receipt", said, again).with("changed", json!(moved)))
}

/// A receipt anchored to a commit proves every covered path as that commit left it: valid while
/// none of them differs from it, refused with their names when one does. No whole-tree hash is
/// read, so a merge elsewhere on `main` costs nothing and voids nothing.
fn judge_anchored(dir: &Path, receipt: &Value, scope: &[String], again: &str) -> HubResult<()> {
    let commit = receipt["commit"].as_str().unwrap_or_default().to_string();
    if !is_git_tree(dir).unwrap_or(false) {
        return Err(HubError::refused(
            "stale_receipt",
            format!("the tree is no longer a Git checkout that could hold commit {commit}"),
            again,
        ));
    }
    if !holds_commit(dir, &commit) {
        return Err(HubError::refused(
            "stale_receipt",
            format!("commit {commit} is no longer in this checkout, so its proof cannot be read"),
            again,
        )
        .with("commit", json!(commit)));
    }
    let changed = changed_paths(dir, &commit, scope)?;
    if changed.is_empty() {
        return Ok(());
    }
    Err(HubError::refused(
        "stale_receipt",
        format!(
            "{} covered path(s) changed since commit {commit}: {}",
            changed.len(),
            listing(&changed)
        ),
        again,
    )
    .with("changed", json!(changed))
    .with("commit", json!(commit)))
}

/// `stenio hub closable --row R`: the newest receipt of the row, still valid.
pub fn closable(book: &mut Ledger<'_>, row: &str, root: Option<&Path>) -> HubResult<Value> {
    let name = row_name(row)?;
    let Some(receipt) = book.latest(&name)? else {
        return Err(HubError::refused(
            "no_receipt",
            format!("{name} has no replay receipt"),
            "stenio hub receipt --row <ID> --tree <dir> -- <command>",
        ));
    };
    judge_row_in(&Batch::new(), Some(row), root, &receipt)?;
    let mut out = json!({"ok": true, "row": name, "vcs": receipt["vcs"], "commit": receipt["commit"],
        "tree_hash": receipt["tree_hash"], "command": receipt["command"]});
    if receipt["repo"].is_string() {
        out["repo"] = receipt["repo"].clone();
    }
    Ok(out)
}

/// What one row's newest receipt says: the receipt itself when it still proves the row, `None`
/// when there is none at all, or the refusal that leaves this row open.
pub type Verdict = HubResult<Option<Value>>;

/// The per-row verdict behind [`refuse_invalid`]: `Ok(Some(receipt))` a receipt that still proves
/// its row, `Ok(None)` no receipt at all, `Err` a receipt the ledger holds and this engine refuses.
///
/// One ledger read per row, in the order the ids were given, so a caller that closes many rows can
/// leave one row open instead of refusing the batch.
pub fn judge_rows(
    root: Option<&Path>,
    ids: &[String],
) -> HubResult<Option<Vec<(String, Verdict)>>> {
    judge_rows_in(&Batch::new(), root, ids)
}

/// The same per-row verdicts, reading each tree once for every row of one close ([`Batch`]).
pub fn judge_rows_in(
    batch: &Batch,
    root: Option<&Path>,
    ids: &[String],
) -> HubResult<Option<Vec<(String, Verdict)>>> {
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
            Some(receipt) => judge_row_in(batch, Some(id), root, &receipt)
                .map(|()| Some(receipt))
                .map_err(|e| e.with("row", name.clone())),
            None => Ok(None),
        };
        verdicts.push((id.clone(), verdict));
    }
    Ok(Some(verdicts))
}

/// What `backlog close` reads from the ledger: the rows no receipt was found for, the proof
/// each other row carries, in the words the archive keeps, and the rows whose receipt only cites
/// a reference — those close as `provisional` (GB-776).
#[derive(Debug, Default)]
pub struct Gate {
    pub unverified: Vec<String>,
    pub proofs: std::collections::BTreeMap<String, String>,
    /// Rows whose newest receipt is a citation: it names where a claim was written, not that the
    /// acceptance holds.
    pub cited: Vec<String>,
}

/// For `backlog close`: a row that has a receipt in the ledger closes only while it is valid.
/// Returns what the ledger could not prove, or `None` on a machine without a ledger.
pub fn refuse_invalid(root: Option<&Path>, ids: &[String]) -> HubResult<Option<Gate>> {
    refuse_invalid_in(&Batch::new(), root, ids)
}

/// The same gate, reading each tree once for every row of one close ([`Batch`]).
pub fn refuse_invalid_in(
    batch: &Batch,
    root: Option<&Path>,
    ids: &[String],
) -> HubResult<Option<Gate>> {
    let Some(verdicts) = judge_rows_in(batch, root, ids)? else {
        return Ok(None);
    };
    let mut gate = Gate::default();
    for (id, verdict) in verdicts {
        match verdict {
            Ok(Some(receipt)) => {
                if let Some(proof) = proof_of(&receipt) {
                    gate.proofs.insert(id.clone(), proof);
                }
                if class_of(&receipt) == Class::Citation {
                    gate.cited.push(id.clone());
                }
            }
            Ok(None) => gate.unverified.push(id),
            Err(e) => return Err(e),
        }
    }
    Ok(Some(gate))
}

/// Who proved a row, in the archive's words. A receipt a reviewer recorded names both itself and
/// the hand-back it reviewed; a receipt of its own work names one worker and no reviewer.
pub fn proof_of(receipt: &Value) -> Option<String> {
    let reviewer = receipt["reviewer"].as_str()?;
    let of = receipt["reviews"]["worker"].as_str()?;
    let fence = receipt["reviews"]["fence"].as_i64().unwrap_or_default();
    Some(format!(
        "proved by {reviewer} on the hand-back of {of} (fence {fence})"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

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

        let refused = content_snapshot_limited(&dir, 1024, &[]).err();
        assert_eq!(refused.as_ref().map(HubError::code), Some("tree_too_large"));
        let said = refused.as_ref().map(|e| e.to_string()).unwrap_or_default();
        assert!(said.contains("above the 1.0 KiB limit"), "{said}");
        assert!(said.contains("heavy.bin"), "{said}");
        assert!(said.contains("medium.bin"), "{said}");

        // The same tree under a limit it fits still gets its fingerprint.
        let fitted = content_snapshot_limited(&dir, 64 * 1024, &[]);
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
        // The count is the top-level entries of each excluded directory: one read, no walk.
        assert_eq!(first.excluded.files, 2, "{first:?}");

        // An excluded directory is named, never entered: with its only entry unreadable a walk
        // would fail here, and the fingerprint must not.
        let blocked = dir.join("target/debug");
        std::fs::set_permissions(&blocked, std::fs::Permissions::from_mode(0o000))
            .expect("chmod the build entry");
        let seen = snapshot(&dir).expect("an unreadable build entry does not refuse the tree");
        assert_eq!(seen.tree, first.tree);
        std::fs::set_permissions(&blocked, std::fs::Permissions::from_mode(0o755))
            .expect("restore the build entry");

        // A build that rewrites its output does not move the fingerprint of the delivered tree.
        std::fs::write(dir.join("target/debug/blob"), "small").expect("rebuild");
        let rebuilt = snapshot(&dir).expect("after the build");
        assert_eq!(rebuilt.tree, first.tree);
        assert_eq!(rebuilt.excluded.files, first.excluded.files);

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

    /// HEAD as the checkout has it now.
    fn head_of(dir: &Path) -> String {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["rev-parse", "HEAD"])
            .output()
            .expect("git");
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn commit_all(dir: &Path) {
        git_ok(dir, &["add", "-A"]);
        git_ok(dir, &["commit", "-qm", "next"]);
    }

    /// An anchored tree receipt over `scope`, as `run` records one.
    fn anchored(dir: &Path, scope: &[String], commit: &str) -> Value {
        let snapshot = commit_snapshot(dir, commit, scope).expect("commit fingerprint");
        json!({"clone": dir.display().to_string(), "vcs": VCS_GIT, "commit": commit,
            "anchored": true, "scope": scope, "tree_hash": snapshot.tree,
            "output_sha256": "b".repeat(64), "command": ["true"], "exit": 0,
            "authoritative": true})
    }

    #[test]
    fn an_anchored_receipt_survives_an_unrelated_merge_and_names_the_covered_path() {
        let dir = scratch("anchor");
        checkout(&dir);
        let one = head_of(&dir);
        let scope = vec!["a.txt".to_string()];
        let receipt = anchored(&dir, &scope, &one);
        assert!(judge(&receipt).is_ok(), "a fresh anchor must hold");

        // A second pull request lands on main and touches a path the receipt never covered.
        std::fs::write(dir.join("b.txt"), "unrelated\n").expect("b");
        commit_all(&dir);
        assert_ne!(head_of(&dir), one);
        assert!(
            judge(&receipt).is_ok(),
            "an unrelated merge on main voided the proof"
        );

        // The covered path moves: the refusal names it, and only it.
        std::fs::write(dir.join("a.txt"), "changed\n").expect("a");
        let refused = judge(&receipt).expect_err("a changed covered path");
        assert_eq!(refused.code(), "stale_receipt");
        let said = refused.to_string();
        assert!(said.contains("a.txt"), "{said}");
        assert!(!said.contains("b.txt"), "{said}");
        assert_eq!(
            refused.to_json()["changed"],
            json!(["a.txt"]),
            "the refusal does not carry the path it names"
        );

        // An unpublished edit is a change too: the anchor is the commit, not the worktree.
        git_ok(&dir, &["checkout", "-q", "a.txt"]);
        assert!(
            judge(&receipt).is_ok(),
            "restoring the bytes did not restore the proof"
        );
        std::fs::write(dir.join("a.txt"), "dirty\n").expect("dirty");
        let said = judge(&receipt)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(said.contains("a.txt"), "{said}");
    }

    #[test]
    fn the_pending_index_alone_does_not_void_an_anchored_receipt() {
        let dir = scratch("anchor-pending");
        checkout(&dir);
        std::fs::write(
            dir.join("area.md"),
            "---\ntags: [gov]\npending: [GB-1, GB-2]\n---\n# Area\nbody\n",
        )
        .expect("area");
        commit_all(&dir);
        let commit = head_of(&dir);
        let scope = vec!["area.md".to_string()];
        let receipt = anchored(&dir, &scope, &commit);
        assert!(judge(&receipt).is_ok());

        // Closing a row rewrites the index line: the receipt still proves the document.
        std::fs::write(
            dir.join("area.md"),
            "---\ntags: [gov]\npending: [GB-2]\n---\n# Area\nbody\n",
        )
        .expect("closed");
        assert!(judge(&receipt).is_ok(), "a close voided the proof");

        // A change to the body is delivered work and is named.
        std::fs::write(
            dir.join("area.md"),
            "---\ntags: [gov]\npending: [GB-2]\n---\n# Area\nanother body\n",
        )
        .expect("body");
        let said = judge(&receipt)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(said.contains("area.md"), "{said}");
    }

    #[test]
    fn an_explicit_commit_is_refused_when_a_covered_path_is_dirty() {
        let dir = scratch("anchor-dirty");
        checkout(&dir);
        let one = head_of(&dir);
        std::fs::write(dir.join("a.txt"), "uncommitted\n").expect("a");

        // A dirty covered path cannot be anchored: the commit does not hold what the command saw.
        let scope = vec!["a.txt".to_string()];
        let refused =
            anchored_commit(&dir, &scope, Some(&one), &one).expect_err("a dirty covered path");
        assert_eq!(refused.code(), "dirty_scope");
        assert!(refused.to_string().contains("a.txt"), "{refused}");

        // Without `--commit` the same tree stays a proof of the working tree, never of a commit.
        assert_eq!(
            anchored_commit(&dir, &scope, None, &one).expect("no anchor asked"),
            None
        );

        // Committed, it anchors, and a path outside the scope is not its business.
        commit_all(&dir);
        std::fs::write(dir.join("other.txt"), "x\n").expect("other");
        let two = head_of(&dir);
        assert_eq!(
            anchored_commit(&dir, &scope, None, &two).expect("a clean scope anchors"),
            Some(two)
        );
    }

    #[test]
    fn a_scope_limits_a_content_fingerprint_to_the_paths_a_row_touches() {
        let dir = scratch("scope");
        std::fs::create_dir_all(dir.join("notes")).expect("notes");
        std::fs::create_dir_all(dir.join("other")).expect("other");
        std::fs::write(dir.join("notes/note.md"), "one\n").expect("note");
        std::fs::write(dir.join("other/elsewhere.md"), "one\n").expect("elsewhere");
        let scope = vec!["notes".to_string()];
        let first = snapshot_of(&dir, &scope).expect("scoped");

        // An unrelated edit is not covered, so it cannot void the proof.
        std::fs::write(dir.join("other/elsewhere.md"), "two\n").expect("elsewhere");
        assert_eq!(snapshot_of(&dir, &scope).expect("scoped").tree, first.tree);
        // The whole tree still sees it: scoping is the caller's claim, not a blind spot.
        assert_ne!(snapshot(&dir).expect("whole").tree, first.tree);

        // A covered edit is.
        std::fs::write(dir.join("notes/note.md"), "two\n").expect("note");
        assert_ne!(snapshot_of(&dir, &scope).expect("scoped").tree, first.tree);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_glob_scope_matches_inside_and_across_directories() {
        let globs = |patterns: &[&str]| {
            patterns
                .iter()
                .map(|pattern| (*pattern).to_string())
                .collect::<Vec<_>>()
        };
        assert!(in_scope("src/hub/receipt.rs", &globs(&["src/**/*.rs"])));
        assert!(!in_scope("src/hub/receipt.txt", &globs(&["src/**/*.rs"])));
        assert!(in_scope("docs/a/b.md", &globs(&["docs"])));
        assert!(!in_scope("docsy/b.md", &globs(&["docs"])));
        assert!(in_scope("note.md", &globs(&["*.md"])));
        assert!(!in_scope("docs/note.md", &globs(&["*.md"])));
        assert!(in_scope("anything/at/all", &[]));
    }

    #[test]
    fn a_batch_reads_each_tree_once_for_every_row() {
        let dir = scratch("batch");
        std::fs::create_dir_all(dir.join("notes")).expect("notes");
        std::fs::write(dir.join("notes/note.md"), "one\n").expect("note");
        let batch = Batch::new();
        let first = batch.snapshot(&dir, &[]).expect("first");
        for _ in 0..19 {
            assert_eq!(batch.snapshot(&dir, &[]).expect("again").tree, first.tree);
        }
        // Twenty rows, one read: the count is a counter, not a clock.
        assert_eq!(batch.reads(), 1);

        // A second scope is a second question about the same tree, and a second tree is a read.
        batch
            .snapshot(&dir, &["notes".to_string()])
            .expect("scoped");
        assert_eq!(batch.reads(), 2);
        let other = scratch("batch-other");
        batch.snapshot(&other, &[]).expect("other tree");
        assert_eq!(batch.reads(), 3);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&other);
    }

    #[test]
    fn a_command_runs_in_cwd_while_the_tree_stays_the_proof() {
        let root = scratch("cwd");
        std::fs::create_dir_all(root.join("docs")).expect("docs");
        std::fs::write(root.join("docs/page.md"), "one\n").expect("page");
        std::fs::write(root.join("run.sh"), "exit 0\n").expect("script");
        let tree = root.join("docs");
        let command = ["sh".to_string(), "run.sh".to_string()];

        // The script is at the repository root, the tree proved is docs (GB-682).
        let measured = measure_with(&tree, &root, &command, &[]).expect("measure");
        assert_eq!(measured["exit"], json!(0), "{measured}");
        assert_eq!(measured["cwd"], json!(root.display().to_string()));
        assert_eq!(measured["clone"], json!(tree.display().to_string()));
        assert_eq!(measured["authoritative"], json!(true), "{measured}");

        // A command that cannot run names the directory it ran in.
        let missing = ["stenio-no-such-program".to_string()];
        let refused = measure_with(&tree, &root, &missing, &[])
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(refused.contains(&root.display().to_string()), "{refused}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_receipt_is_classified_by_what_its_command_can_prove() {
        let class = |words: &[&str]| {
            let command: Vec<String> = words.iter().map(|word| word.to_string()).collect();
            classify(&command)
        };
        // A citation looks a reference up and exits 0 whether the acceptance holds or not.
        for command in [
            vec!["git", "log", "--grep=GB-776", "--oneline"],
            vec!["git", "show", "abc123"],
            vec!["rg", "-n", "GB-776", "../backlog.md"],
            vec!["gh", "pr", "view", "146"],
            vec!["cat", "governance/doc.md"],
            vec!["cargo", "build"],
            vec!["bash", "scripts/check.sh"],
            vec![],
        ] {
            assert_eq!(class(&command), Class::Citation, "{command:?}");
        }
        // A replay exercises the acceptance: it runs and can fail on it.
        for command in [
            vec!["cargo", "test", "--bin", "stenio"],
            vec!["cargo", "nextest", "run"],
            vec!["python", "-m", "pytest", "-q"],
            vec!["node", "--test"],
            vec!["make", "test"],
            vec!["stenio", "--explain", "RUST-NO-UNWRAP"],
            vec!["stenio", "gate", "--path", "/v"],
            vec!["stenio", "backlog", "verify"],
            vec!["curl", "-fsS", "localhost:8000/health"],
            vec!["GB=1", "sudo", "cargo", "test"],
            vec!["/usr/local/bin/pytest", "-k", "reopen"],
        ] {
            assert_eq!(class(&command), Class::Replay, "{command:?}");
        }
    }

    #[test]
    fn a_stored_class_wins_and_an_old_receipt_is_classified_by_its_command() {
        // A receipt recorded before the class existed: the five closes of GB-776 are this case.
        let old = json!({"command": ["git", "log", "--grep=GB-132", "--oneline"]});
        assert_eq!(class_of(&old), Class::Citation);
        assert_eq!(
            class_of(&json!({"command": ["cargo", "test"]})),
            Class::Replay
        );
        // The stored word is the receipt's own judgement, and it is read back as written.
        let stamped = json!({"command": ["git", "log", "--grep=GB-132"], "class": "replay"});
        assert_eq!(class_of(&stamped), Class::Replay);
        let stamped = json!({"command": ["cargo", "test"], "class": "citation"});
        assert_eq!(class_of(&stamped), Class::Citation);
        // A word no engine wrote names no class, so the command decides.
        let unknown = json!({"command": ["cargo", "test"], "class": "maybe"});
        assert_eq!(class_of(&unknown), Class::Replay);
    }

    /// A ledger with a joined worker holding the named rows, at a fresh scratch directory.
    fn ledger_with(label: &str, rows: &[&str]) -> (Store, String, PathBuf) {
        let dir = scratch(label);
        let mut store = Store::open(&dir.join("hub.db")).expect("ledger");
        let cfg = crate::hub::config::Config::load().expect("config");
        let join = crate::hub::ledger::Join {
            harness: "t".to_string(),
            session: Some(label.to_string()),
            ..crate::hub::ledger::Join::default()
        };
        let worker = crate::hub::ledger::join(&mut store, &cfg, &join).expect("join")["worker"]
            .as_str()
            .expect("worker")
            .to_string();
        let claim = crate::hub::ledger::ClaimRequest {
            worker: worker.clone(),
            resources: rows.iter().map(|row| format!("row:{row}")).collect(),
            ..crate::hub::ledger::ClaimRequest::default()
        };
        crate::hub::ledger::claim(&mut store, &cfg, &claim).expect("claim");
        (store, worker, dir)
    }

    #[test]
    fn a_reused_receipt_carries_the_same_proof_and_names_the_row_it_shared() {
        let (mut store, worker, dir) = ledger_with("reuse-share", &["GB-1", "GB-2"]);
        // The ledger lives in `dir`, so it cannot also be the tree under proof: writing the cited
        // receipt would change the very hash the reuse is checked against.
        let work = dir.join("work");
        std::fs::create_dir_all(&work).expect("work");
        std::fs::write(work.join("note.md"), "one\n").expect("note");
        let measured = measure(&work, &["true".to_string()]).expect("measure");
        record(&mut store, &worker, "GB-1", &measured).expect("record cited");
        let out = reuse(
            &mut Ledger::Local(&mut store),
            &worker,
            "GB-2",
            &work,
            "GB-1",
            None,
        )
        .expect("reuse");

        // The proof is the cited run, not a new one.
        assert_eq!(out["tree_hash"], measured["tree_hash"]);
        assert_eq!(out["command"], measured["command"]);
        assert_eq!(out["exit"], measured["exit"]);
        assert_eq!(out["output_sha256"], measured["output_sha256"]);
        // The marker names the row and the class travels unchanged.
        let cited_row = row_name("GB-1").expect("row");
        let cited_row = cited_row.trim_start_matches("row:");
        assert_eq!(out["shared_with"], json!(cited_row));
        assert_eq!(out["class"], json!(class_of(&measured).as_str()));
        assert!(
            out["note"]
                .as_str()
                .is_some_and(|note| note.contains("GB-1")),
            "{out}"
        );
        let stored = store
            .read(|c| latest(c, &row_name("GB-2").expect("row")))
            .expect("read")
            .expect("stored");
        assert_eq!(stored["shared_with"], json!(cited_row));
        assert_eq!(stored["tree_hash"], measured["tree_hash"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_reused_receipt_is_refused_on_another_tree() {
        let (mut store, worker, dir) = ledger_with("reuse-other", &["GB-1", "GB-2"]);
        std::fs::write(dir.join("note.md"), "one\n").expect("note");
        let measured = measure(&dir, &["true".to_string()]).expect("measure");
        record(&mut store, &worker, "GB-1", &measured).expect("record");
        let other = scratch("reuse-other-tree");
        std::fs::write(other.join("note.md"), "different\n").expect("note");

        let refused = reuse(
            &mut Ledger::Local(&mut store),
            &worker,
            "GB-2",
            &other,
            "GB-1",
            None,
        )
        .expect_err("another tree");
        assert_eq!(refused.code(), "stale_reuse");
        let filed = store
            .read(|c| latest(c, &row_name("GB-2").expect("row")))
            .expect("read");
        assert!(filed.is_none(), "a stale reuse filed a receipt");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&other);
    }

    #[test]
    fn a_reused_receipt_is_refused_when_the_cited_run_failed() {
        let (mut store, worker, dir) = ledger_with("reuse-failed", &["GB-1", "GB-2"]);
        std::fs::write(dir.join("note.md"), "one\n").expect("note");
        let failed = measure(
            &dir,
            &["sh".to_string(), "-c".to_string(), "exit 3".to_string()],
        )
        .expect("measure");
        assert_eq!(failed["exit"], json!(3));
        record(&mut store, &worker, "GB-1", &failed).expect("record");

        let refused = reuse(
            &mut Ledger::Local(&mut store),
            &worker,
            "GB-2",
            &dir,
            "GB-1",
            None,
        )
        .expect_err("a failed citation");
        assert_eq!(refused.code(), "cited_failed");
        let filed = store
            .read(|c| latest(c, &row_name("GB-2").expect("row")))
            .expect("read");
        assert!(filed.is_none(), "a failed reuse filed a receipt");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_normal_receipt_keeps_its_shape_and_has_no_shared_marker() {
        let (mut store, worker, dir) = ledger_with("receipt-normal", &["GB-3"]);
        std::fs::write(dir.join("note.md"), "one\n").expect("note");
        let out = run(
            &mut Ledger::Local(&mut store),
            &worker,
            "GB-3",
            &Proof {
                dir: &dir,
                command: &["true".to_string()],
                stage: None,
                verdict: None,
                spec: None,
                anchor: &Anchor::default(),
            },
        )
        .expect("record a normal receipt");
        assert!(check_shape(&out).is_ok());
        assert!(out.get("shared_with").is_none(), "{out}");
        let stored = store
            .read(|c| latest(c, &row_name("GB-3").expect("row")))
            .expect("read")
            .expect("stored");
        assert!(check_shape(&stored).is_ok());
        assert!(stored.get("shared_with").is_none(), "{stored}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_repo_slug_and_row_bindings_handle_valid_and_malformed_declarations() {
        assert_eq!(
            parse_repo_slug("https://github.com/ceduardorodrig/STENIO-SENTINEL.git").as_deref(),
            Some("ceduardorodrig/stenio-sentinel")
        );
        assert_eq!(
            parse_repo_slug("git@github.com:ceduardorodrig/STENIO-SENTINEL.git").as_deref(),
            Some("ceduardorodrig/stenio-sentinel")
        );
        assert_eq!(
            parse_repo_slug("ssh://git@codeberg.org/Owner/Repo.git").as_deref(),
            Some("owner/repo")
        );
        assert_eq!(parse_repo_slug("/local/bare/repo.git"), None);

        // Handover `Repo owner/name` matches real GB-441 rows; lowercase `repo:` prose does not.
        let handover = "| **GB-441** | Handover: Ready. Repo ceduardorodrig/STENIO-SENTINEL, own clone. | [d](d.md) | 🔴 | open | e | — |";
        let b = parse_binding(handover).expect("handover binding");
        assert_eq!(b.repo.as_deref(), Some("ceduardorodrig/stenio-sentinel"));
        assert_eq!(b.command, None);

        let prose = "| **GB-523** | timed out while holding repo:ceduardorodrig/stenio-sentinel (fence 523) | [d](d.md) | 🟡 | open | e | — |";
        assert_eq!(
            parse_binding(prose).expect("prose binding"),
            RowBinding::default()
        );

        // Explicit `receipt_repo` and `receipt_cmd` in backtick, double-quoted, and single-quoted forms.
        let full = "| **GB-441** | fix receipt_repo=`Owner/App` receipt_cmd=`cargo test --lib hub::receipt` | [d](d.md) | 🔴 | open | e | — |";
        let b = parse_binding(full).expect("full binding");
        assert_eq!(b.repo.as_deref(), Some("owner/app"));
        assert_eq!(
            b.command,
            Some(vec![
                "cargo".to_string(),
                "test".to_string(),
                "--lib".to_string(),
                "hub::receipt".to_string()
            ])
        );

        let quoted =
            r#"| **GB-442** | receipt_cmd: "sh -c \"exit 0\"" | [d](d.md) | 🟡 | open | e | — |"#;
        let b = parse_binding(quoted).expect("quoted binding");
        assert_eq!(
            b.command,
            Some(vec![
                "sh".to_string(),
                "-c".to_string(),
                "exit 0".to_string()
            ])
        );

        // Malformed bindings fail closed instead of silently becoming unbound.
        assert_eq!(
            parse_binding("| **GB-1** | receipt_repo=not-a-slug |")
                .expect_err("invalid repo")
                .code(),
            "invalid_receipt_binding"
        );
        assert_eq!(
            parse_binding("| **GB-1** | receipt_cmd=`` |")
                .expect_err("empty cmd")
                .code(),
            "invalid_receipt_binding"
        );
        assert_eq!(
            parse_binding("| **GB-1** | receipt_cmd=`unclosed |")
                .expect_err("unclosed cmd")
                .code(),
            "invalid_receipt_binding"
        );
    }

    #[test]
    fn an_anchored_receipt_catches_stat_cache_hidden_edits_as_stale_receipt() {
        let dir = scratch("hidden-anchored");
        checkout(&dir);
        let file = dir.join("a.txt");
        touch(&file);
        git_ok(&dir, &["update-index", "--refresh"]);
        let head = head_of(&dir);
        let receipt = anchored(&dir, &[], &head);
        assert!(judge(&receipt).is_ok(), "fresh anchored receipt must pass");

        // Mutation proof 1: same-size edit with restored mtime (git diff misses this via stat cache).
        std::fs::write(&file, "two\n").expect("same-size edit");
        touch(&file);
        let refused = judge(&receipt).expect_err("stat-cache hidden edit must fail");
        assert_eq!(refused.code(), "stale_receipt", "{refused}");
        assert_eq!(refused.to_json()["changed"], json!(["a.txt"]), "{refused}");

        // Restoring original content restores validity.
        std::fs::write(&file, "one\n").expect("restore");
        touch(&file);
        assert!(judge(&receipt).is_ok(), "restored bytes must pass again");

        // Mutation proof 2: core.ignoreStat=true with same-size edit.
        git_ok(&dir, &["config", "core.ignoreStat", "true"]);
        std::fs::write(&file, "two\n").expect("ignoreStat edit");
        let refused = judge(&receipt).expect_err("ignoreStat edit must fail");
        assert_eq!(refused.code(), "stale_receipt", "{refused}");
        assert_eq!(refused.to_json()["changed"], json!(["a.txt"]), "{refused}");
        git_ok(&dir, &["config", "core.ignoreStat", "false"]);
        git_ok(&dir, &["checkout", "-q", "a.txt"]);

        // Mutation proof 3: assume-unchanged on a sibling file is caught even from a subdirectory.
        let sub = dir.join("sub");
        std::fs::create_dir_all(&sub).expect("sub");
        std::fs::write(sub.join("b.txt"), "b\n").expect("b");
        commit_all(&dir);
        git_ok(&dir, &["update-index", "--assume-unchanged", "a.txt"]);
        let refused = snapshot(&sub).expect_err("assume-unchanged in sibling must fail");
        assert_eq!(refused.code(), "hidden_changes", "{refused}");
        git_ok(&dir, &["update-index", "--no-assume-unchanged", "a.txt"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn vault_with_rows(dir: &Path, rows: &[&str]) -> PathBuf {
        let vault = dir.join("vault");
        let gov = vault.join("governance");
        std::fs::create_dir_all(&gov).expect("gov");
        let body = rows.join("\n");
        std::fs::write(
            gov.join("backlog.md"),
            format!(
                "| ID | Item | Ref | Sev | State | Origin | Recurrence |\n\
                 |---|---|---|---|---|---|---|\n{body}\n"
            ),
        )
        .expect("backlog");
        vault
    }

    fn set_origin(dir: &Path, url: &str) {
        let has_origin = git(dir, &["config", "--get", "remote.origin.url"]).is_ok();
        let sub = if has_origin { "set-url" } else { "add" };
        git_ok(dir, &["remote", sub, "origin", url]);
    }

    fn run_bound(
        store: &mut Store,
        worker: &str,
        row: &str,
        work: &Path,
        cmd: &[String],
        vault: &Path,
    ) -> HubResult<Value> {
        let anchor = Anchor {
            queue_root: Some(vault.to_path_buf()),
            ..Anchor::default()
        };
        run(
            &mut Ledger::Local(store),
            worker,
            row,
            &Proof {
                dir: work,
                command: cmd,
                stage: None,
                verdict: None,
                spec: None,
                anchor: &anchor,
            },
        )
    }

    #[test]
    fn a_row_binding_refuses_wrong_repo_and_wrong_command_at_record_and_judge_time() {
        let (mut store, worker, dir) = ledger_with("binding", &["GB-441"]);
        let vault = vault_with_rows(
            &dir,
            &[
                "| **GB-441** | fix. Repo ceduardorodrig/STENIO-SENTINEL, receipt_cmd=`sh -c \"exit 0\"` | [a](a.md) | 🔴 | open | e | — |",
            ],
        );
        let work = dir.join("work");
        std::fs::create_dir_all(&work).expect("work");
        checkout(&work);
        let cmd = vec!["sh".to_string(), "-c".to_string(), "exit 0".to_string()];
        let right_url = "https://github.com/ceduardorodrig/STENIO-SENTINEL.git";
        let wrong_url = "https://github.com/other/repo.git";

        // 1. Checkout without origin remote is refused.
        let refused =
            run_bound(&mut store, &worker, "GB-441", &work, &cmd, &vault).expect_err("no origin");
        assert_eq!(refused.code(), "wrong_repo", "{refused}");

        // 2. Wrong origin remote is refused.
        set_origin(&work, wrong_url);
        let refused = run_bound(&mut store, &worker, "GB-441", &work, &cmd, &vault)
            .expect_err("wrong origin");
        assert_eq!(refused.code(), "wrong_repo", "{refused}");

        // 3. Right origin with `-- true` or prefix-extended command is refused.
        set_origin(&work, right_url);
        for bad_cmd in [
            vec!["true".to_string()],
            vec![
                "sh".to_string(),
                "-c".to_string(),
                "exit 0".to_string(),
                "extra".to_string(),
            ],
        ] {
            let refused = run_bound(&mut store, &worker, "GB-441", &work, &bad_cmd, &vault)
                .expect_err("undeclared command");
            assert_eq!(refused.code(), "wrong_command", "{refused}");
        }

        // 4. Right origin and exact declared command succeeds and records `repo`.
        let recorded = run_bound(&mut store, &worker, "GB-441", &work, &cmd, &vault)
            .expect("matching repo and command");
        assert_eq!(recorded["repo"], json!("ceduardorodrig/stenio-sentinel"));
        let ok = closable(&mut Ledger::Local(&mut store), "GB-441", Some(&vault))
            .expect("closable passes");
        assert_eq!(ok["repo"], json!("ceduardorodrig/stenio-sentinel"));

        // 5. Mutation proof: switching origin after recording turns closable red (`wrong_repo`).
        set_origin(&work, wrong_url);
        let refused = closable(&mut Ledger::Local(&mut store), "GB-441", Some(&vault))
            .expect_err("origin swap must fail");
        assert_eq!(refused.code(), "wrong_repo", "{refused}");
        set_origin(&work, right_url);
        assert!(closable(&mut Ledger::Local(&mut store), "GB-441", Some(&vault)).is_ok());

        // 6. Mutation proof: a forged `-- true` receipt directly in the ledger is refused by closable.
        let mut forged = measure(&work, &["true".to_string()]).expect("forged measure");
        forged["repo"] = json!("ceduardorodrig/stenio-sentinel");
        record(&mut store, &worker, "GB-441", &forged).expect("store forged");
        let refused = closable(&mut Ledger::Local(&mut store), "GB-441", Some(&vault))
            .expect_err("forged true receipt must fail");
        assert_eq!(refused.code(), "wrong_command", "{refused}");

        // 7. Mutation proof: a receipt lacking `repo` is refused for a repo-bound row.
        let mut no_repo = measure(&work, &cmd).expect("measure");
        if let Some(map) = no_repo.as_object_mut() {
            map.remove("repo");
        }
        record(&mut store, &worker, "GB-441", &no_repo).expect("store no_repo");
        let refused = closable(&mut Ledger::Local(&mut store), "GB-441", Some(&vault))
            .expect_err("missing repo field must fail");
        assert_eq!(refused.code(), "wrong_repo", "{refused}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reuse_and_run_rows_enforce_row_repo_and_command_bindings() {
        let (mut store, worker, dir) = ledger_with("binding-reuse", &["GB-1", "GB-2"]);
        let vault = vault_with_rows(
            &dir,
            &[
                "| **GB-1** | unbound row | [a](a.md) | 🟡 | open | e | — |",
                "| **GB-2** | bound row receipt_repo=o/b receipt_cmd=`sh -c \"exit 0\"` | [a](a.md) | 🔴 | open | e | — |",
            ],
        );
        let work = dir.join("work");
        std::fs::create_dir_all(&work).expect("work");
        checkout(&work);
        set_origin(&work, "https://github.com/o/a.git");
        let measured = measure(&work, &["true".to_string()]).expect("measure");
        record(&mut store, &worker, "GB-1", &measured).expect("record GB-1");

        // Reusing GB-1's receipt onto GB-2 is refused for wrong repo, then wrong command.
        for (url, expected_code) in [
            ("https://github.com/o/a.git", "wrong_repo"),
            ("https://github.com/o/b.git", "wrong_command"),
        ] {
            set_origin(&work, url);
            let refused = reuse(
                &mut Ledger::Local(&mut store),
                &worker,
                "GB-2",
                &work,
                "GB-1",
                Some(&vault),
            )
            .expect_err("bound reuse must fail");
            assert_eq!(refused.code(), expected_code, "{refused}");
        }

        // `run_rows` refuses before recording anything for GB-1 or GB-2.
        let refused = run_rows(
            &mut Ledger::Local(&mut store),
            &worker,
            &["GB-1".to_string(), "GB-2".to_string()],
            &Proof {
                dir: &work,
                command: &["true".to_string()],
                stage: None,
                verdict: None,
                spec: None,
                anchor: &Anchor {
                    queue_root: Some(vault),
                    ..Anchor::default()
                },
            },
        )
        .expect_err("run_rows wrong command");
        assert_eq!(refused.code(), "wrong_command", "{refused}");
        assert!(
            store
                .read(|c| latest(c, "row:GB-002"))
                .expect("read")
                .is_none(),
            "refused reuse/run_rows wrote a receipt for GB-002"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sandboxed_receipt_checks_row_binding_and_uses_supervisor_repo() {
        let dir = scratch("sandbox-binding");
        let vault = vault_with_rows(
            &dir,
            &[
                "| **GB-441** | fix receipt_repo=ceduardorodrig/stenio-sentinel receipt_cmd=`cargo test` | [a](a.md) | 🔴 | open | e | — |",
            ],
        );
        let binding = discover_binding("GB-441", Some(&vault), None).expect("binding");
        let good_cmd = vec!["cargo".to_string(), "test".to_string()];
        let bad_cmd = vec!["true".to_string()];

        // Wrong supervisor repo is refused even when command matches.
        let refused = check_binding("GB-441", &binding, Some("other/repo"), &good_cmd)
            .expect_err("wrong repo");
        assert_eq!(refused.code(), "wrong_repo");
        // Missing supervisor repo is refused.
        let refused = check_binding("GB-441", &binding, None, &good_cmd).expect_err("no repo");
        assert_eq!(refused.code(), "wrong_repo");
        // Wrong command is refused even when supervisor repo matches.
        let refused = check_binding(
            "GB-441",
            &binding,
            Some("ceduardorodrig/stenio-sentinel"),
            &bad_cmd,
        )
        .expect_err("wrong command");
        assert_eq!(refused.code(), "wrong_command");
        // Exact repo and exact command pass.
        assert!(
            check_binding(
                "GB-441",
                &binding,
                Some("ceduardorodrig/STENIO-SENTINEL"),
                &good_cmd,
            )
            .is_ok()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
