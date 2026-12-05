//! GB-683: a version bump is one command.
//!
//! Three files must name the same version, and a bump that forgets the third one only fails in CI
//! (`tests/release_tracks.rs`): `Cargo.toml` (`[package] version`), the `stenio-sentinel` entry of
//! `Cargo.lock`, and the default of the `stenio-check` action
//! (`VERSION="${INPUT_VERSION:-vX.Y.Z}"`). `release-bump` writes the three together, refuses
//! before writing when another tracked file still names the old version, refuses a version that
//! does not move forward, commits, and opens the pull request. Running it twice with the same
//! version writes nothing and exits 0.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use clap::Parser;

/// The crate whose `Cargo.lock` entry moves with the manifest.
pub const CRATE: &str = "stenio-sentinel";

/// The files a bump writes, relative to the repository root. Nothing else is touched.
pub const MANIFESTS: [&str; 3] = [
    "Cargo.toml",
    "Cargo.lock",
    ".github/actions/stenio-check/action.yml",
];

/// Largest tracked file the disagreement scan reads; anything bigger is not a version pin.
const SCAN_LIMIT: u64 = 4 * 1024 * 1024;

#[derive(Parser, Debug)]
#[command(
    name = "stenio release-bump",
    about = "Move Cargo.toml, Cargo.lock and the stenio-check action default to one version, commit, and open the pull request",
    after_help = "One bump, three files: Cargo.toml ([package] version), Cargo.lock (the\nstenio-sentinel entry) and .github/actions/stenio-check/action.yml\n(VERSION=\"${INPUT_VERSION:-vX.Y.Z}\"). Before writing anything it refuses when another tracked\nfile still names the old version (target/, .git/ and CHANGELOG* are not read) and when --to does\nnot move forward. The same version on all three is a no-op that exits 0. A dry run prints the\nthree diffs.\nExit codes: 0 done or nothing to do, 1 refused, 2 usage."
)]
struct BumpArgs {
    /// Version to move to, three numeric parts and greater than the current one (X.Y.Z)
    #[arg(long, value_name = "X.Y.Z")]
    to: String,

    /// Engine checkout to bump (default: .)
    #[arg(long, default_value = ".")]
    path: PathBuf,

    /// Print the three diffs and write nothing
    #[arg(long)]
    dry_run: bool,

    /// Commit only: no push and no pull request (a rehearsal, or a test)
    #[arg(long)]
    no_pr: bool,
}

/// A version as the three numbers a bump compares. A suffix (`-rc1`) is not accepted: the tag and
/// the action default are built by concatenation, and a suffix would need a second rule.
pub fn parse_version(text: &str) -> Option<(u64, u64, u64)> {
    let parts: Vec<&str> = text.trim().split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let number = |part: &str| -> Option<u64> {
        if part.is_empty() || !part.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        part.parse().ok()
    };
    Some((number(parts[0])?, number(parts[1])?, number(parts[2])?))
}

/// The version of the `[package]` table: the first `version = "…"` line after `[package]`.
pub fn manifest_version(text: &str) -> Option<String> {
    let mut inside = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            inside = line == "[package]";
            continue;
        }
        if inside
            && let Some(rest) = line.strip_prefix("version")
            && let Some(rest) = rest.trim_start().strip_prefix('=')
        {
            return Some(rest.trim().trim_matches('"').to_string());
        }
    }
    None
}

/// The version of the `stenio-sentinel` block of `Cargo.lock`.
pub fn lock_version(text: &str) -> Option<String> {
    let wanted = format!("name = \"{CRATE}\"");
    let mut inside = false;
    for line in text.lines() {
        let line = line.trim();
        if line == "[[package]]" {
            inside = false;
            continue;
        }
        if line == wanted {
            inside = true;
            continue;
        }
        if inside
            && let Some(rest) = line.strip_prefix("version")
            && let Some(rest) = rest.trim_start().strip_prefix('=')
        {
            return Some(rest.trim().trim_matches('"').to_string());
        }
    }
    None
}

/// The version the action serves by default: the `vX.Y.Z` after `INPUT_VERSION:-`.
pub fn action_version(text: &str) -> Option<String> {
    let marker = "INPUT_VERSION:-v";
    let start = text.find(marker)? + marker.len();
    let rest = &text[start..];
    let end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+')))
        .unwrap_or(rest.len());
    let found = &rest[..end];
    (!found.is_empty()).then(|| found.to_string())
}

/// Whether `text` names `version` as a whole token: `15.9.1` and `5.9.10` do not name `5.9.1`.
pub fn names_version(text: &str, version: &str) -> bool {
    if version.is_empty() {
        return false;
    }
    let glued = |c: Option<char>| c.is_some_and(|c| c.is_ascii_digit() || c == '.');
    let mut from = 0;
    while let Some(at) = text[from..].find(version) {
        let start = from + at;
        let end = start + version.len();
        if !glued(text[..start].chars().next_back()) && !glued(text[end..].chars().next()) {
            return true;
        }
        from = end;
    }
    false
}

/// The `[package] version` line moved to `new`, every other line unchanged.
fn bump_manifest(text: &str, old: &str, new: &str) -> Option<String> {
    let wanted = format!("version = \"{old}\"");
    let mut inside = false;
    let mut out: Vec<String> = Vec::new();
    let mut done = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            inside = trimmed == "[package]";
        }
        if inside && !done && trimmed == wanted {
            out.push(line.replacen(&wanted, &format!("version = \"{new}\""), 1));
            done = true;
            continue;
        }
        out.push(line.to_string());
    }
    done.then(|| trailing_newline(text, out.join("\n")))
}

/// The `version` line of the crate block in `Cargo.lock` moved to `new`.
fn bump_lock(text: &str, old: &str, new: &str) -> Option<String> {
    let wanted_name = format!("name = \"{CRATE}\"");
    let wanted = format!("version = \"{old}\"");
    let mut inside = false;
    let mut done = false;
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed == "[[package]]" {
            inside = false;
        } else if trimmed == wanted_name {
            inside = true;
        } else if inside && !done && trimmed == wanted {
            out.push(line.replacen(&wanted, &format!("version = \"{new}\""), 1));
            done = true;
            inside = false;
            continue;
        }
        out.push(line.to_string());
    }
    done.then(|| trailing_newline(text, out.join("\n")))
}

/// The action default moved to `v<new>`.
fn bump_action(text: &str, old: &str, new: &str) -> Option<String> {
    let wanted = format!("INPUT_VERSION:-v{old}");
    let replacement = format!("INPUT_VERSION:-v{new}");
    text.contains(&wanted)
        .then(|| text.replacen(&wanted, &replacement, 1))
}

/// The engine writes whole files; a file that ended with a newline keeps it.
fn trailing_newline(before: &str, after: String) -> String {
    if before.ends_with('\n') && !after.ends_with('\n') {
        return format!("{after}\n");
    }
    after
}

/// One file the bump rewrites.
struct Rewrite {
    rel: &'static str,
    before: String,
    after: String,
}

impl Rewrite {
    fn changes(&self) -> bool {
        self.before != self.after
    }
}

/// What a bump would do, decided before a single byte is written.
struct Plan {
    old: String,
    new: String,
    rewrites: Vec<Rewrite>,
    root: PathBuf,
}

fn read(root: &Path, rel: &str) -> Result<String, String> {
    let path = root.join(rel);
    fs::read_to_string(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))
}

fn git(root: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new("git")
        .current_dir(root)
        .args(["-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"])
        .args(args)
        .output()
        .map_err(|e| format!("cannot run git {}: {e}", args.join(" ")))?;
    if !out.status.success() {
        return Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim_end().to_string())
}

fn git_ok(root: &Path, args: &[&str]) -> bool {
    Command::new("git")
        .current_dir(root)
        .args(args)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Files the disagreement scan does not read: build output, the VCS internals, and the changelog,
/// which is append-only and keeps the version it records.
fn skipped(rel: &str) -> bool {
    let name = rel.rsplit('/').next().unwrap_or(rel);
    rel.starts_with("target/")
        || rel.contains("/target/")
        || rel.starts_with(".git/")
        || name.starts_with("CHANGELOG")
}

/// Every tracked file outside the three manifests that still names `old`, as `path:line: text`.
fn disagreement(root: &Path, old: &str) -> Result<Vec<String>, String> {
    let listed = git(root, &["ls-files", "-z"])?;
    let mut hits: Vec<String> = Vec::new();
    for rel in listed.split('\0').filter(|rel| !rel.is_empty()) {
        if MANIFESTS.contains(&rel) || skipped(rel) {
            continue;
        }
        let path = root.join(rel);
        let big = fs::metadata(&path)
            .map(|m| m.len() > SCAN_LIMIT)
            .unwrap_or(true);
        if big {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        if !names_version(&text, old) {
            continue;
        }
        for (index, line) in text.lines().enumerate() {
            if names_version(line, old) {
                let shown: String = line.trim().chars().take(120).collect();
                hits.push(format!("{rel}:{}: {shown}", index + 1));
            }
        }
    }
    Ok(hits)
}

/// Decides the bump. Nothing is written here, so every refusal happens before the first write.
fn plan(root: &Path, to: &str) -> Result<Option<Plan>, String> {
    let target = parse_version(to)
        .ok_or_else(|| format!("--to {to}: expected three numeric parts (X.Y.Z)"))?;
    let manifest = read(root, MANIFESTS[0])?;
    let old = manifest_version(&manifest)
        .ok_or_else(|| format!("{}: no [package] version", MANIFESTS[0]))?;
    let current = parse_version(&old)
        .ok_or_else(|| format!("{}: version \"{old}\" is not X.Y.Z", MANIFESTS[0]))?;
    if target < current {
        return Err(format!(
            "--to {to} does not move forward: the manifest already says {old}"
        ));
    }
    let lock = read(root, MANIFESTS[1])?;
    let action = read(root, MANIFESTS[2])?;
    let lock_now =
        lock_version(&lock).ok_or_else(|| format!("{}: no {CRATE} entry", MANIFESTS[1]))?;
    let action_now = action_version(&action)
        .ok_or_else(|| format!("{}: no INPUT_VERSION default", MANIFESTS[2]))?;
    // The three must agree today, otherwise "the old version" is not one string and the scan
    // below would judge a state that no bump created.
    if lock_now != old || action_now != old {
        return Err(format!(
            "the three files disagree before the bump: {} says {old}, {} says {lock_now}, {} says v{action_now}; bump from the version they share (repair by hand) and run again",
            MANIFESTS[0], MANIFESTS[1], MANIFESTS[2]
        ));
    }
    if old == to {
        return Ok(None);
    }
    let rewrites = vec![
        Rewrite {
            rel: MANIFESTS[0],
            before: manifest.clone(),
            after: bump_manifest(&manifest, &old, to).ok_or_else(|| {
                format!("{}: the version line could not be rewritten", MANIFESTS[0])
            })?,
        },
        Rewrite {
            rel: MANIFESTS[1],
            before: lock.clone(),
            after: bump_lock(&lock, &old, to).ok_or_else(|| {
                format!(
                    "{}: the {CRATE} version line could not be rewritten",
                    MANIFESTS[1]
                )
            })?,
        },
        Rewrite {
            rel: MANIFESTS[2],
            before: action.clone(),
            after: bump_action(&action, &old, to).ok_or_else(|| {
                format!(
                    "{}: the action default could not be rewritten",
                    MANIFESTS[2]
                )
            })?,
        },
    ];
    Ok(Some(Plan {
        old,
        new: to.to_string(),
        rewrites,
        root: root.to_path_buf(),
    }))
}

/// The three diffs of a dry run, from a temporary copy on each side so the checkout is untouched.
fn diffs(plan: &Plan) -> Result<String, String> {
    let base = std::env::temp_dir().join(format!("stenio-release-bump-{}", std::process::id()));
    fs::create_dir_all(&base).map_err(|e| format!("cannot create {}: {e}", base.display()))?;
    let mut shown = String::new();
    for rewrite in plan.rewrites.iter().filter(|r| r.changes()) {
        let before = base.join("a").join(rewrite.rel);
        let after = base.join("b").join(rewrite.rel);
        for path in [&before, &after] {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
            }
        }
        fs::write(&before, &rewrite.before)
            .map_err(|e| format!("cannot write {}: {e}", before.display()))?;
        fs::write(&after, &rewrite.after)
            .map_err(|e| format!("cannot write {}: {e}", after.display()))?;
        // From the temporary root the two sides read as `a/<path>` and `b/<path>`.
        let out = Command::new("git")
            .current_dir(&base)
            .args(["diff", "--no-index", "--no-color", "--no-prefix"])
            .arg(format!("a/{}", rewrite.rel))
            .arg(format!("b/{}", rewrite.rel))
            .output()
            .map_err(|e| format!("cannot run git diff: {e}"))?;
        // `--no-index` exits 1 when the files differ, which is the expected case.
        if out.stdout.is_empty() && !out.status.success() && out.status.code() != Some(1) {
            return Err(format!(
                "git diff {}: {}",
                rewrite.rel,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        shown.push_str(&String::from_utf8_lossy(&out.stdout));
    }
    let _ = fs::remove_dir_all(&base);
    Ok(shown)
}

/// The branch the bump commits on: the current one, or `chore/release-X.Y.Z` when it stands on
/// the default branch (a bump is always its own pull request).
fn branch_for(root: &Path, version: &str) -> Result<String, String> {
    let current = git(root, &["rev-parse", "--abbrev-ref", "HEAD"])?;
    if !matches!(current.as_str(), "HEAD" | "main" | "master") {
        return Ok(current);
    }
    let name = format!("chore/release-{version}");
    if git_ok(
        root,
        &[
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("refs/heads/{name}"),
        ],
    ) {
        git(root, &["switch", "--quiet", &name])?;
    } else {
        git(root, &["switch", "--quiet", "-c", &name])?;
    }
    Ok(name)
}

fn default_branch(root: &Path) -> String {
    git(
        root,
        &[
            "symbolic-ref",
            "--quiet",
            "--short",
            "refs/remotes/origin/HEAD",
        ],
    )
    .map(|out| out.trim_start_matches("origin/").to_string())
    .unwrap_or_else(|_| "main".to_string())
}

fn title(version: &str) -> String {
    format!("chore(release): {version}")
}

fn body(plan: &Plan) -> String {
    format!(
        "`stenio release-bump --to {}` moves the three files a release must agree on, from {}:\n\n- `{}` (`[package] version`)\n- `{}` (the `{CRATE}` entry)\n- `{}` (the `stenio-check` action default, `VERSION=\"${{INPUT_VERSION:-v{}}}\"`)\n\nThe command refuses to write when another tracked file still names the old version, and a second\nrun with the same version is a no-op. GB-683.",
        plan.new, plan.old, MANIFESTS[0], MANIFESTS[1], MANIFESTS[2], plan.new
    )
}

/// Writes the three files, stages exactly them, and commits.
fn commit(plan: &Plan, branch: &str) -> Result<String, String> {
    for rewrite in plan.rewrites.iter().filter(|r| r.changes()) {
        let path = plan.root.join(rewrite.rel);
        fs::write(&path, &rewrite.after)
            .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    }
    let mut add = Command::new("git");
    add.current_dir(&plan.root)
        .args(["add", "--"])
        .args(MANIFESTS);
    let out = add
        .output()
        .map_err(|e| format!("cannot run git add: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git add failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let message = format!("{}\n\n{}", title(&plan.new), body(plan));
    let mut args: Vec<&str> = vec!["commit", "--no-gpg-sign", "-m", &message, "--"];
    args.extend(MANIFESTS);
    git(&plan.root, &args)?;
    let short = git(&plan.root, &["rev-parse", "--short", "HEAD"])?;
    println!(
        "stenio release-bump: {} -> {} on {branch}",
        plan.old, plan.new
    );
    println!("stenio release-bump: committed {short}");
    Ok(short)
}

/// Pushes the branch and opens the pull request; an existing pull request for that branch is the
/// same success a second time.
fn open_pr(plan: &Plan, branch: &str) -> Result<String, String> {
    git(&plan.root, &["push", "--quiet", "-u", "origin", branch])?;
    let out = Command::new("gh")
        .current_dir(&plan.root)
        .args([
            "pr",
            "create",
            "--head",
            branch,
            "--base",
            &default_branch(&plan.root),
            "--title",
            &title(&plan.new),
            "--body",
            &body(plan),
        ])
        .output()
        .map_err(|e| format!("cannot run gh pr create: {e}"))?;
    let said = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if out.status.success() {
        return Ok(said);
    }
    let error = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if error.contains("already exists") {
        return Ok(format!("pull request already open for {branch}"));
    }
    Err(format!("gh pr create failed: {error}"))
}

/// Prints the refusal and returns the exit code for it.
fn refuse(said: &str) -> i32 {
    eprintln!("stenio release-bump: {said}");
    1
}

pub fn run_cli(argv: &[String]) -> i32 {
    let a: BumpArgs = match crate::util::parse_cli(argv) {
        Ok(a) => a,
        Err(code) => return code,
    };
    let root = match git(&a.path, &["rev-parse", "--show-toplevel"]) {
        Ok(top) => PathBuf::from(top),
        Err(e) => {
            return refuse(&format!("{}: {e}", a.path.display()));
        }
    };
    let plan = match plan(&root, &a.to) {
        Ok(Some(plan)) => plan,
        Ok(None) => {
            println!(
                "stenio release-bump: already at {} in {}; nothing to do",
                a.to,
                MANIFESTS.join(", ")
            );
            return 0;
        }
        Err(e) => return refuse(&e),
    };
    match disagreement(&root, &plan.old) {
        Ok(hits) if !hits.is_empty() => {
            eprintln!(
                "stenio release-bump: refused, {} other tracked file(s) still name {}:",
                hits.len(),
                plan.old
            );
            for hit in &hits {
                eprintln!("  {hit}");
            }
            eprintln!(
                "stenio release-bump: nothing written; move those pins to {} first (CHANGELOG* is not read)",
                plan.new
            );
            return 1;
        }
        Ok(_) => {}
        Err(e) => return refuse(&e),
    }
    if a.dry_run {
        return match diffs(&plan) {
            Ok(shown) => {
                print!("{shown}");
                println!(
                    "stenio release-bump --dry-run: {} -> {} in {}; nothing written",
                    plan.old,
                    plan.new,
                    plan.rewrites.iter().filter(|r| r.changes()).count()
                );
                0
            }
            Err(e) => refuse(&e),
        };
    }
    let branch = match branch_for(&root, &plan.new) {
        Ok(branch) => branch,
        Err(e) => return refuse(&e),
    };
    if let Err(e) = commit(&plan, &branch) {
        return refuse(&e);
    }
    if a.no_pr {
        println!("stenio release-bump: --no-pr: {branch} is committed and not pushed");
        return 0;
    }
    match open_pr(&plan, &branch) {
        Ok(said) => {
            println!("stenio release-bump: {said}");
            0
        }
        Err(e) => refuse(&e),
    }
}
