//! The sandbox holds no ledger token, no forge login and no SSH key. What it needs from them it
//! asks the supervisor, which runs a fixed set of operations outside: the shared ledger, the
//! engine's merge path and the publication of a work branch. Everything else is refused.

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

static SNAPSHOT_SEQ: AtomicU64 = AtomicU64::new(0);

/// Present inside a sandbox only; `stenio hub` forwards to the supervisor when it is set.
pub const ENV: &str = "STENIO_RUN_IPC";
const SOCKET: &str = "broker.sock";
const REQUEST_LIMIT: u64 = 64 * 1024;
const BRANCH_PREFIX: &str = "agent/";

/// Runs a command on a task tree inside a sandbox and returns the receipt of that run.
pub type Receipts = Arc<dyn Fn(&Path, &[String]) -> Result<Value, String> + Send + Sync>;

/// Runs the publish CI checks inside a sandbox on a read-only git bundle of the merged branch.
pub type PublishCheck =
    Arc<dyn Fn(&Path, &str) -> Result<super::publish::CheckReport, String> + Send + Sync>;

#[derive(Clone)]
pub struct Context {
    pub receipts: Option<Receipts>,
    pub publish_check: Option<PublishCheck>,
    /// Source commit OIDs for which publish has already been attempted during this run.
    pub published: Arc<Mutex<Vec<String>>>,
    /// The ledger identity of this run; absent when the run did not join.
    pub worker: Option<String>,
    /// `owner/name` of the task repository.
    pub repo: Option<String>,
    pub work: PathBuf,
    /// The host directory whose backlog queues a run may search.
    pub queues: PathBuf,
    /// Where the run keeps its own bare copy for publication; the sandbox cannot see it.
    pub state: PathBuf,
    /// The network profile this run was started with. A claim of a row of another profile is
    /// refused, so an infrastructure run cannot carry its reach into code work (and a code run
    /// cannot hold infrastructure work without the network it needs).
    pub network: crate::backlog::NetworkProfile,
}

impl Context {
    pub fn was_publish_attempted(&self, head: &str) -> bool {
        self.published
            .lock()
            .is_ok_and(|seen| seen.iter().any(|h| h == head))
    }

    fn record_publish_attempt(&self, head: &str) {
        if let Ok(mut seen) = self.published.lock()
            && !seen.iter().any(|h| h == head)
        {
            seen.push(head.to_string());
        }
    }
}

/// The host command line for a `stenio hub` request from inside, or why it is refused. Only
/// listed subcommands pass: others run commands, write files or read directories on the host.
pub fn vet(args: &[String], ctx: &Context) -> Result<Vec<String>, String> {
    let mut json_wanted = false;
    let mut rest = Vec::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--json" {
            json_wanted = true;
        } else if arg == "--worker" {
            // The run speaks only for itself.
            iter.next();
        } else if arg.starts_with("--worker=") {
        } else if arg == "--from-hook" || arg == "--path" || arg.starts_with("--path=") {
            return Err(format!("{arg} is not available inside a sandbox"));
        } else {
            rest.push(arg.clone());
        }
    }
    let Some(sub) = rest.first().cloned() else {
        return Err("name a hub subcommand".to_string());
    };
    let own = match sub.as_str() {
        "guide" | "status" | "backlog" | "questions" | "merges" => false,
        "claim" | "beat" | "release" | "handback" | "event" | "ask" | "merge" => true,
        _ => {
            return Err(format!(
                "`hub {sub}` is not available inside a sandbox; hand the row back and say why"
            ));
        }
    };
    if sub == "claim" {
        vet_claim(&rest[1..], ctx)?;
    }
    if sub == "merge" {
        let mut named = Vec::new();
        for (i, a) in rest.iter().enumerate() {
            if a == "--repo" {
                named.extend(rest.get(i + 1).cloned());
            } else if let Some(v) = a.strip_prefix("--repo=") {
                named.push(v.to_string());
            }
        }
        if named.is_empty() || named.iter().any(|n| Some(n) != ctx.repo.as_ref()) {
            return Err("a run merges only into its own task repository".to_string());
        }
    }
    // The supervisor, not the sandbox, names the directory of the queues.
    if sub == "backlog" {
        rest.push(format!("--path={}", ctx.queues.display()));
    }
    if own {
        let worker = ctx
            .worker
            .clone()
            .ok_or("this run did not join the ledger")?;
        rest.insert(1, format!("--worker={worker}"));
    }
    if json_wanted {
        rest.insert(1, "--json".to_string());
    }
    Ok(rest)
}

/// Row, tree and command of a `hub receipt` request; the tree is inside the task directory.
pub fn receipt_request(
    args: &[String],
    ctx: &Context,
) -> Result<(String, PathBuf, Vec<String>), String> {
    let split = args
        .iter()
        .position(|a| a == "--")
        .ok_or("give the command after `--`")?;
    let (options, command) = (&args[1..split], args[split + 1..].to_vec());
    let (mut row, mut tree) = (None, None);
    let mut iter = options.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--row" => row = iter.next().cloned(),
            "--tree" => tree = iter.next().cloned(),
            "--worker" => {
                iter.next();
            }
            "--json" => {}
            a if a.starts_with("--row=") => row = Some(a[6..].to_string()),
            a if a.starts_with("--tree=") => tree = Some(a[7..].to_string()),
            a if a.starts_with("--worker=") => {}
            other => return Err(format!("`{other}` is not an option of a receipt here")),
        }
    }
    let row = row.ok_or("give --row")?;
    let tree = tree.ok_or("give --tree")?;
    let tree = if tree == "." {
        ctx.work.clone()
    } else {
        PathBuf::from(tree)
    };
    let work = ctx.work.canonicalize().unwrap_or_else(|_| ctx.work.clone());
    let outside = !tree.starts_with(&ctx.work)
        || tree.components().any(|c| c.as_os_str() == "..")
        || tree
            .canonicalize()
            .is_ok_and(|real| !real.starts_with(work));
    if outside {
        return Err("a receipt covers the task directory of this run".to_string());
    }
    if command.is_empty() {
        return Err("give the command after `--`".to_string());
    }
    Ok((row, tree, command))
}

fn receipt(args: &[String], ctx: &Context) -> Result<Value, String> {
    let (row, tree, command) = receipt_request(args, ctx)?;
    let worker = ctx
        .worker
        .as_deref()
        .ok_or("this run did not join the ledger")?;
    let execute = ctx.receipts.as_ref().ok_or("no receipts in this run")?;
    crate::hub::receipt::run_with(worker, &row, &tree, &command, ctx.repo.as_deref(), || {
        execute(&tree, &command)
    })
    .map_err(|e| e.to_string())
}

fn vet_claim(args: &[String], ctx: &Context) -> Result<(), String> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--ttl" || arg == "--run" {
            iter.next();
            continue;
        }
        if arg.starts_with("--ttl=") || arg.starts_with("--run=") {
            continue;
        }
        if let Some(row) = arg.strip_prefix("row:") {
            // The profile is a property of the run, so a row of another queue cannot be claimed
            // here: it would mix the two profiles, or evade the claim that justified the network.
            let wanted = crate::backlog::network_profile(Some(row));
            if wanted != ctx.network {
                return Err(format!(
                    "this run holds the '{}' network and may not claim '{arg}' (a '{}' row): \
                     start a run with --row {row}",
                    ctx.network.as_str(),
                    wanted.as_str()
                ));
            }
        }
        let tree = arg.strip_prefix("tree:").map(Path::new);
        // A link made inside the task directory must not claim a tree of the host.
        let linked = |t: &Path| {
            let work = ctx.work.canonicalize().unwrap_or_else(|_| ctx.work.clone());
            t.canonicalize().is_ok_and(|real| !real.starts_with(work))
        };
        let fine = arg.starts_with("row:")
            || arg.starts_with("branch:")
            || arg == "fleet:slot"
            || arg
                .strip_prefix("repo:")
                .is_some_and(|r| Some(r) == ctx.repo.as_deref())
            || tree.is_some_and(|t| {
                t.starts_with(&ctx.work)
                    && !t.components().any(|c| c.as_os_str() == "..")
                    && !linked(t)
            });
        if !fine {
            return Err(format!(
                "a sandboxed run may not claim '{arg}' (rows, its own tree and repository, branches, fleet:slot)"
            ));
        }
    }
    Ok(())
}

/// A work branch that cannot be read as an option or a refspec, and is never a protected branch.
pub fn branch_ok(name: &str) -> bool {
    name.strip_prefix(BRANCH_PREFIX).is_some_and(|tail| {
        !tail.is_empty()
            && !tail.contains("..")
            && !tail.ends_with('/')
            && !tail.ends_with(".lock")
            && tail
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._-/".contains(c))
    })
}

/// Files whose change on a pushed branch can run with the repository's secrets.
pub fn publish_blocked(changed: &str) -> Vec<&str> {
    changed
        .lines()
        .filter(|f| f.starts_with(".github/") || *f == ".gitlab-ci.yml")
        .collect()
}

fn run(program: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(program)
        .args(args)
        .current_dir("/")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run {program}: {e}"))?;
    if out.status.success() {
        return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
    }
    Err(format!(
        "{program} {} failed: {}",
        args.first().copied().unwrap_or_default(),
        String::from_utf8_lossy(&out.stderr).trim()
    ))
}

/// The task repository must be self-contained: a redirected git directory or borrowed objects
/// would let the sandbox publish from a repository of the host.
pub fn self_contained(work: &Path) -> bool {
    let git = work.join(".git");
    let real = |p: &Path| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir());
    [git.clone(), git.join("objects"), git.join("refs")]
        .iter()
        .all(|d| real(d))
        && [
            "commondir",
            "objects/info/alternates",
            "objects/info/http-alternates",
        ]
        .iter()
        .all(|f| std::fs::symlink_metadata(git.join(f)).is_err())
        && ["objects", "refs", "packed-refs", "HEAD", "config"]
            .iter()
            .all(|n| no_links(&git.join(n)))
}

/// No symbolic link at or below a path: on the host it would resolve outside the sandbox.
fn no_links(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
        Ok(meta) if meta.is_dir() => std::fs::read_dir(path)
            .is_ok_and(|mut d| d.all(|e| e.is_ok_and(|e| no_links(&e.path())))),
        Ok(meta) => !meta.is_symlink(),
    }
}

pub struct PublishOutcome {
    pub stdout: String,
    pub notes: Vec<String>,
}

pub struct PublishRefusal {
    pub notes: Vec<String>,
    pub reason: String,
}

pub(super) fn format_notes(notes: &[String]) -> String {
    let mut out = String::new();
    for note in notes {
        out.push_str(&format!("publish-gate: {note}\n"));
    }
    out
}

struct TempFile(PathBuf);

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn is_ancestor(bare: &str, ancestor: &str, descendant: &str) -> Result<bool, String> {
    let out = Command::new("git")
        .args([
            "-C",
            bare,
            "merge-base",
            "--is-ancestor",
            ancestor,
            descendant,
        ])
        .current_dir("/")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run git: {e}"))?;
    match out.status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => Err(format!(
            "git merge-base failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )),
    }
}

fn git_identity() -> (String, String) {
    let get = |key: &str, fallback: &str| {
        run("git", &["config", "--global", "--get", key])
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| fallback.to_string())
    };
    (
        get("user.name", "Stenio"),
        get("user.email", "stenio@local"),
    )
}

/// Merges `refs/base` (`origin/main`) into `refs/heads/{branch}` inside the bare repository.
/// Refuses with the conflict summary when the merge does not succeed cleanly.
pub(super) fn merge_base_into_branch(bare: &str, branch: &str) -> Result<String, String> {
    let target = format!("refs/heads/{branch}");
    if is_ancestor(bare, "refs/base", &target)? {
        return Ok("merge origin/main: up to date".to_string());
    }
    let out = Command::new("git")
        .args([
            "-C",
            bare,
            "merge-tree",
            "--write-tree",
            &target,
            "refs/base",
        ])
        .current_dir("/")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run git merge-tree: {e}"))?;
    if !out.status.success() {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let conflicts: Vec<&str> = stdout
            .lines()
            .filter(|l| l.starts_with("CONFLICT"))
            .collect();
        let detail = if !conflicts.is_empty() {
            conflicts.join("\n")
        } else if !stderr.trim().is_empty() {
            stderr.trim().to_string()
        } else {
            stdout.trim().to_string()
        };
        return Err(format!("merge conflict with origin/main:\n{detail}"));
    }
    let tree = String::from_utf8_lossy(&out.stdout)
        .lines()
        .next()
        .unwrap_or_default()
        .trim()
        .to_string();
    if tree.is_empty() {
        return Err("git merge-tree returned no tree object".to_string());
    }
    let (name, email) = git_identity();
    let msg = format!("Merge origin/main into {branch}");
    let commit = Command::new("git")
        .args([
            "-C",
            bare,
            "commit-tree",
            &tree,
            "-p",
            &target,
            "-p",
            "refs/base",
            "-m",
            &msg,
        ])
        .current_dir("/")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_AUTHOR_NAME", &name)
        .env("GIT_AUTHOR_EMAIL", &email)
        .env("GIT_COMMITTER_NAME", &name)
        .env("GIT_COMMITTER_EMAIL", &email)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run git commit-tree: {e}"))?;
    if !commit.status.success() {
        return Err(format!(
            "git commit-tree failed: {}",
            String::from_utf8_lossy(&commit.stderr).trim()
        ));
    }
    let merge_oid = String::from_utf8_lossy(&commit.stdout).trim().to_string();
    run("git", &["-C", bare, "update-ref", &target, &merge_oid])?;
    let short = &merge_oid[..merge_oid.len().min(7)];
    Ok(format!("merge origin/main: merged cleanly ({short})"))
}

fn push_branch(bare: &str, url: &str, branch: &str) -> Result<(), String> {
    let refname = format!("refs/heads/{branch}");
    let push = format!("{refname}:{refname}");
    let remote = run("git", &["-C", bare, "ls-remote", "--heads", url, &refname])?;
    let old_oid = remote
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().next())
        .filter(|s| !s.is_empty());
    if let Some(oid) = old_oid {
        let lease = format!("--force-with-lease={refname}:{oid}");
        run("git", &["-C", bare, "push", "--quiet", &lease, url, &push])?;
    } else {
        run("git", &["-C", bare, "push", "--quiet", url, &push])?;
    }
    Ok(())
}

fn open_or_update_pr(
    repo: &str,
    branch: &str,
    title: &str,
    body: &str,
    explicit_title: bool,
) -> Result<String, String> {
    let repo_arg = format!("--repo={repo}");
    let head = format!("--head={branch}");
    let listed = run(
        "gh",
        &["pr", "list", &repo_arg, &head, "--state=open", "--json=url"],
    )?;
    let existing = serde_json::from_str::<Value>(&listed)
        .ok()
        .and_then(|v| {
            v.as_array()?
                .first()?
                .get("url")?
                .as_str()
                .map(str::to_string)
        })
        .filter(|u| !u.is_empty());
    if let Some(url) = existing {
        if explicit_title || !body.is_empty() {
            let mut args = vec!["pr".to_string(), "edit".to_string(), url.clone(), repo_arg];
            if explicit_title {
                args.push(format!("--title={title}"));
            }
            if !body.is_empty() {
                args.push(format!("--body={body}"));
            }
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            run("gh", &refs)?;
        }
        return Ok(format!("{url}\n"));
    }
    let title_arg = format!("--title={title}");
    let body_arg = format!("--body={body}");
    run(
        "gh",
        &["pr", "create", &repo_arg, &head, &title_arg, &body_arg],
    )
}

/// Pushes a work branch and opens or updates its pull request. Git on the host never runs *in* the
/// task directory, whose configuration and hooks the agent controls: it only fetches from it into
/// the run's own bare repository. Code-executing CI gates run strictly inside a sandbox.
pub(super) fn publish(ctx: &Context, request: &Value) -> Result<PublishOutcome, PublishRefusal> {
    let mut notes = Vec::new();
    let fail = |notes: Vec<String>, reason: String| PublishRefusal { notes, reason };
    let Some(repo) = ctx.repo.as_deref() else {
        return Err(fail(notes, "this run has no task repository".to_string()));
    };
    let field = |k: &str| request[k].as_str().unwrap_or_default();
    let (branch, raw_title, body) = (field("branch"), field("title"), field("body"));
    let auto = request["auto"].as_bool().unwrap_or(false);
    if !branch_ok(branch) {
        return Err(fail(
            notes,
            format!("publish only a branch named {BRANCH_PREFIX}<name>"),
        ));
    }
    if !self_contained(&ctx.work) {
        return Err(fail(
            notes,
            "the task repository borrows from another directory".to_string(),
        ));
    }
    let bare = ctx.state.join("publish.git");
    let bare = bare.display().to_string();
    if !Path::new(&bare).exists()
        && let Err(e) = run("git", &["init", "--quiet", "--bare", &bare])
    {
        return Err(fail(notes, e));
    }
    let url = format!("https://github.com/{repo}.git");
    let spec = format!("+refs/heads/{branch}:refs/heads/{branch}");
    let source = ctx.work.display().to_string();
    if let Err(e) = run(
        "git",
        &["-C", &bare, "fetch", "--quiet", "--no-tags", &source, &spec],
    ) {
        return Err(fail(notes, e));
    }
    let branch_ref = format!("refs/heads/{branch}");
    if let Ok(head_oid) = run("git", &["-C", &bare, "rev-parse", &branch_ref]) {
        ctx.record_publish_attempt(head_oid.trim());
    }
    let explicit_title = !raw_title.is_empty();
    let title = if explicit_title {
        raw_title.to_string()
    } else {
        run(
            "git",
            &["-C", &bare, "log", "-1", "--format=%s", &branch_ref],
        )
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_default()
    };
    if title.is_empty() {
        return Err(fail(notes, "give --title".to_string()));
    }
    if let Err(e) = run(
        "git",
        &[
            "-C",
            &bare,
            "fetch",
            "--quiet",
            "--no-tags",
            &url,
            "+HEAD:refs/base",
        ],
    ) {
        return Err(fail(notes, e));
    }
    if auto {
        match is_ancestor(&bare, &branch_ref, "refs/base") {
            Ok(true) => {
                notes.push("auto-publish: skipped (no commits ahead of origin/main)".to_string());
                return Ok(PublishOutcome {
                    stdout: String::new(),
                    notes,
                });
            }
            Ok(false) => {}
            Err(e) => return Err(fail(notes, e)),
        }
    }
    match merge_base_into_branch(&bare, branch) {
        Ok(note) => notes.push(note),
        Err(e) => return Err(fail(notes, e)),
    }
    let range = format!("refs/base...{branch_ref}");
    let changed = match run(
        "git",
        &["-C", &bare, "diff", "--no-renames", "--name-only", &range],
    ) {
        Ok(c) => c,
        Err(e) => return Err(fail(notes, e)),
    };
    let blocked = publish_blocked(&changed);
    if !blocked.is_empty() {
        return Err(fail(
            notes,
            format!(
                "the branch changes CI definitions ({}): the owner publishes that",
                blocked.join(", ")
            ),
        ));
    }
    let Some(check) = ctx.publish_check.as_ref() else {
        return Err(fail(
            notes,
            "no publish check sandbox is configured".to_string(),
        ));
    };
    let seq = SNAPSHOT_SEQ.fetch_add(1, Ordering::Relaxed);
    let snapshot_path = ctx.state.join(format!(
        "publish-snapshot-{}-{seq}.bundle",
        std::process::id()
    ));
    let snapshot_arg = snapshot_path.display().to_string();
    let _snapshot_guard = TempFile(snapshot_path.clone());
    if let Err(e) = run(
        "git",
        &[
            "-C",
            &bare,
            "bundle",
            "create",
            "--quiet",
            &snapshot_arg,
            &branch_ref,
        ],
    ) {
        return Err(fail(notes, e));
    }
    match check(&snapshot_path, branch) {
        Ok(report) => {
            notes.extend(report.notes);
            if !report.ok {
                return Err(fail(
                    notes,
                    report
                        .error
                        .unwrap_or_else(|| "publish check failed".to_string()),
                ));
            }
        }
        Err(e) => return Err(fail(notes, e)),
    }
    if let Err(e) = push_branch(&bare, &url, branch) {
        return Err(fail(notes, e));
    }
    match open_or_update_pr(repo, branch, &title, body, explicit_title) {
        Ok(stdout) => Ok(PublishOutcome { stdout, notes }),
        Err(e) => Err(fail(notes, e)),
    }
}

fn answer(code: i32, stdout: &str, stderr: &str) -> Value {
    json!({"code": code, "stdout": stdout, "stderr": stderr})
}

fn handle(request: &Value, ctx: &Context) -> Value {
    if request["publish"].is_object() {
        return match publish(ctx, &request["publish"]) {
            Ok(out) => answer(0, &out.stdout, &format_notes(&out.notes)),
            Err(refusal) => answer(
                1,
                "",
                &format!(
                    "{}refused: {}\n",
                    format_notes(&refusal.notes),
                    refusal.reason
                ),
            ),
        };
    }
    let args: Vec<String> = request["hub"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|a| a.as_str().map(str::to_string))
        .collect();
    if args.first().map(String::as_str) == Some("join") {
        return match &ctx.worker {
            Some(w) => answer(0, &format!("{}\n", json!({"ok": true, "worker": w})), ""),
            None => answer(1, "", "refused: this run did not join the ledger\n"),
        };
    }
    if args.first().map(String::as_str) == Some("receipt") {
        return match receipt(&args, ctx) {
            Ok(done) => answer(
                i32::from(done["ok"] != json!(true)),
                &format!("{done}\n"),
                "",
            ),
            Err(e) => answer(1, "", &format!("refused: {e}\n")),
        };
    }
    let argv = match vet(&args, ctx) {
        Ok(argv) => argv,
        Err(e) => return answer(1, "", &format!("refused: {e}\n")),
    };
    let ran = std::env::current_exe().and_then(|exe| {
        Command::new(exe)
            .arg("hub")
            .args(&argv)
            .current_dir("/")
            .stdin(Stdio::null())
            .output()
    });
    match ran {
        Ok(out) => answer(
            out.status.code().unwrap_or(1),
            &String::from_utf8_lossy(&out.stdout),
            &String::from_utf8_lossy(&out.stderr),
        ),
        Err(e) => answer(
            3,
            "",
            &format!("the supervisor cannot run the engine: {e}\n"),
        ),
    }
}

fn serve_one(
    mut stream: UnixStream,
    ctx: &Context,
    log: &(dyn Fn(&Value, &Value) + Send + Sync),
) -> std::io::Result<()> {
    let mut line = String::new();
    BufReader::new((&stream).take(REQUEST_LIMIT)).read_line(&mut line)?;
    let request: Value = serde_json::from_str(&line).unwrap_or_default();
    let reply = handle(&request, ctx);
    log(&request, &reply);
    writeln!(stream, "{reply}")
}

/// Receives each request and its reply, for the audit.
pub type Log = Arc<dyn Fn(&Value, &Value) + Send + Sync>;

/// Supervisor side: one request per connection, one at a time.
pub fn serve(ipc: &Path, ctx: Context, log: Log) -> std::io::Result<()> {
    let listener = UnixListener::bind(ipc.join(SOCKET))?;
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            if let Err(e) = serve_one(stream, &ctx, log.as_ref()) {
                eprintln!("stenio run: request failed: {e}");
            }
        }
    });
    Ok(())
}

/// Sandbox side: sends one request, prints the answer and returns its exit code.
pub fn ask(ipc: &str, request: &Value) -> i32 {
    let reply = UnixStream::connect(Path::new(ipc).join(SOCKET)).and_then(|mut s| {
        writeln!(s, "{request}")?;
        let mut text = String::new();
        s.read_to_string(&mut text)?;
        Ok(text)
    });
    let parsed = reply
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok());
    let Some(reply) = parsed else {
        eprintln!("the supervisor of this run did not answer; claim nothing");
        return 3;
    };
    print!("{}", reply["stdout"].as_str().unwrap_or_default());
    eprint!("{}", reply["stderr"].as_str().unwrap_or_default());
    reply["code"]
        .as_i64()
        .and_then(|c| i32::try_from(c).ok())
        .unwrap_or(1)
}
