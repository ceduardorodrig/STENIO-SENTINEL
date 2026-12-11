//! `stenio release-engine` (GB-034): one deterministic pass from a tag to both hosts.
//!
//! Replaces the hand-typed release sequence: local tag, origin tag, CI/Docker/Release runs,
//! release build, install with a rollback copy, kuaray image retag/pull/up and version parity,
//! the rollout of the binary to every declared target (see [`crate::rollout`]), then the engine self-test and the two delivery scopes. Every step prints one PASS/FAIL/SKIP
//! line and the command exits non-zero on any FAIL. Commands are argv vectors (never a shell),
//! every value is validated first, and the [`Runner`] trait keeps the sequence testable offline.
//!
//! `--auto` closes the last manual stop before that sequence: it derives the tag from
//! `Cargo.toml`, proves the seven preconditions from the repository state (clean tree, default
//! branch, `HEAD` = origin, version already bumped, tag absent here and on the remote, commits to
//! release, green main), prints the whole plan and only then creates and pushes an annotated tag.
//! It refuses by naming the precondition that failed; without `--yes` it prints the plan and
//! touches nothing. The level of the bump (major/minor/patch) is a judgement and stays in the
//! pull request — the engine never guesses it.

use clap::Parser;
use serde_json::Value;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::rollout;
use crate::verify_release::{Out, safe};

const DEFAULT_IMAGE_REPO: &str = "ghcr.io/ceduardorodrig/stenio-sentinel";
/// The three workflows GitHub must conclude successfully for a release tag.
const REQUIRED_RUNS: usize = 3;
/// The workflows that must conclude successfully on the branch *before* a tag exists: `ci.yml`
/// (push to main) and `docker.yml` (push to main). `release.yml` only runs for the tag, so it is
/// the third run of [`REQUIRED_RUNS`] after `--auto` pushes.
const MAIN_RUNS: usize = 2;

#[derive(Parser, Debug, Clone)]
#[command(
    name = "stenio release-engine",
    about = "Waits for CI, installs the engine with a rollback copy and redeploys the kuaray container (PASS/FAIL per step)"
)]
struct RelArgs {
    #[arg(
        long,
        default_value = "",
        help = "Release tag, e.g. v4.18.0 (with --auto: derived from Cargo.toml when omitted)"
    )]
    tag: String,
    #[arg(
        long,
        help = "Derive the tag from Cargo.toml and create/push it when absent, after proving every precondition from the repository state"
    )]
    auto: bool,
    #[arg(
        long,
        requires = "auto",
        help = "Act: create and push the tag (without it --auto prints the plan and touches nothing)"
    )]
    yes: bool,
    #[arg(
        long,
        default_value = "origin",
        help = "Remote the tag is pushed to and compared against"
    )]
    remote: String,
    #[arg(
        long,
        default_value = "main",
        help = "Branch whose HEAD is released; HEAD must equal <remote>/<branch>"
    )]
    branch: String,
    #[arg(
        long,
        default_value = ".",
        help = "Engine repository, checked out at the tag"
    )]
    repo: PathBuf,
    #[arg(long, default_value = "kuaray")]
    host: String,
    #[arg(long, default_value = "miracena-stenio")]
    container: String,
    #[arg(long, default_value = "/srv/data/miracena")]
    compose_dir: String,
    #[arg(long, default_value = "stenio")]
    service: String,
    #[arg(long, default_value = DEFAULT_IMAGE_REPO)]
    image_repo: String,
    #[arg(long, default_value_t = 1200, help = "Seconds to wait for the CI runs")]
    wait_secs: u64,
    #[arg(long, default_value_t = 900, help = "Seconds for the release build")]
    build_timeout_secs: u64,
    #[arg(long, help = "Installation directory (default: $HOME/.cargo/bin)")]
    install_dir: Option<PathBuf>,
    #[arg(
        long,
        help = "Declaration of the other binary targets (default: <repo>/deploy/rollout.toml)"
    )]
    rollout: Option<PathBuf>,
    #[arg(
        long,
        help = "Audited engine source tree the installed binary checks (default: governance/stenio)"
    )]
    source_tree: Option<PathBuf>,
    #[arg(
        long,
        help = "Vault root the scope-vault/scope-homelab steps scan (default: the vault found from the cwd, else $STENIO_VAULT); a resolved root without governance/backlog.md FAILS both steps"
    )]
    vault: Option<PathBuf>,
    #[arg(
        long,
        help = "Do not wait for the GitHub runs (offline or already green)"
    )]
    skip_ci: bool,
    #[arg(
        long,
        help = "Ledger worker that holds the release claim (or $STENIO_HUB_WORKER)"
    )]
    worker: Option<String>,
    #[arg(
        long,
        default_value = "stenio",
        help = "Name of the release:<name> claim"
    )]
    release_name: String,
    #[arg(
        long,
        help = "Owner only: release without the claim; accepted from an interactive terminal"
    )]
    without_lease: bool,
    #[arg(
        long,
        requires = "without_lease",
        help = "A release.without_lease grant the owner signed, for this tag and commit"
    )]
    grant: Option<String>,
    #[arg(
        long,
        help = "Print the plan and the commands without running anything"
    )]
    dry_run: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Pass,
    Fail,
    Skip,
    /// Not a failure: the built binary plans *fewer* steps than the engine running the release.
    Warn,
}

#[derive(Debug, Clone)]
pub struct Line {
    pub status: Status,
    pub name: &'static str,
    pub detail: String,
}

fn pass(name: &'static str, detail: impl Into<String>) -> Line {
    Line {
        status: Status::Pass,
        name,
        detail: detail.into(),
    }
}

fn fail(name: &'static str, detail: impl Into<String>) -> Line {
    Line {
        status: Status::Fail,
        name,
        detail: detail.into(),
    }
}

fn skip(name: &'static str, detail: impl Into<String>) -> Line {
    Line {
        status: Status::Skip,
        name,
        detail: detail.into(),
    }
}

/// The rollout of the released binary and its parity over every declared target. Nothing is
/// touched on another host once a step of this release has failed.
fn rollout_lines(r: &dyn Runner, a: &RelArgs, version: &str, sound: bool) -> [Line; 2] {
    const NAMES: [&str; 2] = ["rollout", "rollout-parity"];
    let skipped = |why: &str| NAMES.map(|name| skip(name, why));
    if !sound {
        return skipped("an earlier step failed: no other target was touched");
    }
    let file = a
        .rollout
        .clone()
        .unwrap_or_else(|| a.repo.join(rollout::DECLARATION));
    if a.rollout.is_none() && !file.exists() {
        return skipped("no rollout declaration: only this host and the container were updated");
    }
    let built = a.repo.join("target/release/stenio");
    let (targets, sha) = match rollout::load(&file).and_then(|t| Ok((t, rollout::digest(&built)?)))
    {
        Ok(found) => found,
        Err(e) => return NAMES.map(|name| fail(name, e.clone())),
    };
    let release = rollout::Release {
        binary: &built,
        version,
        sha256: &sha,
    };
    let line = |name, outcome: Result<String, String>| match outcome {
        Ok(detail) => pass(name, detail),
        Err(detail) => fail(name, detail),
    };
    [
        line(NAMES[0], rollout::apply(r, &targets, &release)),
        line(NAMES[1], rollout::parity(r, &targets, &release)),
    ]
}

fn warn(name: &'static str, detail: impl Into<String>) -> Line {
    Line {
        status: Status::Warn,
        name,
        detail: detail.into(),
    }
}

/// Runs one argv vector in an optional directory. `Real` shells out; the offline tests script it.
pub trait Runner {
    fn run(&self, dir: Option<&Path>, argv: &[String], timeout: Duration) -> Result<Out, String>;
}

pub struct Real;

impl Runner for Real {
    fn run(&self, dir: Option<&Path>, argv: &[String], timeout: Duration) -> Result<Out, String> {
        let (program, rest) = argv.split_first().ok_or("empty command")?;
        let mut c = Command::new(program);
        c.args(rest)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if let Some(d) = dir {
            c.current_dir(d);
        }
        crate::verify_release::spawn_with_timeout(c, timeout)
    }
}

fn short(s: &str) -> &str {
    &s[..s.len().min(12)]
}

fn out_ok(o: &Out) -> bool {
    o.code == 0
}

fn one_line(o: &Out) -> String {
    o.stdout.trim().to_string()
}

fn version_of(o: &Out) -> String {
    o.stdout
        .split_whitespace()
        .last()
        .unwrap_or("")
        .trim()
        .to_string()
}

/// One `git -C <repo> <args...>` invocation. The argv is built, never a shell string, so a tag or
/// a branch name cannot turn into a command.
fn git_out(r: &dyn Runner, repo: &Path, args: &[&str]) -> Result<Out, String> {
    let mut argv = vec![
        "git".to_string(),
        "-C".to_string(),
        repo.display().to_string(),
    ];
    argv.extend(args.iter().map(|a| a.to_string()));
    r.run(None, &argv, Duration::from_secs(60))
}

fn tag_commit(r: &dyn Runner, repo: &Path, tag: &str) -> Result<String, String> {
    let rev = format!("{tag}^{{commit}}");
    let o = git_out(r, repo, &["rev-parse", "--verify", "-q", &rev])?;
    if !out_ok(&o) || one_line(&o).is_empty() {
        return Err(format!(
            "tag {tag} does not exist in {}: create and push it first",
            repo.display()
        ));
    }
    Ok(one_line(&o))
}

fn head_commit(r: &dyn Runner, repo: &Path) -> Result<String, String> {
    let o = git_out(r, repo, &["rev-parse", "HEAD"])?;
    if !out_ok(&o) {
        return Err("cannot read HEAD".to_string());
    }
    Ok(one_line(&o))
}

fn ci_runs(
    r: &dyn Runner,
    commit: &str,
    wait: Duration,
    required: usize,
) -> Result<Vec<(String, String, String)>, String> {
    let start = Instant::now();
    loop {
        let argv = vec![
            "gh".to_string(),
            "run".to_string(),
            "list".to_string(),
            "--commit".to_string(),
            commit.to_string(),
            "--json".to_string(),
            "workflowName,status,conclusion".to_string(),
            "--limit".to_string(),
            "50".to_string(),
        ];
        let o = r.run(None, &argv, Duration::from_secs(60))?;
        if !out_ok(&o) {
            return Err("gh run list failed (authenticate gh or use --skip-ci)".to_string());
        }
        let parsed: Value = serde_json::from_str(one_line(&o).as_str())
            .map_err(|e| format!("cannot parse gh output: {e}"))?;
        let mut runs: Vec<(String, String, String)> = Vec::new();
        for run in parsed.as_array().map(Vec::as_slice).unwrap_or_default() {
            let text = |k: &str| run.get(k).and_then(Value::as_str).unwrap_or("").to_string();
            runs.push((text("workflowName"), text("status"), text("conclusion")));
        }
        let completed = runs.iter().all(|(_, s, _)| s == "completed");
        // A list that is still short is not "CI already finished": GitHub registers the runs a few
        // seconds after the push, and a count below the required set ended the wait instantly —
        // the release of 4.62.0 failed on 2 of 3 runs seconds after the tag (GB-472).
        match ci_wait(runs.len(), completed, start.elapsed(), wait, required) {
            CiWait::Ready => return Ok(runs),
            CiWait::TimedOut => {
                return Err(format!(
                    "timeout after {}s: {} run(s) of {required} registered for {}",
                    wait.as_secs(),
                    runs.len(),
                    short(commit)
                ));
            }
            CiWait::Wait => {}
        }
        std::thread::park_timeout(Duration::from_secs(15));
    }
}

/// Whether a poll of `gh run list` is the answer, still arriving, or past the deadline.
fn ci_wait(
    runs: usize,
    completed: bool,
    elapsed: Duration,
    wait: Duration,
    required: usize,
) -> CiWait {
    if runs >= required && completed {
        CiWait::Ready
    } else if elapsed > wait {
        CiWait::TimedOut
    } else {
        CiWait::Wait
    }
}

#[derive(Debug, PartialEq, Eq)]
enum CiWait {
    Ready,
    Wait,
    TimedOut,
}

fn check_tag(r: &dyn Runner, a: &RelArgs) -> Result<String, String> {
    let c = tag_commit(r, &a.repo, &a.tag)?;
    let head = head_commit(r, &a.repo)?;
    if head != c {
        return Err(format!(
            "HEAD is {} but {} is {}: check out the tag first",
            short(&head),
            a.tag,
            short(&c)
        ));
    }
    Ok(c)
}

fn check_origin(r: &dyn Runner, a: &RelArgs, commit: &str) -> Line {
    // An annotated tag answers `git ls-remote` with TWO refs: the tag object and the commit it peels to (`^{}`). Asking
    // only for the plain ref compares a tag object with the local commit, so every annotated tag reported a difference
    // — a false failure that says nothing about the tree (GB-136). Ask for both and compare the commit.
    let argv = vec![
        "git".to_string(),
        "-C".to_string(),
        a.repo.display().to_string(),
        "ls-remote".to_string(),
        "--tags".to_string(),
        a.remote.clone(),
        format!("refs/tags/{}", a.tag),
        format!("refs/tags/{}^{{}}", a.tag),
    ];
    match r.run(None, &argv, Duration::from_secs(60)) {
        Ok(o) if out_ok(&o) => {
            let plain_ref = format!("refs/tags/{}", a.tag);
            let mut plain = String::new();
            let mut peeled = String::new();
            for line in o.stdout.lines() {
                let mut parts = line.split_whitespace();
                let (Some(sha), Some(name)) = (parts.next(), parts.next()) else {
                    continue;
                };
                if name == format!("{plain_ref}^{{}}") {
                    peeled = sha.to_string();
                } else if name == plain_ref {
                    plain = sha.to_string();
                }
            }
            // The peeled ref wins when the tag is annotated; a lightweight tag has only the plain one.
            let remote = if peeled.is_empty() { plain } else { peeled };
            if remote.is_empty() {
                fail("tag-origin", format!("{} is not pushed to origin", a.tag))
            } else if remote.starts_with(commit) {
                pass(
                    "tag-origin",
                    format!("origin has {} at {}", a.tag, short(commit)),
                )
            } else {
                fail(
                    "tag-origin",
                    format!(
                        "origin {} differs from local {}",
                        short(&remote),
                        short(commit)
                    ),
                )
            }
        }
        Ok(_) => fail("tag-origin", "git ls-remote failed"),
        Err(e) => fail("tag-origin", e),
    }
}

fn check_ci(r: &dyn Runner, a: &RelArgs, commit: &str) -> Line {
    if a.skip_ci {
        return skip("ci", "--skip-ci: runs not checked");
    }
    match ci_runs(r, commit, Duration::from_secs(a.wait_secs), REQUIRED_RUNS) {
        Ok(runs) => {
            let failed: Vec<&str> = runs
                .iter()
                .filter(|(_, _, c)| c != "success")
                .map(|(n, _, c)| if c.is_empty() { n.as_str() } else { c.as_str() })
                .collect();
            if runs.len() < REQUIRED_RUNS {
                fail(
                    "ci",
                    format!(
                        "{} run(s) for {}; expected at least {REQUIRED_RUNS}",
                        runs.len(),
                        short(commit)
                    ),
                )
            } else if failed.is_empty() {
                pass("ci", format!("{} workflow(s) succeeded", runs.len()))
            } else {
                fail("ci", format!("not successful: {}", failed.join(", ")))
            }
        }
        Err(e) => fail("ci", e),
    }
}

// ── `--auto`: from a green branch to a pushed tag ─────────────────────────────

/// A precondition `--auto` could not prove: the label the refusal is printed under, and the reason
/// in the terms of the repository state that contradicts it.
struct Refusal {
    name: &'static str,
    why: String,
}

fn refused(name: &'static str, why: impl Into<String>) -> Refusal {
    Refusal {
        name,
        why: why.into(),
    }
}

/// The facts `--auto` proved, and the ones the plan it prints quotes back.
struct Prepared {
    commit: String,
    version: String,
    previous: String,
    commits: usize,
    runs: usize,
}

/// The `[package] version` of a manifest. A `version` under `[dependencies]` names a crate, not
/// this engine, so only the `[package]` table is read.
fn package_version(manifest: &str) -> Option<String> {
    let mut package = false;
    for line in manifest.lines() {
        let l = line.trim();
        if l.starts_with('[') {
            package = l == "[package]";
        } else if package
            && let Some(v) = l.strip_prefix("version = \"")
            && let Some(v) = v.strip_suffix('"')
        {
            return Some(v.to_string());
        }
    }
    None
}

/// Every precondition `--auto` can decide from the repository state, in the order a human would
/// check them. Nothing here writes a ref: the tag is created only after this returns Ok.
fn auto_preflight(r: &dyn Runner, a: &RelArgs) -> Result<Prepared, Refusal> {
    let repo = &a.repo;
    let status =
        git_out(r, repo, &["status", "--porcelain"]).map_err(|e| refused("worktree", e))?;
    if !out_ok(&status) {
        return Err(refused(
            "worktree",
            "git status failed: whether the tree is committed cannot be proven",
        ));
    }
    let dirty = status
        .stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .count();
    if dirty > 0 {
        return Err(refused(
            "worktree",
            format!("{dirty} uncommitted change(s): a tag must name a committed tree"),
        ));
    }
    let current = git_out(r, repo, &["rev-parse", "--abbrev-ref", "HEAD"])
        .map_err(|e| refused("branch", e))?;
    if !out_ok(&current) {
        return Err(refused("branch", "cannot read the current branch"));
    }
    let current = one_line(&current);
    if current != a.branch {
        return Err(refused(
            "branch",
            format!(
                "HEAD is on '{current}', not '{}': a release is cut from {}",
                a.branch, a.branch
            ),
        ));
    }
    // `--no-tags` on purpose: `release.yml` force-moves the `v1`/`v2` action tracks on every
    // release, so a plain `--tags` fetch exits 1 ("would clobber existing tag", measured on this
    // repository) and would turn every release into a refusal. The release tag is compared with
    // `ls-remote`, which is the remote's truth and never rewrites a local ref.
    let fetched =
        git_out(r, repo, &["fetch", "--no-tags", &a.remote]).map_err(|e| refused("fetch", e))?;
    if !out_ok(&fetched) {
        return Err(refused(
            "fetch",
            format!(
                "git fetch --no-tags {} exited {}: the true state of the remote is unknown",
                a.remote, fetched.code
            ),
        ));
    }
    let head = head_commit(r, repo).map_err(|e| refused("main-synced", e))?;
    let remote_ref = format!("{}/{}", a.remote, a.branch);
    let synced = git_out(r, repo, &["rev-parse", "--verify", "-q", &remote_ref])
        .map_err(|e| refused("main-synced", e))?;
    if !out_ok(&synced) || one_line(&synced).is_empty() {
        return Err(refused(
            "main-synced",
            format!("{remote_ref} does not exist: push the branch first"),
        ));
    }
    let remote_sha = one_line(&synced);
    if remote_sha != head {
        return Err(refused(
            "main-synced",
            format!(
                "HEAD {} is not {remote_ref} {}: the tag would release a commit the remote does not have",
                short(&head),
                short(&remote_sha)
            ),
        ));
    }
    let manifest = std::fs::read_to_string(repo.join("Cargo.toml"))
        .map_err(|e| refused("version", format!("cannot read Cargo.toml: {e}")))?;
    let version = package_version(&manifest)
        .ok_or_else(|| refused("version", "Cargo.toml has no [package] version"))?;
    let named = a.tag.trim_start_matches('v');
    if named != version {
        return Err(refused(
            "version",
            format!(
                "Cargo.toml declares {version} but the tag is {}: bump [package] version in the pull request first — major, minor or patch is a judgement, the engine does not choose it",
                a.tag
            ),
        ));
    }
    let local_ref = format!("refs/tags/{}", a.tag);
    let local = git_out(r, repo, &["rev-parse", "--verify", "-q", &local_ref])
        .map_err(|e| refused("tag-absent", e))?;
    if out_ok(&local) && !one_line(&local).is_empty() {
        return Err(refused(
            "tag-absent",
            format!(
                "{} already exists locally: a tag is never moved (git-tag(1): unless -f is given, the named tag must not yet exist)",
                a.tag
            ),
        ));
    }
    let plain = format!("refs/tags/{}", a.tag);
    let peeled = format!("refs/tags/{}^{{}}", a.tag);
    let listed = git_out(
        r,
        repo,
        &["ls-remote", "--tags", &a.remote, &plain, &peeled],
    )
    .map_err(|e| refused("tag-absent", e))?;
    if !out_ok(&listed) {
        return Err(refused(
            "tag-absent",
            format!(
                "cannot list the tags of {}: the absence of {} cannot be proven",
                a.remote, a.tag
            ),
        ));
    }
    if listed.stdout.lines().any(|l| !l.trim().is_empty()) {
        return Err(refused(
            "tag-absent",
            format!(
                "{} already exists on {}: a tag is never moved (git-push(1): a ref update that is not a fast-forward is rejected without force)",
                a.tag, a.remote
            ),
        ));
    }
    let previous = git_out(
        r,
        repo,
        &["describe", "--tags", "--abbrev=0", "--match", "v*", "HEAD"],
    )
    .map_err(|e| refused("changelog", e))?;
    let previous = if out_ok(&previous) {
        one_line(&previous)
    } else {
        String::new()
    };
    let range = if previous.is_empty() {
        "HEAD".to_string()
    } else {
        format!("{previous}..HEAD")
    };
    let log =
        git_out(r, repo, &["log", "--format=%s", &range]).map_err(|e| refused("changelog", e))?;
    if !out_ok(&log) {
        return Err(refused(
            "changelog",
            format!("git log {range} failed: the release notes cannot be shown to exist"),
        ));
    }
    let commits = log.stdout.lines().filter(|l| !l.trim().is_empty()).count();
    if commits == 0 {
        return Err(refused(
            "changelog",
            format!(
                "no commit in {range}: the release notes would be empty, there is nothing to release"
            ),
        ));
    }
    // GB-840: run the same `engine-gate` step `release-engine` enforces before any tag exists,
    // so one blocking finding refuses here and creates no tag.
    let gate = check_engine_gate(r, a);
    if gate.status == Status::Fail {
        return Err(refused("engine-gate", gate.detail));
    }
    if a.skip_ci {
        return Err(refused(
            "main-ci",
            "--auto refuses --skip-ci: a release never starts from an unchecked branch",
        ));
    }
    let runs = ci_runs(r, &head, Duration::from_secs(a.wait_secs), MAIN_RUNS)
        .map_err(|e| refused("main-ci", e))?;
    let red: Vec<String> = runs
        .iter()
        .filter(|(_, _, c)| c != "success")
        .map(|(n, _, c)| format!("{n}={c}"))
        .collect();
    if !red.is_empty() {
        return Err(refused(
            "main-ci",
            format!("the branch is red at {}: {}", short(&head), red.join(", ")),
        ));
    }
    Ok(Prepared {
        commit: head,
        version,
        previous: if previous.is_empty() {
            "the first tag".to_string()
        } else {
            previous
        },
        commits,
        runs: runs.len(),
    })
}

/// The two commands that publish a release: an annotated tag at `HEAD` (git-tag(1): annotated tags
/// are the ones meant for release) and a push of that single ref — never `--tags`, never `-f`.
fn tag_plan(a: &RelArgs, version: &str) -> [(&'static str, Vec<String>); 2] {
    let repo = a.repo.display().to_string();
    [
        (
            "tag-create",
            vec![
                "git".to_string(),
                "-C".to_string(),
                repo.clone(),
                "tag".to_string(),
                "-a".to_string(),
                "-m".to_string(),
                format!("stenio {version}"),
                a.tag.clone(),
            ],
        ),
        (
            "tag-push",
            vec![
                "git".to_string(),
                "-C".to_string(),
                repo,
                "push".to_string(),
                a.remote.clone(),
                format!("refs/tags/{}", a.tag),
            ],
        ),
    ]
}

/// Creates and pushes the tag. A refused push leaves the tag local on purpose: deleting it is the
/// owner's decision, and the next `--auto` refuses on `tag-absent` until it is gone.
fn publish_tag(r: &dyn Runner, a: &RelArgs, version: &str) -> Result<String, String> {
    for (name, argv) in tag_plan(a, version) {
        let why = if name == "tag-create" {
            "nothing was pushed"
        } else {
            "the tag stays local: delete it with `git tag -d <tag>` before retrying"
        };
        match r.run(None, &argv, Duration::from_secs(120)) {
            Ok(o) if out_ok(&o) => {}
            Ok(o) => return Err(format!("{name} exited {}: {why}", o.code)),
            Err(e) => return Err(format!("{name}: {e}")),
        }
    }
    Ok(format!(
        "{} created at HEAD and pushed to {}",
        a.tag, a.remote
    ))
}

/// The plan `--auto` prints before it acts: its own preconditions, the tag, then every step the
/// tag unlocks.
fn auto_plan(a: &RelArgs) -> Vec<(&'static str, String)> {
    let version = a.tag.trim_start_matches('v');
    let repo = a.repo.display();
    let mut steps: Vec<(&'static str, String)> = vec![(
        "auto-preflight",
        format!(
            "git -C {repo} status --porcelain; rev-parse --abbrev-ref HEAD == {}; fetch --no-tags {}; rev-parse HEAD == {}/{}; Cargo.toml [package] version == {version}; refs/tags/{} absent here and on {}; one commit or more since the last v* tag; --gate --path {repo} == 0 blocking violations; gh run list --commit <HEAD> all green",
            a.branch, a.remote, a.remote, a.branch, a.tag, a.remote
        ),
    )];
    for (name, argv) in tag_plan(a, version) {
        steps.push((name, argv.join(" ")));
    }
    steps.extend(plan(a));
    steps
}

fn check_build(r: &dyn Runner, a: &RelArgs) -> Line {
    let argv = vec![
        "cargo".to_string(),
        "build".to_string(),
        "--release".to_string(),
        "--locked".to_string(),
    ];
    match r.run(
        Some(&a.repo),
        &argv,
        Duration::from_secs(a.build_timeout_secs),
    ) {
        Ok(o) if out_ok(&o) => pass("build", "cargo build --release --locked"),
        Ok(o) => fail("build", format!("cargo exited {}", o.code)),
        Err(e) => fail("build", e),
    }
}

/// The argv of the freshly built binary's own plan, the one [`check_plan_parity`] reads.
fn dry_run_argv(a: &RelArgs) -> Vec<String> {
    vec![
        a.repo.join("target/release/stenio").display().to_string(),
        "release-engine".to_string(),
        "--tag".to_string(),
        a.tag.clone(),
        "--dry-run".to_string(),
    ]
}

/// The step names the `--dry-run` output announces (`PLAN <name> <command>`). Only the names are
/// compared: the commands carry absolute paths and versions that legitimately differ between the
/// two binaries and would turn every release into noise.
fn plan_names(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| l.trim().strip_prefix("PLAN "))
        .filter_map(|rest| rest.split_whitespace().next())
        .map(str::to_string)
        .collect()
}

/// One line, so a FAIL row never breaks the one-row-per-step output.
fn flat(s: &str) -> String {
    let parts: Vec<&str> = s.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    if parts.is_empty() {
        "<no output>".to_string()
    } else {
        parts.join(" | ")
    }
}

/// The release that introduces a gate must be verified by that same gate. The engine executing a
/// release is always the one installed *before* it, so the checks a tag adds are only enforced from
/// the next tag on: the facts are that `integrity` never ran on the very 4.20.0 that introduced it,
/// and `lockfile`/`binary-version` only gated from 4.22.0 on. Each release was approved by a weaker
/// standard than the one it shipped.
///
/// The freshly built binary knows its own sequence, so it is asked for `--dry-run` and the step
/// names are compared with the plan of the engine doing the work: a name the built binary plans and
/// this engine does not know means the tag would be approved without that gate → FAIL. A name only
/// this engine knows means the built binary dropped a step → WARN, the sequence still runs.
fn check_plan_parity(r: &dyn Runner, a: &RelArgs) -> Line {
    let bin = a.repo.join("target/release/stenio");
    if !bin.is_file() {
        return fail(
            "plan-parity",
            format!("{} missing: the build produced no binary", bin.display()),
        );
    }
    let o = match r.run(Some(&a.repo), &dry_run_argv(a), Duration::from_secs(120)) {
        Ok(o) => o,
        Err(e) => return fail("plan-parity", format!("cannot run the built binary: {e}")),
    };
    if !out_ok(&o) {
        return fail(
            "plan-parity",
            format!("--dry-run exited {}: {}", o.code, flat(&o.stdout)),
        );
    }
    let fresh = plan_names(&o.stdout);
    if fresh.is_empty() {
        return fail(
            "plan-parity",
            format!("--dry-run printed no PLAN line: {}", flat(&o.stdout)),
        );
    }
    let current_plan = plan(a);
    let fresh_set: std::collections::BTreeSet<&str> = fresh.iter().map(String::as_str).collect();
    let current_set: std::collections::BTreeSet<&str> =
        current_plan.iter().map(|(n, _)| *n).collect();
    let added: Vec<&str> = fresh_set.difference(&current_set).copied().collect();
    if !added.is_empty() {
        // Advisory on purpose: this is the release that introduces the step, and the engine
        // running the sequence is the previous one, so it cannot apply what it does not know.
        // Failing here would make adding a gate impossible — every future step would be blocked
        // by its own absence. The price of the advisory is one release graded by the older
        // standard; the price of failing is no new gates at all.
        return warn(
            "plan-parity",
            format!(
                "{} introduces step(s) this engine does not run: {} — graded by the previous standard, enforced from the next release",
                a.tag,
                added.join(", ")
            ),
        );
    }
    let dropped: Vec<&str> = current_set.difference(&fresh_set).copied().collect();
    if !dropped.is_empty() {
        // The dangerous direction: a release that removes a gate silently raises the standard
        // of proof it accepts. Losing protection is a FAIL.
        return fail(
            "plan-parity",
            format!(
                "the built binary no longer plans step(s) this engine runs: {} — the release would drop a gate the current engine still applies",
                dropped.join(", ")
            ),
        );
    }
    pass(
        "plan-parity",
        format!("{} step(s) match the built binary's plan", fresh.len()),
    )
}

/// The built binary compared with the installed one: same bytes, same subcommands (GB-067).
fn binary_parity_argv(a: &RelArgs, dir: &Path) -> Vec<String> {
    let built = a.repo.join("target/release/stenio").display().to_string();
    vec![
        built.clone(),
        "binary-parity".to_string(),
        "--installed".to_string(),
        dir.join("stenio").display().to_string(),
        "--built".to_string(),
        built,
    ]
}

fn check_binary_parity(r: &dyn Runner, a: &RelArgs) -> Line {
    let dir = match install_dir(a) {
        Ok(d) => d,
        Err(e) => return fail("binary-parity", e),
    };
    match r.run(None, &binary_parity_argv(a, &dir), Duration::from_secs(120)) {
        Ok(o) if out_ok(&o) => pass(
            "binary-parity",
            "installed = built, every subcommand answers",
        ),
        Ok(o) => fail("binary-parity", flat(&o.stdout)),
        Err(e) => fail("binary-parity", e),
    }
}

/// `cargo metadata --locked --offline --no-deps`: parses `Cargo.toml` without the network.
/// `--no-deps` stays because resolving the full graph offline downloads every target's crates
/// (a macOS-only `fsevent-sys` is absent from this machine's cache), and the version parity below
/// is what actually matters here.
fn lockfile_argv() -> Vec<String> {
    [
        "cargo",
        "metadata",
        "--locked",
        "--offline",
        "--no-deps",
        "--format-version",
        "1",
    ]
    .map(String::from)
    .to_vec()
}

/// The `name`/`version` pairs pinned by `Cargo.lock`, read straight from its `[[package]]` blocks.
fn lockfile_versions(lock: &str) -> std::collections::BTreeMap<String, String> {
    let mut out = std::collections::BTreeMap::new();
    let mut current = String::new();
    for line in lock.lines() {
        let l = line.trim();
        if l == "[[package]]" {
            current.clear();
        } else if current.is_empty()
            && let Some(v) = l.strip_prefix("name = \"")
            && let Some(v) = v.strip_suffix('"')
        {
            current = v.to_string();
        } else if !current.is_empty()
            && let Some(v) = l.strip_prefix("version = \"")
            && let Some(v) = v.strip_suffix('"')
        {
            out.insert(std::mem::take(&mut current), v.to_string());
        }
    }
    out
}

/// `cargo build --locked` refuses to build when `Cargo.lock` is behind `Cargo.toml` — but it
/// refuses *after* leaving the previous `target/release/stenio` untouched, so a failed build
/// looks like a successful one to every step downstream. Bumping `version` in `Cargo.toml` and
/// running `cargo build --release --locked` exits non-zero while `target/release/stenio` still
/// answers the old version (observed on 4.19.1 → 4.20.0). This proves the lockfile is in sync
/// before anything is built and a FAIL stops the sequence.
///
/// The exit code alone is not enough: `--no-deps` skips resolution, so `cargo metadata --locked`
/// exits 0 on a 0.1.0 manifest / 0.2.0 lockfile while `cargo build --locked` exits 101 (measured
/// on a scratch crate). The JSON carries the manifest truth and `Cargo.lock` the pinned truth,
/// so both are compared here, offline and without building.
fn check_lockfile(r: &dyn Runner, a: &RelArgs) -> Line {
    let meta = match r.run(Some(&a.repo), &lockfile_argv(), Duration::from_secs(120)) {
        Ok(o) if out_ok(&o) => o.stdout,
        Ok(o) => {
            return fail(
                "lockfile",
                format!(
                    "cargo metadata --locked exited {}: Cargo.lock is stale; run `cargo update --workspace` (or any command without --locked), commit Cargo.lock and recreate the tag",
                    o.code
                ),
            );
        }
        Err(e) => return fail("lockfile", e),
    };
    let parsed: Value = match serde_json::from_str(&meta) {
        Ok(v) => v,
        Err(e) => return fail("lockfile", format!("cannot parse cargo metadata: {e}")),
    };
    let lock_path = a.repo.join("Cargo.lock");
    let lock = match std::fs::read_to_string(&lock_path) {
        Ok(s) => s,
        Err(e) => {
            return fail(
                "lockfile",
                format!("cannot read {}: {e}", lock_path.display()),
            );
        }
    };
    let pinned = lockfile_versions(&lock);
    let mut drift = Vec::new();
    let mut members = 0usize;
    for pkg in parsed
        .get("packages")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
    {
        let name = pkg.get("name").and_then(Value::as_str).unwrap_or_default();
        let ver = pkg
            .get("version")
            .and_then(Value::as_str)
            .unwrap_or_default();
        members += 1;
        match pinned.get(name) {
            Some(p) if p == ver => {}
            Some(p) => drift.push(format!("{name} {ver} in Cargo.toml, {p} in Cargo.lock")),
            None => drift.push(format!("{name} {ver} is not in Cargo.lock")),
        }
    }
    if members == 0 {
        return fail(
            "lockfile",
            format!("cargo metadata lists no package in {}", a.repo.display()),
        );
    }
    if drift.is_empty() {
        pass(
            "lockfile",
            format!("Cargo.lock pins the {members} workspace version(s) of Cargo.toml"),
        )
    } else {
        fail(
            "lockfile",
            format!(
                "Cargo.lock is stale ({}): run `cargo update --workspace` (or any command without --locked), commit Cargo.lock and recreate the tag",
                drift.join(", ")
            ),
        )
    }
}

/// The version a string stands for, or "nothing" when it is empty.
fn shown(v: &str) -> &str {
    if v.is_empty() { "nothing" } else { v }
}

/// The artifact must declare the version the tag names. `check_install` compares the *installed*
/// binary, which is exactly the one that hides a stale build: after a refused `cargo build
/// --locked` the installed 4.19.1 still matches an old install record while the tag says 4.20.0.
/// Reading `target/release/stenio --version` right after the build and stopping before install
/// keeps a refused build from being published under a newer tag.
fn check_binary_version(r: &dyn Runner, a: &RelArgs, version: &str) -> Line {
    let bin = a.repo.join("target/release/stenio");
    if !bin.is_file() {
        return fail(
            "binary-version",
            format!("{} missing: the build produced no binary", bin.display()),
        );
    }
    let argv = vec![bin.display().to_string(), "--version".to_string()];
    match r.run(Some(&a.repo), &argv, Duration::from_secs(30)) {
        Ok(o) if out_ok(&o) && version_of(&o) == version => {
            pass("binary-version", format!("built binary declares {version}"))
        }
        Ok(o) if out_ok(&o) => fail(
            "binary-version",
            format!(
                "the build declares '{}' but {} is {version}: stale target/release (the build failed earlier); nothing installed",
                shown(&version_of(&o)),
                a.tag
            ),
        ),
        Ok(o) => fail("binary-version", format!("--version exited {}", o.code)),
        Err(e) => fail("binary-version", e),
    }
}

/// The artifact being released must pass its own tamper check. The anchors in `guardian.rs` are
/// the only thing that tells a reflowed comment from a removed invariant, and this step exists
/// because that gate used to run only by hand — which is to say it never ran. A comment that
/// reflowed across two lines broke `frappe.rs` "no suppression directive" for several releases
/// and nothing noticed until a release was about to ship.
fn check_integrity(r: &dyn Runner, a: &RelArgs) -> Line {
    let bin = a.repo.join("target/release/stenio");
    let argv = vec![bin.display().to_string(), "--guardian".to_string()];
    match r.run(Some(&a.repo), &argv, Duration::from_secs(120)) {
        Ok(o) if out_ok(&o) => pass("integrity", "guardian: core modules and anchors intact"),
        Ok(o) => fail(
            "integrity",
            format!("guardian exited {}: {}", o.code, one_line(&o)),
        ),
        Err(e) => fail("integrity", e),
    }
}

fn install_dir(a: &RelArgs) -> Result<PathBuf, String> {
    match &a.install_dir {
        Some(p) => Ok(p.clone()),
        None => std::env::var("HOME")
            .map(|h| PathBuf::from(h).join(".cargo/bin"))
            .map_err(|_| "HOME is not set; pass --install-dir".to_string()),
    }
}

fn installed_version(r: &dyn Runner, bin: &Path) -> String {
    if !bin.is_file() {
        return String::new();
    }
    let argv = vec![bin.display().to_string(), "--version".to_string()];
    match r.run(None, &argv, Duration::from_secs(30)) {
        // A version starts with a digit: "stenio" (an empty `--version` answer) is not one, and
        // would otherwise name a rollback copy `stenio.prev-stenio`.
        Ok(o) if out_ok(&o) => Some(version_of(&o))
            .filter(|v| v.starts_with(|c: char| c.is_ascii_digit()))
            .unwrap_or_default(),
        _ => String::new(),
    }
}

fn check_install(r: &dyn Runner, a: &RelArgs, version: &str) -> Line {
    let dir = match install_dir(a) {
        Ok(d) => d,
        Err(e) => return fail("install", e),
    };
    let installed = dir.join("stenio");
    let old = installed_version(r, &installed);
    let fresh = a.repo.join("target/release/stenio");
    if !fresh.is_file() {
        return fail(
            "install",
            format!("{} missing: run the build step first", fresh.display()),
        );
    }
    // GB-274: replacing an existing binary whose version cannot be read means no rollback copy can
    // be named. Refuse before overwriting; the operator decides, the engine does not guess.
    if installed.is_file() && old.is_empty() {
        return fail(
            "install",
            format!(
                "{} exists but `--version` gave no version: no rollback copy can be named, refusing to overwrite it",
                installed.display()
            ),
        );
    }
    let mut notes = Vec::new();
    if !old.is_empty() && old != version {
        let backup = dir.join(format!("stenio.prev-{old}"));
        if backup.is_file() {
            notes.push(format!("rollback copy {} kept", backup.display()));
        } else {
            match std::fs::copy(&installed, &backup) {
                Ok(_) => notes.push(format!("rollback copy {}", backup.display())),
                Err(e) => return fail("install", format!("cannot keep the rollback copy: {e}")),
            }
        }
    }
    // Write next to the target and rename: a running binary cannot be overwritten in place
    // (ETXTBSY), and the rename swaps the inode atomically.
    let tmp = dir.join(format!(".stenio.new.{}", std::process::id()));
    let written = std::fs::copy(&fresh, &tmp).and_then(|_| std::fs::rename(&tmp, &installed));
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return fail(
            "install",
            format!("cannot install {}: {e}", installed.display()),
        );
    }
    let now = installed_version(r, &installed);
    if now == version && old == version {
        // GB-274: the installed binary already was the new version (an earlier, interrupted run
        // installed it). Nothing was kept, and the release must not claim a rollback exists.
        skip(
            "install",
            format!(
                "installed binary already was {version}: refreshed, no rollback copy made (check stenio.prev-<previous> from the earlier run)"
            ),
        )
    } else if now == version {
        notes.insert(0, format!("{} -> {now}", installed.display()));
        pass("install", notes.join("; "))
    } else {
        fail(
            "install",
            format!(
                "installed binary reports '{}' instead of {version}",
                shown(&now)
            ),
        )
    }
}

fn remote(r: &dyn Runner, a: &RelArgs, script: &str, timeout: Duration) -> Result<Out, String> {
    let argv = vec![
        "ssh".to_string(),
        "-o".to_string(),
        "BatchMode=yes".to_string(),
        a.host.clone(),
        script.to_string(),
    ];
    r.run(None, &argv, timeout)
}

fn check_retag(r: &dyn Runner, a: &RelArgs, version: &str, old: &str) -> Line {
    if old.is_empty() {
        return fail(
            "kuaray-retag",
            "previous version unknown: cannot name the prev tag",
        );
    }
    if old == version {
        return skip(
            "kuaray-retag",
            format!("installed binary already was {version}: no previous version to keep"),
        );
    }
    let script = format!(
        "docker tag $(docker inspect -f '{{{{.Image}}}}' {}) stenio-sentinel:prev-{old}",
        a.container
    );
    match remote(r, a, &script, Duration::from_secs(120)) {
        Ok(o) if out_ok(&o) => pass("kuaray-retag", format!("stenio-sentinel:prev-{old}")),
        Ok(o) => fail("kuaray-retag", format!("docker tag exited {}", o.code)),
        Err(e) => fail("kuaray-retag", e),
    }
}

/// GB-274: after the whole run, the rollback the release promises must exist: the local
/// `stenio.prev-<old>` copy and, when the retag step ran, the kuaray `prev-<old>` image tag. The
/// number of artifacts checked is what was iterated, never a typed total (rule 12.3).
fn check_rollback(r: &dyn Runner, a: &RelArgs, version: &str, old: &str, retag_ran: bool) -> Line {
    if old == version {
        return skip(
            "rollback-kept",
            format!("installed binary already was {version}: no rollback claimed by this run"),
        );
    }
    let dir = match install_dir(a) {
        Ok(d) => d,
        Err(e) => return fail("rollback-kept", e),
    };
    let mut expected: Vec<(String, bool)> = Vec::new();
    let local = dir.join(format!("stenio.prev-{old}"));
    expected.push((local.display().to_string(), local.is_file()));
    if retag_ran {
        let tag = format!("stenio-sentinel:prev-{old}");
        let script = format!("docker image inspect -f '{{{{.Id}}}}' {tag}");
        let present = remote(r, a, &script, Duration::from_secs(60)).is_ok_and(|o| out_ok(&o));
        expected.push((tag, present));
    }
    let missing: Vec<&str> = expected
        .iter()
        .filter(|(_, ok)| !ok)
        .map(|(n, _)| n.as_str())
        .collect();
    if missing.is_empty() {
        pass(
            "rollback-kept",
            format!("{n}/{n} rollback artifact(s) present", n = expected.len()),
        )
    } else {
        fail(
            "rollback-kept",
            format!(
                "{}/{} rollback artifact(s) present, missing: {}",
                expected.len() - missing.len(),
                expected.len(),
                missing.join(", ")
            ),
        )
    }
}

fn check_pull(r: &dyn Runner, a: &RelArgs, version: &str) -> Line {
    let image = format!("{}:{version}", a.image_repo);
    let target = format!("{}:{}", a.image_repo, tag_major(version));
    let script = format!("docker pull {image} && docker tag {image} {target}");
    match remote(r, a, &script, Duration::from_secs(600)) {
        Ok(o) if out_ok(&o) => pass("kuaray-pull", format!("{image} -> {target}")),
        Ok(o) => fail("kuaray-pull", format!("docker pull/tag exited {}", o.code)),
        Err(e) => fail("kuaray-pull", e),
    }
}

/// The moving major tag a compose file references (`4` for `4.18.0`).
fn tag_major(version: &str) -> &str {
    version.split('.').next().unwrap_or(version)
}

fn check_up(r: &dyn Runner, a: &RelArgs) -> Line {
    let script = format!("cd {} && docker compose up -d {}", a.compose_dir, a.service);
    match remote(r, a, &script, Duration::from_secs(300)) {
        Ok(o) if out_ok(&o) => pass("kuaray-up", format!("service {} recreated", a.service)),
        Ok(o) => fail("kuaray-up", format!("docker compose exited {}", o.code)),
        Err(e) => fail("kuaray-up", e),
    }
}

fn check_remote_version(r: &dyn Runner, a: &RelArgs, version: &str) -> Line {
    let script = format!("docker exec {} stenio --version", a.container);
    match remote(r, a, &script, Duration::from_secs(120)) {
        Ok(o) if out_ok(&o) && version_of(&o) == version => {
            pass("kuaray-version", format!("{} {version}", a.container))
        }
        Ok(o) if out_ok(&o) => fail(
            "kuaray-version",
            format!(
                "DRIFT {} {} != {version}: the container still runs the previous image",
                a.container,
                version_of(&o)
            ),
        ),
        Ok(o) => fail("kuaray-version", format!("docker exec exited {}", o.code)),
        Err(e) => fail("kuaray-version", e),
    }
}

/// A version answer proves the image, not that the served engine can work: one vault scan inside
/// the redeployed container must finish. Findings (exit 1) are the vault's, a kill (137) or a
/// usage error is the release's (GB-459).
fn check_remote_scan(r: &dyn Runner, a: &RelArgs) -> Line {
    let script = scan_script(&a.container);
    match remote(r, a, &script, Duration::from_secs(900)) {
        Ok(o) if out_ok(&o) => match o.stdout.split("scan-rc=").nth(1).map(str::trim) {
            Some(code @ ("0" | "1")) => pass(
                "kuaray-scan",
                format!("{} scanned {SCAN_PATH} and exited {code}", a.container),
            ),
            code => fail(
                "kuaray-scan",
                format!(
                    "the scan of {SCAN_PATH} in {} did not finish: exit {}",
                    a.container,
                    code.unwrap_or("unknown")
                ),
            ),
        },
        Ok(o) => fail("kuaray-scan", format!("ssh exited {}", o.code)),
        Err(e) => fail("kuaray-scan", e),
    }
}

/// Where the served container mounts the vault.
const SCAN_PATH: &str = "/vault";

fn scan_script(container: &str) -> String {
    format!(
        "docker exec {container} stenio --scope vault --path {SCAN_PATH} --compact >/dev/null \
         2>&1; echo scan-rc=$?"
    )
}

fn check_self_test(r: &dyn Runner, a: &RelArgs) -> Line {
    let dir = match install_dir(a) {
        Ok(d) => d,
        Err(e) => return fail("self-test", e),
    };
    let argv = vec![
        dir.join("stenio").display().to_string(),
        "--self-test".to_string(),
    ];
    match r.run(None, &argv, Duration::from_secs(300)) {
        Ok(o) if out_ok(&o) => pass("self-test", "engine self-test passed"),
        Ok(o) => fail("self-test", format!("self-test exited {}", o.code)),
        Err(e) => fail("self-test", e),
    }
}

/// GB-036: a tag may not ship while the gate on the engine's own tree is red. The release used to
/// run only `--scope vault|homelab` at the end, so the engine could be tagged and deployed while
/// `stenio --gate --path governance/stenio` was blocking on its own sources. The check runs before
/// the build, using the installed engine (the one executing the release), because the tag's binary
/// does not exist yet.
fn check_engine_gate(r: &dyn Runner, a: &RelArgs) -> Line {
    let dir = match install_dir(a) {
        Ok(d) => d,
        Err(e) => return fail("engine-gate", e),
    };
    let argv = vec![
        dir.join("stenio").display().to_string(),
        "--gate".to_string(),
        "--path".to_string(),
        a.repo.display().to_string(),
    ];
    match r.run(None, &argv, Duration::from_secs(600)) {
        Ok(o) if out_ok(&o) => pass(
            "engine-gate",
            format!("--gate --path {}: 0 blocking violations", a.repo.display()),
        ),
        Ok(o) => {
            let summary = o
                .stdout
                .lines()
                .find(|l| l.contains("blocking violation"))
                .map(str::trim)
                .unwrap_or("gate rejected the engine tree");
            let first = o
                .stdout
                .lines()
                .map(str::trim)
                .find(|l| l.starts_with("1. "));
            let detail = match first {
                Some(f) => format!("{summary} {f}"),
                None => summary.to_string(),
            };
            fail(
                "engine-gate",
                format!(
                    "{detail} (--gate --path {} exited {}): the engine tree must be green before the build",
                    a.repo.display(),
                    o.code
                ),
            )
        }
        Err(e) => fail("engine-gate", e),
    }
}

/// The source tree the installed binary audits under `--guardian` / `--gate` (GB-841).
fn source_tree(a: &RelArgs) -> PathBuf {
    a.source_tree
        .clone()
        .unwrap_or_else(|| PathBuf::from(crate::guardian::CANONICAL_STENIO_SRC))
}

/// A directory outside the build checkout so the installed binary is exercised from an unrelated
/// working directory (GB-841).
fn outside_dir(repo: &Path) -> PathBuf {
    let tmp = std::env::temp_dir();
    let repo_canon = std::fs::canonicalize(repo).unwrap_or_else(|_| repo.to_path_buf());
    let tmp_canon = std::fs::canonicalize(&tmp).unwrap_or_else(|_| tmp.clone());
    if !tmp_canon.starts_with(&repo_canon) {
        tmp
    } else {
        PathBuf::from("/")
    }
}

/// GB-841: fast-forwards the source tree the installed binary audits to `commit`, or fails naming
/// the tree path and the exact fix command.
pub fn sync_source_tree(r: &dyn Runner, tree: &Path, remote: &str, commit: &str) -> Line {
    let fix = format!(
        "git -C {} fetch --no-tags {remote} && git -C {} merge --ff-only {commit}",
        tree.display(),
        tree.display()
    );
    if !tree.is_dir() {
        return fail(
            "source-sync",
            format!(
                "{} does not exist (audited by the installed binary): clone the engine repository there at {}",
                tree.display(),
                short(commit)
            ),
        );
    }
    let head = match head_commit(r, tree) {
        Ok(h) => h,
        Err(e) => {
            return fail(
                "source-sync",
                format!("{} ({e}): restore it and run `{fix}`", tree.display()),
            );
        }
    };
    if head == commit {
        return pass(
            "source-sync",
            format!("{} already at {}", tree.display(), short(commit)),
        );
    }
    let run_step = |args: &[&str], label: &str| -> Result<Out, Line> {
        match git_out(r, tree, args) {
            Ok(o) if out_ok(&o) => Ok(o),
            Ok(o) => Err(fail(
                "source-sync",
                format!(
                    "{} is at {} (release is {}), {label} exited {}: run `{fix}`",
                    tree.display(),
                    short(&head),
                    short(commit),
                    o.code
                ),
            )),
            Err(e) => Err(fail(
                "source-sync",
                format!("{} {label} failed ({e}): run `{fix}`", tree.display()),
            )),
        }
    };
    let status = match run_step(&["status", "--porcelain"], "git status") {
        Ok(o) => o,
        Err(line) => return line,
    };
    if status.stdout.lines().any(|l| !l.trim().is_empty()) {
        return fail(
            "source-sync",
            format!(
                "{} is at {} (behind {}) with uncommitted changes: clean or stash it, then run `{fix}`",
                tree.display(),
                short(&head),
                short(commit)
            ),
        );
    }
    if let Err(line) = run_step(&["fetch", "--no-tags", remote], "git fetch") {
        return line;
    }
    if let Err(line) = run_step(&["merge", "--ff-only", commit], "git merge --ff-only") {
        return line;
    }
    match head_commit(r, tree) {
        Ok(after) if after == commit => pass(
            "source-sync",
            format!(
                "{} fast-forwarded {} -> {}",
                tree.display(),
                short(&head),
                short(commit)
            ),
        ),
        Ok(after) => fail(
            "source-sync",
            format!(
                "{} stayed at {} instead of {}: run `{fix}`",
                tree.display(),
                short(&after),
                short(commit)
            ),
        ),
        Err(e) => fail(
            "source-sync",
            format!("{} ({e}): run `{fix}`", tree.display()),
        ),
    }
}

fn check_source_sync(r: &dyn Runner, a: &RelArgs, commit: &str) -> Line {
    sync_source_tree(r, &source_tree(a), &a.remote, commit)
}

/// GB-841: final step runs the *installed* binary's `--guardian` from outside the build checkout
/// so it exercises the canonical source tree every agent relies on, failing with the tree path
/// and the fix command.
fn check_installed_guardian(r: &dyn Runner, a: &RelArgs, commit: &str) -> Line {
    let dir = match install_dir(a) {
        Ok(d) => d,
        Err(e) => return fail("installed-guardian", e),
    };
    let outside = outside_dir(&a.repo);
    let tree = source_tree(a);
    let argv = vec![
        dir.join("stenio").display().to_string(),
        "--guardian".to_string(),
    ];
    match r.run(Some(&outside), &argv, Duration::from_secs(120)) {
        Ok(o) if out_ok(&o) => pass(
            "installed-guardian",
            format!(
                "installed binary --guardian passed from {} (audited tree {})",
                outside.display(),
                tree.display()
            ),
        ),
        Ok(o) => fail(
            "installed-guardian",
            format!(
                "installed binary --guardian exited {} from {} (audited tree {}): {}; fix: `git -C {} fetch --no-tags {} && git -C {} merge --ff-only {}`",
                o.code,
                outside.display(),
                tree.display(),
                flat(&o.stdout),
                tree.display(),
                a.remote,
                tree.display(),
                commit
            ),
        ),
        Err(e) => fail(
            "installed-guardian",
            format!(
                "installed binary --guardian failed from {} (audited tree {}): {e}",
                outside.display(),
                tree.display()
            ),
        ),
    }
}

/// The scan's own count line, so a red scope step says how much is red.
fn scan_summary(stdout: &str) -> &str {
    stdout
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| l.starts_with("Summary:"))
        .unwrap_or("the scan printed no summary line")
}

/// The vault root the vault steps read, absolute so the report names one tree.
fn release_vault(a: &RelArgs) -> PathBuf {
    let root = crate::opportunity::vault_root(a.vault.as_deref());
    std::path::absolute(&root).unwrap_or(root)
}

fn check_scope(r: &dyn Runner, a: &RelArgs, scope: &str, vault: &Path) -> Line {
    let name: &'static str = if scope == "vault" {
        "scope-vault"
    } else {
        "scope-homelab"
    };
    // GB-843: never scan a tree that is not the vault. A release started from a release clone
    // resolved the clone as the vault root and reported its 0 errors while the real vault had
    // hundreds. A resolved root without the queue is a blind spot: refuse and name that root
    // instead of scanning it.
    if !vault.join(crate::opportunity::BACKLOG_REL).is_file() {
        return fail(
            name,
            format!(
                "--scope {scope} blind spot: resolved vault root {} holds no {}; pass --vault <root> or set STENIO_VAULT to the real vault root",
                vault.display(),
                crate::opportunity::BACKLOG_REL
            ),
        );
    }
    let dir = match install_dir(a) {
        Ok(d) => d,
        Err(e) => return fail(name, e),
    };
    let argv = vec![
        dir.join("stenio").display().to_string(),
        "--scope".to_string(),
        scope.to_string(),
        "--path".to_string(),
        vault.display().to_string(),
    ];
    match r.run(None, &argv, Duration::from_secs(300)) {
        Ok(o) if out_ok(&o) => pass(
            name,
            format!("--scope {scope}: 0 errors (scanned {})", vault.display()),
        ),
        Ok(o) => fail(
            name,
            format!(
                "--scope {scope} exited {}: {} (scanned {}); no baseline exists, so existing findings keep this step and the release exit code red; it runs after install and rollout and undoes neither",
                o.code,
                scan_summary(&o.stdout),
                vault.display()
            ),
        ),
        Err(e) => fail(name, e),
    }
}

/// GB-275: the agent-hook fixture runner must print `N/N cases` and `MUTATION OK`. The script is
/// resolved from the vault root; without it (an external vault) the step is skipped, visibly.
fn check_hook_fixtures(r: &dyn Runner, vault: &Path) -> Line {
    let script = vault.join(crate::hook_fixtures::SCRIPT_REL);
    if !script.is_file() {
        return skip(
            "hook-fixtures",
            format!(
                "{} not found under the vault root",
                crate::hook_fixtures::SCRIPT_REL
            ),
        );
    }
    let argv = vec!["bash".to_string(), script.display().to_string()];
    match r.run(None, &argv, Duration::from_secs(120)) {
        Ok(o) => match crate::hook_fixtures::evaluate(o.code, &o.stdout) {
            Ok(d) => pass("hook-fixtures", d),
            Err(e) => fail("hook-fixtures", e),
        },
        Err(e) => fail("hook-fixtures", e),
    }
}

/// The whole sequence. Stops at the first failing prerequisite (tag), at a stale lockfile (before
/// the build), at a build that declares another version (before the install) and at a plan the
/// running engine does not know (before the install).
fn run_steps(r: &dyn Runner, a: &RelArgs) -> Vec<Line> {
    let version = a.tag.trim_start_matches('v').to_string();
    let mut out = Vec::new();
    let commit = match check_tag(r, a) {
        Ok(c) => {
            out.push(pass("tag-local", format!("{} = HEAD {}", a.tag, short(&c))));
            c
        }
        Err(e) => {
            out.push(fail("tag-local", e));
            return out;
        }
    };
    out.push(check_origin(r, a, &commit));
    let ci = check_ci(r, a, &commit);
    let ci_ok = ci.status != Status::Fail;
    out.push(ci);
    // A failed CI step stops the sequence: publishing an install or a container from a commit
    // whose workflows are red (or not registered) is exactly what GB-472 measured.
    if !ci_ok {
        return out;
    }
    let lock = check_lockfile(r, a);
    let lock_ok = lock.status == Status::Pass;
    out.push(lock);
    if !lock_ok {
        return out;
    }
    // GB-036: the engine's own gate is a prerequisite of the build, not a post-install courtesy.
    let gate = check_engine_gate(r, a);
    let gate_ok = gate.status != Status::Fail;
    out.push(gate);
    if !gate_ok {
        return out;
    }
    out.push(check_build(r, a));
    let declared = check_binary_version(r, a, &version);
    let declared_ok = declared.status == Status::Pass;
    out.push(declared);
    if !declared_ok {
        return out;
    }
    // After `binary-version` on purpose: the parity check trusts what the built binary prints, so
    // a stale `target/release/stenio` (a refused build) would answer with the *previous* plan and
    // pass vacuously. Only a binary that declares the tag version is worth asking.
    let parity = check_plan_parity(r, a);
    let parity_ok = parity.status != Status::Fail;
    out.push(parity);
    if !parity_ok {
        return out;
    }
    out.push(check_integrity(r, a));
    let old = install_dir(a)
        .map(|d| installed_version(r, &d.join("stenio")))
        .unwrap_or_default();
    let install = check_install(r, a, &version);
    let install_ok = install.status != Status::Fail;
    out.push(install);
    if !install_ok {
        return out;
    }
    out.push(check_binary_parity(r, a));
    out.push(check_source_sync(r, a, &commit));
    let retag = check_retag(r, a, &version, &old);
    let retag_ran = retag.status == Status::Pass;
    out.push(retag);
    out.push(check_pull(r, a, &version));
    out.push(check_up(r, a));
    out.push(check_remote_version(r, a, &version));
    out.push(check_remote_scan(r, a));
    let sound = out.iter().all(|l| l.status != Status::Fail);
    out.extend(rollout_lines(r, a, &version, sound));
    out.push(check_rollback(r, a, &version, &old, retag_ran));
    out.push(check_self_test(r, a));
    let vault = release_vault(a);
    out.push(check_hook_fixtures(r, &vault));
    out.push(check_scope(r, a, "vault", &vault));
    out.push(check_scope(r, a, "homelab", &vault));
    out.push(check_installed_guardian(r, a, &commit));
    out
}

fn valid(a: &RelArgs) -> bool {
    let tag_ok = (a.auto && a.tag.is_empty()) || (safe(&a.tag, ".") && !a.tag.starts_with('-'));
    tag_ok
        && safe(&a.remote, "/._-")
        && !a.remote.starts_with('-')
        && safe(&a.branch, "/._-")
        && !a.branch.starts_with('-')
        && safe(&a.host, "")
        && !a.host.starts_with('-')
        && safe(&a.container, "")
        && !a.container.starts_with('-')
        && safe(&a.service, "")
        && !a.service.starts_with('-')
        && safe(&a.image_repo, "/._-:")
        && !a.image_repo.starts_with('-')
        && safe(&a.compose_dir, "/._-")
        && a.compose_dir.starts_with('/')
}

/// No release without the `release:<name>` claim. The only way around it is the owner, at a
/// terminal, so a broken ledger cannot lock the owner out.
fn lease_gate(a: &RelArgs, terminal: bool, signed_only: bool) -> Result<(), String> {
    if a.without_lease {
        if let Some(id) = &a.grant {
            let commit = tag_commit(&Real, &a.repo, &a.tag)?;
            let signer = crate::hub::grant::use_release(
                &crate::hub::signers::Trust::system(),
                crate::hub::grant::declared,
                id,
                &a.release_name,
                &a.tag,
                &commit,
            )
            .map_err(|e| e.to_string())?;
            println!("WARN {:<16} skipped by a grant signed by {signer}", "lease");
            return Ok(());
        }
        if signed_only {
            return Err("--without-lease needs --grant: a grant the owner signed".into());
        }
        if !terminal {
            return Err("--without-lease is accepted only from an interactive terminal".into());
        }
        println!(
            "WARN {:<16} skipped by the owner (--without-lease)",
            "lease"
        );
        return Ok(());
    }
    let held = crate::hub::hooks::require_release(&a.release_name, a.worker.as_deref())?;
    println!("PASS {:<16} {held}", "lease");
    Ok(())
}

/// The commands the run would execute, for `--dry-run`.
fn plan(a: &RelArgs) -> Vec<(&'static str, String)> {
    let version = a.tag.trim_start_matches('v').to_string();
    vec![
        ("tag-local", format!("git -C {} rev-parse --verify -q {}^{{commit}}", a.repo.display(), a.tag)),
        ("tag-origin", format!("git -C {} ls-remote --tags origin refs/tags/{} refs/tags/{}^{{}} (compares the commit the tag peels to)", a.repo.display(), a.tag, a.tag)),
        ("ci", "gh run list --commit <tag sha> --json workflowName,status,conclusion".to_string()),
        ("lockfile", format!("cargo metadata --locked --offline --no-deps --format-version 1 (in {})", a.repo.display())),
        ("engine-gate", "~/.cargo/bin/stenio --gate --path <repo> (the engine tree must be green before the build)".to_string()),
        ("build", format!("cargo build --release --locked (in {})", a.repo.display())),
        ("binary-version", format!("{}/target/release/stenio --version == {version}", a.repo.display())),
        ("plan-parity", format!("{}/target/release/stenio release-engine --tag {} --dry-run (step names vs this engine)", a.repo.display(), a.tag)),
        ("integrity", format!("{}/target/release/stenio --guardian", a.repo.display())),
        ("install", "cp target/release/stenio <install-dir>/stenio (previous binary kept as stenio.prev-<version>; FAIL when an existing binary reports no version)".to_string()),
        ("binary-parity", "target/release/stenio binary-parity --installed <install-dir>/stenio (same bytes and every subcommand)".to_string()),
        ("source-sync", format!("git -C {} fetch --no-tags {} && git -C {} merge --ff-only <tag sha> (keeps the audited source tree at the release commit)", source_tree(a).display(), a.remote, source_tree(a).display())),
        ("kuaray-retag", format!("ssh {} docker tag <running image> stenio-sentinel:prev-<previous>", a.host)),
        ("kuaray-pull", format!("ssh {} docker pull {}:{version} && docker tag {}:{version} {}:{}", a.host, a.image_repo, a.image_repo, a.image_repo, tag_major(&version))),
        ("kuaray-up", format!("ssh {} cd {} && docker compose up -d {}", a.host, a.compose_dir, a.service)),
        ("kuaray-version", format!("ssh {} docker exec {} stenio --version", a.host, a.container)),
        ("kuaray-scan", format!("ssh {} {}", a.host, scan_script(&a.container))),
        ("rollout", "for each target of the rollout declaration: scp, version check, rollback copy <path>.prev-<previous>, swap, restart and health; restore on failure and stop".to_string()),
        ("rollout-parity", "ssh <target> sha256sum <path> && <path> --version (every declared target runs the released binary)".to_string()),
        ("rollback-kept", format!("test -f <install-dir>/stenio.prev-<previous> && ssh {} docker image inspect stenio-sentinel:prev-<previous> (FAIL if either is missing)", a.host)),
        ("self-test", "~/.cargo/bin/stenio --self-test".to_string()),
        ("hook-fixtures", format!("bash <vault>/{} (last-but-one line N/N cases, last line MUTATION OK)", crate::hook_fixtures::SCRIPT_REL)),
        ("scope-vault", "~/.cargo/bin/stenio --scope vault --path <vault> (resolved vault root; FAIL when it holds no governance/backlog.md)".to_string()),
        ("scope-homelab", "~/.cargo/bin/stenio --scope homelab --path <vault> (same vault root, same queue check)".to_string()),
        ("installed-guardian", format!("(cd {} && <install-dir>/stenio --guardian) (verifies the installed binary against {} from outside the build checkout)", outside_dir(&a.repo).display(), source_tree(a).display())),
    ]
}

/// The `--dry-run` text a plan prints: one `PLAN <name> <command>` per step.
fn plan_text(steps: &[(&str, String)]) -> String {
    steps
        .iter()
        .map(|(n, c)| format!("PLAN {n:<16} {c}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Prints one line per step and returns the exit code: non-zero when any step failed.
fn report(lines: &[Line]) -> i32 {
    for l in lines {
        let tag = match l.status {
            Status::Pass => "PASS",
            Status::Fail => "FAIL",
            Status::Skip => "SKIP",
            Status::Warn => "WARN",
        };
        println!("{tag} {:<16} {}", l.name, l.detail);
    }
    let bad = lines.iter().filter(|l| l.status == Status::Fail).count();
    println!("{} step(s): {} FAIL", lines.len(), bad);
    i32::from(bad > 0)
}

/// `--auto`: prove every precondition from the repository state, print the whole plan, and only
/// with `--yes` create and push the tag before running the sequence it unlocks.
fn run_auto(mut a: RelArgs) -> i32 {
    if a.without_lease {
        println!(
            "REFUSE {:<16} --auto keeps the release claim: a tag is created only by the worker that holds release:{}; the manual path (git tag, then --tag <tag> --without-lease) stays the owner's",
            "lease", a.release_name
        );
        return 1;
    }
    if a.tag.is_empty() {
        let derived = std::fs::read_to_string(a.repo.join("Cargo.toml"))
            .ok()
            .and_then(|m| package_version(&m));
        match derived {
            Some(v) => a.tag = format!("v{v}"),
            None => {
                println!(
                    "REFUSE {:<16} Cargo.toml has no [package] version: pass --tag",
                    "version"
                );
                return 1;
            }
        }
    }
    // The whole plan first, before a single ref is touched: the owner reads what will run.
    for (name, cmd) in auto_plan(&a) {
        println!("PLAN {name:<16} {cmd}");
    }
    let prepared = match auto_preflight(&Real, &a) {
        Ok(p) => p,
        Err(r) => {
            println!("REFUSE {:<16} {}", r.name, r.why);
            return 1;
        }
    };
    println!(
        "PREFLIGHT {:<7} {} at {} on {}/{}; {} green run(s); {} commit(s) since {}",
        "ok",
        a.tag,
        short(&prepared.commit),
        a.remote,
        a.branch,
        prepared.runs,
        prepared.commits,
        prepared.previous
    );
    if a.dry_run {
        return 0;
    }
    if !a.yes {
        println!(
            "REFUSED {:<15} nothing created or pushed: pass --yes to run the plan above",
            "yes"
        );
        return 2;
    }
    if let Err(why) = lease_gate(&a, std::io::stdin().is_terminal(), false) {
        println!("FAIL {:<16} {why}", "lease");
        return 1;
    }
    match publish_tag(&Real, &a, &prepared.version) {
        Ok(detail) => println!("PASS {:<16} {detail}", "tag-push"),
        Err(e) => {
            println!("FAIL {:<16} {e}", "tag-push");
            return 1;
        }
    }
    println!(
        "stenio release-engine --auto tag={} repo={} host={} container={}",
        a.tag,
        a.repo.display(),
        a.host,
        a.container
    );
    report(&run_steps(&Real, &a))
}

pub fn run_cli(argv: &[String]) -> i32 {
    let a = match RelArgs::try_parse_from(argv) {
        Ok(a) => a,
        Err(e) => {
            return crate::util::usage_exit(&e);
        }
    };
    if a.tag.is_empty() && !a.auto {
        eprintln!("give --tag v<version>, or --auto to derive it from Cargo.toml");
        return 2;
    }
    if !valid(&a) {
        eprintln!(
            "unsafe characters in a tag, branch, remote, host, container, service or path: refusing to run"
        );
        return 2;
    }
    if a.auto {
        return run_auto(a);
    }
    if a.dry_run {
        for (name, cmd) in plan(&a) {
            println!("PLAN {:<16} {cmd}", name);
        }
        return 0;
    }
    let signed_only = a.without_lease && crate::gate::host_requires_grant();
    if let Err(why) = lease_gate(&a, std::io::stdin().is_terminal(), signed_only) {
        println!("FAIL {:<16} {why}", "lease");
        return 1;
    }
    println!(
        "stenio release-engine tag={} repo={} host={} container={}",
        a.tag,
        a.repo.display(),
        a.host,
        a.container
    );
    report(&run_steps(&Real, &a))
}

// ── offline tests with a scripted runner ───────────────────────────────────
pub struct Fake(std::collections::BTreeMap<String, (i32, String)>);

fn key(argv: &[String]) -> String {
    argv.join(" ")
}

impl Runner for Fake {
    fn run(&self, _dir: Option<&Path>, argv: &[String], _t: Duration) -> Result<Out, String> {
        if let Some((code, s)) = self.0.get(&key(argv)) {
            return Ok(Out {
                code: *code,
                stdout: s.clone(),
            });
        }
        // The installed binary answers with whatever the file on disk says, so the copy that the
        // install step performs is observable without touching the real installation.
        if argv.len() == 2
            && argv[1] == "--version"
            && let Ok(s) = std::fs::read_to_string(&argv[0])
        {
            return Ok(Out {
                code: 0,
                stdout: format!("stenio {}\n", s.trim()),
            });
        }
        Err(format!("not scripted: {}", key(argv)))
    }
}

const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
/// The object an annotated tag points to, which is never the commit it names.
const TAG_OBJECT: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

/// The two `refs/tags/<tag>` arguments `git ls-remote` needs: the tag and its peeled object.
fn tag_refs(tag: &str) -> (String, String) {
    (format!("refs/tags/{tag}"), format!("refs/tags/{tag}^{{}}"))
}

/// The argv of the `gh run list` the release preflight reads, for one commit.
fn gh_runs_argv(commit: &str) -> Vec<String> {
    [
        "gh",
        "run",
        "list",
        "--commit",
        commit,
        "--json",
        "workflowName,status,conclusion",
        "--limit",
        "50",
    ]
    .map(String::from)
    .to_vec()
}

static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// One `[[package]]` block of a `Cargo.lock`, enough for [`lockfile_versions`].
fn package_entry(name: &str, version: &str) -> String {
    format!("[[package]]\nname = \"{name}\"\nversion = \"{version}\"\n")
}

/// How many `stenio.prev-*` rollback copies an install directory holds.
fn fd_prev_count(dir: &Path) -> usize {
    std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.file_name().to_string_lossy().starts_with("stenio.prev-"))
                .count()
        })
        .unwrap_or(0)
}

/// A throwaway repo/install tree, so the install step copies real files it owns.
fn fixture_tree(old: &str, new: &str) -> (RelArgs, PathBuf) {
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let root = std::env::temp_dir().join(format!("stenio-releng-{}-{n}", std::process::id()));
    let repo = root.join("repo");
    let install = root.join("install");
    let source = root.join("source-tree");
    let _ = std::fs::create_dir_all(repo.join("target/release"));
    let _ = std::fs::create_dir_all(&install);
    let _ = std::fs::create_dir_all(&source);
    // GB-843: the scope steps must scan a vault, never the test process's cwd. Every fixture
    // therefore carries its own vault root (queue and hook-fixtures script included), passed
    // the same way the operator passes --vault; a fixture that empties it turns the steps red.
    let vault = root.join("vault");
    let _ = std::fs::create_dir_all(vault.join("governance"));
    let _ = std::fs::write(
        vault.join(crate::opportunity::BACKLOG_REL),
        "| **GB-0** | fixture queue |\n",
    );
    let _ = std::fs::create_dir_all(vault.join("scripts/agent-hooks"));
    let _ = std::fs::write(vault.join(crate::hook_fixtures::SCRIPT_REL), "#!/bin/sh\n");
    let a = RelArgs {
        tag: "v4.18.0".to_string(),
        auto: false,
        yes: false,
        remote: "origin".into(),
        branch: "main".into(),
        repo: repo.clone(),
        host: "kuaray".into(),
        container: "miracena-stenio".into(),
        compose_dir: "/srv/data/miracena".into(),
        service: "stenio".into(),
        image_repo: DEFAULT_IMAGE_REPO.into(),
        wait_secs: 0,
        build_timeout_secs: 1,
        install_dir: Some(install.clone()),
        rollout: None,
        source_tree: Some(source),
        vault: Some(vault),
        skip_ci: true,
        dry_run: false,
        worker: None,
        release_name: "stenio".to_string(),
        without_lease: false,
        grant: None,
    };
    let _ = std::fs::write(repo.join("target/release/stenio"), new);
    let _ = std::fs::write(install.join("stenio"), old);
    // The lockfile the metadata step is compared against: it pins the tag version, and the cases
    // that need it stale rewrite it.
    let _ = std::fs::write(
        repo.join("Cargo.lock"),
        package_entry("stenio", a.tag.trim_start_matches('v')),
    );
    // Only the `[package]` table names the engine: the dependency below carries its own version
    // and must not be read as ours.
    let _ = std::fs::write(
        repo.join("Cargo.toml"),
        format!(
            "[package]\nname = \"stenio\"\nversion = \"{}\"\n\n[dependencies]\nclap = {{ version = \"4.5\" }}\n",
            a.tag.trim_start_matches('v')
        ),
    );
    (a, root)
}

fn scripted(
    a: &RelArgs,
    remote_version: &str,
) -> std::collections::BTreeMap<String, (i32, String)> {
    let repo = a.repo.display().to_string();
    let tag = a.tag.clone();
    let version = a.tag.trim_start_matches('v');
    let bin = a
        .install_dir
        .as_ref()
        .map(|d| d.join("stenio").display().to_string())
        .unwrap_or_default();
    let vault = release_vault(a).display().to_string();
    let mut m = std::collections::BTreeMap::new();
    let ok = |s: &str| (0, format!("{s}\n"));
    let ssh =
        |script: &str| key(&["ssh", "-o", "BatchMode=yes", "kuaray", script].map(String::from));
    m.insert(
        key(&[
            "git",
            "-C",
            &repo,
            "rev-parse",
            "--verify",
            "-q",
            &format!("{tag}^{{commit}}"),
        ]
        .map(String::from)),
        ok(SHA_A),
    );
    m.insert(
        key(&["git", "-C", &repo, "rev-parse", "HEAD"].map(String::from)),
        ok(SHA_A),
    );
    m.insert(
        key(&[
            "git",
            "-C",
            &repo,
            "ls-remote",
            "--tags",
            "origin",
            &format!("refs/tags/{tag}"),
            &format!("refs/tags/{tag}^{{}}"),
        ]
        .map(String::from)),
        // An annotated tag answers with the tag object AND the commit it peels to. The object differs from the
        // commit on purpose: comparing the object is exactly the false failure this fixture pins (GB-136).
        ok(&format!(
            "{TAG_OBJECT}\trefs/tags/{tag}\n{SHA_A}\trefs/tags/{tag}^{{}}"
        )),
    );
    m.insert(
        key(&[&bin, "--gate", "--path", &repo].map(String::from)),
        ok("PASS: 0 blocking violations"),
    );
    m.insert(
        key(&["cargo", "build", "--release", "--locked"].map(String::from)),
        ok(""),
    );
    if let Some(dir) = a.install_dir.as_ref() {
        m.insert(key(&binary_parity_argv(a, dir)), ok(""));
    }
    // The freshly built binary announces the same plan this engine has, so `plan-parity` passes.
    // The mutation cases below rewrite exactly this entry to drive the FAIL and WARN paths.
    m.insert(key(&dry_run_argv(a)), ok(&plan_text(&plan(a))));
    m.insert(
        key(&lockfile_argv()),
        ok(&format!(
            "{{\"packages\":[{{\"name\":\"stenio\",\"version\":\"{version}\",\"manifest_path\":\"{repo}/Cargo.toml\"}}]}}"
        )),
    );
    m.insert(
        key(&[&format!("{repo}/target/release/stenio"), "--guardian"].map(String::from)),
        ok("Guardian: 15 Stenio core modules audited with Zero Tampering."),
    );
    let tree = source_tree(a).display().to_string();
    m.insert(
        key(&["git", "-C", &tree, "rev-parse", "HEAD"].map(String::from)),
        ok(SHA_A),
    );
    m.insert(
        key(&[&bin, "--guardian"].map(String::from)),
        ok("Guardian: 15 Stenio core modules audited with Zero Tampering."),
    );
    m.insert(
        ssh("docker tag $(docker inspect -f '{{.Image}}' miracena-stenio) stenio-sentinel:prev-4.17.0"),
        ok(""),
    );
    m.insert(
        ssh(&format!(
            "docker pull {DEFAULT_IMAGE_REPO}:4.18.0 && docker tag {DEFAULT_IMAGE_REPO}:4.18.0 {DEFAULT_IMAGE_REPO}:4"
        )),
        ok(""),
    );
    m.insert(
        ssh("docker image inspect -f '{{.Id}}' stenio-sentinel:prev-4.17.0"),
        ok("sha256:abc"),
    );
    m.insert(
        ssh("cd /srv/data/miracena && docker compose up -d stenio"),
        ok(""),
    );
    m.insert(
        ssh("docker exec miracena-stenio stenio --version"),
        ok(&format!("stenio {remote_version}")),
    );
    m.insert(ssh(&scan_script("miracena-stenio")), ok("scan-rc=0"));
    m.insert(
        key(&[&bin, "--self-test"].map(String::from)),
        ok("self-test ok"),
    );
    m.insert(
        key(&[
            "bash",
            &format!("{vault}/{}", crate::hook_fixtures::SCRIPT_REL),
        ]
        .map(String::from)),
        ok("PASS x\n11/11 cases\nMUTATION OK: mutant fails"),
    );
    m.insert(
        key(&[&bin, "--scope", "vault", "--path", &vault].map(String::from)),
        ok("0 error(s), 6 warning(s)"),
    );
    m.insert(
        key(&[&bin, "--scope", "homelab", "--path", &vault].map(String::from)),
        ok("0 error(s), 23 warning(s)"),
    );
    m
}

/// The answers `--auto` reads before it tags: a clean tree on `main`, `HEAD` = origin/main, the
/// version already bumped, no tag here or there, two commits since the last release, two green runs.
fn auto_answers(a: &RelArgs) -> std::collections::BTreeMap<String, (i32, String)> {
    let repo = a.repo.display().to_string();
    let tag = a.tag.clone();
    let mut m = std::collections::BTreeMap::new();
    let ok = |s: &str| (0, format!("{s}\n"));
    let git = |args: &[&str]| {
        let mut argv = vec!["git".to_string(), "-C".to_string(), repo.clone()];
        argv.extend(args.iter().map(|s| s.to_string()));
        key(&argv)
    };
    m.insert(git(&["status", "--porcelain"]), ok(""));
    m.insert(git(&["rev-parse", "--abbrev-ref", "HEAD"]), ok("main"));
    m.insert(git(&["fetch", "--no-tags", "origin"]), ok(""));
    m.insert(git(&["rev-parse", "HEAD"]), ok(SHA_A));
    m.insert(
        git(&["rev-parse", "--verify", "-q", "origin/main"]),
        ok(SHA_A),
    );
    m.insert(
        git(&["rev-parse", "--verify", "-q", &format!("refs/tags/{tag}")]),
        (1, String::new()),
    );
    let (tag_ref, tag_peel) = tag_refs(&tag);
    m.insert(
        git(&["ls-remote", "--tags", "origin", &tag_ref, &tag_peel]),
        ok(""),
    );
    m.insert(
        git(&["describe", "--tags", "--abbrev=0", "--match", "v*", "HEAD"]),
        ok("v4.17.0"),
    );
    m.insert(
        git(&["log", "--format=%s", "v4.17.0..HEAD"]),
        ok("feat: a\nfix: b"),
    );
    let runs = |conclusions: [&str; 2]| {
        let body = conclusions
            .iter()
            .zip(["ci", "docker"])
            .map(|(c, n)| {
                format!(
                    "{{\"workflowName\":\"{n}\",\"status\":\"completed\",\"conclusion\":\"{c}\"}}"
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        (0, format!("[{body}]"))
    };
    let bin = a
        .install_dir
        .as_ref()
        .map(|d| d.join("stenio").display().to_string())
        .unwrap_or_default();
    m.insert(
        key(&[&bin, "--gate", "--path", &repo].map(String::from)),
        ok("PASS: 0 blocking violations"),
    );
    m.insert(key(&gh_runs_argv(SHA_A)), runs(["success", "success"]));
    m
}

/// Runs the preflight over the answers of `auto_answers`, with one mutation, and returns the label
/// of the refusal (or "none" when it passed).
fn auto_verdict(
    a: &RelArgs,
    change: impl Fn(&mut std::collections::BTreeMap<String, (i32, String)>),
) -> &'static str {
    let mut answers = auto_answers(a);
    change(&mut answers);
    match auto_preflight(&Fake(answers), a) {
        Ok(_) => "none",
        Err(r) => r.name,
    }
}

/// `--auto` before the tag: the pass path, one mutation per precondition it can decide, and the
/// two git commands it publishes with.
fn auto_cases() -> Vec<(String, bool)> {
    // The fixture skips CI for the sequence tests; `--auto` refuses that, so it runs the gate.
    let (mut a, tree) = fixture_tree("4.17.0", "4.18.0");
    a.skip_ci = false;
    let repo = a.repo.display().to_string();
    let tag = a.tag.clone();
    let (tag_ref, tag_peel) = tag_refs(&tag);
    let pass = auto_preflight(&Fake(auto_answers(&a)), &a)
        .is_ok_and(|p| p.version == "4.18.0" && p.commit == SHA_A && p.runs == 2 && p.commits == 2);
    let key_of = |args: &[&str]| {
        let mut argv = vec!["git".to_string(), "-C".to_string(), repo.clone()];
        argv.extend(args.iter().map(|s| s.to_string()));
        key(&argv)
    };
    let dirty = auto_verdict(&a, |m| {
        m.insert(
            key_of(&["status", "--porcelain"]),
            (0, " M src/main.rs\n".to_string()),
        );
    });
    let wrong_branch = auto_verdict(&a, |m| {
        m.insert(
            key_of(&["rev-parse", "--abbrev-ref", "HEAD"]),
            (0, "feat/x\n".to_string()),
        );
    });
    let behind = auto_verdict(&a, |m| {
        m.insert(
            key_of(&["rev-parse", "HEAD"]),
            (0, "cccccccccccccccccccccccccccccccccccccccc\n".to_string()),
        );
    });
    let local_tag = auto_verdict(&a, |m| {
        m.insert(
            key_of(&["rev-parse", "--verify", "-q", &format!("refs/tags/{tag}")]),
            (0, format!("{SHA_A}\n")),
        );
    });
    let remote_tag = auto_verdict(&a, |m| {
        m.insert(
            key_of(&["ls-remote", "--tags", "origin", &tag_ref, &tag_peel]),
            (0, format!("{SHA_A}\trefs/tags/{tag}\n")),
        );
    });
    let nothing = auto_verdict(&a, |m| {
        m.insert(
            key_of(&["log", "--format=%s", "v4.17.0..HEAD"]),
            (0, "\n".to_string()),
        );
    });
    let red = auto_verdict(&a, |m| {
        let full = std::collections::BTreeMap::from([(
            key(&gh_runs_argv(SHA_A)),
            (
                0,
                "[{\"workflowName\":\"ci\",\"status\":\"completed\",\"conclusion\":\"success\"},{\"workflowName\":\"docker\",\"status\":\"completed\",\"conclusion\":\"failure\"}]"
                    .to_string(),
            ),
        )]);
        m.extend(full);
    });
    let short = auto_verdict(&a, |m| {
        m.insert(
            key(&gh_runs_argv(SHA_A)),
            (
                0,
                "[{\"workflowName\":\"ci\",\"status\":\"completed\",\"conclusion\":\"success\"}]"
                    .to_string(),
            ),
        );
    });
    let mut skipping = a.clone();
    skipping.skip_ci = true;
    let skip_ci = auto_verdict(&skipping, |_| {});
    let bin = a
        .install_dir
        .as_ref()
        .map(|d| d.join("stenio").display().to_string())
        .unwrap_or_default();
    let mut gate_answers = auto_answers(&a);
    gate_answers.insert(
        key(&[&bin, "--gate", "--path", &repo].map(String::from)),
        (
            1,
            "AI agent is NOT allowed to complete the task. Found 1 blocking violation(s):\n   1. [ARCH-DRY-DUPLICATION] src/dup.rs:1\n"
                .to_string(),
        ),
    );
    let red_gate = auto_preflight(&Fake(gate_answers), &a)
        .is_err_and(|r| r.name == "engine-gate" && r.why.contains("ARCH-DRY-DUPLICATION"));
    // The tag is only published with the two commands of the plan, and a refused push says the tag
    // stays local instead of claiming a release.
    let mut act = std::collections::BTreeMap::new();
    for (_, argv) in tag_plan(&a, "4.18.0") {
        act.insert(key(&argv), (0, String::new()));
    }
    let published = publish_tag(&Fake(act), &a, "4.18.0");
    let mut refused_push = std::collections::BTreeMap::new();
    let mut argv_pairs = tag_plan(&a, "4.18.0").into_iter();
    if let Some((_, create)) = argv_pairs.next() {
        refused_push.insert(key(&create), (0, String::new()));
    }
    if let Some((_, push)) = argv_pairs.next() {
        refused_push.insert(key(&push), (1, String::new()));
    }
    let push_said = publish_tag(&Fake(refused_push), &a, "4.18.0")
        .is_err_and(|e| e.contains("tag-push exited 1") && e.contains("stays local"));
    let ordered: Vec<&str> = auto_plan(&a).iter().map(|(n, _)| *n).collect();
    let base: Vec<&str> = plan(&a).iter().map(|(n, _)| *n).collect();
    let plan_first = ordered.len() == base.len() + 3
        && ordered.first() == Some(&"auto-preflight")
        && ordered.get(1) == Some(&"tag-create")
        && ordered.get(2) == Some(&"tag-push")
        && ordered.get(3..) == Some(base.as_slice());
    let manifest = package_version(
        "[package]\nname = \"x\"\nversion = \"5.1.0\"\n\n[dependencies]\nclap = { version = \"4.5\" }\n",
    );
    let _ = std::fs::remove_dir_all(&tree);
    vec![
        (
            "--auto proves every precondition and reports the version, commit, runs and commits"
                .to_string(),
            pass,
        ),
        (
            "--auto refuses an uncommitted tree".to_string(),
            dirty == "worktree",
        ),
        (
            "--auto refuses a branch that is not the release branch".to_string(),
            wrong_branch == "branch",
        ),
        (
            "--auto refuses a HEAD the remote does not have".to_string(),
            behind == "main-synced",
        ),
        (
            "--auto refuses a tag that already exists locally".to_string(),
            local_tag == "tag-absent",
        ),
        (
            "--auto refuses a tag that already exists on the remote".to_string(),
            remote_tag == "tag-absent",
        ),
        (
            "--auto refuses when nothing was committed since the last release".to_string(),
            nothing == "changelog",
        ),
        ("--auto refuses a red branch".to_string(), red == "main-ci"),
        (
            "--auto waits for the second workflow instead of tagging on one green run".to_string(),
            short == "main-ci",
        ),
        (
            "--auto refuses --skip-ci: a release never starts unchecked".to_string(),
            skip_ci == "main-ci",
        ),
        (
            "--auto refuses a tree with a blocking engine-gate finding before creating a tag (GB-840)"
                .to_string(),
            red_gate,
        ),
        (
            "--auto refuses a tag whose version Cargo.toml does not declare".to_string(),
            auto_verdict(
                &RelArgs {
                    tag: "v4.19.0".to_string(),
                    ..a.clone()
                },
                |_| {},
            ) == "version",
        ),
        (
            "--auto publishes the annotated tag and the one ref, never --tags or -f".to_string(),
            published.is_ok_and(|d| d.contains("v4.18.0") && d.contains("origin")),
        ),
        (
            "--auto reports a refused push as a local tag, not as a release".to_string(),
            push_said,
        ),
        (
            "--auto prints its preconditions and the tag before the sequence".to_string(),
            plan_first,
        ),
        (
            "package_version reads [package] and ignores a dependency's version".to_string(),
            manifest.as_deref() == Some("5.1.0"),
        ),
    ]
}

/// Cases for `--self-test`: the sequence passes when both hosts agree, fails on version drift,
/// and stops at the first failing prerequisite.
pub fn self_test_cases() -> Vec<(String, bool)> {
    let (a, tree) = fixture_tree("4.17.0", "4.18.0");
    let good = run_steps(&Fake(scripted(&a, "4.18.0")), &a);
    let scanned = tree.join("vault").display().to_string();
    let rollback = a
        .install_dir
        .as_ref()
        .is_some_and(|d| d.join("stenio.prev-4.17.0").is_file());
    let _ = std::fs::remove_dir_all(&tree);
    let (a2, tree2) = fixture_tree("4.17.0", "4.18.0");
    let drift = run_steps(&Fake(scripted(&a2, "4.17.0")), &a2);
    let _ = std::fs::remove_dir_all(&tree2);
    let (a3, tree3) = fixture_tree("4.17.0", "4.18.0");
    let missing = run_steps(&Fake(std::collections::BTreeMap::new()), &a3);
    let _ = std::fs::remove_dir_all(&tree3);
    let (a5, tree5) = fixture_tree("4.17.0", "4.18.0");
    let mut answers = scripted(&a5, "4.18.0");
    let script = scan_script("miracena-stenio");
    let argv = ["ssh", "-o", "BatchMode=yes", "kuaray", &script].map(String::from);
    answers.insert(key(&argv), (0, "scan-rc=137".to_string()));
    let killed = run_steps(&Fake(answers), &a5);
    let _ = std::fs::remove_dir_all(&tree5);
    // A refused `cargo build --locked` leaves the previous binary in target/release: the tag says
    // 4.18.0 while the file still declares 4.19.0. That is a FAIL before anything is installed.
    let (a4, tree4) = fixture_tree("4.17.0", "4.19.0");
    let stale = run_steps(&Fake(scripted(&a4, "4.18.0")), &a4);
    let untouched = a4.install_dir.as_ref().is_some_and(|d| {
        std::fs::read_to_string(d.join("stenio")).is_ok_and(|s| s.trim() == "4.17.0")
            && !d.join("stenio.prev-4.17.0").is_file()
    });
    let _ = std::fs::remove_dir_all(&tree4);
    // A stale Cargo.lock stops the sequence before the build is even attempted: both the easier
    // path (metadata refuses) and the one that actually bit us (metadata --no-deps exits 0 while
    // the lock pins another version).
    let (a5, tree5) = fixture_tree("4.17.0", "4.18.0");
    let mut stale_lock = scripted(&a5, "4.18.0");
    stale_lock.insert(key(&lockfile_argv()), (101, String::new()));
    let lockfail = run_steps(&Fake(stale_lock), &a5);
    let _ = std::fs::remove_dir_all(&tree5);
    let (a6, tree6) = fixture_tree("4.17.0", "4.18.0");
    let _ = std::fs::write(
        a6.repo.join("Cargo.lock"),
        package_entry("stenio", "4.19.0"),
    );
    let driftlock = run_steps(&Fake(scripted(&a6, "4.18.0")), &a6);
    let _ = std::fs::remove_dir_all(&tree6);
    // The whole point of GB-073: a release that adds a gate used to be approved by the engine that
    // lacked it. Here the built binary plans one step this engine does not know, so the sequence
    // must FAIL by name and stop before installing.
    let (a7, tree7) = fixture_tree("4.17.0", "4.18.0");
    let mut ahead_steps = plan(&a7);
    ahead_steps.push((
        "new-gate",
        "target/release/stenio --gate --strict".to_string(),
    ));
    let mut ahead = scripted(&a7, "4.18.0");
    ahead.insert(key(&dry_run_argv(&a7)), (0, plan_text(&ahead_steps)));
    let ahead_run = run_steps(&Fake(ahead), &a7);
    let _ = std::fs::remove_dir_all(&tree7);
    // The other direction is not a failure: the built binary dropped a step this engine knows.
    let (a8, tree8) = fixture_tree("4.17.0", "4.18.0");
    let mut behind_steps = plan(&a8);
    behind_steps.retain(|(n, _)| *n != "integrity");
    let mut behind = scripted(&a8, "4.18.0");
    behind.insert(key(&dry_run_argv(&a8)), (0, plan_text(&behind_steps)));
    let behind_run = run_steps(&Fake(behind), &a8);
    let _ = std::fs::remove_dir_all(&tree8);
    // A binary whose `--dry-run` fails cannot prove parity: FAIL with the raw output, never PASS.
    let (a9, tree9) = fixture_tree("4.17.0", "4.18.0");
    let mut broken = scripted(&a9, "4.18.0");
    broken.insert(
        key(&dry_run_argv(&a9)),
        (
            2,
            "error: unrecognized subcommand 'release-engine'".to_string(),
        ),
    );
    let broken_run = run_steps(&Fake(broken), &a9);
    let _ = std::fs::remove_dir_all(&tree9);
    // GB-274: an existing installed binary whose `--version` yields nothing cannot be backed up under
    // a version name. The install step must FAIL before overwriting it, and nothing after it runs.
    let (a10, tree10) = fixture_tree("4.17.0", "4.18.0");
    let mut unreadable = scripted(&a10, "4.18.0");
    let bin10 = a10
        .install_dir
        .as_ref()
        .map(|d| d.join("stenio"))
        .unwrap_or_default();
    unreadable.insert(
        key(&[bin10.display().to_string(), "--version".to_string()]),
        (1, String::new()),
    );
    let unreadable_run = run_steps(&Fake(unreadable), &a10);
    let unreadable_untouched = std::fs::read_to_string(&bin10).is_ok_and(|s| s.trim() == "4.17.0");
    let _ = std::fs::remove_dir_all(&tree10);
    // GB-274: the installed binary already is the new version (an interrupted earlier run). Install
    // and retag SKIP with that reason instead of a silent "no previous", and no rollback is claimed.
    let (a11, tree11) = fixture_tree("4.18.0", "4.18.0");
    let same_run = run_steps(&Fake(scripted(&a11, "4.18.0")), &a11);
    let same_no_prev = a11
        .install_dir
        .as_ref()
        .is_some_and(|d| fd_prev_count(d) == 0);
    let _ = std::fs::remove_dir_all(&tree11);
    // GB-274 (c): the closing step verifies the rollback exists. Removing the prev tag from kuaray
    // (docker inspect fails) turns the good run red, naming the missing tag; removing the local
    // copy does the same through a direct call. The good run counts what it iterated.
    let (a12, tree12) = fixture_tree("4.17.0", "4.18.0");
    let mut no_tag = scripted(&a12, "4.18.0");
    no_tag.insert(
        key(&[
            "ssh",
            "-o",
            "BatchMode=yes",
            "kuaray",
            "docker image inspect -f '{{.Id}}' stenio-sentinel:prev-4.17.0",
        ]
        .map(String::from)),
        (1, String::new()),
    );
    let no_tag_run = run_steps(&Fake(no_tag), &a12);
    let local_gone = a12
        .install_dir
        .as_ref()
        .map(|d| std::fs::remove_file(d.join("stenio.prev-4.17.0")).is_ok())
        .unwrap_or(false);
    let no_local = check_rollback(
        &Fake(scripted(&a12, "4.18.0")),
        &a12,
        "4.18.0",
        "4.17.0",
        true,
    );
    let _ = std::fs::remove_dir_all(&tree12);
    // GB-472: all three runs of the tag commit conclude, one of them red. The sequence must stop
    // at `ci` — not build, not install — because publishing from a red commit is the defect.
    let (mut a13, tree13) = fixture_tree("4.17.0", "4.18.0");
    a13.skip_ci = false;
    let mut ci_failed = scripted(&a13, "4.18.0");
    ci_failed.insert(
        key(&gh_runs_argv(SHA_A)),
        (
            0,
            r#"[{"workflowName":"ci","status":"completed","conclusion":"success"},{"workflowName":"docker","status":"completed","conclusion":"failure"},{"workflowName":"release","status":"completed","conclusion":"success"}]"#
                .to_string(),
        ),
    );
    let ci_failed_run = run_steps(&Fake(ci_failed), &a13);
    let ci_stopped = ci_failed_run
        .iter()
        .any(|l| l.name == "ci" && l.status == Status::Fail)
        && !ci_failed_run
            .iter()
            .any(|l| l.name == "lockfile" || l.name == "install");
    let _ = std::fs::remove_dir_all(&tree13);
    let unsafe_tag = !valid(&RelArgs {
        tag: "v1;rm".into(),
        ..a.clone()
    });
    // GB-036: the release must refuse a tree whose gate is red, before the build. The tree really
    // holds a duplicated 9-line block (the DRY engine sees it), and the gate step answers red.
    let (a14, tree14) = fixture_tree("4.17.0", "4.18.0");
    let planted = "fn planted() {\n    let uno = 1;\n    let dos = 2;\n    let tres = uno + dos;\n    let cuatro = tres * 2;\n    let cinco = cuatro - 1;\n    let seis = cinco + 3;\n    let siete = seis * seis;\n    println!(\"{uno} {dos} {tres} {cuatro} {cinco} {seis} {siete}\");\n}\n";
    let _ = std::fs::write(
        a14.repo.join("src-planted.rs"),
        format!("{planted}\n{planted}"),
    );
    let (planted_found, _, _) =
        crate::dry::scan_dry_directory(&a14.repo, 6, &crate::baseline::Whitelist::default());
    let planted_is_duplicate = planted_found
        .iter()
        .any(|v| v.rule_id == "ARCH-DRY-DUPLICATION");
    let repo14 = a14.repo.display().to_string();
    let bin14 = a14
        .install_dir
        .as_ref()
        .map(|d| d.join("stenio").display().to_string())
        .unwrap_or_default();
    let mut red_gate = scripted(&a14, "4.18.0");
    red_gate.insert(
        key(&[&bin14, "--gate", "--path", &repo14].map(String::from)),
        (
            1,
            format!(
                "AI agent is NOT allowed to complete the task. Found {} blocking violation(s):\n   1. [ARCH-DRY-DUPLICATION] src-planted.rs:1",
                planted_found.len()
            ),
        ),
    );
    let gate_run = run_steps(&Fake(red_gate), &a14);
    let gate_stopped = gate_run.iter().any(|l| {
        l.name == "engine-gate"
            && l.status == Status::Fail
            && l.detail.contains("blocking")
            && l.detail.contains("ARCH-DRY-DUPLICATION")
    }) && !gate_run.iter().any(|l| l.name == "build");
    let _ = std::fs::remove_dir_all(&tree14);
    // GB-843: a release started outside the vault (the release clone holds no queue) resolved
    // the clone as the scan root and reported its 0 errors as the vault's. With a queue-less
    // resolved root both scope steps must turn red and name that root. The scripted map holds
    // no scan answers for it, so reaching the scan at all would surface as a different detail
    // and fail the case: the refusal must happen before the scan.
    let (mut a15, tree15) = fixture_tree("4.17.0", "4.18.0");
    let queue_less = tree15.join("release-clone");
    let _ = std::fs::create_dir_all(&queue_less);
    a15.vault = Some(queue_less.clone());
    let blind = run_steps(&Fake(scripted(&a15, "4.18.0")), &a15);
    let missing_root = queue_less.display().to_string();
    let blind_scopes_red = ["scope-vault", "scope-homelab"].iter().all(|name| {
        blind.iter().any(|l| {
            l.name == *name
                && l.status == Status::Fail
                && l.detail.contains("blind spot")
                && l.detail.contains(missing_root.as_str())
                && l.detail.contains(crate::opportunity::BACKLOG_REL)
        })
    });
    let _ = std::fs::remove_dir_all(&tree15);
    // GB-843: the real vault has findings. A red scan must say how many and in which tree.
    let (a16, tree16) = fixture_tree("4.17.0", "4.18.0");
    let red_root = release_vault(&a16).display().to_string();
    let mut red_answers = scripted(&a16, "4.18.0");
    let red_bin = a16
        .install_dir
        .as_ref()
        .map(|d| d.join("stenio").display().to_string())
        .unwrap_or_default();
    for scope in ["vault", "homelab"] {
        red_answers.insert(
            key(&[&red_bin, "--scope", scope, "--path", &red_root].map(String::from)),
            (
                1,
                "[ERROR] X\n\nSummary: 706 error(s), 758 warning(s)\n".to_string(),
            ),
        );
    }
    let red_scan = run_steps(&Fake(red_answers), &a16);
    let red_scopes_counted = ["scope-vault", "scope-homelab"].iter().all(|name| {
        red_scan.iter().any(|l| {
            l.name == *name
                && l.status == Status::Fail
                && l.detail.contains("706 error(s)")
                && l.detail.contains(red_root.as_str())
        })
    });
    let _ = std::fs::remove_dir_all(&tree16);
    // GB-079 + GB-841: the two vault scopes and the final installed-guardian check close the
    // release, in this order.
    let planned: Vec<&str> = plan(&a).iter().map(|(n, _)| *n).collect();
    let scopes_last = planned.ends_with(&[
        "hook-fixtures",
        "scope-vault",
        "scope-homelab",
        "installed-guardian",
    ]);
    // GB-078: `plan()` (what `--dry-run` announces) and `run_steps()` are two hand-kept lists, and
    // during 4.23.0 one listed plan-parity where the other ran binary-version. The parity fixture
    // could not see it: it compares `plan()` with the plan text `plan()` produced. The good fixture
    // walks every step, so its Line names must equal the plan's names — same set, same order.
    let executed: Vec<&str> = good.iter().map(|l| l.name).collect();
    let same_sequence = executed == planned;
    let rolled = rollout_cases();
    vec![
        (
            "release-engine rollout updates every target and proves parity".to_string(),
            rolled[0],
        ),
        (
            "release-engine rollout restores a failing target and stops".to_string(),
            rolled[1],
        ),
        (
            "release-engine rollout parity names a target that differs".to_string(),
            rolled[2],
        ),
        (
            "release-engine rollout touches nothing after a failed step".to_string(),
            rolled[3],
        ),
        (
            "release-engine bad tag stops the sequence".to_string(),
            missing.len() == 1 && missing.first().is_some_and(|l| l.status == Status::Fail),
        ),
        (
            "release-engine plan covers every step".to_string(),
            plan_is_complete(&planned),
        ),
        (
            "release-engine sees the planted duplication its gate blocks on".to_string(),
            planted_is_duplicate,
        ),
        (
            "release-engine fails the engine gate before the build".to_string(),
            gate_stopped,
        ),
        (
            "release-engine refuses an unsafe tag".to_string(),
            unsafe_tag,
        ),
        (
            "release-engine version drift is a FAIL".to_string(),
            drift
                .iter()
                .any(|l| l.name == "kuaray-version" && l.status == Status::Fail),
        ),
        (
            "release-engine fails when a scan in the redeployed container is killed".to_string(),
            killed
                .iter()
                .any(|l| l.name == "kuaray-scan" && l.status == Status::Fail),
        ),
        (
            "release-engine fails when a scan in the redeployed container is killed".to_string(),
            killed
                .iter()
                .any(|l| l.name == "kuaray-scan" && l.status == Status::Fail),
        ),
        (
            "release-engine good run passes every step".to_string(),
            good.iter().all(|l| l.status != Status::Fail) && good.len() == planned.len(),
        ),
        (
            "release-engine ci failure stops the sequence before install".to_string(),
            ci_stopped,
        ),
        (
            "release-engine fails when the built binary declares another version".to_string(),
            stale
                .iter()
                .any(|l| l.name == "binary-version" && l.status == Status::Fail)
                && !stale.iter().any(|l| l.name == "install")
                && untouched,
        ),
        (
            "release-engine stops before the build on a stale lockfile".to_string(),
            lockfail
                .last()
                .is_some_and(|l| l.name == "lockfile" && l.status == Status::Fail)
                && !lockfail.iter().any(|l| l.name == "build"),
        ),
        (
            "release-engine compares the lock version when cargo metadata accepts it".to_string(),
            driftlock
                .last()
                .is_some_and(|l| l.name == "lockfile" && l.status == Status::Fail)
                && driftlock
                    .iter()
                    .any(|l| l.detail.contains("4.19.0") && l.detail.contains("4.18.0"))
                && !driftlock.iter().any(|l| l.name == "build"),
        ),
        ("release-engine keeps a rollback copy".to_string(), rollback),
        (
            "release-engine warns when the built binary plans a step this engine lacks".to_string(),
            ahead_run.iter().any(|l| {
                l.name == "plan-parity" && l.status == Status::Warn && l.detail.contains("new-gate")
            }) && ahead_run
                .iter()
                .any(|l| l.name == "install" && l.status == Status::Pass),
        ),
        (
            "release-engine fails when the built binary drops a step".to_string(),
            behind_run
                .iter()
                .any(|l| l.name == "plan-parity" && l.status == Status::Fail)
                && !behind_run.iter().any(|l| l.name == "install"),
        ),
        (
            "release-engine fails when the built binary cannot print its plan".to_string(),
            broken_run.iter().any(|l| {
                l.name == "plan-parity"
                    && l.status == Status::Fail
                    && l.detail.contains("unrecognized subcommand")
            }) && !broken_run.iter().any(|l| l.name == "install"),
        ),
        (
            "release-engine fails before overwriting a binary whose version is unreadable"
                .to_string(),
            unreadable_run.last().is_some_and(|l| {
                l.name == "install" && l.status == Status::Fail && l.detail.contains("refusing")
            }) && unreadable_untouched,
        ),
        (
            "release-engine says the installed binary already was the new version".to_string(),
            same_run.iter().all(|l| l.status != Status::Fail)
                && same_run.iter().any(|l| {
                    l.name == "install"
                        && l.status == Status::Skip
                        && l.detail.contains("already was")
                })
                && same_run.iter().any(|l| {
                    l.name == "kuaray-retag"
                        && l.status == Status::Skip
                        && l.detail.contains("already was")
                })
                && same_no_prev,
        ),
        (
            "release-engine verifies the rollback artifacts exist after the run".to_string(),
            good.iter().any(|l| {
                l.name == "rollback-kept" && l.status == Status::Pass && l.detail.starts_with("2/2")
            }) && no_tag_run.iter().any(|l| {
                l.name == "rollback-kept"
                    && l.status == Status::Fail
                    && l.detail.contains("1/2")
                    && l.detail.contains("prev-4.17.0")
            }) && local_gone
                && no_local.status == Status::Fail
                && no_local.detail.contains("1/2")
                && no_local.detail.contains("stenio.prev-4.17.0"),
        ),
        (
            "release-engine plan keeps the vault scopes last, in order".to_string(),
            scopes_last,
        ),
        (
            "release-engine scope steps outside the vault fail naming the queue-less root (GB-843)"
                .to_string(),
            blind_scopes_red,
        ),
        (
            "release-engine scope report prints the scanned vault path (GB-843)".to_string(),
            ["scope-vault", "scope-homelab"].iter().all(|name| {
                good.iter().any(|l| {
                    l.name == *name
                        && l.status == Status::Pass
                        && l.detail.contains(scanned.as_str())
                })
            }),
        ),
        (
            "release-engine red scope step reports the finding count and the tree (GB-843)"
                .to_string(),
            red_scopes_counted,
        ),
        (
            "release-engine run order matches the dry-run plan".to_string(),
            same_sequence,
        ),
        (
            "release-engine hook-fixtures: green passes, mutant survives fails, no script skips"
                .to_string(),
            hook_fixture_step_cases(),
        ),
        (
            "release-engine source-sync fast-forwards a behind tree and fails dirty/diverged/missing (GB-841)"
                .to_string(),
            source_sync_cases(),
        ),
        (
            "release-engine installed-guardian runs from outside the build checkout as last step (GB-841)"
                .to_string(),
            installed_guardian_cases(),
        ),
    ]
    .into_iter()
    .chain(auto_cases())
    .collect()
}

/// The rollout over a scripted pair of targets: a service and a plain client.
fn rollout_cases() -> [bool; 4] {
    let (a, tree) = fixture_tree("4.17.0", "4.18.0");
    let declaration = "[[target]]\nhost = \"srv\"\npath = \"/opt/s/stenio\"\nsudo = true\n\
        backup_unit = \"s-backup.service\"\nrestart = \"s.service\"\n\
        health = \"http://127.0.0.1:1/healthz\"\n\
        [[target]]\nhost = \"cli\"\npath = \"~/.local/bin/stenio\"\n";
    let file = a.repo.join(rollout::DECLARATION);
    let made = file
        .parent()
        .map_or(Ok(()), std::fs::create_dir_all)
        .and_then(|()| std::fs::write(&file, declaration));
    let built = a.repo.join("target/release/stenio");
    let (Ok(()), Ok(targets), Ok(sha)) = (made, rollout::load(&file), rollout::digest(&built))
    else {
        return [false; 4];
    };
    let release = rollout::Release {
        binary: &built,
        version: "4.18.0",
        sha256: &sha,
    };
    let mut good = scripted(&a, "4.18.0");
    for t in &targets {
        for (argv, answer) in rollout::scripted(t, &release, "4.17.0") {
            good.insert(key(&argv), (0, answer));
        }
    }
    let find = |lines: &[Line], name: &str| lines.iter().find(|l| l.name == name).cloned();
    let is = |lines: &[Line], name: &str, status: Status, text: &str| {
        find(lines, name).is_some_and(|l| l.status == status && l.detail.contains(text))
    };
    let run = run_steps(&Fake(good.clone()), &a);
    let all =
        is(&run, "rollout", Status::Pass, "2/2") && is(&run, "rollout-parity", Status::Pass, "2/2");
    let Some(server) = targets.first() else {
        return [false; 4];
    };
    let mut sick = good.clone();
    sick.insert(
        key(&rollout::activate_argv(server, &release)),
        (1, String::new()),
    );
    let run = run_steps(&Fake(sick), &a);
    let restored = is(&run, "rollout", Status::Fail, "restored 4.17.0")
        && is(&run, "rollout", Status::Fail, "1 target(s) not updated");
    let mut drifted = good.clone();
    drifted.insert(
        key(&rollout::parity_argv(server)),
        (0, "0000  /opt/s/stenio\nstenio 4.18.0\n".to_string()),
    );
    let run = run_steps(&Fake(drifted), &a);
    let named = is(&run, "rollout-parity", Status::Fail, "1/2")
        && is(&run, "rollout-parity", Status::Fail, "srv:/opt/s/stenio");
    let mut broken = good;
    broken.insert(
        key(&[built.display().to_string(), "--guardian".to_string()]),
        (1, String::new()),
    );
    let run = run_steps(&Fake(broken), &a);
    let untouched = is(&run, "rollout", Status::Skip, "no other target");
    let _ = std::fs::remove_dir_all(&tree);
    [all, restored, named, untouched]
}

/// Rule 12.3: the step count is derived from `plan()`, never typed. What is pinned instead is the
/// order that matters: unique names, and `rollback-kept` after the kuaray steps it verifies and
/// before the verification tail (the hook fixtures and the vault scopes close the run, see
/// `scopes_last`).
fn plan_is_complete(planned: &[&str]) -> bool {
    let pos = |n: &str| planned.iter().position(|p| *p == n);
    let unique = planned
        .iter()
        .enumerate()
        .all(|(i, n)| !planned[..i].contains(n));
    let rollback_ok = match (
        pos("kuaray-version"),
        pos("rollback-kept"),
        pos("self-test"),
    ) {
        (Some(k), Some(r), Some(s)) => k < r && r < s,
        _ => false,
    };
    // GB-036: the engine's own gate is a prerequisite of the build, not a tail step.
    let gate_before_build = match (pos("lockfile"), pos("engine-gate"), pos("build")) {
        (Some(l), Some(g), Some(b)) => l < g && g < b,
        _ => false,
    };
    // GB-841: the audited source tree is synced after install, and the installed guardian closes the run.
    let sync_and_guardian = match (pos("install"), pos("source-sync"), pos("self-test")) {
        (Some(i), Some(s), Some(t)) => {
            i < s && s < t && planned.last() == Some(&"installed-guardian")
        }
        _ => false,
    };
    unique && rollback_ok && gate_before_build && sync_and_guardian
}

/// GB-841: `source-sync` fast-forwards a behind, clean audited tree and refuses dirty, diverged,
/// or missing trees by naming the tree path and the fix.
fn source_sync_cases() -> bool {
    const SHA_OLD: &str = "1111111111111111111111111111111111111111";
    struct SyncFake {
        head: std::sync::Mutex<String>,
        dirty: bool,
        merge_ok: bool,
    }
    impl Runner for SyncFake {
        fn run(&self, _dir: Option<&Path>, argv: &[String], _t: Duration) -> Result<Out, String> {
            let args: Vec<&str> = argv.iter().map(String::as_str).collect();
            match args.as_slice() {
                ["git", "-C", _, "rev-parse", "HEAD"] => Ok(Out {
                    code: 0,
                    stdout: format!(
                        "{}\n",
                        self.head.lock().map(|g| g.clone()).unwrap_or_default()
                    ),
                }),
                ["git", "-C", _, "status", "--porcelain"] => Ok(Out {
                    code: 0,
                    stdout: if self.dirty {
                        " M src/lib.rs\n".to_string()
                    } else {
                        String::new()
                    },
                }),
                ["git", "-C", _, "fetch", "--no-tags", "origin"] => Ok(Out {
                    code: 0,
                    stdout: String::new(),
                }),
                ["git", "-C", _, "merge", "--ff-only", target] => {
                    if self.merge_ok {
                        if let Ok(mut h) = self.head.lock() {
                            *h = (*target).to_string();
                        }
                        Ok(Out {
                            code: 0,
                            stdout: String::new(),
                        })
                    } else {
                        Ok(Out {
                            code: 128,
                            stdout: String::new(),
                        })
                    }
                }
                _ => Err(format!("unexpected: {}", key(argv))),
            }
        }
    }
    let (a, root) = fixture_tree("4.17.0", "4.18.0");
    let tree = source_tree(&a);
    let tree_str = tree.display().to_string();
    let ff = sync_source_tree(
        &SyncFake {
            head: std::sync::Mutex::new(SHA_OLD.to_string()),
            dirty: false,
            merge_ok: true,
        },
        &tree,
        "origin",
        SHA_A,
    );
    let dirty = sync_source_tree(
        &SyncFake {
            head: std::sync::Mutex::new(SHA_OLD.to_string()),
            dirty: true,
            merge_ok: true,
        },
        &tree,
        "origin",
        SHA_A,
    );
    let diverged = sync_source_tree(
        &SyncFake {
            head: std::sync::Mutex::new(SHA_OLD.to_string()),
            dirty: false,
            merge_ok: false,
        },
        &tree,
        "origin",
        SHA_A,
    );
    let missing_path = root.join("no-such-tree");
    let missing = sync_source_tree(
        &SyncFake {
            head: std::sync::Mutex::new(SHA_OLD.to_string()),
            dirty: false,
            merge_ok: true,
        },
        &missing_path,
        "origin",
        SHA_A,
    );
    let _ = std::fs::remove_dir_all(&root);
    ff.status == Status::Pass
        && ff.detail.contains("fast-forwarded")
        && dirty.status == Status::Fail
        && dirty.detail.contains(&tree_str)
        && dirty.detail.contains("merge --ff-only")
        && diverged.status == Status::Fail
        && diverged.detail.contains(&tree_str)
        && diverged.detail.contains("merge --ff-only")
        && missing.status == Status::Fail
        && missing.detail.contains(&missing_path.display().to_string())
}

/// GB-841: `installed-guardian` runs the installed binary from a working directory outside the
/// build checkout and fails with the audited tree path and the fix command when guardian alerts.
fn installed_guardian_cases() -> bool {
    struct Probe {
        code: i32,
        stdout: String,
        cwd: std::sync::Mutex<Option<PathBuf>>,
        argv: std::sync::Mutex<Vec<String>>,
    }
    impl Runner for Probe {
        fn run(&self, dir: Option<&Path>, argv: &[String], _t: Duration) -> Result<Out, String> {
            if let Ok(mut c) = self.cwd.lock() {
                *c = dir.map(Path::to_path_buf);
            }
            if let Ok(mut a) = self.argv.lock() {
                *a = argv.to_vec();
            }
            Ok(Out {
                code: self.code,
                stdout: self.stdout.clone(),
            })
        }
    }
    let (a, root) = fixture_tree("4.17.0", "4.18.0");
    let tree_str = source_tree(&a).display().to_string();
    let expected_bin = a
        .install_dir
        .as_ref()
        .map(|d| d.join("stenio").display().to_string())
        .unwrap_or_default();
    let ok_probe = Probe {
        code: 0,
        stdout: "Guardian: intact\n".to_string(),
        cwd: std::sync::Mutex::new(None),
        argv: std::sync::Mutex::new(Vec::new()),
    };
    let ok_line = check_installed_guardian(&ok_probe, &a, SHA_A);
    let ran_outside = ok_probe
        .cwd
        .lock()
        .ok()
        .and_then(|c| c.clone())
        .is_some_and(|d| !d.starts_with(&a.repo));
    let ran_installed = ok_probe
        .argv
        .lock()
        .ok()
        .is_some_and(|v| *v == [expected_bin, "--guardian".to_string()]);
    let bad_probe = Probe {
        code: 1,
        stdout: "CRITICAL ALERT: core module 'lib.rs' was deleted\n".to_string(),
        cwd: std::sync::Mutex::new(None),
        argv: std::sync::Mutex::new(Vec::new()),
    };
    let bad_line = check_installed_guardian(&bad_probe, &a, SHA_A);
    let _ = std::fs::remove_dir_all(&root);
    ok_line.status == Status::Pass
        && ran_outside
        && ran_installed
        && bad_line.status == Status::Fail
        && bad_line.detail.contains(&tree_str)
        && bad_line.detail.contains("merge --ff-only")
        && bad_line.detail.contains("lib.rs")
}

/// GB-275 at the release step: a scripted runner answers for a temp vault that holds the script.
fn hook_fixture_step_cases() -> bool {
    let files = vec![(
        crate::hook_fixtures::SCRIPT_REL.to_string(),
        "# runner\n".to_string(),
    )];
    let Some(vault) = crate::frappe::write_fixture("relhook", &files) else {
        return false;
    };
    let argv = vec![
        "bash".to_string(),
        vault
            .join(crate::hook_fixtures::SCRIPT_REL)
            .display()
            .to_string(),
    ];
    let answer = |text: &str| {
        Fake(std::collections::BTreeMap::from([(
            key(&argv),
            (0, text.to_string()),
        )]))
    };
    let green = check_hook_fixtures(&answer("11/11 cases\nMUTATION OK: m\n"), &vault);
    let mutant = check_hook_fixtures(&answer("11/11 cases\nMUTATION FAIL: survived\n"), &vault);
    let short = check_hook_fixtures(&answer("10/11 cases\nMUTATION OK: m\n"), &vault);
    let _ = std::fs::remove_dir_all(&vault);
    let empty = std::env::temp_dir().join("stenio-relhook-none");
    let absent = check_hook_fixtures(&answer(""), &empty);
    green.status == Status::Pass
        && mutant.status == Status::Fail
        && short.status == Status::Fail
        && absent.status == Status::Skip
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixtures() {
        crate::testkit::assert_cases(self_test_cases());
    }

    /// GB-472: a short list waits, a concluded red set is the answer, and the deadline ends it.
    #[test]
    fn ci_wait_waits_for_the_expected_runs() {
        let long = Duration::from_secs(1200);
        let short = Duration::from_secs(0);
        assert_eq!(ci_wait(2, true, short, long, REQUIRED_RUNS), CiWait::Wait);
        assert_eq!(ci_wait(0, false, short, long, REQUIRED_RUNS), CiWait::Wait);
        assert_eq!(ci_wait(3, false, short, long, REQUIRED_RUNS), CiWait::Wait);
        assert_eq!(ci_wait(3, true, short, long, REQUIRED_RUNS), CiWait::Ready);
        assert_eq!(
            ci_wait(2, true, Duration::from_secs(1201), long, REQUIRED_RUNS),
            CiWait::TimedOut
        );
        // Before a tag exists only `ci.yml` and `docker.yml` run for the commit.
        assert_eq!(ci_wait(2, true, short, long, MAIN_RUNS), CiWait::Ready);
        assert_eq!(ci_wait(1, true, short, long, MAIN_RUNS), CiWait::Wait);
    }
}

#[cfg(test)]
mod lease_gate_tests {
    use super::*;

    /// Without the claim: a terminal as before, and only a grant once grants are required.
    #[test]
    fn a_host_that_requires_grants_refuses_the_terminal() {
        let (mut a, tree) = fixture_tree("old", "new");
        a.without_lease = true;
        assert!(lease_gate(&a, true, false).is_ok());
        assert!(lease_gate(&a, false, false).is_err());
        let refused = lease_gate(&a, true, true);
        assert!(refused.is_err_and(|why| why.contains("--grant")));
        assert!(std::fs::remove_dir_all(tree).is_ok());
    }
}
