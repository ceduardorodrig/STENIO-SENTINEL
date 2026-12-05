//! The sandbox holds no ledger token, no forge login and no SSH key. What it needs from them it
//! asks the supervisor, which runs a fixed set of operations outside: the shared ledger, the
//! engine's merge path and the publication of a work branch. Everything else is refused.

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

/// Present inside a sandbox only; `stenio hub` forwards to the supervisor when it is set.
pub const ENV: &str = "STENIO_RUN_IPC";
const SOCKET: &str = "broker.sock";
const REQUEST_LIMIT: u64 = 64 * 1024;
const BRANCH_PREFIX: &str = "agent/";

/// Runs a command on a task tree inside a sandbox and returns the receipt of that run.
pub type Receipts = Arc<dyn Fn(&Path, &[String]) -> Result<Value, String> + Send + Sync>;

#[derive(Clone)]
pub struct Context {
    pub receipts: Option<Receipts>,
    /// The ledger identity of this run; absent when the run did not join.
    pub worker: Option<String>,
    /// `owner/name` of the task repository.
    pub repo: Option<String>,
    pub work: PathBuf,
    /// The host directory whose backlog queues a run may search, when one was discovered.
    pub queues: Option<PathBuf>,
    /// Where the run keeps its own bare copy for publication; the sandbox cannot see it.
    pub state: PathBuf,
    /// The network profile this run was started with. A claim of a row of another profile is
    /// refused, so an infrastructure run cannot carry its reach into code work (and a code run
    /// cannot hold infrastructure work without the network it needs).
    pub network: crate::backlog::NetworkProfile,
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
    if sub == "backlog"
        && let Some(queues) = &ctx.queues
    {
        rest.push(format!("--path={}", queues.display()));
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
    crate::hub::receipt::run_with(worker, &row, &tree, &command, || execute(&tree, &command))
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

/// Pushes a work branch and opens its pull request. Git on the host never runs *in* the task
/// directory, whose configuration and hooks the agent controls: it only fetches from it into the
/// run's own bare repository.
fn publish(ctx: &Context, request: &Value) -> Result<String, String> {
    let repo = ctx
        .repo
        .as_deref()
        .ok_or("this run has no task repository")?;
    let field = |k: &str| request[k].as_str().unwrap_or_default();
    let (branch, title, body) = (field("branch"), field("title"), field("body"));
    if !branch_ok(branch) {
        return Err(format!("publish only a branch named {BRANCH_PREFIX}<name>"));
    }
    if title.is_empty() {
        return Err("give --title".to_string());
    }
    if !self_contained(&ctx.work) {
        return Err("the task repository borrows from another directory".to_string());
    }
    let bare = ctx.state.join("publish.git");
    let bare = bare.display().to_string();
    if !Path::new(&bare).exists() {
        run("git", &["init", "--quiet", "--bare", &bare])?;
    }
    let url = format!("https://github.com/{repo}.git");
    let spec = format!("+refs/heads/{branch}:refs/heads/{branch}");
    let source = ctx.work.display().to_string();
    run(
        "git",
        &["-C", &bare, "fetch", "--quiet", "--no-tags", &source, &spec],
    )?;
    run(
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
    )?;
    let range = format!("refs/base...refs/heads/{branch}");
    let changed = run(
        "git",
        &["-C", &bare, "diff", "--no-renames", "--name-only", &range],
    )?;
    let blocked = publish_blocked(&changed);
    if !blocked.is_empty() {
        return Err(format!(
            "the branch changes CI definitions ({}): the owner publishes that",
            blocked.join(", ")
        ));
    }
    let push = format!("refs/heads/{branch}:refs/heads/{branch}");
    run("git", &["-C", &bare, "push", "--quiet", &url, &push])?;
    let head = format!("--head={branch}");
    let (repo_arg, title_arg, body_arg) = (
        format!("--repo={repo}"),
        format!("--title={title}"),
        format!("--body={body}"),
    );
    run(
        "gh",
        &["pr", "create", &repo_arg, &head, &title_arg, &body_arg],
    )
}

fn answer(code: i32, stdout: &str, stderr: &str) -> Value {
    json!({"code": code, "stdout": stdout, "stderr": stderr})
}

fn handle(request: &Value, ctx: &Context) -> Value {
    if request["publish"].is_object() {
        return match publish(ctx, &request["publish"]) {
            Ok(out) => answer(0, &out, ""),
            Err(e) => answer(1, "", &format!("refused: {e}\n")),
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
