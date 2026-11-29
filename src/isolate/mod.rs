//! `stenio run`: a harness started in an unprivileged bubblewrap sandbox, so that what an
//! unattended agent can do no longer depends on anybody reading its command text. The sandbox
//! sees the system read-only, an empty home directory, one task directory and the declared paths.
//! The supervisor keeps the credentials and audits the run.

mod broker;
mod plan;
mod probe;
mod proxy;
mod selftest;

pub use broker::ENV as IPC_ENV;
pub use selftest::self_test_cases;

use clap::{Args, Parser, ValueEnum};
use plan::{Limits, Mask, Net, Plan};
use serde_json::{Value, json};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::mpsc::{RecvTimeoutError, sync_channel};
use std::time::{Duration, Instant};

const BEAT: Duration = Duration::from_secs(300);

#[derive(Clone, Copy, Debug, ValueEnum)]
enum NetArg {
    /// Only the allow-listed hosts, through the supervisor's proxy
    Proxy,
    /// No network
    None,
    /// The host network, unrestricted (local services and the private network included)
    Host,
}

#[derive(Parser, Debug)]
#[command(
    name = "stenio run",
    about = "stenio run: start a harness in an unprivileged sandbox with a private task directory",
    after_help = "Also: `stenio run probe` (proves the limits on this host) and, inside a sandbox,\n`stenio run publish --branch agent/<name> --title <t> --body <b>`."
)]
struct RunArgs {
    #[arg(
        long,
        default_value = "none",
        help = "none, opencode, claude-code, antigravity, hermes"
    )]
    harness: String,
    #[arg(long, help = "Git checkout to clone into the task directory")]
    repo: Option<PathBuf>,
    #[arg(long = "rw", help = "Also writable (a copy is kept for undo)")]
    writable: Vec<PathBuf>,
    #[arg(long = "ro", help = "Also readable")]
    read_only: Vec<PathBuf>,
    #[arg(long, value_enum, default_value_t = NetArg::Proxy)]
    net: NetArg,
    #[arg(long = "allow-host", help = "host, .domain or host:port for the proxy")]
    hosts: Vec<String>,
    #[arg(
        long,
        help = "Let the agent read the harness's own provider credential"
    )]
    with_credential: bool,
    #[arg(
        long = "pass-env",
        help = "Variable of this shell to hand to the agent"
    )]
    pass_env: Vec<String>,
    #[command(flatten)]
    ledger: LedgerArgs,
    #[arg(long, help = "Kill the run after this many seconds")]
    timeout: Option<u64>,
    #[arg(last = true, required = true)]
    command: Vec<String>,
}

#[derive(Args, Debug)]
struct LedgerArgs {
    #[arg(long, help = "Do not join the shared ledger (no claim, no merge)")]
    no_ledger: bool,
    #[arg(long, help = "Backlog row to claim for this run")]
    row: Option<String>,
    #[arg(long, help = "Quota account of the model provider")]
    account: Option<String>,
}

struct Prepared {
    plan: Plan,
    state: PathBuf,
    branch: Option<String>,
    repo: Option<String>,
    hosts: Vec<String>,
}

fn env_dir(name: &str, home: &Path, fallback: &str) -> PathBuf {
    std::env::var_os(name)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| home.join(fallback))
}

fn command_output(program: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run {program}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "{program} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// `owner/name` of a GitHub remote address.
fn forge_repo(url: &str) -> Option<String> {
    let tail = url
        .strip_prefix("https://github.com/")
        .or_else(|| url.strip_prefix("git@github.com:"))
        .or_else(|| url.strip_prefix("ssh://git@github.com/"))?;
    let tail = tail.trim_end_matches('/').trim_end_matches(".git");
    (tail.split('/').count() == 2).then(|| tail.to_string())
}

/// A separate clone, not a linked worktree: a worktree shares the refs, configuration and hooks
/// of the source checkout, which the agent could then rewrite.
fn clone_task(source: &Path, work: &Path, branch: &str) -> Result<Option<String>, String> {
    let (source, work) = (source.display().to_string(), work.display().to_string());
    command_output(
        "git",
        &["clone", "--quiet", "--no-hardlinks", &source, &work],
    )?;
    command_output("git", &["-C", &work, "switch", "--quiet", "-c", branch])?;
    let url = command_output("git", &["-C", &source, "remote", "get-url", "origin"]).ok();
    let repo = url.as_deref().and_then(forge_repo);
    if let Some(repo) = &repo {
        // The public address only: a credential in the source's remote must not travel.
        let public = format!("https://github.com/{repo}.git");
        command_output(
            "git",
            &["-C", &work, "remote", "set-url", "origin", &public],
        )?;
    } else {
        command_output("git", &["-C", &work, "remote", "remove", "origin"])?;
    }
    Ok(repo)
}

fn prepare(args: &RunArgs, id: &str) -> Result<Prepared, String> {
    let profile = plan::profile(&args.harness)
        .ok_or_else(|| format!("unknown harness '{}'", args.harness))?;
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or("HOME is not set")?
        .canonicalize()
        .map_err(|e| format!("cannot resolve HOME: {e}"))?;
    if std::env::var_os(broker::ENV).is_some() {
        return Err("a sandboxed run cannot start another one".to_string());
    }
    let limits = Limits::load(&home)?;
    let mut writable = Vec::new();
    for p in &args.writable {
        writable.push(limits.grant(p)?);
    }
    let mut read_only = Vec::new();
    for p in &args.read_only {
        read_only.push(limits.grant(p)?);
    }
    let mut masks = Vec::new();
    for p in writable.iter().chain(&read_only) {
        masks.extend(limits.masks(p)?);
    }
    // Program trees and the credential come from the built-in profile, not from the caller.
    for p in profile.programs {
        let path = home.join(p);
        if path.is_dir() {
            masks.extend(
                limits
                    .masks(&path)?
                    .into_iter()
                    .filter(|m| matches!(m, Mask::Blank(_))),
            );
            read_only.push(path);
        }
    }
    if args.with_credential {
        let found: Vec<PathBuf> = profile
            .credentials
            .iter()
            .map(|c| home.join(c))
            .filter(|c| c.is_file())
            .collect();
        if found.is_empty() {
            return Err(format!(
                "no credential file is known for '{}'",
                profile.name
            ));
        }
        eprintln!(
            "stenio run: the agent can READ the provider credential of {}",
            profile.name
        );
        read_only.extend(found);
    }

    let state = env_dir("XDG_STATE_HOME", &home, ".local/state")
        .join("stenio/runs")
        .join(id);
    let tasks = env_dir("XDG_CACHE_HOME", &home, ".cache").join("stenio-run");
    let task = tasks.join(id);
    let ipc = state.join("ipc");
    for dir in [&ipc, &task, &state.join("undo")] {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    }
    let work = task.join("work");
    let (branch, repo) = match &args.repo {
        Some(source) => {
            let source = limits.grant(source)?;
            if source.starts_with(&tasks) {
                return Err("a task directory is not a source: its hooks are the agent's".into());
            }
            let branch = format!("agent/{id}");
            let repo = clone_task(&source, &work, &branch)?;
            (Some(branch), repo)
        }
        None => {
            std::fs::create_dir_all(&work)
                .map_err(|e| format!("cannot create {}: {e}", work.display()))?;
            (None, None)
        }
    };
    for (n, path) in writable.iter().enumerate() {
        let copy = state.join("undo").join(n.to_string());
        let (from, to) = (path.display().to_string(), copy.display().to_string());
        command_output("cp", &["-a", "--reflink=auto", "--", &from, &to])
            .map_err(|e| format!("no undo copy, no run: {e}"))?;
        eprintln!("stenio run: undo copy of {from} kept in {to}");
    }

    let net = match args.net {
        NetArg::Proxy => Net::Proxy,
        NetArg::None => Net::None,
        NetArg::Host => Net::Host,
    };
    let home_text = home.display().to_string();
    let mut env: Vec<(String, String)> = [
        ("HOME", home_text.clone()),
        (
            "PATH",
            format!("/stenio/bin:{home_text}/.local/bin:{home_text}/.opencode/bin:/usr/bin:/bin"),
        ),
        ("TERM", "dumb".to_string()),
        ("LANG", "C.UTF-8".to_string()),
        (broker::ENV, plan::IPC.to_string()),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    for key in ["USER", "LOGNAME"] {
        if let Ok(v) = std::env::var(key) {
            env.push((key.to_string(), v));
        }
    }
    // The commit identity of this host, so that work inside the sandbox can be committed.
    for (setting, suffix) in [("user.name", "NAME"), ("user.email", "EMAIL")] {
        if let Ok(v) = command_output("git", &["config", "--global", "--get", setting]) {
            for role in ["AUTHOR", "COMMITTER"] {
                env.push((format!("GIT_{role}_{suffix}"), v.clone()));
            }
        }
    }
    if net == Net::Proxy {
        let url = format!("http://{}", plan::PROXY_ADDR);
        for key in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
            env.push((key.to_string(), url.clone()));
        }
        for key in ["NO_PROXY", "no_proxy"] {
            env.push((key.to_string(), "localhost,127.0.0.1".to_string()));
        }
    }
    for key in &args.pass_env {
        let value = std::env::var(key).map_err(|_| format!("{key} is not set"))?;
        env.push((key.clone(), value));
    }
    let hosts = profile
        .hosts
        .iter()
        .map(|h| h.to_string())
        .chain(args.hosts.iter().cloned())
        .collect();
    let exe = std::env::current_exe().map_err(|e| format!("cannot find this engine: {e}"))?;
    // A fresh home has no instructions: without the operator skill a plain request such as
    // "continue the backlog" does not reach the guide.
    let mut provided = Vec::new();
    if let Some(dir) = profile.skills {
        let file = state.join("operator-skill.md");
        std::fs::write(&file, crate::hub::skill::SKILL)
            .map_err(|e| format!("cannot write {}: {e}", file.display()))?;
        provided.push((file, home.join(dir).join("skills/stenio-operator/SKILL.md")));
    }
    Ok(Prepared {
        plan: Plan {
            home,
            exe,
            ipc,
            work,
            net,
            read_only,
            writable,
            masks,
            env,
            provided,
            command: args.command.clone(),
        },
        state,
        branch,
        repo,
        hosts,
    })
}

/// Appends one JSON line to an audit file the sandbox cannot see.
fn append(file: &Path, mut entry: Value) {
    entry["at"] = json!(chrono::Utc::now().to_rfc3339());
    let written = OpenOptions::new()
        .create(true)
        .append(true)
        .open(file)
        .and_then(|mut f| writeln!(f, "{entry}"));
    if let Err(e) = written {
        eprintln!("stenio run: cannot write the audit {}: {e}", file.display());
    }
}

fn hub(args: &[&str]) -> Result<Value, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let out = Command::new(exe)
        .arg("hub")
        .args(args)
        .arg("--json")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&out.stdout);
    if !out.status.success() {
        return Err(format!(
            "hub {} refused or unavailable: {}",
            args.first().copied().unwrap_or_default(),
            text.trim()
        ));
    }
    serde_json::from_str(&text).map_err(|e| format!("unreadable ledger answer: {e}"))
}

/// Joins the ledger as this run and claims its tree (and row). No claim, no run.
fn join(args: &RunArgs, id: &str, work: &Path) -> Result<(String, i64), String> {
    let harness = if args.harness == "none" {
        "stenio-run"
    } else {
        &args.harness
    };
    let mut join = vec!["join", "--harness", harness, "--session", id];
    if let Some(account) = &args.ledger.account {
        join.extend(["--account", account]);
    }
    let worker = hub(&join)?["worker"]
        .as_str()
        .ok_or("the ledger gave no worker id")?
        .to_string();
    let tree = format!("tree:{}", work.display());
    let row = args.ledger.row.as_ref().map(|r| format!("row:{r}"));
    let mut claim = vec!["claim", "--worker", &worker, &tree];
    claim.extend(row.as_deref());
    let fence = hub(&claim)?["fence"]
        .as_i64()
        .ok_or("the ledger gave no fence")?;
    Ok((worker, fence))
}

fn supervise(prepared: &Prepared, args: &RunArgs, worker: Option<&str>) -> Result<i32, String> {
    let mut child = Command::new("bwrap")
        .args(prepared.plan.bwrap_args())
        .stdin(Stdio::null())
        .spawn()
        .map_err(|e| format!("cannot start bubblewrap (is it installed?): {e}"))?;
    let (stop, stopped) = sync_channel::<()>(1);
    let beater = worker.map(str::to_string).map(|worker| {
        std::thread::spawn(move || {
            while let Err(RecvTimeoutError::Timeout) = stopped.recv_timeout(BEAT) {
                if let Err(e) = hub(&["beat", "--worker", &worker]) {
                    eprintln!("stenio run: {e}");
                }
            }
        })
    });
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            break status.code().unwrap_or(1);
        }
        if args
            .timeout
            .is_some_and(|t| started.elapsed() >= Duration::from_secs(t))
        {
            // The sandbox dies with bubblewrap (--die-with-parent).
            child
                .kill()
                .map_err(|e| format!("cannot stop the run: {e}"))?;
            child.wait().map_err(|e| e.to_string())?;
            break 124;
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    drop(stop);
    if let Some(handle) = beater
        && handle.join().is_err()
    {
        eprintln!("stenio run: the heartbeat thread failed");
    }
    Ok(status)
}

fn execute(args: &RunArgs) -> Result<i32, String> {
    let id = format!(
        "{}-{}",
        chrono::Utc::now().format("%Y%m%dT%H%M%S"),
        std::process::id()
    );
    let prepared = prepare(args, &id)?;
    let state = prepared.state.clone();
    let claim = if args.ledger.no_ledger {
        None
    } else {
        Some(join(args, &id, &prepared.plan.work)?)
    };
    let worker = claim.as_ref().map(|(w, _)| w.clone());
    let manifest = state.join("audit.jsonl");
    append(
        &manifest,
        json!({"event": "start", "id": id, "harness": args.harness, "command": args.command,
            "work": prepared.plan.work, "branch": prepared.branch, "repo": prepared.repo,
            "writable": prepared.plan.writable, "read_only": prepared.plan.read_only,
            "masked": prepared.plan.masks.len(), "net": format!("{:?}", prepared.plan.net),
            "hosts": prepared.hosts, "credential": args.with_credential,
            "passed_env": args.pass_env, "worker": worker}),
    );
    let ipc = prepared.plan.ipc.clone();
    if prepared.plan.net == Net::Proxy {
        let log = state.join("audit.jsonl");
        proxy::serve(
            &ipc.join("proxy.sock"),
            prepared.hosts.clone(),
            Arc::new(move |target, allowed| {
                append(
                    &log,
                    json!({"event": "connect", "target": target, "allowed": allowed}),
                );
            }),
        )
        .map_err(|e| format!("cannot start the proxy: {e}"))?;
    }
    let context = broker::Context {
        queues: crate::opportunity::vault_root(None),
        worker: worker.clone(),
        repo: prepared.repo.clone(),
        work: prepared.plan.work.clone(),
        state: state.clone(),
    };
    let log = state.join("audit.jsonl");
    broker::serve(
        &ipc,
        context,
        Arc::new(move |request, reply| {
            append(
                &log,
                json!({"event": "request", "request": request, "code": reply["code"]}),
            );
        }),
    )
    .map_err(|e| format!("cannot start the request socket: {e}"))?;
    eprintln!(
        "stenio run {id}: task directory {}, audit {}",
        prepared.plan.work.display(),
        manifest.display()
    );
    let code = supervise(&prepared, args, worker.as_deref())?;
    append(&manifest, json!({"event": "end", "exit": code}));
    if let Some((worker, fence)) = &claim {
        let fence = fence.to_string();
        let work = prepared.plan.work.display().to_string();
        let note = format!("stenio run {id} ended with exit {code}");
        let mut event = vec![
            "event",
            "--type",
            "checkpoint",
            "--worker",
            worker,
            "--fence",
            &fence,
            "--clone",
            &work,
            "--note",
            &note,
        ];
        if let Some(branch) = &prepared.branch {
            event.extend(["--branch", branch]);
        }
        // The agent may have handed the work back, which ends the claim.
        if let Err(e) = hub(&event) {
            eprintln!("stenio run: no final checkpoint ({e})");
        } else if args.ledger.row.is_none()
            && let Err(e) = hub(&["release", "--worker", worker, "--fence", &fence])
        {
            eprintln!("stenio run: {e}");
        }
    }
    Ok(code)
}

/// First process of a sandbox with a proxy: offers it on loopback, then runs the command.
fn inner(command: &[String]) -> Result<i32, String> {
    let socket = Path::new(plan::IPC).join("proxy.sock");
    proxy::forward(plan::PROXY_ADDR, socket).map_err(|e| format!("no loopback proxy: {e}"))?;
    let (program, rest) = command.split_first().ok_or("no command")?;
    let status = Command::new(program)
        .args(rest)
        .status()
        .map_err(|e| format!("cannot run {program}: {e}"))?;
    Ok(status.code().unwrap_or(1))
}

#[derive(Parser, Debug)]
#[command(name = "stenio run publish")]
struct PublishArgs {
    #[arg(long)]
    branch: String,
    #[arg(long)]
    title: String,
    #[arg(long, default_value = "")]
    body: String,
}

pub fn run_cli(argv: &[String]) -> i32 {
    let done = match argv.first().map(String::as_str) {
        Some("inner") => {
            let command = argv.get(2..).unwrap_or_default();
            inner(command)
        }
        Some("probe") => probe::run(),
        Some("publish") => {
            let all =
                std::iter::once("stenio run publish").chain(argv[1..].iter().map(String::as_str));
            match PublishArgs::try_parse_from(all) {
                Ok(p) => match std::env::var(broker::ENV) {
                    Ok(ipc) => Ok(broker::ask(
                        &ipc,
                        &json!({"publish": {"branch": p.branch, "title": p.title, "body": p.body}}),
                    )),
                    Err(_) => Err("publish works only inside a sandboxed run".to_string()),
                },
                Err(e) => return crate::util::usage_exit(&e),
            }
        }
        _ => {
            let all = std::iter::once("stenio run").chain(argv.iter().map(String::as_str));
            match RunArgs::try_parse_from(all) {
                Ok(args) => execute(&args),
                Err(e) => return crate::util::usage_exit(&e),
            }
        }
    };
    done.unwrap_or_else(|e| {
        eprintln!("stenio run: {e}");
        1
    })
}

/// `stenio hub ...` typed inside a sandbox goes to the supervisor.
pub fn forward_hub(ipc: &str, args: &[String]) -> i32 {
    broker::ask(ipc, &json!({"hub": args}))
}
