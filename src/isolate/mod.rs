//! `stenio run`: a harness started in an unprivileged bubblewrap sandbox, so that what an
//! unattended agent can do no longer depends on anybody reading its command text. The sandbox
//! sees the system read-only, an empty home directory, one task directory and the declared paths.
//! The supervisor keeps the credentials and audits the run.

mod broker;
mod net;
pub(crate) mod plan;
mod probe;
mod proxy;
mod publish;
mod receipt;
mod selftest;

pub use broker::ENV as IPC_ENV;
pub use receipt::tree_of;
pub use selftest::self_test_cases;

use clap::{Args, Parser, ValueEnum};
use plan::{Limits, Mask, Net, Plan};
use serde_json::{Value, json};
use std::fs::OpenOptions;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{RecvTimeoutError, sync_channel};
use std::time::{Duration, Instant};

const BEAT: Duration = Duration::from_secs(300);

#[derive(Clone, Copy, Debug, ValueEnum)]
enum NetArg {
    /// The public internet; localhost, LAN, tailnet, link-local and metadata are refused
    Public,
    /// Only the allow-listed hosts, through the supervisor's proxy
    Proxy,
    /// No network
    None,
    /// The host network, unrestricted (local services and the private network included)
    Host,
}

impl NetArg {
    /// The exact flag clap reads, so the probe cannot name a network that does not exist (the
    /// `--net infrastructure` regression of GB-515).
    fn flag(self) -> &'static str {
        match self {
            NetArg::Public => "public",
            NetArg::Proxy => "proxy",
            NetArg::None => "none",
            NetArg::Host => "host",
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "stenio run",
    about = "stenio run: start a harness in an unprivileged sandbox with a private task directory",
    after_help = "Also: `stenio run probe` (proves the limits on this host; `--check` validates every\nattempt without starting a sandbox, for a CI runner) and, inside a sandbox,\n`stenio run publish --branch agent/<name> --title <t> --body <b>`."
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
    #[arg(long, value_enum, default_value_t = NetArg::Public)]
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
    #[arg(
        long,
        help = "Pass this terminal's input to the run (for the first login of a harness)"
    )]
    stdin: bool,
    #[arg(long, help = "Do not mount the persistent dependency caches")]
    no_cache: bool,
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
    #[arg(
        long,
        help = "Backlog row to claim for this run, and the queue whose network it gets"
    )]
    row: Option<String>,
    #[arg(long, help = "Quota account of the model provider")]
    account: Option<String>,
}

struct Prepared {
    plan: Plan,
    state: PathBuf,
    branch: Option<String>,
    repo: Option<String>,
    initial_head: Option<String>,
    hosts: Vec<String>,
    endpoints: Vec<SocketAddr>,
    /// The network profile of this run, from the queue of its row.
    network: crate::backlog::NetworkProfile,
    /// The queue root the profile was checked against; the row is checked again after the claim.
    queues: PathBuf,
    /// The internal endpoints the owner declared (reached only under the infrastructure profile).
    internal: Vec<net::Internal>,
    settings: Option<PathBuf>,
    /// Held for the whole run: one run at a time uses a persistent home.
    _home_lock: Option<std::fs::File>,
}

fn env_dir(name: &str, home: &Path, fallback: &str) -> PathBuf {
    std::env::var_os(name)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| home.join(fallback))
}

pub(super) fn command_output(program: &str, args: &[&str]) -> Result<String, String> {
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
fn clone_task(
    source: &Path,
    work: &Path,
    branch: &str,
) -> Result<(Option<String>, String), String> {
    let (source, work) = (source.display().to_string(), work.display().to_string());
    command_output(
        "git",
        &["clone", "--quiet", "--no-hardlinks", &source, &work],
    )?;
    command_output("git", &["-C", &work, "switch", "--quiet", "-c", branch])?;
    let head = command_output("git", &["-C", &work, "rev-parse", "HEAD"])?;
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
    Ok((repo, head))
}

/// How the sandbox sees each credential file of a harness. A credential the harness refreshes at
/// start-up is copied under the run state and that copy is mounted writable; every other file is a
/// read-only bind of the host file. The host file is never mounted writable.
fn credential_mounts(
    profile: &plan::Profile,
    state: &Path,
    found: &[(&str, PathBuf)],
) -> Result<(Vec<PathBuf>, Vec<(PathBuf, PathBuf)>), String> {
    let mut read_only = Vec::new();
    let mut writable = Vec::new();
    for (inside, from) in found {
        if profile.refreshed_credentials.contains(inside) {
            let copy = state.join("credentials").join(inside);
            if let Some(parent) = copy.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
            }
            std::fs::copy(from, &copy)
                .map_err(|e| format!("cannot copy {}: {e}", from.display()))?;
            writable.push((copy, from.clone()));
        } else {
            read_only.push(from.clone());
        }
    }
    Ok((read_only, writable))
}

fn prepare(args: &RunArgs, id: &str) -> Result<Prepared, String> {
    let profile = plan::profile(&args.harness)
        .ok_or_else(|| format!("unknown harness '{}'", args.harness))?;
    // The queue of the row decides the network: code work keeps every internal destination
    // closed, infrastructure work reaches only what the owner declares for it. The infrastructure
    // profile is granted only for a real, open row; the live claim is checked after the claim.
    let queues = crate::opportunity::vault_root(None);
    let network = net::grant(args.ledger.row.as_deref(), args.ledger.no_ledger, &queues)?;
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
    let mut scratch = Vec::new();
    for (list, written) in [(profile.programs, false), (profile.scratch, true)] {
        for p in list {
            let path = home.join(p);
            if path.is_dir() {
                masks.extend(
                    limits
                        .masks(&path)?
                        .into_iter()
                        .filter(|m| matches!(m, Mask::Blank(_))),
                );
                if written {
                    scratch.push(path);
                } else {
                    read_only.push(path);
                }
            }
        }
    }
    // Compilers, not secrets: too many files to inspect one by one.
    let present = |list: &[&str]| -> Vec<PathBuf> {
        list.iter()
            .map(|p| home.join(p))
            .filter(|p| p.is_dir())
            .collect()
    };
    for path in present(plan::TOOL_PROGRAMS) {
        if !read_only.contains(&path) {
            read_only.push(path);
        }
    }
    scratch.extend(present(plan::TOOL_SCRATCH));
    let declared = net::declared(&home)?;
    let state = env_dir("XDG_STATE_HOME", &home, ".local/state")
        .join("stenio/runs")
        .join(id);
    let mut credential_env = Vec::new();
    let mut copied = Vec::new();
    if args.with_credential {
        if let Some(wanted) = declared.credential_env.get(profile.name) {
            let file = home.join(wanted.file.trim_start_matches("~/"));
            let text = std::fs::read_to_string(&file)
                .map_err(|e| format!("cannot read {}: {e}", file.display()))?;
            credential_env = net::pick(&text, &wanted.names)?;
        }
        let found: Vec<(&str, PathBuf)> = profile
            .credentials
            .iter()
            .map(|c| (*c, home.join(c)))
            .filter(|(_, c)| c.is_file())
            .collect();
        if found.is_empty() && credential_env.is_empty() {
            return Err(format!(
                "no credential file is known for '{}'",
                profile.name
            ));
        }
        eprintln!(
            "stenio run: the agent can READ the provider credential of {}",
            profile.name
        );
        let (credential_ro, credential_rw) = credential_mounts(profile, &state, &found)?;
        read_only.extend(credential_ro);
        copied.extend(credential_rw);
    }

    let tasks = env_dir("XDG_CACHE_HOME", &home, ".cache").join("stenio-run");
    let task = tasks.join(id);
    let ipc = state.join("ipc");
    for dir in [&ipc, &task, &state.join("undo")] {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    }
    let work = task.join("work");
    let (branch, repo, initial_head) = match &args.repo {
        Some(source) => {
            let source = limits.grant(source)?;
            if source.starts_with(&tasks) {
                return Err("a task directory is not a source: its hooks are the agent's".into());
            }
            let branch = format!("agent/{id}");
            let (repo, head) = clone_task(&source, &work, &branch)?;
            (Some(branch), repo, Some(head))
        }
        None => {
            std::fs::create_dir_all(&work)
                .map_err(|e| format!("cannot create {}: {e}", work.display()))?;
            (None, None, None)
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
        NetArg::Public => Net::Public,
        NetArg::Proxy => Net::Proxy,
        NetArg::None => Net::None,
        NetArg::Host => Net::Host,
    };
    let home_text = home.display().to_string();
    let mut env: Vec<(String, String)> = [
        ("HOME", home_text.clone()),
        (
            "PATH",
            format!(
                "/stenio/bin:{home_text}/.local/bin:{home_text}/.opencode/bin:{home_text}/.cargo/bin:/usr/bin:/bin"
            ),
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
    env.append(&mut credential_env);
    for key in &args.pass_env {
        let value = std::env::var(key).map_err(|_| format!("{key} is not set"))?;
        env.push((key.clone(), value));
    }
    let endpoints = declared.endpoints;
    // Only a run of an infrastructure queue reaches the declared internal endpoints; for every
    // other run the declarations are inert, so with no declaration the network is unchanged.
    let reach = if net == Net::Host {
        net::Reach::default()
    } else {
        // `--net none` asks for no network: the infrastructure declarations stay inert.
        let applied = if net == Net::None {
            crate::backlog::NetworkProfile::Code
        } else {
            network
        };
        net::reach(applied, &endpoints, &declared.internal)?
    };
    let hosts = profile
        .hosts
        .iter()
        .map(|h| h.to_string())
        .chain(args.hosts.iter().cloned())
        .chain(
            endpoints
                .iter()
                .filter(|e| !e.ip().is_loopback())
                .map(|e| format!("{}:{}", e.ip(), e.port())),
        )
        .collect();
    if net != Net::Proxy && !args.hosts.is_empty() {
        eprintln!("stenio run: --allow-host applies to --net proxy only");
    }
    if net == Net::Proxy
        && network == crate::backlog::NetworkProfile::Infrastructure
        && declared
            .internal
            .iter()
            .any(|e| !e.read_only && !e.host.is_loopback())
    {
        eprintln!(
            "stenio run: a writable declared endpoint needs --net public; this run does not reach it"
        );
    }
    if !reach.relays.is_empty() {
        eprintln!(
            "stenio run: {} endpoint(s) offered on the loopback of the sandbox (network profile {})",
            reach.relays.len(),
            network.as_str()
        );
    }
    let relays = if net == Net::Host {
        Vec::new()
    } else {
        reach.relays.clone()
    };
    let mut caches = Vec::new();
    if !args.no_cache {
        let root = home.join(plan::CACHE_ROOT);
        let slug: String = repo
            .as_deref()
            .unwrap_or("no-repository")
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        let build = (format!("cargo-build-{slug}"), plan::CARGO_BUILD);
        for (name, inside) in plan::CACHES
            .iter()
            .map(|(n, p)| (n.to_string(), *p))
            .chain([build])
        {
            let dir = root.join(name);
            std::fs::create_dir_all(&dir)
                .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
            if !std::fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
                return Err(format!("{} is not a plain directory", dir.display()));
            }
            caches.push((dir, home.join(inside)));
        }
        let place = |p: &str| format!("{home_text}/{p}");
        for (key, value) in [
            ("CARGO_BUILD_BUILD_DIR", place(plan::CARGO_BUILD)),
            ("npm_config_store_dir", place(".local/share/pnpm/store")),
            ("pnpm_config_store_dir", place(".local/share/pnpm/store")),
            ("COREPACK_HOME", place(".cache/node/corepack")),
            ("UV_LINK_MODE", "copy".to_string()),
        ] {
            env.push((key.to_string(), value));
        }
    }
    // The persistent home of the harness: its own mounts, never anything of the host's home.
    let mut home_lock = None;
    let mut kept = Vec::new();
    if !profile.persist.is_empty() {
        let root = home.join(plan::HOME_ROOT).join(profile.name);
        std::fs::create_dir_all(&root)
            .map_err(|e| format!("cannot create {}: {e}", root.display()))?;
        let lock = std::fs::File::create(root.join("lock"))
            .map_err(|e| format!("cannot open the lock of {}: {e}", root.display()))?;
        lock.try_lock().map_err(|_| {
            format!(
                "another run is using the persistent home of {}",
                profile.name
            )
        })?;
        home_lock = Some(lock);
        for inside in profile.persist {
            let dir = root.join(inside.replace('/', "_"));
            std::fs::create_dir_all(&dir)
                .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
            if !std::fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
                return Err(format!("{} is not a plain directory", dir.display()));
            }
            kept.push((dir, home.join(inside)));
        }
    }
    caches.append(&mut kept.clone());
    let mut ids = (0, 0);
    if net == Net::Public {
        let id = |flag| {
            command_output("id", &[flag])?
                .parse::<u32>()
                .map_err(|e| format!("unreadable user id: {e}"))
        };
        ids = (id("-u")?, id("-g")?);
        net::prepare(&state.join("filter.nft"), &reach.accept)?;
    }
    let exe = std::env::current_exe().map_err(|e| format!("cannot find this engine: {e}"))?;
    // A fresh home has no instructions: without the operator skill a plain request such as
    // "continue the backlog" does not reach the guide.
    let mut provided = Vec::new();
    if net == Net::Public {
        let file = state.join("resolv.conf");
        std::fs::write(&file, format!("nameserver {}\n", net::DNS))
            .map_err(|e| format!("cannot write {}: {e}", file.display()))?;
        provided.push((file, PathBuf::from("/etc/resolv.conf")));
    }
    if let Some(dir) = profile.skills {
        let file = state.join("operator-skill.md");
        std::fs::write(&file, crate::hub::skill::SKILL)
            .map_err(|e| format!("cannot write {}: {e}", file.display()))?;
        provided.push((file, home.join(dir).join("skills/stenio-operator/SKILL.md")));
    }
    if let Some(inside) = profile.instructions {
        // The declared endpoints are named for the run: the owner wrote them, and the agent has
        // to know which loopback port of its own sandbox reaches each one.
        let mut reachable = Vec::new();
        if net != Net::None && network == crate::backlog::NetworkProfile::Infrastructure {
            for e in &declared.internal {
                let endpoint = SocketAddr::new(e.host, e.port);
                reachable.push(match (e.read_only, e.host.is_loopback()) {
                    (true, _) => format!("127.0.0.1:{} (read-only, plain HTTP)", e.port),
                    (false, true) => format!("127.0.0.1:{} (writable)", e.port),
                    (false, false) => format!("{endpoint} (writable)"),
                });
            }
        }
        let file = state.join("instructions.md");
        std::fs::write(&file, plan::instructions(&reachable))
            .map_err(|e| format!("cannot write {}: {e}", file.display()))?;
        provided.push((file, home.join(inside)));
    }
    let mut settings = None;
    if let Some((from, inside)) = plan::owner_settings(profile) {
        let (from, to) = (home.join(from), home.join(inside));
        if std::fs::symlink_metadata(&from).is_ok_and(|m| m.is_file()) {
            if !kept.iter().all(|(dir, mounted)| {
                to.strip_prefix(mounted)
                    .map_or(true, |tail| plan::plain_below(dir, &dir.join(tail)))
            }) {
                return Err(format!(
                    "{} is reached through a link inside the persistent home: remove that link",
                    to.display()
                ));
            }
            settings = Some(from.clone());
            provided.push((from, to));
        }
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
            scratch,
            caches,
            ids,
            relays,
            masks,
            env,
            provided,
            writable_provided: copied,
        },
        state,
        branch,
        repo,
        initial_head,
        hosts,
        endpoints,
        network,
        queues,
        internal: declared.internal,
        settings,
        _home_lock: home_lock,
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

/// True when one page of `hub status` carries the claim of `worker` at `fence` on `resource`.
pub(super) fn page_holds_claim(page: &Value, worker: &str, fence: i64, resource: &str) -> bool {
    page["items"].as_array().into_iter().flatten().any(|i| {
        i["kind"] == "claim"
            && i["holder"] == worker
            && i["fence"].as_i64() == Some(fence)
            && i["resource"] == resource
    })
}

/// True when the ledger still holds, for `worker` and `fence`, a live claim on `row`. The claim is
/// the authority for the infrastructure network: a stale or released one is no grant at all.
fn live_row_claim(worker: &str, fence: i64, row: &str) -> Result<bool, String> {
    let id = crate::hub::resource::row_id(row).map_err(|e| e.to_string())?;
    let resource = format!("row:{id}");
    let mut cursor = 0u64;
    loop {
        let from = cursor.to_string();
        let page = hub(&["status", "--cursor", &from])?;
        if page_holds_claim(&page, worker, fence, &resource) {
            return Ok(true);
        }
        match page["next_cursor"].as_u64() {
            Some(next) if next > cursor => cursor = next,
            _ => return Ok(false),
        }
    }
}

/// Set by the signals that ask the supervisor to stop: it then ends the run and hands back.
static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn stop_asked(_: libc::c_int) {
    // An atomic store is safe inside a signal handler.
    STOP.store(true, Ordering::SeqCst);
}

fn watch_signals() {
    let handler = stop_asked as extern "C" fn(libc::c_int) as libc::sighandler_t;
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        // SAFETY: the handler only stores into an atomic.
        unsafe { libc::signal(signal, handler) };
    }
}

fn supervise(prepared: &Prepared, args: &RunArgs, worker: Option<&str>) -> Result<i32, String> {
    let mut child = prepared
        .plan
        .launcher(&prepared.state.join("filter.nft"), &args.command)
        .stdin(if args.stdin {
            Stdio::inherit()
        } else {
            Stdio::null()
        })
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
        let late = args
            .timeout
            .is_some_and(|t| started.elapsed() >= Duration::from_secs(t));
        let asked = STOP.load(Ordering::SeqCst);
        if late || asked {
            // The sandbox dies with bubblewrap (--die-with-parent).
            child
                .kill()
                .map_err(|e| format!("cannot stop the run: {e}"))?;
            child.wait().map_err(|e| e.to_string())?;
            break if asked { 130 } else { 124 };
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
    // The sandbox may end in any way, including a timeout: no claim may outlive it. The guard is
    // created as soon as the join claimed, so a later refusal cannot leave the claim behind.
    let mut cleanup = worker.as_deref().map(|worker| ClaimCleanup {
        worker: worker.to_string(),
        reason: "run ended".to_string(),
    });
    if prepared.network == crate::backlog::NetworkProfile::Infrastructure {
        let (worker, fence) = claim
            .as_ref()
            .ok_or("the infrastructure network needs a live ledger claim")?;
        let row = args.ledger.row.as_deref().unwrap_or_default();
        if !live_row_claim(worker, *fence, row)? {
            return Err(format!(
                "the ledger holds no live claim on {row}: no infrastructure network"
            ));
        }
        // The queue file may have changed between the grant and the claim.
        net::grant(
            args.ledger.row.as_deref(),
            args.ledger.no_ledger,
            &prepared.queues,
        )?;
    }
    let manifest = state.join("audit.jsonl");
    append(
        &manifest,
        json!({"event": "start", "id": id, "harness": args.harness, "command": args.command,
            "work": prepared.plan.work, "branch": prepared.branch, "repo": prepared.repo,
            "writable": prepared.plan.writable, "read_only": prepared.plan.read_only,
            "masked": prepared.plan.masks.len(), "net": format!("{:?}", prepared.plan.net),
            "network_profile": prepared.network.as_str(),
            "hosts": prepared.hosts, "local_endpoints": prepared.endpoints,
            "internal_endpoints": prepared.internal,
            "relays": prepared.plan.relays,
            "caches": prepared.plan.caches.len(), "owner_settings": prepared.settings,
            "credential": args.with_credential,
            "passed_env": args.pass_env, "worker": worker}),
    );
    let ipc = prepared.plan.ipc.clone();
    let log = state.join("audit.jsonl");
    if prepared.plan.net == Net::Proxy {
        let audit = log.clone();
        proxy::serve(
            &ipc.join("proxy.sock"),
            prepared.hosts.clone(),
            Arc::new(move |target, allowed| {
                append(
                    &audit,
                    json!({"event": "connect", "target": target, "allowed": allowed}),
                );
            }),
        )
        .map_err(|e| format!("cannot start the proxy: {e}"))?;
    }
    for relay in &prepared.plan.relays {
        let target = relay.endpoint;
        let socket = ipc.join(format!("local-{}.sock", target.port()));
        if relay.read_only {
            let audit = log.clone();
            proxy::relay_read_only(
                &socket,
                target,
                Arc::new(move |request, allowed| {
                    append(
                        &audit,
                        json!({"event": "read_only_endpoint", "request": request,
                            "allowed": allowed}),
                    );
                }),
            )
        } else {
            proxy::relay(&socket, target)
        }
        .map_err(|e| format!("cannot offer {target} on the loopback of the sandbox: {e}"))?;
    }
    let prepared = Arc::new(prepared);
    let receipts = prepared.clone();
    let check_runner = prepared.clone();
    let context = broker::Context {
        queues: prepared.queues.clone(),
        worker: worker.clone(),
        repo: prepared.repo.clone(),
        work: prepared.plan.work.clone(),
        state: state.clone(),
        network: prepared.network,
        receipts: Some(Arc::new(move |dir, command| {
            receipt::execute(
                &receipts.plan,
                &receipts.state.join("filter.nft"),
                dir,
                command,
            )
        })),
        publish_check: Some(Arc::new(move |snapshot, branch| {
            publish::execute_check(
                &check_runner.plan,
                &check_runner.state.join("filter.nft"),
                snapshot,
                branch,
            )
        })),
        published: Arc::default(),
    };
    let publish_ctx = context.clone();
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
        "stenio run {id}: task directory {}, audit {}, network profile {}",
        prepared.plan.work.display(),
        manifest.display(),
        prepared.network.as_str()
    );
    watch_signals();
    let mut code = supervise(&prepared, args, worker.as_deref())?;
    // A signal may have ended the child before the loop saw it.
    let stopped = STOP.load(Ordering::SeqCst);
    if code == 0 && !stopped && prepared.repo.is_some() {
        code = auto_publish(&prepared, &publish_ctx, &manifest);
    }
    if let Some(cleanup) = &mut cleanup {
        cleanup.reason = if stopped {
            "run stopped"
        } else if code == 124 {
            "run timed out"
        } else {
            "run ended"
        }
        .to_string();
    }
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
        // The agent may have handed the work back, which ends the claim. The cleanup guard below
        // releases whatever is left, whatever the exit (GB-508, GB-523).
        let recorded = hub(&event);
        if let Err(e) = &recorded
            && !e.contains("stale_fence")
        {
            eprintln!("stenio run: no final checkpoint ({e})");
        }
    }
    Ok(code)
}

/// Publishes a clean, un-published commit left behind when a session ended normally without
/// calling `stenio run publish` (GB-838). Worktree inspection and CI checks run inside sandboxes.
fn auto_publish(prepared: &Prepared, ctx: &broker::Context, manifest: &Path) -> i32 {
    let state = match publish::inspect_worktree(&prepared.plan, &prepared.state.join("filter.nft"))
    {
        Ok(state) => state,
        Err(e) => {
            eprintln!("stenio run: cannot inspect worktree after session: {e}");
            return 0;
        }
    };
    if !state.clean
        || !broker::branch_ok(&state.branch)
        || Some(state.head.as_str()) == prepared.initial_head.as_deref()
        || ctx.was_publish_attempted(&state.head)
    {
        return 0;
    }
    let request = json!({
        "branch": state.branch,
        "title": state.subject,
        "body": "",
        "auto": true,
    });
    match broker::publish(ctx, &request) {
        Ok(out) => {
            eprint!("{}", broker::format_notes(&out.notes));
            let url = out.stdout.trim();
            if !url.is_empty() {
                eprintln!("stenio run: auto-published {}: {url}", state.branch);
                append(
                    manifest,
                    json!({"event": "auto_publish", "ok": true, "branch": state.branch, "url": url}),
                );
            }
            0
        }
        Err(refusal) => {
            eprint!("{}", broker::format_notes(&refusal.notes));
            eprintln!(
                "stenio run: auto-publish of {} refused: {}",
                state.branch, refusal.reason
            );
            append(
                manifest,
                json!({"event": "auto_publish", "ok": false, "branch": state.branch, "reason": refusal.reason}),
            );
            1
        }
    }
}

/// Releases every claim the run's worker still holds when the supervisor ends. The sandbox is
/// gone, so nothing may outlive it: the row and tree of the join, a `repo:` claim taken for a
/// merge, and any other fence the agent opened (GB-523).
struct ClaimCleanup {
    worker: String,
    reason: String,
}

impl Drop for ClaimCleanup {
    fn drop(&mut self) {
        release_all(&self.worker, &self.reason);
    }
}

/// The fences a worker still holds, from the pages of `hub status`.
fn held_fences(page: &Value, worker: &str) -> Vec<i64> {
    let mut fences: Vec<i64> = page["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|i| i["kind"] == "claim" && i["holder"] == worker)
        .filter_map(|i| i["fence"].as_i64())
        .collect();
    fences.dedup();
    fences
}

fn release_all(worker: &str, reason: &str) {
    let mut fences = Vec::new();
    let mut cursor = 0u64;
    loop {
        let from = cursor.to_string();
        let page = match hub(&["status", "--cursor", &from]) {
            Ok(page) => page,
            Err(e) => {
                eprintln!("stenio run: cannot list the claims to release: {e}");
                break;
            }
        };
        fences.extend(held_fences(&page, worker));
        match page["next_cursor"].as_u64() {
            Some(next) if next > cursor => cursor = next,
            _ => break,
        }
    }
    fences.sort_unstable();
    fences.dedup();
    for fence in fences {
        let fence = fence.to_string();
        if let Err(e) = hub(&[
            "release", "--worker", worker, "--fence", &fence, "--reason", reason,
        ]) {
            eprintln!("stenio run: {e}");
        }
    }
}

/// First process of a sandbox that has something to offer on loopback (the proxy, declared local
/// endpoints): offers it, then runs the command.
fn inner(argv: &[String]) -> Result<i32, String> {
    let ipc = Path::new(plan::IPC);
    let mut rest = argv.iter();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--proxy" => proxy::forward(plan::PROXY_ADDR, ipc.join("proxy.sock"))
                .map_err(|e| format!("no loopback proxy: {e}"))?,
            "--relay" => {
                let port = rest.next().ok_or("no port")?;
                proxy::forward(
                    &format!("127.0.0.1:{port}"),
                    ipc.join(format!("local-{port}.sock")),
                )
                .map_err(|e| format!("no local endpoint on port {port}: {e}"))?;
            }
            "--" => break,
            other => return Err(format!("unknown option {other}")),
        }
    }
    let command: Vec<&String> = rest.collect();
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
    #[arg(long, default_value = "")]
    title: String,
    #[arg(long, default_value = "")]
    body: String,
}

pub fn run_cli(argv: &[String]) -> i32 {
    let done = match argv.first().map(String::as_str) {
        Some("inner") => inner(argv.get(1..).unwrap_or_default()),
        Some("netns") => net::enter(argv.get(1..).unwrap_or_default()),
        Some("receipt-tree") => receipt::tree_inner(argv.get(1..).unwrap_or_default()),
        Some("receipt-inner") => receipt::inner(argv.get(1..).unwrap_or_default()),
        Some("publish-check") => publish::check_inner(argv.get(1..).unwrap_or_default()),
        Some("publish-state") => publish::state_inner(),
        Some("probe") => probe::run(argv.get(1..).unwrap_or_default()),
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir()
                .join(format!("stenio-credential-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            assert!(
                fs::create_dir_all(&root).is_ok(),
                "create {}",
                root.display()
            );
            Scratch(root)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn hermes_credential_is_a_writable_copy_and_the_host_is_untouched() -> std::io::Result<()> {
        let scratch = Scratch::new("hermes");
        let home = scratch.0.join("home");
        let host = home.join(".hermes/auth.json");
        fs::create_dir_all(host.parent().unwrap_or(&home))?;
        fs::write(&host, "{\"token\":\"host\"}")?;
        let state = scratch.0.join("state");
        let profile = plan::profile("hermes").ok_or(std::io::Error::other("no hermes profile"))?;
        let found = [(".hermes/auth.json", host.clone())];
        let (read_only, writable) =
            credential_mounts(profile, &state, &found).map_err(std::io::Error::other)?;

        assert!(
            read_only.is_empty(),
            "the host file must not be read-only mounted"
        );
        assert_eq!(writable.len(), 1);
        let (copy, target) = writable[0].clone();
        assert_eq!(target, host);
        assert_ne!(copy, host);
        assert!(copy.starts_with(&state));
        assert_eq!(fs::read_to_string(&copy)?, "{\"token\":\"host\"}");

        // A refresh writes the per-run copy; the host credential keeps its bytes.
        fs::write(&copy, "{\"token\":\"refreshed\"}")?;
        assert_eq!(fs::read_to_string(&host)?, "{\"token\":\"host\"}");
        Ok(())
    }

    #[test]
    fn other_harness_credentials_stay_read_only() -> std::io::Result<()> {
        for (harness, inside) in [
            ("opencode", ".local/share/opencode/auth.json"),
            ("claude-code", ".claude/.credentials.json"),
        ] {
            let scratch = Scratch::new(harness);
            let home = scratch.0.join("home");
            let host = home.join(inside);
            fs::create_dir_all(host.parent().unwrap_or(&home))?;
            fs::write(&host, "{\"token\":\"host\"}")?;
            let state = scratch.0.join("state");
            let profile = plan::profile(harness).ok_or(std::io::Error::other("no profile"))?;
            let found = [(inside, host.clone())];
            let (read_only, writable) =
                credential_mounts(profile, &state, &found).map_err(std::io::Error::other)?;
            assert_eq!(read_only, vec![host], "{harness} must stay read-only");
            assert!(writable.is_empty(), "{harness} must not be writable");
        }
        Ok(())
    }
}
