//! `stenio hub ...`. Exit codes: 0 done, 1 refused or invalid, 2 usage, 3 ledger unavailable;
//! `hub doctor` uses 4 when the server rejects the credential.

use clap::{Args, Parser, Subcommand};
use serde_json::{Value, json};
use std::io::Read;
use std::path::PathBuf;

use super::config::{self, Config, WORKER_ENV};
use super::grant_cli::GrantCmd;
use super::store::Store;
use super::{
    HubError, HubResult, audit, backup, doctor, grant, hooks, ledger, memory, merge, owner,
    owner_acts, quota, receipt, remote, route, server, signers::Trust, skill, spec, view,
    wave_report,
};

/// The one-page instructions for workers draining a queue.
pub const GUIDE: &str = include_str!("operator-guide.md");

/// The one operator guide: how to answer the owner, the worker rules and the host exclusions.
pub fn guide() -> String {
    format!(
        "{GUIDE}\n{}{}",
        include_str!("queue-drain.md"),
        super::exclusions::load().section()
    ) + &skill::drift_here()
        .iter()
        .map(|d| format!("Installed skill drift (tell the owner): {d}\n"))
        .collect::<String>()
        + &memory::section()
}

/// What a join also tells this machine's worker.
fn delivered(mut joined: Value, harness: &str) -> Value {
    joined["memory"] = json!(memory::digest(Some(harness)));
    joined
}

#[derive(Parser, Debug)]
#[command(
    name = "stenio hub",
    about = "Shared work ledger: claims with fenced leases, hand-backs, owner questions and quota",
    after_help = "Exit codes: 0 done, 1 refused or invalid, 2 usage, 3 ledger unavailable (hub doctor: 3 not ready, 4 credential rejected).\nLedger: $STENIO_HUB_DB, else $XDG_STATE_HOME/stenio/hub.db. Worker: --worker or $STENIO_HUB_WORKER.\nStart with `stenio hub guide`."
)]
struct HubArgs {
    #[arg(long, global = true, help = "Print one JSON document")]
    json: bool,
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Args, Debug)]
pub struct Who {
    #[arg(long, help = "Worker id from `hub join` (or $STENIO_HUB_WORKER)")]
    worker: Option<String>,
}

impl Who {
    pub(super) fn id(&self) -> HubResult<String> {
        if let Some(given) = config::worker_or_env(self.worker.as_deref()) {
            return Ok(given);
        }
        // GB-420: a bound session names its worker. Sub-agents share the session, so several
        // workers of one session still need the argument.
        let bound = hooks::workers_of_this_session()?;
        match bound.as_slice() {
            [only] => Ok(only.clone()),
            [] => Err(HubError::Usage(format!(
                "no worker is bound to this session: run `stenio hub join`, give --worker or set {WORKER_ENV}"
            ))),
            many => Err(HubError::Usage(format!(
                "this session has several workers ({}): give --worker",
                many.join(", ")
            ))),
        }
    }
}

#[derive(Subcommand, Debug)]
enum RunCmd {
    /// Open a run over a list of rows
    Start {
        #[arg(long, required = true, help = "Row ids, comma separated or repeated")]
        rows: Vec<String>,
        #[arg(long, help = "Vault or repository root (default: discovered)")]
        path: Option<PathBuf>,
        #[arg(long, help = "Fleet slots of this run")]
        slots: Option<u32>,
        #[arg(long, default_value = "drain the listed rows")]
        goal: String,
    },
    /// Rows of a run and their states
    Show {
        #[arg(long)]
        run: String,
        #[arg(long, default_value_t = 0)]
        cursor: usize,
    },
    /// Close a run that holds no claim
    Close {
        #[arg(long)]
        run: String,
    },
}

#[derive(Subcommand, Debug)]
enum QuotaCmd {
    /// Read every declared source
    Refresh,
    /// Store a sample (a window, or the status line input on stdin)
    Put {
        #[arg(long)]
        account: String,
        #[arg(long, requires = "used", help = "Window name, e.g. five_hour")]
        window: Option<String>,
        #[arg(long, requires = "window", help = "Percentage used, 0 to 100")]
        used: Option<f64>,
        #[arg(long, requires = "window", help = "RFC 3339 or Unix seconds")]
        resets_at: Option<String>,
        #[arg(
            long,
            value_parser = ["claude-statusline"],
            conflicts_with = "window",
            help = "Read the harness record from stdin"
        )]
        from: Option<String>,
    },
    /// Owner only, at a terminal: lift the quota gate of an account for a limited time
    Override {
        #[arg(long)]
        account: String,
        #[arg(
            long = "for",
            help = "Seconds, or with s, m, h; at most 24h; 0 revokes"
        )]
        duration: String,
        #[arg(long)]
        reason: String,
    },
    /// Known and unknown windows
    Show {
        #[arg(long, default_value_t = 0)]
        cursor: usize,
    },
}

/// A receipt as both executors hand it to [`record_receipt`]: only the ledger differs.
#[derive(Args, Debug)]
pub struct ReceiptArgs {
    #[command(flatten)]
    who: Who,
    #[arg(
        long,
        default_value = "tree",
        help = "tree: replay proof; pr-diff: blind review of a pull request diff; or Goldfish spec stage"
    )]
    stage: String,
    #[arg(long, help = "tree: the row the proof belongs to")]
    row: Option<String>,
    #[arg(
        long,
        value_delimiter = ',',
        value_name = "IDS",
        help = "tree: rows that share this one proof, e.g. GB-1,GB-2 (one fingerprint, N receipts)"
    )]
    rows: Vec<String>,
    #[arg(
        long,
        value_name = "SHA",
        help = "Tree: cite an already-recorded receipt (its output_sha256 or the row it proves) \
                instead of re-running the command"
    )]
    reuse: Option<String>,
    #[arg(
        long,
        help = "Tree the command runs in: a Git checkout or a plain directory"
    )]
    tree: Option<PathBuf>,
    #[arg(long, help = "pr-diff: owner/name")]
    repo: Option<String>,
    #[arg(long, help = "pr-diff: pull request number")]
    pr: Option<u64>,
    #[arg(
        long,
        help = "pr-diff: expected head commit (default: read from the forge)"
    )]
    head: Option<String>,
    #[arg(
        long,
        help = "pr-diff: diff file, or `-` for the input (default: read from the forge)"
    )]
    diff: Option<PathBuf>,
    #[arg(
        long,
        help = "Verdict of the review stage (default: pass on exit 0, else fail)"
    )]
    verdict: Option<String>,
    #[arg(long, help = "Spec file to pin to (default: the row's requires_spec)")]
    spec: Option<PathBuf>,
    #[arg(
        long,
        help = "Commit the receipt is anchored to (default: HEAD when its paths are clean)"
    )]
    commit: Option<String>,
    #[arg(long = "ci-run", help = "CI run id that produced the proof")]
    ci_run: Option<String>,
    #[arg(
        long = "paths",
        value_name = "DIR|GLOB",
        help = "Limit the fingerprint to these paths (repeatable)"
    )]
    paths: Vec<String>,
    #[arg(
        long,
        help = "Directory the command runs in (default: --tree), e.g. the repo root"
    )]
    cwd: Option<PathBuf>,
    #[arg(long, help = "Vault or repository root (default: discovered)")]
    path: Option<PathBuf>,
    #[arg(last = true)]
    command: Vec<String>,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Register a worker and receive its id
    Join {
        #[arg(long)]
        harness: String,
        #[arg(long)]
        harness_version: Option<String>,
        #[arg(long)]
        model: Option<String>,
        #[arg(long, help = "Default: this machine's host name")]
        host: Option<String>,
        #[arg(long, help = "Worker id of the coordinator that started this one")]
        parent: Option<String>,
        #[arg(
            long,
            help = "Quota account (default: declared per harness, else its name)"
        )]
        account: Option<String>,
        #[arg(
            long,
            help = "Harness session id that hooks report (default: declared variable)"
        )]
        session: Option<String>,
    },
    /// Renew nothing, check a pending file edit (hook payload on stdin; exit 2 blocks)
    Guard,
    /// Snapshot the ledger into a directory, or check the newest snapshot there
    Backup {
        #[arg(long, required_unless_present = "check", conflicts_with = "check")]
        out: Option<std::path::PathBuf>,
        #[arg(long, default_value_t = 14, help = "Snapshots kept in --out")]
        keep: usize,
        #[arg(long, help = "Fail unless the newest snapshot is recent and restores")]
        check: Option<std::path::PathBuf>,
        #[arg(long, help = "Limit for --check: seconds, or with s, m, h")]
        max_age: Option<String>,
    },
    /// Open, inspect and close runs
    Run {
        #[command(subcommand)]
        command: RunCmd,
    },
    /// Claim resources, all or nothing
    Claim {
        #[command(flatten)]
        who: Who,
        #[arg(
            required = true,
            help = "row:<ID> tree:<path> repo:<owner/name> merge:<owner/name>#<pr> branch: host: release: deploy: backlog:<P>:write fleet:slot"
        )]
        resources: Vec<String>,
        #[arg(long)]
        run: Option<String>,
        #[arg(long, help = "Lease length: seconds, or with s, m, h")]
        ttl: Option<String>,
        #[arg(
            long,
            help = "Bind a backlog:<P>:write claim to the queue under this directory (default: every directory)"
        )]
        path: Option<PathBuf>,
    },
    /// Renew the leases
    Beat {
        #[command(flatten)]
        who: Who,
        #[arg(long, help = "Only the claims of this fence")]
        fence: Option<i64>,
        #[arg(long, help = "Called by a harness hook: throttled and quiet")]
        from_hook: bool,
    },
    /// Give claims back without a result
    Release {
        #[command(flatten)]
        who: Who,
        #[arg(long)]
        fence: i64,
        #[arg(long, help = "Only this resource of the fence")]
        resource: Option<String>,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Claims, rows of the open runs, waiting questions and quota
    Status {
        #[arg(long)]
        run: Option<String>,
        #[arg(long, default_value_t = 0)]
        cursor: usize,
    },
    /// Record progress or the checkpoint a successor will receive
    Event {
        #[command(flatten)]
        who: Who,
        #[arg(long = "type", help = "checkpoint, progress or note")]
        kind: String,
        #[arg(long)]
        fence: Option<i64>,
        #[arg(long)]
        note: Option<String>,
        #[arg(long)]
        clone: Option<String>,
        #[arg(long)]
        branch: Option<String>,
        #[arg(long)]
        next_step: Option<String>,
    },
    /// Return the result of a row
    Handback {
        #[command(flatten)]
        who: Who,
        #[arg(
            long,
            help = "Omit for a fence that holds no row (backlog, release, deploy)"
        )]
        row: Option<String>,
        #[arg(long)]
        fence: i64,
        #[arg(long, help = "done, partial, blocked, needs-owner or failed")]
        verdict: String,
        #[arg(long)]
        branch: Option<String>,
        #[arg(long)]
        pr: Option<String>,
        #[arg(long)]
        proof: Option<String>,
        #[arg(long)]
        remaining: Option<String>,
        #[arg(
            long,
            help = "What the next agent should know; required for a row, `none` when nothing"
        )]
        lesson: Option<String>,
        #[arg(long = "defect", help = "A newly found defect (repeatable)")]
        defects: Vec<String>,
    },
    /// File a question for the owner
    Ask {
        #[command(flatten)]
        who: Who,
        #[arg(long)]
        row: Option<String>,
        #[arg(long)]
        text: String,
        #[arg(long = "option")]
        options: Vec<String>,
        #[arg(long)]
        recommend: Option<String>,
        #[arg(long, requires = "fallback", help = "When --default applies, e.g. 24h")]
        deadline: Option<String>,
        #[arg(
            long = "default",
            requires = "deadline",
            help = "The safe assumption after the deadline; a defaulted question is nobody's decision"
        )]
        fallback: Option<String>,
        #[arg(
            long = "approve-before",
            help = "When an approval link in this question expires (RFC 3339 or epoch seconds)"
        )]
        approve_before: Option<String>,
        #[arg(long, help = "Grant id carried by this question")]
        grant: Option<String>,
    },
    /// Retire your own question, or a stale one of a silent worker (audited; decides nothing)
    Retire {
        #[command(flatten)]
        who: Who,
        #[arg(long)]
        id: i64,
        #[arg(long)]
        reason: String,
    },
    /// Owner only, at a terminal: end a question; what it asked stays the owner's to judge
    Dismiss {
        #[arg(long)]
        id: i64,
        #[arg(long)]
        reason: String,
    },
    /// Owner only, at a terminal: approve exact pull request heads the engine refuses to merge
    ApproveMerge {
        #[arg(long = "pr", required = true, help = "owner/name#number, repeatable")]
        pulls: Vec<String>,
        #[arg(long = "for", default_value = "24h", help = "Up to 168h")]
        lasting: String,
    },
    /// Signed owner grants: off until the owner enrolls a signer (`grant guide`)
    Grant {
        #[command(subcommand)]
        command: GrantCmd,
    },
    /// Owner only, at a terminal: give a row a new attempt budget
    ResetAttempts {
        #[arg(long)]
        row: String,
        #[arg(long)]
        reason: String,
    },
    /// Record the owner's answer (command line only; grants nothing)
    Answer {
        #[arg(long)]
        id: i64,
        #[arg(long)]
        text: String,
        #[arg(long, default_value = "cli")]
        via: String,
    },
    /// Record a replay proof of a tree, or a blind diff review of a pull request
    Receipt(ReceiptArgs),
    /// Spec approval gate: only rows explicitly marked `requires_spec` are judged
    Spec {
        #[command(subcommand)]
        command: SpecCmd,
    },
    /// Fail unless the newest receipt of a row still matches its tree
    Closable {
        #[arg(long)]
        row: String,
        #[arg(long, help = "Vault or repository root (default: discovered)")]
        path: Option<PathBuf>,
    },
    /// Merge a pull request after the engine verified it; the only merge path for agents
    Merge {
        #[command(flatten)]
        who: Who,
        #[arg(long, help = "owner/name")]
        repo: String,
        #[arg(long)]
        pr: u64,
        #[arg(long, help = "Backlog row the work belongs to")]
        row: Option<String>,
        #[arg(
            long,
            help = "Refuse without a passing `pr-diff` (Goldfish) blind review of the exact head"
        )]
        require_review: bool,
        #[arg(
            long,
            help = "When a protection or publish refusal needs a signed grant, request it now"
        )]
        request_grant: bool,
        #[arg(
            long,
            default_value = "24h",
            help = "Lifetime of the requested merge.approve grant (up to 168h)"
        )]
        grant_for: String,
    },
    /// What was merged and by whom, in plain language
    Merges {
        #[arg(long, help = "Only this owner/name")]
        repo: Option<String>,
    },
    /// What the restrictions cost and what was delivered, from the ledger and the gate record
    Metrics {
        #[arg(long, default_value = "48h", help = "Window, e.g. 24h")]
        since: String,
    },
    /// Print the harness skill that points to the guide, or check the installed copies
    Skill {
        #[arg(long, help = "Exit 1 when an installed copy is missing or differs")]
        check: bool,
    },
    /// Questions waiting for the owner
    Questions {
        #[arg(long, help = "Include answered ones")]
        all: bool,
        #[arg(long, default_value_t = 0)]
        cursor: usize,
    },
    /// Read one backlog row, or search the queues
    Backlog {
        #[arg(long, conflicts_with = "query")]
        id: Option<String>,
        #[arg(long)]
        query: Option<String>,
        #[arg(long)]
        queue: Option<String>,
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long, default_value_t = 0)]
        cursor: usize,
    },
    /// Account limits
    Quota {
        #[command(subcommand)]
        command: QuotaCmd,
    },
    /// Verify the event chain and the state tables
    Audit {
        #[arg(long)]
        run: Option<String>,
        #[arg(long, help = "Also fail while a row of the run has no final state")]
        require_final: bool,
    },
    /// What one dispatch moved: live closes, rows opened, and every silent child
    WaveReport {
        #[arg(long, default_value = "24h", help = "Window start, e.g. 24h ago")]
        since: String,
        #[arg(long, help = "Window end as a duration ago (default: now)")]
        until: Option<String>,
        #[arg(long, help = "Only the children of this coordinator worker")]
        parent: Option<String>,
        #[arg(long, help = "Only work recorded in this run")]
        run: Option<String>,
    },
    /// Print the events as JSON lines
    Export {
        #[arg(long)]
        run: Option<String>,
        #[arg(long, help = "Write to this new file instead of stdout")]
        out: Option<PathBuf>,
    },
    /// Serve the ledger to other machines (loopback by default, token always required)
    Serve {
        #[arg(long, help = "TOML list of clients: name, sha256 of the token, role")]
        clients: PathBuf,
        #[arg(long, default_value = "127.0.0.1")]
        bind: std::net::IpAddr,
        #[arg(long, default_value_t = 8797)]
        port: u16,
        #[arg(long = "allow-host", help = "Extra accepted Host name (repeatable)")]
        allow_host: Vec<String>,
        /// Verify owner grants against this signer file instead of the system one. Only a
        /// development build honours it; a release build refuses the flag.
        #[arg(long, hide = true, value_name = "FILE")]
        signers: Option<PathBuf>,
    },
    /// Create a client token in a new private file and print the entry for the client list
    Token {
        #[arg(long)]
        client: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// The worker instructions
    Guide,
    /// Explain the client declaration: keys, token file mode and one authenticated call
    Doctor {
        #[arg(
            long,
            help = "Declaration to inspect (default: ~/.config/stenio/hub-remote.toml)"
        )]
        file: Option<PathBuf>,
    },
    /// Shared memory: decisions, owner instructions and lessons for every harness
    Memory {
        #[command(subcommand)]
        command: memory::Cmd,
    },
    /// Recommend a harness and model by size, risk, cost and quota (recommendation only)
    Route(route::Request),
    /// Inventory of every act in the engine that still requires a person, with file:line and grant status
    OwnerActs,
}

/// The row a spec command names, and the queue root that holds it.
#[derive(Args, Debug)]
pub struct RowTarget {
    #[arg(long)]
    row: String,
    #[arg(
        long,
        help = "Queue root (default: the nearest one above this directory)"
    )]
    path: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
pub enum SpecCmd {
    /// Record the SHA-256 of a row's current spec
    Draft {
        #[command(flatten)]
        who: Who,
        #[command(flatten)]
        target: RowTarget,
    },
    /// Approve the spec as it is now; a later edit invalidates this approval
    Approve {
        #[command(flatten)]
        who: Who,
        #[command(flatten)]
        target: RowTarget,
    },
    /// Show the current hash, the newest draft and approval, and the review stages
    Status {
        #[command(flatten)]
        target: RowTarget,
    },
}

/// Everything on stdin: the statusline a quota `--from -` reads, or the diff of a receipt.
fn read_stdin() -> HubResult<String> {
    let mut input = String::new();
    std::io::stdin()
        .read_to_string(&mut input)
        .map_err(|e| HubError::Usage(format!("cannot read stdin: {e}")))?;
    Ok(input)
}

/// Seconds from `90`, `90s`, `20m` or `2h`.
pub fn parse_ttl(raw: &str) -> HubResult<u64> {
    let raw = raw.trim();
    let (number, factor) = match raw.char_indices().last() {
        Some((i, 's')) => (&raw[..i], 1),
        Some((i, 'm')) => (&raw[..i], 60),
        Some((i, 'h')) => (&raw[..i], 3600),
        _ => (raw, 1),
    };
    number
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(factor))
        .ok_or_else(|| HubError::Usage(format!("invalid duration '{raw}'")))
}

pub(super) fn parse_instant(raw: &str) -> HubResult<i64> {
    raw.parse::<i64>()
        .ok()
        .map(|secs| secs.saturating_mul(1000))
        .or_else(|| {
            chrono::DateTime::parse_from_rfc3339(raw)
                .ok()
                .map(|t| t.timestamp_millis())
        })
        .ok_or_else(|| HubError::Usage(format!("invalid time '{raw}'")))
}

fn open() -> HubResult<Store> {
    Store::open(&config::db_path()?)
}

/// A ledger that must already exist: the verbs that only report on it never create it. A missing
/// path is `HubError::MissingStore` (exit 3) naming the file that was not found.
fn open_existing() -> HubResult<Store> {
    Store::open_existing(&config::db_path()?)
}

fn put_quota(
    account: &str,
    window: Option<String>,
    used: Option<f64>,
    resets_at: Option<String>,
    from: Option<String>,
) -> HubResult<Value> {
    let policy = config::Config::load()?.quota;
    if let Some(source) = from {
        let input = read_stdin()?;
        return match quota::parse_statusline(&input) {
            Ok(windows) => quota::put(&mut open()?, &policy, account, &source, &windows),
            Err(reason) => {
                quota::put_unknown(&mut open()?, account, &source, &reason)?;
                Ok(json!({"ok": true, "account": account, "unknown": reason}))
            }
        };
    }
    let (Some(window), Some(used_pct)) = (window, used) else {
        return Err(HubError::Usage(
            "give --window and --used, or --from".to_string(),
        ));
    };
    if used_pct > 100.0 {
        return Err(HubError::Usage("--used is between 0 and 100".to_string()));
    }
    let sample = quota::Window {
        window,
        used_pct,
        resets_at: resets_at.as_deref().map(parse_instant).transpose()?,
    };
    quota::put(&mut open()?, &policy, account, "put", &[sample])
}

/// The two receipt stages: a replay proof of a tree, or a blind review of a pull request diff.
#[allow(clippy::too_many_arguments)]
fn record_receipt(
    book: &mut receipt::Ledger<'_>,
    worker: &str,
    a: &ReceiptArgs,
) -> HubResult<Value> {
    if let Some(cited) = a.reuse.as_deref() {
        return record_reuse(book, worker, a, cited);
    }
    match a.stage.as_str() {
        "pr-diff" => {
            if !a.rows.is_empty() {
                return Err(HubError::Usage(
                    "--rows is for tree/spec receipts, not for a pull request review".into(),
                ));
            }
            let repo = a
                .repo
                .as_deref()
                .ok_or_else(|| HubError::Usage("--repo is required for --stage pr-diff".into()))?;
            let pr =
                a.pr.ok_or_else(|| HubError::Usage("--pr is required for --stage pr-diff".into()))?;
            receipt::run_pr_diff(
                book,
                worker,
                repo,
                pr,
                a.tree.as_deref(),
                a.head.as_deref(),
                a.diff.as_deref(),
                a.verdict.as_deref(),
                &a.command,
            )
        }
        other => {
            let stage_arg = if other == "tree" { None } else { Some(other) };
            if !a.rows.is_empty() {
                if a.row.is_some() {
                    return Err(HubError::Usage(
                        "--row and --rows are exclusive: name one row, or the rows that share a proof"
                            .into(),
                    ));
                }
                let tree = a.tree.as_deref().ok_or_else(|| {
                    HubError::Usage("--tree is required for tree/spec receipts".into())
                })?;
                return receipt::run_rows(
                    book,
                    worker,
                    &a.rows,
                    &receipt::Proof {
                        dir: tree,
                        command: &a.command,
                        stage: stage_arg,
                        verdict: a.verdict.as_deref(),
                        spec: a.spec.as_deref(),
                        anchor: &receipt::Anchor {
                            commit: a.commit.clone(),
                            ci_run: a.ci_run.clone(),
                            paths: a.paths.clone(),
                            cwd: a.cwd.clone(),
                            queue_root: a.path.clone(),
                        },
                    },
                );
            }
            let row = a.row.as_deref().ok_or_else(|| {
                HubError::Usage("--row is required for tree/spec receipts".into())
            })?;
            let tree = a.tree.as_deref().ok_or_else(|| {
                HubError::Usage("--tree is required for tree/spec receipts".into())
            })?;
            receipt::run(
                book,
                worker,
                row,
                &receipt::Proof {
                    dir: tree,
                    command: &a.command,
                    stage: stage_arg,
                    verdict: a.verdict.as_deref(),
                    spec: a.spec.as_deref(),
                    anchor: &receipt::Anchor {
                        commit: a.commit.clone(),
                        ci_run: a.ci_run.clone(),
                        paths: a.paths.clone(),
                        cwd: a.cwd.clone(),
                        queue_root: a.path.clone(),
                    },
                },
            )
        }
    }
}

/// `hub receipt --reuse`: file a receipt for a row that cites an already-recorded run instead of
/// running its command again. Every argument that would describe a run here is a usage error, so
/// the citation cannot quietly mean two different things.
fn record_reuse(
    book: &mut receipt::Ledger<'_>,
    worker: &str,
    a: &ReceiptArgs,
    cited: &str,
) -> HubResult<Value> {
    if a.stage.as_str() != "tree" {
        return Err(HubError::Usage(format!(
            "--reuse records a tree receipt; --stage {} cannot reuse one",
            a.stage
        )));
    }
    if !a.command.is_empty() {
        return Err(HubError::Usage(
            "--reuse records no run of its own: give it without a command after `--`".into(),
        ));
    }
    let describing_a_run = [
        (a.commit.is_some(), "--commit"),
        (!a.paths.is_empty(), "--paths"),
        (a.cwd.is_some(), "--cwd"),
        (a.spec.is_some(), "--spec"),
        (a.ci_run.is_some(), "--ci-run"),
        (a.verdict.is_some(), "--verdict"),
        (!a.rows.is_empty(), "--rows"),
    ];
    if let Some((_, flag)) = describing_a_run.iter().find(|(present, _)| *present) {
        return Err(HubError::Usage(format!(
            "--reuse cannot be combined with {flag}: it records no run of its own"
        )));
    }
    let row = a
        .row
        .as_deref()
        .ok_or_else(|| HubError::Usage("--row is required with --reuse".into()))?;
    let tree = a
        .tree
        .as_deref()
        .ok_or_else(|| HubError::Usage("--tree is required with --reuse".into()))?;
    receipt::reuse(book, worker, row, tree, cited, a.path.as_deref())
}

/// Commands the dispatcher decides before it opens a ledger; neither executor may answer them.
/// The debug assertion keeps a new variant from falling in here by accident.
fn before_ledger(cmd: &Cmd) -> HubResult<Value> {
    debug_assert!(matches!(
        cmd,
        Cmd::Merge { .. }
            | Cmd::Merges { .. }
            | Cmd::Metrics { .. }
            | Cmd::Skill { .. }
            | Cmd::Memory { .. }
            | Cmd::Route(_)
            | Cmd::OwnerActs
    ));
    Err(HubError::Usage(
        "handled before the ledger is chosen".to_string(),
    ))
}

/// The signer file a served ledger verifies owner grants against. A development build may name
/// its own, so a fixture never depends on the file of the machine running it (GB-623); a release
/// build refuses the flag, because no command line selects the anchor the installed server uses.
fn trust_root(named: Option<&std::path::Path>) -> HubResult<Trust> {
    use std::os::unix::fs::MetadataExt;
    match named {
        None => Ok(Trust::system()),
        Some(_) if !cfg!(debug_assertions) => Err(HubError::Usage(
            "--signers is a development-build flag; a release build reads the system signer file"
                .to_string(),
        )),
        Some(path) => {
            let uid = path
                .parent()
                .and_then(|dir| std::fs::metadata(dir).ok())
                .map(|meta| meta.uid())
                .unwrap_or(0);
            Ok(Trust::at(path, uid))
        }
    }
}

/// The declared server decides where a command runs; serving and its tokens are always here.
fn execute(command: Cmd) -> HubResult<Value> {
    match command {
        Cmd::Serve {
            clients,
            bind,
            port,
            allow_host,
            signers,
        } => {
            let trust = trust_root(signers.as_deref())?;
            server::serve_with_trust(config::db_path()?, clients, bind, port, &allow_host, trust)?;
            Ok(json!({"ok": true}))
        }
        Cmd::Token { client, out } => server::mint(&client, &out),
        Cmd::Merge {
            who,
            repo,
            pr,
            row,
            require_review,
            request_grant,
            grant_for,
        } => {
            // The policy comes from the settings file: a client config in the environment is
            // never parsed as settings, and a missing settings file is named before the forge.
            Config::check_for_merge()?;
            let options = merge::Options {
                require_review,
                request_grant,
                grant_for_secs: Some(parse_ttl(&grant_for)?),
                grant_for: Some(grant_for),
            };
            merge::run(
                &mut merge::Ledger::declared()?,
                &merge::Gh,
                &who.id()?,
                &repo,
                pr,
                row.as_deref(),
                &options,
            )
        }
        Cmd::Merges { repo } => merge::Ledger::declared()?.history(repo.as_deref()),
        Cmd::Metrics { since } => {
            let events = match remote::declared()? {
                Some(server) => server.call("export", json!({"run": null}))?["events"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
                None => view::export(&mut open_existing()?, None)?,
            };
            super::metrics::report(
                &events,
                &crate::gate::default_audit_dir(),
                parse_ttl(&since)?,
            )
        }
        Cmd::WaveReport {
            since,
            until,
            parent,
            run,
        } => {
            let now = super::now_ms();
            let ago = |raw: &str| -> HubResult<i64> {
                let secs = i64::try_from(parse_ttl(raw)?)
                    .map_err(|_| HubError::Usage("the window is too large".to_string()))?;
                Ok(now.saturating_sub(secs.saturating_mul(1000)))
            };
            let since_ms = ago(&since)?;
            let until_ms = match until.as_deref() {
                Some(raw) => ago(raw)?,
                None => now,
            };
            if until_ms < since_ms {
                return Err(HubError::Usage("--until is before --since".to_string()));
            }
            wave_report::run(
                wave_report::Window {
                    since: since_ms,
                    until: until_ms,
                },
                wave_report::Scope { parent, run },
            )
        }
        Cmd::Skill { check: false } => Ok(Value::String(skill::SKILL.to_string())),
        Cmd::Skill { check: true } => {
            let found = skill::drift_here();
            Ok(json!({"ok": found.is_empty(), "drift": found}))
        }
        Cmd::Guide => Ok(Value::String(guide())),
        Cmd::Doctor { .. } => Err(HubError::Usage(
            "hub doctor does not use the ledger".to_string(),
        )),
        Cmd::Memory { command } => memory::run(command),
        Cmd::Route(request) => route::run(&request),
        Cmd::OwnerActs => Ok(owner_acts::report().document()),
        other => {
            let joining = match &other {
                Cmd::Join { harness, .. } => Some(harness.trim().to_lowercase()),
                _ => None,
            };
            let answer = match remote::declared()? {
                Some(server) => execute_remote(&server, other).map(|mut value| {
                    // The caller's own list is the one its gate enforces.
                    if joining.is_some() {
                        let standing = super::exclusions::load();
                        value["exclusions"] = json!(standing.lines());
                        value["exclusions_source"] =
                            json!(standing.problem.unwrap_or(standing.source));
                    }
                    value
                }),
                None => execute_local(other),
            };
            match joining {
                Some(harness) => answer.map(|value| delivered(value, &harness)),
                None => answer,
            }
        }
    }
}

fn write_export(text: &str, out: &std::path::Path) -> HubResult<Value> {
    use std::io::Write;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(out)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .map_err(|e| HubError::Usage(format!("cannot write {}: {e}", out.display())))?;
    Ok(json!({"ok": true, "events": text.lines().count(),
        "file": out.display().to_string()}))
}

/// The same command as one request; only what needs this machine happens here.
fn execute_remote(server: &remote::Remote, command: Cmd) -> HubResult<Value> {
    let send = |op: &str, args: Value| match args {
        Value::Object(map) => remote::operate(server, op, map),
        _ => Err(HubError::Usage("arguments must be an object".to_string())),
    };
    match command {
        Cmd::Join {
            harness,
            harness_version,
            model,
            host,
            parent,
            account,
            session,
        } => send(
            "hub_join",
            json!({"harness": harness, "harness_version": harness_version, "model": model,
                "host": host, "parent": parent, "account": account, "session": session}),
        ),
        Cmd::Run { command } => match command {
            RunCmd::Start {
                rows,
                path,
                slots,
                goal,
            } => {
                let vault = view::resolve_root(None, path.as_deref())?;
                let ids = ledger::run_row_ids(&vault, &rows)?;
                send(
                    "run_start",
                    json!({"rows": ids, "vault": vault.display().to_string(), "slots": slots,
                        "goal": goal}),
                )
            }
            RunCmd::Show { run, cursor } => send("run_show", json!({"run": run, "cursor": cursor})),
            RunCmd::Close { run } => send("run_close", json!({"run": run})),
        },
        Cmd::Claim {
            who,
            resources,
            run,
            ttl,
            path: _,
        } => send(
            "hub_claim",
            json!({"worker": who.id()?, "resources": resources, "run": run,
                "ttl_secs": ttl.as_deref().map(parse_ttl).transpose()?}),
        ),
        Cmd::Beat { who, fence, .. } => {
            send("hub_beat", json!({"worker": who.id()?, "fence": fence}))
        }
        Cmd::Release {
            who,
            fence,
            resource,
            reason,
        } => send(
            "hub_release",
            json!({"worker": who.id()?, "fence": fence, "resource": resource, "reason": reason}),
        ),
        Cmd::Status { run, cursor } => send("hub_status", json!({"run": run, "cursor": cursor})),
        Cmd::Event {
            who,
            kind,
            fence,
            note,
            clone,
            branch,
            next_step,
        } => send(
            "hub_event",
            json!({"worker": who.id()?, "type": kind, "fence": fence, "note": note,
                "clone": clone, "branch": branch, "next_step": next_step}),
        ),
        Cmd::Handback {
            who,
            row,
            fence,
            verdict,
            branch,
            pr,
            proof,
            remaining,
            lesson,
            defects,
        } => send(
            "hub_handback",
            json!({"worker": who.id()?, "row": row, "fence": fence, "verdict": verdict,
                "branch": branch, "pr": pr, "proof": proof, "remaining": remaining,
                "lesson": lesson, "defects": defects}),
        ),
        Cmd::Ask {
            who,
            row,
            text,
            options,
            recommend,
            deadline,
            fallback,
            approve_before,
            grant,
        } => send(
            "hub_ask",
            json!({"worker": who.id()?, "row": row, "text": text, "options": options,
                "recommendation": recommend, "deadline": deadline, "default": fallback,
                "approve_before": approve_before, "grant": grant}),
        ),
        Cmd::Answer { id, text, via } => {
            owner::at_owner_terminal()?;
            send("answer", json!({"id": id, "text": text, "via": via}))
        }
        Cmd::ResetAttempts { row, reason } => {
            // The server decides by role: owner client under grant rules, others as an agent.
            send("attempts_reset", json!({"row": row, "reason": reason}))
        }
        Cmd::Questions { all, cursor } => send("questions", json!({"all": all, "cursor": cursor})),
        Cmd::Grant { command } => command.run(send),
        local @ Cmd::Backlog { .. } => execute_local(local),
        Cmd::Retire { who, id, reason } => send(
            "retire",
            json!({"worker": who.id()?, "id": id, "reason": reason}),
        ),
        Cmd::Dismiss { id, reason } => {
            owner::at_owner_terminal()?;
            send("dismiss", json!({"id": id, "reason": reason}))
        }
        Cmd::ApproveMerge { pulls, lasting } => {
            owner::at_owner_terminal()?;
            owner::approve_remote(
                |op, args| send(op, args),
                &merge::Gh,
                &pulls,
                parse_ttl(&lasting)?,
                owner::typed_yes,
            )
        }
        Cmd::Receipt(a) => record_receipt(&mut receipt::Ledger::Served(server), &a.who.id()?, &a),
        Cmd::Spec { command } => spec_remote(send, command),
        Cmd::Closable { row, path } => {
            receipt::closable(&mut receipt::Ledger::Served(server), &row, path.as_deref())
        }
        Cmd::WaveReport { .. } => Err(HubError::Usage(
            "wave-report reads the local ledger: run it where $STENIO_HUB_DB lives".to_string(),
        )),
        Cmd::Quota { command } => match command {
            QuotaCmd::Refresh => send("quota_refresh", json!({})),
            QuotaCmd::Put {
                account,
                window,
                used,
                resets_at,
                from,
            } => {
                if let Some(source) = from {
                    let input = read_stdin()?;
                    return match quota::parse_statusline(&input) {
                        Ok(windows) => {
                            for w in &windows {
                                send(
                                    "quota_put",
                                    json!({"account": account, "source": source,
                                        "window": w.window, "used_pct": w.used_pct,
                                        "resets_at": w.resets_at}),
                                )?;
                            }
                            Ok(json!({"ok": true, "account": account,
                                "windows": windows.len()}))
                        }
                        Err(reason) => send(
                            "quota_put",
                            json!({"account": account, "source": source, "unknown": reason}),
                        ),
                    };
                }
                let resets = resets_at.as_deref().map(parse_instant).transpose()?;
                send(
                    "quota_put",
                    json!({"account": account, "source": "put", "window": window,
                        "used_pct": used, "resets_at": resets}),
                )
            }
            QuotaCmd::Show { cursor } => send("stenio_quota", json!({"cursor": cursor})),
            QuotaCmd::Override {
                account,
                duration,
                reason,
            } => {
                owner::at_owner_terminal()?;
                let secs = match duration.trim() {
                    "0" => 0,
                    other => parse_ttl(other)?,
                };
                send(
                    "quota_override",
                    json!({"account": account, "secs": secs, "reason": reason}),
                )
            }
        },
        Cmd::Audit { run, require_final } => {
            send("audit", json!({"run": run, "require_final": require_final}))
        }
        Cmd::Export { run, out } => {
            let reply = send("export", json!({"run": run}))?;
            let text = reply["events"].as_str().unwrap_or_default().to_string();
            match out {
                Some(path) => write_export(&text, &path),
                None => Ok(Value::String(text)),
            }
        }
        Cmd::Backup { .. } => Err(HubError::Usage(
            "the ledger is served by a server: back it up and check it there".to_string(),
        )),
        Cmd::Guard | Cmd::Serve { .. } | Cmd::Token { .. } | Cmd::Guide => Err(HubError::Usage(
            "this command runs only on this machine".to_string(),
        )),
        // The rest was decided before a ledger was chosen.
        other => before_ledger(&other),
    }
}

/// Spec commands against a served ledger: this machine hashes the file, the server records the
/// event and answers the history.
fn spec_remote<F>(send: F, command: SpecCmd) -> HubResult<Value>
where
    F: Fn(&str, Value) -> HubResult<Value>,
{
    match command {
        SpecCmd::Draft { who, target } => {
            let (_, payload) = spec::payload(&target.row, target.path.as_deref())?;
            send(
                "spec_put",
                json!({"worker": who.id()?, "kind": spec::DRAFTED, "payload": payload}),
            )?;
            Ok(json!({"ok": true, "event": spec::DRAFTED, "payload": payload}))
        }
        SpecCmd::Approve { who, target } => {
            let (_, payload) = spec::payload(&target.row, target.path.as_deref())?;
            send(
                "spec_put",
                json!({"worker": who.id()?, "kind": spec::APPROVED, "payload": payload}),
            )?;
            Ok(json!({"ok": true, "event": spec::APPROVED, "payload": payload}))
        }
        SpecCmd::Status { target } => {
            let mut out = send("spec_state", json!({"row": target.row}))?;
            match spec::discover(&target.row, target.path.as_deref())? {
                Some(found) => {
                    out["required"] = json!(true);
                    out["spec"] = json!(found.recorded);
                    out["spec_path"] = json!(found.spec_path.display().to_string());
                    let (current, _) = spec::sha256(&found.spec_path)?;
                    let approved = out["approved"]["sha256"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string();
                    out["current_sha256"] = json!(current);
                    out["approved_current"] = json!(approved == current);
                }
                None => out["required"] = json!(false),
            }
            Ok(out)
        }
    }
}

fn execute_local(command: Cmd) -> HubResult<Value> {
    let cfg = Config::load()?;
    match command {
        Cmd::Join {
            harness,
            harness_version,
            model,
            host,
            parent,
            account,
            session,
        } => ledger::join(
            &mut open()?,
            &cfg,
            &ledger::Join {
                harness,
                harness_version,
                model,
                host,
                parent,
                account,
                session,
            },
        ),
        Cmd::Guard => Err(HubError::Usage("guard runs as a hook".to_string())),
        Cmd::Backup {
            out,
            keep,
            check,
            max_age,
        } => match (check, out) {
            (Some(dir), _) => {
                let limit = max_age.as_deref().map(parse_ttl).transpose()?;
                backup::check(&dir, limit.unwrap_or(cfg.backup.max_age_secs))
            }
            (None, Some(dir)) => backup::backup(&dir, keep),
            (None, None) => Err(HubError::Usage("give --out or --check".to_string())),
        },
        Cmd::Run { command } => match command {
            RunCmd::Start {
                rows,
                path,
                slots,
                goal,
            } => {
                let vault = view::resolve_root(None, path.as_deref())?;
                ledger::run_start(&mut open()?, &cfg, &vault, &rows, slots, &goal)
            }
            RunCmd::Show { run, cursor } => view::run_show(&mut open()?, &run, cursor),
            RunCmd::Close { run } => ledger::run_close(&mut open()?, &run),
        },
        Cmd::Claim {
            who,
            resources,
            run,
            ttl,
            path,
        } => {
            let request = ledger::ClaimRequest {
                worker: who.id()?,
                resources,
                run,
                ttl_secs: ttl.as_deref().map(parse_ttl).transpose()?,
                path,
            };
            ledger::claim(&mut open()?, &cfg, &request)
        }
        Cmd::Beat {
            who,
            fence,
            from_hook,
        } => {
            let request = ledger::BeatRequest {
                worker: who.id()?,
                fence,
                from_hook,
            };
            ledger::beat(&mut open()?, &cfg, &request)
        }
        Cmd::Release {
            who,
            fence,
            resource,
            reason,
        } => ledger::release(
            &mut open()?,
            &who.id()?,
            fence,
            resource.as_deref(),
            reason.as_deref(),
        ),
        Cmd::Status { run, cursor } => view::status(&mut open()?, &cfg, run.as_deref(), cursor),
        Cmd::Event {
            who,
            kind,
            fence,
            note,
            clone,
            branch,
            next_step,
        } => {
            let request = ledger::Record {
                worker: who.id()?,
                kind,
                fence,
                note,
                clone,
                branch,
                next_step,
            };
            ledger::record(&mut open()?, &request)
        }
        Cmd::Handback {
            who,
            row,
            fence,
            verdict,
            branch,
            pr,
            proof,
            remaining,
            lesson,
            defects,
        } => {
            let request = ledger::Handback {
                worker: who.id()?,
                row: row.unwrap_or_default(),
                fence,
                verdict,
                branch,
                pr,
                proof,
                remaining,
                lesson,
                defects,
            };
            ledger::handback(&mut open()?, &request)
        }
        Cmd::Ask {
            who,
            row,
            text,
            options,
            recommend,
            deadline,
            fallback,
            approve_before,
            grant,
        } => {
            let request = ledger::Question {
                deadline_secs: deadline.as_deref().map(parse_ttl).transpose()?,
                fallback,
                approve_before_ms: approve_before.as_deref().map(parse_instant).transpose()?,
                grant_id: grant,
                worker: who.id()?,
                row,
                text,
                options,
                recommendation: recommend,
            };
            ledger::ask(&mut open()?, &request)
        }
        Cmd::Answer { id, text, via } => {
            owner::at_owner_terminal()?;
            ledger::answer(&mut open()?, id, &text, &via)
        }
        Cmd::Retire { who, id, reason } => {
            owner::end_question(&mut open()?, id, Some(&who.id()?), &reason)
        }
        Cmd::Dismiss { id, reason } => {
            owner::at_owner_terminal()?;
            owner::end_question(&mut open()?, id, None, &reason)
        }
        Cmd::ApproveMerge { pulls, lasting } => {
            owner::at_owner_terminal()?;
            owner::approve(
                &mut open()?,
                &merge::Gh,
                &pulls,
                parse_ttl(&lasting)?,
                owner::typed_yes,
            )
        }
        Cmd::Receipt(a) => {
            record_receipt(&mut receipt::Ledger::Local(&mut open()?), &a.who.id()?, &a)
        }
        Cmd::Spec { command } => match command {
            SpecCmd::Draft { who, target } => {
                let (_, payload) = spec::payload(&target.row, target.path.as_deref())?;
                spec::record(&mut open()?, &who.id()?, spec::DRAFTED, &payload)?;
                Ok(json!({"ok": true, "event": spec::DRAFTED, "payload": payload}))
            }
            SpecCmd::Approve { who, target } => {
                let (_, payload) = spec::payload(&target.row, target.path.as_deref())?;
                spec::record(&mut open()?, &who.id()?, spec::APPROVED, &payload)?;
                Ok(json!({"ok": true, "event": spec::APPROVED, "payload": payload}))
            }
            SpecCmd::Status { target } => {
                spec::state(&mut open()?, &target.row, target.path.as_deref())
            }
        },
        Cmd::Closable { row, path } => receipt::closable(
            &mut receipt::Ledger::Local(&mut open()?),
            &row,
            path.as_deref(),
        ),
        Cmd::WaveReport { .. } => Err(HubError::Usage(
            "wave-report is handled before the ledger choice".to_string(),
        )),
        Cmd::ResetAttempts { row, reason } => {
            // The owner at a terminal resets under the grant rules; anyone else resets as an
            // agent, which records the act and is capped (GB-751).
            let owner = owner::at_owner_terminal().is_ok();
            ledger::reset_attempts(&mut open()?, &row, &reason, owner)
        }
        Cmd::Questions { all, cursor } => view::questions_view(&mut open()?, all, cursor),
        Cmd::Grant { command } => command.run(|op, args| {
            let args = args.as_object().cloned().unwrap_or_default();
            let args = args.into_iter().filter(|(_, v)| !v.is_null()).collect();
            grant::operate(&mut open()?, op, &args)
        }),
        Cmd::Backlog {
            id,
            query,
            queue,
            path,
            cursor,
        } => {
            let mut store = match remote::declared()? {
                Some(_) => None,
                None => open().ok(),
            };
            let root = view::resolve_root(store.as_mut(), path.as_deref())?;
            view::backlog(
                &root,
                id.as_deref(),
                query.as_deref(),
                queue.as_deref(),
                cursor,
            )
        }
        Cmd::Quota { command } => match command {
            QuotaCmd::Refresh => quota::refresh(&mut open()?, &cfg.quota),
            QuotaCmd::Put {
                account,
                window,
                used,
                resets_at,
                from,
            } => put_quota(&account, window, used, resets_at, from),
            QuotaCmd::Override {
                account,
                duration,
                reason,
            } => {
                owner::at_owner_terminal()?;
                let secs = match duration.trim() {
                    "0" => 0,
                    other => parse_ttl(other)?,
                };
                quota::set_override(&mut open()?, &account, secs, &reason, true)
            }
            QuotaCmd::Show { cursor } => view::quota_view(&mut open()?, &cfg, cursor),
        },
        Cmd::Audit { run, require_final } => {
            audit::audit(&mut open_existing()?, run.as_deref(), require_final)
        }
        Cmd::Export { run, out } => {
            let text = view::export(&mut open()?, run.as_deref())?;
            match out {
                Some(path) => {
                    use std::io::Write;
                    std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&path)
                        .and_then(|mut f| f.write_all(text.as_bytes()))
                        .map_err(|e| {
                            HubError::Usage(format!("cannot write {}: {e}", path.display()))
                        })?;
                    Ok(json!({"ok": true, "events": text.lines().count(),
                        "file": path.display().to_string()}))
                }
                None => Ok(Value::String(text)),
            }
        }
        Cmd::Serve { .. } | Cmd::Token { .. } | Cmd::Guide | Cmd::Doctor { .. } => Err(
            HubError::Usage("this command does not use the ledger".to_string()),
        ),
        // The rest was decided before a ledger was chosen.
        other => before_ledger(&other),
    }
}

/// The exit code of a completed answer: 0 for a pass, 1 for a negative answer, and 3 when the
/// answer itself is `UNKNOWN` — a verdict of "nothing to verify" must never read as success.
fn exit_code_of(value: &Value) -> i32 {
    match value["verdict"].as_str() {
        Some("UNKNOWN") => 3,
        _ if value["ok"] == json!(false) => 1,
        _ => 0,
    }
}

/// `key: value` lines, and one compact line per list item. A report that carries a `verdict`
/// leads with it: `PASS 12 items`, `FAIL 12 items` or `UNKNOWN (nothing to verify)`.
fn plain(value: &Value) -> String {
    let scalar = |v: &Value| match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    let Value::Object(map) = value else {
        return scalar(value);
    };
    let verdict = map.get("verdict").and_then(Value::as_str);
    let mut out = match verdict {
        Some(verdict) => format!("{}\n", headline(verdict, map.get("examined"))),
        None => String::new(),
    };
    for (key, v) in map.iter().filter(|(k, v)| {
        let in_headline = verdict.is_some() && (*k == "verdict" || *k == "examined");
        *k != "ok" && !v.is_null() && !in_headline
    }) {
        match v {
            Value::Array(items) => {
                for item in items {
                    let fields = item.as_object().map(|o| {
                        o.iter()
                            .filter(|(_, v)| !v.is_null())
                            .map(|(k, v)| format!("{k}={}", scalar(v)))
                            .collect::<Vec<_>>()
                            .join(" ")
                    });
                    out.push_str(&format!(
                        "{key}: {}\n",
                        fields.unwrap_or_else(|| scalar(item))
                    ));
                }
            }
            other => out.push_str(&format!("{key}: {}\n", scalar(other))),
        }
    }
    out.trim_end().to_string()
}

/// The one line a report leads with, so a reader never has to guess what the counts mean.
fn headline(verdict: &str, examined: Option<&Value>) -> String {
    match verdict {
        "UNKNOWN" => "UNKNOWN (nothing to verify)".to_string(),
        other => format!(
            "{other} {} items",
            examined.and_then(Value::as_u64).unwrap_or_default()
        ),
    }
}

/// Writes the answer. A reader that closes the pipe early (`| head`) ends the output quietly
/// instead of panicking; the command itself already happened.
fn emit(text: &str) {
    use std::io::{ErrorKind, Write};
    let mut out = std::io::stdout().lock();
    if let Err(e) = out.write_all(text.as_bytes()).and_then(|()| out.flush())
        && e.kind() != ErrorKind::BrokenPipe
    {
        eprintln!("stenio hub: cannot write the answer: {e}");
    }
}

/// `args` are the words after `stenio hub`.
pub fn run_cli(args: &[String]) -> i32 {
    let argv = std::iter::once("stenio hub".to_string()).chain(args.iter().cloned());
    let parsed = match HubArgs::try_parse_from(argv) {
        Ok(p) => p,
        Err(e) => {
            let code = crate::util::usage_exit(&e);
            // A hook wired with a wrong argument must not look like a refusal: exit 2 blocks
            // the harness call. The heartbeat always exits 0.
            return match args
                .iter()
                .find(|a| !a.starts_with('-'))
                .map(String::as_str)
            {
                Some("guard") if code != 0 => 1,
                Some("beat") if args.iter().any(|a| a == "--from-hook") => 0,
                _ => code,
            };
        }
    };
    // Hooks have their own exit contract and never fail the tool call by accident.
    match &parsed.command {
        Cmd::Beat {
            who,
            fence,
            from_hook: true,
        } => return hooks::beat_hook(who.worker.as_deref(), *fence),
        Cmd::Guard => return hooks::guard_hook(),
        Cmd::Doctor { .. } => {}
        _ => {}
    }
    // The doctor reads the declaration itself: the ledger is exactly what may be unreachable.
    if let Cmd::Doctor { file } = &parsed.command {
        if let Some(note) = doctor::environment_override() {
            eprintln!("note: {note}");
        }
        let report = doctor::inspect(file.as_deref());
        if parsed.json {
            emit(&format!("{}\n", report.document()));
        } else {
            emit(&report.text());
        }
        return report.exit;
    }
    if matches!(&parsed.command, Cmd::OwnerActs) {
        let report = owner_acts::report();
        if parsed.json {
            emit(&format!("{}\n", report.document()));
        } else {
            emit(&report.text());
        }
        return 0;
    }
    match execute(parsed.command) {
        Ok(Value::String(text)) => {
            emit(&text);
            0
        }
        Ok(value) => {
            let value = super::hygiene::label(value);
            // The warning of an unbound join must be seen even when stdout is captured.
            if let Some(warning) = value["warning"].as_str() {
                eprintln!("WARNING: {warning}");
            }
            if parsed.json {
                emit(&format!("{value}\n"));
            } else {
                emit(&format!("{}\n", plain(&value)));
            }
            // An audit that found a problem is a completed command with a negative answer; one
            // that had nothing to look at is not an answer at all (exit 3).
            exit_code_of(&value)
        }
        Err(e) => {
            if parsed.json {
                emit(&format!("{}\n", e.to_json()));
            } else {
                eprintln!("{e}");
            }
            e.exit_code()
        }
    }
}
