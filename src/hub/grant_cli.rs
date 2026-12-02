//! `stenio hub grant`: the commands for signed owner grants. The same operations run on the local
//! ledger and on the declared server.

use clap::{Args, Subcommand};
use serde_json::{Value, json};
use std::path::PathBuf;

use super::{HubError, HubResult, config};

/// The steps the owner follows once, and what an agent does afterwards.
const GUIDE: &str = include_str!("owner-grants.md");

#[derive(Args, Debug)]
pub struct RequestArgs {
    /// quota.override, question.answer, question.dismiss, row.reset_attempts, gate.override,
    /// gate.session, release.without_lease, merge.approve, backlog.adopt,
    /// backlog.close_unverified or dispatch.resume
    #[arg(long)]
    act: String,
    /// Why, shown to the owner as text written by an agent
    #[arg(long)]
    reason: String,
    #[arg(long, help = "Worker id from `hub join` (or $STENIO_HUB_WORKER)")]
    worker: Option<String>,
    #[arg(long, help = "quota.override: the account")]
    account: Option<String>,
    #[arg(
        long = "pr",
        help = "merge.approve: owner/name#number@<full head>, repeatable"
    )]
    pulls: Vec<String>,
    #[arg(
        long = "for",
        help = "quota.override (24h at most), gate.override (1h), merge.approve (168h): such as 30m"
    )]
    duration: Option<String>,
    #[arg(long, help = "question.answer: the question id")]
    question: Option<i64>,
    #[arg(long, help = "question.answer: the exact answer")]
    answer: Option<String>,
    #[arg(long, help = "row.reset_attempts: the row")]
    row: Option<String>,
    #[arg(long, help = "gate.override: the rule")]
    rule: Option<String>,
    #[arg(
        long = "match",
        help = "gate.override: cover only actions that contain this"
    )]
    matching: Option<String>,
    #[arg(long, help = "gate.override: the host (default: this one)")]
    host: Option<String>,
    #[arg(long, help = "gate.session: the harness session id")]
    session: Option<String>,
    #[arg(long, help = "backlog.adopt: the queue prefix (default: every queue)")]
    queue: Option<String>,
    #[arg(long, help = "backlog.adopt: the vault or repository root")]
    path: Option<String>,
    #[arg(long, help = "release.without_lease: the release name")]
    release: Option<String>,
    #[arg(long, help = "release.without_lease: the tag")]
    tag: Option<String>,
    #[arg(long, help = "release.without_lease: the full commit of the tag")]
    commit: Option<String>,
}

#[derive(Subcommand, Debug)]
pub enum GrantCmd {
    /// Ask the owner to sign one owner act
    Request(Box<RequestArgs>),
    /// What is waiting, approved or used
    Status { id: Option<String> },
    /// The exact bytes the owner signs
    Show {
        id: String,
        /// Write the bytes to this new file (`-`: only the bytes, on the output), for
        /// `ssh-keygen -Y sign -n grant@stenio`
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Hand in a signature made over the bytes of a grant
    Submit {
        id: String,
        /// The `.sig` file written by ssh-keygen (`-`: read it from the input)
        #[arg(long)]
        signature: PathBuf,
    },
    /// Withdraw a request (reducing authority needs no signature)
    Reject { id: String },
    /// Use an approved gate.override grant on this host
    Install { id: String },
    /// Enrolled signers and whether grants are required
    Signers,
    /// The owner's enrollment steps in plain words
    Guide,
}

fn usage(what: String) -> HubError {
    HubError::Usage(what)
}

impl GrantCmd {
    /// Runs the command; `send` performs one ledger operation.
    pub fn run(self, send: impl Fn(&str, Value) -> HubResult<Value>) -> HubResult<Value> {
        match self {
            GrantCmd::Request(request) => {
                let RequestArgs {
                    act,
                    reason,
                    worker,
                    account,
                    duration,
                    question,
                    answer,
                    row,
                    rule,
                    matching,
                    host,
                    session,
                    queue,
                    path,
                    release,
                    tag,
                    commit,
                    pulls,
                } = *request;
                let worker = config::worker_or_env(worker.as_deref())
                    .ok_or_else(|| usage("give --worker".to_string()))?;
                let for_secs = duration.as_deref().map(super::cli::parse_ttl).transpose()?;
                let host = host.or_else(|| {
                    [
                        super::grant::GATE,
                        super::grant::GATE_SESSION,
                        super::grant::ADOPT,
                        super::grant::RESUME,
                    ]
                    .contains(&act.as_str())
                    .then(crate::gate::this_host)
                });
                send(
                    "grant_request",
                    json!({"worker": worker, "act": act, "reason": reason, "account": account,
                        "for_secs": for_secs, "question": question, "answer": answer,
                        "row": row, "rule": rule, "match": matching, "host": host,
                        "session": session, "queue": queue, "path": path,
                        "release": release, "tag": tag, "commit": commit,
                        "pulls": (!pulls.is_empty()).then_some(pulls)}),
                )
            }
            GrantCmd::Status { id } => send("grant_status", json!({"id": id})),
            GrantCmd::Show { id, out } => {
                let mut reply = send("grant_show", json!({"id": id}))?;
                if let Some(path) = out {
                    if path.as_os_str() == "-" {
                        let doc = reply["doc"].as_str().unwrap_or_default().to_string();
                        return Ok(Value::String(doc));
                    }
                    use std::io::Write;
                    let doc = reply["doc"].as_str().unwrap_or_default().to_string();
                    std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&path)
                        .and_then(|mut f| f.write_all(doc.as_bytes()))
                        .map_err(|e| usage(format!("cannot write {}: {e}", path.display())))?;
                    reply["written"] = json!(path.display().to_string());
                }
                Ok(reply)
            }
            GrantCmd::Submit { id, signature } => {
                let read = if signature.as_os_str() == "-" {
                    std::io::read_to_string(std::io::stdin())
                } else {
                    std::fs::read_to_string(&signature)
                };
                let text =
                    read.map_err(|e| usage(format!("cannot read {}: {e}", signature.display())))?;
                send(
                    "grant_submit",
                    json!({"id": id, "proof": {"kind": "ssh", "signature": text}}),
                )
            }
            GrantCmd::Reject { id } => send("grant_reject", json!({"id": id})),
            GrantCmd::Install { id } => {
                let bundle = send("grant_bundle", json!({"id": id}))?;
                // Verified here before the grant is used up, so a host that cannot check it
                // does not burn it.
                let installed = crate::gate::prepare_signed(&bundle)?;
                send("grant_consume", json!({"id": id}))?;
                installed.write()
            }
            GrantCmd::Signers => send("grant_signers", json!({})),
            GrantCmd::Guide => Ok(Value::String(GUIDE.to_string())),
        }
    }
}
