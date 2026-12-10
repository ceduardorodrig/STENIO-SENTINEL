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
    /// gate.session, release.without_lease, merge.approve, patch.apply, backlog.adopt,
    /// backlog.close_unverified or dispatch.resume
    #[arg(long)]
    act: Option<String>,
    /// JSON file describing a batch of acts to sign with one signature (`-`: stdin)
    #[arg(long)]
    batch: Option<PathBuf>,
    /// Why, shown to the owner as text written by an agent
    #[arg(long)]
    reason: Option<String>,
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
        long,
        help = "merge.approve: 40-char hex tree hash produced by patch.apply"
    )]
    tree: Option<String>,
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
    #[arg(long, help = "patch.apply: target git repository path")]
    repo: Option<String>,
    #[arg(long, help = "patch.apply: 40-char hex base commit")]
    base: Option<String>,
    #[arg(long, help = "patch.apply: 64-char hex patch SHA-256")]
    patch_sha256: Option<String>,
    #[arg(long, help = "patch.apply: path to the unified patch file")]
    patch_path: Option<PathBuf>,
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

fn normalize_batch_item(raw: Value) -> HubResult<Value> {
    let mut obj = raw
        .as_object()
        .cloned()
        .ok_or_else(|| usage("each batch item must be a JSON object".to_string()))?;
    if !obj.contains_key("for_secs")
        && let Some(dur) = obj.get("for").and_then(Value::as_str)
    {
        let secs = super::cli::parse_ttl(dur)?;
        obj.insert("for_secs".into(), json!(secs));
    }
    if !obj.contains_key("pulls")
        && let Some(pr) = obj.remove("pr")
    {
        let list = match pr {
            Value::String(s) => vec![Value::String(s)],
            Value::Array(arr) => arr,
            _ => {
                return Err(usage(
                    "'pr' must be a string or array of strings".to_string(),
                ));
            }
        };
        obj.insert("pulls".into(), Value::Array(list));
    }
    let act = obj.get("act").and_then(Value::as_str).unwrap_or_default();
    let needs_host = [
        super::grant::GATE,
        super::grant::GATE_SESSION,
        super::grant::ADOPT,
        super::grant::RESUME,
    ]
    .contains(&act);
    if needs_host && !obj.contains_key("host") {
        obj.insert("host".into(), json!(crate::gate::this_host()));
    }
    Ok(Value::Object(obj))
}

/// Parses a `--batch <file.json>` specification into `(reason, normalized_items)`.
pub fn parse_batch_json(text: &str, cli_reason: Option<String>) -> HubResult<(String, Vec<Value>)> {
    let parsed: Value =
        serde_json::from_str(text).map_err(|e| usage(format!("invalid batch JSON: {e}")))?;
    let (file_reason, raw_items) = match parsed {
        Value::Array(items) => (None, items),
        Value::Object(mut map) => {
            let r = map
                .get("reason")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let items = map
                .remove("items")
                .and_then(|v| v.as_array().cloned())
                .ok_or_else(|| {
                    usage("batch JSON object must contain an 'items' array".to_string())
                })?;
            (r, items)
        }
        _ => {
            return Err(usage(
                "batch JSON must be an array of acts or an object with 'items'".to_string(),
            ));
        }
    };
    let reason = cli_reason
        .or(file_reason)
        .ok_or_else(|| usage("give --reason or include 'reason' in the batch file".to_string()))?;
    let items = raw_items
        .into_iter()
        .map(normalize_batch_item)
        .collect::<HubResult<Vec<_>>>()?;
    Ok((reason, items))
}

impl GrantCmd {
    /// Runs the command; `send` performs one ledger operation.
    pub fn run(self, mut send: impl FnMut(&str, Value) -> HubResult<Value>) -> HubResult<Value> {
        match self {
            GrantCmd::Request(request) => {
                let RequestArgs {
                    act,
                    batch,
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
                    tree,
                    repo,
                    base,
                    patch_sha256,
                    patch_path,
                } = *request;
                let worker = config::worker_or_env(worker.as_deref())
                    .ok_or_else(|| usage("give --worker".to_string()))?;
                if let Some(batch_file) = batch {
                    if act.is_some() {
                        return Err(usage("use either --act or --batch, not both".to_string()));
                    }
                    let text = if batch_file.as_os_str() == "-" {
                        std::io::read_to_string(std::io::stdin())
                    } else {
                        std::fs::read_to_string(&batch_file)
                    }
                    .map_err(|e| usage(format!("cannot read {}: {e}", batch_file.display())))?;
                    let (batch_reason, items) = parse_batch_json(&text, reason)?;
                    return send(
                        "grant_request",
                        json!({"worker": worker, "reason": batch_reason, "items": items}),
                    );
                }
                let act = act.ok_or_else(|| usage("give --act or --batch".to_string()))?;
                let reason = reason.ok_or_else(|| usage("give --reason".to_string()))?;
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
                let patch_path_str = patch_path.map(|p| p.display().to_string());
                send(
                    "grant_request",
                    json!({"worker": worker, "act": act, "reason": reason, "account": account,
                        "for_secs": for_secs, "question": question, "answer": answer,
                        "row": row, "rule": rule, "match": matching, "host": host,
                        "session": session, "queue": queue, "path": path,
                        "release": release, "tag": tag, "commit": commit,
                        "pulls": (!pulls.is_empty()).then_some(pulls), "tree": tree,
                        "repo": repo, "base": base, "patch_sha256": patch_sha256,
                        "patch_path": patch_path_str}),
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
