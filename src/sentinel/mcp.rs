//! The read-only infrastructure tools of the MCP server. A call reads the snapshot directory and
//! the registry of the server; the caller chooses filters, never a path or a command.

use serde_json::{Value, json};
use std::path::Path;

use super::facts::{self, Filter, Question, World};
use super::registry;
use crate::mcp::{McpRequest, McpResponse};

const TOOLS: [(&str, Question, &str); 10] = [
    (
        "stenio_hosts",
        Question::Hosts,
        "Hosts known from discovery and the registry: OS, tags, online, and whether each was observed.",
    ),
    (
        "stenio_services",
        Question::Services,
        "Containers per host: name, state, health, image, stack. No environment, label or log.",
    ),
    (
        "stenio_units",
        Question::Units,
        "Failed systemd units and timers per host.",
    ),
    (
        "stenio_health",
        Question::Health,
        "Success receipts with their age, disk and memory use per host.",
    ),
    (
        "stenio_backups",
        Question::Backups,
        "Backup receipts: last success and whether it is within the declared age.",
    ),
    (
        "stenio_ports",
        Question::Ports,
        "Listening TCP ports per host with the bind class (loopback, tailnet, network, wildcard).",
    ),
    (
        "stenio_versions",
        Question::Versions,
        "Engine version per host and its parity with the answering engine.",
    ),
    (
        "stenio_map",
        Question::Map,
        "Git checkouts discovered per host: path, remote, branch, linked or temporary.",
    ),
    (
        "stenio_where",
        Question::Where,
        "Where a repository is checked out: matches `name` against paths and remotes.",
    ),
    (
        "stenio_drift",
        Question::Drift,
        "Duplicate checkouts, checkouts without a remote and engine version drift.",
    ),
];

const NOTE: &str = " Read-only, answered from cached snapshots; unobserved objects are listed as blind, never as healthy.";

fn question(name: &str) -> Option<Question> {
    TOOLS.iter().find(|t| t.0 == name).map(|t| t.1)
}

fn definitions() -> impl Iterator<Item = Value> {
    TOOLS.iter().map(|(name, question, description)| {
        let mut properties = json!({
            "host": { "type": "string", "description": "Only this host" },
            "limit": { "type": "integer", "minimum": 1, "maximum": 500, "description": "Items per page (default 60)" },
            "offset": { "type": "integer", "minimum": 0, "description": "next_offset of the previous page" }
        });
        if matches!(question, Question::Map | Question::Where) {
            properties["name"] =
                json!({ "type": "string", "description": "Part of a path or remote" });
        }
        let required: &[&str] = if *question == Question::Where {
            &["name"]
        } else {
            &[]
        };
        json!({
            "name": name,
            "description": format!("{description}{NOTE}"),
            "inputSchema": { "type": "object", "properties": properties, "required": required },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "openWorldHint": false }
        })
    })
}

/// Adds the tools to a `tools/list` result.
pub fn extend(result: &mut Value) {
    if let Some(tools) = result["tools"].as_array_mut() {
        tools.extend(definitions());
    }
}

fn respond(req: &McpRequest, data: Value, failed: bool) -> McpResponse {
    McpResponse {
        jsonrpc: "2.0".to_string(),
        id: req.id.clone().unwrap_or(Value::Null),
        result: Some(json!({
            "content": [{"type": "text", "text": data.to_string()}],
            "structuredContent": data,
            "isError": failed
        })),
        error: None,
    }
}

/// `reason` is the engine's own text, or already scrubbed.
fn refusal(req: &McpRequest, reason: &str) -> McpResponse {
    let data = json!({"verdict": "REFUSED", "complete": false, "reason": reason});
    respond(req, data, true)
}

fn asked(req: &McpRequest) -> Option<Question> {
    if req.method != "tools/call" || req.id.is_none() {
        return None;
    }
    question(req.params.get("name").and_then(Value::as_str)?)
}

/// For an HTTP server that authenticates nobody and is reachable from the network: the facts are
/// not served. The transport rules themselves are the server's.
pub fn refuse_unauthenticated(req: &McpRequest) -> Option<McpResponse> {
    asked(req)?;
    Some(refusal(
        req,
        "infrastructure facts are served over the network only by a server that requires a bearer credential",
    ))
}

/// Handles a call of an infrastructure tool; `None` lets the engine's own dispatcher answer.
pub fn intercept(req: &McpRequest, root: &Path) -> Option<McpResponse> {
    let question = asked(req)?;
    let argument = |key: &str| req.params.get("arguments").and_then(|a| a.get(key));
    let text = |key: &str| {
        argument(key)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let number = |key: &str| argument(key).and_then(Value::as_u64).map(|n| n as usize);
    let filter = Filter {
        host: text("host"),
        name: text("name"),
        limit: number("limit"),
        offset: number("offset").unwrap_or(0),
    };
    if question == Question::Where && filter.name.is_none() {
        return Some(refusal(req, "missing required argument 'name'"));
    }
    let registry = match registry::load(None, root) {
        Ok(registry) => registry,
        Err(reason) => return Some(refusal(req, &super::scrub::text(&reason))),
    };
    let world = World::read(None, registry.as_ref());
    let data = facts::answer(question, &world, &filter);
    // Every outcome that is not a full, clean observation is flagged.
    let failed = data["verdict"] != "OK";
    Some(respond(req, data, failed))
}
