//! `stenio hub route`: which harness and model to use for a piece of work, given its size and
//! risk, a declared candidate list, an optional live catalogue and the measured quota windows.
//! The cheapest adequate candidate wins, spared accounts last. Unknown quota is reported as
//! unknown, never as room. A recommendation only: it claims, starts and permits nothing.

use clap::Args;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use super::config::{self, Config};
use super::store::Store;
use super::{HubError, HubResult, quota, remote};

pub const CONFIG_ENV: &str = "STENIO_ROUTING_CONFIG";
const DEFAULTS: &str = include_str!("routing.toml");
const SIZES: [&str; 3] = ["s", "m", "l"];
const RISKS: [&str; 3] = ["low", "medium", "high"];

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Routing {
    #[serde(default)]
    pub spare_accounts: Vec<String>,
    pub catalogue: Option<Catalogue>,
    #[serde(default)]
    pub candidate: Vec<Candidate>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Catalogue {
    pub account: String,
    pub file: PathBuf,
    pub marker: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Candidate {
    pub harness: String,
    pub account: String,
    pub model: String,
    pub level: u8,
    pub cost: f64,
}

/// What a caller (a person, the guide or a dispatcher) asks.
#[derive(Debug, Clone, Default, Args)]
pub struct Request {
    #[arg(long, help = "Size of the work: s, m or l")]
    pub size: String,
    #[arg(long, help = "Risk of the work: low, medium or high")]
    pub risk: String,
    #[arg(long, help = "Backlog row, echoed in the answer")]
    pub row: Option<String>,
    #[arg(
        long,
        help = "Only these harnesses (repeatable): what the caller can start"
    )]
    pub harness: Vec<String>,
    #[arg(long, help = "Read the declared quota sources first")]
    pub refresh: bool,
    #[arg(
        long,
        help = "Vault root of the catalogue (default: the current directory's)"
    )]
    pub path: Option<PathBuf>,
}

impl Routing {
    pub fn parse(text: &str) -> HubResult<Self> {
        let parsed: Routing = toml::from_str(text)
            .map_err(|e| HubError::Usage(format!("invalid routing declaration: {e}")))?;
        if parsed
            .candidate
            .iter()
            .any(|c| !(1..=3).contains(&c.level) || !c.cost.is_finite() || c.cost < 0.0)
        {
            return Err(HubError::Usage(
                "invalid routing declaration: level is 1 to 3 and cost is 0 or more".to_string(),
            ));
        }
        Ok(parsed)
    }

    pub fn load() -> HubResult<Self> {
        let named = std::env::var_os(CONFIG_ENV)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let file = named.or_else(|| {
            std::env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
                .map(|d| d.join("stenio/routing.toml"))
                .filter(|p| p.is_file())
        });
        match file {
            Some(f) => {
                let text = std::fs::read_to_string(&f)
                    .map_err(|e| HubError::Usage(format!("cannot read {}: {e}", f.display())))?;
                Self::parse(&text)
            }
            None => Self::parse(DEFAULTS),
        }
    }
}

/// The model ids between the generated markers: the first backticked cell of each table line.
/// `None` when the markers are absent or list nothing, which proves nothing about any model.
pub fn catalogue_models(text: &str, marker: &str) -> Option<BTreeSet<String>> {
    let (_, after) = text.split_once(&format!("<!-- BEGIN GENERATED:{marker} -->"))?;
    let (block, _) = after.split_once(&format!("<!-- END GENERATED:{marker} -->"))?;
    let models: BTreeSet<String> = block
        .lines()
        .filter(|l| l.trim_start().starts_with('|'))
        .filter_map(|l| {
            l.split('|')
                .filter_map(|cell| cell.trim().strip_prefix('`')?.strip_suffix('`'))
                .next()
                .map(str::to_string)
        })
        .collect();
    (!models.is_empty()).then_some(models)
}

fn level(name: &str, value: &str, among: [&str; 3]) -> HubResult<u8> {
    among
        .iter()
        .position(|a| *a == value)
        .map(|p| p as u8 + 1)
        .ok_or_else(|| HubError::Usage(format!("--{name} is one of {}", among.join(", "))))
}

/// The windows of one account, as `stenio hub quota show` reports them, in one verdict.
fn account_quota(windows: &[Value], account: &str) -> Value {
    let own: Vec<&Value> = windows
        .iter()
        .filter(|w| w["account"] == json!(account))
        .collect();
    let used = own
        .iter()
        .filter_map(|w| w["used_pct"].as_f64())
        .fold(None, |top: Option<f64>, u| {
            Some(top.map_or(u, |t| t.max(u)))
        });
    let any = |key: &str, value: &str| own.iter().any(|w| w[key] == json!(value));
    // A high reading counts even when stale: usage does not fall before its window resets.
    let state = if any("level", "exhausted") {
        "exhausted"
    } else if any("level", "advisory: checkpoint") {
        "advisory"
    } else if any("confidence", "stale") {
        "stale"
    } else if any("confidence", "measured") {
        "measured"
    } else {
        "unknown"
    };
    json!({"state": state, "used_pct": used})
}

/// The pure decision: no file, ledger or clock.
pub fn recommend(
    routing: &Routing,
    request: &Request,
    windows: &[Value],
    catalogue: Option<&BTreeSet<String>>,
) -> HubResult<Value> {
    let needed = level("size", &request.size, SIZES)?.max(level("risk", &request.risk, RISKS)?);
    let mut ranked: Vec<(bool, bool, f64, bool, Value)> = Vec::new();
    let mut excluded = Vec::new();
    for c in &routing.candidate {
        if !request.harness.is_empty() && !request.harness.contains(&c.harness) {
            continue;
        }
        let quota = account_quota(windows, &c.account);
        let listed = routing
            .catalogue
            .as_ref()
            .filter(|d| d.account == c.account)
            .and(catalogue)
            .map(|models| models.contains(&c.model));
        let why = if c.level < needed {
            Some(format!("level {} below the needed {needed}", c.level))
        } else if listed == Some(false) {
            Some("not in the live catalogue".to_string())
        } else if quota["state"] == json!("exhausted") {
            Some(format!("account {} is exhausted", c.account))
        } else {
            None
        };
        let mut shown = json!({"harness": c.harness, "account": c.account, "model": c.model,
            "cost": c.cost, "quota": quota});
        if let Some(why) = why {
            shown["why"] = json!(why);
            excluded.push(shown);
            continue;
        }
        let state = shown["quota"]["state"]
            .as_str()
            .unwrap_or("unknown")
            .to_string();
        let spare = routing.spare_accounts.contains(&c.account);
        shown["spared_account"] = json!(spare);
        ranked.push((
            spare,
            state == "advisory",
            c.cost,
            state != "measured",
            shown,
        ));
    }
    ranked.sort_by(|a, b| {
        (a.0, a.1)
            .cmp(&(b.0, b.1))
            .then(a.2.total_cmp(&b.2))
            .then(a.3.cmp(&b.3))
    });
    let ranked: Vec<Value> = ranked.into_iter().map(|r| r.4).collect();
    let undeclared: Vec<&String> = catalogue
        .into_iter()
        .flatten()
        .filter(|m| !routing.candidate.iter().any(|c| &&c.model == m))
        .collect();
    let pick = ranked.first().cloned().unwrap_or(Value::Null);
    let mut out = json!({"ok": !pick.is_null(), "recommendation_only": true,
        "row": request.row, "size": request.size, "risk": request.risk,
        "required_level": needed, "pick": pick, "ranked": ranked, "excluded": excluded,
        "undeclared_models": undeclared.len()});
    if out["pick"].is_null() {
        out["next"] = json!(
            "no adequate candidate: wait for a quota reset, widen --harness, or ask the owner"
        );
    } else if out["pick"]["quota"]["state"] != json!("measured") {
        out["warning"] = json!(format!(
            "the quota of the pick is {}: it is not proof of room",
            out["pick"]["quota"]["state"].as_str().unwrap_or("unknown")
        ));
    }
    Ok(out)
}

/// Every quota window, from the ledger in force. Unreadable means unknown, with the reason.
fn windows(refresh: bool) -> HubResult<Vec<Value>> {
    let cfg = Config::load()?;
    if let Some(server) = remote::declared()? {
        let mut all = Vec::new();
        let mut cursor = Some(0);
        while let Some(at) = cursor {
            let mut args = Map::new();
            args.insert("cursor".to_string(), json!(at));
            args.insert("refresh".to_string(), json!(refresh && at == 0));
            let page = remote::operate(&server, "stenio_quota", args)?;
            all.extend(page["items"].as_array().cloned().unwrap_or_default());
            cursor = page["next_cursor"].as_u64().filter(|n| *n > at);
        }
        return Ok(all);
    }
    let path = config::db_path()?;
    if !path.exists() {
        return Err(HubError::Store("no ledger on this host".to_string()));
    }
    let mut store = Store::open(&path)?;
    if refresh {
        quota::refresh(&mut store, &cfg.quota)?;
    }
    store.read(|conn| quota::show(conn, &cfg.quota))
}

fn read_catalogue(declared: &Catalogue, root: Option<&Path>) -> Result<BTreeSet<String>, String> {
    let file = if declared.file.is_absolute() {
        declared.file.clone()
    } else {
        super::memory::locate(root)
            .ok()
            .and_then(|m| {
                m.ancestors()
                    .map(|a| a.join(&declared.file))
                    .find(|f| f.is_file())
            })
            .ok_or("the vault that holds it was not found: pass --path")?
    };
    let text = std::fs::read_to_string(&file).map_err(|e| e.to_string())?;
    catalogue_models(&text, &declared.marker)
        .ok_or_else(|| "the generated block lists no model".to_string())
}

pub fn run(request: &Request) -> HubResult<Value> {
    let routing = Routing::load()?;
    let (samples, quota_problem) = match windows(request.refresh) {
        Ok(found) => (found, None),
        Err(e) => (Vec::new(), Some(e.to_string())),
    };
    let catalogue = routing
        .catalogue
        .as_ref()
        .map(|d| read_catalogue(d, request.path.as_deref()));
    let models = catalogue.as_ref().and_then(|c| c.as_ref().ok());
    let mut out = recommend(&routing, request, &samples, models)?;
    out["catalogue"] = match &catalogue {
        None => json!("none declared"),
        Some(Ok(found)) => json!(format!("verified: {} live models", found.len())),
        Some(Err(why)) => json!(format!("unverified: {why}")),
    };
    if let Some(why) = quota_problem {
        out["quota_problem"] = json!(why);
    }
    Ok(out)
}

pub fn tool_definition() -> Value {
    json!({"name": "hub_route",
        "description": "Recommend a harness and model for work of a size and risk: cheapest adequate, spared accounts last, unknown quota reported as unknown. Recommendation only.",
        "inputSchema": {"type": "object", "required": ["size", "risk"], "properties": {
            "size": {"type": "string", "enum": SIZES}, "risk": {"type": "string", "enum": RISKS},
            "row": {"type": "string"},
            "harness": {"type": "array", "items": {"type": "string"},
                "description": "Only these harnesses"},
            "refresh": {"type": "boolean"}, "path": {"type": "string", "description": "Vault root"}}},
        "annotations": {"readOnlyHint": true, "destructiveHint": false}})
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolArgs {
    size: String,
    risk: String,
    row: Option<String>,
    #[serde(default)]
    harness: Vec<String>,
    #[serde(default)]
    refresh: bool,
    path: Option<PathBuf>,
}

pub fn tool_call(args: &Map<String, Value>) -> HubResult<Value> {
    let a: ToolArgs = serde_json::from_value(Value::Object(args.clone()))
        .map_err(|e| HubError::Usage(format!("invalid arguments: {e}")))?;
    run(&Request {
        size: a.size,
        risk: a.risk,
        row: a.row,
        harness: a.harness,
        refresh: a.refresh,
        path: a.path,
    })
}

fn sample(account: &str, used: Option<f64>, confidence: &str, level: &str) -> Value {
    json!({"account": account, "used_pct": used, "confidence": confidence, "level": level})
}

pub fn self_test_cases() -> Vec<(String, bool)> {
    let Ok(routing) = Routing::parse(DEFAULTS) else {
        return vec![("hub route: the declaration parses".to_string(), false)];
    };
    let ask = |size: &str, risk: &str, windows: &[Value]| {
        let request = Request {
            size: size.to_string(),
            risk: risk.to_string(),
            ..Request::default()
        };
        recommend(&routing, &request, windows, None).unwrap_or(Value::Null)
    };
    let room = |a: &str| sample(a, Some(10.0), "measured", "ok");
    let both = [room("opencode-go"), room("anthropic")];
    let full = [
        sample("opencode-go", Some(100.0), "measured", "exhausted"),
        room("anthropic"),
    ];
    let small = ask("s", "low", &both);
    let hard = ask("s", "high", &both);
    let fallback = ask("l", "low", &full);
    vec![
        (
            "hub route: small low-risk work gets the cheapest adequate model".to_string(),
            small["pick"]["model"] == json!("mimo-v2.6-flash"),
        ),
        (
            "hub route: risk raises the level and the spared account is not picked".to_string(),
            hard["pick"]["model"] == json!("glm-5.3"),
        ),
        (
            "hub route: an exhausted account leaves the work to the spared one".to_string(),
            fallback["pick"]["account"] == json!("anthropic"),
        ),
        (
            "hub route: unread quota is unknown, never room".to_string(),
            ask("s", "low", &[])["pick"]["quota"]["state"] == json!("unknown"),
        ),
    ]
}

#[cfg(test)]
#[path = "route_test.rs"]
mod tests;
