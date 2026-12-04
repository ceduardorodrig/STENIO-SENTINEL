//! `stenio digest`: what was done, by whom, what was merged, blocked or went wrong, and what
//! needs the owner, from the ledger, the gate record and the dispatcher record. It reads only;
//! `--send` publishes the text to the declared ntfy topic. Every sentence comes from a
//! translation catalogue under `locales/`.

use clap::Parser;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::store::Store;
use super::{HubError, HubResult, audit, cli, config, now_ms, remote, view};

const EN: &str = include_str!("locales/digest.en.toml");
const PT_BR: &str = include_str!("locales/digest.pt-BR.toml");
pub const LANGUAGES: [(&str, &str); 2] = [("en", EN), ("pt-BR", PT_BR)];
/// ntfy turns a longer body into an attachment.
const MESSAGE_BYTES: usize = 3900;
/// Lines one section shows before it says how many more there are.
const SECTION_LINES: usize = 6;
const TEXT_CHARS: usize = 110;
/// Priorities of the notification policy: a digest is silent; `low` when something waits.
const QUIET: u8 = 1;
const ATTENTION: u8 = 2;

pub struct Catalogue(BTreeMap<String, String>);

impl Catalogue {
    pub fn load(language: &str) -> HubResult<Self> {
        let (_, text) = LANGUAGES
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(language))
            .ok_or_else(|| HubError::Usage(format!("no translation for language '{language}'")))?;
        toml::from_str(text)
            .map(Catalogue)
            .map_err(|e| HubError::Usage(format!("invalid translation catalogue: {e}")))
    }

    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }

    /// The sentence of `key` with every `{name}` replaced in one pass, so a value that holds
    /// braces is never expanded again. An unknown key shows itself.
    pub fn say(&self, key: &str, values: &[(&str, &str)]) -> String {
        let Some(template) = self.0.get(key) else {
            return key.to_string();
        };
        let mut out = String::new();
        let mut rest = template.as_str();
        while let Some(open) = rest.find('{') {
            out.push_str(&rest[..open]);
            let tail = &rest[open + 1..];
            let found = tail.find('}').and_then(|close| {
                values
                    .iter()
                    .find(|(name, _)| *name == &tail[..close])
                    .map(|(_, value)| (close, *value))
            });
            match found {
                Some((close, value)) => {
                    out.push_str(value);
                    rest = &tail[close + 1..];
                }
                None => {
                    out.push('{');
                    rest = tail;
                }
            }
        }
        out.push_str(rest);
        out
    }
}

/// Text an agent wrote, made safe for one line of a phone message.
fn clean(text: &str) -> String {
    let flat: String = text
        .chars()
        .map(|c| if c.is_whitespace() { ' ' } else { c })
        .filter(|c| {
            !c.is_control()
                && !matches!(*c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
                    | '\u{2060}'..='\u{2069}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}')
        })
        .collect();
    let safe = crate::gate::redact(flat.trim());
    match safe.char_indices().nth(TEXT_CHARS) {
        Some((at, _)) => format!("{}...", &safe[..at]),
        None => safe,
    }
}

fn text(v: &Value) -> &str {
    v.as_str().unwrap_or_default()
}

/// Everything the digest is made from.
#[derive(Debug, Default)]
pub struct Sources {
    /// Ledger events, oldest first, as `hub export` prints them.
    pub events: Vec<Value>,
    /// Problems of the ledger chain.
    pub ledger_problem: Option<String>,
    /// Gate entries of the period that were not simply allowed.
    pub gate: Vec<Value>,
    pub gate_broken: usize,
    pub gate_problem: Option<String>,
    /// Entries of the dispatcher record in the period.
    pub dispatch: Vec<Value>,
}

#[derive(Debug, Default)]
struct Section {
    title: &'static str,
    count: usize,
    lines: Vec<String>,
}

fn who(cat: &Catalogue, joins: &BTreeMap<&str, &Value>, worker: &str) -> String {
    let unknown = cat.say("unknown", &[]);
    let said = |key: &str| {
        joins
            .get(worker)
            .and_then(|p| p[key].as_str())
            .map_or_else(|| unknown.clone(), clean)
    };
    format!("{} / {} / {}", said("harness"), said("model"), said("host"))
}

fn count_by<'a>(items: impl Iterator<Item = &'a str>) -> Vec<(String, usize)> {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for item in items {
        *counts.entry(item).or_default() += 1;
    }
    let mut out: Vec<(String, usize)> = counts
        .into_iter()
        .map(|(k, n)| (k.to_string(), n))
        .collect();
    out.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    out
}

pub struct Digest {
    pub message: String,
    pub priority: u8,
    pub counts: Value,
}

/// Composes the message. `since_ms` bounds what happened; waiting questions are listed whatever
/// their age.
pub fn compose(
    cat: &Catalogue,
    sources: &Sources,
    since_ms: i64,
    period: &str,
    test: bool,
) -> Digest {
    let events = &sources.events;
    let recent = |e: &&Value| e["at_ms"].as_i64().unwrap_or(0) >= since_ms;
    let kind = |e: &Value, k: &str| e["type"] == k;
    let joins: BTreeMap<&str, &Value> = events
        .iter()
        .filter(|e| kind(e, "join"))
        .map(|e| (text(&e["worker"]), &e["payload"]))
        .collect();
    let row_of = |e: &Value| text(&e["resource"]).trim_start_matches("row:").to_string();

    // What waits for the owner.
    let answered: Vec<i64> = events
        .iter()
        .filter(|e| kind(e, "answer"))
        .filter_map(|e| e["payload"]["id"].as_i64())
        .collect();
    let mut needs = Section {
        title: "needs",
        ..Section::default()
    };
    let mut asked_rows = Vec::new();
    for e in events.iter().rev().filter(|e| kind(e, "question")) {
        let p = &e["payload"];
        let id = p["id"].as_i64().unwrap_or(0);
        if answered.contains(&id) {
            continue;
        }
        let row = row_of(e);
        asked_rows.push(row.clone());
        let row = if row.is_empty() { "-".into() } else { row };
        let mut line = cat.say(
            "question",
            &[
                ("id", &id.to_string()),
                ("row", &row),
                ("text", &clean(text(&p["text"]))),
            ],
        );
        if let Some(advice) = p["recommendation"].as_str() {
            line.push_str(&cat.say("recommended", &[("answer", &clean(advice))]));
        }
        needs.lines.push(line);
    }
    // The newest hand-back of each row in the period says how it ended.
    let mut last: BTreeMap<String, &Value> = BTreeMap::new();
    for e in events.iter().filter(|e| kind(e, "handback")).filter(recent) {
        if text(&e["resource"]).starts_with("row:") {
            last.insert(row_of(e), e);
        }
    }
    for (row, e) in &last {
        let verdict = text(&e["payload"]["verdict"]);
        if matches!(verdict, "needs-owner" | "failed") && !asked_rows.contains(row) {
            let why = clean(text(&e["payload"]["remaining"]));
            needs.lines.push(cat.say(
                "stuck",
                &[
                    ("row", row),
                    ("verdict", &cat.say(&format!("verdict_{verdict}"), &[])),
                    ("why", &why),
                ],
            ));
        }
    }

    // What was done, and by whom.
    let mut by_worker: BTreeMap<&str, BTreeMap<&str, Vec<String>>> = BTreeMap::new();
    let mut handed = 0;
    for (row, e) in &last {
        handed += 1;
        by_worker
            .entry(text(&e["worker"]))
            .or_default()
            .entry(text(&e["payload"]["verdict"]))
            .or_default()
            .push(row.clone());
    }
    // A row comes back with what it taught, or with `none`: their ratio is the learn loop's
    // sensor, and a hand-back recorded before lessons existed is neither (GB-558).
    let mut lessons = 0;
    let mut lessons_none = 0;
    for e in last.values() {
        match text(&e["payload"]["lesson"]).trim() {
            "" => {}
            "none" => lessons_none += 1,
            _ => lessons += 1,
        }
    }
    let mut done = Section {
        title: "done",
        count: handed,
        ..Section::default()
    };
    for (worker, verdicts) in &by_worker {
        let parts: Vec<String> = verdicts
            .iter()
            .map(|(verdict, rows)| {
                format!(
                    "{} {}",
                    cat.say(&format!("verdict_{}", clean(verdict)), &[]),
                    rows.join(", ")
                )
            })
            .collect();
        done.lines.push(cat.say(
            "work",
            &[
                ("who", &who(cat, &joins, worker)),
                ("rows", &parts.join("; ")),
            ],
        ));
    }

    // Merges, and merge attempts that never reported a result.
    let mut merges = Section {
        title: "merges",
        ..Section::default()
    };
    let merged: Vec<&Value> = events.iter().filter(|e| kind(e, "merge")).collect();
    let name = |e: &Value| {
        format!(
            "{}#{}",
            clean(text(&e["payload"]["repo"])),
            e["payload"]["pr"]
        )
    };
    for e in merged.iter().copied().filter(recent) {
        merges.lines.push(cat.say(
            "merged",
            &[
                ("pr", &name(e)),
                ("title", &clean(text(&e["payload"]["title"]))),
                ("who", &who(cat, &joins, text(&e["worker"]))),
            ],
        ));
    }

    // What was refused.
    let mut blocks = Section {
        title: "blocks",
        ..Section::default()
    };
    let denied: Vec<&Value> = sources
        .gate
        .iter()
        .filter(|e| e["verdict"] == "deny")
        .collect();
    let rules = denied.iter().flat_map(|e| {
        e["rules"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
    });
    for (rule, n) in count_by(rules) {
        let harnesses = count_by(
            denied
                .iter()
                .filter(|e| {
                    e["rules"]
                        .as_array()
                        .is_some_and(|l| l.iter().any(|r| r == rule.as_str()))
                })
                .map(|e| e["harness"].as_str().unwrap_or("?")),
        )
        .iter()
        .map(|(h, n)| format!("{} {n}", clean(h)))
        .collect::<Vec<_>>()
        .join(", ");
        blocks.lines.push(cat.say(
            "gate_rule",
            &[
                ("rule", &clean(&rule)),
                ("n", &n.to_string()),
                ("who", &harnesses),
            ],
        ));
    }
    let refused: Vec<&Value> = events
        .iter()
        .filter(|e| kind(e, "refused"))
        .filter(recent)
        .collect();
    for (code, n) in count_by(refused.iter().map(|e| text(&e["payload"]["code"]))) {
        blocks.lines.push(cat.say(
            "ledger_refusal",
            &[("code", &clean(&code)), ("n", &n.to_string())],
        ));
    }
    blocks.count = denied.len() + refused.len();

    // What went wrong.
    let mut incidents = Section {
        title: "incidents",
        ..Section::default()
    };
    if let Some(why) = &sources.ledger_problem {
        incidents
            .lines
            .push(cat.say("ledger_broken", &[("why", &clean(why))]));
    }
    if let Some(why) = &sources.gate_problem {
        incidents
            .lines
            .push(cat.say("gate_unread", &[("why", &clean(why))]));
    }
    if sources.gate_broken > 0 {
        incidents
            .lines
            .push(cat.say("gate_broken", &[("n", &sources.gate_broken.to_string())]));
    }
    for e in events
        .iter()
        .filter(|e| kind(e, "merge_attempt"))
        .filter(recent)
    {
        let finished = merged.iter().any(|m| {
            m["payload"]["repo"] == e["payload"]["repo"] && m["payload"]["pr"] == e["payload"]["pr"]
        });
        if !finished {
            incidents
                .lines
                .push(cat.say("merge_unfinished", &[("pr", &name(e))]));
        }
    }
    // A row somebody handed back later was picked up again: only the abandoned ones count.
    let mut abandoned: BTreeMap<String, &str> = BTreeMap::new();
    for e in events.iter().filter(recent) {
        if kind(e, "lease_expired") && text(&e["resource"]).starts_with("row:") {
            abandoned.insert(row_of(e), text(&e["worker"]));
        } else if kind(e, "handback") {
            abandoned.remove(&row_of(e));
        }
    }
    for (row, worker) in &abandoned {
        incidents.lines.push(cat.say(
            "expired",
            &[("row", row), ("who", &who(cat, &joins, worker))],
        ));
    }
    for e in events
        .iter()
        .filter(|e| kind(e, "quota_override") || kind(e, "attempts_reset"))
        .filter(recent)
    {
        incidents.lines.push(cat.say(
            &format!("act_{}", text(&e["type"])),
            &[("on", &clean(text(&e["resource"])))],
        ));
    }
    for e in sources
        .gate
        .iter()
        .filter(|e| e["verdict"] == "grant" || e["verdict"] == "override")
    {
        let rules = e["rules"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        let line = cat.say(
            &format!("gate_{}", text(&e["verdict"])),
            &[("rules", &clean(&rules))],
        );
        if !incidents.lines.contains(&line) {
            incidents.lines.push(line);
        }
    }

    // What the dispatcher started.
    let mut sessions = Section {
        title: "dispatch",
        ..Section::default()
    };
    for e in &sources.dispatch {
        if e["verdict"] != "dispatch_end" {
            continue;
        }
        let end = clean(text(&e["outcome"]));
        let line = cat.say(
            "session",
            &[
                ("row", &clean(text(&e["row"]))),
                ("harness", &clean(text(&e["harness"]))),
                ("outcome", &cat.say(&format!("outcome_{end}"), &[])),
                ("state", &clean(text(&e["row_state"]))),
            ],
        );
        if end != "exited" {
            incidents.lines.push(line.clone());
        }
        sessions.lines.push(line);
    }

    for s in [&mut needs, &mut merges, &mut incidents, &mut sessions] {
        s.count = s.lines.len();
    }
    let priority = if needs.count + incidents.count > 0 {
        ATTENTION
    } else {
        QUIET
    };
    let counts = json!({"needs_owner": needs.count, "rows_handed_back": done.count,
        "merges": merges.count, "blocks": blocks.count, "incidents": incidents.count,
        "sessions": sessions.count, "lessons": lessons, "lessons_none": lessons_none});
    let mut head = Vec::new();
    if test {
        head.push(cat.say("test_notice", &[]));
    }
    head.push(cat.say("period", &[("period", period)]));
    let sections = [needs, incidents, done, merges, blocks, sessions];
    Digest {
        message: fit(cat, &head, &sections),
        priority,
        counts,
    }
}

/// Renders the sections, showing fewer lines of each until the message fits.
fn fit(cat: &Catalogue, head: &[String], sections: &[Section]) -> String {
    let render = |limit: usize| {
        let mut out = head.to_vec();
        for s in sections {
            // The two that ask for attention are always named, so silence is a statement.
            if s.count == 0 && !matches!(s.title, "needs" | "incidents") {
                continue;
            }
            out.push(String::new());
            out.push(cat.say(
                &format!("title_{}", s.title),
                &[("n", &s.count.to_string())],
            ));
            if s.lines.is_empty() {
                out.push(cat.say("nothing", &[]));
            }
            out.extend(s.lines.iter().take(limit).map(|l| format!("- {l}")));
            if s.lines.len() > limit {
                out.push(cat.say("more", &[("n", &(s.lines.len() - limit).to_string())]));
            }
        }
        out.join("\n")
    };
    for limit in (1..=SECTION_LINES).rev() {
        let message = render(limit);
        if message.len() <= MESSAGE_BYTES {
            return message;
        }
    }
    let mut message = render(1);
    let mut end = MESSAGE_BYTES.min(message.len());
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    message.truncate(end);
    message
}

/// Reads the sources. A source that cannot be read becomes a line of the digest, never silence;
/// only the ledger itself is required.
pub fn gather(
    db: Option<&Path>,
    since_ms: i64,
    gate_dir: &Path,
    dispatch_dir: &Path,
) -> HubResult<Sources> {
    let server = match db {
        Some(_) => None,
        None => remote::declared()?,
    };
    let (exported, check) = match &server {
        Some(server) => {
            let reply = server.call("export", json!({"run": null}))?;
            let events = reply["events"].as_str().unwrap_or_default().to_string();
            (events, server.call("audit", json!({"run": null})))
        }
        None => {
            let path = match db {
                Some(p) => p.to_path_buf(),
                None => config::db_path()?,
            };
            if !path.exists() {
                return Err(HubError::Store("no ledger on this host".to_string()));
            }
            let mut store = Store::open(&path)?;
            let events = view::export(&mut store, None)?;
            (events, audit::audit(&mut store, None, false))
        }
    };
    let mut out = Sources {
        events: exported
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect(),
        ..Sources::default()
    };
    out.ledger_problem = match check {
        Ok(v) if v["ok"] == json!(false) => Some("hub audit".to_string()),
        Ok(_) => None,
        Err(e) => Some(e.to_string()),
    };
    let since = chrono::DateTime::from_timestamp_millis(since_ms)
        .map(|t| t.to_rfc3339())
        .unwrap_or_default();
    match crate::gate::report_since(gate_dir, &since) {
        Ok((notable, broken)) => {
            out.gate = notable;
            out.gate_broken = broken;
        }
        Err(e) => out.gate_problem = Some(e.to_string()),
    }
    if dispatch_dir.is_dir() {
        match crate::gate::report_since(dispatch_dir, &since) {
            Ok((notable, broken)) => {
                out.dispatch = notable;
                out.gate_broken += broken;
            }
            Err(e) => out.gate_problem = Some(e.to_string()),
        }
    }
    Ok(out)
}

/// Where the digest is published. Read from a file the gate keeps agents from editing.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Delivery {
    pub server: String,
    pub topic: String,
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub since: Option<String>,
    /// File that holds an access token, for a server that asks for one.
    #[serde(default)]
    pub token_file: Option<PathBuf>,
}

impl Delivery {
    pub fn parse(raw: &str) -> HubResult<Self> {
        let loaded: Delivery = toml::from_str(raw)
            .map_err(|e| HubError::Usage(format!("invalid digest configuration: {e}")))?;
        let url = &loaded.server;
        let host = url
            .strip_prefix("http://")
            .or_else(|| url.strip_prefix("https://"));
        if host.is_none_or(|h| h.is_empty() || h.contains('@')) {
            return Err(HubError::Usage(
                "server is an http or https address without credentials".to_string(),
            ));
        }
        let topic = &loaded.topic;
        if topic.is_empty()
            || !topic
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(HubError::Usage(
                "topic holds letters, digits, - and _".to_string(),
            ));
        }
        Ok(loaded)
    }
}

/// One publish, never retried and never redirected. The token is not printed.
pub fn publish(to: &Delivery, title: &str, digest: &Digest) -> HubResult<String> {
    let refused = |why: String| {
        HubError::refused(
            "not_delivered",
            why,
            "check the ntfy server of the digest configuration",
        )
    };
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(20))
        .redirects(0)
        .build();
    let mut request = agent.post(&to.server);
    if let Some(file) = &to.token_file {
        let token = std::fs::read_to_string(file)
            .map_err(|e| refused(format!("cannot read the token file: {e}")))?;
        request = request.set("Authorization", &format!("Bearer {}", token.trim()));
    }
    let answer = request
        .send_json(
            json!({"topic": to.topic, "title": title, "message": digest.message,
            "priority": digest.priority, "tags": ["clipboard"]}),
        )
        .map_err(|e| match e {
            ureq::Error::Status(code, _) => refused(format!("HTTP {code}")),
            other => refused(other.to_string()),
        })?;
    if answer.status() != 200 {
        return Err(refused(format!("HTTP {}", answer.status())));
    }
    let body: Value = answer
        .into_json()
        .map_err(|e| refused(format!("unreadable answer: {e}")))?;
    body["id"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| refused("the server returned no message id".to_string()))
}

#[derive(Parser, Debug)]
#[command(
    name = "stenio digest",
    about = "What was done and by whom, merges, blocks, incidents and what needs the owner",
    after_help = "Without --send it only prints. Delivery: ~/.config/stenio/digest.toml (server, topic, language, since)."
)]
struct DigestArgs {
    #[arg(long, help = "Period: seconds, or with s, m, h (default 24h)")]
    since: Option<String>,
    #[arg(long, help = "en or pt-BR (default: the configuration, else en)")]
    lang: Option<String>,
    #[arg(long, help = "Publish to the configured ntfy topic")]
    send: bool,
    #[arg(long, help = "Mark the message as a test")]
    test: bool,
    #[arg(long, help = "Another delivery configuration file")]
    config: Option<PathBuf>,
    #[arg(long, help = "Print one JSON document")]
    json: bool,
}

fn run(args: &DigestArgs) -> HubResult<Value> {
    let file = args
        .config
        .clone()
        .or_else(|| super::dispatch::home().map(|h| h.join(".config/stenio/digest.toml")));
    let delivery = match &file {
        Some(f) if f.is_file() || args.config.is_some() => {
            let raw = std::fs::read_to_string(f)
                .map_err(|e| HubError::Usage(format!("cannot read {}: {e}", f.display())))?;
            Some(Delivery::parse(&raw)?)
        }
        _ => None,
    };
    let declared = |pick: fn(&Delivery) -> Option<&String>| delivery.as_ref().and_then(pick);
    let period = args
        .since
        .clone()
        .or_else(|| declared(|d| d.since.as_ref()).cloned())
        .unwrap_or_else(|| "24h".to_string());
    let language = args
        .lang
        .clone()
        .or_else(|| declared(|d| d.language.as_ref()).cloned())
        .unwrap_or_else(|| "en".to_string());
    let cat = Catalogue::load(&language)?;
    let secs = i64::try_from(cli::parse_ttl(&period)?)
        .map_err(|_| HubError::Usage("the period is too long".to_string()))?;
    let since_ms = now_ms().saturating_sub(secs.saturating_mul(1000));
    let dispatch_dir = super::dispatch::home()
        .map(|h| h.join(super::dispatch::RECORD_DIR))
        .unwrap_or_default();
    let sources = gather(
        None,
        since_ms,
        &crate::gate::default_audit_dir(),
        &dispatch_dir,
    )?;
    let digest = compose(&cat, &sources, since_ms, &period, args.test);
    let mut out = Map::new();
    out.insert("ok".into(), json!(true));
    out.insert("counts".into(), digest.counts.clone());
    out.insert("priority".into(), json!(digest.priority));
    out.insert("message".into(), json!(digest.message));
    if args.send {
        let to = delivery.ok_or_else(|| {
            HubError::refused(
                "not_configured",
                "no delivery configuration",
                "the owner writes ~/.config/stenio/digest.toml (templates/digest.toml.example)",
            )
        })?;
        let title = cat.say(if args.test { "title_test" } else { "title" }, &[]);
        out.insert("sent".into(), json!(publish(&to, &title, &digest)?));
        out.insert("topic".into(), json!(to.topic));
    }
    Ok(Value::Object(out))
}

pub fn run_cli(argv: &[String]) -> i32 {
    let line = std::iter::once("stenio digest".to_string()).chain(argv.iter().cloned());
    let args = match DigestArgs::try_parse_from(line) {
        Ok(a) => a,
        Err(e) => return crate::util::usage_exit(&e),
    };
    match run(&args) {
        Ok(v) => {
            if args.json {
                println!("{v}");
            } else {
                println!("{}", v["message"].as_str().unwrap_or_default());
                if let Some(id) = v["sent"].as_str() {
                    println!(
                        "\nsent: topic {} id {id}",
                        v["topic"].as_str().unwrap_or("?")
                    );
                }
            }
            0
        }
        Err(e) => {
            if args.json {
                println!("{}", e.to_json());
            } else {
                eprintln!("{e}");
            }
            e.exit_code()
        }
    }
}

pub use self_test::cases as self_test_cases;

#[path = "digest_test.rs"]
mod self_test;
