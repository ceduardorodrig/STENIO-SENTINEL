//! The questions answered from snapshots: what is known, how old it is, what is wrong and what
//! nobody observed. Nothing here runs a command or writes.

use serde::Serialize;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::path::Path;

use super::registry::Registry;
use super::snapshot::{self, ReceiptFact, Section, Snapshot};
use super::{checkouts, scrub};

const DEFAULT_LIMIT: usize = 60;
const BACKUP_WORDS: [&str; 6] = ["backup", "restic", "snapshot", "rclone", "mirror", "escrow"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Question {
    Hosts,
    Services,
    Units,
    Health,
    Backups,
    Ports,
    Versions,
    Map,
    Where,
    Drift,
}

#[derive(Debug, Default, Clone)]
pub struct Filter {
    pub host: Option<String>,
    pub name: Option<String>,
    pub limit: Option<usize>,
    pub offset: usize,
}

impl Filter {
    fn selects(&self, host: &str) -> bool {
        self.host
            .as_deref()
            .is_none_or(|h| host.eq_ignore_ascii_case(h))
    }
}

/// What a run could not see. `waived` is declared and dated, and is never counted as observed.
#[derive(Debug, Default, Serialize)]
pub struct Coverage {
    pub observed: usize,
    pub expected: usize,
    pub blind: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub waived: Vec<String>,
}

impl Coverage {
    pub fn complete(&self) -> bool {
        self.blind.is_empty()
    }
}

pub struct World<'a> {
    pub registry: Option<&'a Registry>,
    pub snapshots: Vec<Snapshot>,
    /// Problems of the sources themselves.
    pub blind: Vec<(String, String)>,
}

impl<'a> World<'a> {
    pub fn read(dir: Option<&Path>, registry: Option<&'a Registry>) -> Self {
        let (snapshots, blind) = match snapshot::directory(dir) {
            Some(dir) => snapshot::load_all(&dir),
            None => (
                Vec::new(),
                vec![(
                    "snapshots".to_string(),
                    "no snapshot directory can be derived".to_string(),
                )],
            ),
        };
        Self {
            registry,
            snapshots,
            blind,
        }
    }

    pub fn fresh(&self, snapshot: &Snapshot) -> bool {
        let max = self.registry.map_or_else(
            || Registry::default().max_age_minutes(),
            Registry::max_age_minutes,
        );
        snapshot.is_fresh(max)
    }

    /// Every host a snapshot, the discovery or the registry names, with what discovery says of it.
    pub fn expected_hosts(&self) -> BTreeMap<String, Option<bool>> {
        let mut hosts: BTreeMap<String, Option<bool>> = BTreeMap::new();
        // The newest listing wins for the online state.
        let mut listings: Vec<&Snapshot> = self.snapshots.iter().collect();
        listings.sort_by(|a, b| a.observed_at.cmp(&b.observed_at));
        for s in listings {
            for node in &s.hosts.items {
                let online = node.online.filter(|_| self.fresh(s));
                hosts.insert(node.name.to_lowercase(), online);
            }
            hosts.entry(s.host.to_lowercase()).or_default();
        }
        for h in self.registry.iter().flat_map(|r| &r.hosts) {
            hosts.entry(h.name.to_lowercase()).or_default();
        }
        hosts
    }

    fn snapshot_of(&self, host: &str) -> Option<&Snapshot> {
        self.snapshots
            .iter()
            .find(|s| s.host.eq_ignore_ascii_case(host))
    }

    /// Why `host` is not observed now; `None` when its snapshot is fresh.
    fn why_unseen(&self, host: &str, online: Option<bool>) -> Option<String> {
        let reachable = match online {
            Some(false) => "; discovery reports it offline",
            _ => "",
        };
        let Some(s) = self.snapshot_of(host) else {
            return Some(format!("no snapshot{reachable}"));
        };
        if self.fresh(s) {
            return None;
        }
        Some(match s.age_minutes() {
            Some(age) => format!("snapshot is stale ({age} minutes old){reachable}"),
            None => format!("snapshot time is unusable{reachable}"),
        })
    }

    /// Coverage over the hosts the filter selects; `unknown` names what a fresh snapshot of a
    /// host still did not see.
    pub fn coverage(
        &self,
        only: Option<&str>,
        unknown: impl Fn(&Snapshot) -> Vec<String>,
    ) -> Coverage {
        let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
        let mut coverage = Coverage::default();
        coverage.blind.extend(
            self.blind
                .iter()
                .map(|(object, reason)| format!("{object}: {reason}")),
        );
        let mut hosts = self.expected_hosts();
        if let Some(only) = only {
            let only = only.to_lowercase();
            let online = hosts.get(&only).copied().flatten();
            hosts = BTreeMap::from([(only, online)]);
        }
        if !self
            .snapshots
            .iter()
            .any(|s| self.fresh(s) && !s.hosts.items.is_empty() && s.hosts.unknown.is_empty())
        {
            coverage.blind.push(
                "host discovery: no fresh snapshot carries a complete host listing".to_string(),
            );
        }
        for (host, online) in hosts {
            coverage.expected += 1;
            if let Some(reason) = self.why_unseen(&host, online) {
                match self.registry.and_then(|r| r.waiver(&host, &today)) {
                    Some(waiver) => coverage.waived.push(format!("{host}: {waiver}")),
                    None => coverage.blind.push(format!("{host}: {reason}")),
                }
                continue;
            }
            let gaps = self.snapshot_of(&host).map(&unknown).unwrap_or_default();
            if gaps.is_empty() {
                coverage.observed += 1;
            }
            coverage
                .blind
                .extend(gaps.iter().map(|g| format!("{host}: {g}")));
        }
        coverage
    }
}

struct Answer {
    items: Vec<Value>,
    findings: Vec<String>,
    coverage: Coverage,
}

/// One row under construction.
struct Row<'a> {
    host: &'a str,
    fresh: bool,
    fields: Map<String, Value>,
    findings: &'a mut Vec<String>,
}

/// The rows of one section of every selected snapshot, each with its host and its time. Rows of
/// a stale snapshot are marked, and `keep` must raise no finding for them.
fn rows<T: Serialize>(
    world: &World<'_>,
    filter: &Filter,
    pick: impl Fn(&Snapshot) -> &Section<T>,
    mut keep: impl FnMut(&T, &mut Row<'_>) -> bool,
) -> Answer {
    let mut items = Vec::new();
    let mut findings = Vec::new();
    for s in world.snapshots.iter().filter(|s| filter.selects(&s.host)) {
        let fresh = world.fresh(s);
        for item in &pick(s).items {
            let Ok(Value::Object(mut fields)) = serde_json::to_value(item) else {
                continue;
            };
            fields.insert("host".to_string(), json!(s.host));
            fields.insert("observed_at".to_string(), json!(s.observed_at));
            if !fresh {
                fields.insert("stale".to_string(), json!(true));
            }
            let mut row = Row {
                host: &s.host,
                fresh,
                fields,
                findings: &mut findings,
            };
            if keep(item, &mut row) {
                items.push(Value::Object(row.fields));
            }
        }
    }
    Answer {
        items,
        findings,
        coverage: world.coverage(filter.host.as_deref(), |s| pick(s).unknown.clone()),
    }
}

fn is_backup(name: &str) -> bool {
    let lower = name.to_lowercase();
    BACKUP_WORDS.iter().any(|w| lower.contains(w))
}

/// Observed rows whose condition nobody can judge, counted per host: they keep an answer from
/// being `OK`.
#[derive(Default)]
struct Unjudged(BTreeMap<String, usize>);

impl Unjudged {
    fn add(&mut self, host: &str) {
        *self.0.entry(host.to_string()).or_default() += 1;
    }

    fn report(self, what: &str, coverage: &mut Coverage) {
        coverage.blind.extend(
            self.0
                .into_iter()
                .map(|(host, n)| format!("{host}: {n} {what}")),
        );
    }
}

fn receipt_rows(world: &World<'_>, filter: &Filter, backups_only: bool) -> Answer {
    let wanted = |name: &str| !backups_only || is_backup(name);
    let mut unjudged = Unjudged::default();
    let judge = |item: &ReceiptFact, row: &mut Row<'_>| {
        if !wanted(&item.name) {
            return false;
        }
        let age = chrono::DateTime::parse_from_rfc3339(&item.written_at)
            .ok()
            .map(|t| {
                let age = chrono::Utc::now().signed_duration_since(t);
                age.num_hours().max(0) as u64
            });
        let allowed = world.registry.and_then(|r| {
            r.receipts
                .iter()
                .find(|d| d.name == item.name)
                .map(|d| d.max_age_hours)
        });
        let state = match (age, allowed) {
            _ if !row.fresh => "unknown",
            (Some(a), Some(max)) if a <= max => "on_time",
            (Some(_), Some(_)) => "overdue",
            // Without a declared limit the age says nothing about success.
            _ => "unknown",
        };
        if state == "overdue" {
            row.findings
                .push(format!("{}: receipt {} is overdue", row.host, item.name));
        }
        if row.fresh && state == "unknown" {
            unjudged.add(row.host);
        }
        row.fields.insert("age_hours".to_string(), json!(age));
        row.fields.insert("state".to_string(), json!(state));
        if backups_only {
            row.fields
                .insert("restore_test".to_string(), json!("unknown"));
        }
        true
    };
    let mut answer = rows(world, filter, |s| &s.receipts, judge);
    unjudged.report(
        "receipts without a declared age limit",
        &mut answer.coverage,
    );
    // A declared receipt nobody carries: nobody knows whether it happened.
    for declared in world.registry.iter().flat_map(|r| &r.receipts) {
        let seen = world.snapshots.iter().any(|s| {
            filter.selects(&s.host) && s.receipts.items.iter().any(|i| i.name == declared.name)
        });
        if wanted(&declared.name) && !seen {
            answer.coverage.blind.push(format!(
                "receipt {}: declared and not observed",
                declared.name
            ));
        }
    }
    answer
}

fn hosts(world: &World<'_>, filter: &Filter) -> Answer {
    let mut items = Vec::new();
    for (host, online) in world.expected_hosts() {
        if !filter.selects(&host) {
            continue;
        }
        let node = world
            .snapshots
            .iter()
            .flat_map(|s| &s.hosts.items)
            .find(|n| n.name.eq_ignore_ascii_case(&host));
        let unseen = world.why_unseen(&host, online);
        items.push(json!({
            "host": host,
            "os": node.map(|n| n.os.clone()),
            "tags": node.map(|n| n.tags.clone()),
            "online": online,
            "last_seen": node.and_then(|n| n.last_seen.clone()),
            "state": if unseen.is_none() { "observed" } else { "unknown" },
            "observed_at": world.snapshot_of(&host).map(|s| s.observed_at.clone()),
        }));
    }
    Answer {
        items,
        findings: Vec::new(),
        coverage: world.coverage(filter.host.as_deref(), |_| Vec::new()),
    }
}

fn versions(world: &World<'_>, filter: &Filter) -> Answer {
    let own = env!("CARGO_PKG_VERSION");
    let mut items = Vec::new();
    let mut findings = Vec::new();
    for s in world.snapshots.iter().filter(|s| filter.selects(&s.host)) {
        let fresh = world.fresh(s);
        if fresh && s.engine_version != own {
            findings.push(format!(
                "{}: engine {} differs from the answering engine {own}",
                s.host, s.engine_version
            ));
        }
        items.push(json!({
            "host": s.host,
            "engine_version": s.engine_version,
            "observed_at": s.observed_at,
            "stale": !fresh,
        }));
    }
    Answer {
        items,
        findings,
        coverage: world.coverage(filter.host.as_deref(), |_| Vec::new()),
    }
}

fn drift(world: &World<'_>, filter: &Filter) -> Answer {
    let mut answer = rows(world, filter, |s| &s.checkouts, |_, _| false);
    for s in world.snapshots.iter().filter(|s| filter.selects(&s.host)) {
        if !world.fresh(s) {
            continue;
        }
        for v in checkouts::judge(&s.host, &s.checkouts.items, world.registry) {
            answer.items.push(json!({
                "host": s.host,
                "rule": v.rule_id,
                "path": v.file_path,
                "message": v.message,
                "observed_at": s.observed_at,
            }));
            answer
                .findings
                .push(format!("{}: {} {}", s.host, v.rule_id, v.file_path));
        }
    }
    answer.findings.extend(versions(world, filter).findings);
    answer
}

fn services(world: &World<'_>, filter: &Filter) -> Answer {
    let mut unjudged = Unjudged::default();
    let mut answer = rows(
        world,
        filter,
        |s| &s.containers,
        |c, row| {
            let broken =
                c.health == "unhealthy" || ["restarting", "dead"].contains(&c.state.as_str());
            if row.fresh && broken {
                row.findings.push(format!(
                    "{}: container {} is {} ({})",
                    row.host, c.name, c.state, c.health
                ));
            } else if row.fresh && c.health != "healthy" {
                unjudged.add(row.host);
            }
            true
        },
    );
    unjudged.report(
        "containers whose health is not verified",
        &mut answer.coverage,
    );
    answer
}

fn health(world: &World<'_>, filter: &Filter) -> Answer {
    let mut answer = receipt_rows(world, filter, false);
    let limit = world.registry.and_then(|r| r.max_used_percent);
    let mut unjudged = Unjudged::default();
    let resources = rows(
        world,
        filter,
        |s| &s.resources,
        |r, row| {
            match limit {
                Some(max) if row.fresh && r.used_percent > max => row.findings.push(format!(
                    "{}: {} is {}% used",
                    row.host, r.name, r.used_percent
                )),
                None if row.fresh => unjudged.add(row.host),
                _ => {}
            }
            true
        },
    );
    answer.items.extend(resources.items);
    answer.findings.extend(resources.findings);
    for gap in resources.coverage.blind {
        if !answer.coverage.blind.contains(&gap) {
            answer.coverage.blind.push(gap);
        }
    }
    answer.coverage.observed = answer.coverage.observed.min(resources.coverage.observed);
    unjudged.report(
        "disk or memory figures without a declared limit",
        &mut answer.coverage,
    );
    answer
}

fn compute(question: Question, world: &World<'_>, filter: &Filter) -> Answer {
    match question {
        Question::Hosts => hosts(world, filter),
        Question::Services => services(world, filter),
        Question::Units => rows(
            world,
            filter,
            |s| &s.units,
            |u, row| {
                if row.fresh && u.kind == "failed" {
                    row.findings
                        .push(format!("{}: unit {} failed", row.host, u.name));
                }
                true
            },
        ),
        Question::Health => health(world, filter),
        Question::Backups => receipt_rows(world, filter, true),
        Question::Ports => rows(world, filter, |s| &s.ports, |_, _| true),
        Question::Versions => versions(world, filter),
        Question::Map | Question::Where => {
            let needle = filter.name.as_deref().map(str::to_lowercase);
            rows(
                world,
                filter,
                |s| &s.checkouts,
                |c, _| {
                    needle.as_deref().is_none_or(|n| {
                        c.path.to_lowercase().contains(n)
                            || c.remote.as_deref().is_some_and(|r| r.contains(n))
                    })
                },
            )
        }
        Question::Drift => drift(world, filter),
    }
}

const LISTED: usize = 60;

fn shorten(lines: &mut Vec<String>) {
    if lines.len() > LISTED {
        let more = lines.len() - LISTED;
        lines.truncate(LISTED);
        lines.push(format!("and {more} more"));
    }
}

/// The compact, scrubbed answer. `OK` only with no finding and nothing unobserved.
pub fn answer(question: Question, world: &World<'_>, filter: &Filter) -> Value {
    let mut a = compute(question, world, filter);
    // The verdict is of everything; the printed lists stay short.
    let complete = a.coverage.complete();
    let clean = a.findings.is_empty();
    shorten(&mut a.findings);
    shorten(&mut a.coverage.blind);
    let verdict = match (clean, complete) {
        (false, _) => "FINDINGS",
        (true, false) => "INCOMPLETE",
        (true, true) => "OK",
    };
    let total = a.items.len();
    let limit = filter.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, 500);
    let page: Vec<Value> = a
        .items
        .into_iter()
        .skip(filter.offset)
        .take(limit)
        .collect();
    let next = filter.offset.saturating_add(page.len());
    scrub::json(json!({
        "verdict": verdict,
        "complete": complete,
        "findings": a.findings,
        "coverage": a.coverage,
        "total": total,
        "items": page,
        "next_offset": (next < total).then_some(next),
        "source": "snapshots written by `stenio sentinel collect`; an item missing from an unobserved object proves nothing",
    }))
}
