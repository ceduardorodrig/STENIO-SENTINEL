//! `stenio sentinel`: discover, compare with intent, report coverage. An object that cannot be
//! observed makes the run incomplete (exit 3); it is never counted as healthy.
//!
//! * `collect` - this host writes its own snapshot (local, read-only sources).
//! * `check` - discovery coverage and the checkout findings.
//! * `literals` - hardcoded host names, addresses and paths against a shrinking baseline.
//! * `facts` - the answers the MCP tools give, on the command line.

mod checkouts;
mod collect;
pub mod explain;
mod facts;
pub mod mcp;
mod probe;
pub mod registry;
mod scrub;
mod selftest;
mod snapshot;
mod topology;

use clap::{Args, Parser, Subcommand, ValueEnum};
use serde_json::json;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::engine::Violation;
use crate::rule::Severity;

pub use selftest::self_test_cases;

const FINDINGS: i32 = 1;
const USAGE: i32 = 2;
const INCOMPLETE: i32 = 3;

#[derive(Parser, Debug)]
#[command(
    name = "stenio sentinel",
    about = "Discover hosts and checkouts and report what could not be observed (exit 0 clean, 1 findings, 3 incomplete)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Args, Debug)]
struct Sources {
    #[arg(long, help = "Location registry (default: governance/locations.toml)")]
    registry: Option<PathBuf>,
    #[arg(
        long,
        help = "Snapshot directory (default: $STENIO_SENTINEL_DIR or the user state)"
    )]
    state_dir: Option<PathBuf>,
    #[arg(long, help = "A saved `tailscale status --json` instead of running it")]
    hosts_from: Option<PathBuf>,
    #[arg(
        long,
        help = "Name of this host (default: the kernel host name); with `facts`, only this host"
    )]
    host: Option<String>,
    #[arg(long = "root", help = "Extra directory to search for checkouts")]
    roots: Vec<PathBuf>,
    #[arg(
        long,
        default_value_t = 10_000,
        help = "Limit of each local command, in milliseconds"
    )]
    timeout_ms: u64,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Write the snapshot of this host
    Collect(Sources),
    /// Coverage of every known host and the findings about checkouts
    Check {
        #[command(flatten)]
        sources: Sources,
        #[arg(long)]
        json: bool,
    },
    /// Judge hardcoded topology literals of a source tree
    Literals {
        #[command(flatten)]
        sources: Sources,
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(
            long,
            default_value = "HEAD",
            help = "Revision whose baseline may not be exceeded"
        )]
        against: String,
        #[arg(long, help = "Write the baseline (an existing one only shrinks)")]
        write_baseline: bool,
    },
    /// One question answered from the snapshots
    Facts {
        question: Asked,
        #[command(flatten)]
        sources: Sources,
        #[arg(long, help = "Part of a path or remote (map, where)")]
        name: Option<String>,
    },
}

#[derive(ValueEnum, Debug, Clone, Copy)]
enum Asked {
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

impl From<Asked> for facts::Question {
    fn from(asked: Asked) -> Self {
        match asked {
            Asked::Hosts => Self::Hosts,
            Asked::Services => Self::Services,
            Asked::Units => Self::Units,
            Asked::Health => Self::Health,
            Asked::Backups => Self::Backups,
            Asked::Ports => Self::Ports,
            Asked::Versions => Self::Versions,
            Asked::Map => Self::Map,
            Asked::Where => Self::Where,
            Asked::Drift => Self::Drift,
        }
    }
}

impl Sources {
    fn load_registry(&self) -> Result<Option<registry::Registry>, String> {
        registry::load(self.registry.as_deref(), Path::new("."))
    }

    fn timeout(&self) -> Duration {
        Duration::from_millis(self.timeout_ms.clamp(1, 120_000))
    }

    fn options<'a>(&self, registry: Option<&'a registry::Registry>) -> collect::Options<'a> {
        collect::Options {
            host: self.host.clone().unwrap_or_else(kernel_host_name),
            registry,
            roots: self.roots.clone(),
            hosts_from: self.hosts_from.clone(),
            timeout: self.timeout(),
        }
    }
}

/// Empty when unreadable, which the snapshot writer refuses.
fn kernel_host_name() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|name| name.trim().to_string())
        .unwrap_or_default()
}

/// Host names for the literal rule: the registry, the snapshots and, when asked, a listing.
fn known_names(
    registry: Option<&registry::Registry>,
    state_dir: Option<&Path>,
    listed: Vec<String>,
) -> BTreeSet<String> {
    let world = facts::World::read(state_dir, registry);
    topology::usable_names(world.expected_hosts().into_keys().chain(listed))
}

/// The pipeline entry of the literal rule: a tree that holds a baseline is judged on every scan,
/// with the names of the registry and the snapshots. No host command runs besides git.
pub fn scan_findings(root: &Path) -> Result<Vec<Violation>, String> {
    if !root.join(topology::BASELINE).is_file() {
        return Ok(Vec::new());
    }
    let registry = registry::load(None, root)?;
    let names = known_names(registry.as_ref(), None, Vec::new());
    topology::audit(root, &names, Some("HEAD"))
}

fn run_collect(sources: &Sources) -> Result<i32, String> {
    let registry = sources.load_registry()?;
    let taken = collect::collect(&sources.options(registry.as_ref()));
    let dir = snapshot::directory(sources.state_dir.as_deref())
        .ok_or_else(|| "no snapshot directory can be derived".to_string())?;
    let path = snapshot::write(&dir, &taken)?;
    let sections = [
        ("hosts", &taken.hosts.unknown),
        ("containers", &taken.containers.unknown),
        ("units", &taken.units.unknown),
        ("receipts", &taken.receipts.unknown),
        ("resources", &taken.resources.unknown),
        ("ports", &taken.ports.unknown),
        ("checkouts", &taken.checkouts.unknown),
    ];
    println!("snapshot: {}", path.display());
    for (name, reasons) in &sections {
        for reason in reasons.iter() {
            println!("blind: {name}: {}", scrub::text(reason));
        }
    }
    let observed = sections.iter().filter(|(_, r)| r.is_empty()).count();
    println!("sections: observed={observed}/{}", sections.len());
    Ok(if observed == sections.len() {
        0
    } else {
        INCOMPLETE
    })
}

fn run_check(sources: &Sources, as_json: bool) -> Result<i32, String> {
    let registry = sources.load_registry()?;
    let options = sources.options(registry.as_ref());
    let mut world = facts::World::read(sources.state_dir.as_deref(), registry.as_ref());
    // This host is observed live; the others only through their snapshots.
    let local = collect::discovery(&options);
    world
        .snapshots
        .retain(|s| !s.host.eq_ignore_ascii_case(&options.host));
    // A first run has no snapshot directory yet; this run is itself an observation.
    world.blind.retain(|(object, _)| object != "snapshots");
    world.snapshots.push(local);
    let coverage = world.coverage(None, |s| s.checkouts.unknown.clone());
    let found: Vec<Violation> = world
        .snapshots
        .iter()
        .filter(|s| world.fresh(s))
        .flat_map(|s| checkouts::judge(&s.host, &s.checkouts.items, registry.as_ref()))
        .collect();
    let errors = found
        .iter()
        .filter(|v| v.severity == Severity::Error)
        .count();
    let (code, verdict) = if errors > 0 {
        (FINDINGS, "FINDINGS")
    } else if coverage.complete() {
        (0, "OK")
    } else {
        (INCOMPLETE, "INCOMPLETE")
    };
    if as_json {
        let list: Vec<_> = found
            .iter()
            .map(|v| json!({"rule": v.rule_id, "path": v.file_path, "message": v.message}))
            .collect();
        let report = json!({"verdict": verdict, "findings": list, "coverage": coverage});
        println!("{}", scrub::json(report));
        return Ok(code);
    }
    print_findings(&found);
    for waived in &coverage.waived {
        println!("waived: {}", scrub::text(waived));
    }
    for blind in &coverage.blind {
        println!("blind: {}", scrub::text(blind));
    }
    println!(
        "coverage: observed={}/expected={}; blind={}; errors={errors}; verdict={verdict}",
        coverage.observed,
        coverage.expected,
        coverage.blind.len(),
    );
    Ok(code)
}

fn print_findings(found: &[Violation]) {
    for v in found {
        println!(
            "{} {} {}:{}: {}",
            crate::util::severity_label(v.severity),
            v.rule_id,
            v.file_path,
            v.line_number,
            v.message
        );
    }
}

fn run_literals(sources: &Sources, root: &Path, against: &str, write: bool) -> Result<i32, String> {
    let registry = sources.load_registry()?;
    let listed = match collect::host_listing(sources.hosts_from.as_deref(), sources.timeout()) {
        Ok(nodes) => nodes.into_iter().map(|n| n.name).collect(),
        // A listing that was named and cannot be read is a blind spot; without one the registry
        // and the snapshots serve, and an empty set of names is reported below.
        Err(reason) if sources.hosts_from.is_some() => {
            println!("blind: {reason}");
            return Ok(INCOMPLETE);
        }
        Err(_) => Vec::new(),
    };
    let names = known_names(registry.as_ref(), sources.state_dir.as_deref(), listed);
    if write {
        return Ok(match topology::write_baseline(root, &names) {
            Ok(total) => {
                println!("baseline written: {total} literal(s) allowed");
                0
            }
            Err((code, reason)) => {
                println!("refused: {reason}");
                code
            }
        });
    }
    let found = topology::audit(root, &names, Some(against))?;
    print_findings(&found);
    let errors = found
        .iter()
        .filter(|v| v.severity == Severity::Error)
        .count();
    let blind = found
        .iter()
        .filter(|v| v.rule_id == topology::BLIND_ID)
        .count();
    println!(
        "literals: errors={errors} blind={blind} names={}",
        names.len()
    );
    Ok(if errors > 0 {
        FINDINGS
    } else if blind > 0 {
        INCOMPLETE
    } else {
        0
    })
}

fn run_facts(asked: Asked, sources: &Sources, name: Option<String>) -> Result<i32, String> {
    let registry = sources.load_registry()?;
    let world = facts::World::read(sources.state_dir.as_deref(), registry.as_ref());
    let filter = facts::Filter {
        host: sources.host.clone(),
        name,
        limit: Some(500),
        offset: 0,
    };
    let answer = facts::answer(asked.into(), &world, &filter);
    println!("{answer}");
    Ok(match answer["verdict"].as_str() {
        Some("OK") => 0,
        Some("FINDINGS") => FINDINGS,
        _ => INCOMPLETE,
    })
}

pub fn run_cli(argv: &[String]) -> i32 {
    let cli = match Cli::try_parse_from(argv) {
        Ok(cli) => cli,
        Err(e) => return crate::util::usage_exit(&e),
    };
    let outcome = match cli.command {
        Command::Collect(sources) => run_collect(&sources),
        Command::Check { sources, json } => run_check(&sources, json),
        Command::Literals {
            sources,
            path,
            against,
            write_baseline,
        } => run_literals(&sources, &path, &against, write_baseline),
        Command::Facts {
            question,
            sources,
            name,
        } => run_facts(question, &sources, name),
    };
    outcome.unwrap_or_else(|reason| {
        eprintln!("stenio sentinel: {reason}");
        USAGE
    })
}
