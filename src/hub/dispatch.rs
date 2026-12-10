//! `stenio dispatch`: starts headless harness sessions for the ready rows of the open runs.
//!
//! It ships disabled. A session starts only when the owner's file enables the dispatcher, no stop
//! file exists, the caller is not itself a harness session, the isolation runner of this same
//! binary answers its probe, the account of the harness has measured room, and the ledger grants
//! a fleet slot. Every start is written to a chained record before the process exists. The
//! program in front of every session is always `<this binary> run`: no setting replaces it.
//!
//! What the dispatcher needs from the runner (the `stenio run` isolation runner):
//! - `stenio run probe` proves the limits on this host: exit 0 and a last report line
//!   `probe: <n> passed, 0 failed, complete: true` with `n` above zero;
//! - `stenio run --harness <h> --repo <checkout> --row <ID> --account <a> --timeout <s> -- <argv>`
//!   runs the program isolated in a clone of the checkout, claims the row for that run, lets the
//!   session reach the ledger through the runner, exits with the program's status and ends every
//!   process it started when its process group gets SIGTERM or SIGKILL.

use clap::{Parser, Subcommand};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use super::{HubError, HubResult, config, iso, mcp, now_ms, resource};

const CONFIG_FILE: &str = ".config/stenio/dispatch.toml";
const STATE_DIR: &str = ".local/state/stenio/dispatch";
/// The chained record, relative to the home directory.
pub const RECORD_DIR: &str = ".local/state/stenio/dispatch/record";
const STOP_FILE: &str = "stop";
const PROBE_TIMEOUT: Duration = Duration::from_secs(180);
/// The runner's own time limit lies this far behind the dispatcher's: a backstop.
const BACKSTOP_SECS: u64 = 60;
const HARNESS: &str = "dispatcher";

/// The home directory the user database gives this user. The environment is not asked: whoever
/// calls the engine chooses it, and could point the dispatcher at a file of their own.
pub fn home() -> Option<PathBuf> {
    // SAFETY: getuid reads a value of this process and cannot fail.
    let uid = unsafe { libc::getuid() }.to_string();
    std::fs::read_to_string("/etc/passwd")
        .ok()?
        .lines()
        .map(|l| l.split(':').collect::<Vec<_>>())
        .find(|f| f.len() >= 7 && f[2] == uid)
        .map(|f| PathBuf::from(f[5]))
        .filter(|p| p.is_absolute())
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    #[serde(default)]
    pub enabled: bool,
    /// Git checkout the runner clones for every session; the checkout itself is not written.
    pub repo: PathBuf,
    #[serde(default = "timeout_default")]
    pub timeout_secs: u64,
    /// Sessions of one pass, within the ledger's fleet ceiling.
    #[serde(default = "one")]
    pub slots: u32,
    /// No unattended session starts on an account at or above this use of any window.
    #[serde(default = "percent_default")]
    pub max_used_percent: f64,
    #[serde(default)]
    pub harness: Vec<Harness>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Harness {
    /// A harness profile of the runner, e.g. `opencode`.
    pub name: String,
    /// Quota account of the model provider this command uses.
    pub account: String,
    /// Program and arguments; `{prompt}`, `{row}` and `{run}` are replaced.
    pub command: Vec<String>,
    /// Hosts the session may reach besides the ones of the runner's harness profile.
    #[serde(default)]
    pub allow_hosts: Vec<String>,
    /// Let the session read the harness's own provider credential.
    #[serde(default)]
    pub with_credential: bool,
    /// Start even when the account's quota cannot be read.
    #[serde(default)]
    pub allow_unknown_quota: bool,
}

fn timeout_default() -> u64 {
    1800
}
fn one() -> u32 {
    1
}
fn percent_default() -> f64 {
    80.0
}

fn invalid(why: impl std::fmt::Display) -> HubError {
    HubError::Usage(format!("invalid dispatcher configuration: {why}"))
}

impl Settings {
    pub fn parse(raw: &str) -> HubResult<Self> {
        let s: Settings = toml::from_str(raw).map_err(invalid)?;
        if !s.repo.is_absolute() {
            return Err(invalid("repo is an absolute path of a git checkout"));
        }
        if !(1..=14_400).contains(&s.timeout_secs) || !(1..=5).contains(&s.slots) {
            return Err(invalid("timeout_secs is 1 to 14400 and slots 1 to 5"));
        }
        if !(s.max_used_percent > 0.0 && s.max_used_percent <= 100.0) {
            return Err(invalid("max_used_percent is above 0 and at most 100"));
        }
        for h in &s.harness {
            let program = h.command.first().map(String::as_str).unwrap_or_default();
            let named = !h.name.is_empty()
                && !h.account.is_empty()
                && h.name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c));
            if !named || program.is_empty() || program.starts_with('-') || program.contains('{') {
                return Err(invalid(format!(
                    "harness '{}' needs a name, an account and a command that starts with a program",
                    h.name
                )));
            }
            if !h.command.iter().any(|a| a.contains("{prompt}")) {
                return Err(invalid(format!(
                    "harness '{}' passes no {{prompt}}",
                    h.name
                )));
            }
            if h.allow_hosts
                .iter()
                .any(|a| a.is_empty() || a.starts_with('-'))
            {
                return Err(invalid(format!(
                    "harness '{}' has a bad allow_hosts entry",
                    h.name
                )));
            }
            // A turn of this harness runs in its gateway and outlives the process (measured
            // 2026-11-28), so neither the time limit nor the stop switch would hold.
            if h.name == "hermes"
                || Path::new(program)
                    .file_name()
                    .is_some_and(|n| n == "hermes")
            {
                return Err(invalid(
                    "hermes cannot be dispatched: killing it does not end its turn",
                ));
            }
        }
        Ok(s)
    }
}

/// What the runner is told about one session.
pub struct Session<'a> {
    pub harness: &'a Harness,
    pub repo: &'a Path,
    pub row: &'a str,
    pub timeout_secs: u64,
}

/// What stands between the dispatcher and the program of a session.
pub trait Runner: Sync {
    fn probe(&self) -> Result<(), String>;
    fn command(&self, session: &Session<'_>, argv: &[String]) -> Command;
}

/// `<engine> run`, the only runner the command line can select.
pub struct IsolationRunner {
    pub engine: PathBuf,
}

/// Whether the report of `run probe` says that every limit held.
fn proven(report: &str) -> bool {
    report
        .lines()
        .rev()
        .find_map(|l| l.strip_prefix("probe: "))
        .and_then(|l| l.strip_suffix(" passed, 0 failed, complete: true"))
        .is_some_and(|n| n.parse::<u32>().is_ok_and(|n| n > 0))
}

impl Runner for IsolationRunner {
    fn probe(&self) -> Result<(), String> {
        let mut child = Command::new(&self.engine)
            .args(["run", "probe"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .map_err(|e| format!("cannot start the runner: {e}"))?;
        let Some(out) = child.stdout.take() else {
            end(&mut child, Duration::ZERO);
            return Err("the runner probe has no output".to_string());
        };
        // Read while it runs: a full pipe would stop the probe.
        let reader = std::thread::spawn(move || {
            let mut said = Vec::new();
            let _read = out.take(256 * 1024).read_to_end(&mut said);
            String::from_utf8_lossy(&said).into_owned()
        });
        let started = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) if started.elapsed() < PROBE_TIMEOUT => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                _ => break None,
            }
        };
        // Whatever the probe left behind ends here, and so does its output.
        end(&mut child, Duration::ZERO);
        let said = reader.join().unwrap_or_default();
        match status {
            None => Err("`stenio run probe` did not finish".to_string()),
            Some(s) if !s.success() => Err(format!("`stenio run probe` failed ({s})")),
            Some(_) if proven(&said) => Ok(()),
            Some(_) => Err("`stenio run probe` did not prove the limits".to_string()),
        }
    }

    fn command(&self, session: &Session<'_>, argv: &[String]) -> Command {
        let harness = session.harness;
        let mut command = Command::new(&self.engine);
        command
            .args(["run", "--harness", &harness.name, "--repo"])
            .arg(session.repo)
            .args(["--row", session.row, "--account", &harness.account])
            .arg("--timeout")
            .arg((session.timeout_secs + BACKSTOP_SECS).to_string());
        // A harness with listed hosts is kept to them; otherwise the public network.
        if !harness.allow_hosts.is_empty() {
            command.args(["--net", "proxy"]);
        }
        for host in &harness.allow_hosts {
            command.args(["--allow-host", host]);
        }
        if harness.with_credential {
            command.arg("--with-credential");
        }
        command.arg("--").args(argv);
        command
    }
}

/// Ends the whole process group: asked first, then forced.
fn end(child: &mut Child, grace: Duration) {
    let Ok(group) = i32::try_from(child.id()) else {
        return;
    };
    let signal = |what: i32| {
        // SAFETY: a negative pid addresses the process group this module created for the child.
        unsafe { libc::kill(-group, what) };
    };
    signal(libc::SIGTERM);
    let started = Instant::now();
    while started.elapsed() < grace && matches!(child.try_wait(), Ok(None)) {
        std::thread::sleep(Duration::from_millis(50));
    }
    signal(libc::SIGKILL);
    let _reaped = child.wait();
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub row: String,
    pub run: String,
}

/// A session that holds its slot and has not started yet.
struct Booked<'s> {
    candidate: Candidate,
    harness: &'s Harness,
    worker: String,
    fence: i64,
}

pub struct Dispatcher<'a> {
    pub settings: Settings,
    pub state: PathBuf,
    /// A ledger file; `None` uses the declared ledger of this machine.
    pub db: Option<PathBuf>,
    pub runner: &'a dyn Runner,
    /// A harness session variable of the caller: a dispatched session cannot dispatch.
    pub inside: Option<String>,
    pub poll: Duration,
    pub grace: Duration,
    pub lease: Duration,
    /// Read the quota sources before a pass (the self-test works on its own samples).
    pub refresh_quota: bool,
}

impl Dispatcher<'_> {
    fn ledger(&self, op: &str, args: Value) -> HubResult<Value> {
        let map: Map<String, Value> = match args {
            Value::Object(m) => m,
            _ => Map::new(),
        };
        match &self.db {
            Some(db) => mcp::call_local(op, &map, db),
            None => mcp::invoke(op, &map),
        }
    }

    fn pages(&self, op: &str, mut args: Value) -> HubResult<Vec<Value>> {
        let mut items = Vec::new();
        loop {
            let reply = self.ledger(op, args.clone())?;
            items.extend(reply["items"].as_array().cloned().unwrap_or_default());
            match reply["next_cursor"].as_u64() {
                Some(next) => {
                    args["cursor"] = json!(next);
                    // The quota sources are read once.
                    if let Some(map) = args.as_object_mut() {
                        map.remove("refresh");
                    }
                }
                None => return Ok(items),
            }
        }
    }

    fn record(&self, verdict: &str, mut entry: Value) -> HubResult<()> {
        entry["verdict"] = json!(verdict);
        let Value::Object(map) = entry else {
            return Err(HubError::Store("a record is an object".to_string()));
        };
        crate::gate::append_record(&self.state.join("record"), map)
            .map_err(|e| HubError::Store(format!("the dispatcher record cannot be written: {e}")))
    }

    pub fn stopped(&self) -> bool {
        // Only a file known to be absent lets work start.
        !matches!(self.state.join(STOP_FILE).try_exists(), Ok(false))
    }

    /// Everything that must hold before anything is joined, claimed or started.
    pub fn ready_to_start(&self) -> HubResult<()> {
        if self.stopped() {
            return Err(HubError::refused(
                "dispatch_stopped",
                "the stop switch is on",
                "`stenio dispatch resume --reason <why>` records the resume and starts it again",
            ));
        }
        if !self.settings.enabled {
            return Err(HubError::refused(
                "dispatch_disabled",
                "the dispatcher is disabled",
                format!("the owner sets enabled = true in ~/{CONFIG_FILE}"),
            ));
        }
        if let Some(variable) = &self.inside {
            return Err(HubError::refused(
                "inside_session",
                format!("the caller is a harness session ({variable} is set)"),
                "only a timer or the owner's terminal dispatches",
            ));
        }
        if self.settings.harness.is_empty() {
            return Err(invalid("no [[harness]] is declared"));
        }
        if !self.settings.repo.join(".git").exists() {
            return Err(invalid("repo is not a git checkout"));
        }
        self.runner.probe().map_err(|why| {
            HubError::refused(
                "runner_absent",
                format!("no session starts without isolation: {why}"),
                "install a release with the `stenio run` isolation runner and see `stenio run probe`",
            )
        })
    }

    /// The ready rows of the open runs, in run order, without a waiting question.
    pub fn candidates(&self) -> HubResult<Vec<Candidate>> {
        Ok(self
            .pages("hub_status", json!({}))?
            .iter()
            .filter(|i| {
                // A stale row is work somebody started and left: its lease ran out with no result.
                // Taking it over is the dispatcher's job, within the attempts budget of the ledger.
                i["kind"] == "row"
                    && (i["state"] == "ready" || i["state"] == "stale")
                    && i["questions_waiting"] == json!(0)
            })
            .filter_map(|i| {
                let row = resource::row_id(i["row"].as_str()?).ok()?;
                let run = i["run"].as_str()?;
                run.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-')
                    .then(|| Candidate {
                        row,
                        run: run.to_string(),
                    })
            })
            .collect())
    }

    /// Whether the account has room, by every window the ledger knows.
    fn room(&self, quota: &[Value], harness: &Harness) -> Result<(), String> {
        let windows: Vec<&Value> = quota
            .iter()
            .filter(|w| w["account"] == harness.account.as_str())
            .collect();
        let mut unknown = windows.is_empty();
        for window in windows {
            match window["used_pct"]
                .as_f64()
                .filter(|_| window["confidence"] != "unknown")
            {
                Some(used) if used >= self.settings.max_used_percent => {
                    return Err(format!(
                        "{} is at {used}% (limit {}%)",
                        harness.account, self.settings.max_used_percent
                    ));
                }
                Some(_) => {}
                None => unknown = true,
            }
        }
        if unknown && !harness.allow_unknown_quota {
            return Err(format!("the quota of {} is unknown", harness.account));
        }
        Ok(())
    }

    /// Joins a worker and takes a fleet slot and the row's dispatch mark, all or nothing.
    fn book<'s>(&self, candidate: Candidate, harness: &'s Harness) -> HubResult<Booked<'s>> {
        let joined = self.ledger(
            "hub_join",
            json!({"harness": HARNESS, "account": harness.account,
                "host": crate::gate::host_label()}),
        )?;
        let worker = joined["worker"].as_str().unwrap_or_default().to_string();
        let claimed = self.ledger(
            "hub_claim",
            json!({"worker": worker, "run": candidate.run, "ttl_secs": self.lease.as_secs(),
                "resources": ["fleet:slot", format!("branch:stenio-dispatch/{}", candidate.row)]}),
        )?;
        let fence = claimed["fence"]
            .as_i64()
            .ok_or_else(|| HubError::Store("the claim returned no fence".to_string()))?;
        Ok(Booked {
            candidate,
            harness,
            worker,
            fence,
        })
    }

    fn argv(&self, b: &Booked<'_>) -> Vec<String> {
        let Candidate { row, run } = &b.candidate;
        let prompt = format!(
            "Stenio dispatched you to continue the backlog: work only row {row} of run {run}. \
             This isolated run has already joined the work ledger and claimed the row: do not \
             join or claim it again. Read `stenio hub guide`, take your fence from `stenio hub \
             status`, checkpoint at every stop and hand the row back with proof. Ask the owner \
             with `stenio hub ask` instead of waiting."
        );
        b.harness
            .command
            .iter()
            .map(|a| {
                a.replace("{row}", row)
                    .replace("{run}", run)
                    .replace("{prompt}", &prompt)
            })
            .collect()
    }

    /// Runs one booked session to its end and gives the slot back.
    fn session(&self, booked: &Booked<'_>) -> HubResult<Value> {
        let outcome = self.watched(booked);
        let reason = match &outcome {
            Ok(v) => format!(
                "dispatched session {}",
                v["outcome"].as_str().unwrap_or("?")
            ),
            Err(_) => "dispatched session did not run".to_string(),
        };
        let released = self.ledger(
            "hub_release",
            json!({"worker": booked.worker, "fence": booked.fence, "reason": reason}),
        );
        let mut result = outcome?;
        if let Err(e) = released {
            result["release_problem"] = json!(e.to_string());
        }
        Ok(result)
    }

    fn watched(&self, booked: &Booked<'_>) -> HubResult<Value> {
        let argv = self.argv(booked);
        let Candidate { row, run } = &booked.candidate;
        let logs = self.state.join("logs");
        std::fs::create_dir_all(&logs)
            .map_err(|e| HubError::Store(format!("cannot create {}: {e}", logs.display())))?;
        let log = logs.join(format!("{}-{row}-{}.log", now_ms(), booked.fence));
        let output = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&log)
            .and_then(|f| Ok((f.try_clone()?, f)))
            .map_err(|e| HubError::Store(format!("cannot write {}: {e}", log.display())))?;
        let mut entry = json!({"row": row, "run": run, "harness": booked.harness.name,
            "account": booked.harness.account, "worker": booked.worker,
            "fence": booked.fence, "timeout_secs": self.settings.timeout_secs,
            "repo": self.settings.repo.display().to_string(),
            "log": log.display().to_string(),
            "command": crate::gate::redact(&booked.harness.command.join(" "))});
        // Nothing starts that is not on the record first.
        self.record("dispatch_start", entry.clone())?;
        self.ledger(
            "hub_event",
            json!({"worker": booked.worker, "type": "note", "fence": booked.fence,
                "note": format!("dispatching {row} to {}", booked.harness.name)}),
        )?;
        let session = Session {
            harness: booked.harness,
            repo: &self.settings.repo,
            row,
            timeout_secs: self.settings.timeout_secs,
        };
        let mut command = self.runner.command(&session, &argv);
        command
            .current_dir(&self.settings.repo)
            .stdin(Stdio::null())
            .stdout(output.0)
            .stderr(output.1)
            .process_group(0)
            // The session joins the ledger as itself.
            .env_remove(config::WORKER_ENV);
        for variable in session_variables()? {
            command.env_remove(variable);
        }
        die_with_parent(&mut command);
        // The switch may have been turned since the pass began.
        if self.stopped() {
            entry["outcome"] = json!("stopped");
            entry["row_state"] = json!("not started");
            self.record("dispatch_end", entry.clone())?;
            return Ok(entry);
        }
        let started = Instant::now();
        let (outcome, status) = match command.spawn() {
            Ok(mut child) => self.watch(&mut child, booked, started),
            Err(e) => {
                entry["problem"] = json!(e.to_string());
                ("failed", None)
            }
        };
        entry["outcome"] = json!(outcome);
        entry["exit"] = json!(status);
        entry["secs"] = json!(started.elapsed().as_secs());
        entry["row_state"] = json!(self.row_state(&booked.candidate));
        self.record("dispatch_end", entry.clone())?;
        Ok(entry)
    }

    fn watch(
        &self,
        child: &mut Child,
        booked: &Booked<'_>,
        started: Instant,
    ) -> (&'static str, Option<i32>) {
        let limit = Duration::from_secs(self.settings.timeout_secs);
        let mut beaten = Instant::now();
        let mut tried = Instant::now();
        let verdict = loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    let outcome = if status.success() { "exited" } else { "failed" };
                    // Nothing the session left behind survives it.
                    end(child, Duration::ZERO);
                    return (outcome, status.code());
                }
                Ok(None) => {}
                Err(_) => break "failed",
            }
            if self.stopped() {
                break "stopped";
            }
            if started.elapsed() >= limit {
                break "timeout";
            }
            if tried.elapsed() >= self.lease / 3 {
                tried = Instant::now();
                match self.ledger(
                    "hub_beat",
                    json!({"worker": booked.worker, "fence": booked.fence}),
                ) {
                    Ok(_) => beaten = Instant::now(),
                    Err(HubError::Store(_)) if beaten.elapsed() < self.lease => {}
                    Err(_) => break "lease_lost",
                }
            }
            std::thread::sleep(self.poll);
        };
        end(child, self.grace);
        (verdict, None)
    }

    fn row_state(&self, c: &Candidate) -> String {
        self.pages("hub_status", json!({"run": c.run}))
            .ok()
            .and_then(|items| {
                items
                    .iter()
                    .find(|i| i["kind"] == "row" && i["row"] == c.row.as_str())
                    .and_then(|i| i["state"].as_str().map(str::to_string))
            })
            .unwrap_or_else(|| "unknown".to_string())
    }

    /// One pass: at most `slots` sessions, each run to its end.
    pub fn once(&self) -> HubResult<Value> {
        if let Err(refused) = self.ready_to_start() {
            if !matches!(refused.code(), "dispatch_disabled") {
                self.record("dispatch_refused", refused.to_json())?;
            }
            return Err(refused);
        }
        let _only = lock(&self.state)?;
        let candidates = self.candidates()?;
        let quota = if candidates.is_empty() {
            Vec::new()
        } else {
            self.pages("stenio_quota", json!({"refresh": self.refresh_quota}))?
        };
        let mut booked = Vec::new();
        let mut skipped = Vec::new();
        for candidate in candidates {
            if booked.len() >= self.settings.slots as usize {
                break;
            }
            // Harnesses take turns, in the declared order.
            let count = self.settings.harness.len();
            let first = booked.len() % count;
            let mut why = Vec::new();
            let mut taken = false;
            for harness in self.settings.harness.iter().cycle().skip(first).take(count) {
                if let Err(reason) = self.room(&quota, harness) {
                    why.push(format!("{}: {reason}", harness.name));
                    continue;
                }
                match self.book(candidate.clone(), harness) {
                    Ok(b) => {
                        booked.push(b);
                        taken = true;
                        break;
                    }
                    Err(e @ HubError::Refused(_)) => why.push(format!("{}: {e}", harness.name)),
                    Err(e) => return Err(e),
                }
            }
            if !taken {
                let skip = json!({"row": candidate.row, "run": candidate.run, "why": why});
                self.record("dispatch_skip", skip.clone())?;
                skipped.push(skip);
            }
        }
        let results: Vec<HubResult<Value>> = std::thread::scope(|scope| {
            booked
                .iter()
                .map(|b| scope.spawn(move || self.session(b)))
                .collect::<Vec<_>>()
                .into_iter()
                .map(|t| {
                    t.join()
                        .unwrap_or_else(|_| Err(HubError::Store("a session thread died".into())))
                })
                .collect()
        });
        let mut sessions = Vec::new();
        for result in results {
            sessions.push(result.unwrap_or_else(|e| e.to_json()));
        }
        let ok = sessions.iter().all(|s| s["outcome"] == "exited");
        Ok(json!({"ok": ok, "at": iso(now_ms()), "sessions": sessions, "skipped": skipped}))
    }

    /// What a pass would see. Starts, joins and claims nothing.
    pub fn status(&self) -> Value {
        let blocked = self.ready_to_start().err().map(|e| e.to_json());
        let rows = self.candidates().map(|c| {
            c.iter()
                .map(|c| format!("{} ({})", c.row, c.run))
                .collect::<Vec<_>>()
        });
        json!({"ok": true, "enabled": self.settings.enabled, "stopped": self.stopped(),
            "would_start": blocked.is_none(), "blocked_by": blocked,
            "harnesses": self.settings.harness.iter().map(|h| h.name.clone()).collect::<Vec<_>>(),
            "slots": self.settings.slots, "timeout_secs": self.settings.timeout_secs,
            "ready_rows": rows.unwrap_or_else(|e| vec![e.to_string()])})
    }
}

fn session_variables() -> HubResult<Vec<String>> {
    Ok(config::Config::load()?.session.env)
}

#[cfg(target_os = "linux")]
fn die_with_parent(command: &mut Command) {
    // SAFETY: prctl is async-signal-safe and touches only the child before exec.
    unsafe {
        command.pre_exec(|| {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
            Ok(())
        });
    }
}

#[cfg(not(target_os = "linux"))]
fn die_with_parent(_: &mut Command) {}

/// One pass at a time on a machine.
fn lock(state: &Path) -> HubResult<std::fs::File> {
    use std::os::fd::AsRawFd;
    let file = std::fs::create_dir_all(state)
        .and_then(|()| {
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(state.join("lock"))
        })
        .map_err(|e| HubError::Store(format!("cannot lock {}: {e}", state.display())))?;
    // SAFETY: the descriptor belongs to `file`, which outlives the lock.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(HubError::refused(
            "dispatcher_running",
            "another pass of the dispatcher is running",
            "wait for it, or `stenio dispatch stop`",
        ));
    }
    Ok(file)
}

/// Turns the stop switch on. Anyone may stop, and anyone may resume: the resume is recorded.
pub fn stop(state: &Path, reason: &str) -> HubResult<Value> {
    let file = state.join(STOP_FILE);
    std::fs::create_dir_all(state)
        .and_then(|()| std::fs::write(&file, format!("{} {reason}\n", iso(now_ms()))))
        .map_err(|e| HubError::Store(format!("cannot write {}: {e}", file.display())))?;
    Ok(json!({"ok": true, "stopped": true,
        "note": "running dispatched sessions are ended within seconds; `stenio dispatch resume --reason <why>` records the resume"}))
}

/// Turns the stop switch off. The resume is a record, not a permission: who, why, when it was
/// stopped and when it was resumed go to `resume.jsonl`, so a fleet stopped at night does not wait
/// for a terminal. `GB-754`.
pub fn resume(state: &Path, reason: &str) -> HubResult<Value> {
    let file = state.join(STOP_FILE);
    let stopped = match std::fs::read_to_string(&file) {
        Ok(raw) => raw.trim().to_string(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => {
            return Err(HubError::Store(format!(
                "cannot read {}: {e}",
                file.display()
            )));
        }
    };
    let actor = std::env::var("STENIO_WORKER")
        .ok()
        .or_else(|| std::env::var("USER").ok())
        .unwrap_or_default();
    let line = json!({"at": iso(now_ms()), "reason": reason, "actor": actor,
        "stopped": stopped, "was_stopped": !stopped.is_empty()});
    let log = state.join("resume.jsonl");
    std::fs::create_dir_all(state)
        .and_then(|()| {
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&log)
        })
        .and_then(|mut f| {
            use std::io::Write;
            writeln!(f, "{line}")
        })
        .map_err(|e| {
            HubError::Store(format!(
                "cannot record the resume in {}: {e}",
                log.display()
            ))
        })?;
    match std::fs::remove_file(&file) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(HubError::Store(format!("cannot remove the stop file: {e}")))
        }
        _ => Ok(json!({"ok": true, "stopped": false, "recorded": line})),
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "stenio dispatch",
    about = "Start headless harness sessions for ready rows (disabled until the owner enables it)",
    after_help = "Configuration: ~/.config/stenio/dispatch.toml (templates/dispatch.toml.example). Sessions run only through `stenio run`."
)]
struct DispatchArgs {
    #[arg(long, global = true, help = "Print one JSON document")]
    json: bool,
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Whether a pass would start anything, and why not; starts nothing
    Status,
    /// One pass: start sessions for ready rows and wait for them
    Once,
    /// Stop switch: end running dispatched sessions and start no new one
    Stop {
        #[arg(long, default_value = "stopped by request")]
        reason: String,
    },
    /// Turn the stop switch off; the resume is recorded, not gated on a person
    Resume {
        #[arg(long, default_value = "resumed by request")]
        reason: String,
    },
}

fn load(file: &Path) -> HubResult<Settings> {
    match std::fs::read_to_string(file) {
        Ok(raw) => Settings::parse(&raw),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Settings {
            enabled: false,
            repo: PathBuf::from("/"),
            timeout_secs: timeout_default(),
            slots: one(),
            max_used_percent: percent_default(),
            harness: Vec::new(),
        }),
        Err(e) => Err(invalid(format!("cannot read {}: {e}", file.display()))),
    }
}

fn execute(command: Cmd) -> HubResult<Value> {
    let home = home().ok_or_else(|| HubError::Store("this user has no home".to_string()))?;
    let state = home.join(STATE_DIR);
    match command {
        // The switch works whatever else is broken.
        Cmd::Stop { reason } => return stop(&state, &crate::gate::redact(&reason)),
        Cmd::Resume { reason } => return resume(&state, &crate::gate::redact(&reason)),
        _ => {}
    }
    let runner = IsolationRunner {
        engine: std::env::current_exe()
            .map_err(|e| HubError::Store(format!("cannot name this binary: {e}")))?,
    };
    let lease = Duration::from_secs(config::Config::load()?.lease.default_ttl_secs);
    let dispatcher = Dispatcher {
        settings: load(&home.join(CONFIG_FILE))?,
        state,
        db: None,
        runner: &runner,
        inside: session_variables()?
            .into_iter()
            .find(|v| std::env::var_os(v).is_some_and(|x| !x.is_empty())),
        poll: Duration::from_millis(500),
        grace: Duration::from_secs(20),
        lease,
        refresh_quota: true,
    };
    match command {
        Cmd::Once => dispatcher.once(),
        _ => Ok(dispatcher.status()),
    }
}

pub fn run_cli(argv: &[String]) -> i32 {
    let line = std::iter::once("stenio dispatch".to_string()).chain(argv.iter().cloned());
    let args = match DispatchArgs::try_parse_from(line) {
        Ok(a) => a,
        Err(e) => return crate::util::usage_exit(&e),
    };
    match execute(args.command) {
        Ok(v) => {
            let shown = if args.json {
                v.to_string()
            } else {
                serde_json::to_string_pretty(&v).unwrap_or_else(|_| v.to_string())
            };
            println!("{shown}");
            i32::from(v["ok"] == json!(false))
        }
        Err(e) => super::report_error(&e, args.json),
    }
}

pub use self_test::cases as self_test_cases;

#[path = "dispatch_test.rs"]
mod self_test;
