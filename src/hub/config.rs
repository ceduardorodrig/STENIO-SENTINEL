//! Where the ledger lives and the tunable policy. No host, path or account is fixed in code:
//! paths come from the environment or the XDG base directories, policy from one declaration.

use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use super::schema;
use super::{HubError, HubResult};

pub const DB_ENV: &str = "STENIO_HUB_DB";
pub const CONFIG_ENV: &str = "STENIO_HUB_CONFIG";
pub const WORKER_ENV: &str = "STENIO_HUB_WORKER";
const DEFAULTS: &str = include_str!("defaults.toml");

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub lease: Lease,
    pub fleet: Fleet,
    pub quota: QuotaPolicy,
    #[serde(default)]
    pub accounts: BTreeMap<String, String>,
    #[serde(default)]
    pub session: Session,
    #[serde(default)]
    pub backup: Backup,
    #[serde(default)]
    pub attempts: Attempts,
    #[serde(default)]
    pub merge: MergePolicy,
    #[serde(default)]
    pub review: Review,
}

/// How long a row handed back as `done` may wait for the receipt that closes it before `hub
/// status` reports it (`review_overdue`). A row in that window is final for a claim and open for
/// the receipt of any worker; the report is what keeps it from waiting for ever.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    pub max_unclosed_secs: u64,
}

impl Default for Review {
    fn default() -> Self {
        Review {
            max_unclosed_secs: 48 * 3600,
        }
    }
}

/// How `hub merge` treats the blind diff-review (Goldfish) receipt of a pull request.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergePolicy {
    /// Refuse a pull request that has no passing `pr-diff` receipt for its exact head. A receipt
    /// that exists is always judged, required or not, so an old or failed review never passes.
    #[serde(default)]
    pub require_diff_review: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attempts {
    /// Expired or failed attempts after which a row needs the owner.
    pub limit: u32,
    /// Claims given up without a result, plus blocked hand-backs, after which a row needs the
    /// owner.
    #[serde(default = "churn_limit")]
    pub churn: u32,
}

fn churn_limit() -> u32 {
    6
}

impl Default for Attempts {
    fn default() -> Self {
        Attempts {
            limit: 3,
            churn: churn_limit(),
        }
    }
}

/// Where a harness exposes its session id, to its shell commands and to its hooks.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Session {
    pub env: Vec<String>,
    pub fields: Vec<String>,
    /// Payload fields that name the sub-agent inside a session.
    #[serde(default = "agent_fields")]
    pub agent_fields: Vec<String>,
    /// The one variable of each listed harness.
    #[serde(default)]
    pub harness: BTreeMap<String, String>,
}

fn agent_fields() -> Vec<String> {
    vec!["agent_id".to_string()]
}

impl Default for Session {
    fn default() -> Self {
        // An override without this section keeps the embedded declaration's behaviour.
        // The embedded declaration has the section, so this cannot recurse.
        Config::embedded().map_or_else(
            |_| Session {
                env: Vec::new(),
                fields: Vec::new(),
                agent_fields: agent_fields(),
                harness: BTreeMap::new(),
            },
            |c| c.session,
        )
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Backup {
    pub max_age_secs: u64,
}

impl Default for Backup {
    fn default() -> Self {
        Backup {
            max_age_secs: 26 * 3600,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lease {
    pub default_ttl_secs: u64,
    pub max_ttl_secs: u64,
    pub hook_beat_min_secs: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fleet {
    pub ceiling: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaPolicy {
    pub fresh_secs: u64,
    pub stop_percent: f64,
    pub throttle_percent: f64,
    pub throttle_workers: u32,
    pub unknown_workers: u32,
    pub resume_margin_secs: u64,
    pub command_timeout_secs: u64,
    /// From this percentage a claim answers with a warning.
    #[serde(default = "advisory_percent")]
    pub advisory_percent: f64,
    #[serde(default)]
    pub source: Vec<QuotaSource>,
    #[serde(default)]
    pub limit: Vec<QuotaLimit>,
}

fn advisory_percent() -> f64 {
    80.0
}

/// Limits of one account, or of one window of it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaLimit {
    pub account: String,
    pub window: Option<String>,
    pub stop_percent: Option<f64>,
    pub advisory_percent: Option<f64>,
}

impl QuotaPolicy {
    /// `(stop, advisory)` of a window: its own entry, else the account's, else the general value.
    pub fn limits(&self, account: &str, window: &str) -> (f64, f64) {
        let find = |window: Option<&str>, pick: fn(&QuotaLimit) -> Option<f64>| {
            self.limit
                .iter()
                .filter(|l| l.account == account && l.window.as_deref() == window)
                .find_map(pick)
        };
        let value = |pick: fn(&QuotaLimit) -> Option<f64>, general: f64| {
            find(Some(window), pick)
                .or_else(|| find(None, pick))
                .unwrap_or(general)
        };
        (
            value(|l| l.stop_percent, self.stop_percent),
            value(|l| l.advisory_percent, self.advisory_percent),
        )
    }

    /// One line per value in force, for `config show`.
    pub fn describe(&self, source: &str) -> String {
        let mut out = String::new();
        for (key, value) in [
            ("stop_percent", self.stop_percent),
            ("advisory_percent", self.advisory_percent),
            ("throttle_percent", self.throttle_percent),
            ("throttle_workers", f64::from(self.throttle_workers)),
            ("unknown_workers", f64::from(self.unknown_workers)),
        ] {
            out.push_str(&format!("hub.quota.{key} = {value}  [applied; {source}]\n"));
        }
        for (n, l) in self.limit.iter().enumerate() {
            out.push_str(&format!(
                "hub.quota.limit.{n} = account {} window {} stop {:?} advisory {:?}  [applied; {source}]\n",
                l.account,
                l.window.as_deref().unwrap_or("every"),
                l.stop_percent,
                l.advisory_percent
            ));
        }
        out
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaSource {
    pub account: String,
    pub command: Vec<String>,
}

impl Config {
    /// Parse a settings declaration. `read` is the file the text came from; every parse error
    /// names it, and a file that holds the client declaration says what it looks like and which
    /// settings file was wanted.
    fn parse_file(text: &str, read: &Path, wanted: &Path) -> HubResult<Self> {
        if let Some(said) = schema::mismatch(text, schema::Kind::Settings, wanted) {
            return Err(HubError::Usage(format!(
                "invalid hub configuration {}: {said}",
                read.display()
            )));
        }
        toml::from_str(text).map_err(|e| {
            HubError::Usage(format!("invalid hub configuration {}: {e}", read.display()))
        })
    }

    /// The declaration shipped inside the engine.
    pub fn embedded() -> HubResult<Self> {
        toml::from_str(DEFAULTS)
            .map_err(|e| HubError::Usage(format!("invalid embedded hub configuration: {e}")))
    }

    /// The host override when one exists, else the embedded declaration. An override that is
    /// named but unreadable is an error: silently using other limits would be a bypass.
    fn from_file(path: &Path) -> HubResult<Self> {
        let text = std::fs::read_to_string(path).map_err(|e| {
            HubError::Usage(format!(
                "cannot read hub configuration {}: {e}",
                path.display()
            ))
        })?;
        let mut loaded = Self::parse_file(&text, path, &Self::documented_file())?;
        loaded.floor(&Self::embedded()?);
        Ok(loaded)
    }

    pub fn load() -> HubResult<Self> {
        match Self::resolve_settings(Self::named_override()?, Self::documented_paths(), false)? {
            Some(path) => Self::from_file(&path),
            None => Self::embedded(),
        }
    }

    /// The file `load` takes, for a caller that reports where a value came from.
    pub fn override_file() -> Option<PathBuf> {
        Self::resolve_settings(
            Self::named_override().ok()?,
            Self::documented_paths(),
            false,
        )
        .ok()
        .flatten()
    }

    /// Where `hub.toml` lives when no override names it: the XDG file, then the system one.
    fn documented_paths() -> Vec<PathBuf> {
        let mut out = Vec::new();
        if let Some(dir) = xdg("XDG_CONFIG_HOME", ".config") {
            out.push(dir.join("stenio/hub.toml"));
        }
        out.push(PathBuf::from("/etc/stenio/hub.toml"));
        out
    }

    fn documented_file() -> PathBuf {
        Self::documented_paths()
            .into_iter()
            .next()
            .unwrap_or_else(|| PathBuf::from("/etc/stenio/hub.toml"))
    }

    /// The override named by the environment, read once: the path and its text. A named file
    /// that does not exist is reported as a missing settings file, not as a parse failure.
    fn named_override() -> HubResult<Option<(PathBuf, String)>> {
        let Some(path) = env_path(CONFIG_ENV) else {
            return Ok(None);
        };
        match std::fs::read_to_string(&path) {
            Ok(text) => Ok(Some((path, text))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(HubError::Usage(format!(
                "settings file not found at {}",
                path.display()
            ))),
            Err(e) => Err(HubError::Usage(format!(
                "cannot read hub configuration {}: {e}",
                path.display()
            ))),
        }
    }

    /// The settings file a read takes: the override only when it holds the settings schema, else
    /// the documented file on this host. A client declaration never substitutes for settings.
    /// When `refuse_missing` is set and the override was a client config with no settings file
    /// beside it, the error names the settings file that is missing instead of a schema error.
    fn resolve_settings(
        named: Option<(PathBuf, String)>,
        documented: Vec<PathBuf>,
        refuse_missing: bool,
    ) -> HubResult<Option<PathBuf>> {
        let named_path = named.as_ref().map(|(path, _)| path.clone());
        if let Some((path, text)) = named
            && schema::looks_like(&text) != Some(schema::Kind::Client)
        {
            return Ok(Some(path));
        }
        if let Some(found) = documented.iter().find(|path| path.is_file()) {
            return Ok(Some(found.clone()));
        }
        match named_path {
            Some(_) if refuse_missing => {
                let expected = documented
                    .first()
                    .cloned()
                    .unwrap_or_else(|| PathBuf::from("/etc/stenio/hub.toml"));
                Err(HubError::Usage(format!(
                    "settings file not found at {}",
                    expected.display()
                )))
            }
            _ => Ok(None),
        }
    }

    /// `hub merge` resolves its policy explicitly before touching the forge: the client config in
    /// the environment is never parsed as settings, and a missing settings file is named.
    pub fn check_for_merge() -> HubResult<()> {
        match Self::resolve_settings(Self::named_override()?, Self::documented_paths(), true)? {
            Some(path) => Self::from_file(&path).map(|_| ()),
            None => Ok(()),
        }
    }

    /// An override may tighten the shipped limits and add session variables, never loosen them:
    /// the caller chooses the file.
    fn floor(&mut self, shipped: &Config) {
        let q = &mut self.quota;
        q.stop_percent = q.stop_percent.min(shipped.quota.stop_percent);
        q.advisory_percent = q.advisory_percent.min(shipped.quota.advisory_percent);
        q.throttle_workers = q.throttle_workers.min(shipped.quota.throttle_workers);
        q.unknown_workers = q.unknown_workers.min(shipped.quota.unknown_workers);
        for limit in &mut q.limit {
            limit.stop_percent = limit
                .stop_percent
                .map(|v| v.min(shipped.quota.stop_percent));
        }
        self.fleet.ceiling = self.fleet.ceiling.min(shipped.fleet.ceiling);
        self.attempts.churn = self.attempts.churn.min(shipped.attempts.churn);
        for name in &shipped.session.env {
            if !self.session.env.contains(name) {
                self.session.env.push(name.clone());
            }
        }
    }

    /// Whether the configuration names `account`. A label only a caller names is not one.
    pub fn declares_account(&self, account: &str) -> bool {
        self.accounts.values().any(|a| a == account)
            || self.quota.source.iter().any(|s| s.account == account)
            || self.quota.limit.iter().any(|l| l.account == account)
    }

    pub fn account_of(&self, harness: &str) -> String {
        self.accounts
            .get(harness)
            .cloned()
            .unwrap_or_else(|| harness.to_string())
    }
}

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// An XDG base directory: the variable when absolute, else `$HOME/<fallback>`.
fn xdg(variable: &str, fallback: &str) -> Option<PathBuf> {
    env_path(variable)
        .filter(|p| p.is_absolute())
        .or_else(|| env_path("HOME").map(|h| h.join(fallback)))
}

/// `STENIO_HUB_DB`, else `$XDG_STATE_HOME/stenio/hub.db`.
pub fn db_path() -> HubResult<PathBuf> {
    env_path(DB_ENV)
        .or_else(|| xdg("XDG_STATE_HOME", ".local/state").map(|d| d.join("stenio/hub.db")))
        .ok_or_else(|| {
            HubError::Store(format!(
                "no ledger location: set {DB_ENV}, XDG_STATE_HOME or HOME"
            ))
        })
}

/// The vault or repository that holds the queues: the explicit path, else the nearest ancestor of
/// the current directory with at least one declared queue. There is no built-in fallback.
pub fn discover_root(given: Option<&Path>) -> Option<PathBuf> {
    let start = match given {
        Some(p) => p.to_path_buf(),
        None => std::env::current_dir().ok()?,
    };
    let start = start.canonicalize().ok()?;
    start
        .ancestors()
        .find(|a| !crate::backlog::queue_index::present_queues(a).is_empty())
        .map(Path::to_path_buf)
}

/// The worker id from the argument, else from `STENIO_HUB_WORKER`.
pub fn worker_or_env(given: Option<&str>) -> Option<String> {
    given
        .map(str::to_string)
        .or_else(|| std::env::var(WORKER_ENV).ok())
        .filter(|w| !w.trim().is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLIENT: &str =
        "url = \"https://ledger.example\"\ntoken_file = \"~/.config/stenio/hub.token\"\n";

    fn said(result: HubResult<Config>) -> String {
        result.err().map(|e| e.to_string()).unwrap_or_default()
    }

    #[test]
    fn a_client_config_fed_to_the_settings_loader_names_both_files() {
        let read = Path::new("/tmp/probe/hub-remote.toml");
        let wanted = Path::new("/home/e/.config/stenio/hub.toml");
        let text = said(Config::parse_file(CLIENT, read, wanted));
        assert!(
            text.contains("this looks like the hub client config (url/token_file)"),
            "{text}"
        );
        assert!(text.contains(&read.display().to_string()), "{text}");
        assert!(text.contains(&wanted.display().to_string()), "{text}");
    }

    #[test]
    fn a_settings_parse_error_names_the_file_it_read() {
        let read = Path::new("/home/e/.config/stenio/hub.toml");
        let text = said(Config::parse_file("lease = 1\n", read, read));
        assert!(text.contains(&read.display().to_string()), "{text}");
        assert!(!text.contains("url/token_file"), "{text}");
    }

    #[test]
    fn a_client_override_with_no_settings_file_is_named_only_when_required() {
        let named = Some((
            PathBuf::from("/home/e/.config/stenio/hub.toml"),
            CLIENT.to_string(),
        ));
        let documented = vec![PathBuf::from("/tmp/probe/absent-hub.toml")];
        let strict = Config::resolve_settings(named.clone(), documented.clone(), true)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(
            strict.contains("settings file not found at /tmp/probe/absent-hub.toml"),
            "{strict}"
        );
        let lenient = Config::resolve_settings(named, documented, false)
            .ok()
            .flatten();
        assert_eq!(lenient, None);
    }

    #[test]
    fn a_client_override_yields_to_the_documented_settings_file() {
        let named = Some((
            PathBuf::from("/home/e/.config/stenio/hub.toml"),
            CLIENT.to_string(),
        ));
        let existing = std::env::current_exe().unwrap_or_default();
        let chosen = Config::resolve_settings(named, vec![existing.clone()], true)
            .ok()
            .flatten();
        assert_eq!(chosen, Some(existing));
    }
}
