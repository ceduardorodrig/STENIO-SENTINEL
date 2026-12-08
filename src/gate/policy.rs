//! The declared list (`policy.toml`, embedded) plus a host file that can only add to it.

use serde::Deserialize;
use std::path::PathBuf;

use crate::hub::exclusions::Exclusion;

pub const DEFAULTS: &str = include_str!("policy.toml");

/// How a host applies the declared list.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Record every match and let it run; only `AUDIT_FLOOR` stays refused unless the host
    /// removes it. This is the default, so a host that names nothing still keeps its trace.
    #[default]
    Audit,
    /// Deny every match, as the list reads.
    Enforce,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Audit => "audit",
            Mode::Enforce => "enforce",
        }
    }
}

/// The rule an audit never covers unless the host rewrites its own `deny_rules`: the record is
/// written by the thing being changed, so an audit an agent can edit is not an audit.
pub const AUDIT_FLOOR: &str = "GATE-TRUST";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub why: String,
    /// The action is allowed to a caller that holds a release or deploy lease.
    #[serde(default)]
    pub lease: bool,
    #[serde(default)]
    pub commands: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Paths {
    /// Declared by the host file only.
    #[serde(default)]
    pub small_hosts: Vec<String>,
    /// Repositories (`owner/name`) agents may merge into. Declared by the host file only.
    #[serde(default)]
    pub merge_allowed: Vec<String>,
    #[serde(default)]
    pub protected_trees: Vec<String>,
    #[serde(default)]
    pub protected_roots: Vec<String>,
    #[serde(default)]
    pub guard_files: Vec<String>,
    /// Stenio operational settings an agent may edit: the write proceeds and is recorded, while
    /// removal and every other guard file stay denied (owner decision, 2026-11-29). The host file
    /// cannot declare these, so it cannot widen the relaxation.
    #[serde(default)]
    pub settings_files: Vec<String>,
    #[serde(default)]
    pub scratch: Vec<String>,
    #[serde(default)]
    pub secret_files: Vec<String>,
    #[serde(default)]
    pub secret_exempt: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(rename = "rule")]
    pub rules: Vec<Rule>,
    pub paths: Paths,
    /// The host file was not fully read: a protected place may be missing.
    #[serde(skip)]
    pub incomplete: bool,
    /// Where the owner signer file is looked for; set by the hook, empty otherwise.
    #[serde(skip)]
    pub trust: crate::hub::signers::Trust,
    /// The standing exclusions the gate enforces.
    #[serde(skip)]
    pub exclusions: Vec<Exclusion>,
    /// How this host applies the list: `audit` unless the host file says `enforce`.
    #[serde(skip)]
    pub mode: Mode,
    /// Rules this host allows although the mode enforces them.
    #[serde(skip)]
    pub allow_rules: Vec<String>,
    /// Rules this host keeps enforced although the mode audits them.
    #[serde(skip)]
    pub deny_rules: Vec<String>,
}

/// What a host may declare. Nothing here can remove an entry of the embedded list.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Host {
    pub audit_dir: Option<String>,
    /// `audit` (the default) or `enforce`; absent means `audit`.
    pub mode: Option<Mode>,
    /// Rules to allow even under `enforce`.
    #[serde(default)]
    pub allow_rules: Vec<String>,
    /// Rules to keep enforced even under `audit`; absent means `[AUDIT_FLOOR]`.
    pub deny_rules: Option<Vec<String>>,
    #[serde(default)]
    pub protected_trees: Vec<String>,
    #[serde(default)]
    pub protected_roots: Vec<String>,
    #[serde(default)]
    pub guard_files: Vec<String>,
    #[serde(default)]
    pub secret_files: Vec<String>,
    /// Hosts too small for an unbounded scan.
    #[serde(default)]
    pub small_hosts: Vec<String>,
    /// Repositories (`owner/name`) agents may merge into.
    #[serde(default)]
    pub merge_allowed: Vec<String>,
    /// What of the file could not be used.
    #[serde(skip)]
    pub problems: Vec<String>,
}

impl Policy {
    pub fn embedded() -> Result<Policy, String> {
        toml::from_str(DEFAULTS).map_err(|e| format!("embedded gate policy: {e}"))
    }

    pub fn with_host(mut self, host: &Host) -> Policy {
        let p = &mut self.paths;
        p.protected_trees.extend(host.protected_trees.clone());
        p.protected_roots.extend(host.protected_roots.clone());
        p.guard_files.extend(host.guard_files.clone());
        p.secret_files.extend(host.secret_files.clone());
        p.small_hosts.extend(host.small_hosts.clone());
        p.merge_allowed.extend(host.merge_allowed.clone());
        // A host file that does not parse says nothing about the owner's intent, so it cannot
        // be read as "audit": the safe reading of "none of it applies" is that nothing was
        // granted, and the gate stays as strict as the list. A readable file that simply omits
        // `mode` is a different thing — that one is the documented audit default.
        let mode = if host.problems.is_empty() {
            host.mode.unwrap_or_default()
        } else {
            Mode::Enforce
        };
        self.mode = mode;
        self.allow_rules = host.allow_rules.clone();
        self.deny_rules = host.deny_rules.clone().unwrap_or_else(|| {
            // Defaulting to the floor is the owner's one line to change, and it is why an
            // audit still means something: the rule that edits the auditor stays refused.
            if mode == Mode::Audit {
                vec![AUDIT_FLOOR.to_string()]
            } else {
                Vec::new()
            }
        });
        self.incomplete = !host.problems.is_empty();
        self
    }

    /// Whether a rule the judge matched ends the call. `deny_rules` wins over `allow_rules`, so
    /// a host can audit everything but one rule, or enforce everything but one.
    pub fn enforces(&self, rule: &str) -> bool {
        if self.deny_rules.iter().any(|r| r == rule) {
            return true;
        }
        if self.allow_rules.iter().any(|r| r == rule) {
            return false;
        }
        self.mode == Mode::Enforce
    }

    pub fn why(&self, id: &str) -> &str {
        self.rules
            .iter()
            .find(|r| r.id == id)
            .map_or("listed action", |r| r.why.as_str())
    }
}

fn config_dir() -> Option<PathBuf> {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .map(|d| d.join("stenio"))
}

/// Reads the host file text. A file with a mistake keeps every entry that can be used, since
/// the file can only add protections, and names what was lost.
pub fn parse_host(name: &str, text: &str) -> Host {
    let error = match toml::from_str::<Host>(text) {
        Ok(host) => return host,
        Err(e) => e,
    };
    let mut host = Host::default();
    let mut lost = Vec::new();
    match toml::from_str::<toml::Table>(text) {
        Err(_) => lost.push(format!(
            "{name} is not valid TOML, none of it applies: {}",
            error.message()
        )),
        Ok(table) => {
            for (key, value) in table {
                let list = value.as_array().and_then(|a| {
                    a.iter()
                        .map(|v| v.as_str().map(str::to_string))
                        .collect::<Option<Vec<_>>>()
                });
                let slot = match key.as_str() {
                    "protected_trees" => Some(&mut host.protected_trees),
                    "protected_roots" => Some(&mut host.protected_roots),
                    "guard_files" => Some(&mut host.guard_files),
                    "secret_files" => Some(&mut host.secret_files),
                    "small_hosts" => Some(&mut host.small_hosts),
                    "merge_allowed" => Some(&mut host.merge_allowed),
                    "allow_rules" => Some(&mut host.allow_rules),
                    _ => None,
                };
                if let Some(slot) = slot {
                    match list {
                        Some(list) => *slot = list,
                        None => lost.push(format!(
                            "{name}: the key `{key}` is not a list of strings and was not applied"
                        )),
                    }
                    continue;
                }
                match (key.as_str(), value.as_str()) {
                    ("audit_dir", Some(dir)) => host.audit_dir = Some(dir.to_string()),
                    ("mode", Some("audit")) => host.mode = Some(Mode::Audit),
                    ("mode", Some("enforce")) => host.mode = Some(Mode::Enforce),
                    ("deny_rules", _) => match list {
                        Some(list) => host.deny_rules = Some(list),
                        None => lost.push(format!(
                            "{name}: the key `deny_rules` is not a list of strings and was not applied"
                        )),
                    },
                    _ => lost.push(format!(
                        "{name}: the key `{key}` is unknown or of the wrong type and was not applied"
                    )),
                }
            }
        }
    }
    if lost.is_empty() {
        lost.push(format!("{name}: {}", error.message()));
    }
    host.problems = lost;
    host
}

/// The host file. What cannot be used is reported; the embedded list always applies.
pub fn host() -> Host {
    let Some(file) = config_dir().map(|d| d.join("gate.toml")) else {
        return Host::default();
    };
    let name = file.display().to_string();
    let host = match std::fs::read_to_string(&file) {
        Ok(text) => parse_host(&name, &text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Host::default(),
        Err(e) => Host {
            problems: vec![format!("{name} cannot be read: {e}")],
            ..Host::default()
        },
    };
    for problem in &host.problems {
        eprintln!("stenio gate: {problem}");
    }
    host
}
