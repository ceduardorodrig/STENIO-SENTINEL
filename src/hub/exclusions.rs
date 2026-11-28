//! The standing exclusions (GB-476): one embedded declaration plus a host file that can only add.

use serde::Deserialize;
use std::path::PathBuf;

pub const FILE_ENV: &str = "STENIO_EXCLUSIONS";
const DEFAULTS: &str = include_str!("exclusions.toml");

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exclusion {
    pub id: String,
    pub text: String,
    /// The engine rule that enforces it, for the reader.
    #[serde(default)]
    pub rule: String,
    #[serde(default)]
    pub commands: Vec<String>,
    #[serde(default)]
    pub paths: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    exclusion: Vec<Exclusion>,
}

#[derive(Debug)]
pub struct Loaded {
    pub list: Vec<Exclusion>,
    /// What the host file contributed, or why it contributed nothing.
    pub source: String,
    /// A host file that exists but cannot be used, or a named one that is missing.
    pub problem: Option<String>,
}

fn host_file() -> Option<(PathBuf, bool)> {
    if let Some(named) = std::env::var_os(FILE_ENV) {
        return Some((PathBuf::from(named), true));
    }
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .map(|d| (d.join("stenio/exclusions.toml"), false))
}

/// The embedded list, extended with `host` (name, whether it was named, read result).
pub fn merge(host: Option<(String, bool, std::io::Result<String>)>) -> Loaded {
    let (mut list, mut problem) = match toml::from_str::<File>(DEFAULTS) {
        Ok(file) => (file.exclusion, None),
        Err(e) => (Vec::new(), Some(format!("embedded exclusions: {e}"))),
    };
    let source = match host {
        None => "no host exclusions file can be located: engine defaults only".to_string(),
        Some((name, named, read)) => match read.map(|text| toml::from_str::<File>(&text)) {
            Ok(Ok(file)) => {
                let count = file.exclusion.len();
                list.extend(file.exclusion);
                format!("{name}: {count} host exclusion(s) added")
            }
            Ok(Err(e)) => {
                problem = Some(format!("{name} is not usable: {}", e.message()));
                format!("{name} NOT APPLIED: engine defaults only")
            }
            Err(e) => {
                if named || e.kind() != std::io::ErrorKind::NotFound {
                    problem = Some(format!("{name} cannot be read: {e}"));
                }
                format!("{name} is missing or unreadable: engine defaults only")
            }
        },
    };
    Loaded {
        list,
        source,
        problem,
    }
}

pub fn load() -> Loaded {
    merge(host_file().map(|(file, named)| {
        let read = std::fs::read_to_string(&file);
        (file.display().to_string(), named, read)
    }))
}

impl Loaded {
    pub fn lines(&self) -> Vec<String> {
        self.list
            .iter()
            .map(|e| match e.rule.as_str() {
                "" => format!("{}: {}", e.id, e.text),
                rule => format!("{} [{rule}]: {}", e.id, e.text),
            })
            .collect()
    }

    /// The section `hub guide` appends.
    pub fn section(&self) -> String {
        let mut out = String::from("\n## Standing exclusions of the owner\n\n");
        for line in self.lines() {
            out.push_str(&format!("- {line}\n"));
        }
        out.push_str(&format!("\nSource: {}.\n", self.source));
        if let Some(problem) = &self.problem {
            out.push_str(&format!("PROBLEM: {problem}\n"));
        }
        out
    }
}

pub fn self_test_cases() -> Vec<(String, bool)> {
    let plain = merge(None);
    let added = merge(Some((
        "x.toml".to_string(),
        false,
        Ok("[[exclusion]]\nid = \"h\"\ntext = \"t\"\ncommands = [\"rclone purge\"]\n".to_string()),
    )));
    let missing = merge(Some((
        "gone.toml".to_string(),
        true,
        Err(std::io::ErrorKind::NotFound.into()),
    )));
    let has = |id: &str| plain.list.iter().any(|e| e.id == id);
    vec![
        (
            "exclusions: the embedded list names merge, queues and rows".to_string(),
            has("merge") && has("queues") && has("rows"),
        ),
        (
            "exclusions: a host file adds to the list".to_string(),
            added.list.len() == plain.list.len() + 1,
        ),
        (
            "exclusions: a missing named source is reported".to_string(),
            missing.problem.is_some() && missing.section().contains("PROBLEM"),
        ),
        (
            "exclusions: the guide section carries every entry".to_string(),
            plain.section().contains("## Standing exclusions")
                && plain.list.iter().all(|e| plain.section().contains(&e.text)),
        ),
    ]
}
