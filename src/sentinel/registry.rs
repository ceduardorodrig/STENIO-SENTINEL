//! The intent half of the picture (`locations.toml`): what must be observed and where. It never
//! limits what discovery finds, and it holds every private fact so that the engine holds none.

use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const FILE: &str = "locations.toml";
pub const ENV: &str = "STENIO_LOCATIONS";
const DEFAULT_MAX_AGE_MINUTES: u64 = 30;

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Registry {
    /// A snapshot older than this says nothing about the present.
    pub max_age_minutes: Option<u64>,
    /// Disk or memory use above this is a finding; without it the use is not judged.
    pub max_used_percent: Option<u8>,
    /// Root of the per-host config backup mirror (optional; overrides default discovery).
    pub config_mirror: Option<PathBuf>,
    pub receipt_dirs: Vec<PathBuf>,
    #[serde(rename = "receipt")]
    pub receipts: Vec<Receipt>,
    #[serde(rename = "host")]
    pub hosts: Vec<Host>,
    /// Per host name.
    pub roots: BTreeMap<String, Roots>,
    #[serde(rename = "duplicate_ok")]
    pub duplicates: Vec<DuplicateOk>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub name: String,
    pub max_age_hours: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Host {
    pub name: String,
    /// Reason for which this host may stay unobserved until `until`.
    pub offline_ok: Option<String>,
    /// `YYYY-MM-DD`; a waiver without a date waives nothing.
    pub until: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Roots {
    pub repos: Vec<PathBuf>,
    /// Directories whose checkouts are temporary work, never a second canonical checkout.
    pub workdirs: Vec<PathBuf>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DuplicateOk {
    pub remote: String,
    pub reason: String,
}

impl Registry {
    pub fn max_age_minutes(&self) -> u64 {
        self.max_age_minutes.unwrap_or(DEFAULT_MAX_AGE_MINUTES)
    }

    pub fn roots_of(&self, host: &str) -> Option<&Roots> {
        self.roots
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(host))
            .map(|(_, roots)| roots)
    }

    /// The reason of a waiver that is still valid on `today` (`YYYY-MM-DD`).
    pub fn waiver(&self, host: &str, today: &str) -> Option<String> {
        let entry = self
            .hosts
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(host))?;
        let until = entry.until.as_deref()?;
        chrono::NaiveDate::parse_from_str(until, "%Y-%m-%d").ok()?;
        if until < today {
            return None;
        }
        Some(format!("{} (until {until})", entry.offline_ok.as_deref()?))
    }
}

/// The registry to use: the given file, `$STENIO_LOCATIONS`, `governance/locations.toml` of a
/// directory at or above `near`, then the user configuration. `Ok(None)` when none exists; a file
/// that was named or found and cannot be read or parsed is an error.
pub fn load(given: Option<&Path>, near: &Path) -> Result<Option<Registry>, String> {
    let named = given
        .map(Path::to_path_buf)
        .or_else(|| std::env::var_os(ENV).map(PathBuf::from));
    let found = named.or_else(|| {
        let near = near.canonicalize().unwrap_or_else(|_| near.to_path_buf());
        near.ancestors()
            .map(|a| a.join("governance").join(FILE))
            .chain(
                std::env::var_os("HOME")
                    .map(|h| PathBuf::from(h).join(".config/stenio").join(FILE)),
            )
            .find(|p| p.is_file())
    });
    let Some(path) = found else {
        return Ok(None);
    };
    let fail = |cause: String| format!("location registry {}: {cause}", path.display());
    let content = std::fs::read_to_string(&path).map_err(|e| fail(e.to_string()))?;
    toml::from_str(&content)
        .map(Some)
        // The parser's message quotes the file; only its first line is kept.
        .map_err(|e| fail(e.message().to_string()))
}
