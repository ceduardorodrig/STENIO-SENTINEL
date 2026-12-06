//! `HERMES-RELEASE-TAG-DRIFT` (GB-707): an install that rides a release channel must carry its
//! own release tag in the clone.
//!
//! `hermes update` fetches its stable release with `--no-tags` (`hermes_cli/update_cmd.py:1885`),
//! so the checkout lands on the `vX.Y.Z` commit while `refs/tags/vX.Y.Z` stays missing. The
//! startup banner derives its version from the local tags (`hermes_cli/banner.py:227`) and then
//! printed `Hermes Agent v0.23.5 … local a6d60eda2aa6` plus a count-less `⚠ update available`
//! next to an install that `hermes update --check` called current (2026-12-06, psicopompo).
//!
//! Read-only: one `--version` of the launcher and one `git describe` in the directory it reports.

use std::process::Command;

use super::{case, opt, unreadable, verdict};
use crate::explain::RuleExplanation;

pub const RULE_ID: &str = "HERMES-RELEASE-TAG-DRIFT";

/// Channels whose checkout is expected to sit exactly on a release tag.
const RELEASE_CHANNELS: &[&str] = &["stable", "canary"];

pub const EXPLAIN: RuleExplanation = RuleExplanation {
    id: RULE_ID,
    name: "Hermes Install Lacks Its Release Tag",
    severity: "WARNING",
    tag: "harness",
    summary: "Compares the channel and version the Hermes launcher reports with `git describe --exact-match --tags HEAD` in the directory it names: an install on `stable` or `canary` whose HEAD carries no tag for that version is drift. Run as `stenio hostops hermes-release-tag [--bin PATH]`.",
    rationale: "GB-707: `hermes update` fetches its release with `--no-tags` (hermes_cli/update_cmd.py:1885), so on 2026-12-06 the checkout moved to the v0.23.6 commit while the tag stayed missing from the clone. The startup banner derives its version from the local tags, so it printed v0.23.5 with a count-less 'update available' while `hermes update --check` answered 'up to date'.",
    bad_example: "`hermes --version` → v0.23.5 · stable · local a6d60eda2aa6, and `git describe --exact-match --tags HEAD` fails",
    good_example: "`hermes --version` → v0.23.6 · stable, and `git describe --exact-match --tags HEAD` → v0.23.6",
    remediation: "`git -C <install dir> fetch --tags --force`, or the `hl-hermes-update.service.d` drop-in that runs it after every update.",
};

/// What a `hermes --version` report says about the install.
pub struct Label<'a> {
    pub version: &'a str,
    pub channel: &'a str,
    pub head: Option<&'a str>,
    pub install_dir: Option<&'a str>,
}

/// Reads the version label and the install directory out of a `hermes --version` report.
pub fn parse_report(text: &str) -> Option<Label<'_>> {
    let mut version = None;
    let mut channel = None;
    let mut head = None;
    let mut install_dir = None;
    for raw in text.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("Hermes Agent v") {
            version = rest.split_whitespace().next();
            for part in rest.split('·').map(str::trim) {
                if RELEASE_CHANNELS.contains(&part) || part == "main" {
                    channel = Some(part);
                } else if let Some(sha) = part.strip_prefix("local ") {
                    head = Some(sha.trim());
                }
            }
        } else if let Some(dir) = line.strip_prefix("Install directory:") {
            install_dir = Some(dir.trim());
        }
    }
    Some(Label {
        version: version?,
        channel: channel?,
        head,
        install_dir,
    })
}

/// The finding when none of the exact tags on HEAD (`tags`, empty when HEAD carries none) names
/// the version the install reports. A channel that is not a release channel is never judged.
pub fn drift(channel: &str, version: &str, tags: &[String]) -> Option<String> {
    if !RELEASE_CHANNELS.contains(&channel) {
        return None;
    }
    let want = format!("v{version}");
    if tags.iter().any(|tag| tag.ends_with(&want)) {
        return None;
    }
    Some(match tags.first() {
        Some(found) => format!(
            "HEAD is tagged {found} but the install reports {want}: the release tag of this build is missing from the clone, so a newer release reads as the previous one"
        ),
        None => format!(
            "HEAD carries no release tag while the install reports {want} on the {channel} channel: refs/tags/{want} is missing from the clone, so the banner shows the previous release and a count-less 'update available'"
        ),
    })
}

/// Whole trimmed output of a shell command; `None` when it cannot run or exits non-zero.
fn run(command: &str) -> Option<String> {
    let out = Command::new("sh").args(["-c", command]).output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Version, channel, install directory and exact tag on HEAD for the install `bin` reports.
pub struct Install {
    pub version: String,
    pub channel: String,
    pub dir: String,
    pub head: Option<String>,
    pub tags: Vec<String>,
}

impl Install {
    /// `directory (commit)` for a verdict line.
    fn subject(&self) -> String {
        match &self.head {
            Some(head) => format!("{} ({head})", self.dir),
            None => self.dir.clone(),
        }
    }
}

pub fn inspect(bin: &str) -> Result<Install, String> {
    let report = run(&format!("{bin} --version")).ok_or_else(|| {
        format!("`{bin} --version` did not answer: the launcher is missing or broken")
    })?;
    let label =
        parse_report(&report).ok_or_else(|| "the launcher printed no version label".to_string())?;
    let dir = label
        .install_dir
        .ok_or_else(|| "the launcher printed no install directory".to_string())?
        .to_string();
    let tags = run(&format!(
        "git -C {dir} describe --exact-match --tags --abbrev=0 HEAD"
    ))
    .map(|out| {
        out.lines()
            .map(|line| line.trim().to_string())
            .filter(|line| !line.is_empty())
            .collect()
    })
    .unwrap_or_default();
    Ok(Install {
        version: label.version.to_string(),
        channel: label.channel.to_string(),
        dir,
        head: label.head.map(str::to_string),
        tags,
    })
}

pub fn run_cli(args: &[String]) -> i32 {
    let home = std::env::var("HOME").unwrap_or_default();
    let bin = opt(args, "--bin").unwrap_or_else(|| format!("{home}/.local/bin/hermes"));
    let install = match inspect(&bin) {
        Ok(found) => found,
        Err(why) => return unreadable(RULE_ID, why),
    };
    let found: Vec<String> = drift(&install.channel, &install.version, &install.tags)
        .into_iter()
        .collect();
    verdict(RULE_ID, &install.subject(), 1, &found)
}

pub fn self_test_cases() -> Vec<(String, bool)> {
    vec![
        case(
            "hermes-release-tag: an untagged stable HEAD fires",
            drift("stable", "0.23.5", &[]).is_some(),
        ),
        case(
            "hermes-release-tag: a stable HEAD on its own tag is clean",
            drift("stable", "0.23.6", &["v0.23.6".to_string()]).is_none(),
        ),
        case(
            "hermes-release-tag: a canary tag carrying the version is clean",
            drift(
                "canary",
                "0.23.6",
                &["canary.20261206T064525Z-v0.23.6".to_string()],
            )
            .is_none(),
        ),
        case(
            "hermes-release-tag: a tag of another release still fires",
            drift("stable", "0.23.6", &["v0.22.1".to_string()]).is_some(),
        ),
        case(
            "hermes-release-tag: one of several tags naming the version is enough",
            drift(
                "stable",
                "0.23.6",
                &["rc.5-v0.23.6".to_string(), "v0.23.6".to_string()],
            )
            .is_none(),
        ),
        case(
            "hermes-release-tag: a checkout on main is never judged",
            drift("main", "0.23.6", &[]).is_none(),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPORT: &str = "Hermes Agent v0.23.6 (2026.9.24) · stable · local a6d60eda2aa6\n\
Install directory: /home/edu/.hermes/hermes-agent\n\
Install method: git\n";

    #[test]
    fn parses_the_version_label_of_the_launcher() {
        let label = parse_report(REPORT);
        assert!(label.is_some());
        if let Some(label) = label {
            assert_eq!(label.version, "0.23.6");
            assert_eq!(label.channel, "stable");
            assert_eq!(label.head, Some("a6d60eda2aa6"));
            assert_eq!(label.install_dir, Some("/home/edu/.hermes/hermes-agent"));
        }
    }

    #[test]
    fn a_main_checkout_carries_no_channel_and_is_unjudged() {
        assert!(parse_report("Hermes Agent v0.23.6 (2026.9.24) · upstream abc123\n").is_none());
        assert!(drift("main", "0.23.6", &[]).is_none());
    }

    #[test]
    fn the_message_names_the_missing_tag() {
        let found = drift("stable", "0.23.6", &[]).unwrap_or_default();
        assert!(found.contains("refs/tags/v0.23.6"));
        let mismatched = drift("stable", "0.23.6", &["v0.23.5".to_string()]).unwrap_or_default();
        assert!(mismatched.contains("v0.23.5") && mismatched.contains("v0.23.6"));
    }
}
