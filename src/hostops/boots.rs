//! `BOOT-ABRUPT-END-AUDIT` (GB-155): boots that ended without a clean shutdown record.

use chrono::{DateTime, FixedOffset};

use super::{case, host_arg, host_run, opt, unreadable, verdict};
use crate::explain::RuleExplanation;

pub const RULE_ID: &str = "BOOT-ABRUPT-END-AUDIT";

pub const EXPLAIN: RuleExplanation = RuleExplanation {
    id: RULE_ID,
    name: "Boot Ended Without A Clean Shutdown",
    severity: "ERROR",
    tag: "homelab",
    summary: "`stenio hostops boots --host H [--since YYYY-MM-DD]` pairs the `reboot` and `shutdown` records of `last -x --time-format iso`: a boot with no shutdown record before the next boot ended abruptly. Prints boot time, uptime bound and the last journal line (`journalctl -b <boot id> -n 1` when the journal still holds that boot). A running boot is not an abrupt end. Exit 0 when every completed boot ended cleanly, 1 otherwise.",
    rationale: "GB-155: telling a power cut from a hang on kuaray needed 34 wtmp boots paired by hand; 6 of the last 7 since 2026-10-04 were abrupt.",
    bad_example: "reboot 10-05 ... (no shutdown record) reboot 10-06",
    good_example: "reboot 10-05 ... shutdown 10-06 02:00 ... reboot 10-06 02:01",
    remediation: "Read the last journal lines of the listed boot; check power and hardware.",
};

type When = DateTime<FixedOffset>;

/// One boot the journal still knows (`journalctl --list-boots --output=json`).
///
/// `first`/`last` are the first and last entry times in microseconds since the Unix epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalBoot {
    pub id: String,
    pub first: i64,
    pub last: i64,
}

/// Classifies one `last -x` line: `Some(true)` for a boot, `Some(false)` for a shutdown.
fn record_kind(line: &str) -> Option<bool> {
    let head = line.split_whitespace().next()?;
    match head {
        "reboot" => Some(true),
        "shutdown" => Some(false),
        // `last -x` writes the shutdown record as `shutdown system down`; keep the test on the
        // words as well, so a reformatted record is still recognised as a clean end.
        _ if line.contains("system down") => Some(false),
        _ => None,
    }
}

/// Parses `last -x --time-format iso` into (boot starts, shutdown times), both sorted.
pub fn parse_last(text: &str) -> (Vec<When>, Vec<When>) {
    let mut boots = Vec::new();
    let mut downs = Vec::new();
    for line in text.lines() {
        let Some(is_boot) = record_kind(line) else {
            continue;
        };
        let Some(time) = line
            .split_whitespace()
            .find_map(|w| DateTime::parse_from_rfc3339(w).ok())
        else {
            continue;
        };
        if is_boot {
            boots.push(time);
        } else {
            downs.push(time);
        }
    }
    boots.sort();
    (boots, downs)
}

/// (boot start, next boot start) of every boot that ended without a shutdown record.
pub fn abrupt(last: &str) -> (Vec<(When, When)>, usize) {
    let (boots, downs) = parse_last(last);
    let found = boots
        .windows(2)
        .filter(|w| !downs.iter().any(|d| *d >= w[0] && *d <= w[1]))
        .map(|w| (w[0], w[1]))
        .collect();
    (found, boots.len())
}

/// A boot id is exactly the 32 hex characters the kernel writes, so it is safe to interpolate
/// into the fixed `journalctl` command.
fn is_boot_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Parses the JSON lines of `journalctl --list-boots --output=json`.
pub fn parse_journal_boots(text: &str) -> Vec<JournalBoot> {
    text.lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter_map(|v| {
            let id = v.get("boot_id")?.as_str()?;
            if !is_boot_id(id) {
                return None;
            }
            let first = v.get("first_entry_realtime")?.as_i64()?;
            let last = v
                .get("last_entry_realtime")
                .and_then(|t| t.as_i64())
                .unwrap_or(first);
            Some(JournalBoot {
                id: id.to_string(),
                first,
                last,
            })
        })
        .collect()
}

/// The journal boot that overlaps `[start, next]` and begins nearest to `start`.
pub fn journal_boot<'a>(
    boots: &'a [JournalBoot],
    start: When,
    next: When,
) -> Option<&'a JournalBoot> {
    let start_us = start.timestamp_micros();
    let next_us = next.timestamp_micros();
    boots
        .iter()
        .filter(|b| b.last >= start_us && b.first <= next_us)
        .min_by_key(|b| (i128::from(b.first) - i128::from(start_us)).abs())
}

/// Boot duration bound: the gap between the boot start and the next boot start.
fn uptime(start: When, next: When) -> String {
    let minutes = (next - start).num_minutes().max(0);
    format!("{}h {:02}m", minutes / 60, minutes % 60)
}

/// Last journal line of one boot: by boot id when the journal still holds it, else by time window.
fn last_log(host: &str, boots: &[JournalBoot], start: When, next: When) -> String {
    let command = match journal_boot(boots, start, next) {
        Some(b) => format!("journalctl -b {} -n 1 -o short-iso --no-pager -q", b.id),
        // No boot id kept (or an old journal): read the entry just before the next boot.
        None => format!(
            "journalctl --since @{} --until @{} -n 1 -o short-iso --no-pager -q",
            start.timestamp(),
            next.timestamp().saturating_sub(1)
        ),
    };
    host_run(host, &command)
        .ok()
        .and_then(|s| {
            s.lines()
                .last()
                .map(|l| l.chars().take(180).collect::<String>())
        })
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "no journal entry kept for this boot".to_string())
}

pub fn run_cli(args: &[String]) -> i32 {
    let Some(host) = host_arg(args) else {
        return unreadable(RULE_ID, "--host is required");
    };
    let since = opt(args, "--since").unwrap_or_default();
    let last = match host_run(&host, "last -x --time-format iso reboot shutdown") {
        Ok(s) => s,
        Err(e) => return unreadable(RULE_ID, e),
    };
    let (found, total) = abrupt(&last);
    if total == 0 {
        return unreadable(RULE_ID, "no reboot record in wtmp");
    }
    let journals = host_run(&host, "journalctl --list-boots --output=json --no-pager -q")
        .map(|s| parse_journal_boots(&s))
        .unwrap_or_default();
    let mut lines = Vec::new();
    for (start, next) in found {
        if !since.is_empty() && start.format("%Y-%m-%d").to_string() < since {
            continue;
        }
        let tail = last_log(&host, &journals, start, next);
        lines.push(format!(
            "{host} boot {} ended abruptly; next boot {} (uptime {}); last log: {tail}",
            start.to_rfc3339(),
            next.to_rfc3339(),
            uptime(start, next)
        ));
    }
    verdict(RULE_ID, &host, total, &lines)
}

pub fn self_test_cases() -> Vec<(String, bool)> {
    let rec =
        |k: &str, t: &str| format!("{k:8} system x 7.0 2026-10-{t}:00-03:00   still running\n");
    let cut = [rec("reboot", "05T18:00"), rec("reboot", "04T14:00")].concat();
    let clean = [
        rec("reboot", "05T18:00"),
        rec("shutdown", "05T17:59"),
        rec("reboot", "04T14:00"),
    ]
    .concat();
    // `last` already sorts newest first: the shutdown after the 06T09 boot belongs to it.
    let late_shutdown = [
        rec("reboot", "06T09:00"),
        rec("reboot", "05T18:00"),
        rec("shutdown", "06T10:00"),
    ]
    .concat();
    let running = rec("reboot", "05T18:00");

    let at = |s: &str| DateTime::parse_from_rfc3339(s).ok();
    let us = |s: &str| at(s).map(|t| t.timestamp_micros()).unwrap_or_default();
    let id = "0123456789abcdef0123456789abcdef";
    let other = "fedcba9876543210fedcba9876543210";
    let json = format!(
        "{{\"index\":-1,\"boot_id\":\"{id}\",\"first_entry_realtime\":{},\"last_entry_realtime\":{}}}\n",
        us("2026-10-04T14:00:30-03:00"),
        us("2026-10-05T17:00:00-03:00")
    );
    let parsed = parse_journal_boots(&json);
    let journal = [
        JournalBoot {
            id: id.to_string(),
            first: us("2026-10-04T14:00:30-03:00"),
            last: us("2026-10-05T17:00:00-03:00"),
        },
        JournalBoot {
            id: other.to_string(),
            first: us("2026-10-05T17:30:00-03:00"),
            last: us("2026-10-05T17:59:00-03:00"),
        },
    ];
    let boot_start = at("2026-10-04T14:00:00-03:00");
    let next = at("2026-10-05T18:00:00-03:00");
    let matched = match (boot_start, next) {
        (Some(s), Some(n)) => journal_boot(&journal, s, n).map(|b| b.id.as_str()) == Some(id),
        _ => false,
    };
    let uptime_is_derived = match (boot_start, next) {
        (Some(s), Some(n)) => uptime(s, n) == "28h 00m",
        _ => false,
    };

    vec![
        case(
            "boots: missing shutdown record is abrupt",
            abrupt(&cut).0.len() == 1 && abrupt(&cut).1 == 2,
        ),
        case("boots: clean shutdown passes", abrupt(&clean).0.is_empty()),
        case(
            "boots: unreadable input has no boot",
            abrupt("wtmp begins\n").1 == 0,
        ),
        case(
            "boots: the running boot is not an abrupt end",
            abrupt(&running).0.is_empty() && abrupt(&running).1 == 1,
        ),
        case(
            "boots: a shutdown after the next boot does not clean the previous one",
            abrupt(&late_shutdown).0.len() == 1,
        ),
        case(
            "boots: journal boot id and times are read",
            parsed.len() == 1
                && parsed.first().is_some_and(|b| {
                    b.id == id
                        && b.first == us("2026-10-04T14:00:30-03:00")
                        && b.last == us("2026-10-05T17:00:00-03:00")
                }),
        ),
        case(
            "boots: a journal id that is not 32 hex characters is refused",
            parse_journal_boots(
                "{\"boot_id\":\"not-a-boot-id\",\"first_entry_realtime\":1,\"last_entry_realtime\":2}\n",
            )
            .is_empty(),
        ),
        case(
            "boots: the journal boot nearest the boot start is chosen",
            matched,
        ),
        case("boots: uptime is derived from the next boot", uptime_is_derived),
    ]
}
