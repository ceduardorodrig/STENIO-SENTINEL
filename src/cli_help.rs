//! `stenio <subcommand> --help` (GB-387): the first line names the subcommand, and the two that
//! are rewritten into other arguments print their own text instead of another command's.

/// Subcommands dispatched in `main` (the secret gates declare theirs in `secrets_suite`).
pub const SUBCOMMANDS: &[&str] = &[
    "acl",
    "backlog",
    "backups",
    "binary-parity",
    "catalogue",
    "compare-engines",
    "config",
    "digest",
    "dispatch",
    "drift",
    "frappe-cabal",
    "frappe-drift",
    "gate",
    "gate-audit",
    "hostops",
    "hub",
    "language",
    "opportunity",
    "pre-release",
    "preflight",
    "release-bump",
    "release-engine",
    "run",
    "secrets-guard",
    "sentinel",
    "sweep",
    "verify-host",
    "verify-release",
];

const BACKLOG: &str = "Read the queues of the vault.

Usage: stenio backlog [--path <vault>] [--search <term>]
       stenio backlog --summary [--path <vault>]
       stenio backlog --next-id <HB|SB|MB|GB>
       stenio backlog close <ids> --note <proof> [--state resolved|discarded] [--dry-run]
       stenio backlog note <id> --note <text> [--date D] [--dry-run]
       stenio backlog note --repair-dates [--dry-run]
       stenio backlog repair-text <id> --queue <GB|HB|MB|SB> --text <English> [--dry-run]
       stenio backlog reopen <ids> --why <evidence> [--file batch.tsv] [--dry-run]
       stenio backlog set-state <id> --state open|in-progress|blocked --note <why> [--dry-run]
       stenio backlog verify [--queue <P>]
       stenio backlog drift [--queue <P>] [--json]

`stenio opportunity add` writes a new row; `stenio backlog close --help` lists its options.
`verify` compares file hashes; `drift` compares rows with the ledger and exits 1 on any
disagreement, 3 when the ledger cannot be read.";

const PREFLIGHT: &str = "The static part of the release gate of a Frappe app repository.

Usage: stenio preflight --repo <dir> [options]

Same as `stenio pre-release --static-only`; `stenio pre-release --help` lists the options.";

pub fn names() -> impl Iterator<Item = &'static str> {
    SUBCOMMANDS
        .iter()
        .copied()
        .chain(crate::secrets_suite::command_names())
}

/// For a help request of a subcommand: prints its name and, for a rewritten one, its help.
/// Returns the exit code when nothing else has to run.
pub fn announce(argv: &[String]) -> Option<i32> {
    let sub = argv.get(1)?;
    if !matches!(argv.get(2).map(String::as_str), Some("--help" | "-h")) || argv.len() != 3 {
        return None;
    }
    if !names().any(|n| n == sub) {
        return None;
    }
    println!("stenio {sub}");
    let own = match sub.as_str() {
        "backlog" => BACKLOG,
        "preflight" => PREFLIGHT,
        _ => return None,
    };
    println!("{own}");
    Some(0)
}
