//! `stenio backlog close-from-pr`: a merged pull request closes the rows it cites, and only the
//! ones a receipt proves. The four cases are the rule itself — a proved row closes with a note
//! that cites the merge commit; an unproved row stays open and says why; a body that cites
//! nothing does nothing; a drifted archive is refused until the owner adopts it.

#[path = "../src/scratch_dir.rs"]
mod scratch;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

const BACKLOG: &str = "| ID | Item | Ref | Sev | State | Origin | Recurrence |\n\
|---|---|---|---|---|---|---|\n\
| **GB-001** | proved work | [`area.md`](area.md) | 🟡 | open | a | — |\n\
| **GB-002** | other work | [`area.md`](area.md) | 🔵 | open | a | — |\n";

const ARCHIVE: &str = "| ID | Item | Ref | Sev | State | Closed | Recurred-by |\n\
|---|---|---|---|---|---|---|\n";

const AREA: &str = "---\ntags: [gov]\npending: [GB-001]\n---\n# area\n";

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_stenio")
}

/// A throwaway vault, ledger, home and forge, removed when the test ends.
struct Place {
    root: PathBuf,
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl Place {
    fn new(label: &str) -> Self {
        let root =
            scratch::scratch_dir(&format!("stenio-close-pr-{label}")).expect("scratch directory");
        for dir in ["home", "bin", "governance"] {
            fs::create_dir_all(root.join(dir)).expect("fixture directory");
        }
        let gov = root.join("governance");
        fs::write(gov.join("backlog.md"), BACKLOG).expect("backlog");
        fs::write(gov.join("backlog-archive.md"), ARCHIVE).expect("archive");
        fs::write(gov.join("area.md"), AREA).expect("area");
        // A forge that answers the one call the engine makes, from a file the test wrote.
        let forge = root.join("bin/gh");
        fs::write(
            &forge,
            "#!/bin/sh\ncat \"$(dirname \"$0\")/../pull.json\"\n",
        )
        .expect("fake gh");
        fs::set_permissions(&forge, fs::Permissions::from_mode(0o755)).expect("chmod the fake gh");
        Place { root }
    }

    fn gov(&self) -> PathBuf {
        self.root.join("governance")
    }

    fn path(&self) -> &Path {
        &self.root
    }

    /// The pull request as the forge reports it.
    fn pull(&self, body: &str, merged: bool) {
        let escaped = body
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n");
        let json = format!(
            "{{\"number\":7,\"title\":\"work\",\"body\":\"{escaped}\",\"merged\":{merged},\
             \"merge_commit_sha\":\"{SHA}\",\"state\":\"closed\"}}"
        );
        fs::write(self.root.join("pull.json"), json).expect("pull.json");
    }

    fn run(&self, args: &[&str]) -> Output {
        let path = format!(
            "{}:{}",
            self.root.join("bin").display(),
            std::env::var("PATH").unwrap_or_default()
        );
        Command::new(bin())
            .args(args)
            .env("HOME", self.root.join("home"))
            .env("PATH", path)
            .env("STENIO_HUB_DB", self.root.join("hub.db"))
            .env_remove("STENIO_HUB_URL")
            .env_remove("STENIO_HUB_WORKER")
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_STATE_HOME")
            .output()
            .unwrap_or_else(|e| panic!("cannot run {}: {e}", bin()))
    }

    fn close_from_pr(&self) -> Output {
        self.run(&[
            "backlog",
            "close-from-pr",
            "--repo",
            "o/r",
            "--pr",
            "7",
            "--path",
            self.path().to_str().expect("utf-8 root"),
            "--date",
            "2026-12-04",
        ])
    }

    fn backlog(&self) -> String {
        fs::read_to_string(self.gov().join("backlog.md")).expect("backlog")
    }

    fn archive(&self) -> String {
        fs::read_to_string(self.gov().join("backlog-archive.md")).expect("archive")
    }

    fn area(&self) -> String {
        fs::read_to_string(self.gov().join("area.md")).expect("area")
    }
}

fn said(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// Joins the ledger and returns its worker id.
fn join(place: &Place) -> String {
    let out = place.run(&["hub", "join", "--harness", "hermes", "--json"]);
    assert!(out.status.success(), "hub join: {}", said(&out));
    let reply = String::from_utf8_lossy(&out.stdout).to_string();
    let start = reply.find("\"worker\":\"").expect("worker in the join") + 10;
    let tail = &reply[start..];
    tail[..tail.find('"').expect("closing quote")].to_string()
}

/// Joins, claims `id` and records a replay receipt of the tree that holds the work.
fn prove(place: &Place, id: &str) -> String {
    let worker = join(place);
    let resource = format!("row:{id}");
    let claimed = place.run(&["hub", "claim", "--worker", &worker, &resource]);
    assert!(claimed.status.success(), "hub claim: {}", said(&claimed));
    let tree = place.gov();
    let receipt = place.run(&[
        "hub",
        "receipt",
        "--worker",
        &worker,
        "--row",
        id,
        "--tree",
        tree.to_str().expect("utf-8 tree"),
        "--",
        "true",
    ]);
    assert!(receipt.status.success(), "hub receipt: {}", said(&receipt));
    worker
}

/// (a) a valid receipt closes the row with a note that cites the merge commit.
#[test]
fn a_proved_row_closes_with_the_merge_in_the_note() {
    let place = Place::new("proved");
    place.pull("Fixes the pair\n\nCloses GB-1\n", true);
    prove(&place, "GB-1");

    let out = place.close_from_pr();
    let text = said(&out);
    assert!(out.status.success(), "expected success: {text}");
    assert!(text.contains("closed GB-001"), "{text}");
    assert!(
        !place.backlog().contains("GB-001"),
        "row left open:\n{}",
        place.backlog()
    );
    let archive = place.archive();
    assert!(archive.contains("GB-001"), "{archive}");
    assert!(
        archive.contains(SHA),
        "the note does not cite the merge: {archive}"
    );
    assert!(archive.contains("2026-12-04"), "{archive}");
    assert!(
        place.area().contains("pending: []"),
        "the id stayed in the document: {}",
        place.area()
    );
}

/// (b) the text asks, the receipt proves: without one the row stays open and the reason is said.
#[test]
fn a_row_without_a_receipt_stays_open_and_says_why() {
    let place = Place::new("unproved");
    place.pull("Closes GB-1\n", true);
    join(&place);

    let out = place.close_from_pr();
    let text = said(&out);
    assert!(
        !out.status.success(),
        "a close without a receipt passed: {text}"
    );
    assert!(text.contains("left open GB-001"), "{text}");
    assert!(text.contains("no authoritative replay receipt"), "{text}");
    assert!(
        place.backlog().contains("GB-001"),
        "the row was closed without proof"
    );
    assert!(
        !place.archive().contains("GB-001"),
        "the archive took a row"
    );
    assert!(
        place.area().contains("pending: [GB-001]"),
        "the document changed"
    );
}

/// (c) a body that cites nothing touches nothing.
#[test]
fn a_body_without_a_reference_does_nothing() {
    let place = Place::new("quiet");
    place.pull("Fixes the bug reported in GB-1.\n", true);
    prove(&place, "GB-1");

    let out = place.close_from_pr();
    let text = said(&out);
    assert!(out.status.success(), "{text}");
    assert!(text.contains("cites no backlog row"), "{text}");
    assert!(place.backlog().contains("GB-001"));
    assert!(!place.archive().contains("GB-001"));
    assert_eq!(place.area(), AREA);
}

/// (d) an archive changed outside the engine is refused, and the owner is told to adopt it.
#[test]
fn a_drifted_archive_is_refused_until_it_is_adopted() {
    let place = Place::new("drift");
    place.pull("Closes GB-1\n", true);
    // The ledger exists, so the seed write is recorded: that hash is what a hand edit breaks.
    join(&place);
    // A first engine write records the archive hash; a discarded row needs no receipt.
    let seeded = place.run(&[
        "backlog",
        "close",
        "GB-002",
        "--state",
        "discarded",
        "--note",
        "seed",
        "--path",
        place.path().to_str().expect("utf-8 root"),
    ]);
    assert!(seeded.status.success(), "seed close: {}", said(&seeded));
    // Then a hand edit, exactly what the drift rule exists for.
    let mut archive = place.archive();
    archive.push_str("| GB-009 | hand | — | 🔵 | resolved | 2026-12-01 | — |\n");
    fs::write(place.gov().join("backlog-archive.md"), archive).expect("hand edit");
    prove(&place, "GB-1");

    let out = place.close_from_pr();
    let text = said(&out);
    assert!(
        !out.status.success(),
        "a drifted archive was written: {text}"
    );
    assert!(text.contains("outside the engine"), "{text}");
    assert!(text.contains("stenio backlog adopt"), "{text}");
    assert!(place.backlog().contains("GB-001"), "the row closed anyway");
    assert!(!place.archive().contains(SHA), "the archive took the row");
}
