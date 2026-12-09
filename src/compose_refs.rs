//! `COMPOSE-FILE-REF-EXISTS` (GB-655): a compose file names a file the tree does not carry.
//!
//! WHY IT EXISTS: GB-193 gave `BUILD-PATH-EXISTS` every path a build reads — the `COPY`/`ADD`
//! sources, `build.context`, `build.dockerfile` and the relative bind mounts. Five kinds of
//! reference were deliberately left out and stayed unjudged: `env_file`, `configs.<name>.file`,
//! `secrets.<name>.file`, a top-level `include` and `extends.file`. Each one names a file that
//! the commit gate never reads, and the failure waits for a deploy: measured on Docker Compose
//! 5.8.1 (2026-12-08) `docker compose config` exits 0 on a missing `configs.<name>.file` and a
//! missing `secrets.<name>.file` — the config "is created with the contents of the file at the
//! specified path" (<https://docs.docker.com/reference/compose-file/configs/>) — and exits 1 on a
//! missing `env_file`, `include` or `extends.file`, but only when that verb runs, which in a
//! release is the host that deploys, not the review.
//!
//! WHAT IS JUDGED: every relative path one of those keys names, resolved against the directory of
//! the compose file that names it — the project directory Compose itself uses. A missing file is
//! an ERROR at the line that names it. Three shapes are notes, never findings, because only the
//! runtime knows the answer: an absolute path (a host file outside the tree), a value carrying
//! `$` (interpolated from the environment) and `external: true` / `content:` / `environment:`
//! (a source with nothing on disk to resolve). A path the deploy generates is declared in
//! `build-path-allowlist.txt`, the same file `BUILD-PATH-EXISTS` reads, so one declaration covers
//! both rules.
//!
//! The compose file is recognised by its document, not by its name: the specification says "A
//! Compose file must declare a `services` top-level element"
//! (<https://docs.docker.com/reference/compose-file/services/>), and a file that only carries
//! `include` is still a compose file. A `prometheus.yml` beside it is not judged.

use std::fs;
use std::path::{Path, PathBuf};

use crate::engine::Violation;
use crate::explain::RuleExplanation;
use crate::rule::Severity;
use crate::util::skip_dirs_filter;

pub const RULE_ID: &str = "COMPOSE-FILE-REF-EXISTS";
const RULE_NAME: &str = "Compose Reference To A File The Tree Does Not Carry";
/// Shared with `BUILD-PATH-EXISTS`: one place declares what the deploy generates.
const ALLOWLIST_FILE: &str = crate::build_paths::ALLOWLIST_FILE;
/// Directories of the audited tree that hold no authored compose file.
const SKIP_EXTRA: &[&str] = &["golden", "vendor"];

pub(crate) static EXPLANATIONS: &[RuleExplanation] = &[RuleExplanation {
    id: RULE_ID,
    name: RULE_NAME,
    severity: "ERROR",
    tag: "infra",
    summary: "A compose `env_file`, `configs.<name>.file`, `secrets.<name>.file`, top-level `include` path or `extends.file` that resolves to no file in the tree, reported at the line that names it. Relative paths resolve against the compose file's directory; an absolute path, a `${VAR}` value and an `external` / `content` / `environment` source are notes, and `build-path-allowlist.txt` covers a generated file.",
    rationale: "GB-193 left these five references out of BUILD-PATH-EXISTS on purpose: `.env` files are gitignored and produced by gen-envs.sh, so the rule needed the allowlist first. The gap is what GB-193 measured for a build path — nothing reads the file before a deploy. Measured on Docker Compose 5.8.1 (2026-12-08): `docker compose config` exits 0 on a missing `configs`/`secrets` file, so the container starts with no configuration, and exits 1 on a missing `env_file`/`include`/`extends.file`, but only on the host that runs the deploy.",
    bad_example: "services:\n  api:\n    env_file: ./env/api.env   # env/api.env was renamed to api.env",
    good_example: "services:\n  api:\n    env_file: ./env/api.env   # env/api.env is in the tree, or declared in build-path-allowlist.txt",
    remediation: "Ship the file, point the reference at the file that exists, or declare the generated path in build-path-allowlist.txt.",
}];

pub struct ComposeReport {
    pub total_files_scanned: usize,
    pub messages: Vec<String>,
    pub violations: Vec<Violation>,
}

/// Why a named path was not resolved. Every variant is a note: only the runtime knows the answer.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Skip {
    Absolute,
    Variable,
    External,
    Inline,
    OutsideTree,
    Allowlisted,
}

impl Skip {
    fn label(self) -> &'static str {
        match self {
            Skip::Absolute => "absolute host path",
            Skip::Variable => "interpolated variable",
            Skip::External => "external source, created outside the tree",
            Skip::Inline => "inline content, no file on disk",
            Skip::OutsideTree => "path outside the audited tree",
            Skip::Allowlisted => "declared in the allowlist",
        }
    }
}

/// One path a compose file names, with the declaration that names it.
struct Reference {
    /// The path exactly as written.
    raw: String,
    /// "Service `api` reads env_file", "Config `http_config` reads file", ...
    owner: String,
}

enum Outcome {
    Present,
    Missing,
    Skipped(Skip),
}

pub fn audit(root: &Path) -> ComposeReport {
    let mut report = ComposeReport {
        total_files_scanned: 0,
        messages: Vec::new(),
        violations: Vec::new(),
    };
    if !root.is_dir() {
        return report;
    }
    let allow = allowlist(root);
    for path in compose_files(root) {
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(document) = serde_yaml::from_str::<serde_yaml::Value>(&content) else {
            continue;
        };
        if !is_compose_document(&document) {
            continue;
        }
        report.total_files_scanned += 1;
        let base = path.parent().unwrap_or_else(|| Path::new("."));
        let (references, mut skips) = references(&document);
        for reference in &references {
            match resolve(reference, base, root, &allow) {
                Outcome::Present => {}
                Outcome::Missing => report
                    .violations
                    .push(violation(&path, &content, reference, root)),
                Outcome::Skipped(skip) => skips.push(skip),
            }
        }
        if !skips.is_empty() {
            report.messages.push(note(root, &path, &skips));
        }
    }
    report.messages.sort();
    report.messages.dedup();
    report
}

/// A compose file declares `services`, or at least the `include` that brings them in.
fn is_compose_document(document: &serde_yaml::Value) -> bool {
    document.get("services").is_some() || document.get("include").is_some()
}

fn compose_files(root: &Path) -> Vec<PathBuf> {
    let mut walker = ignore::WalkBuilder::new(root);
    walker
        .hidden(false)
        .git_ignore(true)
        .filter_entry(skip_dirs_filter(SKIP_EXTRA));
    walker
        .build()
        .flatten()
        .filter(|entry| entry.file_type().is_some_and(|kind| kind.is_file()))
        .map(ignore::DirEntry::into_path)
        .filter(|path| {
            matches!(
                path.extension().and_then(|ext| ext.to_str()),
                Some("yml" | "yaml")
            )
        })
        .collect()
}

/// The repository-relative prefixes of `build-path-allowlist.txt`, `#` starting a comment.
fn allowlist(root: &Path) -> Vec<String> {
    fs::read_to_string(root.join(ALLOWLIST_FILE))
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| line.trim_end_matches('/').to_string())
        .collect()
}

/// A scalar or a list of scalars, the two shapes Compose documents write a path list in.
fn strings(value: Option<&serde_yaml::Value>) -> Vec<String> {
    match value {
        Some(serde_yaml::Value::String(text)) => vec![text.clone()],
        Some(serde_yaml::Value::Sequence(items)) => items
            .iter()
            .filter_map(|item| item.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    }
}

/// Every path the document names, plus the note for a source that carries no path at all.
fn references(document: &serde_yaml::Value) -> (Vec<Reference>, Vec<Skip>) {
    let mut out: Vec<Reference> = Vec::new();
    let mut notes: Vec<Skip> = Vec::new();

    // `include:` names another compose application (short syntax) or its file and env_file
    // (long syntax).
    if let Some(entries) = document.get("include").and_then(|v| v.as_sequence()) {
        for entry in entries {
            let named = match entry {
                serde_yaml::Value::String(path) => vec![path.clone()],
                serde_yaml::Value::Mapping(map) => strings(map.get("path"))
                    .into_iter()
                    .chain(strings(map.get("env_file")))
                    .collect(),
                _ => Vec::new(),
            };
            for raw in named {
                out.push(Reference {
                    raw,
                    owner: "`include` names".to_string(),
                });
            }
        }
    }

    if let Some(services) = document.get("services").and_then(|v| v.as_mapping()) {
        for (key, service) in services {
            let name = key.as_str().unwrap_or("?");
            let mut env_files = strings(service.get("env_file"));
            // The long syntax: `env_file: [{path: ./x.env, required: false}]`.
            if let Some(entries) = service.get("env_file").and_then(|v| v.as_sequence()) {
                for entry in entries {
                    if let Some(map) = entry.as_mapping() {
                        env_files.extend(strings(map.get("path")));
                    }
                }
            }
            for raw in env_files {
                out.push(Reference {
                    raw,
                    owner: format!("Service `{name}` reads env_file"),
                });
            }
            if let Some(extends) = service.get("extends").and_then(|v| v.as_mapping()) {
                for raw in strings(extends.get("file")) {
                    out.push(Reference {
                        raw,
                        owner: format!("Service `{name}` extends from"),
                    });
                }
            }
        }
    }

    // The top-level `configs` / `secrets` declarations hold the `file` the service grants.
    for (section, kind) in [("configs", "Config"), ("secrets", "Secret")] {
        let Some(entries) = document.get(section).and_then(|v| v.as_mapping()) else {
            continue;
        };
        for (key, entry) in entries {
            let name = key.as_str().unwrap_or("?");
            let Some(map) = entry.as_mapping() else {
                continue;
            };
            let files = strings(map.get("file"));
            if files.is_empty() {
                if map.contains_key("external") {
                    notes.push(Skip::External);
                } else if map.contains_key("content") || map.contains_key("environment") {
                    notes.push(Skip::Inline);
                }
            }
            for raw in files {
                out.push(Reference {
                    raw,
                    owner: format!("{kind} `{name}` reads file"),
                });
            }
        }
    }

    (out, notes)
}

fn resolve(reference: &Reference, base: &Path, root: &Path, allow: &[String]) -> Outcome {
    if reference.raw.contains('$') {
        return Outcome::Skipped(Skip::Variable);
    }
    let named = Path::new(&reference.raw);
    if named.is_absolute() {
        return Outcome::Skipped(Skip::Absolute);
    }
    let target = base.join(named);
    let Ok(relative) = target.strip_prefix(root) else {
        return Outcome::Skipped(Skip::OutsideTree);
    };
    if target.exists() {
        return Outcome::Present;
    }
    let covered = allow
        .iter()
        .any(|prefix| relative.starts_with(prefix.as_str()));
    if covered {
        return Outcome::Skipped(Skip::Allowlisted);
    }
    Outcome::Missing
}

fn display(path: &Path, root: &Path) -> String {
    let relative = path.strip_prefix(root).unwrap_or(path);
    if relative.as_os_str().is_empty() {
        return ".".to_string();
    }
    relative.to_string_lossy().to_string()
}

fn violation(path: &Path, content: &str, reference: &Reference, root: &Path) -> Violation {
    let shown = display(path, root);
    // The line of the declaration that names this path; 1 when the export writes it in a shape
    // the raw text does not repeat, which keeps the finding at the file it belongs to.
    let line = content
        .lines()
        .position(|text| text.contains(reference.raw.as_str()))
        .map_or(1, |index| index + 1);
    Violation {
        rule_id: RULE_ID.to_string(),
        rule_name: RULE_NAME.to_string(),
        severity: Severity::Error,
        file_path: shown.clone(),
        line_number: line,
        snippet: reference.raw.chars().take(120).collect(),
        message: format!(
            "{} `{}`, which does not exist in the tree ({shown}:{line}). Compose reads the file when a deploy runs, so the failure lands on the deploy, never on the review.",
            reference.owner, reference.raw
        ),
        suggestion: Some(format!(
            "Create '{}', point the reference at the file that exists, or declare the generated path in {ALLOWLIST_FILE}.",
            reference.raw
        )),
    }
}

/// One note per file, listing what was not resolved and why, so the report never accuses a shape
/// only the runtime can answer.
fn note(root: &Path, path: &Path, skips: &[Skip]) -> String {
    let (total, detail) = crate::skip_note::tally(skips.iter().map(|skip| skip.label()));
    format!(
        "{RULE_ID}: {}: {total} reference(s) not resolved statically ({detail})",
        display(path, root)
    )
}

pub fn self_test_cases() -> Vec<(String, bool)> {
    /// The findings of the rule over a tree written to a throwaway directory.
    fn findings(files: &[(&str, &str)]) -> Option<(usize, String)> {
        let owned: Vec<(String, String)> = files
            .iter()
            .map(|(path, text)| (path.to_string(), text.to_string()))
            .collect();
        let root = crate::frappe::write_fixture("compose-refs", &owned)?;
        let report = audit(&root);
        let _ = fs::remove_dir_all(&root);
        Some((report.violations.len(), report.messages.join("\n")))
    }

    const GREEN: &str = "services:\n  api:\n    image: nginx\n    env_file: ./env/api.env\n";
    const ENV: &str = "API_TOKEN=1\n";
    const CONFIGS: &str =
        "configs:\n  http_config:\n    file: ./nginx.conf\nservices:\n  web:\n    image: nginx\n";
    const NGINX: &str = "server {}\n";
    const SECRETS: &str =
        "secrets:\n  db_pw:\n    file: ./db.pw\nservices:\n  db:\n    image: postgres\n";
    const PW: &str = "pw\n";
    const INCLUDED: &str =
        "include:\n  - ./base/compose.yaml\nservices:\n  web:\n    image: nginx\n";
    const BASE: &str = "services:\n  worker:\n    image: busybox\n";
    const EXTENDS: &str =
        "services:\n  api:\n    extends:\n      file: ./base.yml\n      service: worker\n";
    const BASE_YML: &str = "services:\n  worker:\n    image: busybox\n";
    const VARIABLE: &str = "services:\n  api:\n    image: nginx\n    env_file: ${ENV_FILE}\n    volumes:\n      - /host/x:/x\n";
    const GENERATED: &str = "services:\n  api:\n    image: nginx\n    env_file: ./env/api.env\n";
    const ALLOW: &str = "# generated by scripts/gen-envs.sh\nenv/\n";
    const EXTERNAL: &str =
        "secrets:\n  db_pw:\n    external: true\nservices:\n  db:\n    image: postgres\n";
    const NOT_COMPOSE: &str = "scrape_configs:\n  - job_name: node\n    env_file: ./gone.env\n";

    let count = |files: &[(&str, &str)]| findings(files).map(|(found, _)| found);
    let noted = |files: &[(&str, &str)], needle: &str| {
        findings(files).is_some_and(|(_, messages)| messages.contains(needle))
    };

    vec![
        (
            "compose refs: every named file present is silent".to_string(),
            count(&[
                ("compose.yml", GREEN),
                ("env/api.env", ENV),
                ("nginx.conf", NGINX),
                ("db.pw", PW),
                ("base/compose.yaml", BASE),
            ]) == Some(0),
        ),
        (
            "compose refs: a missing env_file, config file, secret file and include file each fire"
                .to_string(),
            count(&[("compose.yml", GREEN)]) == Some(1)
                && count(&[("compose.yml", CONFIGS), ("nginx.conf", NGINX)]) == Some(0)
                && count(&[("compose.yml", CONFIGS)]) == Some(1)
                && count(&[("compose.yml", SECRETS), ("db.pw", PW)]) == Some(0)
                && count(&[("compose.yml", SECRETS)]) == Some(1)
                && count(&[("compose.yml", INCLUDED), ("base/compose.yaml", BASE)]) == Some(0)
                && count(&[("compose.yml", INCLUDED)]) == Some(1),
        ),
        (
            "compose refs: an extends file and a generated env file declared in the allowlist"
                .to_string(),
            count(&[("compose.yml", EXTENDS), ("base.yml", BASE_YML)]) == Some(0)
                && count(&[("compose.yml", EXTENDS)]) == Some(1)
                && count(&[
                    ("compose.yml", GENERATED),
                    ("build-path-allowlist.txt", ALLOW),
                ]) == Some(0)
                && noted(
                    &[
                        ("compose.yml", GENERATED),
                        ("build-path-allowlist.txt", ALLOW),
                    ],
                    "allowlist",
                ),
        ),
        (
            "compose refs: a variable, an absolute path and an external source are notes"
                .to_string(),
            count(&[("compose.yml", VARIABLE)]) == Some(0)
                && noted(&[("compose.yml", VARIABLE)], "interpolated variable")
                && count(&[("compose.yml", EXTERNAL)]) == Some(0)
                && noted(&[("compose.yml", EXTERNAL)], "external source"),
        ),
        (
            "compose refs: a yaml that declares no services is not a compose file".to_string(),
            count(&[("prometheus.yml", NOT_COMPOSE)]) == Some(0),
        ),
    ]
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_compose_reference_rule_proves_itself() {
        for (name, ok) in super::self_test_cases() {
            assert!(ok, "{name}");
        }
    }
}
