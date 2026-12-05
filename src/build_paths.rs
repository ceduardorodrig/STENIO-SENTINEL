//! GB-193 — build paths resolved statically.
//!
//! A `COPY`/`ADD` source, a compose `build.context`/`build.dockerfile` and a compose bind
//! mount name a path in the tree. None of them is validated by `docker compose config`, by
//! `docker build --check` or by any other static verb: the build accepts the file and fails
//! later, when someone runs it. The rule `BUILD-PATH-EXISTS` resolves every such source
//! against the build context (for a Dockerfile) or against the compose file's directory (for a
//! bind mount) and reports `path:line` when the target does not exist.
//!
//! Three shapes are not evidence of a broken path and are skipped with a note instead of being
//! accused: a `COPY --from=` (the source lives in another stage or image), a remote `ADD`
//! source (an URL, fetched at build time) and a source carrying a build variable (`${ARG}`),
//! whose value only the build knows. A wildcard is resolved through its literal directory
//! prefix, and a path the build generates is declared in `build-path-allowlist.txt`.
//!
//! Reference: <https://docs.docker.com/reference/dockerfile/#copy> ("The local file path is
//! relative to the build context"; a leading `/` or `../` is stripped) and
//! <https://docs.docker.com/reference/compose-file/services/#build> (`dockerfile` is relative to
//! the service's `context`, not to the compose file).

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::engine::Violation;
use crate::rule::Severity;

pub const RULE_ID: &str = "BUILD-PATH-EXISTS";
pub const ALLOWLIST_FILE: &str = "build-path-allowlist.txt";
const RULE_NAME: &str = "Build Path Does Not Exist";

pub struct BuildReport {
    pub total_files_scanned: usize,
    pub messages: Vec<String>,
    pub violations: Vec<Violation>,
}

/// Why a declared source was not resolved against the filesystem. Every variant is a note,
/// never a finding: only the build knows the answer.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Skip {
    ForeignStage,
    RemoteUrl,
    BuildVariable,
    Heredoc,
    HostPath,
    RuntimeDirectory,
    NamedVolume,
    RemoteContext,
    InlineDockerfile,
    Allowlisted,
}

impl Skip {
    fn label(self) -> &'static str {
        match self {
            Skip::ForeignStage => "--from (another stage or image)",
            Skip::RemoteUrl => "remote URL",
            Skip::BuildVariable => "build variable",
            Skip::Heredoc => "heredoc, stdin or incomplete arguments",
            Skip::HostPath => "absolute host path",
            Skip::RuntimeDirectory => "bind directory created at start",
            Skip::NamedVolume => "named volume",
            Skip::RemoteContext => "remote build context",
            Skip::InlineDockerfile => "inline Dockerfile",
            Skip::Allowlisted => "declared in the allowlist",
        }
    }
}

struct Instruction {
    keyword: String,
    args: Vec<String>,
    line: usize,
}

/// Everything one audited file produced.
#[derive(Default)]
struct Scan {
    violations: Vec<Violation>,
    skips: Vec<Skip>,
    notes: Vec<String>,
    /// `(dockerfile, context)` pairs a compose build declaration proved.
    contexts: Vec<(PathBuf, PathBuf)>,
}

impl Scan {
    fn note(&mut self, skip: Skip) {
        self.skips.push(skip);
    }

    /// Folds the skips of one file into a single note, so the report says what was not judged
    /// without repeating a line per source.
    fn finish(&mut self, display: &str) {
        if self.skips.is_empty() {
            return;
        }
        self.skips.sort_by_key(|skip| skip.label());
        let mut counts: Vec<(&'static str, usize)> = Vec::new();
        for skip in &self.skips {
            match counts.iter_mut().find(|(name, _)| name == &skip.label()) {
                Some((_, count)) => *count += 1,
                None => counts.push((skip.label(), 1)),
            }
        }
        let total: usize = counts.iter().map(|(_, count)| *count).sum();
        let detail: Vec<String> = counts
            .into_iter()
            .map(|(label, count)| format!("{count} × {label}"))
            .collect();
        self.skips.clear();
        self.notes.push(format!(
            "{RULE_ID}: {display}: {total} source(s) not resolved statically ({})",
            detail.join(", ")
        ));
    }
}

pub fn audit(root: &Path) -> BuildReport {
    let mut report = BuildReport {
        total_files_scanned: 0,
        messages: Vec::new(),
        violations: Vec::new(),
    };
    if !root.is_dir() {
        return report;
    }

    let allow = Allowlist::load(root);
    let (compose, dockerfiles) = collect(root);

    // Pass one: every compose file resolves its build declaration, so a Dockerfile is judged
    // against the context the build really uses, never the Dockerfile's own directory.
    let mut contexts: HashMap<PathBuf, PathBuf> = HashMap::new();
    for path in &compose {
        report.total_files_scanned += 1;
        let Ok(content) = fs::read_to_string(path) else {
            continue;
        };
        let scan = check_compose(path, &content, root, &allow);
        report.violations.extend(scan.violations);
        report.messages.extend(scan.notes);
        for (dockerfile, context) in scan.contexts {
            contexts.insert(dockerfile, context);
        }
    }

    // Pass two: every Dockerfile resolves its COPY/ADD sources against its build context.
    for path in &dockerfiles {
        report.total_files_scanned += 1;
        let declared = contexts.get(&canonical(path)).cloned();
        let is_declared = declared.is_some();
        let chain = declared
            .map(|context| vec![context])
            .unwrap_or_else(|| context_chain(path, root));
        let scan = check_dockerfile(path, &chain, is_declared, root, &allow);
        report.violations.extend(scan.violations);
        report.messages.extend(scan.notes);
    }

    report.messages.sort();
    report.messages.dedup();
    report
}

/// Walks the tree once, ignoring the directories that hold no authored build file.
fn collect(root: &Path) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut walker = ignore::WalkBuilder::new(root);
    walker.hidden(false).git_ignore(true);
    walker.filter_entry(|entry| {
        let name = entry.file_name().to_string_lossy();
        !matches!(
            name.as_ref(),
            ".git" | "target" | "node_modules" | ".venv" | ".stversions" | "golden" | "vendor"
        )
    });

    let mut compose = Vec::new();
    let mut dockerfiles = Vec::new();
    for entry in walker.build().flatten() {
        if !entry.file_type().is_some_and(|kind| kind.is_file()) {
            continue;
        }
        let path = entry.into_path();
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_string();
        if is_compose(&name, &path) {
            compose.push(path);
        } else if is_dockerfile(&name) {
            dockerfiles.push(path);
        }
    }
    (compose, dockerfiles)
}

fn is_compose(name: &str, path: &Path) -> bool {
    if !(name.ends_with(".yml") || name.ends_with(".yaml")) {
        return false;
    }
    name.starts_with("docker-compose")
        || name == "compose.yml"
        || name == "compose.yaml"
        || path
            .components()
            .any(|component| component.as_os_str() == "stacks")
}

fn is_dockerfile(name: &str) -> bool {
    name == "Dockerfile"
        || name.starts_with("Dockerfile.")
        || name.ends_with(".Dockerfile")
        || name == "Containerfile"
        || name.starts_with("Containerfile.")
}

fn canonical(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// The build context of a Dockerfile no compose file declares. Its own directory is the
/// documented default, and the ancestors up to the audit root are accepted as well: a
/// Dockerfile built by a script (`docker build -f app/Dockerfile.nginx .`) reads the wider
/// context, and accusing a path that exists above the Dockerfile is the false positive this
/// rule must not produce. A path that exists nowhere is still reported.
fn context_chain(path: &Path, root: &Path) -> Vec<PathBuf> {
    let mut chain = Vec::new();
    let root = canonical(root);
    let mut current = path.parent();
    while let Some(directory) = current {
        chain.push(directory.to_path_buf());
        if canonical(directory) == root || chain.len() >= 8 {
            break;
        }
        current = directory.parent();
    }
    if chain.is_empty() {
        chain.push(PathBuf::from("."));
    }
    chain
}

/// Resolves one declared source against one context; `None` when the source names the context
/// itself (`COPY . .`).
fn resolve(context: &Path, source: &str) -> Option<PathBuf> {
    if let Some(directory) = wildcard_root(source) {
        return Some(if directory.is_empty() {
            context.to_path_buf()
        } else {
            context.join(directory)
        });
    }
    let components = relative_components(source);
    if components.is_empty() {
        return None;
    }
    Some(
        components
            .iter()
            .fold(context.to_path_buf(), |acc, part| acc.join(part)),
    )
}

/// The `build-path-allowlist.txt` of the audited tree: one repository-relative prefix per line,
/// `#` starts a comment. A path the build generates (`dist/`, `frontend/staticfiles/`) is
/// declared here instead of being silently tolerated.
struct Allowlist {
    prefixes: Vec<PathBuf>,
}

impl Allowlist {
    fn load(root: &Path) -> Self {
        let text = fs::read_to_string(root.join(ALLOWLIST_FILE)).unwrap_or_default();
        let prefixes = text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|line| PathBuf::from(line.trim_end_matches('/')))
            .collect();
        Self { prefixes }
    }

    fn covers(&self, relative: &Path) -> bool {
        self.prefixes
            .iter()
            .any(|prefix| relative.starts_with(prefix))
    }
}

fn violation(
    path: &Path,
    line: usize,
    snippet: String,
    message: String,
    suggestion: String,
) -> Violation {
    Violation {
        rule_id: RULE_ID.to_string(),
        rule_name: RULE_NAME.to_string(),
        severity: Severity::Error,
        file_path: path.to_string_lossy().to_string(),
        line_number: line,
        snippet,
        message,
        suggestion: Some(suggestion),
    }
}

fn remediation(path: &str) -> String {
    format!(
        "Create '{path}', point the reference at a path that exists, or declare it in {ALLOWLIST_FILE} when the build generates it."
    )
}

fn display_path(path: &Path, root: &Path) -> String {
    let relative = path.strip_prefix(root).unwrap_or(path);
    // The audit root itself is the context of a root-level Dockerfile: an empty string reads as
    // a missing value in the message, so it says `.`.
    if relative.as_os_str().is_empty() {
        return ".".to_string();
    }
    relative.to_string_lossy().to_string()
}

/// Line of the first line carrying `needle`; 1 when the value is written in a shape the raw
/// text does not repeat (a flow mapping), which keeps the finding at the file it belongs to.
fn line_of(content: &str, needle: &str) -> usize {
    content
        .lines()
        .position(|line| line.contains(needle))
        .map(|index| index + 1)
        .unwrap_or(1)
}

// ── Dockerfile ──────────────────────────────────────────────────────────────

/// Splits the file into instructions, joining `\` continuations (comments are removed before
/// execution, so a comment inside a continuation does not end it).
fn instructions(content: &str) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut buffer = String::new();
    let mut start = 0usize;
    let mut continuing = false;

    for (index, raw) in content.lines().enumerate() {
        let trimmed = raw.trim();
        if continuing {
            if trimmed.starts_with('#') || trimmed.is_empty() {
                continue;
            }
            buffer.push(' ');
            buffer.push_str(trimmed);
        } else {
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            start = index + 1;
            buffer.push_str(trimmed);
        }
        continuing = buffer.ends_with('\\');
        if continuing {
            buffer.pop();
            continue;
        }
        if let Some(instruction) = parse_instruction(&buffer, start) {
            out.push(instruction);
        }
        buffer.clear();
    }
    if let Some(instruction) = parse_instruction(&buffer, start) {
        out.push(instruction);
    }
    out
}

fn parse_instruction(text: &str, line: usize) -> Option<Instruction> {
    let mut parts = text.split_whitespace();
    let keyword = parts.next()?;
    Some(Instruction {
        keyword: keyword.to_ascii_uppercase(),
        args: parts.map(str::to_string).collect(),
        line,
    })
}

/// Splits `COPY`/`ADD` arguments into flags and positional arguments.
fn positional(args: &[String]) -> (bool, Vec<String>) {
    let mut foreign = false;
    let mut rest = Vec::new();
    for arg in args {
        if let Some(flag) = arg.strip_prefix("--") {
            // `--from=<stage>` is the only flag that changes where the source lives.
            if flag
                .split('=')
                .next()
                .unwrap_or(flag)
                .eq_ignore_ascii_case("from")
            {
                foreign = true;
            }
            continue;
        }
        rest.push(arg.clone());
    }
    (foreign, rest)
}

/// The JSON form (`COPY ["src", "dest"]`) keeps spaces inside a path; the plain form is
/// whitespace-separated. The destination is always the last argument.
fn sources_of(rest: &[String]) -> Vec<String> {
    let joined = rest.join(" ");
    if joined.trim_start().starts_with('[')
        && let Ok(parsed) = serde_json::from_str::<Vec<String>>(&joined)
        && parsed.len() >= 2
    {
        let mut parsed = parsed;
        parsed.pop();
        return parsed;
    }
    if rest.len() < 2 {
        return Vec::new();
    }
    rest[..rest.len() - 1].to_vec()
}

fn classify(source: &str) -> Option<Skip> {
    let lower = source.to_ascii_lowercase();
    if lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("git@")
        || lower.starts_with("ssh://")
        || lower.starts_with("git://")
    {
        return Some(Skip::RemoteUrl);
    }
    if source == "-" || source.starts_with("<<") {
        return Some(Skip::Heredoc);
    }
    if source.contains('$') {
        return Some(Skip::BuildVariable);
    }
    None
}

/// Docker strips a leading `/` and every `../` from a source: the path is always inside the
/// context.
fn relative_components(source: &str) -> Vec<&str> {
    source
        .split('/')
        .filter(|part| !part.is_empty() && *part != "." && *part != "..")
        .collect()
}

/// The literal directory prefix of a wildcard source (`static/**/*.css` → `static`).
fn wildcard_root(source: &str) -> Option<&str> {
    let first = source.find(['*', '?', '['])?;
    let prefix = &source[..first];
    Some(prefix.rsplit_once('/').map(|(dir, _)| dir).unwrap_or(""))
}

fn check_dockerfile(
    path: &Path,
    contexts: &[PathBuf],
    declared: bool,
    root: &Path,
    allow: &Allowlist,
) -> Scan {
    let mut scan = Scan::default();
    let Ok(content) = fs::read_to_string(path) else {
        return scan;
    };
    let display = display_path(path, root);
    let Some(context) = contexts.first() else {
        return scan;
    };
    let mut checkable = 0usize;
    let mut missing = 0usize;

    for instruction in instructions(&content) {
        if instruction.keyword != "COPY" && instruction.keyword != "ADD" {
            continue;
        }
        let (foreign, rest) = positional(&instruction.args);
        if foreign {
            scan.note(Skip::ForeignStage);
            continue;
        }
        let sources = sources_of(&rest);
        if sources.is_empty() {
            scan.note(Skip::Heredoc);
            continue;
        }
        for source in sources {
            if let Some(skip) = classify(&source) {
                scan.note(skip);
                continue;
            }
            let targets: Vec<PathBuf> = contexts
                .iter()
                .filter_map(|candidate| resolve(candidate, &source))
                .collect();
            if targets.is_empty() {
                continue;
            }
            checkable += 1;
            if targets.iter().any(|target| target.exists()) {
                continue;
            }
            let allowlisted = targets
                .iter()
                .any(|target| allow.covers(target.strip_prefix(root).unwrap_or(target)));
            if allowlisted {
                scan.note(Skip::Allowlisted);
                continue;
            }
            missing += 1;
            let context_display = display_path(context, root);
            let missing_display = targets
                .first()
                .map(|target| display_path(target, root))
                .unwrap_or_else(|| source.clone());
            scan.violations.push(violation(
                path,
                instruction.line,
                source.clone(),
                format!(
                    "{} source '{}' does not exist in the build context '{}' ({}:{}). Docker accepts the Dockerfile and fails only when the build runs.",
                    instruction.keyword,
                    source,
                    context_display,
                    display,
                    instruction.line
                ),
                remediation(&missing_display),
            ));
        }
    }
    // A variant Dockerfile (`Dockerfile.umami`, `Dockerfile.backup`) that no compose build
    // declares has no proven context; when not one of its sources resolves anywhere up to the
    // root it belongs to another tree (an upstream build recipe kept for reference), and
    // accusing its paths would be a guess. A declared build, or the default `Dockerfile`, is
    // always judged.
    let default_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name == "Dockerfile" || name == "Containerfile");
    if !declared && !default_name && checkable > 0 && missing == checkable {
        scan.violations.clear();
        scan.skips.clear();
        scan.notes.push(format!(
            "{RULE_ID}: {display}: no compose build declares its context and none of its {checkable} source(s) resolves here; kept from another tree, not judged"
        ));
        return scan;
    }

    scan.finish(&display);
    scan
}

// ── Compose ─────────────────────────────────────────────────────────────────

fn scalar(value: Option<&serde_yaml::Value>) -> Option<String> {
    value.and_then(|value| value.as_str()).map(str::to_string)
}

fn check_compose(path: &Path, content: &str, root: &Path, allow: &Allowlist) -> Scan {
    let mut scan = Scan::default();
    let display = display_path(path, root);
    // Compose syntax is `INFRA-COMPOSE-SYNTAX`'s subject: an unparseable file is not judged here.
    let Ok(document) = serde_yaml::from_str::<serde_yaml::Value>(content) else {
        return scan;
    };
    let Some(services) = document
        .get("services")
        .and_then(|value| value.as_mapping())
    else {
        return scan;
    };
    let base = path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();

    let file = ComposeFile {
        content,
        path,
        base: &base,
        root,
        allow,
    };
    for (key, service) in services {
        let service_name = key.as_str().unwrap_or("unknown");
        build_declaration(&mut scan, service, service_name, &file);
        bind_mounts(&mut scan, service, service_name, &file);
    }
    scan.finish(&display);
    scan
}

/// Everything one compose file resolves against: its text, its own path, the directory a
/// relative path is relative to, the audit root and the allowlist.
struct ComposeFile<'a> {
    content: &'a str,
    path: &'a Path,
    base: &'a Path,
    root: &'a Path,
    allow: &'a Allowlist,
}

/// `build:` is either the context itself or a map carrying `context`, `dockerfile` and
/// possibly `dockerfile_inline`.
fn build_declaration(
    scan: &mut Scan,
    service: &serde_yaml::Value,
    service_name: &str,
    file: &ComposeFile<'_>,
) {
    let Some(build) = service.get("build") else {
        return;
    };
    let (context_raw, dockerfile_raw, inline) = match build {
        serde_yaml::Value::String(value) => (Some(value.clone()), None, false),
        serde_yaml::Value::Mapping(map) => {
            if map.contains_key("dockerfile_inline") {
                (None, None, true)
            } else {
                let context = map.get("context");
                if context.is_some_and(|value| value.is_mapping()) {
                    scan.note(Skip::RemoteContext);
                    return;
                }
                (scalar(context), scalar(map.get("dockerfile")), false)
            }
        }
        _ => (None, None, false),
    };
    if inline {
        scan.note(Skip::InlineDockerfile);
        return;
    }
    let context_raw = context_raw.unwrap_or_else(|| ".".to_string());
    if context_raw.contains('$') {
        scan.note(Skip::BuildVariable);
        return;
    }
    if classify(&context_raw).is_some() {
        scan.note(Skip::RemoteContext);
        return;
    }

    let context = if Path::new(&context_raw).is_absolute() {
        PathBuf::from(&context_raw)
    } else {
        file.base.join(&context_raw)
    };
    let context_line = line_of(file.content, &format!("context: {context_raw}"));
    if !context.exists() {
        scan.violations.push(violation(
            file.path,
            context_line,
            context_raw.clone(),
            format!(
                "Service '{service_name}' builds from context '{context_raw}', which does not exist. 'docker compose config' accepts it; the build fails only when it runs."
            ),
            remediation(&context_raw),
        ));
        return;
    }

    let dockerfile_raw = dockerfile_raw.unwrap_or_else(|| "Dockerfile".to_string());
    if dockerfile_raw.contains('$') {
        scan.note(Skip::BuildVariable);
        return;
    }
    if classify(&dockerfile_raw).is_some() {
        scan.note(Skip::RemoteUrl);
        return;
    }
    let context_display = display_path(&context, file.root);
    let dockerfile = if Path::new(&dockerfile_raw).is_absolute() {
        PathBuf::from(&dockerfile_raw)
    } else {
        context.join(&dockerfile_raw)
    };
    let relative = dockerfile.strip_prefix(file.root).unwrap_or(&dockerfile);
    if file.allow.covers(relative) {
        scan.note(Skip::Allowlisted);
        return;
    }
    if !dockerfile.exists() {
        let line = line_of(file.content, &format!("dockerfile: {dockerfile_raw}"));
        scan.violations.push(violation(
            file.path,
            line,
            dockerfile_raw.clone(),
            format!(
                "Service '{service_name}' builds from '{dockerfile_raw}', which does not exist in context '{context_display}'."
            ),
            remediation(&display_path(&dockerfile, file.root)),
        ));
        return;
    }
    scan.contexts
        .push((canonical(&dockerfile), canonical(&context)));
}

/// The relative bind mounts of a service: short syntax (`./conf:/etc/conf`) and the long syntax
/// (`type: bind`, `source:`). Absolute host paths and named volumes are not part of the tree.
fn bind_mounts(
    scan: &mut Scan,
    service: &serde_yaml::Value,
    service_name: &str,
    file: &ComposeFile<'_>,
) {
    let Some(volumes) = service.get("volumes").and_then(|value| value.as_sequence()) else {
        return;
    };
    for volume in volumes {
        let source = match volume {
            serde_yaml::Value::String(entry) => entry
                .split(':')
                .next()
                .filter(|_| entry.contains(':'))
                .map(str::to_string),
            serde_yaml::Value::Mapping(map) => {
                let kind = scalar(map.get("type")).unwrap_or_default();
                if kind == "volume" || kind == "tmpfs" || kind == "image" {
                    scan.note(Skip::NamedVolume);
                    continue;
                }
                scalar(map.get("source"))
            }
            _ => None,
        };
        let Some(source) = source else {
            continue;
        };
        if source.contains('$') {
            scan.note(Skip::BuildVariable);
            continue;
        }
        if source.starts_with('/') || source.starts_with('~') {
            scan.note(Skip::HostPath);
            continue;
        }
        if !(source.starts_with("./")
            || source.starts_with("../")
            || source == "."
            || source == "..")
        {
            scan.note(Skip::NamedVolume);
            continue;
        }
        // Docker creates a missing bind *directory* on first start (empty), so an absent
        // runtime directory (`./logs`, `./models`) is a note. A missing *file* cannot start
        // empty: Docker puts a directory in its place and the container fails to read it.
        let last = source.rsplit('/').next().unwrap_or(&source);
        let is_file = last.contains('.') && last != "..";
        if !is_file {
            scan.note(Skip::RuntimeDirectory);
            continue;
        }
        let target = file.base.join(&source);
        let relative = target.strip_prefix(file.root).unwrap_or(&target);
        if target.exists() {
            continue;
        }
        if file.allow.covers(relative) {
            scan.note(Skip::Allowlisted);
            continue;
        }
        let line = line_of(file.content, &source);
        scan.violations.push(violation(
            file.path,
            line,
            source.clone(),
            format!(
                "Service '{service_name}' bind-mounts the file '{source}', which does not exist ({}:{}). Docker accepts the compose file, creates a directory at that path and the container fails to read it.",
                display_path(file.path, file.root),
                line
            ),
            remediation(&source),
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(tag: &str, files: &[(&str, &str)]) -> PathBuf {
        let root = std::env::temp_dir().join(format!("stenio-build-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for (name, body) in files {
            let file = root.join(name);
            if let Some(parent) = file.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = fs::write(file, body);
        }
        root
    }

    /// `finish` folds the skips into one note per file, which is what the report carries.
    fn noted(scan: &Scan, label: &str) -> bool {
        scan.notes.iter().any(|note| note.contains(label))
    }

    fn scan_at(root: &Path, name: &str, contexts: &[PathBuf], declared: bool) -> Scan {
        check_dockerfile(
            &root.join(name),
            contexts,
            declared,
            root,
            &Allowlist::load(root),
        )
    }

    #[test]
    fn joins_continuations_and_keeps_the_first_line() {
        let text = "FROM alpine\nCOPY --chown=0:0 \\\n  src/ \\\n  /app/\nRUN true\n";
        let parsed = instructions(text);
        let Some(copy) = parsed.iter().find(|i| i.keyword == "COPY") else {
            panic!("COPY not parsed");
        };
        assert_eq!(copy.line, 2);
        assert_eq!(copy.args, vec!["--chown=0:0", "src/", "/app/"]);
    }

    #[test]
    fn json_form_keeps_spaces_and_drops_the_destination() {
        let rest: Vec<String> = serde_json::from_str(r#"["a b.txt","/out"]"#).unwrap_or_default();
        assert_eq!(sources_of(&rest), vec!["a b.txt".to_string()]);
    }

    #[test]
    fn strips_context_navigation_like_docker() {
        assert_eq!(relative_components("/etc/app/./x"), vec!["etc", "app", "x"]);
        assert_eq!(relative_components("../src"), vec!["src"]);
        assert!(relative_components(".").is_empty());
    }

    #[test]
    fn classifies_remote_and_variable_sources() {
        assert!(matches!(
            classify("https://example.com/x.tgz"),
            Some(Skip::RemoteUrl)
        ));
        assert!(matches!(classify("${DIST}/app"), Some(Skip::BuildVariable)));
        assert!(matches!(classify("<<EOF"), Some(Skip::Heredoc)));
        assert!(classify("src/app").is_none());
    }

    #[test]
    fn foreign_stage_is_a_note_not_a_source() {
        let root = fixture(
            "foreign",
            &[(
                "Dockerfile",
                "FROM a AS build\nFROM b\nCOPY --from=build /app /app\n",
            )],
        );
        let scan = scan_at(&root, "Dockerfile", std::slice::from_ref(&root), true);
        assert!(scan.violations.is_empty());
        assert!(noted(&scan, Skip::ForeignStage.label()));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn missing_source_is_reported_with_its_line() {
        let root = fixture(
            "missing",
            &[
                (
                    "Dockerfile",
                    "FROM alpine\nCOPY package.json /app/\nRUN true\n",
                ),
                ("package.json", "{}\n"),
                ("Dockerfile.bad", "FROM alpine\nCOPY absent.txt /app/\n"),
            ],
        );
        let good = scan_at(&root, "Dockerfile", std::slice::from_ref(&root), true);
        assert!(good.violations.is_empty());

        let bad = scan_at(&root, "Dockerfile.bad", std::slice::from_ref(&root), true);
        assert_eq!(bad.violations.len(), 1);
        let Some(found) = bad.violations.first() else {
            panic!("no finding");
        };
        assert_eq!(found.rule_id, RULE_ID);
        assert_eq!(found.line_number, 2);
        assert!(found.message.contains("absent.txt"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn build_variable_source_is_not_accused() {
        let root = fixture(
            "variable",
            &[(
                "Dockerfile",
                "ARG DIST\nFROM alpine\nCOPY ${DIST}/app /app/\n",
            )],
        );
        let scan = scan_at(&root, "Dockerfile", std::slice::from_ref(&root), true);
        assert!(scan.violations.is_empty());
        assert!(noted(&scan, Skip::BuildVariable.label()));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn allowlist_absorbs_a_generated_path() {
        let root = fixture(
            "allowlist",
            &[
                ("Dockerfile", "FROM alpine\nCOPY dist/ /app/\n"),
                (ALLOWLIST_FILE, "# generated by the build\n\nweb/dist/\n"),
            ],
        );
        let web = root.join("web");
        let scan = scan_at(&root, "Dockerfile", std::slice::from_ref(&web), true);
        assert!(scan.violations.is_empty());
        assert!(noted(&scan, Skip::Allowlisted.label()));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_variant_dockerfile_from_another_tree_is_not_judged() {
        let root = fixture(
            "foreign-variant",
            &[(
                "app/umami/Dockerfile.umami",
                "FROM node AS deps\nCOPY package.json pnpm-lock.yaml ./\nCOPY docker/proxy.ts ./src\n",
            )],
        );
        let chain = context_chain(&root.join("app/umami/Dockerfile.umami"), &root);
        let scan = scan_at(&root, "app/umami/Dockerfile.umami", &chain, false);
        assert!(scan.violations.is_empty(), "{:?}", scan.violations.len());
        assert!(scan.notes.iter().any(|note| note.contains("not judged")));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_missing_bind_directory_is_a_note_and_a_missing_file_is_a_finding() {
        let root = fixture(
            "bind",
            &[(
                "compose.yml",
                "services:\n  app:\n    image: nginx\n    volumes:\n      - ./logs:/var/log/app\n      - ./conf/app.conf:/etc/app.conf\n",
            )],
        );
        let report = audit(&root);
        assert_eq!(report.violations.len(), 1);
        assert!(report.violations[0].snippet.contains("conf/app.conf"));
        assert!(
            report
                .messages
                .iter()
                .any(|note| note.contains("bind directory"))
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn compose_build_uses_the_service_context() {
        let root = fixture(
            "compose-context",
            &[
                (
                    "docker-compose.yml",
                    "services:\n  api:\n    build:\n      context: api\n      dockerfile: docker/Dockerfile\n",
                ),
                ("api/docker/Dockerfile", "FROM alpine\nCOPY src /app/\n"),
                ("api/src/main.rs", "fn main() {}\n"),
            ],
        );
        let report = audit(&root);
        assert!(
            report.violations.is_empty(),
            "{:?}",
            report.violations.len()
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn compose_reports_a_missing_bind_mount_and_dockerfile() {
        let root = fixture(
            "compose-missing",
            &[(
                "compose.yml",
                "services:\n  web:\n    build:\n      context: .\n      dockerfile: Dockerfile.gone\n    volumes:\n      - ./conf/site.conf:/etc/site.conf:ro\n      - data:/var/lib/data\n      - /host/only:/host\n",
            )],
        );
        let report = audit(&root);
        let lines: Vec<(&str, usize)> = report
            .violations
            .iter()
            .map(|violation| (violation.snippet.as_str(), violation.line_number))
            .collect();
        assert!(lines.contains(&("Dockerfile.gone", 5)), "{lines:?}");
        assert!(lines.contains(&("./conf/site.conf", 7)), "{lines:?}");
        assert_eq!(report.violations.len(), 2, "{lines:?}");
        let _ = fs::remove_dir_all(&root);
    }
}
