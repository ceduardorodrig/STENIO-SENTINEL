//! `DOCKER-INCLUDE-STR-OUTSIDE-CONTEXT`: a compile-time file read must land inside what the
//! Docker build context carries.
//!
//! `include_str!`, `include_bytes!` and `include!` are build-graph edges: the compiler opens the
//! named file while building the crate. `COPY`/`ADD` decide which files exist inside the image,
//! so a read of a path no stage copies fails with `couldn't read …` only in the image — every
//! local build passes. The rule reads the `COPY`/`ADD` sources of the `Dockerfile` at the build
//! root and resolves each literal include against the file that names it.
//!
//! Two things it deliberately does not judge:
//!
//! - `.dockerignore`: the acceptance is that `COPY . .` silences the tree, and modelling the
//!   ignore file would make that copy depend on a file this rule never reads.
//! - includes under `#[cfg(test)]` and in `*_test.rs`/`tests.rs` files: `cargo build` never
//!   expands them, so they cannot break the image build. `src/version_text.rs` reads its summary
//!   page inside its test module for exactly that reason ("the container build copies the sources
//!   without the pages").

use std::fs;
use std::path::{Component, Path, PathBuf};

use super::{Ctx, DocRule, Report, probe, red_green};
use crate::engine::Violation;
use crate::explain::RuleExplanation;
use crate::rule::Severity;

pub static RULE: DocRule = DocRule {
    id: "DOCKER-INCLUDE-STR-OUTSIDE-CONTEXT",
    check,
    self_test,
    explain: RuleExplanation {
        id: "DOCKER-INCLUDE-STR-OUTSIDE-CONTEXT",
        name: "Compile-Time Include Outside the Docker Build Context",
        severity: "ERROR",
        tag: "doc",
        summary: "Every `include_str!`, `include_bytes!` and `include!` with a literal path under `src/` must resolve inside a path the root `Dockerfile`'s `COPY`/`ADD` brings into the image; `#[cfg(test)]` reads are exempt because `cargo build` never expands them.",
        rationale: "2026-12-08: src/docrules/severity_parity.rs embedded ../../README.md while the Dockerfile copies only Cargo.toml, Cargo.lock, src, backlog-queues.toml, rules.toml and templates, so `cargo build --profile dist` inside the image failed with \"couldn't read src/docrules/../../README.md\" and every local build passed. A compile-time read is a build-graph edge, and nothing compared it with the COPY set.",
        bad_example: "// src/docrules/severity_parity.rs\nconst README: &str = include_str!(\"../../README.md\");\n\n# Dockerfile\nCOPY src ./src\nCOPY rules.toml ./",
        good_example: "// src/rules_file.rs\npub const EMBEDDED: &str = include_str!(\"../rules.toml\");\n\n# Dockerfile\nCOPY src ./src\nCOPY rules.toml ./",
        remediation: "Add the file or its directory to the Dockerfile's `COPY`/`ADD`, or move the embedded file under a path the image already carries (e.g. keep pages under `src/`).",
    },
};

/// One path a `COPY`/`ADD` brings into the image, relative to the build context as written.
struct Copied {
    source: String,
}

impl Copied {
    /// True when `rel` (context-relative, `/`-separated, no `..`) lands inside this source.
    fn covers(&self, rel: &str) -> bool {
        let source = self.source.as_str();
        if source == "." {
            return true;
        }
        let Some((prefix, _)) = source.split_once('*') else {
            return rel == source || rel.starts_with(&format!("{source}/"));
        };
        // `COPY *.toml .` and `COPY src/*.rs ./src`: a glob is judged by its static prefix, and a
        // prefix match errs towards silence instead of inventing a finding.
        if prefix.is_empty() {
            return !rel.contains('/');
        }
        let dir = prefix.trim_end_matches('/');
        rel == dir || rel.starts_with(&format!("{dir}/"))
    }

    /// True when this copy is what makes the crate buildable inside the image.
    fn builds_crate(&self) -> bool {
        self.source == "src" || self.source == "."
    }
}

fn check(ctx: &Ctx, out: &mut Vec<Violation>) {
    let Some(build) = build_root(&ctx.target) else {
        return;
    };
    let Ok(dockerfile) = fs::read_to_string(build.join("Dockerfile")) else {
        return;
    };
    let copied = copied_paths(&dockerfile);
    // A Dockerfile that never brings `src` (or the whole context) cannot compile this crate: the
    // rule has nothing to compare an include against and stays silent.
    if !copied.iter().any(Copied::builds_crate) {
        return;
    }
    let src = build.join("src");
    if !src.is_dir() {
        return;
    }
    let summary = copied
        .iter()
        .map(|c| c.source.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    // Only the part of `src` the `--path` asked for is judged; the Dockerfile is read as context.
    let scan = if ctx.target.is_dir() && ctx.target.starts_with(&src) {
        ctx.target.clone()
    } else {
        src
    };
    let mut report = Report::new(out, &RULE.explain, ctx);
    for path in super::walk(&scan) {
        let judged = if ctx.target.is_file() {
            path == ctx.target
        } else {
            path.starts_with(&ctx.target)
        };
        if !judged || path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if name == "tests.rs" || name.ends_with("_test.rs") {
            continue;
        }
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        let test_only = test_only_ranges(&content);
        let lines: Vec<&str> = content.lines().collect();
        for embed in includes(&content) {
            if test_only
                .iter()
                .any(|(from, to)| embed.line >= *from && embed.line <= *to)
            {
                continue;
            }
            let Some(resolved) = resolve(&path, &embed.literal) else {
                continue;
            };
            let rel = relative(&build, &resolved);
            let inside = rel
                .as_deref()
                .is_some_and(|rel| copied.iter().any(|c| c.covers(rel)));
            if inside {
                continue;
            }
            let where_ = rel.unwrap_or_else(|| resolved.to_string_lossy().to_string());
            let snippet = lines.get(embed.line).copied().unwrap_or("");
            let why = format!(
                "{}(\"{}\") resolves to '{where_}', which no COPY/ADD in the Dockerfile carries (context: {summary})",
                embed.kind, embed.literal,
            );
            report.at(&path, embed.line, snippet, Severity::Error, why);
        }
    }
}

/// The directory whose `Dockerfile` and `src` the tree is judged against: the nearest ancestor of
/// the target carrying both, so `--path src/docrules` still finds the build root.
fn build_root(target: &Path) -> Option<PathBuf> {
    let start = if target.is_dir() {
        target
    } else {
        target.parent()?
    };
    start
        .ancestors()
        .find(|dir| dir.join("Dockerfile").is_file() && dir.join("src").is_dir())
        .map(Path::to_path_buf)
}

/// Every context path the Dockerfile's `COPY`/`ADD` instructions bring into the image.
fn copied_paths(dockerfile: &str) -> Vec<Copied> {
    let mut out = Vec::new();
    for line in instructions(dockerfile) {
        for source in copy_sources(&line) {
            if source.contains("://") {
                continue; // `ADD <url> …` fetches the network, not the build context
            }
            let normalized = normalize_source(&source);
            if normalized.is_empty() {
                continue;
            }
            out.push(Copied { source: normalized });
        }
    }
    out
}

/// The Dockerfile instructions as logical lines: comments dropped, `\` continuations joined.
fn instructions(dockerfile: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for line in dockerfile.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        let continued = trimmed.ends_with('\\');
        current.push_str(trimmed.trim_end_matches('\\'));
        current.push(' ');
        if continued {
            continue;
        }
        if current.trim().is_empty() {
            current.clear();
        } else {
            out.push(std::mem::take(&mut current));
        }
    }
    if !current.trim().is_empty() {
        out.push(current);
    }
    out
}

/// The sources of one `COPY`/`ADD`, or none when the instruction does not read the build context.
fn copy_sources(instruction: &str) -> Vec<String> {
    let mut words = instruction.split_whitespace();
    let Some(keyword) = words.next() else {
        return Vec::new();
    };
    if !keyword.eq_ignore_ascii_case("COPY") && !keyword.eq_ignore_ascii_case("ADD") {
        return Vec::new();
    }
    let rest: Vec<&str> = words.collect();
    // `--from=<stage>` copies another stage's filesystem; `--chown`/`--chmod`/`--link` are flags.
    if rest.iter().any(|w| w.starts_with("--from")) {
        return Vec::new();
    }
    let args: Vec<&str> = rest
        .iter()
        .copied()
        .filter(|w| !w.starts_with("--"))
        .collect();
    if args.len() < 2 {
        return Vec::new();
    }
    if args[0].starts_with('[') {
        // JSON form: COPY ["src", "./src"] — the last element is the destination.
        let joined = args.join(" ");
        let inner = joined.trim().trim_start_matches('[').trim_end_matches(']');
        let mut parts: Vec<String> = inner
            .split(',')
            .map(|p| p.trim().trim_matches('"').to_string())
            .filter(|p| !p.is_empty())
            .collect();
        parts.pop();
        return parts;
    }
    args[..args.len() - 1]
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

/// A copied source without the `./` prefix and the trailing slash; `.` means the whole context.
fn normalize_source(source: &str) -> String {
    let trimmed = source.trim();
    let trimmed = trimmed.trim_start_matches("./").trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "." {
        return ".".to_string();
    }
    trimmed.to_string()
}

/// The absolute path `literal` names, resolved against the file that includes it.
fn resolve(file: &Path, literal: &str) -> Option<PathBuf> {
    if literal.is_empty() {
        return None;
    }
    let raw = Path::new(literal);
    let joined = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        file.parent()?.join(raw)
    };
    Some(normalize(&joined))
}

/// Folds `.` and `..` without touching the filesystem: `include_str!` may name a path that does
/// not exist on this host, and a missing file is not this rule's finding.
fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// `target` relative to the build context, `/`-separated; `None` when it lies outside the context.
fn relative(build: &Path, target: &Path) -> Option<String> {
    let rel = target.strip_prefix(build).ok()?;
    if rel.as_os_str().is_empty() {
        return Some(".".to_string());
    }
    Some(rel.to_string_lossy().replace('\\', "/"))
}

/// Inclusive 0-based line ranges no build compiles: a `#[cfg(test)]` item and everything the
/// braces of that item hold. Over-skipping is on the safe side — it can only silence a finding.
fn test_only_ranges(content: &str) -> Vec<(usize, usize)> {
    let lines: Vec<&str> = content.lines().collect();
    let mut out = Vec::new();
    for (idx, line) in lines.iter().copied().enumerate() {
        let trimmed = line.trim_start();
        if !trimmed.starts_with("#[cfg(test)]") {
            continue;
        }
        let indent = &line[..line.len() - trimmed.len()];
        let closing = format!("{indent}}}");
        let end = lines
            .iter()
            .copied()
            .enumerate()
            .skip(idx + 1)
            .find(|(_, l)| l.trim_end() == closing)
            .map_or(lines.len().saturating_sub(1), |(i, _)| i);
        out.push((idx, end));
    }
    out
}

/// One compile-time read with a literal path.
struct Include {
    /// The macro, as written (`include_str!`, `include_bytes!`, `include!`).
    kind: &'static str,
    /// The literal path, as written.
    literal: String,
    /// 0-based line of the macro call.
    line: usize,
}

const MACROS: [&str; 3] = ["include_str!", "include_bytes!", "include!"];

fn includes(content: &str) -> Vec<Include> {
    let mask = code_mask(content);
    let starts = line_starts(content);
    let mut out = Vec::new();
    for (at, _) in content.match_indices("include") {
        if !mask.get(at).copied().unwrap_or(false) {
            continue;
        }
        let rest = &content[at..];
        let Some(kind) = MACROS.iter().copied().find(|m: &&str| rest.starts_with(*m)) else {
            continue;
        };
        // `include!` must not be the tail of a longer identifier (`my_include_str!`).
        if at > 0
            && content[..at]
                .chars()
                .last()
                .is_some_and(|c| c.is_alphanumeric() || c == '_')
        {
            continue;
        }
        let Some(literal) = literal_argument(content, at + kind.len()) else {
            continue;
        };
        out.push(Include {
            kind,
            literal,
            line: line_of(&starts, at),
        });
    }
    out
}

/// The literal argument of a macro whose `!` ends at `after_macro`, if the call closes with `)`.
fn literal_argument(content: &str, after_macro: usize) -> Option<String> {
    let b = content.as_bytes();
    let mut i = after_macro;
    while b.get(i).is_some_and(|c| c.is_ascii_whitespace()) {
        i += 1;
    }
    if b.get(i) != Some(&b'(') {
        return None;
    }
    i += 1;
    while b.get(i).is_some_and(|c| c.is_ascii_whitespace()) {
        i += 1;
    }
    let mut hashes = 0usize;
    let mut raw = false;
    let mut j = i;
    if b.get(j) == Some(&b'r') {
        raw = true;
        j += 1;
        while b.get(j) == Some(&b'#') {
            hashes += 1;
            j += 1;
        }
        if b.get(j) != Some(&b'"') {
            return None;
        }
        j += 1;
    } else if b.get(j) == Some(&b'"') {
        j += 1;
    } else {
        return None;
    }
    let start = j;
    let literal;
    if raw {
        let mut k = j;
        let end = loop {
            if k >= b.len() {
                return None;
            }
            if b[k] == b'"' {
                let mut seen = 0;
                let mut m = k + 1;
                while seen < hashes && b.get(m) == Some(&b'#') {
                    seen += 1;
                    m += 1;
                }
                if seen == hashes {
                    break m;
                }
            }
            k += 1;
        };
        literal = content[start..k].to_string();
        j = end;
    } else {
        let mut k = j;
        while k < b.len() && b[k] != b'"' {
            if b[k] == b'\\' {
                k += 1;
            }
            k += 1;
        }
        if b.get(k) != Some(&b'"') {
            return None;
        }
        literal = content[start..k].replace("\\\\", "\\");
        j = k + 1;
    }
    while b.get(j).is_some_and(|c| c.is_ascii_whitespace()) {
        j += 1;
    }
    if b.get(j) != Some(&b')') {
        return None;
    }
    Some(literal)
}

fn line_starts(content: &str) -> Vec<usize> {
    let mut out = vec![0];
    for (index, byte) in content.bytes().enumerate() {
        if byte == b'\n' {
            out.push(index + 1);
        }
    }
    out
}

fn line_of(starts: &[usize], at: usize) -> usize {
    starts.partition_point(|s| *s <= at).saturating_sub(1)
}

/// Which bytes of the source are code. Comments and string/char literals are marked, so a macro
/// quoted in a doc comment or in a `bad_example` string is not read as a call.
fn code_mask(content: &str) -> Vec<bool> {
    let b = content.as_bytes();
    let mut mask = vec![true; b.len()];
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'/' && b.get(i + 1) == Some(&b'/') {
            while i < b.len() && b[i] != b'\n' {
                mask[i] = false;
                i += 1;
            }
        } else if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
            let mut depth = 0usize;
            while i < b.len() {
                if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
                    depth += 1;
                    mask[i] = false;
                    mask[i + 1] = false;
                    i += 2;
                } else if b[i] == b'*' && b.get(i + 1) == Some(&b'/') {
                    depth = depth.saturating_sub(1);
                    mask[i] = false;
                    mask[i + 1] = false;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    mask[i] = false;
                    i += 1;
                }
            }
        } else if b[i] == b'"' {
            mask[i] = false;
            i += 1;
            while i < b.len() {
                if b[i] == b'\\' && i + 1 < b.len() {
                    mask[i] = false;
                    mask[i + 1] = false;
                    i += 2;
                } else if b[i] == b'"' {
                    mask[i] = false;
                    i += 1;
                    break;
                } else {
                    mask[i] = false;
                    i += 1;
                }
            }
        } else if b[i] == b'\'' {
            // `'x'` and `'\n'` are char literals; `'a` in `&'a str` is a lifetime and stays code.
            if b.get(i + 1) == Some(&b'\\') || b.get(i + 2) == Some(&b'\'') {
                let end = char_literal_end(b, i).min(b.len());
                while i < end {
                    mask[i] = false;
                    i += 1;
                }
            } else {
                i += 1;
            }
        } else if b[i] == b'r' {
            match raw_string_end(b, i) {
                Some(end) => {
                    while i < end {
                        mask[i] = false;
                        i += 1;
                    }
                }
                None => i += 1,
            }
        } else {
            i += 1;
        }
    }
    mask
}

/// The byte after the closing quote of the raw string starting at `at` (which points at `r`).
fn raw_string_end(b: &[u8], at: usize) -> Option<usize> {
    if at > 0 {
        let previous = b[at - 1];
        if previous.is_ascii_alphanumeric() || previous == b'_' {
            return None;
        }
    }
    let mut i = at + 1;
    let mut hashes = 0usize;
    while b.get(i) == Some(&b'#') {
        hashes += 1;
        i += 1;
    }
    if b.get(i) != Some(&b'"') {
        return None;
    }
    i += 1;
    while i < b.len() {
        if b[i] == b'"' {
            let mut seen = 0;
            let mut j = i + 1;
            while seen < hashes && b.get(j) == Some(&b'#') {
                seen += 1;
                j += 1;
            }
            if seen == hashes {
                return Some(j);
            }
        }
        i += 1;
    }
    Some(b.len())
}

fn char_literal_end(b: &[u8], at: usize) -> usize {
    let mut i = at + 1;
    while i < b.len() {
        if b[i] == b'\\' {
            i += 2;
            continue;
        }
        if b[i] == b'\'' {
            return i + 1;
        }
        if b[i] == b'\n' {
            return i;
        }
        i += 1;
    }
    b.len()
}

fn self_test() -> Vec<(String, bool)> {
    const DOCKER_SRC: &str = "FROM rust:1 AS builder\nCOPY src ./src\nCOPY rules.toml ./\nRUN cargo build --profile dist\n";
    const DOCKER_ALL: &str = "FROM rust:1 AS builder\nCOPY . .\nRUN cargo build --profile dist\n";
    let docker_src = ("Dockerfile", DOCKER_SRC);
    let docker_all = ("Dockerfile", DOCKER_ALL);
    let clean = (
        "src/main.rs",
        "const RULES: &str = include_str!(\"../rules.toml\");\nfn main() {}\n",
    );
    let rules = ("rules.toml", "[files]\n");
    // The measured shape: a rule module embedding the page one level above `src`.
    let outside = (
        "src/docrules/severity_parity.rs",
        "const README: &str = include_str!(\"../../README.md\");\n",
    );
    let readme = ("README.md", "# StenioSentinel\n");
    let test_only = (
        "src/version_text.rs",
        "#[cfg(test)]\nmod tests {\n    fn page() -> &'static str {\n        include_str!(\"../README.md\")\n    }\n}\n",
    );
    // A comment, a string literal and a test module are not compile-time reads of the crate.
    let quoted = (
        "src/masked.rs",
        "// include_str!(\"../../README.md\") in a comment\nconst DOC: &str = \"include_str!(\\\"../../README.md\\\")\";\n#[cfg(test)]\nmod tests {\n    const PAGE: &str = include_str!(\"../../README.md\");\n}\n",
    );
    let good = [docker_src, clean, rules];
    let bad = [docker_src, clean, rules, outside, readme];
    let copy_all = probe(
        &RULE,
        "copy-all",
        &[docker_all, clean, rules, outside, readme],
    )
    .is_some_and(|v| v.is_empty());
    let cfg_test =
        probe(&RULE, "cfg-test", &[docker_src, test_only, readme]).is_some_and(|v| v.is_empty());
    let no_dockerfile = probe(&RULE, "no-dockerfile", &[clean, rules, outside, readme])
        .is_some_and(|v| v.is_empty());
    let masked =
        probe(&RULE, "masked", &[docker_src, quoted, readme]).is_some_and(|v| v.is_empty());
    vec![
        red_green(&RULE, "outside-src", &good, &bad, 1),
        (format!("{} copy-all-silences", RULE.id), copy_all),
        (format!("{} cfg-test-silences", RULE.id), cfg_test),
        (format!("{} no-dockerfile-silences", RULE.id), no_dockerfile),
        (format!("{} comment-and-string-silences", RULE.id), masked),
    ]
}
