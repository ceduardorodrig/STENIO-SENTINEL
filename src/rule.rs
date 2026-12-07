use crate::config::SteniocheckConfig;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};

/// Self-identifying credential shapes shared by the hub rule `SEC-SECRETS` and the
/// vault/homelab scanner in `guardian.rs` (one definition, no drift).
///
/// Covers GitHub tokens (classic, fine-grained), AWS access key ids, Tailscale keys,
/// Google API keys, Slack tokens, GitLab PATs, JWTs, `Authorization: Bearer` headers
/// and PEM private-key headers. Shapes are length-anchored so a prefix alone in prose
/// never matches.
pub const TOKEN_SHAPES: &str = concat!(
    r"gh[opsur]_[A-Za-z0-9]{36}",
    r"|github_pat_[A-Za-z0-9_]{22,}",
    r"|\bAKIA[0-9A-Z]{16}",
    r"|tskey-(?:auth|api|client)-[A-Za-z0-9][A-Za-z0-9-]{9,}",
    r"|\bAIza[0-9A-Za-z_\-]{35}",
    r"|xox[baprs]-[A-Za-z0-9-]{10,}",
    r"|glpat-[A-Za-z0-9_\-]{20,}",
    r"|eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*",
    r"|(?i:authorization:\s*bearer\s+[A-Za-z0-9._~+/=\-]{20,})",
    r"|-----BEGIN (?:RSA |OPENSSH |EC |DSA |ENCRYPTED )?PRIVATE KEY-----",
);

/// File extension used to select rules. A dotfile such as `.env` or `.env.production`
/// has no usable extension for `Path::extension`, so it maps to `env`; otherwise the
/// most common secret-bearing file would escape every extension-gated scan.
pub fn effective_extension(path: &Path) -> String {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if name == ".env" || name.starts_with(".env.") {
        return "env".to_string();
    }
    ext
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Severity {
    Error,
    Warning,
}

/// The class a rule id declares: the segment before the first `-` (`LANG`, `ARCH`, `SEC`, …).
///
/// Every rule id in `registry::IDS` carries one, so a consumer groups findings without parsing
/// names, and the JSON of a finding states its class instead of `null` (GB-704). An id without a
/// dash is its own class: never an empty string, which would read as "no class".
pub fn class_of(rule_id: &str) -> &str {
    match rule_id.split_once('-') {
        Some((class, _)) if !class.is_empty() => class,
        _ => rule_id,
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Rule {
    pub id: String,
    pub tag: String,
    pub severity: Severity,
    pub name: String,
    pub description: String,
    pub pattern: String,
    pub file_extensions: Vec<String>,
    pub must_match: bool,
    pub suggestion: Option<String>,
    pub fix_replacement: Option<String>,
    pub path_includes: Vec<String>,
    pub path_excludes: Vec<String>,
    /// Optional second regex describing the CONTEXT in which the rule applies
    /// at full severity (e.g. a Rust file that is actually async).
    pub requires_pattern: Option<String>,
    /// Severity to use when `requires_pattern` is set but does NOT match.
    /// `None` means "do not report at all"; `Some(Warning)` keeps the finding
    /// visible instead of silently dropping it (no silent gap).
    pub severity_without_requires: Option<Severity>,
    /// `Some`: the capture `target` of a match must be in this declared list (GB-399). An empty
    /// list means nothing is declared, so the rule judges nothing.
    pub declared_targets: Option<Vec<String>>,
}

impl Rule {
    pub fn new(
        id: &str,
        tag: &str,
        severity: Severity,
        name: &str,
        description: &str,
        pattern: &str,
        file_extensions: &[&str],
        suggestion: Option<&str>,
    ) -> Self {
        Self {
            id: id.to_string(),
            tag: tag.to_string(),
            severity,
            name: name.to_string(),
            description: description.to_string(),
            pattern: pattern.to_string(),
            file_extensions: file_extensions.iter().map(|s| s.to_string()).collect(),
            must_match: false,
            suggestion: suggestion.map(|s| s.to_string()),
            fix_replacement: None,
            path_includes: Vec::new(),
            path_excludes: Vec::new(),
            requires_pattern: None,
            severity_without_requires: None,
            declared_targets: None,
        }
    }

    /// Reports a match only when it names a target outside `declared` (see `declared_targets`).
    pub fn limited_to(mut self, declared: Vec<String>) -> Self {
        self.declared_targets = Some(declared);
        self
    }

    /// True when a line the pattern matched names a target that is not declared.
    pub fn names_undeclared(&self, captured: &str) -> bool {
        let Some(declared) = &self.declared_targets else {
            return true;
        };
        captured
            .split([',', ' ', '\t'])
            .map(|t| t.rsplit('@').next().unwrap_or(t))
            .map(|t| t.split(':').next().unwrap_or(t))
            // A variable or a template is resolved elsewhere.
            .filter(|t| !t.is_empty() && !t.contains(['$', '{', '}', '<', '>']))
            .any(|t| {
                let short = match t.split_once('.') {
                    Some((head, _)) if !head.bytes().all(|b| b.is_ascii_digit()) => head,
                    _ => t,
                };
                !declared
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(t) || d.eq_ignore_ascii_case(short))
            })
    }

    /// Makes the rule context-dependent: `requires_pattern` must match the file
    /// for the rule to keep its full severity; otherwise the finding is reported
    /// with `without` (or skipped when `without` is not provided).
    ///
    /// Used by `RUST-ASYNC-SLEEP`: `std::thread::sleep` is an **Error** in a file
    /// that is actually async, but only a **Warning** in synchronous code — so
    /// synchronous CLIs have a sanctioned path without `stenio-ignore`.
    pub fn with_context(mut self, requires_pattern: &str, without: Severity) -> Self {
        self.requires_pattern = Some(requires_pattern.to_string());
        self.severity_without_requires = Some(without);
        self
    }

    #[allow(dead_code)]
    pub fn with_fix(mut self, fix: &str) -> Self {
        self.fix_replacement = Some(fix.to_string());
        self
    }

    /// Whether the rule's `path_include`/`path_exclude` lists accept this file.
    pub fn covers_path(&self, path: &str) -> bool {
        (self.path_includes.is_empty() || self.path_includes.iter().any(|i| path.contains(i)))
            && !self.path_excludes.iter().any(|e| path.contains(e))
    }

    pub fn matches_filter(
        &self,
        tag_filter: Option<&str>,
        only_rule: Option<&str>,
        ext: &str,
    ) -> bool {
        if let Some(target) = only_rule {
            if !self.id.eq_ignore_ascii_case(target) {
                return false;
            }
        }
        if let Some(tag) = tag_filter {
            if self.tag != tag {
                return false;
            }
        }
        self.file_extensions.iter().any(|e| e == ext)
    }
    /// Limits the rule to files whose path contains one of these fragments (e.g. `Dockerfile`).
    pub fn only_in(mut self, fragments: &[&str]) -> Self {
        self.path_includes = fragments.iter().map(|f| f.to_string()).collect();
        self
    }
    /// Inverts the rule: the file must contain the pattern, and is reported at line 1 when it
    /// does not. `must_match` was reachable only from `steniocheck.toml` custom rules before.
    pub fn must_contain(mut self) -> Self {
        self.must_match = true;
        self
    }
    /// Reports only inside a file that also matches `context`; elsewhere the rule is silent.
    /// (Different from `with_context`, which keeps a weaker severity outside the context.)
    pub fn only_within(mut self, context: &str) -> Self {
        self.requires_pattern = Some(context.to_string());
        self.severity_without_requires = None;
        self
    }
}

/// `security.banned_python_packages` when the key is absent.
pub const DEFAULT_BANNED_PACKAGES: [&str; 2] = ["torch", "ctranslate2"];
/// `architecture.banned_modules` when the key is absent.
pub const DEFAULT_BANNED_MODULES: [&str; 7] = [
    "core.canvas",
    "core.ocr_engine",
    "worker_vision",
    "run_vision",
    "run_datavis",
    "worker_datavis",
    "core.whisper_pytorch",
];

pub fn get_rules_from_config(config: &SteniocheckConfig) -> Vec<Rule> {
    let mut rules = Vec::new();

    // ── 0. Rust Sovereignty: Total Prohibition of Python Files ─────────────
    rules.push(Rule::new(
        "ARCH-NO-PYTHON",
        "arch",
        Severity::Error,
        "Prohibited Python File",
        "The repository has migrated 100% to native Rust (ADR-036). No .py files may be created or maintained.",
        r".+",
        &["py"],
        Some("Remove the .py file and rewrite the functionality in native Rust inside app/server/src/."),
    ));

    // ── 1. Dynamic Banning of Python Packages (from steniocheck.toml) ───────
    let banned_pkgs = config
        .security
        .as_ref()
        .and_then(|s| s.banned_python_packages.clone())
        .unwrap_or_else(|| DEFAULT_BANNED_PACKAGES.map(str::to_string).to_vec());

    for pkg in banned_pkgs {
        let pattern = format!(r"(?m)^\s*(import\s+{}\b|from\s+{}\b)", pkg, pkg);
        rules.push(Rule::new(
            &format!("SEC-BAN-{}", pkg.to_uppercase()),
            "sec",
            Severity::Error,
            &format!("Banned Dependency: {}", pkg),
            &format!(
                "Use of '{}' is prohibited following the migration to native Rust.",
                pkg
            ),
            &pattern,
            &["py"],
            Some(&format!(
                "Eliminate the '{}' dependency and use the Rust engine in app/server.",
                pkg
            )),
        ));
    }

    // ── 2. Dynamic Banning of Decommissioned Legacy Modules ────────────────
    let banned_mods = config
        .architecture
        .as_ref()
        .and_then(|a| a.banned_modules.clone())
        .unwrap_or_else(|| DEFAULT_BANNED_MODULES.map(str::to_string).to_vec());

    let mod_joined = banned_mods
        .iter()
        .map(|m| regex::escape(m))
        .collect::<Vec<_>>()
        .join("|");
    let mod_pattern = format!(r"(?m)^\s*(from|import)\s+({})\b", mod_joined);

    rules.push(Rule::new(
        "ARCH-BANNED-MODULES",
        "arch",
        Severity::Error,
        "Import of Decommissioned Legacy Module",
        "Do not import legacy vision, OCR, canvas, datavis, or whisper_pytorch modules.",
        &mod_pattern,
        &["py"],
        Some("Remove import of the decommissioned legacy module."),
    ));

    // ── 3. Sudo Usage and System Privileges (AGENTS.md Rule 10) ────────────
    // In professional automations, the machine user must possess a NOPASSWD sudoers rule
    // or credentials must be injected via .env/SOPS.
    // 'pkexec' is merely an optional graphical KDE mechanism on psicopompo; in server scripts
    // or recurring tasks it must be avoided to prevent fatigue from password dialogs.
    //
    // ⚠️ THE COVERAGE IS BROAD BY DESIGN — DO NOT NARROW (reviewed 2026-09-30).
    // The `\bsudo\s+` pattern matches ANY command. This is NOT a rule that
    // "accuses an error": it is a MANDATORY REVIEW POINT. The risk is not in the specific
    // command, but in the privilege pattern (scope, necessity, interactive password).
    //
    // History: on 2026-09-16 (commit ca05d47) the regex was expanded from a 6-command list
    // to `\bsudo\s+`. The short list was a LEAKY WHITELIST — any command outside it
    // escaped silently. Reverting to a short list reopens the gap, which is why this signature
    // is PINNED in `guardian.rs` (anti-tampering) with the note "cannot be reverted".
    //
    // ACCEPTED consequence with no shortcut: legitimate `sudo` is also flagged, and the rule
    // is **inviolable** — `SEC-*` does not accept `stenio-ignore` (see `baseline.rs`: `is_inviolable`).
    // There is no way to silence it case-by-case without breaking governance; the notice is permanent by design.
    // See `--explain SEC-SUDO`.
    rules.push(Rule::new(
        "SEC-SUDO",
        "sec",
        Severity::Warning,
        "Privileged Sudo Execution in Script",
        "Rule 10 of AGENTS.md: Automations must use sudoers (NOPASSWD) or .env/SOPS. Avoid interactive passwords or forcing pkexec on headless servers.",
        r"(?m)\bsudo\s+",
        &["sh", "bash"],
        Some("Configure a NOPASSWD sudoers rule for the machine user or inject credentials via .env/SOPS."),
    ));

    // ── 4. Universal Credentials & Secrets Scanner ─────────────────────────
    rules.push(Rule::new(
        "SEC-SECRETS",
        "sec",
        Severity::Error,
        "Hardcoded Secrets & Credentials",
        "API tokens or private keys must never appear in plaintext within code.",
        &format!(
            r#"({TOKEN_SHAPES}|sk-[A-Za-z0-9]{{48}})|(?i)(api_key|secret_key)\s*=\s*['"][A-Za-z0-9_\-]{{20,}}['"]"#
        ),
        &[
            "py", "rs", "ts", "tsx", "js", "sh", "json", "yml", "yaml", "toml", "env", "php",
            "ini", "conf",
        ],
        Some("Remove the plaintext secret and inject via environment variable (.env) or system secret store."),
    ));

    // ── 5. SQL Security ────────────────────────────────────────────────────
    rules.push(Rule::new(
        "SEC-SQL",
        "sec",
        Severity::Warning,
        "Insecure SQL Interpolation",
        "Use parameterized queries instead of directly formatting strings into SQL statements.",
        r#"f["'].*?(SELECT\s+|INSERT\s+INTO\s+|UPDATE\s+\w+\s+SET\s+|DELETE\s+FROM\s+).*?\{"#,
        &["py"],
        Some("Use SQLx bind parameters ($1, $2) or prepared statements instead of string interpolation."),
    ));

    // ── 6. Error Handling without Bare Except ──────────────────────────────
    rules.push(Rule::new(
        "SEC-EXCEPT",
        "sec",
        Severity::Warning,
        "Prohibited Bare Except",
        "Except blocks must catch specific Exception types (avoid 'except:').",
        r"(?m)^\s*except\s*:",
        &["py"],
        Some(
            "Specify the exception class (e.g. 'except Exception as err:' or specific error type).",
        ),
    ));

    // ── 7. Frontend: Zustand Selector Stability (Infinite Loop Prevention) ─
    rules.push(Rule::new(
        "FRONT-ZUSTAND",
        "frontend",
        Severity::Warning,
        "Unstable Zustand Selector",
        "Objects returned by Zustand selectors trigger infinite re-renders without useShallow.",
        r"use[A-Za-z0-9]+Store\s*\(\s*\([^)]*\)\s*=>\s*\{",
        &["ts", "tsx"],
        Some("Wrap the selector function in useShallow(state => ({ ... })) imported from 'zustand/react/shallow'."),
    ));

    // ── 8. Frontend: Production Log Purity ─────────────────────────────────
    rules.push(Rule::new(
        "FRONT-LOGS",
        "frontend",
        Severity::Warning,
        "Residual Frontend Debug Logs",
        "Remove debugging console.log/console.debug before committing to production.",
        r"(?m)^\s*console\.(log|debug)\(",
        &["ts", "tsx"],
        Some("Remove console.log/debug or wrap in a development environment check."),
    ));

    // ── 9. Infra: Nginx WebSocket Buffering ────────────────────────────────
    rules.push(Rule::new(
        "INFRA-WS-BUFFERING",
        "infra",
        Severity::Warning,
        "Nginx WebSocket Buffering",
        "Nginx WebSocket proxy locations must specify 'proxy_buffering off' for real-time streaming.",
        r"proxy_pass\s+http://[^;]+;\s*#\s*ws",
        &["conf", "j2"],
        Some("Add 'proxy_buffering off;' and 'proxy_cache off;' to the WebSocket proxy configuration."),
    ));

    // ── 10. Architecture: Native Rust CLI Tools Preference ─────────────────
    rules.push(Rule::new(
        "ARCH-RUST-TOOLS",
        "arch",
        Severity::Warning,
        "Legacy GNU CLI Tools Usage",
        "Terminal preference rule from AGENTS.md: Prefer native Rust alternatives (eza, bat, rg, fd, dust).",
        r"(?m)^\s*(grep\s+-r|find\s+\.\s+-name|du\s+-sh)\b",
        &["sh"],
        Some("Replace GNU commands with native Rust equivalents: grep -> rg, find -> fd, du -> dust, ls -> eza."),
    ));

    // ── 11. Rust: Prohibition of Thread Sleep in Asynchronous Runtime ──────
    rules.push(
        Rule::new(
            "RUST-ASYNC-SLEEP",
            "rust",
            Severity::Error,
            "std::thread::sleep in Asynchronous Code",
            "In Tokio asynchronous code, use tokio::time::sleep to avoid blocking the runtime worker thread.",
            r"\bstd::thread::sleep\(",
            &["rs"],
            Some("Replace 'std::thread::sleep(dur);' with 'tokio::time::sleep(dur).await;'."),
        )
        .with_context(
            r"(async fn|\.await|#\[tokio::|tokio::|async_std::|smol::|futures::)",
            Severity::Warning,
        ),
    );

    // ── 12. Rust: Structured Logging in Web Server ─────────────────────────
    rules.push(Rule::new(
        "RUST-STRUCTURED-LOGGING",
        "rust",
        Severity::Warning,
        "Unstructured println! in Server Code",
        "In Axum web servers, use tracing crate macros (info!, warn!, error!, debug!) instead of raw println!.",
        r"(?m)^\s*(println!|eprintln!)\(",
        &["rs"],
        Some("Replace println!/eprintln! with tracing::info!, tracing::warn!, or tracing::error!."),
    ));

    // ── 13. Rust Sovereignty: Prohibition of GNU Tools in Rust Code ────────
    // Guarantees that Rust code does not invoke GNU binaries via Command::new().
    // Stênio is the guardian; it must not violate the rules it enforces.
    rules.push(Rule::new(
        "ARCH-RUST-CMD-LEGACY",
        "arch",
        Severity::Warning,
        "Legacy GNU Tool Invoked in Rust Source",
        "Command::new() invoking GNU tools violates AGENTS.md. Use Rust native alternatives: xh (curl), walkdir (find), regex (grep), statvfs/nix (df).",
        r#"Command::new\("(df|curl|find|grep|ls|cat|sed|du|awk|ps|top)"\)"#,
        &["rs"],
        Some("Replace with native Rust equivalent: curl -> xh, df -> statvfs/nix, find -> walkdir, grep -> regex."),
    ));

    // ── 14. Rust Sovereignty: Prohibition of unwrap()/expect() in Production
    rules.push(Rule::new(
        "RUST-NO-UNWRAP",
        "rust",
        Severity::Error,
        "Use of unwrap() or expect() in Production Code",
        "Both .unwrap() and .expect() cause unconditional runtime panics. Swapping unwrap for expect is strictly blocked. Handle errors with '?', match, or safe fallbacks (.unwrap_or_default).",
        r"\.(unwrap|expect)\(",
        &["rs"],
        Some("Replace .unwrap()/.expect() with '?' (try operator), pattern matching ('match'/'if let'), or safe fallbacks (.unwrap_or_default() / .ok_or(...))."),
    ));

    // ── 14.1 Rust Sovereignty: Canonical Remote Command Invocation ─────────
    rules.push(Rule::new(
        "RUST-CANONICAL-REMOTE",
        "rust",
        Severity::Error,
        "Raw Remote Command Prohibited (Use crate::remote)",
        "Direct invocation of 'Command::new(\"ssh\")' or 'Command::new(\"rsync\")' is prohibited. Use canonical unified driver 'crate::remote::run_ssh' or 'crate::remote::run_rsync' to guarantee timeouts, BatchMode flags, and Tailscale SSH support.",
        r#"Command::new\(["'](ssh|rsync)["']\)"#,
        &["rs"],
        Some("Replace raw Command::new(\"ssh\"/\"rsync\") with unified driver 'crate::remote::run_ssh' or 'crate::remote::run_rsync'."),
    ));

    // ── 15. Anti-Laziness: Prohibition of AI Stubs and Placeholders ────────
    rules.push(Rule::new(
        "AGENT-NO-LAZY-STUB",
        "gov",
        Severity::Error,
        "Lazy AI Stub or Placeholder",
        "AI models must not deliver incomplete code with stubs, 'todo!()', 'unimplemented!()', or '// rest of code'.",
        r#"(?i)(//\s*(\.\.\.|rest of (the )?code|existing code|code remains|TODO:?\s*implement|add logic here)|\b(todo!|unimplemented!)\(|\bthrow new Error\(["'](Not implemented|TODO)["']\))"#,
        &["rs", "ts", "tsx", "js", "py", "sh"],
        Some("Implement complete functional code. Using stubs, 'todo!()', or placeholders in deliverables is strictly forbidden."),
    ));

    // ── 15.1 Anti-Bypass: Prohibition of Suppression and Ignore Directives ─
    rules.push(Rule::new(
        "AGENT-NO-SUPPRESSION-DIRECTIVES",
        "gov",
        Severity::Error,
        "Prohibited Suppression or Bypass Directive",
        "Prohibits @ts-ignore, @ts-nocheck, eslint-disable, type: ignore, or inline stenio-ignore to mask errors.",
        r#"(?m)(//\s*@ts-(ignore|nocheck)|/\*\s*eslint-disable|#\s*type:\s*ignore|//\s*stenio-ignore:\s*(all|SEC-|AGENT-|ARCH-|RUST-|CONF-|TEST-)|#\s*stenio-ignore:\s*(all|SEC-|AGENT-|ARCH-|RUST-|CONF-|TEST-))"#,
        &["ts", "tsx", "js", "rs", "py", "sh"],
        Some("Fix code typing or actual compliance. Masking errors with suppression directives is strictly forbidden."),
    ));

    // ── 15.2 Anti-Tampering: Prohibition of Hook or Verifier Tampering ─────
    rules.push(Rule::new(
        "AGENT-NO-TAMPERING-VERIFIER",
        "gov",
        Severity::Error,
        "Verification Hook Tampering Attempt",
        "Prohibits disabling pre-commit hooks, commenting out stenio invocations, or tampering with audit configs.",
        r#"(?m)(stenio\s+.*--no-verify|git\s+commit\s+.*--no-verify|\.git/hooks/.*exit\s+0|rm\s+-f\s+\.git/hooks)"#,
        &["sh", "bash", "ts", "tsx", "js", "rs"],
        Some("Never bypass or disable validation hooks (--no-verify). StênioSentinel is the canonical delivery gatekeeper."),
    ));

    // ── 15.3 Build Integrity: Prohibition of Weakening Compiler Strict Mode ───
    rules.push(Rule::new(
        "CONF-NO-WEAKEN-STRICT",
        "gov",
        Severity::Error,
        "Compiler Strict Mode Weakening",
        "Prohibits disabling strict mode ('\"strict\": false') in tsconfig.json or disabling compiler safety checks.",
        r#""strict"\s*:\s*false|"noImplicitAny"\s*:\s*false"#,
        &["json"],
        Some("Keep '\"strict\": true' in the TypeScript compiler configuration to guarantee type safety."),
    ));

    // ── 16. Test Integrity: Prohibition of Silently Skipping Tests ─────────
    rules.push(Rule::new(
        "TEST-NO-SILENT-SKIP",
        "test",
        Severity::Error,
        "Disabled Test or Commented Assertion",
        "Prohibits #[ignore], test.skip, or commenting out assertions to bypass test failures.",
        r#"(?m)(^\s*#\[ignore\]|^\s*//\s*(assert!|assert_eq!|assert_ne!|expect\()|\b(it|test|describe)\.skip\(|\b(xit|xtest)\(|@pytest\.mark\.skip)"#,
        &["rs", "ts", "tsx", "js", "py"],
        Some("Do not disable tests or comment assertions to force passes. Identify and resolve root causes in code."),
    ));

    // ── 17. Reliability: Prohibition of Empty Catch Blocks ─────────────────
    rules.push(Rule::new(
        "CODE-NO-EMPTY-CATCH",
        "gov",
        Severity::Warning,
        "Silenced Error Handling (Empty Catch)",
        "Empty catch or except blocks silently swallow errors without logging or diagnostics.",
        r#"(?m)(catch\s*(\([^\)]*\))?\s*\{\s*\}|^\s*except(\s+\w+)?:\s*pass\s*$)"#,
        &["ts", "tsx", "js", "py"],
        Some("Log the error (tracing, logger, console.error) or propagate via '?'. Never swallow errors silently."),
    ));

    // ── 17.1 Universal Code Comments Language: Prohibition of Portuguese Comments ───
    let mut rule_pt_comments = Rule::new(
        "CODE-NO-PORTUGUESE-COMMENTS",
        "gov",
        Severity::Error,
        "Non-English Comments in Source Code",
        "Source code comments across all programming languages must be written exclusively in English.",
        r"(//|/\*|\*|--|#|<!--)",
        &[
            "rs", "ts", "tsx", "js", "jsx", "py", "sh", "bash", "sql", "css", "scss", "html",
            "yaml", "yml", "toml",
        ],
        Some(
            "Translate comments to English according to the universal language policy (governance/language-policy.md).",
        ),
    );
    rule_pt_comments.path_excludes = vec![
        ".migration_dumps/".to_string(),
        "/archive/".to_string(),
        "archive/".to_string(),
    ];
    rules.push(rule_pt_comments);

    // ── 18. Backend: Prohibition of Blocking I/O in Tokio ──────────────────
    rules.push(Rule::new(
        "BACKEND-BLOCKING-IO",
        "rust",
        Severity::Error,
        "Blocking I/O (std::fs) in Async Runtime",
        "Using std::fs inside asynchronous handlers blocks Tokio worker threads. Use tokio::fs.",
        r"\bstd::fs::(read|write|read_to_string|remove_file|copy|rename|create_dir)\(",
        &["rs"],
        Some("Replace 'std::fs::*' with 'tokio::fs::*' using '.await' or wrap inside 'tokio::task::spawn_blocking'."),
    ));

    // ── 19. Backend: Prohibition of Panics and Asserts in Web Server ───────
    rules.push(Rule::new(
        "BACKEND-NO-PANIC",
        "rust",
        Severity::Warning,
        "Panic or Assert in Web Server Code",
        "Direct calls to panic!() or assert!() crash web server worker threads. Handle errors gracefully returning Result.",
        r"(?m)^\s*(panic!|assert!|assert_eq!|assert_ne!)\(",
        &["rs"],
        Some("Return a structured HTTP error (e.g. Err(AppError::BadRequest(...))) instead of crashing the server process."),
    ));

    // ── 19.1 Backend: Prohibition of Hardcoded Portuguese in API Responses ──
    rules.push(Rule::new(
        "BACKEND-NO-HARDCODED-TEXT",
        "rust",
        Severity::Error,
        "Hardcoded Portuguese in Backend API Response",
        "API error messages, details, and HTTP response bodies must use standardized English error codes or messages (language-policy.md). Raw Portuguese text in API responses breaks client i18n.",
        r#"(?i)((json!\s*\(\s*\{|"(error|detail|message)"\s*:|StatusCode::|not_found_if_zero|delete_response|return\s+Err|erros\.push).*("[^"]*[áàâãéèêíïóôõöúçÁÀÂÃÉÈÊÍÏÓÔÕÖÚÇ][^"]*"|"[^"]*\b(erro|erros|falha|falhas|sucesso|obrigatorio|obrigatório|obrigatória|invalido|inválido|inválida|nao encontrado|não encontrado|nao encontrada|não encontrada|permissao|permissão|banco de dados|usuario|usuário|jogador|dados excluídos|restrito|telefone)\b[^"]*"))|"[^"]*\b(telefone inválido|telefone invalido|acesso restrito)\b[^"]*"#,
        &["rs"],
        Some("Replace Portuguese text in API responses with standard English error codes or envelopes (e.g. json!({\"error\": \"RESOURCE_NOT_FOUND\", \"detail\": \"...\"}))."),
    ));

    // ── 20. Architecture: Mandatory DRY (Don't Repeat Yourself) Principle ──
    rules.push(Rule::new(
        "ARCH-DRY-DUPLICATION",
        "arch",
        Severity::Error,
        "Code Duplication (DRY Principle)",
        "Prohibits duplicated substantive code blocks (>6 identical lines). Extract logic into shared functions or hooks.",
        r"(?m)^.*stenio-dry-marker.*$",
        &["rs", "ts", "tsx", "py", "js"],
        Some("Extract duplicated logic into a custom hook ('features/<domain>/hooks/'), atomic component, or shared utility function."),
    ));

    // ── 20.1 Architecture: Monorepo Scope Isolation (Anti-Gaming) ──────────
    rules.push(Rule::new(
        "ARCH-SCOPE-ISOLATION",
        "arch",
        Severity::Error,
        "Monorepo Scope Isolation Violation",
        "Prohibits mixing application product changes (Sumaenima) with StênioSentinel engine internals in the same commit.",
        r"(?m)^.*stenio-scope-marker.*$",
        &["rs", "ts", "tsx", "py", "js"],
        Some("Isolate responsibilities: develop product features in sumaenimahub/ and governance sentinel engine changes in governance/stenio in separate tasks and commits."),
    ));

    // ── 21. Frontend & GPU: Zero-Repaint in 3D Animations & Hovers ─────────
    rules.push(Rule::new(
        "PERF-GPU-ZERO-REPAINT",
        "frontend",
        Severity::Warning,
        "Paint Transition in 3D Container / Hover",
        "Transitions on 'box-shadow', 'backdrop-filter', or 'background-color' force expensive GPU repaints every frame.",
        r"(?m)(transition:.*(box-shadow|backdrop-filter)|magic-card-tilt-container.*transition-(colors|all))",
        &["css", "tsx"],
        Some("Animate opacity (0 -> 1) on an isolated ::after pseudo-element on the GPU Compositor instead of transitioning shadows or filters."),
    ));

    // ── 22. Frontend & GPU: Prohibition of Layout Thrashing in Events ──────
    // GB-467: the same geometry read written as bracket notation (`el["getBoundingClientRect"]()`)
    // is the same forced reflow; matching only the dot form left a silent way through.
    rules.push(Rule::new(
        "PERF-NO-LAYOUT-THRASH",
        "frontend",
        Severity::Warning,
        "Layout Thrashing in Event Handlers",
        "Synchronous geometry queries (getBoundingClientRect / offset*) in mouse handlers trigger forced synchronous reflows at 1000Hz. Matched in dot and bracket notation (GB-467).",
        r#"(?:\.getBoundingClientRect\s*\(|\[\s*["']getBoundingClientRect["']\s*\]\s*\()"#,
        &["ts", "tsx"],
        Some("Cache client rects in a useRef on onMouseEnter or buffer coordinates and process on requestAnimationFrame ticks."),
    ));

    // ── 23. Frontend & GPU: Arandu Card Grid Containment (.card-cell) ──────
    rules.push(Rule::new(
        "PERF-GPU-CONTAINMENT",
        "frontend",
        Severity::Warning,
        "Card Grid Missing CSS Containment",
        "Dense card grids with 3D tilt/hover require CSS containment (.card-cell) to prevent layout invalidation of sibling cards.",
        r"<MagicCard",
        &["tsx"],
        Some("Wrap each MagicCard in a container: <div className=\"card-cell\"><MagicCard ... /></div>."),
    ));

    // ── 24. Frontend & GPU: will-change Restricted to Interactive States ───
    rules.push(Rule::new(
        "PERF-GPU-WILL-CHANGE",
        "frontend",
        Severity::Warning,
        "Static will-change at Rest",
        "Static 'will-change' consumes persistent GPU textures at rest. Restrict strictly to :hover / interaction selectors.",
        r"will-change:\s*(transform|opacity)",
        &["css"],
        Some("Apply 'will-change: transform' strictly under interactive selectors (:hover, .is-hovered) and release at rest."),
    ));

    // ── 25. Frontend: Decoupling Network Calls from Pages ──────────────────
    rules.push(Rule::new(
        "FRONT-MODULAR-HOOKS",
        "frontend",
        Severity::Warning,
        "Direct Network Invocation in Page Layer",
        "Pages are pure layout orchestrators (<400 lines). Direct API or WebSocket calls violate architectural decoupling.",
        r"(fetch\(|axios\.|new WebSocket\()",
        &["tsx"],
        Some("Extract API calls and mutation logic into a Custom Hook in 'src/features/<domain>/hooks/'."),
    ));

    // ── 26. Frontend: Prohibition of Silenced Errors without Visual Feedback
    rules.push(Rule::new(
        "FRONT-FEEDBACK-ON-ERROR",
        "frontend",
        Severity::Warning,
        "UI Error without Visual Feedback",
        "Catch blocks that only log to console leave users without visual feedback when an action fails.",
        r"console\.(error|warn)\(",
        &["tsx", "ts"],
        Some("Add notification via toast.error('Message') or update component error state for visual feedback."),
    ));

    // ── 27. Frontend: Prohibition of Hardcoded Localhost URLs ─────────────
    rules.push(Rule::new(
        "FRONT-NO-HARDCODED-HOST",
        "frontend",
        Severity::Error,
        "Hardcoded Localhost URL in Frontend",
        "Absolute localhost URLs break in production behind reverse proxies.",
        r"(?m)^.*stenio-frontend-marker.*$",
        &["tsx", "ts", "js"],
        Some("Use relative paths (/api/...) or load URL via 'import.meta.env.VITE_API_URL'."),
    ));

    // ── 28. Database: Mandatory Idempotency in SQL Migrations ──────────────
    rules.push(Rule::new(
        "DB-IDEMPOTENT-MIGRATION",
        "db",
        Severity::Error,
        "Non-Idempotent SQL Migration",
        "DDL statements in migrations/ must use IF NOT EXISTS or IF EXISTS for safe re-execution.",
        r"(?m)^.*stenio-migration-marker.*$",
        &["sql"],
        Some("Add 'IF NOT EXISTS' to CREATE or 'IF EXISTS' to DROP to guarantee idempotency."),
    ));

    // ── 29. Infrastructure: Mesh Canonical Topology Compliance ────────────
    rules.push(
        Rule::new(
            "INFRA-TOPOLOGY-COMPLIANCE",
            "infra",
            Severity::Error,
            "Deploy Target Outside Declared Topology",
            "A deploy target names a host that no `[topology]` node list of steniocheck.toml declares.",
            r#"(?im)^\s*(?:export\s+|-\s+|Environment=)?["']?deploy[_-]?(?:target|host|node)s?["']?\s*[=:]\s*["']?(?P<target>[^"'#;]*)"#,
            &["sh", "ini", "yml", "yaml"],
            Some("Declare the host in a `[topology]` node list, or deploy to a declared one."),
        )
        .limited_to(
            config
                .topology
                .as_ref()
                .map(crate::config::TopologyConfig::nodes)
                .unwrap_or_default(),
        ),
    );

    // ── 29.1 Host: udev rule that grants write access to everyone (GB-427) ──
    // A MODE whose other-write bit is set (`0666`, `0777`, `666`) lets any local user write the
    // device node. Rules shipped by a package are excluded: the package owns its own mode, and
    // rewriting it in the mirror changes nothing on the device.
    let mut udev = Rule::new(
        "INFRA-UDEV-WORLD-WRITABLE",
        "infra",
        Severity::Error,
        "udev Rule World-Writable Device Mode",
        "A udev rule outside the package directories grants the other (world) write bit through MODE, so every local user can write the device node (GB-427).",
        r#"(?im)\bMODE\s*(?::|\+=|=)\s*"?0?[0-7]{2}[67]\b"?"#,
        &["rules"],
        Some(
            "Grant the group, not everyone: `MODE=\"0660\", GROUP=\"plugdev\"`; a mode shipped by a package belongs to the package.",
        ),
    );
    udev.path_excludes = vec!["lib/udev/rules.d/".to_string()];
    rules.push(udev);

    // ── 30. Rust: Prohibition of Unbounded Asynchronous Channels ───────────
    rules.push(Rule::new(
        "RUST-NO-UNBOUNDED-CHANNEL",
        "rust",
        Severity::Error,
        "Unbounded Asynchronous Channel (Unbounded MPSC)",
        "Unbounded channels 'unbounded_channel()' apply no backpressure and risk Out-Of-Memory (OOM) crashes. Use bounded channels 'channel(N)'.",
        r"\b(tokio::sync::mpsc::|mpsc::)unbounded_channel\(",
        &["rs"],
        Some("Replace 'mpsc::unbounded_channel()' with 'mpsc::channel(buffer_size)' defining explicit backpressure capacity."),
    ));

    // ── 31. Rust: Prohibition of Synchronous Process Command in Tokio ──────
    rules.push(Rule::new(
        "RUST-ASYNC-BLOCKING-CMD",
        "rust",
        Severity::Error,
        "Synchronous Process Command in Async Runtime",
        "std::process::Command::new() blocks Tokio runtime threads. In async code, use tokio::process::Command.",
        r"\bstd::process::Command::new\(",
        &["rs"],
        Some("Replace 'std::process::Command::new' with 'tokio::process::Command::new' and use '.await', or wrap in 'tokio::task::spawn_blocking'."),
    ));

    // ── 32. Rust: Prohibition of Synchronous Mutex Held Across Await ───────
    rules.push(Rule::new(
        "RUST-NO-SYNC-MUTEX-AWAIT",
        "rust",
        Severity::Warning,
        "Synchronous Mutex Held Across Await Point",
        "Holding a std::sync::Mutex lock across .await points causes deadlocks and violates Send. Use tokio::sync::Mutex or drop guard before await.",
        r"\bstd::sync::Mutex\b",
        &["rs"],
        Some("Replace 'std::sync::Mutex' with 'tokio::sync::Mutex', or ensure synchronous guard is dropped via drop(guard) before any .await."),
    ));

    // ── 33. Rust: Idiomatic Arc::clone(&ptr) Convention ────────────────────
    rules.push(Rule::new(
        "RUST-IDIOMATIC-ARC-CLONE",
        "rust",
        Severity::Warning,
        "Non-Idiomatic Arc Cloning",
        "RFC 258 / Clippy convention: prefer 'Arc::clone(&ptr)' over 'ptr.clone()' to make atomic pointer duplication explicit.",
        r"\b[A-Za-z0-9_]+_arc\.clone\(\)|\b(arc_|shared_)[A-Za-z0-9_]*\.clone\(\)",
        &["rs"],
        Some("Replace 'ptr.clone()' with 'Arc::clone(&ptr)' to maintain idiomatic, explicit Rust code."),
    ));

    // ── 34. Rust: Preference for Slices (&str / &[T]) in Parameters ────────
    rules.push(Rule::new(
        "RUST-IDIOMATIC-SLICES",
        "rust",
        Severity::Warning,
        "Non-Idiomatic Signature with &String or &Vec<T>",
        "Function signatures should not take references to concrete collections (&String or &Vec<T>). Use slices '&str' and '&[T]'.",
        r"\bfn\s+[a-z0-9_]+\s*(?:<[^>]+>)?\s*\([^)]*:\s*&(?:mut\s+)?(String\b|Vec<)",
        &["rs"],
        Some("Replace parameter '&String' with '&str' and '&Vec<T>' with '&[T]' to avoid allocations and accept any slice or literal."),
    ));

    // ── 35. Rust: Mandatory Error Handling in tokio::spawn ─────────────────
    rules.push(Rule::new(
        "RUST-SPAWN-ERROR-HANDLING",
        "rust",
        Severity::Warning,
        "Orphan tokio::spawn without Error Handling or Tracing",
        "Async tasks spawned via 'tokio::spawn' without JoinHandle handling or tracing instrumentation silently swallow panics and errors.",
        r"(?m)^\s*tokio::spawn\s*\(\s*async\s+move\s*\{",
        &["rs"],
        Some("Retain JoinHandle (let handle = tokio::spawn(...)) or instrument task with '.instrument(tracing::info_span!(...))' for observability on panic."),
    ));

    // ── 36. Governance: Lowercase Kebab-Case Directory Naming ──────────────
    rules.push(Rule::new(
        "GOV-NAMING-KEBAB-CASE",
        "gov",
        Severity::Warning,
        "Directory Naming Violates Kebab-Case",
        "Workspace and homelab directories must follow lowercase kebab-case naming standard defined in agent-conventions.md.",
        r"(?m)^.*stenio-naming-marker.*$",
        &["*"],
        Some("Rename directory to lowercase kebab-case (e.g. sumaenima-hub, stirps-petri)."),
    ));

    // ── 36.1 Batch GB-740..771: five invariants that only a by-hand check found ──

    // GB-756: a merge conflict cannot land as content.
    rules.push(Rule::new(
        "CODE-MERGE-CONFLICT-MARKERS",
        "gov",
        Severity::Error,
        "Merge Conflict Marker Committed",
        "A line of seven '<', '=' or '>' is a conflict marker: the file was added to the index with the unresolved conflict inside it, so the repository ships a document that renders garbage.",
        r"(?m)^(<{7}|={7}|>{7})( |$)",
        &["md", "rs", "ts", "tsx", "js", "py", "sh", "yml", "yaml", "toml", "json"],
        Some("Resolve the conflict, delete the marker lines and both sides you did not keep, then stage the file again."),
    ));

    // GB-764 / GB-758 / GB-762: a temp path whose only uniqueness is the pid collides in a sandbox.
    rules.push(Rule::new(
        "RUST-PID-ONLY-TEMP-PATH",
        "rust",
        Severity::Warning,
        "Temporary Path Unique Only By Process Id",
        "A temp directory or file named from std::process::id() alone is unique per process only where a process has its own pid (GB-758/GB-762): in an agent sandbox every process reports pid 1, two runs share one path and one of them deletes the other's tree.",
        r#"\.join\(format!\("[^"]*\{\}"\s*,\s*std::process::id\(\)\s*\)"#,
        &["rs"],
        Some("Add entropy that is not the pid (a counter, a nonce, the test's own label) or use a crate that creates the exclusive directory for you."),
    ));

    // GB-745: a release must fail naming the engine major that has no action track.
    rules.push(Rule::new(
        "CI-RELEASE-TRACK-DEFAULT-UNNAMED",
        "ci",
        Severity::Error,
        "Release Track Map Defaults Without Naming The Major",
        "The release workflow maps the engine major to the action track; a default arm that exits silently makes a new major fail at 'Move major tag', after the binary is published and the number burnt (GB-745).",
        r"(?m)^\s*\*\)\s*exit\s+[1-9]+\s*;;?\s*$",
        &["yml", "yaml"],
        Some("Name the missing major in the default arm: `*) echo \"no action track declared for $major\" >&2; exit 1 ;;`."),
    ));

    // GB-771: the deny list must not pre-deny a verb that needs no terminal.
    rules.push(Rule::new(
        "GATE-POLICY-DENIES-OWNER-FREE-VERB",
        "gov",
        Severity::Warning,
        "Agent Deny List Refuses An Owner-Free Verb",
        "`stenio backlog adopt` needs no terminal since PR #137 (README: it records a backlog_adopt event with --why); a GATE-SELF pattern on the bare command refuses an agent shell that changes nothing, and the pattern cannot be satisfied because it matches the command text before the process runs.",
        r#""stenio backlog adopt !--help""#,
        &["toml"],
        Some("Deny only the acceptance of a changed file: `\"stenio backlog adopt --force !--help\"`."),
    ));

    // GB-763: counting systemctl --failed raw starts from a floor of dead session scopes.
    rules.push(Rule::new(
        "HOMELAB-FAILED-UNITS-RAW-COUNT",
        "infra",
        Severity::Warning,
        "Failed Units Counted Without Excluding Session Scopes",
        "A pipeline that counts `systemctl --failed` directly mixes dead ssh session-*.scope units with real failures: kuaray answers 42, of which 41 are session scopes, so the one real failure is invisible (GB-763).",
        r"(?m)^[^\n]*systemctl\s+--failed(?:\s+-[-a-z=0-9]+)*\s*\|\s*(?:wc\s+-l|rg\s+-c)",
        &["sh"],
        Some("Filter the transient scopes before counting (`| rg -v 'session-.*\\.scope'`) and print the excluded count, or report through `stenio health`."),
    ));

    // ── 37. Governance: Shell Redirection into a Protected Instruction File ──
    rules.push(Rule::new(
        "GATE-PROTECTED-SHELL-WRITE",
        "gov",
        Severity::Error,
        "Shell Redirection into a Protected Instruction File",
        "A shell redirection or `tee` that writes AGENTS.md, SOUL.md, CLAUDE.md or GEMINI.md bypasses the approval guard the file tools honour (GB-560): the same content reaches the instruction file with no consent and no audit line.",
        r"(?m)(?:>>?|\btee\s+(?:-a\s+)?)\s*[^\s|;&]*\b(?:AGENTS|SOUL|CLAUDE|GEMINI)\.md\b",
        &["sh", "bash"],
        Some("Write the instruction file with the file tool, so the approval guard and the audit see the change, and keep the note in the commit message instead."),
    ));

    // ── 38. Observability: Publisher Discards the Response Body Read ─────────
    rules.push(Rule::new(
        "NTFY-PUBLISHER-READ-DISCARDED",
        "infra",
        Severity::Warning,
        "Publisher Discards the Response Body Read Error",
        "`let _ = ...read_to_end(...)` throws away the transport error, so 'the server did not answer' and 'the server answered with an empty body' are reported as the same failure (GB-540); the publisher then blames the wrong side.",
        r"let\s+_\s*=[^;\n]*read_to_end\(",
        &["rs"],
        Some("Bind the result and report it: `let n = body.read_to_end(&mut buf)?;` or log the transport error beside the HTTP status."),
    ));

    // ── 39. Observability: Publish Whose Result Is Muted ────────────────────
    rules.push(Rule::new(
        "NTFY-PUBLISH-MUTED",
        "infra",
        Severity::Warning,
        "ntfy Publish Muted with a Discarded Exit Status",
        "A publish whose output is discarded and whose exit status is forced to zero reports a delivery it never observed (GB-553): an HTTP 400 or 413 is logged as 'sent'.",
        r"(?m)^[^\n]*(?:curl|\bxh\b)[^\n]*(?:ntfy|NTFY_)[^\n]*(?:>\s*/dev/null|2>&1)[^\n]*(?:\|\||;|&&|\s)true\b",
        &["sh", "bash"],
        Some("Keep the status: request it (`curl -fsS -w '%{http_code}'`, `xh --check-status`), log 'FAILED <code>' and exit non-zero."),
    ));

    // ── 40. Infrastructure: DoT Forward Zone Without a Certificate Bundle ───
    rules.push(Rule {
        must_match: true,
        requires_pattern: Some(r"forward-tls-upstream:\s*(?:yes|true)|@853".to_string()),
        ..Rule::new(
            "DNS-FORWARD-DOT-CERT",
            "infra",
            Severity::Error,
            "DNS-over-TLS Forward Zone Without a Certificate Bundle",
            "An unbound forward-zone that asks for TLS (`forward-tls-upstream: yes` or `@853`) without `tls-cert-bundle` in the server clause is accepted by unbound-checkconf and fails at runtime with a certificate verify error (GB-565).",
            r"tls-cert-bundle\s*:",
            &["conf"],
            Some("Add `tls-cert-bundle: /etc/ssl/certs/ca-certificates.crt` to the server clause, then restart unbound."),
        )
    });

    // ── 41. Observability: Prometheus Rule with a Bare `up` Selector ────────
    rules.push(Rule::new(
        "PROM-UP-BROAD-SELECTOR",
        "infra",
        Severity::Warning,
        "Prometheus Alert Rule with a Bare `up` Selector",
        "`up == 0` with no job or instance matcher is a superset of every scoped `up{job=...}` rule, so demoting the narrower rule changes nothing: the broad one still pages for the same targets (GB-537).",
        r"(?m)^\s*-?\s*expr:\s*up\s*==\s*0\s*$",
        &["yml", "yaml"],
        Some("Scope the broad rule to the targets it owns (`up{job!~\"a|b\"} == 0`) or delete it and keep the per-job rules."),
    ));

    // ── 42. GB-577..613 batch: five deterministic shapes the fleet kept finding by hand ──

    // GB-607: a documented command substitution cut by the output redaction layer names a path
    // that no longer exists on disk, so a verifier reads the fix as unapplied.
    rules.push(Rule::new(
        "DOC-TRUNCATED-SUBSHELL",
        "doc",
        Severity::Error,
        "Truncated Command Substitution in a Document",
        "A command substitution carrying an ellipsis is a path the redaction layer cut: the documented command is not the one on disk.",
        r"\$\([^)\n]*\.\.\.",
        &["md"],
        Some("Write the full path inside $(...), read the file with --raw when the output is redacted, and re-verify that it resolves."),
    ));

    // GB-599: a backup tree exported rw to two or more clients lets any host rewrite the restore
    // source; each per-host subdirectory must be rw to exactly one client.
    let mut shared_export = Rule::new(
        "INFRA-NFS-EXPORT-SHARED-RW",
        "infra",
        Severity::Error,
        "Shared Backup Export Opens Write To Several Clients",
        "An /etc/exports line grants rw on a backup tree to two or more clients, so any of them can rewrite the restore source.",
        r"^\s*/mnt/BACKUP\S*\s+(?:\S+\(rw[^)]*\)\s*){2,}",
        &[""],
        Some(
            "Export each per-host backup subdirectory rw to exactly one client and keep the shared trees ro.",
        ),
    );
    shared_export.path_includes = vec!["etc/exports".to_string()];
    rules.push(shared_export);

    // GB-587: Portuguese prose in a managed host config (a comment or a unit Description) is the
    // drift the vault gate never sees, because it judges the vault and not /etc.
    let mut conf_portuguese = Rule::new(
        "CONF-NO-PORTUGUESE-PROSE",
        "gov",
        Severity::Error,
        "Portuguese Prose in a Managed Host Configuration",
        "A comment or unit Description in a managed config surface is Portuguese; the fleet reads English (governance/language-policy.md).",
        r"(?i)^\s*(?:#|Description\s*=).*\b(?:não|nao|configuração|configuracao|arquivo|caminho|servidor|serviço|servico|porta|habilitar|desabilitar|permitir|bloqueado|sempre|quando|depois|antes|através|atras|está|esta|para|uma)\b",
        &["conf", "service"],
        Some(
            "Translate the comment or Description into English; the evidence lives in the unit or drop-in, not in a chat message.",
        ),
    );
    conf_portuguese.path_includes = vec![
        "/etc/".to_string(),
        "etc/systemd/".to_string(),
        "etc/unbound/".to_string(),
        "etc/config-backup".to_string(),
    ];
    rules.push(conf_portuguese);

    // GB-597: a data-source read with stderr silenced turns a failed read into an empty answer,
    // and the count of zero is reported as fact.
    rules.push(Rule::new(
        "SH-SWALLOWED-STDERR-READ",
        "infra",
        Severity::Warning,
        "Data-Source Read Silenced, Empty Read Is Not an Answer",
        "A command substitution on sqlite3, jq, ssh, fd or cat discards stderr, so a failed read and an empty result are indistinguishable.",
        r"\$\([^\n]*\b(?:sqlite3|jq|ssh|fd|cat)\b[^\n]*2>\s*/dev/null",
        &["sh", "bash"],
        Some("Let stderr through, or test -n \"$var\" before the value feeds a count or a decision."),
    ));

    // GB-579: an ntfy publish that mutes its own failure tells the timer the alert was delivered.
    rules.push(Rule::new(
        "SEC-NTFY-MUTED-PUBLISH",
        "sec",
        Severity::Error,
        "Ntfy Publish Silences Its Own Failure",
        "A curl/xh publish to ntfy ends in || true, || :, or 2>/dev/null, so a failed delivery is reported as success to the timer.",
        r"(?i)\b(?:curl|xh)\b[^|\n]*\bntfy\b[^|\n]*(?:\|\|\s*(?:true|:)|2>\s*/dev/null)",
        &["sh", "bash"],
        Some("Let the publish fail and bound it with --max-time/--timeout; the unit failure must stay visible."),
    ));

    // ── 43. Batch pr153: rules the fleet kept finding by hand ──

    // ── 38. Infrastructure: A Data Mount That Cannot Survive A Dead Disk ────
    // GB-706: /mnt/storage (sdb1) was unmounted since 2026-11-15, mnt-storage.mount failed
    // on a dependency and the kernel logged medium errors. A mount unit whose options are
    // bare `defaults` (or `auto`) makes a dead disk a boot dependency and declares no
    // degradation. Only the bare-token shape is accused: `nofail,defaults` and
    // `defaults,nofail` both name the option the rule asks for.
    rules.push(Rule::new(
        "INFRA-MOUNT-NOFAIL",
        "infra",
        Severity::Error,
        "Mount Entry Without nofail",
        "A mount unit whose Options= is exactly `defaults` or `auto` declares no `nofail`: a dead or late disk then blocks the boot and the failure is not contained. GB-706 measured /mnt/storage unmounted for three weeks with systemd-fsck exit 4 and kernel medium errors.",
        r"(?m)^\s*Options=\s*(?:defaults|auto)\s*$",
        &["mount"],
        Some("Add `nofail` to Options= (`Options=nofail,defaults`, or the fstab options column) so a missing disk degrades the mount instead of the boot."),
    ));
    // ── 39. Systemd: A Recurring Timer Under Thirty Seconds ────────────────
    // GB-724: hl-netwatch-metrics.timer ran OnUnitInactiveSec=15s on ybytu (952 MB, 2 vCPU)
    // and forked six probes 5760 times a day. A recurrent cadence below 30 s is refused with
    // the value read from the unit; a delay (OnBootSec, OnStartupSec) is not a recurring
    // cadence and stays silent.
    rules.push(Rule::new(
        "SYSTEMD-TIMER-SUB-30S",
        "infra",
        Severity::Error,
        "Recurring Timer Fires Under Thirty Seconds",
        "A timer whose OnUnitInactiveSec= or OnUnitActiveSec= is below 30 s forks its service thousands of times a day; on a small host the fork+exec storm is the load. GB-724 measured 15 s, 5760 forks/day, on a 952 MB host.",
        r"(?m)^\s*On(?:UnitInactive|UnitActive)Sec=(?:[1-9]|1[0-9]|2[0-9])s\s*$",
        &["timer"],
        Some("Raise the cadence to 30 s or more, or replace the per-run probes with one long-running collector that samples in-process."),
    ));
    // ── 40. Gate: Audit Mode Must Keep The Trust Anchor Denied ─────────────
    // GB-733: the owner made traceability the condition of running any command, and
    // GATE-TRUST is the only rule whose removal makes the record self-audited. A host policy
    // that declares `mode = "audit"` is judged: deny_rules must still name GATE-TRUST. A
    // policy without audit mode is not judged at all (the context keeps the rule silent).
    let mut audit_mode = Rule::new(
        "GATE-AUDIT-DROPS-TRUST",
        "gate",
        Severity::Error,
        "Audit Mode Without GATE-TRUST In deny_rules",
        "A host policy that runs in audit mode must keep GATE-TRUST in deny_rules: audit mode records instead of blocking, so a policy that drops the trust anchor audits itself and proves nothing.",
        r#"(?m)^\s*deny_rules\s*=\s*\[[^\]]*"GATE-TRUST""#,
        &["toml"],
        Some(
            "Add \"GATE-TRUST\" to deny_rules of the audit-mode host policy, or leave audit mode.",
        ),
    );
    audit_mode.must_match = true;
    audit_mode.requires_pattern = Some(r#"(?m)^\s*mode\s*=\s*"audit"\s*$"#.to_string());
    audit_mode.severity_without_requires = None;
    rules.push(audit_mode);
    // ── 41. Backlog: Non-English Text Outside The Item Cell ────────────────
    // GB-722: `backlog repair-text` rewrites the Item cell only, so Portuguese in the Origin
    // cell keeps a row failing LANG-ENGLISH-REQUIRED after the Item was translated. This rule
    // names that unreachable half: a queue row whose text after the Item cell carries a
    // diacritic. It is scoped to the queue files by path.
    let mut outside_item = Rule::new(
        "BACKLOG-TEXT-OUTSIDE-ITEM",
        "backlog",
        Severity::Warning,
        "Non-English Text Outside The Item Cell",
        "A queue row carries accented non-English text after the Item cell, where `stenio backlog repair-text` never writes: the verb translates the Item cell only and the row keeps failing LANG-ENGLISH-REQUIRED.",
        r"(?m)^\|(?:[^|\n]*\|){3}[^\n]*[ãõáéíóúçÃÕÁÉÍÓÚÇ]",
        &["md"],
        Some(
            "Translate the Origin/Evidence cell by hand, or move the wording the verb can reach into the Item cell.",
        ),
    );
    outside_item.path_includes = vec!["backlog".to_string()];
    rules.push(outside_item);
    // ── 42. Documentation: A Parity Canary The Deny Lists Block ────────────
    // GB-731: three notes named ge.globo.com as the resolver-parity canary while both deny
    // lists carried it, so the documented check answered 0.0.0.0 and proved nothing.
    rules.push(Rule::new(
        "DOC-CANARY-BLOCKED",
        "doc",
        Severity::Error,
        "Documented Canary Is On The Deny Lists",
        "A document names a domain as a resolver-parity canary while the Pi-hole/AdGuard deny lists carry it, so the documented check answers 0.0.0.0 and proves nothing. GB-731 measured ge.globo.com in three notes.",
        r"(?i)(?:\bcanary\b[^\n]{0,120}\b[a-z0-9.-]*globo\.com\b|globo\.com[^\n]{0,120}\bcanary\b)",
        &["md"],
        Some("Pick a canary domain neither deny list carries, and prove it with `dig` on every resolver before documenting it."),
    ));

    // ── 44. Batch pr154: rules the fleet kept finding by hand ──

    // ── 37. Infra: a container image pinned by tag alone (GB-331) ──────────
    // An upstream base tag moved between two builds (local and registry images of one tag held
    // different framework versions) and a third-party stack image moved under its tag before a
    // production deploy. A pull that must be reproducible names a digest; the em dash here is
    // the end of the line, so `image:tag@sha256:…` and `FROM scratch` stay silent.
    rules.push(
        Rule::new(
            "IMAGE-PIN-DIGEST",
            "infra",
            Severity::Error,
            "Container Image Pinned by Tag Without a Digest",
            "A published tag can be re-pointed at any time. An image named by tag alone gives two builds of the same commit two different runtimes.",
            r"(?m)^\s*FROM\s+(?:--platform=\S+\s+)?[A-Za-z0-9._/-]+:[A-Za-z0-9._-]+\s*(?:[Aa][Ss]\s+\w+)?\s*$",
            &["", "dockerfile", "prod"],
            Some("Name the digest: FROM image:tag@sha256:<64 hex>; `docker buildx imagetools inspect image:tag` prints it."),
        )
        .only_in(&["Dockerfile"]),
    );
    // ── 38. Infra: a docker socket proxy with POST enabled (GB-323) ────────
    // Three of five socket proxies ran with POST and CONTAINERS enabled and no authentication —
    // root over the docker socket, reachable from the tailnet. The rule judges a file that
    // actually runs the proxy, so a read-only proxy and an unrelated compose stay silent.
    rules.push(
        Rule::new(
            "SOCKET-PROXY-POST",
            "infra",
            Severity::Error,
            "Docker Socket Proxy Allows POST",
            "A socket proxy with POST=1 hands root-equivalent control of the host to anything that can reach it; it is a write path to every container and volume.",
            r#"(?m)^\s*POST\s*[:=]\s*["']?(?:1|true)\s*$"#,
            &["yml", "yaml", "env"],
            Some("Keep the proxy read-only: POST: 0 and CONTAINERS: 0. A verb enabled for a named consumer is a declared exception, not a default."),
        )
        .only_within("docker-socket-proxy"),
    );
    // ── 39. Governance: a repository copy of a built-in rule (GB-382) ──────
    // The GOV-LOG-EN custom rule is a copy in ten repository files in three versions, so a fix
    // in one repository never reaches the others. The built-in rule is the one definition.
    rules.push(
        Rule::new(
            "CONF-CUSTOM-RULE-COPIES-BUILTIN",
            "gov",
            Severity::Error,
            "Custom Rule Re-declares a Built-in Rule Id",
            "A steniocheck.toml that declares an id the engine already ships is a drifting copy: it overrides the built-in rule in that repository and nowhere else.",
            r#"(?m)^\s*id\s*=\s*"GOV-LOG-EN"\s*$"#,
            &["toml"],
            Some("Delete the [[rule]] block: GOV-LOG-EN ships with the engine. Change the built-in rule once, in the engine."),
        )
        .only_in(&["steniocheck.toml"]),
    );
    // ── 40. Governance: the OpenCode guard ignores the patch tool (GB-359) ─
    // The plugin's tool switch lists write and edit only, so a config clobber made through
    // `patch` never reaches the clobber guard. The file must name the tool it judges.
    rules.push(
        Rule::new(
            "HOOK-PATCH-UNGUARDED",
            "gov",
            Severity::Error,
            "Guard Plugin Does Not Judge the Patch Tool",
            "A guard that lists the tools it judges and omits one of them fails open for that tool: the edit lands and no hook sees it.",
            r"\bpatch\b",
            &["ts"],
            Some("Pass every file of a patch to the clobber guard before it is written."),
        )
        .only_in(&["rust-tools-guard"])
        .must_contain(),
    );
    // ── 41. Governance: a queue row that leaves its directory (GB-344) ─────
    // A published queue row pointed at ../agents/ and the vault scan said nothing, while the
    // published copy reported three errors. A published queue is self-contained or it is red.
    rules.push(
        Rule::new(
            "PUBLISHED-REF-OUTSIDE-TREE",
            "gov",
            Severity::Error,
            "Queue Row Links Outside Its Directory",
            "A queue row whose link starts with ../ resolves only in the tree it was written in; the published copy ships a broken reference.",
            r"(?m)^\|\s*[*`]*\*\*[A-Z]{2}-\d+\*\*[*`]*\s*\|.*\]\(\.\./",
            &["md"],
            Some("Link inside the queue directory, or move the note with it. A published queue is self-contained."),
        )
        .only_in(&["backlog.md"]),
    );

    // ── 45. Batch pr156: rules the fleet kept finding by hand ──

    // ── 36.1 Rust: Absolute Host Path in a Constant (GB-657) ───────────────
    // A const naming a vault or data root that hardcodes /mnt, /home or /srv only works on
    // the machine it was written on. The root is discoverable from the working tree or
    // receivable as --path, so the literal is a defect, not a default.
    rules.push(Rule::new(
        "RUST-NO-HOST-PATH",
        "rust",
        Severity::Error,
        "Absolute Host Path in a Rust Constant",
        "A const naming a vault or data root must not hardcode an absolute host path (/mnt, /home, /srv); discover it from the tree or receive it as --path.",
        r#"(?m)^\s*(?:pub\s+)?const\s+[A-Z0-9_]*(?:VAULT|ROOT|DATA)[A-Z0-9_]*\s*:\s*&(?:'static\s+)?str\s*=\s*"(?:/mnt|/home|/srv)/"#,
        &["rs"],
        Some("Discover the root from the working tree, or take it from --path / STENIO_VAULT."),
    ));
    // ── 36.2 Host operations: systemctl show inventory and block split (GB-659) ──
    // `systemctl show '*.service'` lists only the units loaded in memory, so a timer-driven
    // collector between runs disappears. And systemd promises no property order, so a parser
    // that starts a block on Id= attributes properties to the wrong unit; the blank line
    // systemd prints after each unit is the only separator.
    let mut systemctl_split = Rule::new(
        "HOSTOPS-SYSTEMCTL-SHOW-SPLIT",
        "infra",
        Severity::Error,
        "systemctl show Inventory Glob or Id= Block Split",
        "`systemctl show '*.service'` lists only loaded units, and its property order is not promised: inventory with list-unit-files and split blocks on the blank line systemd prints, never on Id=.",
        r#"(?m)(?:systemctl\s+show\s+['"]?\*\.service|(?:split|split_inclusive)\(\s*"Id=")"#,
        &["rs"],
        Some(
            "Inventory with `systemctl list-unit-files --type=service | rg -v '@' | xargs systemctl show`, and split the output on the blank line, not on Id=.",
        ),
    );
    systemctl_split.path_includes = vec!["hostops".to_string()];
    rules.push(systemctl_split);
    // ── 36.3 ACL: tailnet IP literal outside the hosts section (GB-692) ────
    // A grant or test pinned to a 100.64.0.0/10 literal survives a node rebuild with every
    // assertion green while the ledger path points at the old address. The alias in `hosts`
    // is the one place a literal belongs (the retired v3/v4 generations are kept as history).
    let mut acl_literal = Rule::new(
        "ACL-IP-LITERAL-OUTSIDE-HOSTS",
        "sec",
        Severity::Error,
        "Tailnet IP Literal Outside the hosts Section",
        "A grant or test must reference a host alias, not a 100.64.0.0/10 literal: a rebuild re-IPs the node and every pinned assertion stays green.",
        r#"(?m)"(?:src|dst|accept|deny)"\s*:\s*(?:\[\s*)?"100\.(?:6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.\d{1,3}\.\d{1,3}""#,
        &["hujson"],
        Some(
            "Declare the address once in `hosts` and reference its alias in grants[].src/dst and tests[].accept/deny.",
        ),
    );
    acl_literal.path_excludes = vec!["acl-v3".to_string(), "acl-v4".to_string()];
    rules.push(acl_literal);
    // ── 36.4 Documents: retired runtime presented as current (GB-694) ──────
    // A live document that says the API runs Uvicorn describes a stack that was retired;
    // the honest history belongs in ADR, archive, handoff, changelog, licence and versioning
    // documents, which are allowed by path below.
    let mut retired_runtime = Rule::new(
        "DOC-RETIRED-RUNTIME-CURRENT",
        "doc",
        Severity::Warning,
        "Retired Runtime Presented as Current",
        "A live document must not present FastAPI, Uvicorn or Alembic as the runtime today; retired stacks belong in ADR, archive, handoff, changelog, licence or versioning documents.",
        r"(?i)\b(?:api|server|backend|stack|service)\b[^.\n]{0,40}\b(?:runs?|uses?|serves?|is\s+built\s+(?:on|with)|is\s+served\s+(?:by|with))\b[^.\n]{0,40}\b(?:fastapi|uvicorn|alembic)\b",
        &["md"],
        Some(
            "Describe the current Rust runtime, or move the retired-stack statement to a historical document.",
        ),
    );
    retired_runtime.path_excludes = vec![
        "docs/adr/".to_string(),
        "docs/archive/".to_string(),
        "handoff".to_string(),
        "CHANGELOG".to_string(),
        "changelog".to_string(),
        "versioning.md".to_string(),
        "third-party".to_string(),
        "backlog.md".to_string(),
        "backlog-archive.md".to_string(),
    ];
    rules.push(retired_runtime);
    // ── 36.5 Docker: daemon log default differs from the fleet policy (GB-699) ──
    // Every container that does not override LogConfig inherits the daemon default. A
    // daemon.json shipped with a tree must therefore declare json-file with max-size 10m and
    // max-file 3; a host whose file is absent cannot be read from here and is not judged.
    let mut daemon_default = Rule::new(
        "DOCKER-DAEMON-LOG-DEFAULT",
        "infra",
        Severity::Warning,
        "Docker Daemon Log Default Differs from the Fleet Policy",
        "A daemon.json must declare the log driver json-file with max-size 10m and max-file 3: it is the default every new container inherits.",
        r#"(?s)"log-driver"\s*:\s*"json-file".*"max-size"\s*:\s*"10m".*"max-file"\s*:\s*"3""#,
        &["json"],
        Some(
            "Declare \"log-driver\": \"json-file\" with \"max-size\": \"10m\" and \"max-file\": \"3\" in daemon.json.",
        ),
    );
    daemon_default.must_match = true;
    daemon_default.path_includes = vec!["daemon.json".to_string()];
    rules.push(daemon_default);

    // ── 46. Custom and Dynamically Learned Rules (steniocheck.toml) ────────

    if let Some(custom_rules) = &config.custom_rules {
        for cr in custom_rules {
            let sev = match cr.severity.as_deref().map(|s| s.to_lowercase()).as_deref() {
                Some("warning") | Some("warn") => Severity::Warning,
                _ => Severity::Error,
            };
            let rule = Rule {
                id: cr.id.clone(),
                tag: cr.tag.clone().unwrap_or_else(|| "custom".to_string()),
                severity: sev,
                name: cr.name.clone(),
                description: cr.description.clone(),
                pattern: cr.pattern.clone(),
                file_extensions: cr.extensions.clone(),
                must_match: cr.must_match.unwrap_or(false),
                suggestion: cr.suggestion.clone(),
                fix_replacement: cr.fix_replacement.clone(),
                path_includes: cr.path_include.clone().unwrap_or_default(),
                path_excludes: cr.path_exclude.clone().unwrap_or_default(),
                // Learned rules (`--learn`) do NOT expose context: these fields
                // are engine-only, preventing artificial context rule creation.
                requires_pattern: None,
                severity_without_requires: None,
                declared_targets: None,
            };
            rules.push(rule);
        }
    }

    rules
}

/// Build, dependency and cache folders where no Frappe app keeps source.
const APP_SKIP_DIRS: [&str; 6] = [
    "target",
    "node_modules",
    ".git",
    ".venv",
    "__pycache__",
    "dist",
];

/// The Frappe app package that owns `path`, when the tree proves the path is app Python.
///
/// A Frappe app is a Python package — the folder that carries `hooks.py` beside `__init__.py` —
/// and it ships DocTypes (`<module>/doctype/<name>/<name>.json` whose top-level `doctype` is
/// `DocType`). Python is that app's server language, so `ARCH-NO-PYTHON` (ADR-036, a rule about a
/// repository that migrated to Rust) has nothing to say about it: GB-181 measured 32.791 findings
/// on one legitimate app. The walk goes up from the file and never above `root`, and the DocType
/// is required, so a Rust repository with a loose `.py`, or a `.py` placed outside the app package
/// (`app/server/main.py` next to `demoapp/hooks.py`), is still a violation.
pub fn frappe_app_package(root: &Path, path: &Path) -> Option<PathBuf> {
    if !path.starts_with(root) {
        return None;
    }
    let mut dir = path.parent()?;
    loop {
        if dir.join("hooks.py").is_file() && dir.join("__init__.py").is_file() && ships_doctype(dir)
        {
            return Some(dir.to_path_buf());
        }
        if dir == root {
            return None;
        }
        dir = dir.parent()?;
    }
}

/// Whether `pkg` holds at least one `doctype/<name>/<name>.json` that declares a DocType.
fn ships_doctype(pkg: &Path) -> bool {
    let mut pending = vec![(pkg.to_path_buf(), 0u8)];
    while let Some((dir, depth)) = pending.pop() {
        if depth > 4 {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            if APP_SKIP_DIRS.iter().any(|skip| name == *skip) {
                continue;
            }
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if !kind.is_dir() {
                continue;
            }
            if name == "doctype" {
                if declares_doctype(&entry.path()) {
                    return true;
                }
                continue;
            }
            pending.push((entry.path(), depth + 1));
        }
    }
    false
}

/// Whether one folder below `doctype/` holds a JSON that names itself a DocType.
fn declares_doctype(folder: &Path) -> bool {
    let Ok(entries) = fs::read_dir(folder) else {
        return false;
    };
    for entry in entries.flatten() {
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if !kind.is_dir() {
            continue;
        }
        let Ok(files) = fs::read_dir(entry.path()) else {
            continue;
        };
        for file in files.flatten() {
            if file.path().extension().is_none_or(|e| e != "json") {
                continue;
            }
            let declared = fs::read_to_string(file.path())
                .ok()
                .and_then(|text| serde_json::from_str::<Value>(&text).ok())
                .and_then(|v| v.get("doctype").and_then(Value::as_str).map(str::to_owned));
            if declared.as_deref() == Some("DocType") {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod udev_and_layout_tests {
    use super::*;

    /// GB-427: the rule refuses a world-writable mode and never judges a rule a package ships.
    #[test]
    fn a_package_udev_rule_is_out_of_scope() {
        let rules = get_rules_from_config(&SteniocheckConfig::default());
        let Some(udev) = rules.iter().find(|r| r.id == "INFRA-UDEV-WORLD-WRITABLE") else {
            panic!("INFRA-UDEV-WORLD-WRITABLE is not in the rule set");
        };
        assert!(udev.covers_path("etc/udev/rules.d/99-local.rules"));
        assert!(udev.covers_path("/mnt/mirror/kavure/etc/udev/rules.d/50-x.rules"));
        assert!(!udev.covers_path("usr/lib/udev/rules.d/60-persistent-input.rules"));
        let Ok(re) = regex::Regex::new(&udev.pattern) else {
            panic!("pattern does not compile");
        };
        assert!(re.is_match("KERNEL==\"ttyUSB[0-9]*\", MODE=\"0666\""));
        assert!(re.is_match("MODE=\"0777\""));
        assert!(re.is_match("MODE=0666"));
        assert!(!re.is_match("KERNEL==\"ttyUSB[0-9]*\", MODE=\"0660\""));
        assert!(!re.is_match("MODE=\"0644\""));
    }

    /// GB-467: bracket notation is the same forced reflow as the dot form.
    #[test]
    fn layout_thrash_matches_both_notations() {
        let rules = get_rules_from_config(&SteniocheckConfig::default());
        let Some(layout) = rules.iter().find(|r| r.id == "PERF-NO-LAYOUT-THRASH") else {
            panic!("PERF-NO-LAYOUT-THRASH is not in the rule set");
        };
        let Ok(re) = regex::Regex::new(&layout.pattern) else {
            panic!("pattern does not compile");
        };
        assert!(re.is_match("const r = el.getBoundingClientRect();"));
        assert!(re.is_match("const r = el[\"getBoundingClientRect\"]();"));
        assert!(re.is_match("const r = el[ 'getBoundingClientRect' ]()"));
        assert!(!re.is_match("const r = cachedRect.current;"));
    }
}

#[cfg(test)]
mod app_signature_tests {
    use super::*;

    struct Tree(PathBuf);

    impl Tree {
        fn new(label: &str) -> Self {
            let root =
                std::env::temp_dir().join(format!("stenio-gb181-{}-{label}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            let _ = fs::create_dir_all(&root);
            Self(root)
        }

        fn put(&self, name: &str, body: &str) {
            let file = self.0.join(name);
            if let Some(dir) = file.parent() {
                let _ = fs::create_dir_all(dir);
            }
            let _ = fs::write(file, body);
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn app(label: &str) -> Tree {
        let tree = Tree::new(label);
        tree.put("demoapp/hooks.py", "app_name = \"demoapp\"\n");
        tree.put("demoapp/__init__.py", "");
        tree.put(
            "demoapp/demoapp/doctype/thing/thing.json",
            r#"{"doctype": "DocType", "name": "Thing"}"#,
        );
        tree.put("demoapp/demoapp/thing.py", "VALUE = 1\n");
        tree
    }

    #[test]
    fn an_app_package_owns_the_python_it_carries() {
        let tree = app("owns");
        let path = tree.0.join("demoapp/demoapp/thing.py");
        assert_eq!(
            frappe_app_package(&tree.0, &path),
            Some(tree.0.join("demoapp"))
        );
    }

    #[test]
    fn hooks_py_without_a_doctype_signs_nothing() {
        let tree = Tree::new("unsigned");
        tree.put("demoapp/hooks.py", "app_name = \"demoapp\"\n");
        tree.put("demoapp/__init__.py", "");
        tree.put("demoapp/thing.py", "VALUE = 1\n");
        assert_eq!(
            frappe_app_package(&tree.0, &tree.0.join("demoapp/thing.py")),
            None
        );
    }

    #[test]
    fn python_outside_the_package_is_not_app_python() {
        let tree = app("outside");
        tree.put("app/server/main.py", "print('x')\n");
        assert_eq!(
            frappe_app_package(&tree.0, &tree.0.join("app/server/main.py")),
            None
        );
    }

    #[test]
    fn a_rust_tree_with_a_loose_python_file_owns_nothing() {
        let tree = Tree::new("rust");
        tree.put("src/lib.rs", "pub fn f() {}\n");
        tree.put("tools/gen.py", "print('x')\n");
        assert_eq!(
            frappe_app_package(&tree.0, &tree.0.join("tools/gen.py")),
            None
        );
    }

    #[test]
    fn the_walk_does_not_climb_above_the_scanned_root() {
        let tree = app("root");
        let root = tree.0.join("demoapp");
        assert_eq!(
            frappe_app_package(&root, &root.join("demoapp/thing.py")),
            Some(root.clone())
        );
        assert_eq!(
            frappe_app_package(
                &tree.0.join("demoapp/demoapp"),
                &root.join("demoapp/thing.py")
            ),
            None
        );
    }
}
