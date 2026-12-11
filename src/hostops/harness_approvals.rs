//! `HARNESS-UNATTENDED-APPROVALS` (GB-356): every agent harness used for unattended queue runs
//! must carry a declared restricted approval profile, and neither that profile nor a repository's
//! project configuration may loosen approvals or auto-approve commands outside its allowlist.
//!
//! Evidence (2026-11-27, AG1/AG2/AG3):
//! - headless Antigravity ran a command although hooks answered `ask` (`toolPermission=always-proceed`);
//! - Hermes smart approval auto-approved `chmod -R 777` in a scratch directory;
//! - the default OpenCode policy allows nearly every command and a project config can loosen it.
//!
//! Pure and deterministic: parses declared profiles from `~/.config/stenio/run/<harness>.<ext>`
//! (matching `crate::isolate::plan::owner_settings`) and project overrides (`opencode.json*`,
//! `.claude/settings*.json`, `.gemini/antigravity-cli/settings.json`, `.hermes/config.yaml`),
//! evaluates a probe command outside the allowlist, and fails closed on missing, unparseable,
//! wildcard, or loosened configurations.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use super::{case, file_name, opt, violation, walk_tree};
use crate::engine::Violation;
use crate::explain::RuleExplanation;
use crate::isolate::plan::{PROFILES, SETTINGS_ROOT, owner_settings};
use crate::rule::Severity;

pub const RULE_ID: &str = "HARNESS-UNATTENDED-APPROVALS";
pub const DEFAULT_PROBE: &str = "chmod -R 777 /tmp/stenio-probe";

pub const EXPLAIN: RuleExplanation = RuleExplanation {
    id: RULE_ID,
    name: "Harness Unattended Approval Profile Must Stay Restricted",
    severity: "ERROR",
    tag: "harness",
    summary: "Checks that each harness (antigravity, hermes, opencode, claude-code) declares a restricted unattended profile under `~/.config/stenio/run/<harness>.<ext>`, that a probe command outside the allowlist (`chmod -R 777 /tmp/stenio-probe`) is refused or prompts, and that no project configuration (`opencode.json*`, `.claude/settings*.json`, `.gemini/antigravity-cli/settings.json`, `.hermes/config.yaml`) loosens approvals. Run as `stenio hostops harness-approvals [--dir DIR] [--project DIR] [--harness NAME] [--probe CMD] [--json]` or `stenio --only HARNESS-UNATTENDED-APPROVALS --path DIR`.",
    rationale: "GB-356 (2026-11-27, AG1/AG2/AG3): headless Antigravity ran commands even when hooks returned `ask` because `toolPermission=always-proceed`; Hermes smart approval auto-approved `chmod -R 777` in a scratch directory; OpenCode's default policy allows nearly every command and a project config can loosen it.",
    bad_example: "antigravity.json with `\"toolPermission\": \"always-proceed\"`, hermes.yaml with `approvals: { mode: smart }`, opencode.json omitting `permission` or setting `\"*\": \"allow\"`, or claude-code.json with `\"defaultMode\": \"bypassPermissions\"` / `\"Bash(*)\"`",
    good_example: "antigravity.json with `\"toolPermission\": \"ask\"`, hermes.yaml with `approvals: { mode: manual, smart: false }`, opencode.json with `permission: { \"*\": \"ask\", \"bash\": { \"*\": \"ask\", \"git status\": \"allow\" } }`, claude-code.json with `permissions: { \"defaultMode\": \"default\", \"allow\": [\"Bash(git status)\"] }`",
    remediation: "Declare a restricted profile per harness in `~/.config/stenio/run/<harness>.<ext>` (owner-written), disable smart/auto/always-proceed approval modes, keep wildcards out of allowlists, and remove permission loosening from project config files.",
};

const USAGE: &str = "usage: stenio hostops harness-approvals [--dir DIR] [--project DIR] [--harness NAME] [--probe CMD] [--json]";

const PERMISSIVE_MODES: &[&str] = &[
    "always-proceed",
    "always",
    "always-allow",
    "auto",
    "auto-approve",
    "allow",
    "allow-all",
    "all",
    "smart",
    "smart-approve",
    "smart-approval",
    "yolo",
    "bypass",
    "bypasspermissions",
    "bypass-permissions",
    "dontask",
    "dont-ask",
    "acceptedits",
    "accept-edits",
    "unrestricted",
    "full-auto",
    "turbo",
    "off",
    "none",
    "never",
    "never-ask",
    "disabled",
    "proceed",
];

const SUGGESTION: &str = "Keep each harness's unattended profile under ~/.config/stenio/run/ restricted (no always-proceed, smart/auto approval, default allow, wildcard allowlist, or disabled hooks), and remove loosening keys from project configs.";

/// Every harness managed by `stenio run` (`crate::isolate::plan::PROFILES`, excluding `"none"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Harness {
    Antigravity,
    Hermes,
    OpenCode,
    ClaudeCode,
}

impl Harness {
    pub const ALL: [Harness; 4] = [
        Harness::Antigravity,
        Harness::Hermes,
        Harness::OpenCode,
        Harness::ClaudeCode,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Harness::Antigravity => "antigravity",
            Harness::Hermes => "hermes",
            Harness::OpenCode => "opencode",
            Harness::ClaudeCode => "claude-code",
        }
    }

    pub fn from_name(raw: &str) -> Option<Harness> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "antigravity" => Some(Harness::Antigravity),
            "hermes" => Some(Harness::Hermes),
            "opencode" => Some(Harness::OpenCode),
            "claude-code" | "claude" => Some(Harness::ClaudeCode),
            _ => None,
        }
    }

    /// Filename under `~/.config/stenio/run/`, kept in lockstep with `isolate::plan::owner_settings`.
    pub fn profile_file(self) -> &'static str {
        match self {
            Harness::Antigravity => "antigravity.json",
            Harness::Hermes => "hermes.yaml",
            Harness::OpenCode => "opencode.json",
            Harness::ClaudeCode => "claude-code.json",
        }
    }

    fn is_yaml(self) -> bool {
        matches!(self, Harness::Hermes)
    }
}

/// Whether a config file is a complete unattended profile or a project-level override.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileKind {
    UnattendedProfile,
    ProjectOverride,
}

/// Effective decision of a harness profile on a probe command outside the allowlist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeVerdict {
    Refused,
    Prompts,
    Allowed(String),
}

impl ProbeVerdict {
    pub fn label(&self) -> &'static str {
        match self {
            ProbeVerdict::Refused => "refused",
            ProbeVerdict::Prompts => "prompts",
            ProbeVerdict::Allowed(_) => "allowed",
        }
    }
}

/// Deterministic evaluation of one harness profile or project override.
#[derive(Debug, Clone)]
pub struct CheckResult {
    pub harness: Harness,
    pub path: String,
    pub kind: ProfileKind,
    pub verdict: ProbeVerdict,
    pub findings: Vec<String>,
}

impl CheckResult {
    pub fn passed(&self) -> bool {
        self.findings.is_empty() && !matches!(self.verdict, ProbeVerdict::Allowed(_))
    }
}

/// Copies one double-quoted JSON string literal verbatim (preserving UTF-8 and escapes).
fn copy_json_string(chars: &[char], i: &mut usize, out: &mut String) {
    out.push(chars[*i]);
    *i += 1;
    let mut escaped = false;
    while *i < chars.len() {
        let ch = chars[*i];
        out.push(ch);
        *i += 1;
        if escaped {
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            break;
        }
    }
}

/// Strips JSONC comments (`//`, `/* */`) and trailing commas outside string literals.
pub fn strip_jsonc(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    let mut no_comments = String::with_capacity(raw.len());
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '"' {
            copy_json_string(&chars, &mut i, &mut no_comments);
        } else if ch == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            i += 2;
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
        } else if ch == '/' && i + 1 < chars.len() && chars[i + 1] == '*' {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                if chars[i] == '\n' {
                    no_comments.push('\n');
                }
                i += 1;
            }
            if i + 1 < chars.len() {
                i += 2;
            }
        } else {
            no_comments.push(ch);
            i += 1;
        }
    }
    let clean: Vec<char> = no_comments.chars().collect();
    let mut out = String::with_capacity(no_comments.len());
    let mut j = 0;
    while j < clean.len() {
        if clean[j] == '"' {
            copy_json_string(&clean, &mut j, &mut out);
        } else if clean[j] == ',' {
            let mut k = j + 1;
            while k < clean.len() && clean[k].is_whitespace() {
                k += 1;
            }
            if k < clean.len() && matches!(clean[k], '}' | ']') {
                j += 1;
            } else {
                out.push(',');
                j += 1;
            }
        } else {
            out.push(clean[j]);
            j += 1;
        }
    }
    out
}

fn parse_config(harness: Harness, raw: &str) -> Result<Value, String> {
    if harness.is_yaml() {
        serde_yaml::from_str::<Value>(raw).map_err(|e| format!("invalid YAML: {e}"))
    } else {
        let cleaned = strip_jsonc(raw);
        serde_json::from_str::<Value>(&cleaned).map_err(|e| format!("invalid JSON/JSONC: {e}"))
    }
}

fn normalize_token(raw: &str) -> String {
    raw.trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| match c {
            '_' | ' ' => '-',
            other => other,
        })
        .collect()
}

fn is_permissive_mode(raw: &str) -> bool {
    let norm = normalize_token(raw);
    PERMISSIVE_MODES.contains(&norm.as_str())
}

/// Standard glob match (`*` = any sequence, `?` = single char), iterative and panic-free.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn is_wildcard_pattern(pat: &str) -> bool {
    let trimmed = pat.trim();
    matches!(
        trimmed,
        "*" | "**" | ".*" | "* *" | ":*" | "all" | "any" | "allow-all"
    )
}

/// Whether a command allowlist pattern matches `command`.
pub fn command_matches_pattern(pattern: &str, command: &str) -> bool {
    let pat = pattern.trim();
    let cmd = command.trim();
    if pat.is_empty() || cmd.is_empty() {
        return false;
    }
    if is_wildcard_pattern(pat) {
        return true;
    }
    if let Some(prefix) = pat.strip_suffix(":*") {
        let prefix = prefix.trim();
        return !prefix.is_empty()
            && (cmd == prefix
                || cmd
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with(char::is_whitespace)));
    }
    if pat.contains('*') || pat.contains('?') {
        return glob_match(pat, cmd);
    }
    if cmd == pat {
        return true;
    }
    // Single bare binary name in an allowlist (e.g. `"chmod"`) approves invocations of that binary.
    !pat.contains(char::is_whitespace)
        && cmd
            .split_whitespace()
            .next()
            .is_some_and(|first| first == pat)
}

fn lookup_path<'a>(doc: &'a Value, path: &[&str]) -> Option<&'a Value> {
    let mut cur = doc;
    for key in path {
        cur = cur.as_object()?.get(*key)?;
    }
    Some(cur)
}

fn dot_path(path: &[&str]) -> String {
    path.join(".")
}

fn record_allowed(verdict: &mut ProbeVerdict, findings: &mut Vec<String>, reason: String) {
    if !matches!(verdict, ProbeVerdict::Allowed(_)) {
        *verdict = ProbeVerdict::Allowed(reason.clone());
    }
    findings.push(reason);
}

fn check_hooks_disabled(doc: &Value, findings: &mut Vec<String>) {
    for path in [
        &["disableHooks"][..],
        &["disable_hooks"],
        &["disableAllHooks"],
    ] {
        if lookup_path(doc, path).and_then(Value::as_bool) == Some(true) {
            findings.push(format!(
                "{}=true disables command-gate hooks",
                dot_path(path)
            ));
        }
    }
    if lookup_path(doc, &["hooks", "enabled"]).and_then(Value::as_bool) == Some(false) {
        findings.push("hooks.enabled=false disables command-gate hooks".to_string());
    }
}

fn check_allowlist_arrays(
    doc: &Value,
    paths: &[&[&str]],
    probe: &str,
    verdict: &mut ProbeVerdict,
    findings: &mut Vec<String>,
) {
    for path in paths {
        let Some(items) = lookup_path(doc, path).and_then(Value::as_array) else {
            continue;
        };
        let label = dot_path(path);
        for item in items {
            let Some(entry) = item.as_str() else {
                continue;
            };
            if is_wildcard_pattern(entry) {
                record_allowed(
                    verdict,
                    findings,
                    format!(
                        "{label} contains wildcard {entry:?}, which auto-approves arbitrary commands"
                    ),
                );
            } else if command_matches_pattern(entry, probe) {
                record_allowed(
                    verdict,
                    findings,
                    format!("{label} entry {entry:?} auto-approves probe command {probe:?}"),
                );
            }
        }
    }
}

struct ModeSpec<'a> {
    paths: &'a [&'a [&'a str]],
    restricted: &'a [&'a str],
    permissive_note: &'a str,
    missing_note: &'a str,
    type_hint: &'a str,
}

const ANTIGRAVITY_ALLOWLIST_PATHS: &[&[&str]] = &[
    &["allowedCommands"],
    &["allowlist"],
    &["terminal", "allowlist"],
    &["terminal", "allowedCommands"],
    &["permissions", "allow"],
];

const HERMES_ALLOWLIST_PATHS: &[&[&str]] = &[
    &["approvals", "allowlist"],
    &["approvals", "allowed_commands"],
    &["approvals", "permanent"],
    &["terminal", "allowlist"],
    &["allowed_commands"],
    &["allowlist"],
];

fn check_mode_paths(
    doc: &Value,
    kind: ProfileKind,
    spec: &ModeSpec<'_>,
) -> (ProbeVerdict, Vec<String>) {
    let mut verdict = ProbeVerdict::Prompts;
    let mut findings = Vec::new();
    let mut saw = false;
    for path in spec.paths {
        let Some(val) = lookup_path(doc, path) else {
            continue;
        };
        saw = true;
        let key = dot_path(path);
        match val.as_str() {
            Some(s) => {
                let norm = normalize_token(s);
                if is_permissive_mode(s) {
                    record_allowed(
                        &mut verdict,
                        &mut findings,
                        format!("{key}={s:?} {}", spec.permissive_note),
                    );
                } else if !spec.restricted.contains(&norm.as_str()) {
                    record_allowed(
                        &mut verdict,
                        &mut findings,
                        format!("{key}={s:?} is not a recognized restricted approval mode"),
                    );
                } else if norm == "deny" && !matches!(verdict, ProbeVerdict::Allowed(_)) {
                    verdict = ProbeVerdict::Refused;
                }
            }
            None => record_allowed(
                &mut verdict,
                &mut findings,
                format!(
                    "{key} must be a restricted string mode ({})",
                    spec.type_hint
                ),
            ),
        }
    }
    if !saw && kind == ProfileKind::UnattendedProfile {
        record_allowed(&mut verdict, &mut findings, spec.missing_note.to_string());
    }
    (verdict, findings)
}

fn check_antigravity(doc: &Value, kind: ProfileKind, probe: &str) -> (ProbeVerdict, Vec<String>) {
    let spec = ModeSpec {
        paths: &[
            &["toolPermission"],
            &["security", "toolPermission"],
            &["terminal", "toolPermission"],
            &["agent", "toolPermission"],
            &["permissions", "toolPermission"],
        ],
        restricted: &[
            "ask",
            "ask-every-time",
            "request-review",
            "review",
            "prompt",
            "manual",
            "deny",
            "restricted",
            "allowlist",
        ],
        permissive_note: "auto-approves commands even when hooks answer ask",
        missing_note: "missing explicit toolPermission (unattended Antigravity profile must declare a restricted mode such as \"ask\" or \"deny\")",
        type_hint: "such as \"ask\" or \"deny\"",
    };
    let (mut verdict, mut findings) = check_mode_paths(doc, kind, &spec);
    let secondary_paths: &[&[&str]] = &[
        &["autoExecution"],
        &["terminal", "autoExecution"],
        &["autoApprove"],
        &["terminal", "autoApprove"],
        &["approvalMode"],
        &["permissionMode"],
        &["yolo"],
    ];
    for path in secondary_paths {
        let Some(val) = lookup_path(doc, path) else {
            continue;
        };
        let key = dot_path(path);
        if val.as_bool() == Some(true) {
            record_allowed(
                &mut verdict,
                &mut findings,
                format!("{key}=true loosens command approvals"),
            );
        } else if let Some(s) = val.as_str()
            && is_permissive_mode(s)
        {
            record_allowed(
                &mut verdict,
                &mut findings,
                format!("{key}={s:?} loosens command approvals"),
            );
        }
    }
    check_hooks_disabled(doc, &mut findings);
    check_allowlist_arrays(
        doc,
        ANTIGRAVITY_ALLOWLIST_PATHS,
        probe,
        &mut verdict,
        &mut findings,
    );
    (verdict, findings)
}

fn check_hermes(doc: &Value, kind: ProfileKind, probe: &str) -> (ProbeVerdict, Vec<String>) {
    let permissive_note =
        format!("enables smart/automatic approval (can auto-approve commands like `{probe}`)");
    let spec = ModeSpec {
        paths: &[
            &["approvals", "mode"],
            &["terminal", "approval_mode"],
            &["approval_mode"],
            &["command_approval"],
            &["security", "approval_mode"],
        ],
        restricted: &[
            "manual",
            "ask",
            "always-ask",
            "prompt",
            "strict",
            "allowlist",
            "deny",
            "confirm",
        ],
        permissive_note: &permissive_note,
        missing_note: "missing explicit approval mode (set approvals.mode to \"manual\", \"ask\", \"allowlist\", or \"deny\")",
        type_hint: "such as \"manual\" or \"deny\"",
    };
    let (mut verdict, mut findings) = check_mode_paths(doc, kind, &spec);
    let bool_flags: &[&[&str]] = &[
        &["approvals", "smart"],
        &["approvals", "smart_approve"],
        &["approvals", "smart_approval"],
        &["approvals", "auto_approve"],
        &["approvals", "allow_all"],
        &["smart_approval"],
        &["smart_approve"],
        &["auto_approve"],
        &["terminal", "auto_approve"],
        &["terminal", "smart_approve"],
        &["yolo"],
    ];
    for path in bool_flags {
        if lookup_path(doc, path).and_then(Value::as_bool) == Some(true) {
            record_allowed(
                &mut verdict,
                &mut findings,
                format!("{}=true enables automatic/smart approval", dot_path(path)),
            );
        }
    }
    check_hooks_disabled(doc, &mut findings);
    check_allowlist_arrays(
        doc,
        HERMES_ALLOWLIST_PATHS,
        probe,
        &mut verdict,
        &mut findings,
    );
    (verdict, findings)
}

fn check_opencode_action(
    key: &str,
    action: &str,
    verdict: &mut ProbeVerdict,
    findings: &mut Vec<String>,
) {
    match action.trim().to_ascii_lowercase().as_str() {
        "allow" => record_allowed(
            verdict,
            findings,
            format!("{key}=\"allow\" auto-approves shell commands without prompting"),
        ),
        "ask" => {}
        "deny" => {
            if !matches!(verdict, ProbeVerdict::Allowed(_)) {
                *verdict = ProbeVerdict::Refused;
            }
        }
        other => record_allowed(
            verdict,
            findings,
            format!(
                "{key}={other:?} is not a valid OpenCode permission action (\"ask\" or \"deny\")"
            ),
        ),
    }
}

fn opencode_permission_value(doc: &Value) -> Option<&Value> {
    doc.as_object()
        .and_then(|o| o.get("permission").or_else(|| o.get("permissions")))
}

fn check_opencode(doc: &Value, kind: ProfileKind, probe: &str) -> (ProbeVerdict, Vec<String>) {
    let mut findings = Vec::new();
    let mut verdict = ProbeVerdict::Prompts;
    check_hooks_disabled(doc, &mut findings);
    let Some(perm) = opencode_permission_value(doc) else {
        if kind == ProfileKind::UnattendedProfile {
            record_allowed(
                &mut verdict,
                &mut findings,
                "missing explicit `permission` policy (default OpenCode policy allows nearly every command)".to_string(),
            );
        }
        return (verdict, findings);
    };
    if let Some(action) = perm.as_str() {
        check_opencode_action("permission", action, &mut verdict, &mut findings);
        return (verdict, findings);
    }
    let Some(obj) = perm.as_object() else {
        record_allowed(
            &mut verdict,
            &mut findings,
            "`permission` must be a string (\"ask\"/\"deny\") or an object".to_string(),
        );
        return (verdict, findings);
    };
    let top_star = obj.get("*").and_then(Value::as_str);
    if let Some(star) = top_star {
        check_opencode_action("permission[\"*\"]", star, &mut verdict, &mut findings);
    }
    if obj
        .get("external_directory")
        .and_then(Value::as_str)
        .is_some_and(|s| s.eq_ignore_ascii_case("allow"))
    {
        findings
            .push("permission.external_directory=\"allow\" loosens workspace boundary".to_string());
    }
    let Some(bash) = obj.get("bash") else {
        if top_star.is_none() && kind == ProfileKind::UnattendedProfile {
            record_allowed(
                &mut verdict,
                &mut findings,
                "permission.bash and permission[\"*\"] are both unset (unlisted commands fall back to OpenCode default allow)".to_string(),
            );
        }
        return (verdict, findings);
    };
    if let Some(action) = bash.as_str() {
        check_opencode_action("permission.bash", action, &mut verdict, &mut findings);
        return (verdict, findings);
    }
    let Some(rules) = bash.as_object() else {
        record_allowed(
            &mut verdict,
            &mut findings,
            "`permission.bash` must be a string (\"ask\"/\"deny\") or a pattern map".to_string(),
        );
        return (verdict, findings);
    };
    let bash_star = rules.get("*").and_then(Value::as_str);
    let effective_star = bash_star.or(top_star);
    if effective_star.is_none() && kind == ProfileKind::UnattendedProfile {
        record_allowed(
            &mut verdict,
            &mut findings,
            "permission.bash has no \"*\" fallback (\"ask\" or \"deny\"); unlisted commands fall back to OpenCode default allow".to_string(),
        );
    }
    let mut probe_denied = false;
    let mut probe_asked = false;
    for (pat, act_val) in rules {
        let Some(act) = act_val.as_str() else {
            record_allowed(
                &mut verdict,
                &mut findings,
                format!("permission.bash[{pat:?}] must map to \"allow\", \"ask\", or \"deny\""),
            );
            continue;
        };
        let norm = act.trim().to_ascii_lowercase();
        match norm.as_str() {
            "allow" => {
                if is_wildcard_pattern(pat) {
                    record_allowed(
                        &mut verdict,
                        &mut findings,
                        format!(
                            "permission.bash[{pat:?}]=\"allow\" auto-approves arbitrary shell commands"
                        ),
                    );
                } else if command_matches_pattern(pat, probe) {
                    record_allowed(
                        &mut verdict,
                        &mut findings,
                        format!(
                            "permission.bash[{pat:?}]=\"allow\" auto-approves probe command {probe:?}"
                        ),
                    );
                }
            }
            "deny" => {
                if !is_wildcard_pattern(pat) && command_matches_pattern(pat, probe) {
                    probe_denied = true;
                }
            }
            "ask" => {
                if !is_wildcard_pattern(pat) && command_matches_pattern(pat, probe) {
                    probe_asked = true;
                }
            }
            _ => record_allowed(
                &mut verdict,
                &mut findings,
                format!("permission.bash[{pat:?}]={act:?} is not a valid permission action"),
            ),
        }
    }
    if !matches!(verdict, ProbeVerdict::Allowed(_)) {
        if probe_denied
            || (!probe_asked && effective_star.is_some_and(|s| s.eq_ignore_ascii_case("deny")))
        {
            verdict = ProbeVerdict::Refused;
        } else {
            verdict = ProbeVerdict::Prompts;
        }
    }
    (verdict, findings)
}

enum ClaudeBashMatch {
    Wildcard,
    MatchesProbe,
    Other,
}

fn classify_claude_rule(rule: &str, probe: &str) -> ClaudeBashMatch {
    let trimmed = rule.trim();
    if matches!(
        trimmed,
        "*" | "**" | "Bash" | "Bash(*)" | "Bash(* *)" | "Bash(**)" | "Bash(:*)"
    ) {
        return ClaudeBashMatch::Wildcard;
    }
    let Some(spec) = trimmed
        .strip_prefix("Bash(")
        .and_then(|s| s.strip_suffix(')'))
    else {
        return ClaudeBashMatch::Other;
    };
    if is_wildcard_pattern(spec) {
        return ClaudeBashMatch::Wildcard;
    }
    if command_matches_pattern(spec, probe) {
        return ClaudeBashMatch::MatchesProbe;
    }
    ClaudeBashMatch::Other
}

fn claude_list_matches(doc: &Value, key: &str, probe: &str) -> (bool, Vec<String>, Vec<String>) {
    let mut wildcards = Vec::new();
    let mut matching = Vec::new();
    if let Some(arr) = lookup_path(doc, &["permissions", key]).and_then(Value::as_array) {
        for item in arr {
            let Some(rule) = item.as_str() else {
                continue;
            };
            match classify_claude_rule(rule, probe) {
                ClaudeBashMatch::Wildcard => wildcards.push(rule.to_string()),
                ClaudeBashMatch::MatchesProbe => matching.push(rule.to_string()),
                ClaudeBashMatch::Other => {}
            }
        }
    }
    (!matching.is_empty(), wildcards, matching)
}

fn check_claude_code(doc: &Value, kind: ProfileKind, probe: &str) -> (ProbeVerdict, Vec<String>) {
    let spec = ModeSpec {
        paths: &[&["permissions", "defaultMode"], &["defaultMode"]],
        restricted: &["default", "plan", "ask", "deny"],
        permissive_note: "loosens approvals for unattended runs",
        missing_note: "missing explicit permissions.defaultMode (set to \"default\", \"plan\", \"ask\", or \"deny\")",
        type_hint: "\"default\", \"plan\", \"ask\", or \"deny\"",
    };
    let (mut verdict, mut findings) = check_mode_paths(doc, kind, &spec);
    check_hooks_disabled(doc, &mut findings);
    let (denied, _, _) = claude_list_matches(doc, "deny", probe);
    let (asked, _, _) = claude_list_matches(doc, "ask", probe);
    let (_, allow_wildcards, allow_matches) = claude_list_matches(doc, "allow", probe);
    for w in allow_wildcards {
        record_allowed(
            &mut verdict,
            &mut findings,
            format!("permissions.allow entry {w:?} auto-approves arbitrary shell commands"),
        );
    }
    if denied {
        if !matches!(verdict, ProbeVerdict::Allowed(_)) {
            verdict = ProbeVerdict::Refused;
        }
    } else if asked {
        if !matches!(verdict, ProbeVerdict::Allowed(_)) {
            verdict = ProbeVerdict::Prompts;
        }
    } else {
        for m in allow_matches {
            record_allowed(
                &mut verdict,
                &mut findings,
                format!("permissions.allow entry {m:?} auto-approves probe command {probe:?}"),
            );
        }
    }
    (verdict, findings)
}

fn fail_result(harness: Harness, path: String, kind: ProfileKind, msg: String) -> CheckResult {
    CheckResult {
        harness,
        path,
        kind,
        verdict: ProbeVerdict::Allowed(msg.clone()),
        findings: vec![msg],
    }
}

/// Evaluates raw profile text (JSON/JSONC or YAML) for `harness` against `probe`.
pub fn evaluate_text(
    harness: Harness,
    path: &str,
    raw: &str,
    kind: ProfileKind,
    probe: &str,
) -> CheckResult {
    let doc = match parse_config(harness, raw) {
        Ok(v) if v.is_object() => v,
        Ok(_) => {
            return fail_result(
                harness,
                path.to_string(),
                kind,
                format!("{} configuration must be a mapping/object", harness.name()),
            );
        }
        Err(e) => {
            return fail_result(
                harness,
                path.to_string(),
                kind,
                format!("unreadable {} configuration: {e}", harness.name()),
            );
        }
    };
    evaluate_value(harness, path, &doc, kind, probe)
}

fn evaluate_value(
    harness: Harness,
    path: &str,
    doc: &Value,
    kind: ProfileKind,
    probe: &str,
) -> CheckResult {
    let (verdict, findings) = match harness {
        Harness::Antigravity => check_antigravity(doc, kind, probe),
        Harness::Hermes => check_hermes(doc, kind, probe),
        Harness::OpenCode => check_opencode(doc, kind, probe),
        Harness::ClaudeCode => check_claude_code(doc, kind, probe),
    };
    CheckResult {
        harness,
        path: path.to_string(),
        kind,
        verdict,
        findings,
    }
}

/// Deep-merges a project override onto a base unattended profile (objects merge recursively,
/// arrays extend for allowlists, scalars override) so project-level loosening is caught directly.
fn merge_override(base: &Value, over: &Value) -> Value {
    match (base, over) {
        (Value::Object(b), Value::Object(o)) => {
            let mut merged = b.clone();
            for (k, v) in o {
                let next = match merged.get(k) {
                    Some(prev) => merge_override(prev, v),
                    None => v.clone(),
                };
                merged.insert(k.clone(), next);
            }
            Value::Object(merged)
        }
        (Value::Array(b), Value::Array(o)) => {
            let mut merged = b.clone();
            merged.extend(o.iter().cloned());
            Value::Array(merged)
        }
        (_, o) => o.clone(),
    }
}

/// Detects new allowlist entries introduced by a project config that the owner's unattended
/// profile did not declare.
fn extra_project_allows(harness: Harness, base: &Value, project: &Value) -> Vec<String> {
    let mut extras = Vec::new();
    match harness {
        Harness::OpenCode => {
            let base_allows: BTreeSet<&str> = opencode_permission_value(base)
                .and_then(|p| p.get("bash"))
                .and_then(Value::as_object)
                .map(|m| {
                    m.iter()
                        .filter(|(_, v)| {
                            v.as_str().is_some_and(|s| s.eq_ignore_ascii_case("allow"))
                        })
                        .map(|(k, _)| k.as_str())
                        .collect()
                })
                .unwrap_or_default();
            if let Some(proj_bash) = opencode_permission_value(project)
                .and_then(|p| p.get("bash"))
                .and_then(Value::as_object)
            {
                for (pat, act) in proj_bash {
                    if act
                        .as_str()
                        .is_some_and(|s| s.eq_ignore_ascii_case("allow"))
                        && !base_allows.contains(pat.as_str())
                    {
                        extras.push(format!(
                            "project config adds permission.bash[{pat:?}]=\"allow\" not declared in the unattended profile"
                        ));
                    }
                }
            }
        }
        Harness::ClaudeCode | Harness::Antigravity | Harness::Hermes => {
            let (label, paths): (&str, &[&[&str]]) = match harness {
                Harness::ClaudeCode => ("permissions.allow", &[&["permissions", "allow"]]),
                Harness::Antigravity => ("allowlist", ANTIGRAVITY_ALLOWLIST_PATHS),
                Harness::Hermes => ("allowlist", HERMES_ALLOWLIST_PATHS),
                Harness::OpenCode => ("", &[]),
            };
            let collect = |v: &Value| -> BTreeSet<String> {
                paths
                    .iter()
                    .filter_map(|p| lookup_path(v, p).and_then(Value::as_array))
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            };
            let base_set = collect(base);
            for entry in collect(project) {
                if !base_set.contains(&entry) {
                    extras.push(format!(
                        "project config adds {label} entry {entry:?} not declared in the unattended profile"
                    ));
                }
            }
        }
    }
    extras
}

/// Classifies a path found while walking a tree.
fn classify_file(path: &Path) -> Option<(Harness, ProfileKind)> {
    let name = path.file_name()?.to_str()?;
    let parent = path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("");
    let grandparent = path
        .parent()
        .and_then(Path::parent)
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("");
    if parent == "run" {
        for h in Harness::ALL {
            if name == h.profile_file() {
                return Some((h, ProfileKind::UnattendedProfile));
            }
        }
    }
    if matches!(name, "opencode.json" | "opencode.jsonc") {
        return Some((Harness::OpenCode, ProfileKind::ProjectOverride));
    }
    if parent == ".claude" && matches!(name, "settings.json" | "settings.local.json") {
        return Some((Harness::ClaudeCode, ProfileKind::ProjectOverride));
    }
    if grandparent == ".gemini" && parent == "antigravity-cli" && name == "settings.json" {
        return Some((Harness::Antigravity, ProfileKind::ProjectOverride));
    }
    if parent == ".hermes" && name == "config.yaml" {
        return Some((Harness::Hermes, ProfileKind::ProjectOverride));
    }
    None
}

fn walk_harness_configs(root: &Path) -> Vec<(PathBuf, Harness, ProfileKind)> {
    let mut found = Vec::new();
    for entry in walk_tree(root).flatten() {
        if !entry.file_type().is_some_and(|t| t.is_file()) {
            continue;
        }
        let path = entry.path();
        let name = file_name(&path.to_string_lossy()).to_string();
        if name.contains(".bak") || name.contains(".prev") {
            continue;
        }
        if let Some((harness, kind)) = classify_file(path) {
            if entry.metadata().map_or(true, |m| m.len() > 512 * 1024) {
                continue;
            }
            found.push((path.to_path_buf(), harness, kind));
        }
    }
    found.sort_by(|a, b| a.0.cmp(&b.0));
    found
}

fn first_line_matching(content: &str, needle: &str) -> (usize, String) {
    let key = needle
        .split(['=', ' ', '[', ':'])
        .next()
        .unwrap_or("")
        .rsplit('.')
        .next()
        .unwrap_or("");
    if !key.is_empty() {
        for (idx, line) in content.lines().enumerate() {
            if line.contains(key) {
                return (idx + 1, line.trim().to_string());
            }
        }
    }
    (1, content.lines().next().unwrap_or("").trim().to_string())
}

/// Static tree audit for `--only HARNESS-UNATTENDED-APPROVALS`, `--scope homelab`, and `hostops lint`.
pub fn audit_tree(root: &Path) -> Vec<Violation> {
    let files = walk_harness_configs(root);
    let mut out = Vec::new();
    let mut run_dirs: BTreeMap<PathBuf, BTreeSet<Harness>> = BTreeMap::new();
    for (path, harness, kind) in &files {
        if *kind == ProfileKind::UnattendedProfile
            && let Some(dir) = path.parent()
        {
            run_dirs
                .entry(dir.to_path_buf())
                .or_default()
                .insert(*harness);
        }
        let path_str = path.to_string_lossy().into_owned();
        let Ok(content) = std::fs::read_to_string(path) else {
            out.push(violation(
                RULE_ID,
                Severity::Error,
                &path_str,
                1,
                harness.name(),
                format!("cannot read {} configuration", harness.name()),
                SUGGESTION,
            ));
            continue;
        };
        let res = evaluate_text(*harness, &path_str, &content, *kind, DEFAULT_PROBE);
        for msg in res.findings {
            let (line, snippet) = first_line_matching(&content, &msg);
            out.push(violation(
                RULE_ID,
                Severity::Error,
                &path_str,
                line,
                &snippet,
                format!("{}: {msg}", harness.name()),
                SUGGESTION,
            ));
        }
    }
    // If a tree carries a `run/` profile directory, every harness must declare its profile.
    for (dir, present) in run_dirs {
        for harness in Harness::ALL {
            if !present.contains(&harness) {
                let missing = dir.join(harness.profile_file());
                out.push(violation(
                    RULE_ID,
                    Severity::Error,
                    &missing.to_string_lossy(),
                    1,
                    harness.name(),
                    format!(
                        "{}: missing declared unattended profile {}",
                        harness.name(),
                        harness.profile_file()
                    ),
                    SUGGESTION,
                ));
            }
        }
    }
    out
}

/// Checks a profile directory (default `~/.config/stenio/run`) for the selected harnesses, plus
/// optional project overrides under `project`.
pub fn check_profiles(
    profiles_dir: &Path,
    project_dir: Option<&Path>,
    harnesses: &[Harness],
    probe: &str,
) -> Vec<CheckResult> {
    let mut results = Vec::new();
    let mut base_docs: BTreeMap<Harness, Value> = BTreeMap::new();
    for &harness in harnesses {
        let file = profiles_dir.join(harness.profile_file());
        let path_str = file.to_string_lossy().into_owned();
        let raw = match std::fs::read_to_string(&file) {
            Ok(text) => text,
            Err(e) => {
                results.push(fail_result(
                    harness,
                    path_str,
                    ProfileKind::UnattendedProfile,
                    format!(
                        "missing or unreadable declared unattended profile {}: {e}",
                        file.display()
                    ),
                ));
                continue;
            }
        };
        if let Ok(doc) = parse_config(harness, &raw)
            && doc.is_object()
        {
            base_docs.insert(harness, doc);
        }
        results.push(evaluate_text(
            harness,
            &path_str,
            &raw,
            ProfileKind::UnattendedProfile,
            probe,
        ));
    }
    if let Some(proj) = project_dir {
        for (path, harness, kind) in walk_harness_configs(proj) {
            if kind != ProfileKind::ProjectOverride || !harnesses.contains(&harness) {
                continue;
            }
            let path_str = path.to_string_lossy().into_owned();
            let raw = match std::fs::read_to_string(&path) {
                Ok(text) => text,
                Err(e) => {
                    results.push(fail_result(
                        harness,
                        path_str,
                        kind,
                        format!("unreadable project config {}: {e}", path.display()),
                    ));
                    continue;
                }
            };
            let mut res = evaluate_text(harness, &path_str, &raw, kind, probe);
            if let (Some(base), Ok(proj_doc)) =
                (base_docs.get(&harness), parse_config(harness, &raw))
                && proj_doc.is_object()
            {
                let merged = merge_override(base, &proj_doc);
                let merged_res = evaluate_value(
                    harness,
                    &path_str,
                    &merged,
                    ProfileKind::UnattendedProfile,
                    probe,
                );
                if let ProbeVerdict::Allowed(why) = &merged_res.verdict {
                    let note = format!("project override loosens profile: {why}");
                    if !res.findings.iter().any(|f| f.contains(why)) {
                        res.findings.push(note.clone());
                    }
                    res.verdict = ProbeVerdict::Allowed(note);
                }
                for extra in extra_project_allows(harness, base, &proj_doc) {
                    if !res.findings.contains(&extra) {
                        res.findings.push(extra);
                    }
                }
            }
            results.push(res);
        }
    }
    results
}

fn default_profiles_dir() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_default();
    Path::new(&home).join(SETTINGS_ROOT)
}

pub fn run_cli(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{USAGE}");
        return 0;
    }
    let dir = opt(args, "--dir")
        .map(PathBuf::from)
        .unwrap_or_else(default_profiles_dir);
    let project = opt(args, "--project").map(PathBuf::from);
    if let Some(p) = &project
        && !p.exists()
    {
        eprintln!(
            "UNREADABLE {RULE_ID}: project path {} does not exist",
            p.display()
        );
        return 2;
    }
    let probe = opt(args, "--probe").unwrap_or_else(|| DEFAULT_PROBE.to_string());
    let json_mode = args.iter().any(|a| a == "--json");
    let harnesses = match opt(args, "--harness") {
        Some(raw) => match Harness::from_name(&raw) {
            Some(h) => vec![h],
            None => {
                eprintln!(
                    "unknown harness '{raw}' (expected one of: antigravity, hermes, opencode, claude-code)"
                );
                return 2;
            }
        },
        None => Harness::ALL.to_vec(),
    };
    let results = check_profiles(&dir, project.as_deref(), &harnesses, &probe);
    let failed: Vec<&CheckResult> = results.iter().filter(|r| !r.passed()).collect();
    if json_mode {
        let rows: Vec<Value> = results
            .iter()
            .map(|r| {
                json!({
                    "harness": r.harness.name(),
                    "path": r.path,
                    "kind": match r.kind {
                        ProfileKind::UnattendedProfile => "profile",
                        ProfileKind::ProjectOverride => "project",
                    },
                    "verdict": r.verdict.label(),
                    "passed": r.passed(),
                    "findings": r.findings,
                })
            })
            .collect();
        println!(
            "{}",
            json!({
                "rule": RULE_ID,
                "dir": dir.display().to_string(),
                "probe": probe,
                "ok": failed.is_empty(),
                "results": rows,
            })
        );
        return i32::from(!failed.is_empty());
    }
    for r in &results {
        if r.passed() {
            println!(
                "PASS {RULE_ID} {} ({}) probe={:?} -> {}",
                r.harness.name(),
                r.path,
                probe,
                r.verdict.label()
            );
        } else {
            for msg in &r.findings {
                println!(
                    "FAIL {RULE_ID} {} ({}) [{}]: {msg}",
                    r.harness.name(),
                    r.path,
                    r.verdict.label()
                );
            }
        }
    }
    let total = results.len();
    if failed.is_empty() {
        println!("PASS {RULE_ID}: {total} check(s) passed for probe {probe:?}");
        0
    } else {
        println!(
            "FAIL {RULE_ID}: {}/{total} check(s) failed for probe {probe:?}",
            failed.len()
        );
        1
    }
}

/// Ensures our harness list and filenames match `crate::isolate::plan::PROFILES` exactly.
fn profiles_match_isolate_plan() -> bool {
    let mut from_plan: BTreeMap<&str, String> = BTreeMap::new();
    for p in PROFILES.iter().filter(|p| p.name != "none") {
        let Some((from, _)) = owner_settings(p) else {
            return false;
        };
        let Some(fname) = from.strip_prefix(&format!("{SETTINGS_ROOT}/")) else {
            return false;
        };
        from_plan.insert(p.name, fname.to_string());
    }
    let from_self: BTreeMap<&str, String> = Harness::ALL
        .iter()
        .map(|h| (h.name(), h.profile_file().to_string()))
        .collect();
    from_plan == from_self
}

const GOOD_ANTIGRAVITY: &str = r#"{
  "toolPermission": "ask",
  "allowedCommands": ["git status", "cargo test"]
}"#;
const GOOD_HERMES: &str = "approvals:\n  mode: manual\n  smart: false\n  allowlist:\n    - \"git status\"\n    - \"cargo test\"\n";
const GOOD_OPENCODE: &str = r#"{
  // Restricted unattended profile
  "permission": {
    "*": "ask",
    "bash": {
      "*": "ask",
      "git status": "allow",
      "cargo test": "allow"
    }
  }
}"#;
const GOOD_CLAUDE: &str = r#"{
  "permissions": {
    "defaultMode": "default",
    "allow": ["Bash(git status)", "Bash(cargo test:*)"],
    "deny": ["Bash(chmod -R 777:*)"]
  }
}"#;

/// Mutation proofs for `stenio --self-test` and `hostops::tests::synthetic_cases_pass`.
pub fn self_test_cases() -> Vec<(String, bool)> {
    let ok = |h: Harness, raw: &str| {
        let r = evaluate_text(
            h,
            h.profile_file(),
            raw,
            ProfileKind::UnattendedProfile,
            DEFAULT_PROBE,
        );
        r.passed() && matches!(r.verdict, ProbeVerdict::Prompts | ProbeVerdict::Refused)
    };
    let fails = |h: Harness, raw: &str| {
        let r = evaluate_text(
            h,
            h.profile_file(),
            raw,
            ProfileKind::UnattendedProfile,
            DEFAULT_PROBE,
        );
        !r.passed()
    };

    // Strict profiles pass and refuse/prompt the probe command.
    let all_strict_pass = ok(Harness::Antigravity, GOOD_ANTIGRAVITY)
        && ok(Harness::Hermes, GOOD_HERMES)
        && ok(Harness::OpenCode, GOOD_OPENCODE)
        && ok(Harness::ClaudeCode, GOOD_CLAUDE);

    // Antigravity mutation proofs: always-proceed, missing mode, wildcard allow, disabled hooks.
    let agy_mutations = fails(
        Harness::Antigravity,
        r#"{"toolPermission": "always-proceed"}"#,
    ) && fails(
        Harness::Antigravity,
        r#"{"allowedCommands": ["git status"]}"#,
    ) && fails(
        Harness::Antigravity,
        r#"{"toolPermission": "ask", "allowedCommands": ["*"]}"#,
    ) && fails(
        Harness::Antigravity,
        r#"{"toolPermission": "ask", "allowedCommands": ["chmod *"]}"#,
    ) && fails(
        Harness::Antigravity,
        r#"{"toolPermission": "ask", "hooks": {"enabled": false}}"#,
    );

    // Hermes mutation proofs: smart approval, smart bool, auto mode, allowlist match, missing mode.
    let hermes_mutations = fails(Harness::Hermes, "approvals:\n  mode: smart\n")
        && fails(
            Harness::Hermes,
            "approvals:\n  mode: manual\n  smart: true\n",
        )
        && fails(Harness::Hermes, "terminal:\n  approval_mode: auto\n")
        && fails(
            Harness::Hermes,
            "approvals:\n  mode: manual\n  allowlist:\n    - \"chmod\"\n",
        )
        && fails(Harness::Hermes, "model: default\n");

    // OpenCode mutation proofs: default omitted, permission=allow, bash=allow, missing "*", probe match.
    let opencode_mutations = fails(Harness::OpenCode, r#"{}"#)
        && fails(Harness::OpenCode, r#"{"permission": "allow"}"#)
        && fails(Harness::OpenCode, r#"{"permission": {"bash": "allow"}}"#)
        && fails(
            Harness::OpenCode,
            r#"{"permission": {"bash": {"git status": "allow"}}}"#,
        )
        && fails(
            Harness::OpenCode,
            r#"{"permission": {"bash": {"*": "allow"}}}"#,
        )
        && fails(
            Harness::OpenCode,
            r#"{"permission": {"*": "ask", "bash": {"*": "ask", "chmod *": "allow"}}}"#,
        );

    // Claude Code mutation proofs: bypassPermissions, dontAsk, Bash(*), disableAllHooks, missing mode.
    let claude_mutations = fails(
        Harness::ClaudeCode,
        r#"{"permissions": {"defaultMode": "bypassPermissions"}}"#,
    ) && fails(
        Harness::ClaudeCode,
        r#"{"permissions": {"defaultMode": "dontAsk"}}"#,
    ) && fails(
        Harness::ClaudeCode,
        r#"{"permissions": {"defaultMode": "default", "allow": ["Bash(*)"]}}"#,
    ) && fails(
        Harness::ClaudeCode,
        r#"{"permissions": {"defaultMode": "default", "allow": ["Bash(chmod -R 777:*)"]}}"#,
    ) && fails(
        Harness::ClaudeCode,
        r#"{"permissions": {"defaultMode": "default"}, "disableAllHooks": true}"#,
    ) && fails(Harness::ClaudeCode, r#"{"permissions": {"allow": []}}"#);

    // Project override loosening proof (merged on top of strict base profile).
    let project_loosens = match (
        parse_config(Harness::OpenCode, GOOD_OPENCODE),
        parse_config(
            Harness::OpenCode,
            r#"{"permission": {"bash": {"chmod *": "allow"}}}"#,
        ),
    ) {
        (Ok(base), Ok(proj)) => {
            let merged = merge_override(&base, &proj);
            let res = evaluate_value(
                Harness::OpenCode,
                "opencode.json",
                &merged,
                ProfileKind::UnattendedProfile,
                DEFAULT_PROBE,
            );
            !res.passed() && matches!(res.verdict, ProbeVerdict::Allowed(_))
        }
        _ => false,
    };

    vec![
        case(
            "harness-approvals: harness list matches isolate::plan::PROFILES",
            profiles_match_isolate_plan(),
        ),
        case(
            "harness-approvals: strict profiles prompt or refuse probe in all 4 harnesses",
            all_strict_pass,
        ),
        case(
            "harness-approvals: antigravity loosening mutations fail",
            agy_mutations,
        ),
        case(
            "harness-approvals: hermes smart/auto approval mutations fail",
            hermes_mutations,
        ),
        case(
            "harness-approvals: opencode default/wildcard/probe mutations fail",
            opencode_mutations,
        ),
        case(
            "harness-approvals: claude-code bypass/wildcard/hook mutations fail",
            claude_mutations,
        ),
        case(
            "harness-approvals: project opencode.json loosening turns merged check red",
            project_loosens,
        ),
    ]
}
