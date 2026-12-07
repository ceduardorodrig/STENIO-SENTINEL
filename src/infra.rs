use ignore::WalkBuilder;
use std::fs;
use std::path::Path;

use crate::engine::Violation;
use crate::rule::Severity;

pub struct InfraReport {
    pub total_files_scanned: usize,
    pub messages: Vec<String>,
    pub violations: Vec<Violation>,
}

/// Redacts the matched value so the report never re-leaks the credential it found.
pub(crate) fn mask_snippet(line: &str) -> String {
    // GB-285: never carry value characters. Keep the key name, replace the value with `***`;
    // a line with no key/value separator (a bare token, a PEM header) becomes `***`.
    let trimmed = line.trim();
    match trimmed.find(['=', ':']) {
        Some(i) if !crate::guardian::line_has_token_shape(&trimmed[..i]) => {
            let key: String = trimmed[..i].chars().take(60).collect();
            format!("{key}{}***", &trimmed[i..=i])
        }
        _ => "***".to_string(),
    }
}

/// Distinguishes a real credential from prose that merely mentions one.
///
/// Documentation frequently shows illustrative values (an install guide telling
/// the reader to set `ADMINPASSWORD=adminpz123`) or lists variable names as a concept.
/// Those are not leaks: nothing is being exposed. Real leaks have random-looking
/// values; examples are short, dictionary-like, or match a well-known demo
/// value. This keeps the rule actionable instead of training everyone to
/// ignore it.
fn is_documentation_example(line: &str, value: &str) -> bool {
    // Prose markers around the assignment (bullets in guides, "definir X em ...",
    // backticked inline examples).
    let prose_markers = [
        "Garantir",
        "definir",
        "ex.:",
        "exemplo",
        "Exemplo",
        "por exemplo",
    ];
    if prose_markers.iter().any(|m| line.contains(m)) {
        return true;
    }
    if line
        .trim_start()
        .starts_with(['1', '2', '3', '4', '5', '6', '7', '8', '9'])
        && line.contains(". ")
    {
        // numbered list item in a guide, e.g. "1. Make sure ..." (in the guide's own language)
        return true;
    }

    // Well-known demo values used in docs.
    let demo_values = [
        "adminpz123",
        "password123",
        "secret123",
        "admin123",
        "changeme123",
        "example123",
        "test1234",
        "mysecret",
        "supersecret",
        "sua_senha",
        "seu_segredo",
        "yourpassword",
    ];
    let lowered = value.to_ascii_lowercase();
    if demo_values.iter().any(|d| lowered == *d) {
        return true;
    }

    // Very short or purely alphabetic values are almost always words in prose,
    // not generated credentials (which mix case, digits and symbols).
    let has_digit = value.chars().any(|c| c.is_ascii_digit());
    let has_symbol = value.chars().any(|c| !c.is_alphanumeric());
    let all_lower_alpha = value.chars().all(|c| c.is_ascii_lowercase());
    value.len() < 12 && !has_symbol && (!has_digit || all_lower_alpha)
}

/// Detects whether a path belongs to an automated backup mirror (e.g. `/mnt/BACKUP/configs-homelab/`).
/// Returns `Some((host_name, relative_path_on_host))` if matched.
fn parse_mirror_path(path_str: &str) -> Option<(&str, &str)> {
    if let Some(idx) = path_str.find("configs-homelab/") {
        let after = &path_str[idx + "configs-homelab/".len()..];
        let mut parts = after.splitn(2, '/');
        let host = parts.next()?;
        let rel_path = parts.next().unwrap_or(after);
        Some((host, rel_path))
    } else {
        None
    }
}

/// One structural finding for a compose service, as
/// `(rule_id, rule_name, severity, message, suggestion)`.
type ComposeFinding = (&'static str, &'static str, Severity, String, Option<String>);

/// Builds a Compose structural [`Violation`] with the fields shared by every
/// rule in `check_compose_file` (`severity`, `file_path`, `line_number: 1`,
/// `snippet`, `message`, `suggestion`). Centralizing the struct literal keeps
/// the three call sites DRY (ARCH-DRY-DUPLICATION).
fn compose_violation(
    rule_id: &str,
    rule_name: &str,
    severity: Severity,
    file_path: &str,
    snippet: &str,
    message: String,
    suggestion: Option<String>,
) -> Violation {
    Violation {
        rule_id: rule_id.to_string(),
        rule_name: rule_name.to_string(),
        severity,
        file_path: file_path.to_string(),
        line_number: 1,
        snippet: snippet.to_string(),
        message,
        suggestion,
    }
}

/// Structural checks for a Docker Compose file: YAML syntax, restart policy and
/// healthcheck presence.
///
/// Extracted into its own function so the exact same rules run both on the vault
/// tree (`audit_infrastructure`) and on the NAS mirror of the hosts' composes
/// (`audit_compose_dir`) — without duplicating the logic (ARCH-DRY-DUPLICATION).
/// Does the compose service claim the GPU device?
fn service_claims_gpu(service: &serde_yaml::Value) -> bool {
    let runtime_nvidia = service.get("runtime").and_then(|value| value.as_str()) == Some("nvidia");
    let gpus_key = service.get("gpus").is_some();
    let deploy_devices = service
        .get("deploy")
        .and_then(|deploy| deploy.get("resources"))
        .and_then(|resources| resources.get("reservations"))
        .and_then(|reservations| reservations.get("devices"))
        .and_then(|devices| devices.as_sequence())
        .is_some_and(|devices| {
            devices.iter().any(|device| {
                device.get("driver").and_then(|driver| driver.as_str()) == Some("nvidia")
                    || device.get("capabilities").is_some()
            })
        });
    let env_gpu = service.get("environment").is_some_and(env_mentions_gpu);

    runtime_nvidia || gpus_key || deploy_devices || env_gpu
}

fn env_mentions_gpu(environment: &serde_yaml::Value) -> bool {
    const KEYS: [&str; 2] = ["NVIDIA_VISIBLE_DEVICES", "CUDA_VISIBLE_DEVICES"];
    match environment {
        serde_yaml::Value::Mapping(map) => map
            .keys()
            .any(|key| key.as_str().is_some_and(|name| KEYS.contains(&name))),
        serde_yaml::Value::Sequence(entries) => entries.iter().any(|entry| {
            entry
                .as_str()
                .is_some_and(|text| KEYS.iter().any(|key| text.starts_with(key)))
        }),
        _ => false,
    }
}

/// Built-in fallback allowlist of GPU consumers, used when the data file is
/// missing, unreadable or empty. It MUST stay in sync with the seed of
/// `mnemocine/network/gpu-consumers.txt`; the file is the source of truth.
const FALLBACK_GPU_CONSUMERS: [&str; 7] = [
    "hl-infer",
    "steniorec",
    "stenio-server",
    "steniobot",
    "sae-core",
    "ollama",
    "transcribe",
];

/// Location of the GPU consumer allowlist, relative to the audit root.
const GPU_CONSUMERS_REL_PATH: &str = "mnemocine/network/gpu-consumers.txt";

/// Built-in fallback allowlist of LLM consumers (GB-172), used when the data
/// file is missing, unreadable or empty. It MUST stay in sync with the seed of
/// `mnemocine/network/llm-consumers.txt`; the file is the source of truth.
const FALLBACK_LLM_CONSUMERS: [&str; 6] = [
    "hl-infer",
    "stenio-hub",
    "steniobot",
    "autopilot",
    "sae-core",
    "miracena",
];

/// Location of the LLM consumer allowlist, relative to the audit root.
const LLM_CONSUMERS_REL_PATH: &str = "mnemocine/network/llm-consumers.txt";

/// Workloads allowed to reach an external model provider without a gateway:
/// the gateways themselves.
const LLM_GATEWAYS: [&str; 2] = ["hl-infer", "stenio-hub"];

/// External LLM provider endpoints. Naming one of them means the call goes to a
/// vendor instead of the declared gateway, spending the owner's paid quota
/// (`governance/opencode-models.md:561-567`).
const EXTERNAL_LLM_PROVIDERS: [&str; 11] = [
    "api.openai.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
    "openrouter.ai",
    "api.deepseek.com",
    "api.mistral.ai",
    "api.groq.com",
    "api.together.xyz",
    "api.cohere.ai",
    "api.perplexity.ai",
    "opencode.ai",
];

/// Client configuration that proves a workload consumes a model. A credential
/// alone is not a bypass — its base URL may point at the gateway — so these
/// only establish usage; the provider host above establishes the bypass.
const LLM_CLIENT_MARKERS: [&str; 13] = [
    "openai_api_key",
    "anthropic_api_key",
    "openrouter_api_key",
    "gemini_api_key",
    "google_generative_ai_api_key",
    "deepseek_api_key",
    "groq_api_key",
    "mistral_api_key",
    "xai_api_key",
    "perplexity_api_key",
    "openai_base_url",
    "anthropic_base_url",
    "llm_gateway",
];

/// The `HOMELAB-LLM-GATEWAY` decision for one workload.
#[derive(Debug, PartialEq)]
enum LlmGatewayHit {
    /// The workload names an external provider: the direct bypass.
    DirectProvider(&'static str),
    /// The workload consumes a model but is not a declared consumer.
    Undeclared,
}

/// Parses an allowlist data file: one name per line, lowercase, `#` comments
/// and blank lines ignored, surrounding whitespace trimmed. The GPU and LLM
/// consumer files share this format.
///
/// Pure (no filesystem access) so it is unit-testable in isolation.
fn parse_name_list(content: &str) -> Vec<String> {
    content
        .lines()
        .map(|line| line.trim())
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| line.to_lowercase())
        .collect()
}

/// A built-in allowlist as owned strings, ready to be threaded into the audit.
fn fallback_names(list: &[&str]) -> Vec<String> {
    list.iter().map(|name| (*name).to_string()).collect()
}

/// Resolves an allowlist **once per audit** from its data file, falling back to
/// the built-in list when the file is missing, unreadable or empty.
///
/// Registering a new consumer is a data edit; the engine never needs to change.
/// The audit never fails on a missing or malformed file.
fn load_allowlist(repo_root: &Path, rel_path: &str, fallback: &[&str]) -> Vec<String> {
    match fs::read_to_string(repo_root.join(rel_path)) {
        Ok(content) => {
            let parsed = parse_name_list(&content);
            if parsed.is_empty() {
                fallback_names(fallback)
            } else {
                parsed
            }
        }
        Err(_) => fallback_names(fallback),
    }
}

/// Resolve the GPU consumer allowlist from the vault data file, falling back to
/// the built-in list. Public so callers auditing a different root (e.g. the NAS
/// compose mirror) can resolve it from the vault and pass it down.
pub fn load_gpu_consumers(repo_root: &Path) -> Vec<String> {
    load_allowlist(repo_root, GPU_CONSUMERS_REL_PATH, &FALLBACK_GPU_CONSUMERS)
}

/// Resolve the LLM consumer allowlist (GB-172) from the vault data file,
/// falling back to the built-in list.
pub fn load_llm_consumers(repo_root: &Path) -> Vec<String> {
    load_allowlist(repo_root, LLM_CONSUMERS_REL_PATH, &FALLBACK_LLM_CONSUMERS)
}

/// Case-insensitive substring match against a resolved allowlist. A NEW
/// workload of the guarded class is the drift these rules exist to catch.
fn matches_any(workload: &str, allowed: &[String]) -> bool {
    let name = workload.to_lowercase();
    allowed
        .iter()
        .any(|allowed_name| name.contains(allowed_name.as_str()))
}

/// A service may hold the GPU only if it is a registered consumer (see
/// mnemocine/services/hl-infer.md).
fn is_registered_gpu_consumer(service_name: &str, allowed: &[String]) -> bool {
    matches_any(service_name, allowed)
}

/// True when the workload is one of the declared LLM gateways.
fn is_llm_gateway(workload: &str) -> bool {
    let name = workload.to_lowercase();
    LLM_GATEWAYS.iter().any(|gateway| name.contains(gateway))
}

/// The first external provider host named by `text`, if any.
fn external_llm_provider(text: &str) -> Option<&'static str> {
    let lower = text.to_lowercase();
    EXTERNAL_LLM_PROVIDERS
        .iter()
        .copied()
        .find(|host| lower.contains(host))
}

/// True when `text` shows a model consumer: a provider host, a provider
/// credential or a base-URL override. A gateway address alone does not count —
/// routing through the gateway is what the rule wants, and a passing mention of
/// `stenio-hub` in a comment is not a model call.
fn mentions_llm_usage(text: &str) -> bool {
    let lower = text.to_lowercase();
    EXTERNAL_LLM_PROVIDERS.iter().any(|m| lower.contains(m))
        || LLM_CLIENT_MARKERS.iter().any(|m| lower.contains(m))
}

/// Decides `HOMELAB-LLM-GATEWAY` for one workload. `None` means silence.
///
/// A declared consumer may use the gateway; it does not license a direct call,
/// because the gateway is the single entry to a paid provider.
fn llm_gateway_hit(workload: &str, text: &str, consumers: &[String]) -> Option<LlmGatewayHit> {
    if is_llm_gateway(workload) {
        return None;
    }
    if let Some(host) = external_llm_provider(text) {
        return Some(LlmGatewayHit::DirectProvider(host));
    }
    if mentions_llm_usage(text) && !matches_any(workload, consumers) {
        return Some(LlmGatewayHit::Undeclared);
    }
    None
}

/// Message and remediation shared by every surface of the rule.
fn llm_gateway_message(workload: &str, hit: &LlmGatewayHit) -> (String, Option<String>) {
    let remediation = "Route the call through the declared gateway (hl-infer / stenio-hub) and keep the provider credential there; a workload that only consumes the gateway is declared in mnemocine/network/llm-consumers.txt.";
    match hit {
        LlmGatewayHit::DirectProvider(host) => (
            format!(
                "Workload '{workload}' calls the external LLM provider '{host}' directly. The owner's paid quota is interactive use, so automation must not spend it: every model call goes through the declared gateway (hl-infer / stenio-hub)."
            ),
            Some(remediation.to_string()),
        ),
        LlmGatewayHit::Undeclared => (
            format!(
                "Workload '{workload}' consumes an LLM but is not a declared consumer in mnemocine/network/llm-consumers.txt."
            ),
            Some(remediation.to_string()),
        ),
    }
}

/// Line of the first marker that produced `hit`, for a report that points at
/// the call instead of the top of the file.
fn llm_marker_line(content: &str, hit: &LlmGatewayHit) -> usize {
    content
        .lines()
        .position(|line| match hit {
            LlmGatewayHit::DirectProvider(host) => line.to_lowercase().contains(host),
            LlmGatewayHit::Undeclared => mentions_llm_usage(line),
        })
        .map(|index| index + 1)
        .unwrap_or(1)
}

/// `HOMELAB-LLM-GATEWAY` for a systemd unit or a shell script: one file, one
/// workload named after it.
fn llm_gateway_file_violation(
    workload: &str,
    content: &str,
    file_path: &str,
    consumers: &[String],
) -> Option<Violation> {
    let hit = llm_gateway_hit(workload, content, consumers)?;
    let (message, suggestion) = llm_gateway_message(workload, &hit);
    let line_number = llm_marker_line(content, &hit);
    let line = content
        .lines()
        .nth(line_number.saturating_sub(1))
        .unwrap_or_default();
    Some(Violation {
        rule_id: "HOMELAB-LLM-GATEWAY".to_string(),
        rule_name: "LLM Call Outside the Centralized Gateway".to_string(),
        severity: Severity::Warning,
        file_path: file_path.to_string(),
        line_number,
        snippet: mask_snippet(line),
        message,
        suggestion,
    })
}

/// Text of a compose service that can carry a model endpoint or credential:
/// image, command/entrypoint, environment and env_file.
fn compose_service_text(service: &serde_yaml::Value) -> String {
    let mut text = String::new();
    for key in ["image", "command", "entrypoint", "environment", "env_file"] {
        if let Some(value) = service.get(key) {
            text.push_str(&serde_yaml::to_string(value).unwrap_or_default());
        }
    }
    text
}

/// Systemd unit base name (strips `.service` / `.timer`).
fn unit_base_name(file_name: &str) -> &str {
    file_name
        .strip_suffix(".service")
        .or_else(|| file_name.strip_suffix(".timer"))
        .unwrap_or(file_name)
}

/// Documented exemptions from the `hl-` service prefix
/// (`mnemocine/guides/ferramentas-de-operacao.md` § Service Naming Convention).
///
/// The prefix is mandatory for Mnemocine infrastructure units. Three categories
/// deliberately keep another name:
///
/// * **template / instance units** — `wol@<iface>.service`,
///   `notify-backup-failure@<unit>.service`, `hollyland-fix@.service`: the
///   instance namespace is not a service identity;
/// * **SUMÆNIMÁ / Miracena products** — they keep the brand
///   (`sae-core_api`, `sumaenima-gpu`, `miracena-*`), not the homelab prefix;
/// * **host-tuning helpers** excluded from the catalogue
///   (`tailscaled-wait`, `disable-acpi-spurious-wakeup`).
fn is_exempt_service_unit(file_name: &str) -> bool {
    let base = unit_base_name(file_name);
    if base.contains('@') {
        return true;
    }
    const PRODUCT_PREFIXES: [&str; 3] = ["sae-", "sumaenima-", "miracena-"];
    if PRODUCT_PREFIXES
        .iter()
        .any(|prefix| base.starts_with(prefix))
    {
        return true;
    }
    const HOST_HELPERS: [&str; 2] = ["tailscaled-wait", "disable-acpi-spurious-wakeup"];
    HOST_HELPERS.contains(&base)
}

/// Enforces the `hl-` prefix on a systemd unit name (HOMELAB-NAMING-SERVICE).
///
/// Pure: returns the [`Violation`] for a unit that must be renamed, `None` when
/// the name already complies, is not a unit file, or is a documented exemption.
/// The prefix lives on the **unit**, never on the binary — renaming a unit is
/// runtime-transparent to the executable and to port-based consumers.
pub fn check_service_naming(file_name: &str, path_str: &str) -> Option<Violation> {
    if !(file_name.ends_with(".service") || file_name.ends_with(".timer")) {
        return None;
    }
    if file_name.starts_with("hl-") || is_exempt_service_unit(file_name) {
        return None;
    }
    Some(Violation {
        rule_id: "HOMELAB-NAMING-SERVICE".to_string(),
        rule_name: "Service Missing hl- Prefix".to_string(),
        severity: Severity::Warning,
        file_path: path_str.to_string(),
        line_number: 1,
        snippet: file_name.to_string(),
        message: format!(
            "Systemd unit '{}' does not carry the 'hl-' prefix. Mnemocine infrastructure services must be named 'hl-<role>' (products, upstream units and templates are exempt).",
            file_name
        ),
        suggestion: Some(format!(
            "Rename the unit to 'hl-{}' (the prefix lives on the unit, never on the binary — see mnemocine/guides/ferramentas-de-operacao.md).",
            file_name
        )),
    })
}

/// Services that another service waits for with `condition: service_completed_successfully`.
fn completed_successfully_targets(services: &serde_yaml::Mapping) -> Vec<String> {
    let mut out = Vec::new();
    for (_, svc) in services {
        if let Some(deps) = svc.get("depends_on").and_then(|d| d.as_mapping()) {
            for (name, cond) in deps {
                let done = cond.get("condition").and_then(|c| c.as_str())
                    == Some("service_completed_successfully");
                if let (true, Some(n)) = (done, name.as_str()) {
                    out.push(n.to_string());
                }
            }
        }
    }
    out
}

/// True when `name` is one of those targets: a one-shot init container another
/// service waits to finish, never a long-running service.
fn is_one_shot_target(name: &str, one_shot: &[String]) -> bool {
    one_shot.iter().any(|n| n == name)
}

/// `INFRA-COMPOSE-RESTART-POLICY`: a long-running service must be `unless-stopped` or `always`.
/// Exempt: profiles `cold` / `tunnel`, one-shot services (`restart: "no"` that a dependant waits
/// for with `service_completed_successfully`) and the label `homelab.restart-exempt: "<reason>"`.
fn restart_policy_finding(
    name: &str,
    svc: &serde_yaml::Value,
    one_shot: &[String],
) -> Option<ComposeFinding> {
    let value = match svc.get("restart")? {
        serde_yaml::Value::String(s) => s.clone(),
        serde_yaml::Value::Bool(false) => "no".to_string(),
        _ => return None,
    };
    if value == "unless-stopped" || value == "always" {
        return None;
    }
    let profiles = svc.get("profiles").and_then(|p| p.as_sequence());
    let exempt_profile = profiles.is_some_and(|p| {
        p.iter()
            .any(|x| matches!(x.as_str(), Some("cold" | "tunnel")))
    });
    let labelled = svc.get("labels").is_some_and(|l| match l {
        serde_yaml::Value::Mapping(m) => m.contains_key("homelab.restart-exempt"),
        serde_yaml::Value::Sequence(q) => q.iter().any(|x| {
            x.as_str()
                .is_some_and(|t| t.starts_with("homelab.restart-exempt"))
        }),
        _ => false,
    });
    let one_shot_ok = value == "no" && is_one_shot_target(name, one_shot);
    if exempt_profile || labelled || one_shot_ok {
        return None;
    }
    Some((
        "INFRA-COMPOSE-RESTART-POLICY",
        "Long-Running Service Restart Policy",
        Severity::Error,
        format!(
            "Service '{name}' has 'restart: {value}': a long-running service must be 'unless-stopped' or 'always', otherwise it stays down after a Docker daemon restart."
        ),
        Some("Set 'restart: unless-stopped'; for a one-shot keep 'restart: \"no\"' and make a dependant wait with 'condition: service_completed_successfully'; otherwise label it 'homelab.restart-exempt: <reason>'.".to_string()),
    ))
}

pub fn compose_restart_cases() -> Vec<(String, bool)> {
    let bad = "services:\n  web:\n    image: x\n    restart: on-failure\n    healthcheck: {test: [CMD, true]}\n";
    let good = "services:\n  init:\n    image: x\n    restart: \"no\"\n  web:\n    image: x\n    restart: unless-stopped\n    healthcheck: {test: [CMD, true]}\n    depends_on:\n      init: {condition: service_completed_successfully}\n  job:\n    image: x\n    restart: \"no\"\n    profiles: [cold]\n";
    let fires = |text: &str| {
        check_compose_file("fixture/compose.yml", text, &[], &[])
            .iter()
            .any(|v| v.rule_id == "INFRA-COMPOSE-RESTART-POLICY")
    };
    vec![
        ("compose restart on-failure".to_string(), fires(bad)),
        ("compose restart exempt cases".to_string(), !fires(good)),
    ]
}

/// Self-test fixtures for `INFRA-COMPOSE-SOCKET-PROXY*` (GB-323): the same shapes
/// as the module tests, run by `--self-test` as two named cases.
pub fn socket_proxy_cases() -> Vec<(String, bool)> {
    let bad = "services:\n  dockerproxy:\n    image: tecnativa/docker-socket-proxy:latest\n    environment: {POST: \"1\", CONTAINERS: \"1\"}\n    ports: [\"2375:2375\"]\n";
    let good = "services:\n  dockerproxy:\n    image: tecnativa/docker-socket-proxy:latest\n    environment: {POST: \"0\", EXEC: \"0\", CONTAINERS: \"1\"}\n    ports: [\"127.0.0.1:2375:2375\"]\n";
    let fires = |text: &str| {
        check_compose_file("fixture/compose.yml", text, &[], &[])
            .iter()
            .any(|v| v.rule_id.starts_with("INFRA-COMPOSE-SOCKET-PROXY"))
    };
    vec![
        ("compose socket proxy POST=1".to_string(), fires(bad)),
        ("compose socket proxy loopback".to_string(), !fires(good)),
    ]
}

/// Environment of a compose service as `(KEY, VALUE)` pairs, from both the
/// mapping form (`POST: "0"`) and the list form (`- POST=0`).
fn service_env(svc: &serde_yaml::Value) -> Vec<(String, String)> {
    let mut out = Vec::new();
    match svc.get("environment") {
        Some(serde_yaml::Value::Mapping(map)) => {
            for (key, value) in map {
                if let Some(key) = key.as_str() {
                    out.push((key.to_string(), yaml_scalar(value)));
                }
            }
        }
        Some(serde_yaml::Value::Sequence(seq)) => {
            for item in seq {
                if let Some(text) = item.as_str() {
                    match text.split_once('=') {
                        Some((key, value)) => {
                            out.push((key.trim().to_string(), value.trim().to_string()))
                        }
                        None => out.push((text.trim().to_string(), String::new())),
                    }
                }
            }
        }
        _ => {}
    }
    out
}

/// A YAML scalar as text: a compose env value is written as a string (`"0"`)
/// or as a bare number/bool (`0`), and both mean the same toggle.
fn yaml_scalar(value: &serde_yaml::Value) -> String {
    match value {
        serde_yaml::Value::String(s) => s.clone(),
        serde_yaml::Value::Bool(b) => b.to_string(),
        serde_yaml::Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

/// Reads an API-section toggle the way HAProxy does: `1`, `true`, `yes` and
/// `on` grant the section; every other value revokes it. `None` means the key
/// is absent, which is not `0`: the image's own default still applies.
fn env_toggle(env: &[(String, String)], key: &str) -> Option<bool> {
    env.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
}

/// Toggles that only a Docker socket proxy declares.
const SOCKET_PROXY_TOGGLES: [&str; 4] = ["POST", "EXEC", "CONTAINERS", "GET"];

/// True for a service that proxies the Docker daemon: tecnativa's image, or any
/// other service that mounts the socket and carries the API-section toggles.
/// Image first, because an L7 guard in front of the proxy (nginx) mounts no
/// socket and declares none of them — it must not be read as a proxy itself.
fn is_socket_proxy(svc: &serde_yaml::Value, env: &[(String, String)]) -> bool {
    let by_image = svc
        .get("image")
        .and_then(|image| image.as_str())
        .is_some_and(|image| image.to_ascii_lowercase().contains("socket-proxy"));
    if by_image {
        return true;
    }
    let mounts_socket = svc
        .get("volumes")
        .and_then(|volumes| volumes.as_sequence())
        .is_some_and(|volumes| {
            volumes.iter().any(|volume| {
                volume
                    .as_str()
                    .is_some_and(|text| text.contains("/var/run/docker.sock"))
            })
        });
    mounts_socket
        && env.iter().any(|(key, _)| {
            let key = key.to_ascii_uppercase();
            SOCKET_PROXY_TOGGLES.contains(&key.as_str())
        })
}

/// Host binds published by a service as `(host_ip, host_port)`. `host_ip` is
/// `None` when compose omits it — Docker then publishes on `0.0.0.0` and `::`.
fn published_binds(svc: &serde_yaml::Value) -> Vec<(Option<String>, String)> {
    let mut out = Vec::new();
    let Some(ports) = svc.get("ports").and_then(|ports| ports.as_sequence()) else {
        return out;
    };
    for entry in ports {
        match entry {
            serde_yaml::Value::String(spec) => out.push(parse_port_spec(spec)),
            serde_yaml::Value::Number(port) => out.push((None, port.to_string())),
            serde_yaml::Value::Mapping(map) => {
                let host_ip = map
                    .get("host_ip")
                    .and_then(|ip| ip.as_str())
                    .map(str::to_string);
                let host_port = map.get("published").map(yaml_scalar).unwrap_or_default();
                out.push((host_ip, host_port));
            }
            _ => {}
        }
    }
    out
}

/// `[HOST_IP:][HOST_PORT]:CONTAINER_PORT` — an omitted host IP is the wildcard.
fn parse_port_spec(spec: &str) -> (Option<String>, String) {
    let spec = spec.trim();
    // A bracketed IPv6 host bind: `[::1]:2375:2375`.
    if let Some(rest) = spec.strip_prefix('[')
        && let Some((address, tail)) = rest.split_once(']')
    {
        let host_port = tail
            .trim_start_matches(':')
            .split(':')
            .next()
            .unwrap_or_default();
        return (Some(address.to_string()), host_port.to_string());
    }
    let parts: Vec<&str> = spec.split(':').collect();
    match parts.as_slice() {
        [host_port, _container] => (None, (*host_port).to_string()),
        [host_ip, host_port, _container] => {
            (Some((*host_ip).to_string()), (*host_port).to_string())
        }
        _ => (None, spec.to_string()),
    }
}

/// The only two places a socket proxy may be published: loopback, or the
/// tailnet. Tailscale allocates from the CGNAT range `100.64.0.0/10`, and a
/// MagicDNS name ends in `.ts.net`.
fn bind_is_local_or_tailnet(host_ip: &str) -> bool {
    let ip = host_ip.trim();
    if ip.is_empty() {
        return false;
    }
    if ip == "::1" || ip == "localhost" || ip.starts_with("127.") {
        return true;
    }
    if ip.ends_with(".ts.net") || ip.ends_with(".tailscale.net") {
        return true;
    }
    if let Some(rest) = ip.strip_prefix("100.")
        && let Some(octet) = rest.split('.').next().and_then(|o| o.parse::<u8>().ok())
    {
        return (64..=127).contains(&octet);
    }
    false
}

/// True when the compose declares an L7 guard in front of the proxy
/// (`homelab.socket-proxy.guard: <service>`), in map or list label form.
fn declares_socket_proxy_guard(svc: &serde_yaml::Value) -> bool {
    const KEY: &str = "homelab.socket-proxy.guard";
    match svc.get("labels") {
        Some(serde_yaml::Value::Mapping(map)) => map.contains_key(KEY),
        Some(serde_yaml::Value::Sequence(seq)) => seq
            .iter()
            .any(|item| item.as_str().is_some_and(|text| text.starts_with(KEY))),
        _ => false,
    }
}

/// `INFRA-COMPOSE-SOCKET-PROXY*`: a Docker socket proxy must stay read-only and
/// reachable only from loopback or the tailnet.
///
/// The 2026-11-27 audit found three of five proxies with `POST` and
/// `CONTAINERS` granted and the port on a tailnet address: unauthenticated
/// root-equivalent access to the daemon. The quieter half is `POST=0` with
/// `CONTAINERS=1` — `GET /containers/{id}/json` is still a GET, it returns
/// `Config.Env`, and that is how `BORG_PASSPHRASE` stayed readable for months
/// (GB-323, 2026-12-04). A read-only proxy published on loopback is silent:
/// whatever serves the tailnet port is in front by construction, and the
/// declared guard label covers the same case on a non-loopback bind.
fn socket_proxy_findings(
    name: &str,
    svc: &serde_yaml::Value,
    read_only_mirror: bool,
) -> Vec<ComposeFinding> {
    let mut findings = Vec::new();
    let env = service_env(svc);
    if !is_socket_proxy(svc, &env) {
        return findings;
    }
    let severity = |s: Severity| {
        if read_only_mirror {
            Severity::Warning
        } else {
            s
        }
    };

    // Write access is root-equivalent: POST reaches every mutating endpoint and
    // EXEC opens a shell inside any container.
    let granted: Vec<&str> = ["POST", "EXEC"]
        .into_iter()
        .filter(|toggle| env_toggle(&env, toggle) == Some(true))
        .collect();
    if !granted.is_empty() {
        findings.push((
            "INFRA-COMPOSE-SOCKET-PROXY",
            "Docker Socket Proxy Grants Write Access",
            severity(Severity::Error),
            format!(
                "Service '{name}' grants {} on the Docker socket proxy: any client that reaches the port can write to the daemon, which is root-equivalent on the host (2026-11-27 audit: three of five proxies).",
                granted.join(" and ")
            ),
            Some(
                "Set POST=0 and EXEC=0; a consumer that only reads keeps CONTAINERS=1 and nothing else."
                    .to_string(),
            ),
        ));
    }

    // Where the proxy itself listens.
    let host_network = svc.get("network_mode").and_then(|mode| mode.as_str()) == Some("host");
    let bind_config = env
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("BIND_CONFIG"))
        .map(|(_, value)| value.clone())
        .unwrap_or_default();
    let binds = published_binds(svc);
    let mut exposed: Vec<String> = Vec::new();
    if host_network {
        // Under host networking `ports:` is ignored: the listener is the image's
        // own bind, `:2375` (every interface) unless BIND_CONFIG says otherwise.
        if !bind_config
            .split(':')
            .next()
            .is_some_and(bind_is_local_or_tailnet)
        {
            exposed.push(format!(
                "network_mode: host with no loopback/tailnet BIND_CONFIG ('{bind_config}')"
            ));
        }
    } else {
        for (host_ip, host_port) in &binds {
            match host_ip {
                Some(ip) if bind_is_local_or_tailnet(ip) => {}
                Some(ip) => exposed.push(format!("{ip}:{host_port}")),
                None => exposed.push(format!("{host_port} (no host IP)")),
            }
        }
    }
    if !exposed.is_empty() {
        findings.push((
            "INFRA-COMPOSE-SOCKET-PROXY",
            "Docker Socket Proxy Published Beyond Loopback And Tailnet",
            severity(Severity::Error),
            format!(
                "Service '{name}' publishes the Docker socket proxy on {}: every host on that network reaches an unauthenticated daemon API. Publish it on 127.0.0.1 or the tailnet address only.",
                exposed.join(", ")
            ),
            Some(
                "Bind the host port to '127.0.0.1:<port>' (a local consumer) or '<tailnet-ip>:<port>', and refuse 0.0.0.0, :: and LAN addresses."
                    .to_string(),
            ),
        ));
    }

    // Inspect: `GET /containers/{id}/json` is a read, so POST=0 does not cover
    // it. It returns Config.Env — every secret the container carries — to
    // every peer that can reach the port.
    let containers = env_toggle(&env, "CONTAINERS") == Some(true);
    let read_allowed = env_toggle(&env, "GET") != Some(false);
    // Reachable from another machine. A port published on loopback only is
    // held by a local consumer; nothing published at all means only the docker
    // network reaches it (the posture the upstream README asks for).
    let bind_address = bind_config.split(':').next().unwrap_or_default();
    let off_host_reach = if host_network {
        !bind_is_loopback(bind_address)
    } else {
        !binds.is_empty()
            && !binds
                .iter()
                .all(|(host_ip, _)| host_ip.as_deref().is_some_and(bind_is_loopback))
    };
    let guard_declared = declares_socket_proxy_guard(svc);
    if containers && read_allowed && off_host_reach && !guard_declared {
        findings.push((
            "INFRA-COMPOSE-SOCKET-PROXY-INSPECT",
            "Docker Socket Proxy Answers Container Inspect",
            severity(Severity::Warning),
            format!(
                "Service '{name}' answers /containers with reads enabled (CONTAINERS=1, GET not revoked) on a non-loopback bind: `GET /containers/{{id}}/json` returns Config.Env, so every secret a container carries (BORG_PASSPHRASE on psicopompo, MYSQL_ROOT_PASSWORD on kuaray) is readable without authentication unless an L7 proxy in front allowlists only /containers/json and /containers/<id>/stats."
            ),
            Some(
                "Put the nginx guard in front (allowlist /_ping, /version, /containers/json and /containers/<id>/stats) and declare it with label 'homelab.socket-proxy.guard: <service>' (mnemocine/services/homepage.md), or drop CONTAINERS when the consumer does not need it."
                    .to_string(),
            ),
        ));
    }

    findings
}

/// A bind that only a process on the host itself can reach.
fn bind_is_loopback(host_ip: &str) -> bool {
    let ip = host_ip.trim();
    ip == "::1" || ip == "localhost" || ip.starts_with("127.")
}

fn check_compose_file(
    path_str: &str,
    content: &str,
    gpu_consumers: &[String],
    llm_consumers: &[String],
) -> Vec<Violation> {
    let mut violations = Vec::new();
    let mirror_info = parse_mirror_path(path_str);
    let display_path = if let Some((host, rel_path)) = mirror_info {
        format!("[READ-ONLY MIRROR: host '{}'] {}", host, rel_path)
    } else {
        path_str.to_string()
    };

    match serde_yaml::from_str::<serde_yaml::Value>(content) {
        Ok(yaml_val) => {
            if let Some(services) = yaml_val.get("services").and_then(|s| s.as_mapping()) {
                let one_shot_services = completed_successfully_targets(services);
                for (svc_key, svc_val) in services {
                    let svc_name = svc_key.as_str().unwrap_or("unknown");
                    let snippet = format!("{}:", svc_name);
                    let mut findings: Vec<ComposeFinding> = Vec::new();

                    // Restart policy
                    let has_restart = svc_val.get("restart").is_some()
                        || svc_val
                            .get("deploy")
                            .and_then(|d| d.get("restart_policy"))
                            .is_some();
                    if !has_restart {
                        let (message, suggestion) = if let Some((host, rel_path)) = mirror_info {
                            (
                                format!(
                                    "Service '{}' on node '{}' (detected in automated backup mirror) does not define 'restart: unless-stopped' or 'restart: always'.",
                                    svc_name, host
                                ),
                                Some(format!(
                                    "⛔ [AUTOMATED READ-ONLY MIRROR — DO NOT EDIT DIRECTLY] This file is a backup replica. Log into '{}' via SSH, add 'restart: unless-stopped' to '~/{rel_path}', and run 'sudo /usr/local/bin/config-backup'.",
                                    host
                                )),
                            )
                        } else {
                            (
                                format!(
                                    "Service '{}' does not define 'restart: unless-stopped' or 'restart: always'.",
                                    svc_name
                                ),
                                Some(
                                    "Add 'restart: unless-stopped' to the service in compose.yml."
                                        .to_string(),
                                ),
                            )
                        };

                        findings.push((
                            "INFRA-COMPOSE-RESTART",
                            "Service Missing Restart Policy",
                            Severity::Warning,
                            message,
                            suggestion,
                        ));
                    }

                    // Long-running services must come back after a daemon restart
                    // (`on-failure` left the Miracena stack down for ten hours on 2026-11-04).
                    if let Some(mut f) =
                        restart_policy_finding(svc_name, svc_val, &one_shot_services)
                    {
                        // A read-only mirror is captured content: the fix belongs to the source.
                        if mirror_info.is_some() || path_str.contains("/.archive") {
                            f.2 = Severity::Warning;
                        }
                        findings.push(f);
                    }

                    // Healthcheck (or explicit exception label for distroless images).
                    // Accepts label as map (`labels: {homelab.healthcheck: watchdog}`)
                    // or list (`labels: ["homelab.healthcheck=watchdog"]`).
                    // A one-shot init container a dependant waits for with
                    // `service_completed_successfully` is exempt: it is supposed to
                    // exit, so a healthcheck would race its own completion.
                    let has_healthcheck = svc_val.get("healthcheck").is_some();
                    let has_watchdog_label = svc_val
                        .get("labels")
                        .map(|labels| match labels {
                            serde_yaml::Value::Mapping(m) => m.iter().any(|(k, v)| {
                                k.as_str() == Some("homelab.healthcheck")
                                    && v.as_str() == Some("watchdog")
                            }),
                            serde_yaml::Value::Sequence(seq) => seq.iter().any(|item| {
                                item.as_str()
                                    .map(|s| s.trim() == "homelab.healthcheck=watchdog")
                                    .unwrap_or(false)
                            }),
                            _ => false,
                        })
                        .unwrap_or(false);
                    if !is_one_shot_target(svc_name, &one_shot_services)
                        && !has_healthcheck
                        && !has_watchdog_label
                    {
                        let (message, suggestion) = if let Some((host, rel_path)) = mirror_info {
                            (
                                format!(
                                    "Service '{}' on node '{}' (detected in automated backup mirror) does not define 'healthcheck' (nor the 'homelab.healthcheck: watchdog' exception label).",
                                    svc_name, host
                                ),
                                Some(format!(
                                    "⛔ [AUTOMATED READ-ONLY MIRROR — DO NOT EDIT DIRECTLY] This file is an automated backup mirror of host '{}'. Direct edits in /mnt/BACKUP/ will be erased at 05:00 by config-backup. To remediate: log into host '{}' via SSH, update the upstream compose file at '~/{rel_path}', validate with 'docker compose config -q', deploy with 'docker compose up -d', and run 'sudo /usr/local/bin/config-backup'.",
                                    host, host
                                )),
                            )
                        } else {
                            (
                                format!(
                                    "Service '{}' does not define 'healthcheck' (nor the 'homelab.healthcheck: watchdog' exception label).",
                                    svc_name
                                ),
                                Some(
                                    "Add 'healthcheck' to the service (see mnemocine/guides/docker-healthchecks.md) or label 'homelab.healthcheck: watchdog' for distroless images.".to_string(),
                                ),
                            )
                        };

                        findings.push((
                            "INFRA-COMPOSE-HEALTHCHECK",
                            "Service Missing Healthcheck",
                            Severity::Warning,
                            message,
                            suggestion,
                        ));
                    }

                    // Security / Least-Privilege Rule: docker.sock mounting guard (Incident 2026-10 follow-up)
                    // Regular application services must NEVER mount docker.sock. Infrastructure services must mount read-only (:ro)
                    // unless documented as an authorized agent (autoheal, watchtower, dockerproxy).
                    if let Some(volumes) = svc_val.get("volumes").and_then(|v| v.as_sequence()) {
                        for vol in volumes {
                            if let Some(vol_str) = vol.as_str() {
                                if vol_str.contains("/var/run/docker.sock") {
                                    let is_infra_exempt = svc_name == "autoheal"
                                        || svc_name == "watchtower"
                                        || svc_name == "dockerproxy"
                                        || svc_name == "tecnativa-dockerproxy";
                                    let is_ro = vol_str.ends_with(":ro");

                                    if !is_infra_exempt && !is_ro {
                                        findings.push((
                                            "SEC-COMPOSE-DOCKER-SOCK-RW",
                                            "Dangerous Read-Write docker.sock Mount",
                                            Severity::Error,
                                            format!(
                                                "Service '{}' mounts '/var/run/docker.sock' with write privileges. A compromised container gains root-equivalent control over the Docker daemon host.",
                                                svc_name
                                            ),
                                            Some(format!(
                                                "Remove '/var/run/docker.sock' or mount it as read-only ('/var/run/docker.sock:/var/run/docker.sock:ro') and proxy requests through 'dockerproxy'."
                                            )),
                                        ));
                                    }
                                }
                            }
                        }
                    }

                    // Security / Least-Privilege Rule: Shared Secret Pool anti-pattern (Incident 2026-10)
                    // Services must not bind the monolithic '.env' file directly.
                    if let Some(env_file) = svc_val.get("env_file") {
                        let is_monolithic = match env_file {
                            serde_yaml::Value::String(f) => f == ".env" || f == "./.env",
                            serde_yaml::Value::Sequence(seq) => seq.iter().any(|item| {
                                item.as_str()
                                    .map(|f| f == ".env" || f == "./.env")
                                    .unwrap_or(false)
                            }),
                            _ => false,
                        };
                        if is_monolithic {
                            findings.push((
                                "SEC-COMPOSE-LEAST-PRIVILEGE-ENV",
                                "Shared Monolithic Secret Pool (.env)",
                                Severity::Warning,
                                format!(
                                    "Service '{}' binds the entire monolithic '.env'. This violates Least-Privilege / Need-to-Know (Incident 2026-10). A compromised container will read all stack secrets.",
                                    svc_name
                                ),
                                Some(format!(
                                    "Split '.env' into a service-scoped bundle (e.g. './env/{}.env' or generated via gen-envs.sh) containing only variables used by this service.",
                                    svc_name
                                )),
                            ));
                        }
                    }

                    // Image Hygiene: Stateful engines (WordPress, MariaDB, Postgres) must pin versions (never :latest)
                    if let Some(img) = svc_val.get("image").and_then(|v| v.as_str()) {
                        let is_stateful_app = svc_name.contains("wordpress")
                            || svc_name.contains("mariadb")
                            || svc_name.contains("postgres");
                        if is_stateful_app && (img.ends_with(":latest") || !img.contains(':')) {
                            findings.push((
                                "SEC-COMPOSE-PINNED-IMAGE",
                                "Unpinned Image Tag on Critical Stateful Service",
                                Severity::Warning,
                                format!(
                                    "Service '{}' uses unpinned image tag '{}'. Core application and database services must pin exact semantic release versions to prevent uncontrolled upstream drift and breaking changes.",
                                    svc_name, img
                                ),
                                Some(format!(
                                    "Pin service '{}' to a specific release tag (e.g. '{}:<version>').",
                                    svc_name, img.split(':').next().unwrap_or(img)
                                )),
                            ));
                        }
                    }

                    // GPU centralization: a compose service that claims the GPU
                    // must be a registered consumer of the gateway (hl-infer).
                    // Otherwise inference bypasses VRAM arbitration entirely.
                    if service_claims_gpu(svc_val)
                        && !is_registered_gpu_consumer(svc_name, gpu_consumers)
                    {
                        findings.push((
                            "HOMELAB-GPU-UNIFIED",
                            "GPU Claim Outside the Centralized Gateway",
                            Severity::Warning,
                            format!(
                                "Service '{}' claims the GPU but is not a registered consumer of the gateway (hl-infer). GPU work must be arbitrated centrally (ADR-020, no CPU fallback).",
                                svc_name
                            ),
                            Some(
                                "Route the workload through hl-infer (POST /v1/jobs to obtain a VRAM lease) instead of claiming the device directly, or document the service as a consumer in mnemocine/services/hl-infer.md.".to_string(),
                            ),
                        ));
                    }

                    // LLM single gateway (GB-172): a workload reaches a model
                    // only through the declared gateway (hl-infer / stenio-hub).
                    // A vendor endpoint named here is the paid quota being spent
                    // outside the arbitration point.
                    let service_text = compose_service_text(svc_val);
                    if let Some(hit) = llm_gateway_hit(svc_name, &service_text, llm_consumers) {
                        let (message, suggestion) = llm_gateway_message(svc_name, &hit);
                        findings.push((
                            "HOMELAB-LLM-GATEWAY",
                            "LLM Call Outside the Centralized Gateway",
                            Severity::Warning,
                            message,
                            suggestion,
                        ));
                    }

                    // Docker socket proxy exposure (GB-323): a proxy that
                    // grants POST/EXEC or listens beyond loopback is
                    // root-equivalent, and CONTAINERS alone still hands out
                    // `Config.Env` through `GET /containers/{id}/json`.
                    findings.extend(socket_proxy_findings(
                        svc_name,
                        svc_val,
                        mirror_info.is_some(),
                    ));

                    // Single materialization point for every structural finding
                    // of this service (keeps the emission DRY).
                    for (rule_id, rule_name, severity, message, suggestion) in findings {
                        violations.push(compose_violation(
                            rule_id,
                            rule_name,
                            severity,
                            &display_path,
                            &snippet,
                            message,
                            suggestion,
                        ));
                    }
                }
            }
        }
        Err(e) => {
            let (message, suggestion) = if let Some((host, rel_path)) = mirror_info {
                (
                    format!("Invalid syntax in compose file on host '{}': {}", host, e),
                    Some(format!(
                        "⛔ [AUTOMATED READ-ONLY MIRROR — DO NOT EDIT DIRECTLY] Log into '{}' via SSH to fix YAML formatting in '~/{rel_path}'.",
                        host
                    )),
                )
            } else {
                (
                    format!("Invalid syntax in compose file: {}", e),
                    Some("Fix YAML formatting in the compose.yml file.".to_string()),
                )
            };

            violations.push(compose_violation(
                "INFRA-COMPOSE-SYNTAX",
                "Docker Compose Syntax Error",
                Severity::Error,
                &display_path,
                &e.to_string(),
                message,
                suggestion,
            ));
        }
    }

    violations
}

/// Applies only the Compose structural checks to every compose file under `root`.
///
/// Used for the NAS mirror of the hosts' configs (`/mnt/BACKUP/configs-homelab`),
/// where the compose hygiene rules matter but the `SEC-*` rules do not: the mirror
/// is captured content, not our authored tree (see `audit_infrastructure` for the
/// `code_debt` rationale).
pub fn audit_compose_dir(
    root: &Path,
    gpu_consumers: &[String],
    llm_consumers: &[String],
) -> InfraReport {
    let mut report = InfraReport {
        total_files_scanned: 0,
        messages: Vec::new(),
        violations: Vec::new(),
    };

    if !root.is_dir() {
        return report;
    }

    let mut walker = WalkBuilder::new(root);
    walker.hidden(false).git_ignore(false);

    for result in walker.build().flatten() {
        let path = result.path();
        if !path.is_file() {
            continue;
        }
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let is_compose = file_name == "compose.yml"
            || file_name == "compose.yaml"
            || file_name == "docker-compose.yml"
            || file_name == "docker-compose.yaml";
        if !is_compose {
            continue;
        }
        let path_str = path.display().to_string();
        // `golden/` contains copies from `config-backup` of the SAME composes — scanning
        // both causes duplicate findings. Ignore the golden copy.
        if path_str.contains("/golden/") {
            continue;
        }
        let Ok(content) = fs::read_to_string(path) else {
            continue;
        };
        report.total_files_scanned += 1;
        report.violations.extend(check_compose_file(
            &path_str,
            &content,
            gpu_consumers,
            llm_consumers,
        ));
    }

    report
}

/// True when an assignment key names a credential: `*_PASSWORD`, `*_PASS`, `*_PWD`,
/// `*_SECRET`, `*_SECRET_KEY`, `*_API_KEY`, `*_ACCESS_KEY`, `*PRIVATE_KEY`,
/// `*_AUTHKEY`, `*_AUTH_KEY`, `*_CREDENTIALS`, `*_TOKEN` and the bare `PASSWORD`/`SECRET`.
pub(crate) fn key_looks_secret(key: &str) -> bool {
    let k = key.to_ascii_uppercase();
    [
        "PASSWORD",
        "PASSWD",
        "SECRET",
        "API_KEY",
        "ACCESS_TOKEN",
        "AUTH_TOKEN",
        "_TOKEN",
        "_AUTHKEY",
        "_AUTH_KEY",
        "_PASS",
        "_PWD",
        "_CREDENTIALS",
        "PRIVATE_KEY",
        "ACCESS_KEY",
        "_SECRET_KEY",
    ]
    .iter()
    .any(|suffix| k.ends_with(suffix))
        || k == "PASSWORD"
        || k == "SECRET"
}

/// GB-285: values that are obviously not a secret: empty, `$VAR`, `${VAR:-}`, `<...>`, `...`,
/// `xxx`, `changeme`-style words, `null`/`none`. Password hashes (`$2y$...`, `{SHA1}...`) are NOT
/// placeholders: they stay findings.
fn value_is_placeholder(value: &str) -> bool {
    let v = value.trim();
    let lower = v.to_ascii_lowercase();
    if v.chars().count() <= 4
        || ["null", "none", "nil", "undefined", "true", "false"].contains(
            &lower
                .split(|c: char| c.is_whitespace() || c == ';' || c == ',')
                .next()
                .unwrap_or(""),
        )
    {
        return true;
    }
    // `$VAR` or `${VAR...}` and nothing that looks like a hash (`$2y$10$...`).
    if let Some(rest) = v.strip_prefix('$') {
        let name = rest.strip_prefix('{').unwrap_or(rest);
        if name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && name
                .chars()
                .take_while(|c| *c != '}' && *c != ':')
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return true;
        }
    }
    // `...`, `***`, `xxxxxxxx`: one repeated filler character, or an ellipsis inside.
    let filler = v
        .chars()
        .all(|c| matches!(c, '.' | '*' | 'x' | 'X' | '-' | '_' | '#'));
    // Code, not a literal: a call such as `secrets.token_hex(32)`.
    let is_call = v.ends_with(')')
        && v.find('(').is_some_and(|i| {
            i > 0
                && v[..i]
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
        });
    // A lowercase hyphen/underscore phrase (`local-dev-token`) or a short word followed by prose
    // (`test postgres:16`) is a description, not a generated credential.
    let word = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_lowercase());
    let is_phrase = v.len() < 32 && v.contains(['-', '_']) && v.split(['-', '_']).all(word);
    let word_then_prose = v
        .split_once(' ')
        .is_some_and(|(first, _)| first.len() <= 8 && word(first));
    // A long token with digits is random-looking: a placeholder word inside it is chance.
    let random_looking = v.len() >= 16 && v.chars().any(|c| c.is_ascii_digit());
    filler
        || is_call
        || is_phrase
        || word_then_prose
        || v.contains("...")
        || v.contains('…')
        || !random_looking
            && [
                "changeme",
                "change_me",
                "change-me",
                "placeholder",
                "your_",
                "your-",
                "yourpass",
                "<your",
                "redacted",
                "xxxx",
                "example",
                "dummy",
                "replace_me",
                "todo",
            ]
            .iter()
            .any(|w| lower.contains(w))
}

/// A value that points at a file or is a vault reference rather than carrying a secret.
fn value_is_path_like(value: &str) -> bool {
    value.starts_with('/')
        || value.starts_with("file:")
        || value.starts_with("./")
        || value.starts_with("~/")
        || value.ends_with(".pem")
        || value.ends_with(".key")
        || value.ends_with(".crt")
}

/// Cleartext credentials in one infrastructure text file, **every** hit (not one per file).
///
/// Two independent detectors: the token shapes (all lines, comments included, because a
/// token in a comment is still a leak) and the key-name heuristic (`*_PASSWORD=literal`,
/// ignoring comments, placeholders, vault references and variable substitutions).
/// SOPS ciphertext lines never fire. `keyword_escape` is the file-wide exemption for
/// YAML/JSON SOPS documents (`sops:` + `mac:`); dotenv SOPS files are handled per line.
pub(crate) fn plaintext_secret_violations(
    path_str: &str,
    content: &str,
    keyword_escape: bool,
) -> Vec<Violation> {
    let mut violations = Vec::new();
    for (line_idx, line) in content.lines().enumerate() {
        if crate::guardian::is_sops_ciphertext_line(line) {
            continue;
        }
        let trimmed = line.trim();
        let shape_hit = crate::guardian::line_has_token_shape(line);
        let is_comment = trimmed.starts_with('#') || trimmed.starts_with("//");

        let keyword_hit = !keyword_escape && !is_comment && keyword_secret_hit(trimmed);

        if shape_hit || keyword_hit {
            violations.push(Violation {
                rule_id: "SEC-PLAINTEXT-SECRET".to_string(),
                rule_name: "Cleartext Secret Detected".to_string(),
                severity: Severity::Error,
                file_path: path_str.to_string(),
                line_number: line_idx + 1,
                snippet: mask_snippet(trimmed),
                message: "Cleartext credential or token found in infrastructure file.".to_string(),
                suggestion: Some(
                    "Replace value with environment variable or encrypt via sops/age.".to_string(),
                ),
            });
        }
    }
    violations
}

/// A `$...` value, quoted or not, followed by more words: `(value, rest of the line)`.
fn leading_reference(text: &str) -> Option<(&str, &str)> {
    let (body, quote) = match text.chars().next()? {
        q @ ('"' | '\'') => (&text[1..], Some(q)),
        _ => (text, None),
    };
    if !body.starts_with('$') {
        return None;
    }
    let end = match quote {
        Some(q) => body.find(q)?,
        None => body.find(char::is_whitespace)?,
    };
    let rest = &body[end + usize::from(quote.is_some())..];
    rest.starts_with(char::is_whitespace)
        .then_some((&body[..end], rest))
}

/// GB-482: `OPENAI_API_KEY -> PROVIDER_API_KEY` is a name-to-name mapping in prose: both sides
/// are upper-snake variable names with the same credential suffix, so the right-hand side carries
/// no value at all. A random token on the right is still a finding.
fn maps_one_variable_to_another(line: &str) -> bool {
    let Some((left, right)) = ["->", "=>", "→", "=", ":"]
        .iter()
        .find_map(|sep| line.split_once(sep))
    else {
        return false;
    };
    let clean = |s: &str| -> String {
        s.trim()
            .trim_matches(['"', '\'', '`', '*', '|', '(', ')'])
            .trim()
            .to_string()
    };
    let name = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
            && s.chars().any(|c| c.is_ascii_uppercase())
    };
    let tail = |s: &str| s.rsplit('_').next().unwrap_or("").to_string();
    // The right-hand side is a name, so the first token is the whole name; prose may follow it.
    let name_side = |s: &str| {
        clean(s)
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_matches(['.', ',', ':', ';', '-', '>', '='])
            .to_string()
    };
    let (l, r) = (name_side(left), name_side(right));
    let suffix = tail(&l);
    name(&l) && name(&r) && key_looks_secret(&l) && suffix.len() >= 2 && tail(&r) == suffix
}

/// Key-name heuristic for one trimmed line (see [`plaintext_secret_violations`]).
fn keyword_secret_hit(trimmed: &str) -> bool {
    // Matches pattern even with YAML/Compose prefixes
    // (`- VAR=value`), JSON/YAML keys (`VAR: value`), Markdown
    // tables and bold (`**Password:** value`), and suffixes
    // (`INITIAL_ADMIN_PASSWORD`, `MYSQL_ROOT_PASSWORD`).
    let trimmed_no_prefix = trimmed
        .trim_start_matches(['-', ' '])
        .trim_start_matches("export ")
        .replace("**", "")
        .replace("[", "")
        .replace("]", "")
        .replace("`", " ");
    let trimmed_no_prefix = trimmed_no_prefix.trim();
    let (maybe_key, maybe_value) = trimmed_no_prefix
        .split_once('=')
        .or_else(|| trimmed_no_prefix.split_once(':'))
        .unwrap_or(("", ""));
    // GB-285: the key is the last whitespace-separated token before the separator
    // (`docker run -e DB_PASSWORD=x`, `UPDATE t SET session_token = NULL`, `if [ -n "${K:-}" ]`).
    let key = maybe_key
        .split_whitespace()
        .next_back()
        .unwrap_or("")
        .trim_matches(['"', '\'']);
    // A shell/YAML expansion or bracket fragment is code, never a credential name.
    let key_is_code = key.contains(['$', '{', '}', '[', ']', '(', ')']);
    // GB-482: a line that equates one credential variable to another names two variables and
    // carries no value; the mirror push of 2026-11-29 was blocked by exactly that shape.
    if !key_is_code && maps_one_variable_to_another(trimmed_no_prefix) {
        return false;
    }
    // GB-407: `NAME="$VAR" cmd` assigns a reference and then runs a command: the reference is
    // no literal, and the rest of the line is judged on its own (it may assign one).
    if !key_is_code
        && key_looks_secret(key)
        && let Some((reference, rest)) = leading_reference(maybe_value.trim_start())
        && value_is_placeholder(reference)
    {
        return keyword_secret_hit(rest.trim_start());
    }
    let value = maybe_value.trim().trim_matches(['"', '\'']);
    // An engine rule id (`GATE-SECRET: no; ...` in a table) names a rule, not a credential.
    let looks_like_secret_key =
        !key_is_code && !crate::registry::IDS.contains(&key) && key_looks_secret(key);

    let value_is_literal = value.len() >= 8
            && !value_is_placeholder(value)
            && !value.is_empty()
            && !value.contains("${")
            && !value.contains("$(")
            && !value.contains("ENC[AES256_GCM")
            && value != "\"\""
            && value != "''"
            // Obvious placeholders are not secret leaks
            && !value.eq_ignore_ascii_case("changeme")
            && !value.eq_ignore_ascii_case("placeholder")
            && !value.eq_ignore_ascii_case("example")
            && !value.eq_ignore_ascii_case("your_password")
            && !value.starts_with('<')
            && !value.starts_with('%')
            // Configuration templates are not plaintext secrets: values are
            // populated at runtime (e.g. Go templates in indexers like `{{ .Config.password }}`).
            && !value.contains("{{")
            && !value.contains("}}")
            && !value.contains("<%")
            && !value.contains("${{")
            // Vault reference declarations: referencing a secret in a store
            // (e.g. `Password: in the sops store`) is a pointer, not a secret leak.
            && !value.contains("sops")
            && !value.contains("SOPS")
            && !value.contains("secrets.env")
            && !value.contains("cofre")
            && !value.contains("secret manager")
            && !value.contains("vault")
            // Prose continuations: actual secrets do not begin with these prepositions.
            && !value.starts_with("in ")
            && !value.starts_with("no ")
            && !value.starts_with("em ")
            && !value.starts_with("(in ")
            && !value.starts_with("(no ")
            && !value.starts_with("(em ")
            // Environment variable name instead of value: if the
            // "value" is uppercase/underscore only, it is the variable
            // identifier (e.g. `PI_HOLE_ADMIN_PASSWORD`), not the
            // credential. Real values almost always have lowercase,
            // digits, or symbols.
            && !value
                .chars()
                .all(|c| c.is_ascii_uppercase() || c == '_' || c.is_ascii_digit())
            // Parenthesized text describes the source, not the value.
            // Accepts open parenthesis on same line (e.g.
            // `(in .env — NPM_ADMIN_PASSWORD / SOPS)`).
            && !value.starts_with('(')
            // File/config path is not a credential.
            && !value.ends_with(".env")
            && !value.ends_with(".yml")
            && !value.ends_with(".yaml")
            && !value.ends_with(".toml")
            && !value.ends_with(".json")
            && !value_is_path_like(value);

    trimmed.starts_with("ghp_")
        || trimmed.starts_with("github_pat_")
        || (looks_like_secret_key && value_is_literal && !is_documentation_example(trimmed, value))
}

/// Which permission policy applies to a secret-bearing file name.
#[derive(Debug, PartialEq, Eq)]
enum SecretFileKind {
    /// `secrets.env`, `keys.txt`, SSH keys: anything above 0600 leaks (original policy).
    Strict,
    /// `.env`, `*.env`, `*.pem`, `*.key`, `.docker/config.json`: group-write or any
    /// world bit leaks, once the content proves the file carries a secret.
    Bearing,
}

fn classify_secret_file(path_str: &str, file_name: &str) -> Option<SecretFileKind> {
    if file_name == "secrets.env"
        || file_name == "keys.txt"
        || file_name.contains("id_ed25519")
        || file_name.contains("id_rsa")
    {
        return Some(SecretFileKind::Strict);
    }
    if file_name.ends_with(".example")
        || file_name.ends_with(".sample")
        || file_name.ends_with(".template")
    {
        return None;
    }
    if crate::guardian::is_env_like_name(file_name)
        || crate::guardian::is_key_material_name(file_name)
        || path_str.ends_with("/.docker/config.json")
    {
        return Some(SecretFileKind::Bearing);
    }
    None
}

/// True when the content proves the file holds a secret: a key-name assignment with a
/// value, a token shape, a private-key header or a docker registry `auth`. SOPS
/// ciphertext lines do not count (the encrypted store is meant to sync).
fn content_bears_secret(file_name: &str, content: &str) -> bool {
    if file_name.ends_with(".pem") {
        return content.contains("PRIVATE KEY-----");
    }
    if file_name.ends_with(".key") {
        return true;
    }
    if file_name == "config.json" {
        return content.contains("\"auth\"") || content.contains("\"identitytoken\"");
    }
    content.lines().any(|line| {
        if crate::guardian::is_sops_ciphertext_line(line) {
            return false;
        }
        let t = line.trim();
        if t.starts_with('#') {
            return false;
        }
        let assigned = t
            .trim_start_matches("export ")
            .split_once('=')
            .is_some_and(|(k, v)| key_looks_secret(k.trim()) && !v.trim().is_empty());
        assigned || crate::guardian::line_has_token_shape(line)
    })
}

/// `SEC-PERM-LEAK` for one file given its mode; pure so the fixtures can drive it.
fn secret_mode_violation(
    path_str: &str,
    file_name: &str,
    kind: &SecretFileKind,
    mode: u32,
) -> Option<Violation> {
    let (unsafe_mode, expected) = match kind {
        SecretFileKind::Strict => (mode > 0o600, "0600 or 0400"),
        // Group-write (0o020) or any world bit (0o007); owner-only and 0640 pass.
        SecretFileKind::Bearing => (mode & 0o027 != 0, "0600, 0640 or 0400"),
    };
    if !unsafe_mode {
        return None;
    }
    Some(Violation {
        rule_id: "SEC-PERM-LEAK".to_string(),
        rule_name: "Insecure POSIX Permissions on Secret File".to_string(),
        severity: Severity::Error,
        file_path: path_str.to_string(),
        line_number: 1,
        snippet: format!("Current mode: 0{:o}", mode),
        message: format!(
            "Sensitive file '{}' has permissions 0{:o} (must be {}).",
            file_name, mode, expected
        ),
        suggestion: Some("Remediate immediately by executing: chmod 0600 <file>.".to_string()),
    })
}

#[cfg(unix)]
fn secret_file_mode_violation(path: &Path, path_str: &str, file_name: &str) -> Option<Violation> {
    use std::os::unix::fs::PermissionsExt;
    let kind = classify_secret_file(path_str, file_name)?;
    let mode = fs::metadata(path).ok()?.permissions().mode() & 0o777;
    if kind == SecretFileKind::Bearing {
        let content = fs::read_to_string(path).ok()?;
        if !content_bears_secret(file_name, &content) {
            return None;
        }
    }
    secret_mode_violation(path_str, file_name, &kind, mode)
}

#[cfg(not(unix))]
fn secret_file_mode_violation(_: &Path, _: &str, _: &str) -> Option<Violation> {
    None
}

/// Files the gitignore-aware main walk never visits (a git-ignored `.env` is exactly
/// where real secrets live, and Syncthing mirrors it anyway): content and permissions.
fn ignored_candidate_violations(path: &Path) -> Vec<Violation> {
    let path_str = path.to_string_lossy().to_string();
    let file_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let mut violations = Vec::new();
    if let Ok(content) = fs::read_to_string(path) {
        if content.contains("-----BEGIN")
            && content.contains("PRIVATE KEY-----")
            && !content.contains("-----BEGIN AGE ENCRYPTED FILE-----")
        {
            violations.push(Violation {
                rule_id: "SEC-PRIVATE-KEY-CLEARTEXT".to_string(),
                rule_name: "Cleartext Private Key Detected".to_string(),
                severity: Severity::Error,
                file_path: path_str.clone(),
                line_number: 1,
                snippet: format!("{}-BEGIN PRIVATE KEY-{}", "----", "----"),
                message: "Unprotected SSH/TLS private key found in repository.".to_string(),
                suggestion: Some("Move to ~/.ssh/ or store encrypted with sops/age in mnemocine/secrets.enc.env.".to_string()),
            });
        }
        violations.extend(plaintext_secret_violations(&path_str, &content, false));
    }
    violations.extend(secret_file_mode_violation(path, &path_str, file_name));
    violations
}

/// Synthetic fixtures for `--self-test` (name, passed): the key-name list, the token
/// shapes in infra files, SOPS dotenv and the permission policy, each with a case that
/// must fire and one that must not. Tokens are assembled at compile time.
pub fn self_test_cases() -> Vec<(&'static str, bool)> {
    let hits = |content: &str| plaintext_secret_violations("x.env", content, false).len();
    let gh = concat!("ghp", "_", "abcdefghijklmnopqrstuvwxyz0123456789");
    let mut cases = vec![
        (
            "GB-428 a rule id before prose is silent, a secret name fires",
            hits("| Q4 | Should `GATE-SECRET`: no; others with match and 1 h |") == 0
                && hits("API_SECRET: Zk39sLm4Qp7vRt8z") == 1,
        ),
        (
            "GB-407 a reference before a command is silent",
            hits("DB_PASSWORD=\"$DB_SECRET\" ./backup.sh --now") == 0
                && hits("DB_PASSWORD=$DB_SECRET ./backup.sh") == 0,
        ),
        (
            "GB-407 a literal before a command or after a reference fires",
            hits("DB_PASSWORD=\"Xk29sLm4Qp7vRt8z\" ./backup.sh") == 1
                && hits("DB_PASSWORD=\"$A\" API_TOKEN=Xk29sLm4Qp7vRt8z ./run.sh") == 1,
        ),
        ("suffix _AUTHKEY", hits("TS_AUTHKEY=Xk29sLm4Qp7vRt8z") == 1),
        (
            "suffix _AUTH_KEY",
            hits("TS_AUTH_KEY=Xk29sLm4Qp7vRt8z") == 1,
        ),
        ("suffix _PASS", hits("DB_PASS=Xk29sLm4Qp7vRt8z") == 1),
        ("suffix _PWD", hits("DB_PWD=Xk29sLm4Qp7vRt8z") == 1),
        (
            "suffix _CREDENTIALS",
            hits("GCP_CREDENTIALS=Xk29sLm4Qp7vRt8z") == 1,
        ),
        (
            "suffix PRIVATE_KEY",
            hits("SIGNING_PRIVATE_KEY=Xk29sLm4Qp7vRt8z") == 1,
        ),
        (
            "suffix ACCESS_KEY",
            hits("AWS_ACCESS_KEY=Xk29sLm4Qp7vRt8z") == 1,
        ),
        (
            "suffix _SECRET_KEY",
            hits("APP_SECRET_KEY=Xk29sLm4Qp7vRt8z") == 1,
        ),
        (
            "every hit reported",
            hits("A_PASS=Xk29sLm4Qp7vRt8z\nB_PWD=Qp7vRt8zXk29sLm4") == 2,
        ),
        ("token in comment", hits(&format!("# {gh}")) == 1),
        ("var reference silent", hits("DB_PASS=${DB_PASS_FILE}") == 0),
        // GB-285: placeholder awareness, each paired with a real-secret case that stays red.
        (
            "gb285 literal mixed stays red",
            hits("DB_PASS=Xk29sLm4Qp7vRt8z") == 1,
        ),
        (
            "gb285 hash stays red",
            hits("password: $2y$10$abcdefghijklmnopqrstuv") == 1,
        ),
        ("gb285 empty silent", hits("DB_PASS=") == 0),
        (
            "gb285 ${VAR:-} silent",
            hits("TS_AUTH_KEY=${TS_EDGE_AUTH_KEY:-}") == 0,
        ),
        ("gb285 $VAR silent", hits("DB_PASS=$DB_PASSWORD_VALUE") == 0),
        ("gb285 ellipsis silent", hits("export X_API_KEY=...") == 0),
        (
            "gb285 angle placeholder silent",
            hits("API_KEY=<paste-your-key>") == 0,
        ),
        ("gb285 xxx silent", hits("API_KEY=xxxxxxxxxxxx") == 0),
        (
            "gb285 changeme silent",
            hits("DB_PASS=changeme-please") == 0,
        ),
        (
            "gb285 NULL silent",
            hits("UPDATE t SET session_token = NULL WHERE id = 1") == 0,
        ),
        (
            "gb285 call silent",
            hits("csrf_token = secrets.token_hex(32)") == 0,
        ),
        (
            "gb285 phrase silent",
            hits("OPENAI_API_KEY=local-dev-token") == 0,
        ),
        (
            "gb285 hyphen mixed stays red",
            hits("API_KEY=Xk29-sLm4-Qp7v-Rt8z") == 1,
        ),
        ("gb285 short silent", hits("DB_PASS=abc") == 0),
        (
            "gb285 shell test silent",
            hits("  if [ -n \"${TS_EDGE_AUTH_KEY:-}\" ]; then") == 0,
        ),
        (
            "gb285 docker -e literal red",
            hits("docker run -e POSTGRES_PASSWORD=Xk29sLm4Qp7vRt8z img") == 1,
        ),
        (
            "gb285 snippet has no value",
            plaintext_secret_violations("x.env", "DB_PASS=Xk29sLm4Qp7vRt8z", false)
                .first()
                .is_some_and(|v| v.snippet == "DB_PASS=***"),
        ),
        (
            "path value silent",
            hits("TLS_PRIVATE_KEY=/etc/ssl/private/site.pem") == 0,
        ),
        (
            "sops dotenv silent",
            hits(concat!(
                "DB_PASS=ENC[AES",
                "256_GCM,data:abcdefabcdefabcd,type:str]\nsops_mac=ENC[AES",
                "256_GCM,data:abc]\nsops_version=3.9.0"
            )) == 0,
        ),
    ];
    let strict = classify_secret_file("/v/secrets.env", "secrets.env");
    let bearing = classify_secret_file("/v/.env", ".env");
    let mode = |k: &Option<SecretFileKind>, m: u32| {
        k.as_ref()
            .and_then(|k| secret_mode_violation("/v/f", "f", k, m))
            .is_some()
    };
    cases.extend([
        ("perm .env 0644 fires", mode(&bearing, 0o644)),
        ("perm .env 0660 fires", mode(&bearing, 0o660)),
        ("perm .env 0600 silent", !mode(&bearing, 0o600)),
        ("perm .env 0640 silent", !mode(&bearing, 0o640)),
        ("perm secrets.env 0640 fires", mode(&strict, 0o640)),
        ("perm secrets.env 0600 silent", !mode(&strict, 0o600)),
        (
            "perm *.pem classified",
            classify_secret_file("/v/a.pem", "a.pem").is_some(),
        ),
        (
            "perm *.key classified",
            classify_secret_file("/v/a.key", "a.key").is_some(),
        ),
        (
            "perm docker config classified",
            classify_secret_file("/h/.docker/config.json", "config.json").is_some(),
        ),
        (
            "perm readme ignored",
            classify_secret_file("/v/README.md", "README.md").is_none(),
        ),
    ]);
    cases
}

/// SEC-WORDPRESS-HARDENING: an absent `DISALLOW_FILE_EDIT`, or one declared `false`, leaves
/// WordPress's in-dashboard file editor open, which is code execution for a compromised admin.
///
/// The declaration is matched with whitespace and quote style normalised, so
/// `define( 'DISALLOW_FILE_EDIT', FALSE );` is not mistaken for the hardened form.
fn wordpress_hardening_violation(path_str: &str, content: &str) -> Option<Violation> {
    let squashed: String = content
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    let declared = squashed.contains("disallow_file_edit");
    let disabled = squashed.contains("'disallow_file_edit',false")
        || squashed.contains("\"disallow_file_edit\",false");
    if declared && !disabled {
        return None;
    }
    Some(Violation {
        rule_id: "SEC-WORDPRESS-HARDENING".to_string(),
        rule_name: "WordPress In-Dashboard File Editing Enabled".to_string(),
        severity: Severity::Error,
        file_path: path_str.to_string(),
        line_number: 1,
        snippet: "wp-config.php".to_string(),
        message: "WordPress configuration is missing DISALLOW_FILE_EDIT=true. In-dashboard file editing allows code execution on compromised admin accounts (Incident 2026-10).".to_string(),
        suggestion: Some("Add \"define( 'DISALLOW_FILE_EDIT', true );\" to wp-config.php.".to_string()),
    })
}

/// `code_debt` gates the rules that only make sense for code WE own.
///
/// `homelab` passes `true`: a loose `.py` in our own tree is debt to migrate.
/// `fork`/`mirror` pass `false`: a `.py` in a derived repo or in a snapshot of
/// the hosts is **third-party or captured content**, not our code to migrate —
/// flagging it is an error of category (the mirror captured 72 Home Assistant
/// files that we neither wrote nor maintain). Security rules (`SEC-*`) are NOT
/// gated here; they always run, for every scope.
pub fn audit_infrastructure(root: &Path, code_debt: bool) -> InfraReport {
    let mut messages = Vec::new();
    let mut violations = Vec::new();
    let mut scanned_count = 0;
    let mut visited_candidates = std::collections::HashSet::new();

    // Resolved once for the whole audit and threaded into every compose check.
    let gpu_consumers = load_gpu_consumers(root);
    let llm_consumers = load_llm_consumers(root);

    let mut walker = WalkBuilder::new(root);
    walker.hidden(false).git_ignore(true);

    for result in walker.build().flatten() {
        if !result.file_type().map_or(false, |ft| ft.is_file()) {
            continue;
        }
        let path = result.into_path();
        let path_str = path.to_string_lossy().to_string();

        if path_str.contains("/.git/")
            || path_str.contains("/target/")
            || path_str.contains("/node_modules/")
            || path_str.contains("/.venv/")
            || path_str.contains("/.stversions/")
        {
            continue;
        }

        let file_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if crate::guardian::is_secret_candidate(&path) {
            visited_candidates.insert(path.clone());
        }

        // ── 1. SOPS / Age Deep Secret Guard (SEC-SOPS-UNENCRYPTED) ──────────────
        // Covers 100% of infrastructure text and configuration files
        // `effective_extension` maps `.env` and `.env.*` to `env` (a dotfile has no extension).
        let ext = crate::rule::effective_extension(&path);
        let is_text_or_config = matches!(
            ext.as_str(),
            "yml"
                | "yaml"
                | "env"
                | "json"
                | "sh"
                | "conf"
                | "service"
                | "md"
                | "php"
                | "htaccess"
                | "pem"
                | "key"
        );

        if is_text_or_config {
            if let Ok(content) = fs::read_to_string(&path) {
                // File with .enc.* extension MUST contain SOPS or Age armor
                let is_sops_encrypted = content.contains("sops:") && content.contains("mac:");
                let is_age_armored = content.contains("-----BEGIN AGE ENCRYPTED FILE-----");

                let has_dotenv_sops = crate::guardian::has_sops_dotenv_markers(&content);
                if file_name.contains(".enc.")
                    && !is_sops_encrypted
                    && !has_dotenv_sops
                    && !is_age_armored
                {
                    violations.push(Violation {
                        rule_id: "SEC-SOPS-UNENCRYPTED".to_string(),
                        rule_name: ".enc File Missing SOPS/Age Encryption".to_string(),
                        severity: Severity::Error,
                        file_path: path_str.clone(),
                        line_number: 1,
                        snippet: mask_snippet(content.lines().next().unwrap_or("")),
                        message: "File with .enc extension does not contain SOPS or Age encrypted header.".to_string(),
                        suggestion: Some("Encrypt with: sops --encrypt --age <KEY> file > file.enc.yaml".to_string()),
                    });
                }

                // Detects unprotected cleartext private keys
                if content.contains("-----BEGIN")
                    && content.contains("PRIVATE KEY-----")
                    && !is_age_armored
                {
                    violations.push(Violation {
                        rule_id: "SEC-PRIVATE-KEY-CLEARTEXT".to_string(),
                        rule_name: "Cleartext Private Key Detected".to_string(),
                        severity: Severity::Error,
                        file_path: path_str.clone(),
                        line_number: 1,
                        snippet: format!("{}-BEGIN PRIVATE KEY-{}", "----", "----"),
                        message: "Unprotected SSH/TLS private key found in repository.".to_string(),
                        suggestion: Some("Move to ~/.ssh/ or store encrypted with sops/age in mnemocine/secrets.enc.env.".to_string()),
                    });
                }

                // Literal tokens and passwords in plaintext (outside templates/examples).
                // Every hit is reported; token shapes also fire on lines the key-name
                // heuristic cannot see (any file type, comments included).
                if !path_str.contains(".template")
                    && !path_str.contains(".example")
                    && !path_str.contains("templates/")
                    && !is_age_armored
                {
                    violations.extend(plaintext_secret_violations(
                        &path_str,
                        &content,
                        is_sops_encrypted,
                    ));
                }
            }
        }

        // ── 2. Static Docker Compose Validation (INFRA-COMPOSE) ───────────────
        let is_compose = file_name == "compose.yml"
            || file_name == "compose.yaml"
            || file_name == "docker-compose.yml"
            || file_name == "docker-compose.yaml";

        if is_compose {
            scanned_count += 1;
            if let Ok(content) = fs::read_to_string(&path) {
                violations.extend(check_compose_file(
                    &path_str,
                    &content,
                    &gpu_consumers,
                    &llm_consumers,
                ));
            }
        }

        // ── 3. Static Systemd Units Validation (INFRA-SYSTEMD-SYNTAX) ─────────
        if file_name.ends_with(".service") || file_name.ends_with(".timer") {
            scanned_count += 1;
            if let Ok(content) = fs::read_to_string(&path) {
                let has_unit = content.contains("[Unit]");
                let has_service_or_timer =
                    content.contains("[Service]") || content.contains("[Timer]");
                let has_install = content.contains("[Install]");

                if !has_unit || !has_service_or_timer || !has_install {
                    violations.push(Violation {
                        rule_id: "INFRA-SYSTEMD-SYNTAX".to_string(),
                        rule_name: "Incomplete Systemd Unit Structure".to_string(),
                        severity: Severity::Warning,
                        file_path: path_str.clone(),
                        line_number: 1,
                        snippet: "".to_string(),
                        message: "Systemd unit file must contain [Unit], [Service]/[Timer], and [Install] sections.".to_string(),
                        suggestion: Some("Add mandatory standard systemd sections.".to_string()),
                    });
                }

                // HOMELAB-NAMING-SERVICE: our own units must carry the `hl-`
                // prefix. Gated by `code_debt` so captured mirrors and upstream
                // forks (which are not our units to rename) are never flagged,
                // and `golden/` copies (duplicated by config-backup) are skipped.
                if code_debt
                    && !path_str.contains("/golden/")
                    && let Some(violation) = check_service_naming(file_name, &path_str)
                {
                    violations.push(violation);
                }

                // ── 4b. A network call in ExecStart with no time bound (INFRA-NET-NO-TIMEOUT) ──
                // The manager runs the line with `TimeoutStartSec` at infinity when the unit
                // declares none, so a stalled `curl`/`xh`/`ssh` holds the oneshot forever (GB-317).
                if file_name.ends_with(".service") {
                    violations.extend(crate::shell::unit_check(&path_str, &content));
                }

                // HOMELAB-LLM-GATEWAY (GB-172): a unit that names an external
                // model provider — or consumes one without being declared —
                // bypasses the declared gateway.
                if code_debt
                    && !path_str.contains("/golden/")
                    && let Some(violation) = llm_gateway_file_violation(
                        unit_base_name(file_name),
                        &content,
                        &path_str,
                        &llm_consumers,
                    )
                {
                    violations.push(violation);
                }
            }
        }

        // ── 4. WordPress Hardening Guard (SEC-WORDPRESS-HARDENING) ───────────
        // `wp-config.php` is a PHP file, not a systemd unit. Judged here, beside the
        // unit branch, because inside it the `.service`/`.timer` extension gate above
        // meant the check could never run (the rule was dead).
        if file_name == "wp-config.php" {
            scanned_count += 1;
            if let Ok(content) = fs::read_to_string(&path)
                && let Some(violation) = wordpress_hardening_violation(&path_str, &content)
            {
                violations.push(violation);
            }
        }

        // ── 4. Strict Bash Scripting Practices (INFRA-BASH-STRICT) ───────────
        if file_name.ends_with(".sh") {
            scanned_count += 1;
            if let Ok(content) = fs::read_to_string(&path) {
                // HOMELAB-LLM-GATEWAY (GB-172): a script that calls a model
                // provider directly spends the owner's paid quota outside the
                // declared gateway. `code_debt` keeps third-party trees out.
                if code_debt && !path_str.contains("/golden/") {
                    let workload = path
                        .file_stem()
                        .and_then(|stem| stem.to_str())
                        .unwrap_or_default();
                    if let Some(violation) =
                        llm_gateway_file_violation(workload, &content, &path_str, &llm_consumers)
                    {
                        violations.push(violation);
                    }
                }
                if !content.contains("set -euo pipefail") && !content.contains("set -e") {
                    violations.push(Violation {
                        rule_id: "INFRA-BASH-STRICT".to_string(),
                        rule_name: "Bash Script Missing Strict Mode (set -euo pipefail)".to_string(),
                        severity: Severity::Warning,
                        file_path: path_str.clone(),
                        line_number: 1,
                        snippet: content.lines().next().unwrap_or("").to_string(),
                        message: "Automation scripts in Homelab must contain 'set -euo pipefail' for rapid fail-fast on error.".to_string(),
                        suggestion: Some("Add 'set -euo pipefail' right below the shebang (#!/bin/bash).".to_string()),
                    });
                }
            }
        }

        // ── 5. Technical Debt Detection: Loose Python (ARCH-LEGACY-PYTHON) ────
        // Rule: scripts/archive/ is the proper place for legacy scripts — total silence there.
        // Dedicated Rust projects (docx-extractor/, validador-roteiro/) have their own
        // steniocheck.toml; they are not audited here.
        // Only trigger WARN for loose .py scripts outside archive and outside dedicated projects.
        // Only in OUR code (`code_debt`): in a mirror/fork, `.py` files belong to upstream.
        if code_debt && file_name.ends_with(".py") {
            scanned_count += 1;
            let in_archive =
                path_str.contains("/scripts/archive/") || path_str.contains("/archive/");
            let in_dedicated_project = path_str.contains("/scripts/docx-extractor/")
                || path_str.contains("/scripts/validador-roteiro/");

            if !in_archive && !in_dedicated_project {
                violations.push(Violation {
                    rule_id: "ARCH-LEGACY-PYTHON".to_string(),
                    rule_name: "Unarchived Loose Python Script".to_string(),
                    severity: Severity::Warning,
                    file_path: path_str.clone(),
                    line_number: 1,
                    snippet: format!("File: {}", file_name),
                    message: "Python script detected outside scripts/archive/. Legacy scripts must be moved to archive/ or migrated to Rust.".to_string(),
                    suggestion: Some("Move to scripts/archive/ if legacy/reference, or rewrite in Rust if in active use.".to_string()),
                });
            }
        }

        // ── 6. Insecure POSIX Permissions on Secrets Audit (SEC-PERM-LEAK) ────
        #[cfg(unix)]
        {
            violations.extend(secret_file_mode_violation(&path, &path_str, file_name));

            // ── 8. Prohibited High-Risk Plugins (SEC-WORDPRESS-BANNED-PLUGIN) ────
            if path_str.contains("wp-content/plugins/wp-file-manager")
                || path_str.contains("wp-content/plugins/file-manager-advanced")
            {
                violations.push(Violation {
                    rule_id: "SEC-WORDPRESS-BANNED-PLUGIN".to_string(),
                    rule_name: "Prohibited High-Risk WordPress Plugin Detected".to_string(),
                    severity: Severity::Error,
                    file_path: path_str.clone(),
                    line_number: 1,
                    snippet: path_str.clone(),
                    message: "Plugin 'wp-file-manager' is strictly banned across all homelab environments (Incident 2026-10 vector).".to_string(),
                    suggestion: Some("Permanently delete the vulnerable plugin directory from wp-content/plugins/.".to_string()),
                });
            }
        }
    }

    // ── 5b. Secret-bearing files the gitignore-aware walk skipped ─────────────
    // A git-ignored `.env` is where real secrets live, and Syncthing mirrors it.
    for path in crate::guardian::ignored_secret_candidates(root, &visited_candidates) {
        violations.extend(ignored_candidate_violations(&path));
    }

    // ── 9. Production Static Parity Verification (OPS-STATIC-PARITY) ──────
    if let Some(parity) = crate::deploy::check_static_parity(root) {
        if !parity.in_sync {
            violations.push(Violation {
                rule_id: "OPS-STATIC-PARITY".to_string(),
                rule_name: "Production Frontend Static Parity Drift".to_string(),
                severity: Severity::Warning,
                file_path: "app/frontend-v2/dist/index.html".to_string(),
                line_number: 1,
                snippet: format!("Local: {} | Remote: {}", parity.local_bundle, parity.remote_bundle),
                message: format!(
                    "Production edge node is serving a legacy bundle ('{}'), diverging from local build ('{}').",
                    parity.remote_bundle, parity.local_bundle
                ),
                suggestion: Some(match &parity.deploy_block {
                    None => "Synchronize production by executing: stenio --deploy front".to_string(),
                    Some(why) => format!(
                        "Do not deploy this build: {why}. Build the current sources, then compare again."
                    ),
                }),
            });
        }
    }

    // A bundle comparison means nothing when the local build predates its sources (GB-238).
    if let Some(fe_dir) = crate::deploy::find_frontend_dir(root) {
        violations.extend(crate::hostops::stale_build_violation(&fe_dir));
    }

    // ── 8. Release Integrity Audit (REL-PKGBUILD-SYNC & REL-TAG-DRIFT) ─────
    let pkgbuild_path = root.join("PKGBUILD");
    let cargo_path = root.join("Cargo.toml");
    if pkgbuild_path.exists() && cargo_path.exists() {
        if let (Ok(pkg_content), Ok(cargo_content)) = (
            fs::read_to_string(&pkgbuild_path),
            fs::read_to_string(&cargo_path),
        ) {
            let mut cargo_ver = None;
            for line in cargo_content.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with("version = \"") && trimmed.ends_with('"') {
                    cargo_ver = Some(
                        trimmed
                            .trim_start_matches("version = \"")
                            .trim_end_matches('"'),
                    );
                    break;
                }
            }

            let mut pkg_ver = None;
            for line in pkg_content.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with("pkgver=") {
                    pkg_ver = Some(trimmed.trim_start_matches("pkgver=").trim());
                    break;
                }
            }

            if let (Some(cver), Some(pver)) = (cargo_ver, pkg_ver) {
                if cver != pver {
                    violations.push(Violation {
                        rule_id: "REL-PKGBUILD-SYNC".to_string(),
                        rule_name: "Version Mismatch Between Cargo.toml and PKGBUILD".to_string(),
                        severity: Severity::Error,
                        file_path: "PKGBUILD".to_string(),
                        line_number: 1,
                        snippet: format!("Cargo.toml: {} | PKGBUILD: {}", cver, pver),
                        message: format!(
                            "PKGBUILD package version ('{}') diverges from version declared in Cargo.toml ('{}').",
                            pver, cver
                        ),
                        suggestion: Some(format!("Synchronize pkgver={} in PKGBUILD per governance/release-policy.md.", cver)),
                    });
                }
            }
        }
    }

    if violations.is_empty() {
        messages.push(format!(
            "✅ {} infrastructure files (Compose/Systemd/SOPS) audited and compliant.",
            scanned_count
        ));
    } else {
        messages.push(format!(
            "ℹ️ {} infrastructure issue(s) detected.",
            violations.len()
        ));
    }

    InfraReport {
        total_files_scanned: scanned_count,
        messages,
        violations,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROGUE: &str = r#"
services:
  whisper-rogue:
    image: someone/whisper:latest
    restart: unless-stopped
    runtime: nvidia
"#;

    const REGISTERED: &str = r#"
services:
  steniorec:
    image: sumaenima-server:cuda
    restart: unless-stopped
    runtime: nvidia
"#;

    const DEPLOY_DEVICES: &str = r#"
services:
  comfyui:
    image: comfyui:latest
    restart: unless-stopped
    deploy:
      resources:
        reservations:
          devices:
            - driver: nvidia
              capabilities: [gpu]
"#;

    const ENV_CLAIM: &str = r#"
services:
  arbitrary:
    image: arbitrary:latest
    restart: unless-stopped
    environment:
      - NVIDIA_VISIBLE_DEVICES=all
"#;

    const CUSTOM_CONSUMER: &str = r#"
services:
  custom-worker:
    image: custom-worker:latest
    restart: unless-stopped
    runtime: nvidia
"#;

    fn gpu_unified(violations: &[Violation]) -> bool {
        violations
            .iter()
            .any(|violation| violation.rule_id == "HOMELAB-GPU-UNIFIED")
    }

    fn llm_gateway(violations: &[Violation]) -> bool {
        violations
            .iter()
            .any(|violation| violation.rule_id == "HOMELAB-LLM-GATEWAY")
    }

    /// The built-in allowlists, threaded into the compose check like a real audit.
    fn allowed() -> Vec<String> {
        fallback_names(&FALLBACK_GPU_CONSUMERS)
    }

    fn llm_allowed() -> Vec<String> {
        fallback_names(&FALLBACK_LLM_CONSUMERS)
    }

    /// A declared consumer that reaches the model through the gateway.
    const LLM_DECLARED_VIA_GATEWAY: &str = r#"
services:
  steniobot:
    image: steniobot:latest
    restart: unless-stopped
    environment:
      HL_INFER_URL: http://hl-infer:9095
      OPENAI_API_KEY: ${STENIOBOT_LLM_KEY}
"#;

    /// A model consumer nobody declared in the data file.
    const LLM_UNDECLARED_CONSUMER: &str = r#"
services:
  rogue-worker:
    image: rogue-worker:latest
    restart: unless-stopped
    environment:
      - OPENAI_API_KEY=${ROGUE_KEY}
"#;

    /// A declared consumer that calls the vendor instead of the gateway.
    const LLM_DIRECT_PROVIDER: &str = r#"
services:
  steniobot:
    image: steniobot:latest
    restart: unless-stopped
    environment:
      - LLM_URL=https://api.openai.com/v1/chat/completions
"#;

    #[test]
    fn flags_a_new_gpu_claim() {
        assert!(gpu_unified(&check_compose_file(
            "compose.yml",
            ROGUE,
            &allowed(),
            &llm_allowed()
        )));
    }

    #[test]
    fn does_not_flag_a_registered_consumer() {
        assert!(!gpu_unified(&check_compose_file(
            "compose.yml",
            REGISTERED,
            &allowed(),
            &llm_allowed()
        )));
    }

    #[test]
    fn flags_deploy_device_reservations_and_env_claims() {
        assert!(gpu_unified(&check_compose_file(
            "compose.yml",
            DEPLOY_DEVICES,
            &allowed(),
            &llm_allowed()
        )));
        assert!(gpu_unified(&check_compose_file(
            "compose.yml",
            ENV_CLAIM,
            &allowed(),
            &llm_allowed()
        )));
    }

    #[test]
    fn a_service_without_gpu_claims_is_never_flagged() {
        let plain = r#"
services:
  redis:
    image: redis:7
    restart: unless-stopped
"#;
        assert!(!gpu_unified(&check_compose_file(
            "compose.yml",
            plain,
            &allowed(),
            &llm_allowed()
        )));
    }

    #[test]
    fn parses_comments_blank_lines_and_whitespace() {
        let raw = "\
# GPU consumers — data, not engine code.
hl-infer

  steniorec
# trailing comment
	ollama
";
        assert_eq!(
            parse_name_list(raw),
            vec![
                "hl-infer".to_string(),
                "steniorec".to_string(),
                "ollama".to_string(),
            ]
        );
    }

    #[test]
    fn data_file_consumer_is_not_flagged_and_unknown_claim_is() {
        // A list parsed from the data file (not the built-in fallback) governs
        // the rule exactly like the resolved audit list would.
        let consumers = parse_name_list("# custom\ncustom-worker\n");
        assert!(!gpu_unified(&check_compose_file(
            "compose.yml",
            CUSTOM_CONSUMER,
            &consumers,
            &llm_allowed()
        )));
        assert!(gpu_unified(&check_compose_file(
            "compose.yml",
            ROGUE,
            &consumers,
            &llm_allowed()
        )));
    }

    #[test]
    fn missing_file_falls_back_to_the_builtin_list() {
        let missing = Path::new("/nonexistent/stenio-gpu-consumers-do-not-create");
        assert_eq!(load_gpu_consumers(missing), allowed());
        assert_eq!(load_llm_consumers(missing), llm_allowed());
    }

    #[test]
    fn reads_the_data_file_from_the_repo_root_and_cleans_up() {
        let root =
            std::env::temp_dir().join(format!("stenio-gpu-consumers-{}", std::process::id()));
        let dir = root.join("mnemocine/network");
        if fs::create_dir_all(&dir).is_err() {
            return; // no writable temp dir in this environment: nothing to verify
        }
        let file = dir.join("gpu-consumers.txt");
        if fs::write(&file, "# seed\nhl-infer\ndata-only-consumer\n").is_err() {
            let _ = fs::remove_dir_all(&root);
            return;
        }

        let resolved = load_gpu_consumers(&root);

        // Clean up before asserting so the artifact never survives a panic.
        let _ = fs::remove_dir_all(&root);

        assert_eq!(
            resolved,
            vec!["hl-infer".to_string(), "data-only-consumer".to_string()]
        );
    }

    /// A declared consumer that reaches the model through the gateway is silent.
    #[test]
    fn declared_consumer_via_the_gateway_is_silent() {
        assert!(!llm_gateway(&check_compose_file(
            "compose.yml",
            LLM_DECLARED_VIA_GATEWAY,
            &allowed(),
            &llm_allowed()
        )));
    }

    /// A model consumer nobody declared is the drift, reported as a Warning.
    #[test]
    fn undeclared_consumer_is_flagged_as_a_warning() {
        let violations = check_compose_file(
            "compose.yml",
            LLM_UNDECLARED_CONSUMER,
            &allowed(),
            &llm_allowed(),
        );
        let finding = violations
            .iter()
            .find(|violation| violation.rule_id == "HOMELAB-LLM-GATEWAY")
            .expect("the undeclared consumer must be reported");
        assert!(matches!(finding.severity, Severity::Warning));
        assert!(finding.message.contains("not a declared consumer"));
    }

    /// A vendor endpoint is reported even for a declared consumer: the gateway
    /// is the single entry to the paid quota.
    #[test]
    fn direct_provider_is_flagged_even_when_declared() {
        let violations = check_compose_file(
            "compose.yml",
            LLM_DIRECT_PROVIDER,
            &allowed(),
            &llm_allowed(),
        );
        let finding = violations
            .iter()
            .find(|violation| violation.rule_id == "HOMELAB-LLM-GATEWAY")
            .expect("the direct call must be reported");
        assert!(finding.message.contains("api.openai.com"));
    }

    /// The gateway itself is the one workload allowed to name a provider.
    #[test]
    fn the_gateway_may_name_a_provider_directly() {
        let compose = r#"
services:
  hl-infer:
    image: hl-infer:local
    restart: unless-stopped
    environment:
      - UPSTREAM=https://api.anthropic.com
"#;
        assert!(!llm_gateway(&check_compose_file(
            "compose.yml",
            compose,
            &allowed(),
            &llm_allowed()
        )));
    }

    /// The same decision governs systemd units and shell scripts.
    #[test]
    fn units_and_scripts_carry_the_rule() {
        let unit = "[Service]\nEnvironment=OPENAI_BASE_URL=https://api.openai.com/v1\n";
        let finding = llm_gateway_file_violation(
            "hl-autopilot-run",
            unit,
            "provisioning/systemd/hl-autopilot-run.service",
            &llm_allowed(),
        )
        .expect("a unit naming a provider must be reported");
        assert!(matches!(finding.severity, Severity::Warning));
        assert_eq!(finding.line_number, 2);

        let direct = "#!/bin/bash\nset -euo pipefail\ncurl -s https://openrouter.ai/api/v1\n";
        assert!(
            llm_gateway_file_violation("hl-autopilot-run", direct, "scripts/a.sh", &llm_allowed())
                .is_some()
        );

        // A credential proves a model client; the gateway address says where it
        // is pointed, so a passing mention of the gateway alone never fires.
        let keyed = "#!/bin/bash\nset -euo pipefail\nexport OPENAI_API_KEY=$KEY\ncurl -s http://hl-infer:9095/v1/chat\n";
        assert!(
            llm_gateway_file_violation("hl-steniobot-sync", keyed, "scripts/b.sh", &llm_allowed())
                .is_none()
        );
        assert!(
            llm_gateway_file_violation("hl-rogue-sync", keyed, "scripts/c.sh", &llm_allowed())
                .is_some()
        );
    }

    /// HB-020 / HOMELAB-NAMING-SERVICE — a homelab unit without the prefix fires.
    #[test]
    fn flags_a_unit_missing_the_hl_prefix() {
        for unit in ["minecraft-status.service", "unbound-status.timer"] {
            let violation = check_service_naming(unit, "provisioning/systemd");
            assert_eq!(
                violation.map(|v| v.rule_id),
                Some("HOMELAB-NAMING-SERVICE".to_string()),
                "{unit} must be flagged"
            );
        }
    }

    /// A compliant unit (service or timer) is never flagged.
    #[test]
    fn accepts_units_with_the_hl_prefix() {
        for unit in [
            "hl-minecraft-status.service",
            "hl-config-backup.timer",
            "hl-infer.service",
        ] {
            assert!(check_service_naming(unit, "provisioning/systemd").is_none());
        }
    }

    /// Templates, products and host-tuning helpers keep their documented names.
    #[test]
    fn exempts_templates_products_and_host_helpers() {
        for unit in [
            "notify-backup-failure@.service",
            "wol@eno1.service",
            "hollyland-fix@.service",
            "sae-core_api.service",
            "sumaenima-gpu.service",
            "miracena-postgres.service",
            "tailscaled-wait.service",
            "disable-acpi-spurious-wakeup.service",
        ] {
            assert!(
                check_service_naming(unit, "provisioning/systemd").is_none(),
                "{unit} must be exempt"
            );
        }
    }

    /// Non-unit files are out of scope for the rule.
    #[test]
    fn ignores_non_unit_files() {
        assert!(check_service_naming("compose.yml", "x").is_none());
        assert!(check_service_naming("install-homelab-tools.sh", "x").is_none());
    }

    fn healthcheck_snippets(violations: &[Violation]) -> Vec<String> {
        violations
            .iter()
            .filter(|v| v.rule_id == "INFRA-COMPOSE-HEALTHCHECK")
            .map(|v| v.snippet.clone())
            .collect()
    }

    /// The Frappe init trio: `configurator` and `create-site` exist to finish and
    /// exit, and the next service waits on `service_completed_successfully`.
    /// Asking them for a healthcheck is a false positive of the project.
    #[test]
    fn one_shot_init_containers_need_no_healthcheck() {
        let stack = r#"
services:
  configurator:
    image: frappe/erpnext:v15
    restart: "no"
  create-site:
    image: frappe/erpnext:v15
    restart: "no"
    depends_on:
      configurator:
        condition: service_completed_successfully
  backend:
    image: frappe/erpnext:v15
    restart: unless-stopped
    healthcheck: {test: [CMD, true]}
    depends_on:
      create-site:
        condition: service_completed_successfully
"#;
        let found = healthcheck_snippets(&check_compose_file("compose.yml", stack, &[], &[]));
        assert!(
            found.is_empty(),
            "one-shot init containers must be exempt, got {found:?}"
        );
    }

    /// The exemption is scoped to the target itself: its dependant runs forever
    /// and still needs a healthcheck.
    #[test]
    fn a_long_running_dependant_still_needs_a_healthcheck() {
        let stack = r#"
services:
  create-site:
    image: frappe/erpnext:v15
    restart: "no"
  worker:
    image: frappe/erpnext:v15
    restart: unless-stopped
    depends_on:
      create-site:
        condition: service_completed_successfully
"#;
        let found = healthcheck_snippets(&check_compose_file("compose.yml", stack, &[], &[]));
        assert_eq!(found, vec!["worker:".to_string()]);
    }

    // ── INFRA-COMPOSE-SOCKET-PROXY (GB-323) ──────────────────────────────
    // The fixtures below are the fleet's own composes, verbatim where it
    // matters: `ybytu` before the guard (POST=1), `psicopompo` after it
    // (POST=0 + CONTAINERS=1 on the tailnet — the inspect leak), and `kavure`
    // (read-only, loopback only — silent).

    const PROXY_TEMPLATE: &str = r#"
services:
  dockerproxy:
    image: tecnativa/docker-socket-proxy:latest
    container_name: dockerproxy
    restart: unless-stopped
    environment:
      CONTAINERS: "%CONTAINERS%"
      EVENTS: "1"
      GET: "%GET%"
      PING: "1"
      POST: "%POST%"
      VERSION: "1"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
    ports:
      - "%PORT%"
"#;

    fn proxy(post: &str, get: &str, containers: &str, port: &str) -> String {
        PROXY_TEMPLATE
            .replace("%POST%", post)
            .replace("%GET%", get)
            .replace("%CONTAINERS%", containers)
            .replace("%PORT%", port)
    }

    fn rule_ids(violations: &[Violation]) -> Vec<&str> {
        violations
            .iter()
            .map(|violation| violation.rule_id.as_str())
            .collect()
    }

    fn run(compose: &str) -> Vec<Violation> {
        check_compose_file("compose.yml", compose, &[], &[])
            .into_iter()
            .filter(|violation| violation.rule_id.starts_with("INFRA-COMPOSE-SOCKET-PROXY"))
            .collect()
    }

    #[test]
    fn a_proxy_granting_post_is_red() {
        let violations = run(&proxy("1", "1", "1", "100.66.224.34:2375:2375"));
        assert!(
            rule_ids(&violations).contains(&"INFRA-COMPOSE-SOCKET-PROXY"),
            "{:?}",
            rule_ids(&violations)
        );
        assert!(
            violations.iter().any(
                |violation| violation.rule_id == "INFRA-COMPOSE-SOCKET-PROXY"
                    && violation.severity == Severity::Error
                    && violation.message.contains("POST")
            ),
            "the finding must name the granted section"
        );
    }

    #[test]
    fn a_proxy_granting_exec_is_red() {
        let compose = proxy("0", "1", "0", "127.0.0.1:2375:2375").replace(
            r#"      CONTAINERS: "0""#,
            "      CONTAINERS: \"0\"\n      EXEC: \"1\"",
        );
        let violations = run(&compose);
        assert!(
            violations.iter().any(|violation| {
                violation.rule_id == "INFRA-COMPOSE-SOCKET-PROXY"
                    && violation.message.contains("EXEC")
            }),
            "{:?}",
            rule_ids(&violations)
        );
    }

    #[test]
    fn a_wildcard_bind_and_a_lan_bind_are_red() {
        for port in ["2375:2375", "0.0.0.0:2375:2375", "192.168.1.10:2375:2375"] {
            let violations = run(&proxy("0", "1", "0", port));
            assert!(
                rule_ids(&violations).contains(&"INFRA-COMPOSE-SOCKET-PROXY"),
                "{port} must be published-beyond-loopback: {:?}",
                rule_ids(&violations)
            );
        }
    }

    #[test]
    fn a_loopback_or_tailnet_bind_is_not_a_bind_finding() {
        for port in ["127.0.0.1:2375:2375", "100.94.209.99:2375:2375"] {
            let violations = run(&proxy("0", "1", "0", port));
            assert!(
                !rule_ids(&violations).contains(&"INFRA-COMPOSE-SOCKET-PROXY"),
                "{port} is a sanctioned bind: {:?}",
                rule_ids(&violations)
            );
        }
    }

    #[test]
    fn a_read_only_loopback_proxy_is_silent() {
        // kavure's compose today: read-only, loopback only, nothing in front.
        let violations = run(&proxy("0", "1", "1", "127.0.0.1:2375:2375"));
        assert!(
            violations.is_empty(),
            "a read-only loopback proxy must be silent: {:?}",
            rule_ids(&violations)
        );
    }

    #[test]
    fn containers_on_a_tailnet_bind_warns_that_inspect_is_readable() {
        // psicopompo today: POST=0, but `GET /containers/{id}/json` still
        // returns Config.Env (BORG_PASSPHRASE) to every tailnet peer.
        let violations = run(&proxy("0", "1", "1", "100.82.51.112:2375:2375"));
        assert_eq!(
            rule_ids(&violations),
            vec!["INFRA-COMPOSE-SOCKET-PROXY-INSPECT"]
        );
        let finding = &violations[0];
        assert_eq!(finding.severity, Severity::Warning);
        assert!(finding.message.contains("Config.Env"));
    }

    #[test]
    fn a_declared_guard_silences_the_inspect_warning() {
        let compose = proxy("0", "1", "1", "100.82.51.112:2375:2375")
            + "    labels:\n      homelab.socket-proxy.guard: dockerproxy-guard\n";
        assert!(
            run(&compose).is_empty(),
            "the declared guard is the exception: {:?}",
            rule_ids(&run(&compose))
        );
        let list_form = proxy("0", "1", "1", "100.82.51.112:2375:2375")
            + "    labels:\n      - \"homelab.socket-proxy.guard=dockerproxy-guard\"\n";
        assert!(run(&list_form).is_empty());
    }

    #[test]
    fn revoked_get_silences_the_inspect_warning() {
        let violations = run(&proxy("0", "0", "1", "100.82.51.112:2375:2375"));
        assert!(
            violations.is_empty(),
            "GET=0 is an explicit revocation: {:?}",
            rule_ids(&violations)
        );
    }

    #[test]
    fn a_guard_container_is_not_read_as_a_socket_proxy() {
        // The nginx guard: host network, own config, no socket, no toggles.
        let guard = r#"
services:
  dockerproxy-guard:
    image: nginx:alpine
    network_mode: host
    volumes:
      - ./nginx.conf:/etc/nginx/nginx.conf:ro
    restart: unless-stopped
"#;
        assert!(run(guard).is_empty(), "{:?}", rule_ids(&run(guard)));
    }

    #[test]
    fn host_networking_needs_a_declared_bind() {
        let host = r#"
services:
  dockerproxy:
    image: tecnativa/docker-socket-proxy:latest
    network_mode: host
    environment:
      POST: "0"
      CONTAINERS: "0"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
"#;
        assert!(
            rule_ids(&run(host)).contains(&"INFRA-COMPOSE-SOCKET-PROXY"),
            "host networking with the image's default :2375 is the wildcard"
        );
        let scoped = host.replace(
            r#"      CONTAINERS: "0""#,
            "      CONTAINERS: \"0\"\n      BIND_CONFIG: \"127.0.0.1:2375\"",
        );
        assert!(run(&scoped).is_empty(), "{:?}", rule_ids(&run(&scoped)));
    }

    #[test]
    fn docker_network_only_publication_is_silent() {
        let compose = proxy("0", "1", "0", "127.0.0.1:2375:2375")
            .replace("    ports:\n      - \"127.0.0.1:2375:2375\"\n", "");
        assert!(run(&compose).is_empty(), "{:?}", rule_ids(&run(&compose)));
    }

    #[test]
    fn the_mirror_downgrades_the_exposure_to_a_warning() {
        // A captured compose is not ours to fix: same rule, WARN, diagnosis
        // overstated. The fix belongs to the host.
        let path = "/mnt/BACKUP/configs-homelab/ybyra/homelab/dockerproxy/compose.yml";
        let violations: Vec<Violation> = check_compose_file(
            path,
            &proxy("1", "1", "1", "100.66.224.34:2375:2375"),
            &[],
            &[],
        )
        .into_iter()
        .filter(|violation| violation.rule_id.starts_with("INFRA-COMPOSE-SOCKET-PROXY"))
        .collect();
        assert!(
            violations
                .iter()
                .all(|violation| violation.severity == Severity::Warning),
            "{:?}",
            violations
                .iter()
                .map(|v| (v.rule_id.as_str(), v.severity))
                .collect::<Vec<_>>()
        );
        assert!(!violations.is_empty());
    }

    #[test]
    fn the_port_spec_forms_all_resolve() {
        assert_eq!(
            parse_port_spec("127.0.0.1:2375:2375"),
            (Some("127.0.0.1".to_string()), "2375".to_string())
        );
        assert_eq!(parse_port_spec("2375:2375"), (None, "2375".to_string()));
        assert_eq!(
            parse_port_spec("[::1]:2375:2375"),
            (Some("::1".to_string()), "2375".to_string())
        );
    }

    #[test]
    fn non_proxy_services_are_never_judged() {
        let other = r#"
services:
  homepage:
    image: ghcr.io/gethomepage/homepage:latest
    restart: unless-stopped
    environment:
      POST: "1"
    ports:
      - "0.0.0.0:3003:3000"
"#;
        assert!(run(other).is_empty(), "{:?}", rule_ids(&run(other)));
    }

    /// GB-482: a line that maps one credential variable to another names two variables; the same
    /// line with a random token on the right is still a plaintext secret.
    #[test]
    fn a_credential_variable_mapped_to_another_is_not_a_secret() {
        let hits = |line: &str| plaintext_secret_violations("runs/report.md", line, false).len();
        assert_eq!(
            hits("OPENAI_API_KEY -> PROVIDER_API_KEY: both names are read by the router"),
            0
        );
        assert_eq!(hits("OPENAI_API_KEY=PROVIDER_API_KEY"), 0);
        assert_eq!(hits("BWS_ACCESS_TOKEN: TAILSCALE_ACCESS_TOKEN"), 0);
        assert_eq!(
            hits("OPENAI_API_KEY=Zx81Qp4Lm2Rt9Vb6Wn3Y"),
            1,
            "a literal value on the right stays a finding"
        );
        assert_eq!(
            hits("OPENAI_API_KEY: Zx81Qp4Lm2Rt9Vb6Wn3Y"),
            1,
            "a token as the value stays a finding"
        );
    }

    /// SEC-WORDPRESS-HARDENING: a `wp-config.php` is a PHP file, never a `.service`/`.timer`.
    /// The check used to live inside the systemd extension branch and could not fire at all;
    /// this plants the real tree and proves both directions.
    #[test]
    fn wordpress_config_without_the_constant_is_reported_and_a_hardened_one_is_not() {
        let root = std::env::temp_dir().join(format!("stenio-wp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        assert!(fs::create_dir_all(&root).is_ok());
        let file = root.join("wp-config.php");
        let hits = |content: &str| {
            assert!(fs::write(&file, content).is_ok());
            audit_infrastructure(&root, false)
                .violations
                .iter()
                .filter(|v| v.rule_id == "SEC-WORDPRESS-HARDENING")
                .count()
        };
        assert_eq!(hits("<?php\ndefine( 'DISALLOW_FILE_EDIT', false );\n"), 1);
        assert_eq!(hits("<?php\n// no editor constant at all\n"), 1);
        assert_eq!(hits("<?php\ndefine( 'DISALLOW_FILE_EDIT', true );\n"), 0);
        assert_eq!(hits("<?php\ndefine(\"DISALLOW_FILE_EDIT\", TRUE);\n"), 0);
        let _ = fs::remove_dir_all(&root);
    }
}
