//! FRAPPE-LLM-SINGLE-GATEWAY (GB-172).
//!
//! ADR-0006 fixed one door to a language model — `ask(question, context)` — and one configured
//! endpoint. Nothing static kept the next change from calling a provider host directly, building the
//! payload on the screen or importing an SDK: `HOMELAB-GPU-UNIFIED` only judges the host compose
//! files and the `frappe` scope had no client check at all.
//!
//! The rule reads the tree only. It never runs the app, never opens a socket and costs one pass:
//!
//! (a) a provider host or the Ollama port in a product file outside the module that defines
//!     `ask(` is an ERROR — the endpoint lives in the one module, read from one site-config key;
//! (b) a second endpoint key (`llm`/`model`/`assistant` + `url`/`host`/`endpoint`/`base`) is an
//!     ERROR: the endpoint is declared once;
//! (c) a model call (`api/generate`, `chat/completions`, a POST to a provider host) outside that
//!     module is an ERROR;
//! (d) a Hugging Face/`transformers` helper, or `openai`/`anthropic`/`google-genai`/`ollama` in
//!     `pyproject.toml`, is an ERROR;
//! (e) `ask()` fed a bare document field is a WARN — the context must pass through the builder
//!     whose allowlist excludes Member Private, compensation and third-party data.
//!
//! `site_config.json`, `locale/` and documentation are allowed to name a host: the site config is
//! where the endpoint is declared, and the catalogue quotes text verbatim.

use super::*;
use regex::Regex;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Extensions whose text can open a model connection.
const CODE_EXTENSIONS: &[&str] = &["py", "js", "ts", "vue", "html"];

/// Directories the client check does not judge: catalogues, prose, vendored code and the proofs.
const SKIP_DIRS: &[&str] = &[
    "locale",
    "docs",
    "node_modules",
    "tests",
    "__pycache__",
    "dist",
    "build",
    "fixtures",
];

/// Dependencies that mean the app ships a model client of its own.
const BANNED_DEPS: &[&str] = &[
    "openai",
    "anthropic",
    "google-genai",
    "google-generativeai",
    "google.generativeai",
    "ollama",
    "transformers",
    "sentence-transformers",
    "huggingface-hub",
];

pub(super) static ITEM: Item = Item {
    severity: Severity::Error,
    rule,
    self_test,
    explain: RuleExplanation {
        id: "FRAPPE-LLM-SINGLE-GATEWAY",
        name: "Second Door To A Language Model",
        severity: "ERROR",
        tag: "frappe",
        summary: "The app reaches a model through one module — the file that defines `ask(` — and one configured endpoint key. A provider host, a model call or a model library anywhere else is an ERROR; a second endpoint key is an ERROR; `ask()` fed a bare document field is a WARN.",
        rationale: "GB-172 (owner correction 2026-11-06): ADR-0006 fixed `ask(question, context)` with one backend chosen by configuration, and a search of the Miracena app for 11434, api.openai.com, generativelanguage.googleapis.com, api.anthropic.com and opencode.ai found nothing keeping the next developer from calling a provider directly, building the payload on the screen or importing an SDK. The rule guards the single door, not the provider: which backend answers is an owner decision.",
        bad_example: "requests.post(\"http://127.0.0.1:11434/api/generate\", json=body)",
        good_example: "# in the file that defines ask()\nBACKENDS = {\"house\": \"https://opencode.ai/zen/go/v1/chat/completions\"}\nurl = str(conf.get(\"miracena_llm_url\") or BACKENDS[backend])",
        remediation: "Route the call through `ask()` in the single module, keep one endpoint key in the site config, and drop provider SDKs and Hugging Face helpers.",
    },
};

fn read(path: &Path) -> String {
    super::super::read(path)
}

/// `(relative path, absolute path, text)` of every file the client check judges, in a stable order.
fn sources(c: &Ctx) -> Vec<(String, PathBuf, String)> {
    let mut out: Vec<(String, PathBuf, String)> = c
        .files
        .iter()
        .filter(|p| {
            p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| CODE_EXTENSIONS.contains(&e))
        })
        .filter(|p| {
            let rel = rel(&c.root, p);
            !rel.split('/').any(|seg| SKIP_DIRS.contains(&seg))
        })
        .map(|p| (rel(&c.root, p), p.clone(), read(p)))
        .collect();
    out.sort();
    out
}

/// A configuration key that names the model endpoint: `llm`/`model`/`assistant` plus a location.
fn endpoint_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    let model = k.contains("llm")
        || k.contains("model")
        || k.contains("assistant")
        || k.contains("inference");
    let place =
        k.contains("url") || k.contains("endpoint") || k.contains("_host") || k.contains("base");
    model && place
}

/// The dependency name of a requirement spec: `openai>=1.2` -> `openai`, `flit_core >=3.4` -> `flit_core`.
fn dep_name(spec: &str) -> String {
    let cut = spec
        .find(['<', '>', '=', '!', '~', ';', '[', '(', ' '])
        .unwrap_or(spec.len());
    spec.get(..cut).unwrap_or("").trim().to_ascii_lowercase()
}

fn rule(c: &Ctx) -> Vec<Violation> {
    let (Ok(def), Ok(host), Ok(port), Ok(call), Ok(sdk), Ok(raw_context), Ok(conf), Ok(quoted)) = (
        Regex::new(r"(?m)^[ \t]*def ask[ \t]*\("),
        Regex::new(
            r#"(?i)://[^"'\s]*(?:api\.openai\.com|generativelanguage\.googleapis\.com|api\.anthropic\.com|opencode\.ai)"#,
        ),
        Regex::new(r"(?i)(?:127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\]):11434"),
        Regex::new(
            r"(?i)api/generate|chat/completions|(?:requests|httpx|urllib)[\w.]*\.(?:post|get|request)[\s\S]{0,80}?(?:11434|openai|anthropic|opencode|generativelanguage)",
        ),
        Regex::new(
            r"(?i)(?:from|import)\s+(?:transformers|sentence_transformers)\b|sentence_transformers\.|\bhf_hub_download\b|\bfrom_pretrained\b",
        ),
        Regex::new(r"ask\([^)\n]*\bcontext\s*=\s*[^)\n]*\bdoc\."),
        Regex::new(
            r#"(?:conf\s*\.\s*get|get_conf\s*\(\s*\)\s*\.\s*get|os\.getenv|os\.environ\.get)\s*\(\s*["']([A-Za-z0-9_]+)["']"#,
        ),
        Regex::new(r#"["']([^"'\n]{1,80})["']"#),
    ) else {
        return Vec::new();
    };

    let files = sources(c);
    let gateways: Vec<String> = files
        .iter()
        .filter(|(_, _, text)| def.is_match(text))
        .map(|(path, _, _)| path.clone())
        .collect();
    let gateway = gateways.first().cloned();
    let mut out = Vec::new();
    if let Some(second) = gateways.get(1) {
        out.push(hit(
            &ITEM,
            second,
            1,
            "def ask(",
            format!(
                "`ask()` is defined in {} files ({}): the app must have one door to the model.",
                gateways.len(),
                gateways.join(", ")
            ),
        ));
    }

    let mut seen: BTreeSet<(String, usize)> = BTreeSet::new();
    let mut keys: Vec<(String, String, usize)> = Vec::new();
    for (path, _, text) in &files {
        let mine = gateway.as_deref() == Some(path.as_str());
        for (idx, line) in text.lines().enumerate() {
            let code = line.trim_start();
            if code.starts_with('#') || code.starts_with("//") || code.starts_with("<!--") {
                continue;
            }
            let mut found: Option<(Severity, String)> = None;
            if !mine && (host.is_match(line) || port.is_match(line)) {
                found = Some((
                    Severity::Error,
                    format!(
                        "The model endpoint is written into `{path}`: the URL belongs to the single module, read from one site-config key."
                    ),
                ));
            } else if !mine && call.is_match(line) {
                found = Some((
                    Severity::Error,
                    format!(
                        "A model call in `{path}` outside the module that defines `ask()`: every caller goes through the single door."
                    ),
                ));
            } else if sdk.is_match(line) {
                found = Some((
                    Severity::Error,
                    "A model runtime or SDK in the app: the single module speaks HTTP and imports no model library."
                        .to_string(),
                ));
            } else if !mine && raw_context.is_match(line) {
                found = Some((
                    Severity::Warning,
                    "`ask()` receives a bare document field: the context must pass through the builder whose allowlist excludes Member Private, compensation and third-party data."
                        .to_string(),
                ));
            }
            if let Some((severity, message)) = found
                && seen.insert((path.clone(), idx + 1))
            {
                let mut v = hit(&ITEM, path, idx + 1, line, message);
                v.severity = severity;
                out.push(v);
            }
            for cap in conf.captures_iter(line) {
                if let Some(key) = cap.get(1) {
                    keys.push((path.clone(), key.as_str().to_string(), idx + 1));
                }
            }
        }
    }

    // (b) one endpoint key, declared once.
    let mut distinct: Vec<(String, String, usize)> = Vec::new();
    for (path, key, line) in keys {
        if !endpoint_key(&key) || distinct.iter().any(|(_, k, _)| k == &key) {
            continue;
        }
        distinct.push((path, key, line));
    }
    if let Some((path, key, line)) = distinct.get(1) {
        out.push(hit(
            &ITEM,
            path,
            *line,
            key,
            format!(
                "A second model endpoint key `{key}` (the tree already reads `{}`): the endpoint is declared once.",
                distinct[0].1
            ),
        ));
    }

    // (d) a model dependency in the manifest.
    let toml = c.root.join("pyproject.toml");
    if toml.is_file() {
        let label = rel(&c.root, &toml);
        for (idx, line) in read(&toml).lines().enumerate() {
            if line.trim_start().starts_with('#') {
                continue;
            }
            for cap in quoted.captures_iter(line) {
                let Some(spec) = cap.get(1) else { continue };
                let name = dep_name(spec.as_str());
                if !BANNED_DEPS.contains(&name.as_str()) {
                    continue;
                }
                out.push(hit(
                    &ITEM,
                    &label,
                    idx + 1,
                    line,
                    format!(
                        "`{name}` is a model client dependency: the app reaches a model through the single module, with no SDK."
                    ),
                ));
            }
        }
    }
    out
}

fn self_test() -> bool {
    const GATEWAY: &str = "import frappe\n\nBACKENDS = {\"house\": \"https://opencode.ai/zen/go/v1/chat/completions\"}\n\n\ndef _settings():\n\tconf = getattr(frappe, \"conf\", None) or {}\n\treturn {\"url\": str(conf.get(\"miracena_llm_url\") or BACKENDS[\"house\"])}\n\n\ndef ask(question, context=None, *, site=None):\n\treturn _post(_settings()[\"url\"], question)\n";
    const CALLER: &str = "from .assistant import ask\n\n\ndef answer(doc):\n\treturn ask(\"what is this?\", context=build_context(doc))\n";
    const MANIFEST: &str =
        "[project]\nname = \"app\"\ndependencies = [\n    \"phonenumbers>=9.0.23\",\n]\n";
    let leaked = "import requests\n\n\ndef push(doc):\n\treturn requests.post(\"http://127.0.0.1:11434/api/generate\", json={\"prompt\": doc.description})\n";
    let bare = "from .assistant import ask\n\n\ndef answer(doc):\n\treturn ask(\"what is this?\", context=[doc.description])\n";
    let two_keys = "import frappe\n\nURL = frappe.conf.get(\"miracena_llm_url\")\nOTHER = frappe.conf.get(\"lab_llm_endpoint\")\n";
    let sdk_manifest = "[project]\nname = \"app\"\ndependencies = [\n    \"openai>=1.0\",\n]\n";
    let good = count(
        &ITEM,
        &[
            ("app/assistant.py", GATEWAY),
            ("app/assistant_api.py", CALLER),
            (
                "app/site_config.json",
                "{\"miracena_llm_url\": \"https://opencode.ai/zen/go/v1/chat/completions\"}\n",
            ),
            ("pyproject.toml", MANIFEST),
        ],
    );
    let bad = count(
        &ITEM,
        &[
            ("app/assistant.py", GATEWAY),
            ("app/assistant_api.py", bare),
            ("app/doctype/thing/thing.py", leaked),
            ("app/llm_keys.py", two_keys),
            ("pyproject.toml", sdk_manifest),
        ],
    );
    good == Some(0) && bad == Some(4)
}
