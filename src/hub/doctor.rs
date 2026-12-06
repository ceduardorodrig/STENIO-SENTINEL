//! `stenio hub doctor`: explains a client declaration instead of failing on it.
//!
//! The loader is fail-closed: one wrong key or one unreadable token refuses every verb that
//! consults the ledger, and the error names the symptom (a TOML line) rather than the rule. This
//! module reads the same file on purpose, names each expected key, checks the token file's mode
//! without ever printing its content, and makes one authenticated call so an unreachable server is
//! told apart from a rejected credential.

use serde_json::{Map, Value, json};
use std::fmt::Write as _;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::remote::{TOKEN_FILE_ENV, URL_ENV};

/// The keys the client declaration must carry; `timeout_secs` is accepted but optional.
pub const KEYS: [&str; 3] = ["url", "worker", "token_file"];
const OPTIONAL: [&str; 1] = ["timeout_secs"];
const DOCTOR_TIMEOUT_SECS: u64 = 10;

/// One expected key, as the file shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyState {
    Present { line: usize },
    Absent,
    Typo { found: String, line: usize },
}

/// What the authenticated call answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Server {
    Ok(u16),
    Unauthorized(u16),
    Unreachable(String),
    Http(u16),
    Skipped(String),
    Unreadable(String),
}

impl Server {
    fn status(&self) -> &'static str {
        match self {
            Server::Ok(_) => "ok",
            Server::Unauthorized(_) => "unauthorized",
            Server::Unreachable(_) => "unreachable",
            Server::Http(_) => "unexpected_status",
            Server::Skipped(_) => "skipped",
            Server::Unreadable(_) => "unreadable",
        }
    }
}

/// Everything the command learned, plus the exit code it earns.
#[derive(Debug, Clone)]
pub struct Report {
    pub exit: i32,
    config: PathBuf,
    present: bool,
    keys: Vec<(&'static str, KeyState)>,
    token: PathBuf,
    token_state: TokenState,
    server: Server,
    problems: Vec<String>,
    fixes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokenState {
    Ok { mode: u32, bytes: u64 },
    Missing,
    Unreadable(String),
    Mode { mode: u32 },
    Empty,
}

impl Report {
    /// The plain report, one fact per line; every problem carries a fish fix.
    pub fn text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "config {}", self.config.display());
        if !self.present {
            let _ = writeln!(out, "  missing");
        }
        for (key, state) in &self.keys {
            match state {
                KeyState::Present { line } => {
                    let _ = writeln!(out, "  {key:<10} present  line {line}");
                }
                KeyState::Absent => {
                    let _ = writeln!(out, "  {key:<10} absent");
                }
                KeyState::Typo { found, line } => {
                    let _ = writeln!(
                        out,
                        "  {key:<10} typo     line {line}: `{found}` is not a key; write `{key}`"
                    );
                }
            }
        }
        let _ = writeln!(out, "token {}", self.token.display());
        let _ = match &self.token_state {
            TokenState::Ok { mode, bytes } => {
                writeln!(out, "  readable, mode {mode:04o}, {bytes} bytes")
            }
            TokenState::Missing => writeln!(out, "  missing"),
            TokenState::Unreadable(why) => writeln!(out, "  unreadable: {why}"),
            TokenState::Mode { mode } => writeln!(out, "  mode {mode:04o}, must be 0600"),
            TokenState::Empty => writeln!(out, "  empty"),
        };
        let _ = writeln!(out, "server {}", self.server_line());
        for problem in &self.problems {
            let _ = writeln!(out, "problem: {problem}");
        }
        for fix in &self.fixes {
            let _ = writeln!(out, "fix: {fix}");
        }
        let verdict = match self.exit {
            0 => "ready",
            4 => "the server rejected the credential",
            _ => "not ready",
        };
        let _ = writeln!(out, "exit {} ({verdict})", self.exit);
        out
    }

    /// The same report as one JSON document.
    pub fn document(&self) -> Value {
        let keys: Vec<Value> = self
            .keys
            .iter()
            .map(|(key, state)| match state {
                KeyState::Present { line } => {
                    json!({"key": key, "state": "present", "line": line})
                }
                KeyState::Absent => json!({"key": key, "state": "absent"}),
                KeyState::Typo { found, line } => json!({"key": key, "state": "typo",
                    "line": line, "found": found, "correct": key}),
            })
            .collect();
        let mut token = Map::new();
        token.insert("path".into(), json!(self.token.display().to_string()));
        token.insert("state".into(), json!(self.token_state_name()));
        match &self.token_state {
            TokenState::Ok { mode, bytes } => {
                token.insert("mode".into(), json!(format!("{mode:04o}")));
                token.insert("bytes".into(), json!(bytes));
            }
            TokenState::Mode { mode } => {
                token.insert("mode".into(), json!(format!("{mode:04o}")));
            }
            TokenState::Unreadable(why) => {
                token.insert("detail".into(), json!(why));
            }
            _ => {}
        }
        let server = match &self.server {
            Server::Ok(status) | Server::Unauthorized(status) | Server::Http(status) => {
                json!({"state": self.server.status(), "http_status": status})
            }
            Server::Unreachable(why) | Server::Unreadable(why) => {
                json!({"state": self.server.status(), "detail": why})
            }
            Server::Skipped(why) => json!({"state": self.server.status(), "detail": why}),
        };
        json!({"ok": self.exit == 0, "exit": self.exit,
            "config": self.config.display().to_string(),
            "config_present": self.present,
            "keys": keys,
            "token": Value::Object(token),
            "server": server,
            "problems": &self.problems,
            "fixes": self.fixes})
    }

    fn token_state_name(&self) -> &'static str {
        match self.token_state {
            TokenState::Ok { .. } => "ok",
            TokenState::Missing => "missing",
            TokenState::Unreadable(_) => "unreadable",
            TokenState::Mode { .. } => "wrong_mode",
            TokenState::Empty => "empty",
        }
    }

    fn server_line(&self) -> String {
        match &self.server {
            Server::Ok(status) | Server::Unauthorized(status) | Server::Http(status) => {
                format!("{} (HTTP {status})", self.server.status())
            }
            Server::Unreachable(why) | Server::Unreadable(why) => {
                format!("{} ({why})", self.server.status())
            }
            Server::Skipped(why) => format!("not attempted ({why})"),
        }
    }
}

/// Runs the diagnosis. `file` overrides the discovered declaration; nothing touches the ledger.
pub fn inspect(file: Option<&Path>) -> Report {
    let config = file.map(Path::to_path_buf).unwrap_or_else(discovered);
    let mut report = Report {
        exit: 3,
        config: config.clone(),
        present: false,
        keys: Vec::new(),
        token: PathBuf::new(),
        token_state: TokenState::Missing,
        server: Server::Skipped("the declaration is not readable".to_string()),
        problems: Vec::new(),
        fixes: Vec::new(),
    };
    let text = match std::fs::read_to_string(&config) {
        Ok(text) => {
            report.present = true;
            text
        }
        Err(e) => {
            report.fixes.push(format!(
                "set -l cfg {}; and mkdir -p (path dirname $cfg); and printf '%s\\n' \
                 'url = \"https://<ledger host>:9443\"' 'worker = \"<worker id>\"' \
                 'token_file = \"~/.config/stenio/hub.token\"' >> $cfg",
                fish_path(&config)
            ));
            report.server = Server::Skipped(format!("cannot read {}: {e}", config.display()));
            report.keys = KEYS.iter().map(|k| (*k, KeyState::Absent)).collect();
            return report;
        }
    };

    let parsed = toml::from_str::<toml::Value>(&text);
    let table_keys = match &parsed {
        Ok(toml::Value::Table(table)) => Some(table.keys().cloned().collect::<Vec<_>>()),
        _ => None,
    };
    let assignments = assignments(&text);
    let mut problems = Vec::new();
    for key in KEYS {
        let state = state_of(key, &assignments, table_keys.as_deref());
        match &state {
            KeyState::Present { .. } => {}
            KeyState::Absent => {
                problems.push(format!("`{key}` is missing"));
                report.fixes.push(add_key_fix(&config, key));
            }
            KeyState::Typo { found, line } => {
                problems.push(format!("line {line}: `{found}` should be `{key}`"));
                let fix = if parsed.is_ok() {
                    // A valid file keeps the value on the line; only the key is wrong.
                    rename_key_fix(&config, found, key, *line)
                } else {
                    // An unparseable line (a bare token, for instance) is rewritten whole.
                    replace_line_fix(&config, found, key, *line)
                };
                report.fixes.push(fix);
            }
        }
        report.keys.push((key, state));
    }
    if let Err(e) = &parsed {
        let where_ = e
            .span()
            .map(|span| line_col(&text, span.start))
            .map(|(line, col)| format!(" at line {line}, column {col}"))
            .unwrap_or_default();
        problems.push(format!(
            "the file is not valid TOML{where_}: {}",
            e.message().replace('\n', " ")
        ));
    }
    if let Some(keys) = &table_keys {
        for key in keys {
            if KEYS.contains(&key.as_str()) || OPTIONAL.contains(&key.as_str()) {
                continue;
            }
            // A near miss is already reported as that key's typo; only a stranger is extra.
            if correction(key).is_some() {
                continue;
            }
            if let Some((_, line, _)) = assignments.iter().find(|(k, _, _)| k == key) {
                problems.push(format!(
                    "line {line}: `{key}` is not a key of this file; remove it"
                ));
                report.fixes.push(remove_key_fix(&config, key, *line));
            }
        }
    }

    // Values: a present key with an empty value fails at request time, so it fails here too.
    if let Some((_, line, _)) = assignments
        .iter()
        .find(|(k, _, empty)| k == "url" && *empty)
    {
        problems.push(format!("line {line}: `url` is empty"));
        report.fixes.push(set_key_fix(&config, "url"));
    }
    if let Some((_, line, _)) = assignments
        .iter()
        .find(|(k, _, empty)| k == "token_file" && *empty)
    {
        problems.push(format!("line {line}: `token_file` is empty"));
        report.fixes.push(set_key_fix(&config, "token_file"));
    }

    let token_raw = declared_value(&text, "token_file");
    report.token = token_raw
        .as_deref()
        .map(expand)
        .unwrap_or_else(|| expand("~/.config/stenio/hub.token"));
    report.token_state = token_state(&report.token);
    match &report.token_state {
        TokenState::Ok { .. } => {}
        TokenState::Missing => {
            problems.push(format!(
                "the token file {} is missing",
                report.token.display()
            ));
            report.fixes.push(format!(
                "set -l tok {}; and stenio hub token --client <client> --out $tok",
                fish_path(&report.token)
            ));
        }
        TokenState::Unreadable(why) => {
            problems.push(format!(
                "the token file {} is unreadable: {why}",
                report.token.display()
            ));
            report.fixes.push(format!(
                "set -l tok {}; and chmod 600 $tok",
                fish_path(&report.token)
            ));
        }
        TokenState::Mode { mode } => {
            problems.push(format!("the token file has mode {mode:04o}, not 0600"));
            report.fixes.push(format!(
                "set -l tok {}; and chmod 600 $tok",
                fish_path(&report.token)
            ));
        }
        TokenState::Empty => {
            problems.push("the token file is empty".to_string());
            report.fixes.push(format!(
                "set -l tok {}; and rm -f $tok; and stenio hub token --client <client> --out $tok",
                fish_path(&report.token)
            ));
        }
    }

    report.problems = problems;
    if !report.problems.is_empty() {
        report.server = Server::Skipped("fix the declaration first".to_string());
        return report;
    }

    let url = declared_value(&text, "url").unwrap_or_default();
    let token = match std::fs::read_to_string(&report.token) {
        Ok(token) => token.trim().to_string(),
        Err(e) => {
            report.token_state = TokenState::Unreadable(e.to_string());
            report.server = Server::Skipped("the token file cannot be read".to_string());
            return report;
        }
    };
    report.server = authenticated(&url, &token, declared_timeout(&text));
    match &report.server {
        Server::Ok(_) => report.exit = 0,
        Server::Unauthorized(_) => {
            report.exit = 4;
            report.fixes.push(format!(
                "set -l tok {}; and rm -f $tok; and stenio hub token --client <client> --out $tok",
                fish_path(&report.token)
            ));
            report
                .fixes
                .push(format!("set -l url {url}; and xh get $url/healthz"));
        }
        Server::Unreachable(why) => {
            report
                .fixes
                .push(format!("set -l url {url}; and xh get $url/healthz"));
            if why.contains("timed out") || why.contains("Timeout") {
                report.fixes.push(format!(
                    "set -l url {url}; and ping -c 1 (path basename $url)"
                ));
            }
        }
        Server::Http(_) => {
            report
                .fixes
                .push(format!("set -l url {url}; and xh get $url/healthz"));
        }
        Server::Skipped(_) | Server::Unreadable(_) => {}
    }
    report
}

fn discovered() -> PathBuf {
    let user = std::env::var("XDG_CONFIG_HOME")
        .ok()
        .filter(|p| !p.trim().is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .filter(|h| !h.trim().is_empty())
                .map(|h| PathBuf::from(h).join(".config"))
        })
        .map(|dir| dir.join("stenio/hub-remote.toml"));
    match user {
        Some(path) if path.try_exists().unwrap_or_default() => path,
        Some(path) => {
            let system = PathBuf::from("/etc/stenio/hub-remote.toml");
            if system.try_exists().unwrap_or_default() {
                system
            } else {
                path
            }
        }
        None => PathBuf::from("/etc/stenio/hub-remote.toml"),
    }
}

/// `~/x` means the home of the caller, as the loader reads it.
fn expand(raw: &str) -> PathBuf {
    let raw = raw.trim().trim_matches('"').trim_matches('\'');
    match raw.strip_prefix("~/") {
        Some(rest) => std::env::var("HOME")
            .map(|home| PathBuf::from(home).join(rest))
            .unwrap_or_else(|_| PathBuf::from(raw)),
        None => PathBuf::from(raw),
    }
}

fn assignments(text: &str) -> Vec<(String, usize, bool)> {
    let mut out = Vec::new();
    let mut in_multiline: Option<&'static str> = None;
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if let Some(quote) = in_multiline {
            if line.ends_with(quote) {
                in_multiline = None;
            }
            continue;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            break;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim().trim_matches('"').trim_matches('\'').to_string();
        if key.is_empty()
            || !key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        {
            continue;
        }
        let value = value.trim();
        if value.starts_with("\"\"\"") && !value[3..].contains("\"\"\"") {
            in_multiline = Some("\"\"\"");
        }
        if value.starts_with("'''") && !value[3..].contains("'''") {
            in_multiline = Some("'''");
        }
        out.push((key, index + 1, value.is_empty()));
    }
    out
}

fn state_of(
    expected: &str,
    assignments: &[(String, usize, bool)],
    table_keys: Option<&[String]>,
) -> KeyState {
    if let Some((_, line, _)) = assignments.iter().find(|(k, _, _)| k == expected) {
        return KeyState::Present { line: *line };
    }
    if table_keys.is_some_and(|keys| keys.iter().any(|k| k == expected)) {
        // A key the parser saw but no assignment matched (quoted or unusual spacing).
        return KeyState::Present { line: 0 };
    }
    let near = assignments.iter().find_map(|(found, line, _)| {
        correction(found)
            .filter(|c| *c == expected)
            .map(|_| (found, line))
    });
    match near {
        Some((found, line)) => KeyState::Typo {
            found: found.clone(),
            line: *line,
        },
        None => KeyState::Absent,
    }
}

/// The key the owner probably meant. Only the keys of this file are proposed.
fn correction(found: &str) -> Option<&'static str> {
    match found {
        "token" | "tokens" | "tokenfile" | "token-file" | "token_path" | "token-file-path"
        | "token_file_path" | "tokenfilepath" => Some("token_file"),
        "url_base" | "base_url" | "uri" | "host" | "hostname" | "server" | "endpoint"
        | "address" => Some("url"),
        "worker_id" | "worker-id" | "workerid" | "worker_name" | "worker-name" | "client" => {
            Some("worker")
        }
        _ => None,
    }
}

fn declared_value(text: &str, key: &str) -> Option<String> {
    let parsed = toml::from_str::<toml::Value>(text).ok()?;
    match parsed.get(key) {
        Some(toml::Value::String(value)) if !value.trim().is_empty() => Some(value.clone()),
        _ => None,
    }
}

fn declared_timeout(text: &str) -> u64 {
    toml::from_str::<toml::Value>(text)
        .ok()
        .and_then(|value| value.get("timeout_secs").and_then(toml::Value::as_integer))
        .map(|secs| secs.clamp(1, DOCTOR_TIMEOUT_SECS as i64) as u64)
        .unwrap_or(DOCTOR_TIMEOUT_SECS)
}

fn token_state(path: &Path) -> TokenState {
    let meta = match std::fs::metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return TokenState::Missing,
        Err(e) => return TokenState::Unreadable(e.to_string()),
    };
    let mode = meta.permissions().mode() & 0o777;
    if mode != 0o600 {
        return TokenState::Mode { mode };
    }
    if meta.len() == 0 {
        return TokenState::Empty;
    }
    match std::fs::read_to_string(path) {
        Ok(text) if text.trim().is_empty() => TokenState::Empty,
        Ok(_) => TokenState::Ok {
            mode,
            bytes: meta.len(),
        },
        Err(e) => TokenState::Unreadable(e.to_string()),
    }
}

/// One authenticated request: a status read, which every client may ask for.
fn authenticated(url: &str, token: &str, timeout_secs: u64) -> Server {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(timeout_secs))
        .redirects(0)
        .build();
    let endpoint = format!("{}/v1/op", url.trim().trim_end_matches('/'));
    let sent = agent
        .post(&endpoint)
        .set("Authorization", &format!("Bearer {token}"))
        .send_json(json!({"op": "hub_status", "args": {}}));
    match sent {
        Ok(response) => {
            let status = response.status();
            match response.into_json::<Value>() {
                Ok(reply) if reply.get("exit").and_then(Value::as_i64) == Some(0) => {
                    Server::Ok(status)
                }
                Ok(_) => Server::Ok(status),
                Err(e) => Server::Unreadable(format!(
                    "HTTP {status} but the body is not a ledger reply: {e}"
                )),
            }
        }
        Err(ureq::Error::Status(status, _)) if status == 401 || status == 403 => {
            Server::Unauthorized(status)
        }
        Err(ureq::Error::Status(status, _)) => Server::Http(status),
        Err(ureq::Error::Transport(e)) => Server::Unreachable(e.kind().to_string()),
    }
}

fn line_col(text: &str, offset: usize) -> (usize, usize) {
    let before = &text[..offset.min(text.len())];
    let line = before.matches('\n').count() + 1;
    let column = before
        .rsplit_once('\n')
        .map(|(_, tail)| tail.chars().count() + 1)
        .unwrap_or_else(|| before.chars().count() + 1);
    (line, column)
}

fn fish_path(path: &Path) -> String {
    let text = path.display().to_string();
    if let Ok(home) = std::env::var("HOME")
        && let Some(rest) = text.strip_prefix(&home)
        && rest.starts_with('/')
    {
        return format!("~{rest}");
    }
    text
}

fn add_key_fix(config: &Path, key: &str) -> String {
    let line = match key {
        "url" => "url = \"https://<ledger host>:9443\"",
        "worker" => "worker = \"<worker id>\"",
        _ => "token_file = \"~/.config/stenio/hub.token\"",
    };
    format!(
        "set -l cfg {}; and printf '%s\\n' '{line}' >> $cfg",
        fish_path(config)
    )
}

fn rename_key_fix(config: &Path, found: &str, key: &str, line: usize) -> String {
    format!(
        "set -l cfg {}; and sd '^\\s*{found}\\s*=' '{key} =' $cfg  # line {line}",
        fish_path(config)
    )
}

/// Rewrites the value of a key that is already there but empty.
fn set_key_fix(config: &Path, key: &str) -> String {
    let value = placeholder(key);
    format!(
        "set -l cfg {}; and sd '^\\s*{key}\\s*=.*$' '{value}' $cfg",
        fish_path(config)
    )
}

/// Replaces a whole wrong line, for a file the parser already refused.
fn replace_line_fix(config: &Path, found: &str, key: &str, line: usize) -> String {
    let value = placeholder(key);
    format!(
        "set -l cfg {}; and sd '^\\s*{found}\\s*=.*$' '{value}' $cfg  # line {line}",
        fish_path(config)
    )
}

fn placeholder(key: &str) -> &'static str {
    match key {
        "url" => "url = \"https://<ledger host>:9443\"",
        "worker" => "worker = \"<worker id>\"",
        _ => "token_file = \"~/.config/stenio/hub.token\"",
    }
}

fn remove_key_fix(config: &Path, key: &str, line: usize) -> String {
    format!(
        "set -l cfg {}; and sd '^\\s*{key}\\s*=.*$' '' $cfg  # line {line}",
        fish_path(config)
    )
}

/// True when the effective declaration still comes from the environment, which the file cannot
/// change; reported by the CLI so a green file is not mistaken for a working client.
pub fn environment_override() -> Option<String> {
    let url = std::env::var(URL_ENV).ok().filter(|v| !v.trim().is_empty());
    let token = std::env::var(TOKEN_FILE_ENV)
        .ok()
        .filter(|v| !v.trim().is_empty());
    match (url, token) {
        (Some(url), Some(_)) => Some(format!(
            "{URL_ENV} is set ({url}); the file is ignored until it is unset"
        )),
        (Some(_), None) => Some(format!(
            "{URL_ENV} is set without {TOKEN_FILE_ENV}; every verb refuses"
        )),
        (None, Some(_)) => Some(format!("{TOKEN_FILE_ENV} is set without {URL_ENV}")),
        (None, None) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wrong_key_names_the_right_one() {
        let text = "url = \"https://h.example:9443\"\ntoken = \"x\"\n";
        let assignments = assignments(text);
        assert_eq!(
            state_of("token_file", &assignments, None),
            KeyState::Typo {
                found: "token".to_string(),
                line: 2
            }
        );
        assert_eq!(
            state_of("url", &assignments, None),
            KeyState::Present { line: 1 }
        );
        assert_eq!(state_of("worker", &assignments, None), KeyState::Absent);
    }

    #[test]
    fn a_comment_or_a_string_is_not_a_key() {
        let text = "# token_file = \"x\"\nurl = \"https://h\"\n";
        let assignments = assignments(text);
        assert_eq!(assignments, vec![("url".to_string(), 2, false)]);
    }

    #[test]
    fn line_col_counts_lines_and_columns() {
        assert_eq!(line_col("a\nbc", 2), (2, 1));
        assert_eq!(line_col("a\nbc", 3), (2, 2));
    }
}
