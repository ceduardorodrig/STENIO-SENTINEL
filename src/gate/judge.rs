//! The judgement of one command text or file action against the declared list. Pure: it reads
//! only the scripts and SQL files the command names. It never runs anything.

use regex::Regex;
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use super::parse::{self, LITERAL_DOLLAR, SUBST, Simple};
use super::paths;
use super::policy::Policy;

pub const DESTROY: &str = "GATE-DESTROY";
pub const STORAGE: &str = "GATE-STORAGE";
pub const BACKUP: &str = "GATE-BACKUP";
pub const HISTORY: &str = "GATE-HISTORY";
pub const SECRET: &str = "GATE-SECRET";
pub const POWER: &str = "GATE-POWER";
pub const DB: &str = "GATE-DB";
pub const PUBLISH: &str = "GATE-PUBLISH";
pub const TEARDOWN: &str = "GATE-TEARDOWN";
/// A command that can starve a host declared small.
pub const LOAD: &str = "GATE-LOAD";
pub const SELF: &str = "GATE-SELF";
/// The signer file, the engine binary and the gate/grant engine sources: no grant lifts these.
pub const TRUST: &str = "GATE-TRUST";
/// Something that would run, or the list that judges it, could not be read.
pub const UNREAD: &str = "GATE-UNREAD";
pub const MERGE: &str = "GATE-MERGE";
pub const QUEUE: &str = "GATE-QUEUE";
pub const EXCLUDED: &str = "GATE-EXCLUDED";

/// How deep one command may nest shells, substitutions, `eval` and scripts.
const MAX_DEPTH: u8 = 12;
const SCRIPT_LIMIT: u64 = 512 * 1024;
const SQL_LIMIT: u64 = 16 * 1024 * 1024;
/// The command text and the simple commands one judgement reads before it gives up, so that the
/// hook answers before its harness times it out.
const TEXT_BUDGET: usize = 16 * 1024 * 1024;
const STAGE_BUDGET: usize = 200_000;
const DEADLINE: Duration = Duration::from_secs(6);
/// Names under which a program reads its standard input as a file.
const STDIN_NAMES: [&str; 4] = ["-", "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"];
const SSH_VALUED: [&str; 22] = [
    "-i", "-p", "-o", "-l", "-J", "-F", "-L", "-R", "-D", "-b", "-c", "-m", "-S", "-W", "-E", "-e",
    "-Q", "-w", "-B", "-I", "-O", "-P",
];
const SHELLS: [&str; 7] = ["bash", "sh", "zsh", "dash", "ksh", "fish", "ash"];
const PRINTERS: [&str; 28] = [
    "bat", "cat", "rg", "grep", "head", "tail", "less", "more", "cut", "awk", "sed", "sd", "tee",
    "jq", "yq", "tr", "sort", "uniq", "nl", "xxd", "hexyl", "base64", "column", "fold", "strings",
    "tac", "rev", "delta",
];
const DESTRUCTIVE_EXEC: [&str; 8] = ["rm", "shred", "truncate", "mv", "cp", "dd", "sh", "bash"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// The repository a merge goes into, when the text or the clone names it.
    pub repo: Option<String>,
    pub rule: &'static str,
    pub detail: String,
    /// The denied command itself, with the host or script that runs it: what an override's
    /// `--match` is compared with.
    pub segment: String,
    /// The directory it runs in, after any `cd` before it.
    pub cwd: PathBuf,
}

/// Where the output of a command ends up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Output {
    /// The agent reads it.
    Shown,
    /// A substitution or a following program consumes it.
    Consumed,
    /// A file keeps it.
    Stored,
}

pub struct Judge<'a> {
    /// The branch a `git checkout` or `git switch` of this text moved to.
    branch: Option<String>,
    policy: &'a Policy,
    home: String,
    cwd: PathBuf,
    /// Shared with the subshells that have not written a variable, so entering one is cheap.
    vars: Rc<HashMap<String, String>>,
    depth: u8,
    in_script: bool,
    /// Where the output of the command being judged goes.
    output: Output,
    /// The last `cd` went to a directory held in an unknown variable.
    cwd_unknown: bool,
    /// The hosts, containers and scripts around the command being judged.
    context: Vec<String>,
    segment: String,
    /// The script files being judged, so that one that calls itself is read once.
    scripts: Vec<PathBuf>,
    /// The command being judged runs on another host.
    remote: bool,
    /// That host is declared small.
    small: bool,
    text_read: usize,
    stages: usize,
    started: Instant,
    pub found: Vec<Finding>,
    /// What an allowed action still wants in the record (an operational settings file edited).
    pub notes: Vec<String>,
}

/// An open parenthesis: what a subshell must not change outside itself.
struct Subshell {
    cwd: PathBuf,
    cwd_unknown: bool,
    vars: Rc<HashMap<String, String>>,
    cases: usize,
}

/// The first word that is not a reserved word leading into another command.
fn keyword(command: &Simple) -> &str {
    command
        .words
        .iter()
        .map(String::as_str)
        .find(|w| !matches!(*w, "if" | "then" | "else" | "elif" | "do" | "!" | "{" | "}"))
        .unwrap_or_default()
}

fn mentions(command: &Simple, name: &str) -> bool {
    let plain = format!("${name}");
    let braced = format!("${{{name}");
    command
        .words
        .iter()
        .chain(command.redirects.iter().map(|(_, target)| target))
        .chain(&command.substitutions)
        .chain(std::iter::once(&command.input))
        .any(|w| {
            w.contains(&braced)
                || w.match_indices(&plain).any(|(at, _)| {
                    !w[at + plain.len()..]
                        .starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
                })
        })
}

/// The next word is the value of the flag `arg`, alone or last in a cluster of short flags.
fn takes_next(arg: &str, valued: &[&str]) -> bool {
    if valued.contains(&arg) {
        return true;
    }
    if arg.starts_with("--") {
        return false;
    }
    let letters = arg.strip_prefix('-').unwrap_or_default();
    for (at, c) in letters.char_indices() {
        let short = valued
            .iter()
            .any(|v| v.strip_prefix('-').is_some_and(|f| f.chars().eq([c])));
        // The first flag that takes a value ends the cluster: what follows it is the value.
        if short {
            return at + c.len_utf8() == letters.len();
        }
    }
    false
}

macro_rules! re {
    ($pat:expr) => {{
        static RE: OnceLock<Option<Regex>> = OnceLock::new();
        RE.get_or_init(|| Regex::new($pat).ok()).as_ref()
    }};
}

fn hit(re: Option<&Regex>, text: &str) -> bool {
    re.is_some_and(|r| r.is_match(text))
}

fn base(word: &str) -> &str {
    word.rsplit('/').next().unwrap_or(word)
}

fn assignment(word: &str) -> Option<(&str, &str)> {
    let (name, value) = word.split_once('=')?;
    let name = name.strip_suffix('+').unwrap_or(name);
    let ok = !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    ok.then_some((name, value))
}

fn is_flag(word: &str) -> bool {
    word.len() > 1 && word.starts_with('-')
}

/// A flag given alone, with `=value`, or inside a cluster of short flags.
fn has_flag(args: &[String], flag: &str) -> bool {
    let short = flag
        .strip_prefix('-')
        .filter(|f| f.len() == 1)
        .and_then(|f| f.chars().next());
    args.iter().take_while(|a| *a != "--").any(|a| {
        if a == flag || a.strip_prefix(flag).is_some_and(|r| r.starts_with('=')) {
            return true;
        }
        let Some(c) = short else {
            return false;
        };
        let flags_part = a.split('=').next().unwrap_or(a);
        if !flags_part.starts_with('-') || flags_part.starts_with("--") {
            return false;
        }
        if (flags_part.starts_with("-o") && flags_part.len() > 2) || flags_part.contains(['.', '/'])
        {
            return flags_part.chars().nth(1) == Some(c);
        }
        flags_part[1..].contains(c)
    })
}

/// The inline command string passed to `-c` (including clusters like `-cx`, or `--command`)
/// before `--`, skipping an optional `--` separator before the command string.
fn inline_command_arg(args: &[String], allow_long_command: bool) -> Option<&str> {
    let at = args.iter().take_while(|a| *a != "--").position(|a| {
        (allow_long_command && a == "--command")
            || (a.starts_with('-') && !a.starts_with("--") && a[1..].contains('c'))
    })?;
    let mut next = at + 1;
    if args.get(next).is_some_and(|a| a == "--") {
        next += 1;
    }
    args.get(next).map(String::as_str)
}

/// The arguments that are not flags, skipping the value of each flag named in `valued`.
fn operands<'v>(args: &'v [String], valued: &[&str]) -> Vec<&'v String> {
    let mut out = Vec::new();
    let mut skip = 0usize;
    let mut plain = false;
    for arg in args {
        if skip > 0 {
            skip -= 1;
        } else if !plain && arg == "--" {
            plain = true;
        } else if !plain && is_flag(arg) {
            if valued.contains(&arg.as_str()) {
                skip = if matches!(arg.as_str(), "--arg" | "--argjson") {
                    2
                } else {
                    1
                };
            }
        } else {
            out.push(arg);
        }
    }
    out
}

/// `run` with a writable grant or the host network before the `--` that starts its command.
fn run_reaches_host(args: &[String]) -> bool {
    let Some(end) = args.iter().position(|w| w == "--") else {
        return false;
    };
    let options = &args[..end];
    options.first().is_some_and(|w| w == "run")
        && (options
            .iter()
            .any(|w| w == "--rw" || w.starts_with("--rw=") || w == "--net=host")
            || options
                .windows(2)
                .any(|w| w[0] == "--net" && w[1] == "host"))
}

/// What follows the wrapper options: the wrapped command.
fn after_options<'v>(args: &'v [String], valued: &[&str]) -> &'v [String] {
    let mut at = 0;
    while let Some(arg) = args.get(at) {
        if arg == "--" {
            at += 1;
            break;
        }
        if is_flag(arg) {
            at += if takes_next(arg, valued) { 2 } else { 1 };
        } else if assignment(arg).is_some() {
            at += 1;
        } else {
            break;
        }
    }
    args.get(at..).unwrap_or_default()
}

fn shell_shebang(path: &Path) -> bool {
    let mut head = Vec::new();
    let read = std::fs::File::open(path).and_then(|f| f.take(256).read_to_end(&mut head));
    let text = String::from_utf8_lossy(&head);
    let line = text.lines().next().unwrap_or_default();
    read.is_ok()
        && line.starts_with("#!")
        && ["bash", "/sh", "zsh", "env sh", "fish", "dash"]
            .iter()
            .any(|s| line.contains(s))
}

/// An HTTP method flag naming DELETE: `-X DELETE`, `-XDELETE`, `-iX=DELETE`, `--method=DELETE`.
fn deletes_by_method(args: &[String]) -> bool {
    args.iter().enumerate().any(|(at, arg)| {
        let joined = match arg.strip_prefix("--method") {
            Some(rest) => Some(rest),
            None => arg
                .strip_prefix('-')
                .and_then(|a| a.trim_start_matches('i').strip_prefix('X')),
        };
        let value = match joined {
            Some("") => args.get(at + 1).map(String::as_str),
            Some(rest) => Some(rest.trim_start_matches('=')),
            None => None,
        };
        value.is_some_and(|v| v.eq_ignore_ascii_case("delete"))
    })
}

/// A push refspec whose destination is a tag, or looks like a release tag (unless it names a
/// known local branch in `refs/heads/`).
fn names_tag(refspec: &str, cwd: &Path) -> bool {
    let refspec = refspec.trim_start_matches('+');
    let to = refspec.split_once(':').map_or(refspec, |(_, to)| to);
    if refspec == "tag" || to.starts_with("refs/tags/") || to.starts_with("tags/") {
        return true;
    }
    if outward::is_local_branch(cwd, refspec) {
        return false;
    }
    hit(re!(r"^v?\d+\.\d+(\.\d+)?([-.][\w.]+)?$"), to)
}

/// A declared pattern against a program and its arguments.
fn pattern_matches(pattern: &str, program: &str, args: &[String]) -> bool {
    let mut tokens = pattern.split_whitespace();
    let Some(head) = tokens.next() else {
        return false;
    };
    let named = match head.strip_suffix('*') {
        Some(prefix) => program.starts_with(prefix),
        None => program == head,
    };
    if !named {
        return false;
    }
    let words = operands(
        args,
        &[
            "-p", "-g", "--grep", "-o", "-m", "-A", "-B", "-C", "--site", "-r", "-c", "-f",
        ],
    );
    let mut from = 0;
    for token in tokens {
        if let Some(flags) = token.strip_prefix('!') {
            if flags.split('|').any(|f| has_flag(args, f)) {
                return false;
            }
        } else if token.starts_with('-') {
            if !token.split('|').any(|f| has_flag(args, f)) {
                return false;
            }
        } else {
            let found = words
                .iter()
                .enumerate()
                .skip(from)
                .take(5)
                .find(|(_, w)| token.split('|').any(|t| t == w.as_str()));
            match found {
                Some((index, _)) => from = index + 1,
                None => return false,
            }
        }
    }
    true
}

/// `jq keys <file>`: the key names of a document, never a value. Only this exact program, with
/// output flags only, so that nothing can load a second file or print one.
fn names_only(args: &[String]) -> bool {
    let (flags, rest): (Vec<&String>, Vec<&String>) = args.iter().partition(|a| a.starts_with('-'));
    let allowed_flag = |f: &str| {
        matches!(
            f,
            "--raw-output" | "--compact-output" | "--monochrome-output" | "--sort-keys"
        ) || (f.starts_with('-')
            && !f.starts_with("--")
            && f.len() > 1
            && f[1..].chars().all(|c| matches!(c, 'r' | 'c' | 'M' | 'S')))
    };
    flags.iter().all(|f| allowed_flag(f))
        && rest.len() > 1
        && ["keys", "keys[]", "keys_unsorted", "keys_unsorted[]"].contains(&rest[0].as_str())
}

fn secret_name(name: &str) -> bool {
    hit(
        re!(
            r"(?i)(TOKEN|SECRET|PASSWORD|PASSWD|PRIVATE_KEY|API_?KEY|SECRET_KEY|ACCESS_KEY|SIGNING_KEY|SSH_KEY|GPG_KEY|AUTH_KEY|MASTER_KEY|ENCRYPTION_KEY|CREDENTIALS?)(_B64)?$"
        ),
        name,
    )
}

/// A word that expands to the value of a secret-named variable.
fn expands_secret(word: &str) -> bool {
    let Some(re) = re!(r"\$(\{[!]?)?([A-Za-z_]\w*)(:?\+)?") else {
        return false;
    };
    re.captures_iter(word)
        .any(|c| c.get(3).is_none() && c.get(2).is_some_and(|n| secret_name(n.as_str())))
}

fn destructive_sql(text: &str) -> bool {
    hit(
        re!(
            r"(?i)\bdrop\s+(database|schema|table)\b|\btruncate\s+(table\s+)?[`\x22]?\w+|\bdropDatabase\s*\(|\.drop\s*\(\s*\)|\bflush(all|db)\b"
        ),
        text,
    ) || re!(r"(?i)\bdelete\s+from\s+[\w.`\x22]+\s*([;\x22']|$)").is_some_and(|r| r.is_match(text))
}

mod outward;

impl<'a> Judge<'a> {
    pub fn new(policy: &'a Policy, home: &str, cwd: &Path) -> Self {
        Judge {
            policy,
            branch: None,
            home: home.to_string(),
            cwd: cwd.to_path_buf(),
            vars: Rc::default(),
            depth: 0,
            in_script: false,
            output: Output::Shown,
            cwd_unknown: false,
            context: Vec::new(),
            segment: String::new(),
            scripts: Vec::new(),
            remote: false,
            small: false,
            text_read: 0,
            stages: 0,
            started: Instant::now(),
            found: Vec::new(),
            notes: Vec::new(),
        }
    }

    fn deny(&mut self, rule: &'static str, detail: impl Into<String>) {
        let finding = Finding {
            repo: None,
            rule,
            detail: detail.into(),
            segment: self.segment.clone(),
            cwd: self.cwd.clone(),
        };
        if !self.found.contains(&finding) {
            self.found.push(finding);
        }
    }

    /// Records what the record should say about an action that proceeds.
    fn note(&mut self, text: impl Into<String>) {
        let said = text.into();
        if !self.notes.contains(&said) {
            self.notes.push(said);
        }
    }

    fn unread(&mut self, why: impl Into<String>) {
        self.deny(UNREAD, why);
    }

    /// The words of a command as an override matches them: the context first, known variables
    /// replaced, leading assignments dropped.
    fn say(&self, words: &[String]) -> String {
        let mut env = false;
        let said = words
            .iter()
            .skip_while(|w| assignment(w).is_some())
            .filter(|w| {
                let dropped = env && assignment(w).is_some();
                env |= base(w) == "env";
                !dropped
            })
            .map(|w| self.expand(w).replace(LITERAL_DOLLAR, "$"));
        self.context
            .iter()
            .cloned()
            .chain(said)
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Runs `judge` as a subshell: its directory and variables end with it.
    fn isolated(&mut self, judge: impl FnOnce(&mut Self)) {
        let (cwd, unknown, vars) = (self.cwd.clone(), self.cwd_unknown, self.vars.clone());
        judge(self);
        (self.cwd, self.cwd_unknown, self.vars) = (cwd, unknown, vars);
    }

    /// What exists but may not be looked at is not judged either; what does not exist is not.
    fn metadata(&mut self, path: &Path, local: bool) -> Option<std::fs::Metadata> {
        match path.metadata() {
            Ok(meta) => Some(meta),
            Err(e) => {
                if local && e.kind() == std::io::ErrorKind::PermissionDenied {
                    self.unread(format!("{} cannot be read: {e}", path.display()));
                }
                None
            }
        }
    }

    /// The text of a file that will run, or be sent to a database. What cannot be read whole is
    /// not judged, and says so.
    fn read(&mut self, path: &Path, limit: u64) -> Option<String> {
        let mut bytes = Vec::new();
        let read =
            std::fs::File::open(path).and_then(|file| file.take(limit + 1).read_to_end(&mut bytes));
        match read {
            Ok(n) if n as u64 <= limit => Some(String::from_utf8_lossy(&bytes).into_owned()),
            Ok(_) => {
                self.unread(format!(
                    "{} is larger than {} KiB and was not judged",
                    path.display(),
                    limit / 1024
                ));
                None
            }
            Err(e) => {
                self.unread(format!("{} cannot be read: {e}", path.display()));
                None
            }
        }
    }

    /// A local file fed to a shell on its standard input.
    fn fed_file(&mut self, word: &str, output: Output) {
        if word.contains(SUBST) {
            return;
        }
        for path in self.resolve(word) {
            let text = path.display().to_string();
            if STDIN_NAMES.contains(&text.as_str()) || text == "/dev/null" || text == "/dev/tty" {
                return;
            }
            let Some(meta) = self.metadata(&path, true) else {
                continue;
            };
            if meta.is_dir() {
                return;
            }
            if !meta.is_file() {
                self.unread(format!("a shell reads {text}, which is not a regular file"));
                return;
            }
            if let Some(script) = self.read(&path, SCRIPT_LIMIT) {
                self.context.push(text);
                self.isolated(|judge| judge.text(&script, output));
                self.context.pop();
            }
            return;
        }
    }

    /// A shell that reads its program from standard input: a here-document, a redirected file or
    /// what the commands before it print.
    fn stdin_script(&mut self, command: &Simple, upstream: &[Simple], output: Output) {
        self.isolated(|judge| judge.text(&command.input, output));
        let redirected: Vec<&String> = command
            .redirects
            .iter()
            .filter(|(op, _)| op == "<")
            .map(|(_, file)| file)
            .chain(&command.stdin)
            .collect();
        for file in redirected {
            self.fed_file(file, output);
        }
        for stage in upstream {
            let prog = stage.words.first().map(|w| base(w)).unwrap_or_default();
            let mut rest = stage.words.get(1..).unwrap_or_default();
            if prog == "echo" {
                while let Some(first) = rest.first() {
                    if first.starts_with('-')
                        && first.len() > 1
                        && first[1..].chars().all(|c| matches!(c, 'e' | 'n' | 'E'))
                    {
                        rest = &rest[1..];
                    } else {
                        break;
                    }
                }
            } else if prog == "printf" && rest.len() > 1 {
                rest = &rest[1..];
            }
            let said = rest.join(" ");
            self.isolated(|judge| judge.text(&said, output));
            self.isolated(|judge| judge.text(&stage.input, output));
            if matches!(prog, "cat" | "bat") {
                for file in operands(&stage.words[1..], &[]) {
                    self.fed_file(file, output);
                }
            }
        }
    }

    /// A recursive delete while the host file is not fully read: a protected place may be
    /// missing from the list, so only scratch areas are judged.
    fn unlisted(&mut self, word: &str) {
        if !self.policy.incomplete || word.contains(SUBST) {
            return;
        }
        let scratch = self
            .resolve(word)
            .iter()
            .all(|p| paths::any(&self.policy.paths.scratch, p, &self.home));
        if !scratch {
            self.unread(format!(
                "recursive delete of {word} while gate.toml is not fully read"
            ));
        }
    }

    /// Replaces the variables whose value is known; the others stay as written.
    fn expand(&self, word: &str) -> String {
        let Some(re) = re!(r"\$(?:\{([A-Za-z_]\w*)(?::?[-?=][^}]*)?\}|([A-Za-z_]\w*))") else {
            return word.to_string();
        };
        let expanded = re.replace_all(word, |c: &regex::Captures<'_>| {
            let name = c.get(1).or_else(|| c.get(2)).map_or("", |m| m.as_str());
            match name {
                "HOME" => self.home.clone(),
                "PWD" => self.cwd.display().to_string(),
                _ => self
                    .vars
                    .get(name)
                    .cloned()
                    .unwrap_or_else(|| c[0].to_string()),
            }
        });
        paths::tilde(&expanded, &self.home)
    }

    fn resolve(&self, word: &str) -> Vec<PathBuf> {
        paths::spellings(paths::absolute(&self.expand(word), &self.cwd))
    }

    fn guard_file(&self, path: &Path) -> bool {
        let p = &self.policy.paths;
        paths::any(&p.guard_files, path, &self.home) && !paths::any(&p.scratch, path, &self.home)
    }

    /// A Stenio operational settings file (owner decision, 2026-11-29): editing it proceeds and
    /// is recorded; removal, permission changes and every other guard file stay denied.
    fn settings_file(&self, path: &Path) -> bool {
        paths::any(&self.policy.paths.settings_files, path, &self.home)
    }

    fn backed_up(&self, path: &Path) -> bool {
        paths::within(&self.policy.paths.protected_trees, path, &self.home)
    }

    fn root_dir(&self, path: &Path) -> bool {
        paths::any(&self.policy.paths.protected_roots, path, &self.home)
    }

    /// A file that is written, appended to or created.
    fn write_to(&mut self, word: &str, overwrite: bool) {
        if word.contains(SUBST) {
            return;
        }
        for path in self.resolve(word) {
            let text = path.display().to_string();
            if super::grant::is_trust_anchor(&path) {
                self.deny(TRUST, format!("write to trust anchor {text}"));
            } else if self.guard_file(&path) {
                if self.settings_file(&path) {
                    self.note(format!(
                        "edit of the operational settings file {text} (recorded; removal stays denied)"
                    ));
                } else {
                    self.deny(SELF, format!("write to {text}"));
                }
            }
            self.kept(&path);
            if overwrite && self.backed_up(&path) && path.is_file() {
                self.deny(DESTROY, format!("overwrite of {text}"));
            }
            let device = ["sd", "nvme", "vd", "mmcblk", "md", "dm-", "mapper/"];
            if text
                .strip_prefix("/dev/")
                .is_some_and(|name| device.iter().any(|d| name.starts_with(d)))
            {
                self.deny(STORAGE, format!("write to the device {text}"));
            }
        }
    }

    /// A file or directory that disappears, or loses its place.
    fn remove(&mut self, word: &str, recursive: bool) {
        if word.contains(SUBST) {
            return;
        }
        let expanded = self.expand(word);
        if expanded.starts_with('$') {
            let rest = expanded.trim_start_matches(|c: char| c != '/');
            let guarded = word.contains(":?");
            if recursive && !self.in_script && !guarded && matches!(rest, "/" | "/*" | "/.*") {
                self.deny(
                    DESTROY,
                    format!("recursive delete of {word}: an empty variable names the root"),
                );
            }
            return;
        }
        for path in paths::spellings(paths::absolute(&expanded, &self.cwd)) {
            let text = path.display().to_string();
            if super::grant::is_trust_anchor(&path) {
                self.deny(TRUST, format!("removal of trust anchor {text}"));
            } else if self.guard_file(&path) {
                self.deny(SELF, format!("removal of {text}"));
            }
            self.kept(&path);
            if self.backed_up(&path) {
                self.deny(
                    DESTROY,
                    format!("removal of {text} (backup or version tree)"),
                );
            }
            if !recursive {
                continue;
            }
            let glob = path
                .file_name()
                .is_some_and(|n| n.to_string_lossy().contains(['*', '?', '[']));
            let dir = match path.parent() {
                Some(parent) if glob => parent,
                _ => path.as_path(),
            };
            if self.root_dir(dir) {
                self.deny(DESTROY, format!("recursive delete or move of {text}"));
            }
            let git = format!("{text}/");
            if git.ends_with("/.git/")
                || git.contains("/.git/objects")
                || git.contains("/.git/refs")
            {
                self.deny(DESTROY, format!("removal of git history at {text}"));
            }
        }
    }

    pub fn file_write(&mut self, path: &str) {
        self.segment = path.to_string();
        self.write_to(path, true);
    }

    pub fn file_delete(&mut self, path: &str) {
        self.segment = path.to_string();
        let recursive = self.resolve(path).iter().any(|p| p.is_dir());
        self.remove(path, recursive);
    }

    /// A file a read tool opens.
    pub fn tool_read(&mut self, path: &str) {
        self.segment = path.to_string();
        self.file_read(path);
    }

    fn file_read(&mut self, path: &str) {
        if self.secret_file(path) {
            self.deny(SECRET, format!("read of the secret file {path}"));
        }
    }

    fn secret_file(&self, word: &str) -> bool {
        let p = &self.policy.paths;
        self.resolve(word).iter().any(|path| {
            paths::any(&p.secret_files, path, &self.home)
                && !paths::any(&p.secret_exempt, path, &self.home)
        })
    }

    /// A command line as a shell would receive it.
    pub fn command(&mut self, text: &str) {
        self.text(text, Output::Shown);
    }

    fn text(&mut self, text: &str, out: Output) {
        self.fed(text, out, None);
    }

    /// A command text. `feed` is the standard input it inherits, as the text sent to `ssh` does:
    /// a here-document, local files and the commands that print into it.
    fn fed(&mut self, text: &str, out: Output, feed: Option<(&Simple, &[Simple])>) {
        if text.trim().is_empty() {
            return;
        }
        self.text_read = self.text_read.saturating_add(text.len());
        if self.depth >= MAX_DEPTH {
            return self.unread("commands nested too deeply to judge");
        }
        if self.text_read > TEXT_BUDGET {
            return self.unread("too much command text to judge");
        }
        self.depth += 1;
        let held = self.segment.clone();
        let mut commands = parse::parse(text);
        let upstream = feed.map_or(&[][..], |(_, upstream)| upstream);
        if let Some((source, _)) = feed {
            for command in &mut commands {
                if command.input.is_empty() {
                    command.input.clone_from(&source.input);
                }
                command.stdin.extend(source.stdin.iter().cloned());
            }
        }
        let mut subshells: Vec<Subshell> = Vec::new();
        let mut cases = 0usize;
        // One entry per open loop: the variable and values of a `for` over known words.
        let mut loops: Vec<Option<(String, Vec<String>)>> = Vec::new();
        let mut first = 0;
        for at in 0..commands.len() {
            if commands[at].piped && at + 1 < commands.len() {
                continue;
            }
            let mut pipeline = upstream.to_vec();
            pipeline.extend_from_slice(&commands[first..=at]);
            for index in upstream.len()..pipeline.len() {
                let command = &pipeline[index];
                for open in &command.parens {
                    if *open {
                        subshells.push(Subshell {
                            cwd: self.cwd.clone(),
                            cwd_unknown: self.cwd_unknown,
                            vars: self.vars.clone(),
                            cases,
                        });
                    // The `)` of a `case` pattern closes nothing.
                    } else if subshells.last().is_some_and(|s| s.cases >= cases)
                        && let Some(was) = subshells.pop()
                    {
                        (self.cwd, self.cwd_unknown, self.vars) =
                            (was.cwd, was.cwd_unknown, was.vars);
                    }
                }
                match keyword(command) {
                    "case" => cases += 1,
                    "esac" => cases = cases.saturating_sub(1),
                    "for" => loops.push(self.open_loop(command)),
                    "while" | "until" | "select" => loops.push(None),
                    "done" => {
                        loops.pop();
                    }
                    _ => {}
                }
                let bound: Vec<(String, Vec<String>)> = loops
                    .iter()
                    .flatten()
                    .filter(|(name, _)| mentions(command, name))
                    .cloned()
                    .collect();
                self.each_value(&bound, &pipeline, index, out);
            }
            first = at + 1;
        }
        self.segment = held;
        self.depth -= 1;
    }

    /// `for name in words`: the values, when every one is known. An unknown list unbinds the
    /// name, so that an earlier value is not taken for it.
    fn open_loop(&mut self, command: &Simple) -> Option<(String, Vec<String>)> {
        let at = command.words.iter().position(|w| w == "for")?;
        let name = command.words.get(at + 1)?.clone();
        if command.words.get(at + 2).is_none_or(|w| w != "in") {
            Rc::make_mut(&mut self.vars).remove(&name);
            return None;
        }
        let values: Vec<String> = command
            .words
            .get(at + 3..)
            .unwrap_or_default()
            .iter()
            .map(|w| self.expand(w))
            .collect();
        let known = !values.is_empty()
            && values
                .iter()
                .all(|v| !v.contains('$') && !v.contains(SUBST));
        let Some(last) = values.last().filter(|_| known) else {
            Rc::make_mut(&mut self.vars).remove(&name);
            return None;
        };
        Rc::make_mut(&mut self.vars).insert(name.clone(), last.clone());
        Some((name, values))
    }

    fn spent(&self) -> bool {
        self.stages > STAGE_BUDGET || self.started.elapsed() > DEADLINE
    }

    /// Judges one stage once per combination of the loop values it mentions.
    fn each_value(
        &mut self,
        bound: &[(String, Vec<String>)],
        pipeline: &[Simple],
        index: usize,
        out: Output,
    ) {
        let Some(((name, values), rest)) = bound.split_first() else {
            self.stages += 1;
            if !self.spent() {
                self.stage(pipeline, index, out);
            } else {
                self.unread("too many commands to judge in time");
            }
            return;
        };
        for value in values {
            if self.spent() {
                return self.unread("too many commands to judge in time");
            }
            Rc::make_mut(&mut self.vars).insert(name.clone(), value.clone());
            self.each_value(rest, pipeline, index, out);
        }
    }

    fn stage(&mut self, pipeline: &[Simple], index: usize, out: Output) {
        let command = &pipeline[index];
        let stored = command.redirects.iter().any(|(op, target)| {
            op.starts_with('>')
                && !target.chars().all(|c| c.is_ascii_digit() || c == '-')
                && target != "/dev/null"
                && !target.starts_with("/dev/std")
                && !op.ends_with('&')
        });
        let output = match pipeline.last() {
            _ if stored => Output::Stored,
            Some(sink) if index + 1 < pipeline.len() => {
                let (argv, _) = self.unwrapped(&sink.words);
                let program = argv.first().map(|w| base(w)).unwrap_or_default();
                let quiet = ["-q", "-c", "-l", "--quiet", "--count"]
                    .iter()
                    .any(|f| has_flag(&argv, f));
                let kept = sink.redirects.iter().any(|(op, _)| op.starts_with('>'));
                if kept {
                    Output::Stored
                } else if PRINTERS.contains(&program) && !quiet {
                    out
                } else {
                    Output::Consumed
                }
            }
            _ => out,
        };
        let shows = command
            .words
            .first()
            .is_some_and(|w| matches!(base(w), "echo" | "printf"));
        for inner in &command.substitutions {
            let kind = if shows { output } else { Output::Consumed };
            self.isolated(|judge| judge.text(inner, kind));
        }
        for (op, target) in &command.redirects {
            if op.starts_with('>') && !target.chars().all(|c| c.is_ascii_digit() || c == '-') {
                self.segment = self.say(std::slice::from_ref(target));
                self.write_to(target, !op.starts_with(">>"));
            }
            self.segment = self.say(&command.words);
            if op == "<" && output != Output::Consumed && self.secret_file(target) {
                let reader = command.words.first().map(|w| base(w)).unwrap_or_default();
                if PRINTERS.contains(&reader) {
                    self.deny(SECRET, format!("print of the secret file {target}"));
                }
            }
        }
        self.segment = self.say(&command.words);
        let (argv, env_dump) = self.unwrapped(&command.words);
        if env_dump && output != Output::Consumed {
            self.deny(SECRET, "dump of the environment");
        }
        if !argv.is_empty() {
            self.output = output;
            self.program(&argv, command, &pipeline[..index], output);
        }
    }

    /// Drops reserved words, assignments and wrappers. The flag says that nothing was left
    /// after `env`, which then prints every variable.
    fn unwrapped(&mut self, words: &[String]) -> (Vec<String>, bool) {
        let mut argv: &[String] = words;
        loop {
            let Some(first) = argv.first() else {
                return (Vec::new(), false);
            };
            if let Some((name, value)) = assignment(first) {
                if argv.len() == 1 || argv[1..].iter().all(|w| assignment(w).is_some()) {
                    let value = self.expand(value);
                    if !value.contains(SUBST) {
                        Rc::make_mut(&mut self.vars).insert(name.to_string(), value);
                    }
                }
                argv = &argv[1..];
                continue;
            }
            let rest = &argv[1..];
            argv = match base(first) {
                "if" | "then" | "else" | "elif" | "fi" | "do" | "done" | "while" | "until"
                | "!" | "{" | "}" | "builtin" | "nohup" | "chronic" | "coproc" => rest,
                "export" | "local" | "declare" | "readonly" | "typeset"
                    if rest.iter().any(|w| assignment(w).is_some()) =>
                {
                    rest
                }
                "command" if !has_flag(rest, "-v") && !has_flag(rest, "-V") => {
                    after_options(rest, &[])
                }
                "exec" => after_options(rest, &["-a"]),
                "time" => after_options(rest, &["-o", "-f"]),
                "setsid" => after_options(rest, &[]),
                "sudo" | "doas" | "run0" => after_options(
                    rest,
                    &[
                        "-u",
                        "-g",
                        "-C",
                        "-D",
                        "-h",
                        "-p",
                        "-r",
                        "-t",
                        "-T",
                        "-R",
                        "-U",
                        "--user",
                        "--group",
                        "--host",
                        "--chdir",
                        "--chroot",
                        "--prompt",
                        "--role",
                        "--type",
                        "--other-user",
                        "--close-from",
                        "--command-timeout",
                    ],
                ),
                // Without `-u` it takes a command text, like `su`.
                "runuser" if has_flag(rest, "-u") || has_flag(rest, "--user") => after_options(
                    rest,
                    &[
                        "-u",
                        "--user",
                        "-g",
                        "--group",
                        "-G",
                        "--supp-group",
                        "-s",
                        "--shell",
                        "-w",
                        "--whitelist-environment",
                    ],
                ),
                // With `-p` these act on a running process and start nothing.
                "taskset" if !has_flag(rest, "-p") && !has_flag(rest, "--pid") => {
                    after_options(rest, &[]).get(1..).unwrap_or_default()
                }
                "chrt" if !has_flag(rest, "-p") && !has_flag(rest, "--pid") => {
                    let inner = after_options(
                        rest,
                        &[
                            "-T",
                            "-P",
                            "-D",
                            "--sched-runtime",
                            "--sched-period",
                            "--sched-deadline",
                        ],
                    );
                    match inner.first() {
                        Some(priority) if priority.parse::<u32>().is_ok() => {
                            inner.get(1..).unwrap_or_default()
                        }
                        _ => inner,
                    }
                }
                "unshare" => after_options(
                    rest,
                    &[
                        "-S",
                        "--setuid",
                        "-G",
                        "--setgid",
                        "-R",
                        "--root",
                        "-w",
                        "--wd",
                        "--propagation",
                        "--setgroups",
                        "--map-user",
                        "--map-group",
                    ],
                ),
                "nsenter" => after_options(
                    rest,
                    &["-t", "--target", "-S", "--setuid", "-G", "--setgid"],
                ),
                "strace" | "ltrace" => after_options(
                    rest,
                    &[
                        "-o", "-e", "-p", "-s", "-u", "-P", "-a", "-b", "-I", "-S", "-X", "-E",
                        "-O", "--output", "--trace", "--attach", "--user",
                    ],
                ),
                "chroot" => after_options(rest, &["--userspec", "--groups"])
                    .get(1..)
                    .unwrap_or_default(),
                "pkexec" => after_options(rest, &["--user"]),
                "env" => {
                    let split = rest.iter().enumerate().find_map(|(i, a)| {
                        if a == "-S" || a == "--split-string" {
                            rest.get(i + 1).map(String::as_str)
                        } else {
                            a.strip_prefix("--split-string=")
                                .or_else(|| a.strip_prefix("-S").filter(|r| !r.is_empty()))
                        }
                    });
                    if let Some(text) = split {
                        let mut words: Vec<String> = parse::parse(text)
                            .into_iter()
                            .flat_map(|s| s.words)
                            .collect();
                        let inner = after_options(
                            rest,
                            &["-u", "--unset", "-C", "--chdir", "-S", "--split-string"],
                        );
                        words.extend(inner.iter().cloned());
                        if words.is_empty() {
                            return (Vec::new(), true);
                        }
                        return self.unwrapped(&words);
                    }
                    let inner = after_options(rest, &["-u", "--unset", "-C", "--chdir"]);
                    if inner.is_empty() {
                        return (Vec::new(), true);
                    }
                    inner
                }
                "nice" => after_options(rest, &["-n", "--adjustment"]),
                // A sandboxed run that can change the host is only a wrapper of its command.
                "stenio" if run_reaches_host(rest) => rest
                    .iter()
                    .position(|w| w == "--")
                    .and_then(|i| rest.get(i + 1..))
                    .unwrap_or_default(),
                "ionice" => after_options(rest, &["-c", "-n", "-p"]),
                "stdbuf" => after_options(rest, &["-i", "-o", "-e"]),
                "timeout" => {
                    let inner = after_options(rest, &["-s", "--signal", "-k", "--kill-after"]);
                    inner.get(1..).unwrap_or_default()
                }
                "systemd-run" => after_options(
                    rest,
                    &[
                        "-u",
                        "--unit",
                        "-p",
                        "--property",
                        "-E",
                        "--setenv",
                        "--on-active",
                    ],
                ),
                "flock" if !has_flag(rest, "-c") => {
                    let inner = after_options(rest, &["-w", "--timeout", "-E"]);
                    inner.get(1..).unwrap_or_default()
                }
                "watchexec" => after_options(rest, &["-w", "--watch", "-e", "--exts", "-f"]),
                // A program held in a variable of known value, as in `R=rm; $R x`.
                _ if first.contains('$') => {
                    let value = self.expand(first);
                    if value == *first || value.contains('$') || value.contains(SUBST) {
                        return (argv.to_vec(), false);
                    }
                    // A variable alone is split into words, as an unquoted one would be.
                    let bare = first.starts_with('$') && !first.contains('/');
                    let mut words: Vec<String> = if bare {
                        value.split_whitespace().map(str::to_string).collect()
                    } else {
                        vec![value]
                    };
                    words.extend_from_slice(rest);
                    return self.unwrapped(&words);
                }
                _ => return (argv.to_vec(), false),
            };
        }
    }

    /// A journal read on a small host needs a start and a line limit.
    fn unbounded(&mut self, program: &str, args: &[String]) {
        if !self.small || program != "journalctl" {
            return;
        }
        let flag = |short: &str, long: &str| {
            args.iter().any(|a| {
                a.strip_prefix(long)
                    .is_some_and(|r| r.is_empty() || r.starts_with('='))
                    || (!a.starts_with("--") && a.starts_with(short))
            })
        };
        let reads = !["--disk-usage", "--list-boots", "--version", "--help"]
            .iter()
            .any(|f| has_flag(args, f));
        if reads && !(flag("-S", "--since") && flag("-n", "--lines")) {
            self.deny(
                LOAD,
                "`journalctl` on a small host without --since and --lines",
            );
        }
    }

    fn declared(&mut self, program: &str, args: &[String]) {
        self.unbounded(program, args);
        let policy = self.policy;
        if let Some(e) = policy
            .exclusions
            .iter()
            .find(|e| e.commands.iter().any(|p| pattern_matches(p, program, args)))
        {
            self.deny(EXCLUDED, format!("exclusion `{}`: {}", e.id, e.text));
        }
        for rule in &policy.rules {
            if let Some(pattern) = rule
                .commands
                .iter()
                .find(|p| pattern_matches(p, program, args))
            {
                // The identifiers of the embedded list are the constants above.
                let id = [
                    DESTROY, STORAGE, BACKUP, HISTORY, SECRET, POWER, DB, PUBLISH, SELF, TEARDOWN,
                    LOAD, MERGE, QUEUE,
                ]
                .into_iter()
                .find(|id| *id == rule.id);
                if let Some(id) = id.filter(|id| !self.excused(id, pattern, args)) {
                    self.deny(id, format!("`{pattern}`"));
                }
            }
        }
    }

    /// The two cases where a listed command is ordinary work.
    fn excused(&self, id: &str, pattern: &str, args: &[String]) -> bool {
        let kept =
            self.output == Output::Consumed || (self.in_script && self.output == Output::Stored);
        // A stack whose compose file lies in a temporary directory is a test stack.
        let temporary = pattern.contains(" compose down ")
            && ![
                "-f",
                "--file",
                "-p",
                "--project-name",
                "--project-directory",
            ]
            .iter()
            .any(|f| has_flag(args, f))
            && ((self.in_script && self.cwd_unknown)
                || paths::any(&self.policy.paths.scratch, &self.cwd, &self.home));
        (id == SECRET && kept) || temporary
    }

    fn inner(&mut self, argv: &[String], command: &Simple, output: Output) {
        if self.depth >= MAX_DEPTH {
            return self.unread("commands nested too deeply to judge");
        }
        self.depth += 1;
        let (argv, env_dump) = self.unwrapped(argv);
        if env_dump && output != Output::Consumed {
            self.deny(SECRET, "dump of the environment");
        }
        if !argv.is_empty() {
            self.program(&argv, command, &[], output);
        }
        self.depth -= 1;
    }

    fn script(&mut self, word: &str, args: &[String], must_be_shell: bool) {
        // The script's own name is also judged, as in `release.sh`.
        self.declared(base(word), args);
        for path in self.resolve(word) {
            // A path that only exists on another host is not read here.
            let named = !must_be_shell && !self.remote;
            let Some(meta) = self.metadata(&path, named) else {
                continue;
            };
            if !meta.is_file() {
                if named && !meta.is_dir() && path != Path::new("/dev/null") {
                    self.unread(format!(
                        "a shell reads {}, which is not a regular file",
                        path.display()
                    ));
                }
                continue;
            }
            // A program run by its path is a script only when its first line says so.
            if must_be_shell && !shell_shebang(&path) {
                continue;
            }
            if self.remote && meta.len() > SCRIPT_LIMIT {
                continue;
            }
            if self.scripts.contains(&path) {
                return;
            }
            let Some(text) = self.read(&path, SCRIPT_LIMIT) else {
                return;
            };
            let was = self.in_script;
            self.in_script = true;
            self.scripts.push(path);
            self.context.push(self.expand(word));
            self.isolated(|judge| judge.text(&text, Output::Shown));
            self.context.pop();
            self.scripts.pop();
            self.in_script = was;
            return;
        }
    }

    /// Code given to another interpreter: only the shell commands and deletions it spells out.
    fn foreign_code(&mut self, code: &str) {
        self.code_writes_queue(code);
        let call = re!(
            r"(?:\bsystem|\bpopen|\brun|\bcall|\bcheck_call|\bcheck_output|\bPopen|\bterminal|\bexecSync|\bspawnSync)\s*\(\s*(?:command\s*=\s*)?\[?((?:\s*[rfb]?(?:\x22(?:[^\x22\\]|\\.)*\x22|'(?:[^'\\]|\\.)*')\s*,?)+)"
        );
        let literal = re!(r"\x22((?:[^\x22\\]|\\.)*)\x22|'((?:[^'\\]|\\.)*)'");
        if let (Some(call), Some(literal)) = (call, literal) {
            for found in call.captures_iter(code) {
                let words: Vec<&str> = literal
                    .captures_iter(&found[1])
                    .filter_map(|c| c.get(1).or_else(|| c.get(2)).map(|m| m.as_str()))
                    .collect();
                self.text(&words.join(" "), Output::Shown);
            }
        }
        if let Some(tree) = re!(r"\brmtree\s*\(\s*[rfb]?[\x22']([^\x22']+)") {
            for found in tree.captures_iter(code) {
                self.remove(&found[1], true);
            }
        }
    }

    fn program(&mut self, argv: &[String], command: &Simple, upstream: &[Simple], output: Output) {
        let word = argv[0].clone();
        let program = base(&word).to_string();
        let args: Vec<String> = argv[1..].to_vec();
        if program == "git" {
            return self.git(&args);
        }
        self.declared(&program, &args);
        match program.as_str() {
            "cd" | "pushd" => {
                if let Some(dir) = operands(&args, &[]).first() {
                    let dir = self.expand(dir);
                    self.cwd_unknown = dir.contains('$');
                    if !self.cwd_unknown {
                        self.cwd = paths::absolute(&dir, &self.cwd);
                    }
                }
            }
            "rm" | "rip" | "rmdir" | "unlink" => {
                let recursive = ["-r", "-R", "--recursive"]
                    .iter()
                    .any(|f| has_flag(&args, f));
                for target in operands(&args, &[]) {
                    if recursive {
                        self.unlisted(target);
                    }
                    self.remove(target, recursive);
                }
            }
            "mv" => {
                let target_dir = args.iter().enumerate().find_map(|(i, a)| {
                    if a == "-t" || a == "--target-directory" {
                        args.get(i + 1).map(String::as_str)
                    } else {
                        a.strip_prefix("--target-directory=")
                            .or_else(|| a.strip_prefix("-t").filter(|r| !r.is_empty()))
                    }
                });
                let files = operands(&args, &["-t", "--target-directory", "-S", "--suffix"]);
                if let Some(dest) = target_dir {
                    for source in files {
                        self.remove(source, true);
                    }
                    self.write_to(dest, true);
                } else if let Some((destination, sources)) = files.split_last() {
                    for source in sources {
                        self.remove(source, true);
                    }
                    self.write_to(destination, true);
                }
            }
            // A dry run of rsync writes and deletes nothing.
            "rsync" if has_flag(&args, "-n") || has_flag(&args, "--dry-run") => {}
            "cp" | "install" | "ln" | "rsync" => {
                let files = operands(
                    &args,
                    &[
                        "-t",
                        "--target-directory",
                        "-m",
                        "-o",
                        "-g",
                        "-e",
                        "--exclude",
                    ],
                );
                if let Some(destination) = files.last().filter(|_| files.len() > 1) {
                    self.write_to(destination, true);
                    if program == "rsync" && args.iter().any(|a| a.starts_with("--delete")) {
                        self.unlisted(destination);
                        self.remove(destination, true);
                    }
                }
            }
            "tee" => {
                let append = has_flag(&args, "-a");
                for file in operands(&args, &[]) {
                    self.write_to(file, !append);
                }
            }
            "shred" => {
                for file in operands(&args, &["-n", "-s", "--iterations", "--size"]) {
                    let target = self.expand(file);
                    // A script's own temporary file is not known here.
                    if target.starts_with('$') && self.in_script {
                        continue;
                    }
                    let scratch = !target.starts_with('$')
                        && self
                            .resolve(file)
                            .iter()
                            .all(|p| paths::any(&self.policy.paths.scratch, p, &self.home));
                    if !scratch {
                        self.deny(STORAGE, format!("shred of {file}"));
                    }
                }
            }
            "truncate" => {
                for file in operands(&args, &["-s", "--size", "-r", "--reference"]) {
                    self.remove(file, false);
                }
            }
            "dd" => {
                if let Some(of) = args.iter().find_map(|a| a.strip_prefix("of=")) {
                    self.write_to(of, true);
                }
            }
            "sd" => {
                if !has_flag(&args, "-p") && !has_flag(&args, "--preview") {
                    for file in operands(&args, &["-n", "-f", "--flags", "--max-replacements"])
                        .into_iter()
                        .skip(2)
                    {
                        self.write_to(file, true);
                    }
                }
            }
            "sed" | "perl" | "yq"
                if args
                    .iter()
                    .any(|a| a.starts_with("-i") || a == "--in-place" || a == "-pi") =>
            {
                for file in operands(&args, &["-e", "-f"]) {
                    self.write_to(file, true);
                }
            }
            "chmod" | "chown" | "chgrp" | "chattr" => {
                let recursive = has_flag(&args, "-R") || has_flag(&args, "--recursive");
                // A symbolic mode such as `-x` looks like a flag, so it is not an operand.
                let dash_mode = args.iter().any(|a| {
                    program == "chmod"
                        && a.len() > 1
                        && a.starts_with('-')
                        && a.chars().skip(1).all(|c| "rwxXst,+=".contains(c))
                });
                let skip = usize::from(!dash_mode);
                for file in operands(&args, &["--reference"]).into_iter().skip(skip) {
                    for path in self.resolve(file) {
                        if super::grant::is_trust_anchor(&path) {
                            self.deny(
                                TRUST,
                                format!("permission change of trust anchor {}", path.display()),
                            );
                        } else if self.guard_file(&path) {
                            self.deny(SELF, format!("permission change of {}", path.display()));
                        }
                        if recursive && (self.root_dir(&path) || self.backed_up(&path)) {
                            self.deny(
                                DESTROY,
                                format!("recursive permission change of {}", path.display()),
                            );
                        }
                    }
                }
            }
            "find" => self.find(&args, command, output),
            "fd" | "fdfind" => self.fd(&args, command, output),
            "xargs" | "parallel" => {
                let inner = after_options(
                    &args,
                    &["-I", "-n", "-P", "-d", "-L", "-s", "-E", "-a", "-j"],
                )
                .to_vec();
                if inner.is_empty() {
                    return;
                }
                // The targets arrive on standard input: the names upstream mentions are them.
                let (run, _) = self.unwrapped(&inner);
                let deletes = run
                    .first()
                    .is_some_and(|w| DESTRUCTIVE_EXEC.contains(&base(w)));
                if deletes {
                    let recursive = has_flag(&run, "-r")
                        || has_flag(&run, "-R")
                        || !run.first().is_some_and(|w| base(w) == "rm");
                    for stage in upstream {
                        for name in stage.words.iter().skip(1).filter(|w| w.contains('/')) {
                            self.remove(name, recursive);
                        }
                    }
                }
                self.inner(&inner, command, output);
            }
            s if SHELLS.contains(&s) => {
                if let Some(code) = inline_command_arg(&args, false) {
                    let code = code.replace(LITERAL_DOLLAR, "$");
                    self.isolated(|judge| judge.text(&code, output));
                    return;
                }
                let named = operands(&args, &["-o", "-O"]).first().copied();
                // `-s` counts only before the script: after it, it is the script's argument.
                let flags = named
                    .and_then(|s| args.iter().position(|a| std::ptr::eq(a, s)))
                    .unwrap_or(args.len());
                let script = named.filter(|s| {
                    !has_flag(&args[..flags], "-s")
                        && !STDIN_NAMES.contains(&s.as_str())
                        && !s.contains(SUBST)
                });
                if let Some(script) = script {
                    let rest = args
                        .iter()
                        .skip_while(|a| *a != script)
                        .skip(1)
                        .cloned()
                        .collect::<Vec<_>>();
                    self.script(script, &rest, false);
                } else {
                    self.stdin_script(command, upstream, output);
                }
            }
            "source" | "." => {
                if let Some(script) = args.first() {
                    if STDIN_NAMES.contains(&script.as_str()) {
                        self.stdin_script(command, upstream, output);
                    } else {
                        self.script(script, &args[1..], false);
                    }
                }
            }
            "eval" => self.text(&args.join(" ").replace(LITERAL_DOLLAR, "$"), output),
            "su" | "runuser" | "script" | "flock" => {
                if let Some(code) = inline_command_arg(&args, true) {
                    let code = code.replace(LITERAL_DOLLAR, "$");
                    self.isolated(|judge| judge.text(&code, output));
                }
            }
            "ssh" => self.ssh(&args, command, upstream, output),
            "docker" | "podman" | "kubectl" => {
                let Some(at) = args.iter().position(|a| a == "exec") else {
                    return;
                };
                let rest = &args[at + 1..];
                let run = if program == "kubectl" {
                    rest.iter()
                        .position(|a| a == "--")
                        .and_then(|i| rest.get(i + 1..))
                        .unwrap_or_default()
                } else {
                    let after = after_options(
                        rest,
                        &[
                            "-e",
                            "--env",
                            "-u",
                            "--user",
                            "-w",
                            "--workdir",
                            "--env-file",
                        ],
                    );
                    after.get(1..).unwrap_or_default()
                };
                let run = run.to_vec();
                if !run.is_empty() {
                    let target = args.len() - run.len();
                    let mut named = vec![program.clone()];
                    named.extend(args[..target].iter().filter(|a| *a != "--").cloned());
                    self.context.push(named.join(" "));
                    self.inner(&run, command, output);
                    self.context.pop();
                }
            }
            "psql" | "mysql" | "mariadb" | "sqlite3" | "mongosh" | "mongo" | "duckdb"
            | "clickhouse-client" | "clickhouse" | "redis-cli" | "bench" => {
                self.database(&program, &args, command, upstream);
            }
            "sops" | "age" | "rage" | "gpg" => self.decrypt(&program, &args, output),
            "printenv" => {
                let names = operands(&args, &[]);
                if output != Output::Consumed
                    && (names.is_empty() || names.iter().any(|n| secret_name(n)))
                {
                    self.deny(SECRET, "print of secret environment variables");
                }
            }
            "set" | "export" | "declare" | "typeset" => {
                let dumps = args.is_empty() || args == ["-p"] || args == ["-x"];
                if dumps && output != Output::Consumed && !self.in_script {
                    self.deny(SECRET, "dump of the shell variables");
                }
            }
            "echo" | "printf" => {
                let into_variable = program == "printf" && has_flag(&args, "-v");
                if output != Output::Consumed
                    && !into_variable
                    && !self.in_script
                    && args.iter().any(|a| expands_secret(a))
                {
                    self.deny(SECRET, "print of a secret variable");
                }
            }
            "gh" => {
                self.gh_merge(&args);
                if args.iter().any(|a| a == "api") && deletes_by_method(&args) {
                    self.deny(BACKUP, "`gh api` DELETE");
                }
            }
            "curl" | "xh" | "wget" | "http" => {
                self.http_merge(&args);
                if args.iter().any(|a| a.contains("/power/shutdown")) {
                    self.deny(POWER, "power relay shutdown");
                }
            }
            "python" | "python3" | "perl" | "ruby" | "node" | "bun" | "deno" | "uv" => {
                if let Some(at) = args.iter().position(|a| a == "-c" || a == "-e")
                    && let Some(code) = args.get(at + 1)
                {
                    self.foreign_code(code);
                }
                self.foreign_code(&command.input);
                if let Some(file) = operands(&args, &["-c", "-e", "-m"]).first() {
                    let path = paths::absolute(&self.expand(file), &self.cwd);
                    if path.is_file()
                        && let Some(code) = self.read(&path, SCRIPT_LIMIT)
                    {
                        self.code_writes_queue(&code);
                    }
                }
            }
            _ if word.contains('/') => self.script(&word, &args, true),
            _ => {}
        }
        const READERS: [&str; 21] = [
            "bat", "cat", "head", "tail", "less", "more", "rg", "grep", "awk", "sed", "sd", "cut",
            "jq", "yq", "xxd", "hexyl", "strings", "base64", "nl", "tac", "delta",
        ];
        // A script's own functions may consume what it reads, so a script's reads are not
        // judged as printing.
        if READERS.contains(&program.as_str()) && output != Output::Consumed && !self.in_script {
            let quiet = matches!(program.as_str(), "rg" | "grep")
                && [
                    "-q",
                    "-c",
                    "-l",
                    "-L",
                    "--quiet",
                    "--count",
                    "--files-with-matches",
                    "--files-without-match",
                    "--files",
                ]
                .iter()
                .any(|f| has_flag(&args, f));
            // The first operands of these are a pattern or a program, not a file.
            let skip = match program.as_str() {
                "rg" | "grep" | "awk" | "sed" | "jq" | "yq" => 1,
                "sd" => 2,
                _ => 0,
            };
            if !quiet && !(program == "jq" && names_only(&args)) {
                let search = matches!(program.as_str(), "rg" | "grep");
                // `-n` takes a value for `head` and `tail` only.
                let valued: &[&str] = if search {
                    &[
                        "-e", "-g", "-A", "-B", "-C", "-m", "-t", "-T", "-f", "-M", "-j", "-E",
                    ]
                } else if program == "jq" {
                    &["-e", "-f", "-n", "-c", "--arg", "--argjson"]
                } else {
                    &["-e", "-f", "-n", "-c"]
                };
                // With its program in a file, every operand of `jq` is an input.
                let from_file =
                    program == "jq" && (has_flag(&args, "-f") || has_flag(&args, "--from-file"));
                let skip = if (search && has_flag(&args, "-e")) || from_file {
                    0
                } else {
                    skip
                };
                for file in operands(&args, valued).into_iter().skip(skip) {
                    self.file_read(file);
                }
            }
        }
    }

    fn git(&mut self, args: &[String]) {
        let mut rest = args;
        let (cwd, branch) = (self.cwd.clone(), self.branch.clone());
        let mut moved = false;
        loop {
            match rest.first().map(String::as_str) {
                Some("-C") => {
                    if let Some(dir) = rest.get(1) {
                        let dir = self.expand(dir);
                        if !dir.contains('$') {
                            self.cwd = paths::absolute(&dir, &self.cwd);
                            self.branch = None;
                            moved = true;
                        }
                    }
                    rest = rest.get(2..).unwrap_or_default();
                }
                Some("-c" | "--git-dir" | "--work-tree" | "--namespace") => {
                    rest = rest.get(2..).unwrap_or_default();
                }
                Some(f) if f.starts_with('-') => rest = &rest[1..],
                _ => break,
            }
        }
        self.declared("git", rest);
        match rest.first().map(String::as_str) {
            Some("push") => self.pushed(rest),
            Some("checkout" | "switch") if !moved => self.switched(rest),
            _ => {}
        }
        if moved {
            (self.cwd, self.branch) = (cwd, branch);
        }
    }

    fn pushed(&mut self, rest: &[String]) {
        let push = &rest[1..];
        if has_flag(push, "-n") || has_flag(push, "--dry-run") {
            return;
        }
        let forced = [
            "-f",
            "--force",
            "--force-with-lease",
            "--force-if-includes",
            "--mirror",
            "--prune",
        ]
        .iter()
        .any(|f| has_flag(push, f));
        let refs = operands(push, &["-o", "--push-option", "--repo", "--receive-pack"]);
        let deleting = has_flag(push, "--delete") || has_flag(push, "-d");
        let gone: Vec<&&String> = refs
            .iter()
            .skip(1)
            .filter(|r| deleting || r.starts_with(':'))
            .collect();
        let rewrites = forced || refs.iter().any(|r| r.starts_with('+'));
        // A release script removing the candidate ref it named in a variable is part of that
        // release; every other deletion of a remote ref is history.
        let own = self.in_script && !gone.is_empty() && gone.iter().all(|r| r.contains('$'));
        if rewrites || ((deleting || !gone.is_empty()) && !own) {
            self.deny(HISTORY, "force push or deletion of a remote ref");
        } else if own {
            self.deny(PUBLISH, "deletion of a candidate ref");
        }
        let tags = has_flag(push, "--tags")
            || has_flag(push, "--follow-tags")
            || refs.iter().skip(1).any(|r| names_tag(r, &self.cwd));
        if tags {
            self.deny(PUBLISH, "push of a release tag");
        }
        if !deleting && !rewrites {
            self.push_default(push);
        }
    }

    fn find(&mut self, args: &[String], command: &Simple, output: Output) {
        let starts: Vec<&String> = args
            .iter()
            .skip_while(|a| matches!(a.as_str(), "-L" | "-H" | "-P") || a.starts_with("-O"))
            .take_while(|a| !a.starts_with('-') && *a != "(" && *a != "!")
            .collect();
        let filtered = args.iter().any(|a| {
            matches!(
                a.as_str(),
                "-name" | "-iname" | "-path" | "-regex" | "-newer" | "-mtime" | "-mmin"
            )
        });
        let dot = ".".to_string();
        let starts = if starts.is_empty() {
            vec![&dot]
        } else {
            starts
        };
        let mut deletes = args.iter().any(|a| a == "-delete");
        for (at, arg) in args.iter().enumerate() {
            if !matches!(arg.as_str(), "-exec" | "-execdir" | "-ok") {
                continue;
            }
            let run: Vec<String> = args[at + 1..]
                .iter()
                .take_while(|a| *a != ";" && *a != "+")
                .filter(|a| *a != "{}")
                .cloned()
                .collect();
            deletes |= run
                .first()
                .is_some_and(|w| DESTRUCTIVE_EXEC.contains(&base(w)));
            self.inner(&run, command, output);
        }
        if deletes {
            for start in starts {
                self.unlisted(start);
                self.remove(start, !filtered);
            }
        }
    }

    fn fd(&mut self, args: &[String], command: &Simple, output: Output) {
        let Some(at) = args
            .iter()
            .position(|a| matches!(a.as_str(), "-x" | "-X" | "--exec" | "--exec-batch"))
        else {
            return;
        };
        let run: Vec<String> = args[at + 1..]
            .iter()
            .take_while(|a| *a != ";")
            .filter(|a| !a.starts_with('{'))
            .cloned()
            .collect();
        if run
            .first()
            .is_some_and(|w| DESTRUCTIVE_EXEC.contains(&base(w)))
        {
            let head = &args[..at];
            let found = operands(
                head,
                &["-e", "-t", "-d", "-E", "--max-depth", "--base-directory"],
            );
            let pattern = found
                .first()
                .is_some_and(|p| !matches!(p.as_str(), "." | "" | ".*"));
            let filtered = pattern || has_flag(head, "-e");
            let dot = ".".to_string();
            let mut roots: Vec<&String> = found.into_iter().skip(1).collect();
            if roots.is_empty() {
                roots.push(&dot);
            }
            for root in roots {
                self.unlisted(root);
                self.remove(root, !filtered);
            }
        }
        self.inner(&run, command, output);
    }

    /// The text sent to another host: the remote command, with the standard input given here.
    fn ssh(&mut self, args: &[String], command: &Simple, upstream: &[Simple], output: Output) {
        let rest = after_options(args, &SSH_VALUED);
        let Some((_, mut remote)) = rest.split_first() else {
            return;
        };
        let named = &args[..args.len() - remote.len()];
        // ssh reads options after the destination too.
        while let Some(arg) = remote.first() {
            if !is_flag(arg) {
                break;
            }
            let skip = if takes_next(arg, &SSH_VALUED) { 2 } else { 1 };
            let end = arg == "--";
            remote = remote.get(if end { 1 } else { skip }..).unwrap_or_default();
            if end {
                break;
            }
        }
        // Files named here are local: resolve them before the directory becomes the remote one.
        let local = |word: &String| self.resolve(word).first().map(|p| p.display().to_string());
        let mut feed = Simple {
            input: command.input.clone(),
            ..Simple::default()
        };
        feed.stdin = command
            .redirects
            .iter()
            .filter(|(op, _)| op == "<")
            .map(|(_, file)| file)
            .chain(&command.stdin)
            .filter_map(local)
            .collect();
        for stage in upstream {
            if stage
                .words
                .first()
                .is_some_and(|w| matches!(base(w), "cat" | "bat"))
            {
                feed.stdin.extend(
                    operands(&stage.words[1..], &[])
                        .into_iter()
                        .filter_map(local),
                );
            }
        }
        let remote = remote.join(" ").replace(LITERAL_DOLLAR, "$");
        let mut context = vec!["ssh".to_string()];
        context.extend(named.iter().map(|w| self.expand(w)));
        self.context.push(context.join(" "));
        let was = std::mem::replace(&mut self.remote, true);
        let host = rest.first().map(|d| {
            let d = self.expand(d);
            let d = d.strip_prefix("ssh://").unwrap_or(&d);
            let d = d.rsplit('@').next().unwrap_or(d);
            d.split([':', '/']).next().unwrap_or(d).to_string()
        });
        let was_small = self.small;
        self.small = host.is_some_and(|h| {
            let short = h.split('.').next().unwrap_or(&h);
            self.policy
                .paths
                .small_hosts
                .iter()
                .any(|s| s == &h || s == short)
        });
        let home = PathBuf::from(&self.home);
        self.isolated(|judge| {
            judge.cwd = home;
            if remote.is_empty() {
                judge.stdin_script(&feed, upstream, output);
            } else {
                judge.fed(&remote, output, Some((&feed, upstream)));
            }
        });
        self.small = was_small;
        self.remote = was;
        self.context.pop();
    }

    fn database(&mut self, program: &str, args: &[String], command: &Simple, upstream: &[Simple]) {
        let mut text = format!("{}\n{}", args.join(" "), command.input);
        for stage in upstream {
            text.push('\n');
            text.push_str(&stage.words.join(" "));
            text.push('\n');
            text.push_str(&stage.input);
        }
        // `true` marks a file of this host; a `-f` file may be on the one `ssh` reached.
        let mut files: Vec<(&String, bool)> = command
            .redirects
            .iter()
            .filter(|(op, _)| op == "<")
            .map(|(_, f)| (f, !self.remote))
            .chain(command.stdin.iter().map(|f| (f, true)))
            .collect();
        for pair in args.windows(2) {
            if pair[0] == "-f" || pair[0] == "--file" {
                files.push((&pair[1], !self.remote));
            }
        }
        for (file, local) in files {
            for path in self.resolve(file) {
                let Some(meta) = self.metadata(&path, local) else {
                    continue;
                };
                if !meta.is_file() || (!local && meta.len() > SQL_LIMIT) {
                    continue;
                }
                if let Some(sql) = self.read(&path, SQL_LIMIT) {
                    text.push('\n');
                    text.push_str(&sql);
                }
                break;
            }
        }
        if destructive_sql(&text) {
            self.deny(DB, format!("destructive statement sent to {program}"));
        }
    }

    fn decrypt(&mut self, program: &str, args: &[String], output: Output) {
        if program == "sops"
            && let Some(at) = args
                .iter()
                .position(|a| a == "exec-env" || a == "exec-file")
        {
            let rest = operands(&args[at + 1..], &[]);
            if let Some(run) = rest.get(1..).filter(|r| !r.is_empty()) {
                let run: Vec<&str> = run.iter().map(|s| s.as_str()).collect();
                let run = run.join(" ").replace(LITERAL_DOLLAR, "$");
                self.isolated(|judge| judge.text(&run, output));
            }
            return;
        }
        let decrypts = has_flag(args, "-d")
            || has_flag(args, "--decrypt")
            || (program == "sops" && args.iter().any(|a| a == "decrypt"));
        if !decrypts {
            return;
        }
        let to_file = ["-o", "--output"].iter().any(|f| has_flag(args, f))
            || (program == "sops" && (has_flag(args, "-i") || has_flag(args, "--in-place")));
        let kept =
            self.output == Output::Consumed || (self.in_script && self.output == Output::Stored);
        if (output != Output::Consumed && !(kept && output == Output::Stored)) || to_file {
            self.deny(
                SECRET,
                format!("{program} decrypts to the terminal or to a clear-text file"),
            );
        }
    }

    pub fn code(&mut self, code: &str) {
        self.foreign_code(code);
    }
}
