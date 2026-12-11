//! What a sandboxed run may see: the harness profiles, the refusal of dangerous grants, the masks
//! inside granted trees and the bubblewrap arguments. Pure apart from reading the filesystem.

use super::net;
use crate::gate::{paths as gate_paths, policy};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

/// Where the sandbox finds this engine and the sockets of its supervisor.
pub const BIN: &str = "/stenio/bin/stenio";
pub const IPC: &str = "/stenio/ipc";
pub const PROXY_ADDR: &str = "127.0.0.1:3128";
const WALK_LIMIT: usize = 200_000;

#[derive(Clone, Copy)]
pub struct Profile {
    pub name: &'static str,
    /// Program trees under the home directory, mounted read-only.
    pub programs: &'static [&'static str],
    /// Where the harness reads skills, below the home directory: the operator skill goes there.
    pub skills: Option<&'static str>,
    /// Dependency environments the harness writes to: writes are discarded after the run.
    pub scratch: &'static [&'static str],
    /// Directories kept between runs in a private home of this harness (its login and sessions),
    /// never those of the host.
    pub persist: &'static [&'static str],
    /// What a second run needs of the persistent directories while the first one holds them.
    /// Without it only one run at a time uses them.
    pub login: Option<Login>,
    /// Where the harness reads the permission settings the owner declared for sandboxed runs.
    pub settings: Option<&'static str>,
    /// The file the harness reads as standing instructions: a pointer to the guide goes there.
    pub instructions: Option<&'static str>,
    /// Model API hosts the proxy lets through. A leading dot allows the subdomains.
    pub hosts: &'static [&'static str],
    /// The harness's own provider credential, mounted only with `--with-credential`.
    pub credentials: &'static [&'static str],
    /// Credentials the harness refreshes at start-up. They are copied into the run and mounted
    /// writable; the host file is never made writable.
    pub refreshed_credentials: &'static [&'static str],
}

/// Files directly inside a persisted directory, named below the home directory.
#[derive(Clone, Copy)]
pub struct Login {
    /// The credential: copied into a concurrent run, and copied back if that run refreshed it.
    pub token: &'static str,
    /// What identifies the installation: copied into a concurrent run, never back.
    pub identity: &'static [&'static str],
}

pub const PROFILES: &[Profile] = &[
    Profile {
        name: "none",
        instructions: None,
        persist: &[],
        login: None,
        settings: None,
        scratch: &[],
        skills: None,
        programs: &[],
        hosts: &[],
        credentials: &[],
        refreshed_credentials: &[],
    },
    Profile {
        name: "opencode",
        instructions: Some(".config/opencode/AGENTS.md"),
        persist: &[],
        login: None,
        settings: Some(".config/opencode/opencode.json"),
        scratch: &[],
        skills: Some(".config/opencode"),
        programs: &[".opencode/bin"],
        hosts: &[".opencode.ai", "models.dev"],
        credentials: &[".local/share/opencode/auth.json"],
        refreshed_credentials: &[],
    },
    Profile {
        name: "claude-code",
        instructions: Some(".claude/CLAUDE.md"),
        persist: &[],
        login: None,
        settings: Some(".claude/settings.json"),
        scratch: &[],
        skills: Some(".claude"),
        programs: &[".local/share/claude", ".local/bin"],
        hosts: &["api.anthropic.com"],
        credentials: &[".claude/.credentials.json"],
        refreshed_credentials: &[],
    },
    Profile {
        name: "antigravity",
        instructions: Some(".gemini/GEMINI.md"),
        persist: &[".gemini/antigravity-cli"],
        login: Some(Login {
            token: ".gemini/antigravity-cli/antigravity-oauth-token",
            identity: &[
                ".gemini/antigravity-cli/installation_id",
                ".gemini/antigravity-cli/jetski_state.pbtxt",
                ".gemini/antigravity-cli/settings.json",
            ],
        }),
        settings: Some(".gemini/antigravity-cli/settings.json"),
        scratch: &[],
        skills: Some(".gemini/config"),
        programs: &[".local/bin"],
        hosts: &[".googleapis.com"],
        credentials: &[],
        refreshed_credentials: &[],
    },
    Profile {
        name: "hermes",
        instructions: Some(".hermes/SOUL.md"),
        persist: &[],
        login: None,
        settings: Some(".hermes/config.yaml"),
        scratch: &[".hermes/installs"],
        skills: Some(".hermes"),
        programs: &[
            ".hermes/hermes-agent",
            ".hermes/tools",
            ".local/bin",
            ".local/share/uv",
        ],
        hosts: &[],
        credentials: &[".hermes/auth.json"],
        // Hermes refreshes the token in place, so its credential must be writable inside the
        // sandbox. The run gets a copy; the host's `~/.hermes` stays read-only.
        refreshed_credentials: &[".hermes/auth.json"],
    },
];

/// Toolchains of the user, offered to every harness: read-only, or with discarded writes.
pub const TOOL_PROGRAMS: &[&str] = &[".cargo/bin"];
pub const TOOL_SCRATCH: &[&str] = &[".rustup"];

/// Where dependency caches of sandboxed runs persist, below the home directory. The host's own
/// caches are never mounted: what a run writes is read by later runs only.
pub const CACHE_ROOT: &str = ".cache/stenio-run-cache";
/// Cache name and the place, below the home directory, where the sandbox sees it. Each is a
/// separate mount of a direct child of the root, so a run cannot swap one for a link.
pub const CACHES: &[(&str, &str)] = &[
    ("cargo-registry", ".cargo/registry"),
    ("cargo-git", ".cargo/git"),
    ("npm", ".npm"),
    ("pnpm-store", ".local/share/pnpm/store"),
    ("pnpm-cache", ".cache/pnpm"),
    ("yarn", ".cache/yarn"),
    ("corepack", ".cache/node/corepack"),
    ("uv", ".cache/uv"),
    ("pip", ".cache/pip"),
    ("go-mod", "go/pkg/mod"),
    ("go-build", ".cache/go-build"),
];
/// The private persistent directories of the harness profiles, below the home directory.
pub const HOME_ROOT: &str = ".local/share/stenio-run-homes";
/// What the owner declares for sandboxed runs, one file per harness, below the home directory.
/// The directory is closed to the sandbox and protected by the gate.
pub const SETTINGS_ROOT: &str = ".config/stenio/run";

/// The file of the owner for a harness: `<harness>` with the extension its settings use.
pub fn owner_settings(profile: &Profile) -> Option<(String, &'static str)> {
    let inside = profile.settings?;
    let kind = inside.rsplit_once('.').map_or("json", |(_, e)| e);
    Some((format!("{SETTINGS_ROOT}/{}.{kind}", profile.name), inside))
}

/// No link on the way from a persistent directory to a place a file is mounted on: an earlier run
/// could have planted one to move the mount.
pub fn plain_below(root: &Path, inside: &Path) -> bool {
    let Ok(tail) = inside.strip_prefix(root) else {
        return true;
    };
    let mut path = root.to_path_buf();
    tail.components().all(|c| {
        path.push(c);
        match std::fs::symlink_metadata(&path) {
            Ok(m) => !m.is_symlink(),
            Err(e) => e.kind() == std::io::ErrorKind::NotFound,
        }
    })
}

/// Intermediate cargo output, one cache per repository.
pub const CARGO_BUILD: &str = ".cache/cargo-build";

/// Delivered to every harness, so that a plain request works in any checkout.
pub const INSTRUCTIONS: &str = "You run inside `stenio run`, a sandbox on the owner's machine.\n\
Before acting on any request about work (continue, status, stop, publish, undo and the like), run\n\
`stenio hub guide` and follow it. Publish only with `stenio run publish`. The public internet\n\
works; localhost services, the LAN and the tailnet are closed on purpose.\n";

/// The same instructions, plus the endpoints an infrastructure run may reach — written by the
/// owner, never by the agent, and reachable only when the queue of the row has that profile.
pub fn instructions(extra: &[String]) -> String {
    let mut text = INSTRUCTIONS.to_string();
    if extra.is_empty() {
        return text;
    }
    text.push_str(
        "\nThis run works infrastructure. It may reach only these endpoints the owner declared,\n\
and nothing else internal:\n",
    );
    for line in extra {
        text.push_str(&format!("- {line}\n"));
    }
    text.push_str(
        "A read-only endpoint accepts plain HTTP GET, HEAD and OPTIONS; every other request is\n\
refused and recorded.\n",
    );
    text
}

pub fn profile(name: &str) -> Option<&'static Profile> {
    PROFILES.iter().find(|p| p.name == name)
}

/// Secret stores below the home directory. The gate policy lists secret *files*; these are the
/// directories a grant must not reach.
const HOME_STORES: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".docker",
    ".password-store",
    ".pki",
    ".netrc",
    ".git-credentials",
    ".config/gh",
    ".config/sops",
    ".config/systemd",
    ".local/share/keyrings",
    ".claude",
    ".codex",
    ".hermes",
    ".gemini",
    ".config/opencode",
    ".local/share/opencode",
    CACHE_ROOT,
    HOME_ROOT,
];
const SYSTEM_TREES: &[&str] = &[
    "/boot", "/dev", "/etc", "/proc", "/root", "/run", "/sys", "/usr", "/var/run", "/var/lib",
    "/bin", "/sbin", "/lib", "/lib64",
];

pub struct Limits {
    home: PathBuf,
    paths: policy::Paths,
}

impl Limits {
    /// The shipped gate policy plus what this host declares, so the two features share one list.
    pub fn load(home: &Path) -> Result<Limits, String> {
        let policy = policy::Policy::embedded()?.with_host(&policy::host());
        Ok(Limits {
            home: home.to_path_buf(),
            paths: policy.paths,
        })
    }

    fn home_text(&self) -> String {
        self.home.display().to_string()
    }

    fn matches(&self, patterns: &[String], path: &Path) -> bool {
        gate_paths::any(patterns, path, &self.home_text())
    }

    fn protected(&self, path: &Path) -> bool {
        gate_paths::within(&self.paths.protected_trees, path, &self.home_text())
    }

    /// Fixed directories a grant may neither contain nor sit inside.
    fn closed_roots(&self) -> Vec<PathBuf> {
        let declared = self
            .paths
            .protected_trees
            .iter()
            .chain(&self.paths.guard_files)
            .filter_map(|p| {
                let p = p.strip_suffix("/**").unwrap_or(p);
                if p.contains('*') {
                    None
                } else if let Some(rest) = p.strip_prefix("~/") {
                    Some(self.home.join(rest))
                } else {
                    p.starts_with('/').then(|| PathBuf::from(p))
                }
            });
        HOME_STORES
            .iter()
            .map(|s| self.home.join(s))
            .chain(SYSTEM_TREES.iter().map(PathBuf::from))
            .chain(declared)
            .collect()
    }

    /// Why a canonical path may not be granted, if it may not.
    pub fn refusal(&self, path: &Path) -> Option<String> {
        if !path.is_absolute() || path.components().any(|c| c == Component::ParentDir) {
            return Some("is not a plain absolute path".to_string());
        }
        if self.home.starts_with(path) {
            return Some("contains the home directory".to_string());
        }
        if path.components().any(|c| c.as_os_str() == "secrets") {
            return Some("is a secret store".to_string());
        }
        if self.protected(path) {
            return Some("is in a backup or version tree".to_string());
        }
        if self.matches(&self.paths.guard_files, path) {
            return Some("is a guard or harness permission file".to_string());
        }
        if self.matches(&self.paths.secret_files, path)
            && !self.matches(&self.paths.secret_exempt, path)
        {
            return Some("is a secret file".to_string());
        }
        self.closed_roots().iter().find_map(|root| {
            (path.starts_with(root) || root.starts_with(path))
                .then(|| format!("reaches {}", root.display()))
        })
    }

    /// Resolves symbolic links first, so a link cannot smuggle a closed tree in.
    pub fn grant(&self, raw: &Path) -> Result<PathBuf, String> {
        let real = raw
            .canonicalize()
            .map_err(|e| format!("cannot grant {}: {e}", raw.display()))?;
        match self.refusal(&real) {
            Some(why) => Err(format!("refused grant {}: it {why}", real.display())),
            None => Ok(real),
        }
    }

    /// Secrets, backup trees and guard files that sit inside a granted tree. A tree that cannot be
    /// read completely is refused.
    pub fn masks(&self, root: &Path) -> Result<Vec<Mask>, String> {
        let mut found = Vec::new();
        if root.file_name().is_some_and(|n| n == ".git") {
            return Err(format!(
                "{} is a git directory: grant the checkout, or use --repo",
                root.display()
            ));
        }
        // A single granted file was judged by the grant itself.
        if root.is_file() {
            return Ok(found);
        }
        let mut pending = vec![root.to_path_buf()];
        let mut seen = 0usize;
        while let Some(dir) = pending.pop() {
            let entries = std::fs::read_dir(&dir)
                .map_err(|e| format!("cannot inspect {}: {e}", dir.display()))?;
            for entry in entries {
                let entry = entry.map_err(|e| format!("cannot inspect {}: {e}", dir.display()))?;
                seen += 1;
                if seen > WALK_LIMIT {
                    return Err(format!(
                        "{} holds more than {WALK_LIMIT} entries: grant a smaller tree",
                        root.display()
                    ));
                }
                let path = entry.path();
                let kind = entry
                    .file_type()
                    .map_err(|e| format!("cannot inspect {}: {e}", path.display()))?;
                // A link resolves inside the sandbox, where the closed trees do not exist.
                if kind.is_symlink() {
                    continue;
                }
                let name = entry.file_name();
                if kind.is_dir() {
                    if self.protected(&path) || name == "secrets" {
                        found.push(Mask::Hide(path));
                    } else if self.matches(&self.paths.guard_files, &path) {
                        found.push(Mask::ReadOnly(path));
                    } else if name == ".git" {
                        // Hooks and configuration of a checkout run later, outside the sandbox.
                        found.extend(
                            ["config", "hooks"]
                                .map(|n| path.join(n))
                                .into_iter()
                                .filter(|p| p.exists())
                                .map(Mask::ReadOnly),
                        );
                    } else if name != "node_modules" && name != "target" {
                        pending.push(path);
                    }
                } else if self.matches(&self.paths.secret_files, &path)
                    && !self.matches(&self.paths.secret_exempt, &path)
                {
                    found.push(Mask::Blank(path));
                } else if self.matches(&self.paths.guard_files, &path) {
                    found.push(Mask::ReadOnly(path));
                }
            }
        }
        Ok(found)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mask {
    /// An empty directory replaces it.
    Hide(PathBuf),
    /// An empty file replaces it.
    Blank(PathBuf),
    ReadOnly(PathBuf),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Net {
    /// The public internet, with every internal destination refused.
    Public,
    /// No network except the allow-listing proxy of the supervisor.
    Proxy,
    /// No network at all.
    None,
    /// The host network, unrestricted.
    Host,
}

#[derive(Clone)]
pub struct Plan {
    pub home: PathBuf,
    pub exe: PathBuf,
    pub ipc: PathBuf,
    pub work: PathBuf,
    pub net: Net,
    pub read_only: Vec<PathBuf>,
    pub writable: Vec<PathBuf>,
    /// Read from the host, written to memory only.
    pub scratch: Vec<PathBuf>,
    /// Persistent sandbox caches: host directory and place inside.
    pub caches: Vec<(PathBuf, PathBuf)>,
    /// The ids of the user, restored inside the network namespace of a public run.
    pub ids: (u32, u32),
    /// Endpoints the host declared and the supervisor offers on the loopback of the sandbox.
    pub relays: Vec<net::Relay>,
    pub masks: Vec<Mask>,
    /// The whole environment of the sandbox. It is given to the process, never written on a
    /// command line, where any user of the host could read a credential.
    pub env: Vec<(String, String)>,
    /// Files the supervisor made and where the sandbox reads them.
    pub provided: Vec<(PathBuf, PathBuf)>,
    /// A writable copy of a file the supervisor made (a refreshed credential), and where the
    /// sandbox reads it. The source is a per-run copy, never the host file.
    pub writable_provided: Vec<(PathBuf, PathBuf)>,
}

/// The files of `/etc` a program needs to resolve names and trust certificates; nothing else.
const ETC: &[&str] = &[
    "alternatives",
    "ca-certificates",
    "crypto-policies",
    "gai.conf",
    "group",
    "hosts",
    "ld.so.cache",
    "ld.so.conf",
    "ld.so.conf.d",
    "localtime",
    "nsswitch.conf",
    "passwd",
    "pki",
    "resolv.conf",
    "ssl",
];

fn push(args: &mut impl Extend<String>, items: &[&str]) {
    args.extend(items.iter().map(|s| s.to_string()));
}

fn text(path: &Path) -> String {
    path.display().to_string()
}

impl Plan {
    /// The process that starts the sandbox for `command`: bubblewrap, behind the filtered
    /// network namespace for a public run, with the sandbox environment and nothing of the
    /// supervisor's.
    pub fn launcher(&self, filter: &Path, command: &[String]) -> Command {
        let mut launcher = if self.net == Net::Public {
            let mut c = Command::new("pasta");
            c.args(net::PASTA)
                .arg("--")
                .arg(&self.exe)
                .args(["run", "netns"])
                .arg(filter)
                .args(["--", "bwrap"]);
            c
        } else {
            Command::new("bwrap")
        };
        launcher
            .args(self.bwrap_args(command))
            .env_clear()
            .envs(self.env.iter().map(|(k, v)| (k, v)));
        launcher
    }

    /// The bubblewrap arguments. Later mounts cover earlier ones, so the order matters.
    pub fn bwrap_args(&self, command: &[String]) -> Vec<String> {
        let mut a = Vec::new();
        push(
            &mut a,
            &[
                "--unshare-all",
                "--unshare-user",
                "--disable-userns",
                "--die-with-parent",
                "--new-session",
                "--cap-drop",
                "ALL",
            ],
        );
        // A public run shares the filtered namespace it was started in, not the host's.
        if matches!(self.net, Net::Host | Net::Public) {
            push(&mut a, &["--share-net"]);
        }
        if self.net == Net::Public {
            let (uid, gid) = (self.ids.0.to_string(), self.ids.1.to_string());
            push(&mut a, &["--uid", &uid, "--gid", &gid]);
        }
        push(&mut a, &["--ro-bind", "/usr", "/usr"]);
        push(&mut a, &["--ro-bind-try", "/opt", "/opt"]);
        for dir in ["/bin", "/sbin", "/lib", "/lib64"] {
            match std::fs::read_link(dir) {
                Ok(target) => push(&mut a, &["--symlink", &text(&target), dir]),
                Err(_) => push(&mut a, &["--ro-bind-try", dir, dir]),
            }
        }
        for name in ETC {
            // A public run is given its own resolver file.
            if self.net == Net::Public && *name == "resolv.conf" {
                continue;
            }
            let path = format!("/etc/{name}");
            push(&mut a, &["--ro-bind-try", &path, &path]);
        }
        // With the host network the resolver file may be a link into /run, which is not mounted.
        if self.net == Net::Host
            && let Ok(real) = Path::new("/etc/resolv.conf").canonicalize()
            && real.starts_with("/run")
        {
            push(&mut a, &["--ro-bind", &text(&real), &text(&real)]);
        }
        push(&mut a, &["--proc", "/proc", "--dev", "/dev"]);
        push(&mut a, &["--perms", "1777", "--tmpfs", "/tmp"]);
        push(&mut a, &["--perms", "0700", "--tmpfs", &text(&self.home)]);
        for path in &self.read_only {
            push(&mut a, &["--ro-bind", &text(path), &text(path)]);
        }
        for path in &self.scratch {
            push(
                &mut a,
                &["--overlay-src", &text(path), "--tmp-overlay", &text(path)],
            );
        }
        for path in self.writable.iter().chain([&self.work]) {
            push(&mut a, &["--bind", &text(path), &text(path)]);
        }
        for (host, inside) in &self.caches {
            push(&mut a, &["--bind", &text(host), &text(inside)]);
        }
        for mask in &self.masks {
            match mask {
                Mask::Hide(p) => push(&mut a, &["--tmpfs", &text(p), "--remount-ro", &text(p)]),
                Mask::Blank(p) => push(&mut a, &["--ro-bind", "/dev/null", &text(p)]),
                Mask::ReadOnly(p) => push(&mut a, &["--ro-bind", &text(p), &text(p)]),
            }
        }
        for (from, to) in &self.provided {
            push(&mut a, &["--ro-bind", &text(from), &text(to)]);
        }
        for (from, to) in &self.writable_provided {
            push(&mut a, &["--bind", &text(from), &text(to)]);
        }
        push(&mut a, &["--ro-bind", &text(&self.exe), BIN]);
        push(&mut a, &["--ro-bind", &text(&self.ipc), IPC]);
        push(&mut a, &["--remount-ro", "/", "--chdir", &text(&self.work)]);
        push(&mut a, &["--"]);
        if self.net == Net::Proxy || !self.relays.is_empty() {
            push(&mut a, &[BIN, "run", "inner"]);
            if self.net == Net::Proxy {
                push(&mut a, &["--proxy"]);
            }
            for relay in &self.relays {
                let port = relay.endpoint.port().to_string();
                push(&mut a, &["--relay", &port]);
            }
            push(&mut a, &["--"]);
        }
        a.extend(command.iter().cloned());
        a
    }
}
