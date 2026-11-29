//! What a sandboxed run may see: the harness profiles, the refusal of dangerous grants, the masks
//! inside granted trees and the bubblewrap arguments. Pure apart from reading the filesystem.

use crate::gate::{paths as gate_paths, policy};
use std::path::{Component, Path, PathBuf};

/// Where the sandbox finds this engine and the sockets of its supervisor.
pub const BIN: &str = "/stenio/bin/stenio";
pub const IPC: &str = "/stenio/ipc";
pub const PROXY_ADDR: &str = "127.0.0.1:3128";
const WALK_LIMIT: usize = 200_000;

pub struct Profile {
    pub name: &'static str,
    /// Program trees under the home directory, mounted read-only.
    pub programs: &'static [&'static str],
    /// Where the harness reads skills, below the home directory: the operator skill goes there.
    pub skills: Option<&'static str>,
    /// Model API hosts the proxy lets through. A leading dot allows the subdomains.
    pub hosts: &'static [&'static str],
    /// The harness's own provider credential, mounted only with `--with-credential`.
    pub credentials: &'static [&'static str],
}

pub const PROFILES: &[Profile] = &[
    Profile {
        name: "none",
        skills: None,
        programs: &[],
        hosts: &[],
        credentials: &[],
    },
    Profile {
        name: "opencode",
        skills: Some(".config/opencode"),
        programs: &[".opencode/bin"],
        hosts: &[".opencode.ai", "models.dev"],
        credentials: &[".local/share/opencode/auth.json"],
    },
    Profile {
        name: "claude-code",
        skills: Some(".claude"),
        programs: &[".local/share/claude", ".local/bin"],
        hosts: &["api.anthropic.com"],
        credentials: &[".claude/.credentials.json"],
    },
    Profile {
        name: "antigravity",
        skills: Some(".gemini/config"),
        programs: &[".local/bin"],
        hosts: &[".googleapis.com"],
        credentials: &[],
    },
    Profile {
        name: "hermes",
        skills: Some(".hermes"),
        programs: &[
            ".hermes/hermes-agent",
            ".hermes/tools",
            ".local/bin",
            ".local/share/uv",
        ],
        hosts: &[],
        credentials: &[".hermes/auth.json"],
    },
];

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
    /// No network except the allow-listing proxy of the supervisor.
    Proxy,
    /// No network at all.
    None,
    /// The host network, unrestricted.
    Host,
}

pub struct Plan {
    pub home: PathBuf,
    pub exe: PathBuf,
    pub ipc: PathBuf,
    pub work: PathBuf,
    pub net: Net,
    pub read_only: Vec<PathBuf>,
    pub writable: Vec<PathBuf>,
    pub masks: Vec<Mask>,
    pub env: Vec<(String, String)>,
    /// Files the supervisor made and where the sandbox reads them.
    pub provided: Vec<(PathBuf, PathBuf)>,
    pub command: Vec<String>,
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
    /// The bubblewrap arguments. Later mounts cover earlier ones, so the order matters.
    pub fn bwrap_args(&self) -> Vec<String> {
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
                "--clearenv",
            ],
        );
        if self.net == Net::Host {
            push(&mut a, &["--share-net"]);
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
        for path in self.writable.iter().chain([&self.work]) {
            push(&mut a, &["--bind", &text(path), &text(path)]);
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
        push(&mut a, &["--ro-bind", &text(&self.exe), BIN]);
        push(&mut a, &["--ro-bind", &text(&self.ipc), IPC]);
        push(&mut a, &["--remount-ro", "/", "--chdir", &text(&self.work)]);
        for (key, value) in &self.env {
            push(&mut a, &["--setenv", key, value]);
        }
        push(&mut a, &["--"]);
        if self.net == Net::Proxy {
            push(&mut a, &[BIN, "run", "inner", "--"]);
        }
        a.extend(self.command.iter().cloned());
        a
    }
}
