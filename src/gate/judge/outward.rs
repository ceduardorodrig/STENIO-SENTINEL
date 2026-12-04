//! Merges into a default branch (GB-474), hand writes of queue files (GB-475) and the paths of
//! the standing exclusions (GB-476).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use super::*;

/// Branch names treated as a default branch even when the clone does not say which one is.
const DEFAULT_BRANCHES: [&str; 2] = ["main", "master"];
const QUEUE_FILES: [&str; 2] = ["backlog.md", "backlog-archive.md"];
const GRAPHQL_MERGES: [&str; 5] = [
    "mergePullRequest",
    "enablePullRequestAutoMerge",
    "mergeBranch",
    "updateRef",
    "createCommitOnBranch",
];

#[derive(Default)]
struct Clone {
    head: Option<String>,
    remotes: BTreeMap<String, String>,
    /// `branch.<name>.remote`
    tracking: BTreeMap<String, String>,
    defaults: Vec<String>,
    branches: Vec<String>,
}

/// True when `refspec` names a local branch in `refs/heads/` of the repository at `cwd`.
pub(super) fn is_local_branch(cwd: &Path, refspec: &str) -> bool {
    let refspec = refspec.trim_start_matches('+');
    let to = refspec.split_once(':').map_or(refspec, |(_, to)| to);
    let from = refspec.split_once(':').map_or(refspec, |(from, _)| from);
    clone_of(cwd).is_some_and(|c| c.branches.iter().any(|b| b == to || b == from))
}

/// The Git facts of the clone that holds `cwd`, read from its files.
fn clone_of(cwd: &Path) -> Option<Clone> {
    let root = cwd.ancestors().find(|d| d.join(".git").exists())?;
    let mut git = root.join(".git");
    if let Ok(text) = std::fs::read_to_string(&git)
        && let Some(dir) = text.trim().strip_prefix("gitdir:")
    {
        git = root.join(dir.trim());
    }
    let common = std::fs::read_to_string(git.join("commondir"))
        .map_or_else(|_| git.clone(), |c| git.join(c.trim()));
    let read = |p: PathBuf| std::fs::read_to_string(p).unwrap_or_default();
    let mut clone = Clone {
        head: read(git.join("HEAD"))
            .trim()
            .strip_prefix("ref: refs/heads/")
            .map(str::to_string),
        ..Clone::default()
    };
    let mut section = (String::new(), String::new());
    for line in read(common.join("config")).lines().map(str::trim) {
        if let Some(head) = line.strip_prefix('[') {
            let head = head.trim_end_matches(']');
            let (kind, name) = head.split_once(' ').unwrap_or((head, ""));
            section = (kind.to_string(), name.trim_matches('"').to_string());
        } else if let Some((key, value)) = line.split_once('=') {
            let (key, value) = (key.trim(), value.trim().to_string());
            match (section.0.as_str(), key) {
                ("remote", "url") | ("remote", "pushurl") => {
                    clone.remotes.insert(section.1.clone(), value);
                }
                ("branch", "remote") => {
                    clone.tracking.insert(section.1.clone(), value);
                }
                _ => {}
            }
        }
    }
    for remote in clone.remotes.keys() {
        let head = read(common.join(format!("refs/remotes/{remote}/HEAD")));
        let prefix = format!("ref: refs/remotes/{remote}/");
        if let Some(name) = head.trim().strip_prefix(&prefix) {
            clone.defaults.push(name.to_string());
        }
    }
    let packed = read(common.join("packed-refs"));
    clone.branches = packed
        .lines()
        .filter_map(|l| l.split_once(" refs/heads/").map(|(_, b)| b.to_string()))
        .collect();
    let mut dirs = vec![common.join("refs/heads")];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                dirs.push(path);
            } else if let Ok(name) = path.strip_prefix(common.join("refs/heads")) {
                clone.branches.push(name.display().to_string());
            }
        }
    }
    Some(clone)
}

fn is_local(url: &str) -> bool {
    url.starts_with('/') || url.starts_with('.') || url.starts_with("file://")
}

/// `owner/name` of a remote URL or of a `-R` value.
fn repo_name(url: &str) -> Option<String> {
    let url = url.trim_end_matches('/').trim_end_matches(".git");
    let mut parts = url.rsplit(['/', ':']);
    let (name, owner) = (parts.next()?, parts.next()?);
    (!name.is_empty() && !owner.is_empty()).then(|| format!("{owner}/{name}"))
}

fn value_of<'v>(args: &'v [String], flags: &[&str]) -> Option<&'v str> {
    args.iter().enumerate().find_map(|(i, a)| {
        flags.iter().find_map(|f| {
            if a == f {
                args.get(i + 1).map(String::as_str)
            } else {
                a.strip_prefix(f)
                    .map(|r| r.strip_prefix('=').unwrap_or(r))
                    .filter(|r| !r.is_empty() && (f.len() == 2 || a[f.len()..].starts_with('=')))
            }
        })
    })
}

impl Judge<'_> {
    /// A merge into a default branch, unless the owner declared the repository in `merge_allowed`.
    fn merge(&mut self, repo: Option<String>, detail: String) {
        let allowed = repo.as_ref().is_some_and(|r| {
            self.policy
                .paths
                .merge_allowed
                .iter()
                .any(|a| a.eq_ignore_ascii_case(r))
        });
        if allowed {
            return;
        }
        let before = self.found.len();
        self.deny(MERGE, detail);
        if let Some(added) = self.found.get_mut(before) {
            added.repo = repo;
        }
    }

    fn here(&self) -> Option<String> {
        let clone = clone_of(&self.cwd)?;
        let url = clone
            .remotes
            .get("origin")
            .or_else(|| clone.remotes.values().next())?;
        repo_name(url)
    }

    pub(super) fn gh_merge(&mut self, args: &[String]) {
        let valued = [
            "-R",
            "--repo",
            "-X",
            "--method",
            "-f",
            "-F",
            "--field",
            "--raw-field",
            "--input",
            "-H",
            "--header",
            "-q",
            "--jq",
            "-t",
            "--subject",
            "-b",
            "--body",
            "--match-head-commit",
            "-A",
            "--author-email",
            "--body-file",
            "--hostname",
            "--cache",
            "--template",
        ];
        let words: Vec<String> = operands(args, &valued)
            .into_iter()
            .map(|w| self.expand(w))
            .collect();
        let flagged = value_of(args, &["-R", "--repo"]).map(|r| self.expand(r));
        match (
            words.first().map(String::as_str),
            words.get(1).map(String::as_str),
        ) {
            (Some("pr"), Some("merge")) => {
                if has_flag(args, "--help") || has_flag(args, "--disable-auto") {
                    return;
                }
                let from_url = words
                    .iter()
                    .find_map(|w| w.split_once("github.com/"))
                    .and_then(|(_, path)| path.split("/pull/").next())
                    .map(str::to_string);
                let repo = from_url
                    .or_else(|| flagged.as_deref().and_then(repo_name))
                    .or_else(|| self.here());
                self.merge(repo, "`gh pr merge`".to_string());
            }
            (Some("api"), Some(endpoint)) => {
                let fields = ["-f", "-F", "--field", "--raw-field", "--input"]
                    .iter()
                    .any(|f| value_of(args, &[f]).is_some());
                let method = value_of(args, &["-X", "--method"])
                    .map(str::to_ascii_uppercase)
                    .unwrap_or_else(|| if fields { "POST" } else { "GET" }.to_string());
                if endpoint == "graphql" {
                    let mut text = args.join(" ");
                    for arg in args {
                        if let Some((_, file)) = arg.split_once("=@") {
                            let path = paths::absolute(&self.expand(file), &self.cwd);
                            match std::fs::read_to_string(path) {
                                Ok(body) => text.push_str(&body),
                                Err(_) => text.push_str("mergeBranch (unread query file)"),
                            }
                        }
                    }
                    if GRAPHQL_MERGES.iter().any(|m| text.contains(m)) {
                        self.merge(
                            None,
                            "GraphQL mutation that merges or moves a ref".to_string(),
                        );
                    }
                    return;
                }
                if method == "GET" {
                    return;
                }
                let said = args.join(" ");
                self.api_merge(endpoint, &said);
            }
            _ => {}
        }
    }

    /// A writing request to a REST path of the GitHub API.
    fn api_merge(&mut self, endpoint: &str, said: &str) {
        let path = endpoint
            .split_once("api.github.com/")
            .map_or(endpoint, |(_, p)| p)
            .trim_start_matches('/');
        let path = path.split(['?', '#']).next().unwrap_or_default();
        let parts: Vec<&str> = path.split('/').collect();
        if parts.first() != Some(&"repos") || parts.len() < 4 {
            return;
        }
        let repo = if parts[1].starts_with('{') {
            self.here()
        } else {
            Some(format!("{}/{}", parts[1], parts[2]))
        };
        let rest = &parts[3..];
        let to_default = |name: &str| DEFAULT_BRANCHES.contains(&name);
        let merges = match rest {
            ["pulls", _, "merge"] => true,
            ["merges"] | ["merge-upstream"] => true,
            ["git", "refs", "heads", branch] => to_default(branch) || branch.contains('$'),
            ["contents", ..] => {
                // Without an explicit branch field the commit goes to the default branch.
                let branch = [
                    "-f branch=",
                    "-F branch=",
                    "--field branch=",
                    "--raw-field branch=",
                    "-fbranch=",
                    "-Fbranch=",
                    "--field=branch=",
                    "--raw-field=branch=",
                    "\"branch\":",
                ]
                .iter()
                .find_map(|pat| said.split_once(pat).map(|(_, after)| after));
                branch.is_none_or(|after| {
                    let name: String = after
                        .trim_start_matches(['=', ':', '"', '\'', ' '])
                        .chars()
                        .take_while(|c| c.is_alphanumeric() || "-_/.".contains(*c))
                        .collect();
                    to_default(&name)
                })
            }
            _ => false,
        };
        if merges {
            self.merge(repo, format!("writing API call to {path}"));
        }
    }

    /// `curl`, `xh` and friends writing to the same paths.
    pub(super) fn http_merge(&mut self, args: &[String]) {
        let writes = args.iter().any(|a| {
            matches!(
                a.as_str(),
                "PUT" | "POST" | "PATCH" | "-XPUT" | "-XPOST" | "-XPATCH" | "--json" | "-d" | "-T"
            ) || a.starts_with("--data")
                || a.starts_with("--method=P")
                || a.starts_with("--request=P")
        });
        if !writes {
            return;
        }
        let said = args.join(" ");
        let urls: Vec<String> = args.iter().map(|a| self.expand(a)).collect();
        for url in urls {
            if url.contains("api.github.com/graphql") {
                if GRAPHQL_MERGES.iter().any(|m| said.contains(m)) {
                    self.merge(
                        None,
                        "GraphQL mutation that merges or moves a ref".to_string(),
                    );
                }
            } else if url.contains("api.github.com/") {
                self.api_merge(&url, &said);
            }
        }
    }

    /// `git checkout` and `git switch` move the branch a later push in the same text sends.
    pub(super) fn switched(&mut self, rest: &[String]) {
        let args = &rest[1..];
        if args.iter().any(|a| a == "--") {
            return;
        }
        let created = value_of(args, &["-b", "-B", "-c", "-C", "--create"]);
        let ops = operands(args, &[]);
        if created.is_none() && ops.len() > 1 {
            return;
        }
        let name = created
            .map(str::to_string)
            .or_else(|| ops.first().map(|n| self.expand(n)));
        let Some(name) = name else { return };
        let known = created.is_some()
            || DEFAULT_BRANCHES.contains(&name.as_str())
            || clone_of(&self.cwd).is_some_and(|c| c.branches.contains(&name));
        if known {
            self.branch = Some(name);
        }
    }

    /// `git push` whose destination is a default branch.
    pub(super) fn push_default(&mut self, push: &[String]) {
        let refs: Vec<String> =
            operands(push, &["-o", "--push-option", "--repo", "--receive-pack"])
                .into_iter()
                .map(|r| self.expand(r))
                .collect();
        let clone = clone_of(&self.cwd);
        let scratch = paths::any(&self.policy.paths.scratch, &self.cwd, &self.home);
        let current = self
            .branch
            .clone()
            .or_else(|| clone.as_ref().and_then(|c| c.head.clone()));
        let remote = value_of(push, &["--repo"])
            .map(str::to_string)
            .or_else(|| refs.first().cloned())
            .or_else(|| {
                let c = clone.as_ref()?;
                c.tracking.get(current.as_deref()?).cloned()
            })
            .unwrap_or_else(|| "origin".to_string());
        let url = clone.as_ref().and_then(|c| c.remotes.get(&remote).cloned());
        let url = url.or_else(|| remote.contains(['/', ':']).then(|| remote.clone()));
        if url.as_deref().is_some_and(is_local) || (url.is_none() && scratch && clone.is_none()) {
            return;
        }
        let repo = url.as_deref().and_then(repo_name);
        let default = |name: &str| {
            DEFAULT_BRANCHES.contains(&name)
                || clone
                    .as_ref()
                    .is_some_and(|c| c.defaults.iter().any(|d| d == name))
        };
        if has_flag(push, "--all") || has_flag(push, "--branches") || has_flag(push, "--mirror") {
            return self.merge(repo, "push of every branch".to_string());
        }
        let specs = refs.get(1..).unwrap_or_default();
        if specs.is_empty() && (has_flag(push, "--tags")) {
            return;
        }
        let targets: Vec<Option<String>> = if specs.is_empty() {
            vec![current.clone()]
        } else {
            let mut tag = false;
            specs
                .iter()
                .filter(|s| {
                    let skip = tag || s.as_str() == "tag";
                    tag = s.as_str() == "tag";
                    !skip
                })
                .map(|spec| {
                    let spec = spec.trim_start_matches('+');
                    let dst = spec.rsplit_once(':').map_or(spec, |(_, d)| d);
                    if dst == "HEAD" || dst == "@" {
                        current.clone()
                    } else {
                        Some(dst.strip_prefix("refs/heads/").unwrap_or(dst).to_string())
                    }
                })
                .collect()
        };
        for target in targets {
            match target {
                Some(t) if default(&t) => {
                    self.merge(repo.clone(), format!("push to the default branch `{t}`"));
                }
                // A destination the text does not spell: refused in a typed command; a script's
                // variables are left to the script.
                Some(t) if (t.contains('$') || t.contains(SUBST)) && !self.in_script => {
                    self.merge(
                        repo.clone(),
                        "push to a branch the text does not name".to_string(),
                    );
                }
                None if !self.in_script => {
                    self.merge(
                        repo.clone(),
                        "push without a readable current branch; name the branch".to_string(),
                    );
                }
                _ => {}
            }
        }
    }

    /// A queue file with an id table, outside the test areas.
    fn queue_file(&self, path: &Path) -> bool {
        let named = path
            .file_name()
            .is_some_and(|n| QUEUE_FILES.iter().any(|q| n == *q));
        named
            && !paths::any(&self.policy.paths.scratch, path, &self.home)
            && std::fs::read_to_string(path).is_ok_and(|text| {
                text.lines().any(|l| {
                    let mut cells = l.trim().split('|').map(str::trim);
                    cells.next() == Some("")
                        && cells
                            .next()
                            .is_some_and(|c| c.trim_matches('*').eq_ignore_ascii_case("id"))
                })
            })
    }

    /// A file that is about to be written or removed.
    pub(super) fn kept(&mut self, path: &Path) {
        if self.queue_file(path) {
            self.deny(
                QUEUE,
                format!(
                    "write to the queue file {}: use `stenio backlog close` or `stenio \
                     opportunity add`",
                    path.display()
                ),
            );
        }
        let hit = self
            .policy
            .exclusions
            .iter()
            .find(|e| paths::any(&e.paths, path, &self.home))
            .map(|e| format!("exclusion `{}`: {}", e.id, e.text));
        if let Some(why) = hit {
            self.deny(EXCLUDED, why);
        }
    }

    /// Inline or script code of another interpreter that names a queue file and writes.
    pub(super) fn code_writes_queue(&mut self, code: &str) {
        let named = re!(r"[\w./~-]*backlog(?:-archive)?\.md");
        let writes = re!(
            r"open\([^)]*,\s*[\x22'][wax+]|\.write(?:_text|_bytes|lines|File|FileSync)?\s*\(|\bwriteFile|\bos\.(?:replace|rename|remove|unlink)|\bshutil\.(?:move|copy)|\.(?:rename|replace|unlink)\(\s*[A-Za-z_]|>\s*[\x22']?[\w./~-]*backlog"
        );
        let (Some(named), Some(writes)) = (named, writes) else {
            return;
        };
        if !writes.is_match(code) {
            return;
        }
        for found in named.find_iter(code) {
            let path = paths::absolute(&self.expand(found.as_str()), &self.cwd);
            // A name that does not resolve from here is judged unless the work is in a test area.
            let unresolved =
                !path.is_file() && !paths::any(&self.policy.paths.scratch, &path, &self.home);
            if self.queue_file(&path) || unresolved {
                self.deny(
                    QUEUE,
                    format!(
                        "code that writes and names the queue file {}",
                        found.as_str()
                    ),
                );
                return;
            }
        }
    }
}
