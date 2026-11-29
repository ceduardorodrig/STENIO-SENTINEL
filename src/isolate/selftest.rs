//! Offline fixtures of the sandbox rules (no bubblewrap needed); `stenio run probe` is the proof
//! on a real host.

use super::broker::{Context, branch_ok, publish_blocked, receipt_request, self_contained, vet};
use super::held_fences;
use super::net::{PASTA, host_networks, parse, pick, rules};
use super::plan::{
    CACHE_ROOT, HOME_ROOT, Limits, Mask, Net, PROFILES, Plan, SETTINGS_ROOT, owner_settings,
    plain_below,
};
use super::proxy::{allowed, target};
use serde_json::json;
use std::path::{Path, PathBuf};

const HOME: &str = "/home/fixture";

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

fn grant_cases() -> Vec<(&'static str, bool)> {
    let Ok(limits) = Limits::load(Path::new(HOME)) else {
        return vec![("isolate-policy-loads", false)];
    };
    let refused = |paths: &[&str]| paths.iter().all(|p| limits.refusal(Path::new(p)).is_some());
    vec![
        (
            "isolate-refuses-secret-stores",
            refused(&[
                "/home/fixture/.ssh",
                "/home/fixture/.config/gh/hosts.yml",
                "/home/fixture/.config/stenio",
                "/srv/secrets/age",
                "/srv/app/.env",
            ]),
        ),
        (
            "isolate-refuses-backup-trees",
            refused(&[
                "/mnt/BACKUP",
                "/mnt/BACKUP/configs",
                "/mnt/storage/x",
                "/srv/data/.snapshots/1",
            ]),
        ),
        (
            "isolate-refuses-guards-and-system",
            refused(&[
                "/home/fixture/.claude/settings.json",
                "/home/fixture/.local/state/stenio",
                "/home/fixture/.config/opencode",
                "/etc/stenio",
                "/run/user/1000",
                "/var/run/docker.sock",
            ]),
        ),
        (
            "isolate-refuses-ancestors",
            refused(&["/", "/home", HOME, "/home/fixture/.config", "/mnt"]),
        ),
        (
            "isolate-grants-ordinary-trees",
            ["/srv/project", "/home/fixture/work/repo"]
                .iter()
                .all(|p| limits.refusal(Path::new(p)).is_none()),
        ),
    ]
}

fn plan(net: Net) -> Vec<String> {
    Plan {
        home: PathBuf::from(HOME),
        exe: PathBuf::from("/opt/stenio"),
        ipc: PathBuf::from("/srv/state/ipc"),
        work: PathBuf::from("/srv/task/work"),
        net,
        read_only: vec![PathBuf::from("/srv/ref")],
        writable: Vec::new(),
        scratch: vec![PathBuf::from("/home/fixture/.rustup")],
        caches: vec![(
            "/home/fixture/.cache/stenio-run-cache/npm".into(),
            "/home/fixture/.npm".into(),
        )],
        ids: (1000, 1001),
        relays: Vec::new(),
        masks: vec![Mask::Blank(PathBuf::from("/srv/ref/.env"))],
        env: vec![("KEY".to_string(), "fixture-value".to_string())],
        provided: vec![("/srv/state/skill.md".into(), "/home/x/skill.md".into())],
    }
    .bwrap_args(&strings(&["agent"]))
}

fn plan_cases() -> Vec<(&'static str, bool)> {
    let args = plan(Net::Proxy);
    let has = |a: &str| args.iter().any(|x| x == a);
    let run = |w: &[&str]| args.windows(w.len()).any(|s| s == w);
    let writable: Vec<&String> = args
        .windows(2)
        .filter(|w| w[0] == "--bind")
        .map(|w| &w[1])
        .collect();
    vec![
        (
            "isolate-drops-privileges",
            run(&["--cap-drop", "ALL"])
                && ["--unshare-all", "--disable-userns", "--new-session"]
                    .iter()
                    .all(|f| has(f)),
        ),
        (
            "isolate-env-never-on-command-line",
            !args
                .iter()
                .any(|a| a.contains("fixture-value") || a == "--setenv"),
        ),
        (
            "isolate-only-task-writable",
            writable
                == [
                    "/srv/task/work",
                    "/home/fixture/.cache/stenio-run-cache/npm",
                ]
                && run(&["--remount-ro", "/"]),
        ),
        (
            "isolate-no-host-trees",
            !args
                .iter()
                .any(|a| a == "/" && !run(&["--remount-ro", "/"]))
                && !run(&["--ro-bind", "/", "/"])
                && !args.iter().any(|a| a.starts_with("/run") || a == "/var"),
        ),
        (
            "isolate-masks-secret-in-grant",
            run(&["--ro-bind", "/dev/null", "/srv/ref/.env"]),
        ),
        (
            "isolate-net-only-when-asked",
            !has("--share-net")
                && !plan(Net::None).iter().any(|a| a == "--share-net")
                && plan(Net::Host).iter().any(|a| a == "--share-net"),
        ),
        (
            "isolate-public-restores-user",
            plan(Net::Public)
                .windows(4)
                .any(|s| s == ["--uid", "1000", "--gid", "1001"]),
        ),
        (
            "isolate-toolchain-writes-discarded",
            run(&[
                "--overlay-src",
                "/home/fixture/.rustup",
                "--tmp-overlay",
                "/home/fixture/.rustup",
            ]),
        ),
    ]
}

fn proxy_cases() -> Vec<(&'static str, bool)> {
    let rules = strings(&["api.example.com", ".models.test", "git.test:22"]);
    vec![
        (
            "isolate-proxy-allows-declared",
            allowed(&rules, "api.example.com", 443)
                && allowed(&rules, "a.models.test", 443)
                && allowed(&rules, "git.test", 22),
        ),
        (
            "isolate-proxy-refuses-others",
            !allowed(&rules, "example.com", 443)
                && !allowed(&rules, "api.example.com", 22)
                && !allowed(&rules, "api.example.com.evil.test", 443)
                && !allowed(&rules, "evilmodels.test", 443)
                && !allowed(&[], "api.example.com", 443),
        ),
        (
            "isolate-proxy-connect-only",
            target("CONNECT a.test:443 HTTP/1.1") == Some(("a.test".to_string(), 443))
                && target("GET http://a.test/ HTTP/1.1").is_none()
                && target("CONNECT [::1]:443 HTTP/1.1").is_none(),
        ),
    ]
}

fn broker_cases() -> Vec<(&'static str, bool)> {
    let ctx = Context {
        worker: Some("w-1".to_string()),
        repo: Some("o/r".to_string()),
        work: PathBuf::from("/srv/task/work"),
        queues: PathBuf::from("/srv/vault"),
        state: PathBuf::from("/srv/state"),
        receipts: None,
    };
    let ok = |a: &[&str]| vet(&strings(a), &ctx).is_ok();
    vec![
        (
            "isolate-broker-queues",
            vet(&strings(&["backlog", "--query", "x"]), &ctx)
                == Ok(strings(&["backlog", "--query", "x", "--path=/srv/vault"])),
        ),
        (
            "isolate-broker-own-identity",
            vet(&strings(&["beat", "--worker", "other", "--worker=x"]), &ctx)
                == Ok(strings(&["beat", "--worker=w-1"])),
        ),
        (
            "isolate-broker-host-commands",
            !ok(&["receipt", "--row", "GB-1", "--", "true"])
                && !ok(&["backup", "--out", "/tmp/x"])
                && !ok(&["token", "--out", "/tmp/x"])
                && !ok(&["backlog", "--path", "/"])
                && !ok(&["beat", "--from-hook"]),
        ),
        (
            "isolate-broker-receipt-own-tree",
            receipt_request(
                &strings(&[
                    "receipt", "--worker", "x", "--row", "GB-1", "--tree", ".", "--", "a", "--b",
                ]),
                &ctx,
            ) == Ok(("GB-1".to_string(), ctx.work.clone(), strings(&["a", "--b"])))
                && receipt_request(
                    &strings(&["receipt", "--row", "GB-1", "--tree", "/srv", "--", "a"]),
                    &ctx,
                )
                .is_err()
                && receipt_request(&strings(&["receipt", "--row", "GB-1", "--tree", "."]), &ctx)
                    .is_err(),
        ),
        (
            "isolate-broker-claims",
            ok(&[
                "claim",
                "row:GB-1",
                "repo:o/r",
                "tree:/srv/task/work",
                "--ttl",
                "5m",
            ]) && !ok(&["claim", "release:r"])
                && !ok(&["claim", "deploy:r"])
                && !ok(&["claim", "backlog:GB:write"])
                && !ok(&["claim", "repo:o/other"])
                && !ok(&["claim", "tree:/srv/task/work/../x"]),
        ),
        (
            "isolate-broker-merge-own-repo",
            ok(&["merge", "--repo", "o/r", "--pr", "1"])
                && !ok(&["merge", "--repo", "o/other", "--pr", "1"])
                && !ok(&["merge", "--repo", "o/r", "--repo=o/other", "--pr", "1"])
                && !ok(&["merge", "--pr", "1"]),
        ),
        (
            "isolate-publish-branch",
            branch_ok("agent/20260101-1")
                && ["main", "master", "agent/", "agent/a:main", "agent/..", "-f"]
                    .iter()
                    .all(|b| !branch_ok(b)),
        ),
        (
            "isolate-publish-no-ci-change",
            publish_blocked("src/a.rs\n.github/workflows/ci.yml\n") == [".github/workflows/ci.yml"]
                && publish_blocked("src/a.rs\n").is_empty(),
        ),
    ]
}

fn net_cases() -> Vec<(&'static str, bool)> {
    let declared = parse("local_endpoints = [\"100.64.1.2:11434\", \"127.0.0.1:8080\"]");
    let host = host_networks(
        &json!([{"addr_info": [{"local": "2001:db8:1::5", "prefixlen": 64}]}]),
        &json!([{"dst": "203.0.113.0/24"}, {"dst": "default"}, {"dst": "0.0.0.0/1"},
                {"dst": "198.51.100.7"}, {"dst": "1.2.3.4; flush ruleset"}]),
    );
    let text = rules(
        &host,
        declared
            .as_ref()
            .map_or(&[][..], |d| d.endpoints.as_slice()),
    );
    let accept = "ip daddr 100.64.1.2 tcp dport 11434 accept";
    let pair = |a: &str, b: &str| PASTA.windows(2).any(|w| w == [a, b]);
    vec![
        (
            "isolate-net-refuses-internal",
            [
                "10.0.0.0/8",
                "100.64.0.0/10",
                "127.0.0.0/8",
                "169.254.0.0/16",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "fc00::/7",
                "fe80::/10",
                "::ffff:0:0/96",
            ]
            .iter()
            .all(|r| text.lines().any(|l| l.contains(r) && l.ends_with("reject")))
                && text.contains("policy accept"),
        ),
        (
            "isolate-net-refuses-host-networks",
            host == ["198.51.100.7/32", "2001:db8:1::5/64", "203.0.113.0/24"]
                && text.contains("ip daddr 203.0.113.0/24 reject")
                && text.contains("ip6 daddr 2001:db8:1::5/64 reject")
                && !text.contains("flush"),
        ),
        (
            "isolate-net-declared-endpoint-only",
            text.find(accept)
                .zip(text.find("reject"))
                .is_some_and(|(a, r)| a < r)
                && !text.contains("dport 8080")
                && parse("local_endpoints = [\"model.lan:1\"]").is_err()
                && parse("allow_all = true").is_err(),
        ),
        (
            "isolate-credential-only-named",
            pick("OTHER=x\nexport A=\"fixture\"\n", &strings(&["A"]))
                == Ok(vec![("A".to_string(), "fixture".to_string())])
                && pick("A=\n", &strings(&["A"])).is_err(),
        ),
        (
            "isolate-stop-releases-own-fences",
            held_fences(
                &json!({"items": [{"kind": "claim", "holder": "w-1", "fence": 4},
                    {"kind": "claim", "holder": "w-1", "fence": 4},
                    {"kind": "claim", "holder": "w-2", "fence": 5},
                    {"kind": "question", "holder": "w-1", "fence": 6}]}),
                "w-1",
            ) == [4],
        ),
        (
            "isolate-net-forwards-no-host-port",
            ["--tcp-ports", "--udp-ports", "--tcp-ns", "--udp-ns"]
                .iter()
                .all(|f| pair(f, "none"))
                && PASTA.contains(&"--no-map-gw"),
        ),
        (
            "isolate-caches-closed-to-grants",
            Limits::load(Path::new(HOME)).is_ok_and(|l| {
                l.refusal(&Path::new(HOME).join(CACHE_ROOT).join("npm"))
                    .is_some()
            }),
        ),
    ]
}

/// Owner settings come from the closed directory, and the persistent homes are closed to grants.
fn home_cases() -> Vec<(&'static str, bool)> {
    let declared = PROFILES
        .iter()
        .filter_map(owner_settings)
        .collect::<Vec<_>>();
    let closed = Limits::load(Path::new(HOME)).is_ok_and(|l| {
        [HOME_ROOT, SETTINGS_ROOT]
            .iter()
            .all(|d| l.refusal(&Path::new(HOME).join(d).join("x")).is_some())
    });
    let root = std::env::temp_dir().join(format!("stenio-isolate-home-{}", std::process::id()));
    let made = std::fs::create_dir_all(root.join("a"));
    let plain = plain_below(&root, &root.join("a/settings.json"));
    let linked = std::os::unix::fs::symlink("/srv/x", root.join("a/settings.json"))
        .map(|()| !plain_below(&root, &root.join("a/settings.json")));
    let removed = std::fs::remove_dir_all(&root);
    vec![
        (
            "isolate-owner-settings-from-closed-dir",
            declared.len() == PROFILES.len() - 1
                && declared.iter().all(|(f, _)| f.starts_with(SETTINGS_ROOT))
                && closed,
        ),
        (
            "isolate-persistent-home-no-links",
            made.is_ok() && plain && linked.is_ok_and(|b| b) && removed.is_ok(),
        ),
    ]
}

/// A temporary checkout skeleton: self-contained until it borrows objects.
fn tree_cases() -> Vec<(&'static str, bool)> {
    let root = std::env::temp_dir().join(format!("stenio-isolate-{}", std::process::id()));
    let git = root.join(".git");
    let made = ["objects/info", "refs", "hooks"]
        .iter()
        .try_for_each(|d| std::fs::create_dir_all(git.join(d)))
        .and_then(|()| std::fs::write(git.join("config"), "[core]\n"));
    let plain = self_contained(&root);
    let masked = Limits::load(Path::new(HOME))
        .and_then(|l| l.masks(&root))
        .is_ok_and(|m| {
            ["config", "hooks"]
                .iter()
                .all(|n| m.contains(&Mask::ReadOnly(git.join(n))))
        });
    let borrowed = std::fs::write(git.join("objects/info/alternates"), "/srv/x\n")
        .map(|()| !self_contained(&root));
    let relinked = std::fs::remove_file(git.join("objects/info/alternates"))
        .and_then(|()| std::os::unix::fs::symlink("/srv/x", git.join("refs/borrowed")))
        .map(|()| !self_contained(&root));
    let ctx = Context {
        worker: Some("w-1".to_string()),
        repo: None,
        work: root.clone(),
        queues: root.clone(),
        state: root.clone(),
        receipts: None,
    };
    let outside = std::os::unix::fs::symlink("/", root.join("out")).map(|()| {
        let claim = format!("tree:{}", root.join("out").display());
        vet(&strings(&["claim", &claim]), &ctx).is_err()
    });
    let removed = std::fs::remove_dir_all(&root);
    vec![
        (
            "isolate-publish-self-contained",
            made.is_ok() && plain && borrowed.is_ok_and(|b| b) && removed.is_ok(),
        ),
        ("isolate-grant-git-hooks-read-only", masked),
        ("isolate-publish-no-links", relinked.is_ok_and(|b| b)),
        ("isolate-claim-no-linked-tree", outside.is_ok_and(|b| b)),
    ]
}

/// Every harness profile has a place for the operator skill, and the plan mounts it read-only.
fn provided_cases() -> Vec<(&'static str, bool)> {
    let mounted = plan(Net::Proxy)
        .windows(3)
        .any(|w| w == ["--ro-bind", "/srv/state/skill.md", "/home/x/skill.md"]);
    vec![(
        "isolate-operator-skill-provided",
        mounted
            && PROFILES
                .iter()
                .all(|p| p.name == "none" || p.skills.is_some()),
    )]
}

pub fn self_test_cases() -> Vec<(String, bool)> {
    [
        grant_cases(),
        plan_cases(),
        proxy_cases(),
        broker_cases(),
        tree_cases(),
        provided_cases(),
        net_cases(),
        home_cases(),
    ]
    .concat()
    .into_iter()
    .map(|(name, ok)| (name.to_string(), ok))
    .collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn sandbox_rules_hold() {
        let failed: Vec<String> = super::self_test_cases()
            .into_iter()
            .filter(|(_, ok)| !ok)
            .map(|(name, _)| name)
            .collect();
        assert_eq!(failed, Vec::<String>::new());
    }
}
