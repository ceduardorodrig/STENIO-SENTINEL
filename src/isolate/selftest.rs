//! Offline fixtures of the sandbox rules (no bubblewrap needed); `stenio run probe` is the proof
//! on a real host.

use super::broker::{Context, branch_ok, publish_blocked, receipt_request, self_contained, vet};
use super::held_fences;
use super::net::{Internal, PASTA, grant, host_networks, parse, pick, reach, rules};
use super::page_holds_claim;
use super::plan::{
    CACHE_ROOT, HOME_ROOT, Limits, Mask, Net, PROFILES, Plan, SETTINGS_ROOT, owner_settings,
    plain_below,
};
use super::proxy::{allowed, read_request, target};
use crate::backlog::{NetworkProfile, network_profile};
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

fn plan_with(
    net: Net,
    relays: Vec<super::net::Relay>,
    writable_provided: Vec<(PathBuf, PathBuf)>,
) -> Vec<String> {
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
        relays,
        masks: vec![Mask::Blank(PathBuf::from("/srv/ref/.env"))],
        env: vec![("KEY".to_string(), "fixture-value".to_string())],
        provided: vec![("/srv/state/skill.md".into(), "/home/x/skill.md".into())],
        writable_provided,
    }
    .bwrap_args(&strings(&["agent"]))
}

fn plan(net: Net, relays: Vec<super::net::Relay>) -> Vec<String> {
    plan_with(net, relays, Vec::new())
}

fn plan_cases() -> Vec<(&'static str, bool)> {
    let args = plan(Net::Proxy, Vec::new());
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
                && !plan(Net::None, Vec::new())
                    .iter()
                    .any(|a| a == "--share-net")
                && plan(Net::Host, Vec::new())
                    .iter()
                    .any(|a| a == "--share-net"),
        ),
        (
            "isolate-public-restores-user",
            plan(Net::Public, Vec::new())
                .windows(4)
                .any(|s| s == ["--uid", "1000", "--gid", "1001"]),
        ),
        (
            // A declared endpoint is offered on the loopback of the sandbox: the forwarder is
            // started before the command and maps each relayed port.
            "isolate-relays-reach-the-sandbox-loopback",
            plan(
                Net::Public,
                vec![
                    super::net::Relay {
                        endpoint: "127.0.0.1:8080"
                            .parse()
                            .unwrap_or_else(|_| std::net::SocketAddr::from(([127, 0, 0, 1], 8080))),
                        read_only: false,
                    },
                    super::net::Relay {
                        endpoint: "192.0.2.10:9090".parse().unwrap_or_else(|_| {
                            std::net::SocketAddr::from(([192, 0, 2, 10], 9090))
                        }),
                        read_only: true,
                    },
                ],
            )
            .windows(3)
            .any(|w| w == ["inner", "--relay", "8080"])
                && plan(
                    Net::Public,
                    vec![super::net::Relay {
                        endpoint: "192.0.2.10:9090".parse().unwrap_or_else(|_| {
                            std::net::SocketAddr::from(([192, 0, 2, 10], 9090))
                        }),
                        read_only: true,
                    }],
                )
                .windows(3)
                .any(|w| w == ["inner", "--relay", "9090"]),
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
        network: NetworkProfile::Code,
        receipts: None,
        publish_check: None,
        published: std::sync::Arc::default(),
    };
    let ok = |a: &[&str]| vet(&strings(a), &ctx).is_ok();
    let infra = Context {
        network: NetworkProfile::Infrastructure,
        ..ctx.clone()
    };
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
            "isolate-broker-claim-queue-profile",
            // The profile is re-checked on every claim: an infrastructure run may not claim a
            // code-queue row, and a code run may not hold an infrastructure row.
            vet(&strings(&["claim", "row:GB-1"]), &infra).is_err()
                && vet(&strings(&["claim", "row:HB-2"]), &infra).is_ok()
                && vet(&strings(&["claim", "row:GB-1"]), &ctx).is_ok()
                && vet(&strings(&["claim", "row:HB-2"]), &ctx).is_err(),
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

    // The declared internal endpoints: `.0` is read-only (the default), `.1` is writable.
    let internal = parse(
        "[[internal_endpoint]]\nhost = \"10.1.2.10\"\nport = 9090\n\n\
         [[internal_endpoint]]\nhost = \"10.1.2.11\"\nport = 9091\nread_only = false\n",
    );
    let endpoints = internal
        .as_ref()
        .map(|d| d.internal.clone())
        .unwrap_or_default();
    let model = declared
        .as_ref()
        .map(|d| d.endpoints.clone())
        .unwrap_or_default();
    let code = reach(NetworkProfile::Code, &model, &endpoints);
    let infra = reach(NetworkProfile::Infrastructure, &model, &endpoints);
    let absent = reach(NetworkProfile::Infrastructure, &model, &[]);
    let closed = reach(NetworkProfile::Code, &model, &[]);
    let addr = |ip: &str, port: u16| -> std::net::SocketAddr {
        format!("{ip}:{port}")
            .parse()
            .unwrap_or_else(|_| std::net::SocketAddr::from(([0, 0, 0, 0], 0)))
    };
    let relayed = |r: &super::net::Reach, ip: &str, port: u16, read_only: bool| {
        r.relays
            .iter()
            .any(|x| x.endpoint == addr(ip, port) && x.read_only == read_only)
    };
    let ip = |text: &str| -> std::net::IpAddr {
        text.parse()
            .unwrap_or_else(|_| std::net::Ipv4Addr::LOCALHOST.into())
    };
    let collides = reach(
        NetworkProfile::Infrastructure,
        &[],
        &[
            Internal {
                host: ip("10.1.2.20"),
                port: 9092,
                read_only: true,
            },
            Internal {
                host: ip("10.1.2.21"),
                port: 9092,
                read_only: true,
            },
        ],
    )
    .is_err();
    let privileged = reach(
        NetworkProfile::Infrastructure,
        &[],
        &[Internal {
            host: ip("10.1.2.22"),
            port: 80,
            read_only: true,
        }],
    )
    .is_err();
    // A read-only endpoint on a public address would be reached directly, in front of the relay:
    // it is refused; a writable public endpoint is explicit and stays allowed.
    let public_read_only =
        parse("[[internal_endpoint]]\nhost = \"1.1.1.1\"\nport = 9090\nread_only = true\n")
            .is_err()
            && parse("[[internal_endpoint]]\nhost = \"1.1.1.1\"\nport = 9090\nread_only = false\n")
                .is_ok()
            && reach(
                NetworkProfile::Infrastructure,
                &[],
                &[Internal {
                    host: ip("1.1.1.1"),
                    port: 9090,
                    read_only: true,
                }],
            )
            .is_err()
            && reach(
                NetworkProfile::Infrastructure,
                &[],
                &[Internal {
                    host: ip("1.1.1.1"),
                    port: 9090,
                    read_only: false,
                }],
            )
            .is_ok();
    // The network profile of a run: the infrastructure one needs the ledger and a row that is
    // still open in the active queue; a missing, closed or unknown row stays closed.
    let grants = (|| -> std::io::Result<bool> {
        let root = std::env::temp_dir().join(format!("stenio-net-grant-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let head = "| ID | Item | Ref | Sev | State | Origin | Recurrence |\n\
                    |---|---|---|---|---|---|---|\n";
        let files = [
            (
                "mnemocine/backlog.md",
                "| **HB-001** | **a** | — | 🟢 | open | o | — |\n\
                 | **HB-002** | **b** | — | 🟢 | resolved | o | — |\n",
            ),
            (
                "governance/backlog.md",
                "| **GB-001** | **c** | — | 🟢 | open | o | — |\n",
            ),
        ];
        for (rel, rows) in files {
            let path = root.join(rel);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(path, format!("{head}{rows}"))?;
        }
        let kept = grant(Some("HB-001"), false, &root).is_ok()
            && grant(Some("hb-1"), false, &root).is_ok()
            && grant(Some("HB-001"), true, &root).is_err()
            && grant(Some("HB-999999"), false, &root).is_err()
            && grant(Some("HB-002"), false, &root).is_err()
            && grant(Some("GB-001"), true, &root).is_ok();
        let _ = std::fs::remove_dir_all(&root);
        Ok(kept)
    })()
    .unwrap_or(false);
    let read = |head: &str| read_request(head).is_some();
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
            // A code row keeps the shipped policy: the owner's infrastructure declarations do
            // not exist for it, so the two calls are the same run.
            "isolate-net-code-queue-ignores-declarations",
            code.as_ref().is_ok_and(|r| {
                !r.accept.contains(&addr("10.1.2.10", 9090))
                    && !r.accept.contains(&addr("10.1.2.11", 9091))
                    && !relayed(r, "10.1.2.10", 9090, true)
                    && r.accept.contains(&addr("100.64.1.2", 11434))
            }) && code.as_ref().ok() == closed.as_ref().ok(),
        ),
        (
            // Infrastructure adds only what was declared: the read-only one on the loopback,
            // the writable one in the packet filter, and nothing else internal.
            "isolate-net-infrastructure-declared-only",
            infra.as_ref().is_ok_and(|r| {
                r.accept.contains(&addr("10.1.2.11", 9091))
                    && !r.accept.contains(&addr("10.1.2.10", 9090))
                    && relayed(r, "10.1.2.10", 9090, true)
                    && relayed(r, "127.0.0.1", 8080, false)
                    && !r.accept.contains(&addr("10.1.2.12", 9093))
            }),
        ),
        ("isolate-net-no-declaration-unchanged", absent == closed),
        (
            // Read-only is enforced by the relay, not promised: only a plain HTTP read passes.
            "isolate-net-read-only-methods",
            read("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
                && read("HEAD / HTTP/1.1\r\n\r\n")
                && read("OPTIONS * HTTP/1.1\r\n\r\n")
                && !read("POST / HTTP/1.1\r\nContent-Length: 0\r\n\r\n")
                && !read("PUT / HTTP/1.1\r\n\r\n")
                && !read("DELETE / HTTP/1.1\r\n\r\n")
                && !read("PATCH / HTTP/1.1\r\n\r\n")
                && !read("GET / HTTP/1.1\r\nContent-Length: 5\r\n\r\n")
                && !read("GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n")
                && !read("GET / HTTP/1.1\r\nUpgrade: websocket\r\n\r\n")
                && !read("\u{16}\u{3}\u{1}\u{0}\u{a5}")
                && !read(""),
        ),
        ("isolate-net-read-only-relay-rules", collides && privileged),
        (
            // A read-only endpoint on a public address cannot be enforced by the relay: the
            // sandbox would reach it directly. The declaration is refused, not promised.
            "isolate-net-read-only-public-refused",
            public_read_only,
        ),
        (
            // The infrastructure profile needs the ledger and a row that exists and is open in
            // the queue; a missing, closed or unknown row gets the code profile (and a refusal).
            "isolate-run-infrastructure-needs-open-row",
            grants,
        ),
        (
            "isolate-net-internal-declaration",
            internal.as_ref().is_ok_and(|d| {
                d.internal.len() == 2
                    && d.internal[0].read_only
                    && !d.internal[1].read_only
                    && d.internal[0].port == 9090
            }) && parse("[[internal_endpoint]]\nhost = \"model.lan\"\nport = 9\n").is_err()
                && parse("[[internal_endpoint]]\nhost = \"192.0.2.30\"\nport = 0\n").is_err()
                && parse(
                    "[[internal_endpoint]]\nhost = \"192.0.2.30\"\nport = 9\nwritable = true\n",
                )
                .is_err(),
        ),
        (
            // The queue of the row decides; an unknown prefix and no row keep the closed policy.
            "isolate-queue-network-profile",
            network_profile(Some("HB-001")) == NetworkProfile::Infrastructure
                && network_profile(Some("hb-001")) == NetworkProfile::Infrastructure
                && network_profile(Some("GB-001")) == NetworkProfile::Code
                && network_profile(Some("MB-001")) == NetworkProfile::Code
                && network_profile(Some("XX-001")) == NetworkProfile::Code
                && network_profile(None) == NetworkProfile::Code,
        ),
        (
            "isolate-credential-only-named",
            pick("OTHER=x\nexport A=\"fixture\"\n", &strings(&["A"]))
                == Ok(vec![("A".to_string(), "fixture".to_string())])
                && pick("A=\n", &strings(&["A"])).is_err(),
        ),
        (
            "isolate-live-row-claim-page",
            page_holds_claim(
                &json!({"items": [{"kind": "claim", "holder": "w-1", "fence": 7,
                    "resource": "row:HB-001"}]}),
                "w-1",
                7,
                "row:HB-001",
            ) && !page_holds_claim(
                &json!({"items": [{"kind": "claim", "holder": "w-1", "fence": 7,
                    "resource": "row:HB-001"}]}),
                "w-2",
                7,
                "row:HB-001",
            ) && !page_holds_claim(
                &json!({"items": [{"kind": "claim", "holder": "w-1", "fence": 7,
                    "resource": "row:HB-001"}]}),
                "w-1",
                8,
                "row:HB-001",
            ) && !page_holds_claim(
                &json!({"items": [{"kind": "claim", "holder": "w-1", "fence": 7,
                    "resource": "row:HB-001"}]}),
                "w-1",
                7,
                "row:HB-002",
            ) && !page_holds_claim(&json!({"items": []}), "w-1", 7, "row:HB-001"),
        ),
        (
            "isolate-stop-releases-own-fences",
            // Every claim of the worker is collected, whatever its resource (repo:, tree:, row:,
            // branch:) and fence, and no claim of another worker is (GB-523).
            held_fences(
                &json!({"items": [{"kind": "claim", "holder": "w-1", "fence": 4,
                        "resource": "row:GB-001"},
                    {"kind": "claim", "holder": "w-1", "fence": 4,
                        "resource": "tree:/srv/task/work"},
                    {"kind": "claim", "holder": "w-1", "fence": 9,
                        "resource": "repo:o/n"},
                    {"kind": "claim", "holder": "w-2", "fence": 5,
                        "resource": "repo:o/n"},
                    {"kind": "question", "holder": "w-1", "fence": 6}]}),
                "w-1",
            ) == [4, 9],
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
        network: NetworkProfile::Code,
        receipts: None,
        publish_check: None,
        published: std::sync::Arc::default(),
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
    let mounted = plan(Net::Proxy, Vec::new())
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

/// Hermes refreshes its token: the sandbox gets a writable copy, never a writable host file.
fn credential_cases() -> Vec<(&'static str, bool)> {
    let host = "/home/fixture/.hermes/auth.json";
    let copy = "/srv/state/credentials/.hermes/auth.json";
    let args = plan_with(
        Net::Proxy,
        Vec::new(),
        vec![(PathBuf::from(copy), PathBuf::from(host))],
    );
    let bind = |src: &str, dst: &str| {
        args.windows(3)
            .any(|w| w[0] == "--bind" && w[1] == src && w[2] == dst)
    };
    let flags = |flag: &str, src: &str| args.windows(3).any(|w| w[0] == flag && w[1] == src);
    let hermes = super::plan::profile("hermes");
    let read_only = ["opencode", "claude-code", "antigravity", "none"]
        .iter()
        .filter_map(|name| super::plan::profile(name))
        .all(|p| p.refreshed_credentials.is_empty());
    vec![
        (
            "isolate-hermes-credential-writable-copy",
            bind(copy, host)
                && !bind(host, host)
                && !flags("--bind", host)
                && !flags("--ro-bind", host),
        ),
        (
            "isolate-hermes-refreshed-credential",
            hermes.is_some_and(|p| {
                p.credentials.len() == 1
                    && p.credentials[0] == ".hermes/auth.json"
                    && p.refreshed_credentials.len() == 1
                    && p.refreshed_credentials[0] == ".hermes/auth.json"
            }) && read_only,
        ),
    ]
}

pub fn self_test_cases() -> Vec<(String, bool)> {
    [
        grant_cases(),
        plan_cases(),
        proxy_cases(),
        broker_cases(),
        tree_cases(),
        provided_cases(),
        credential_cases(),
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
