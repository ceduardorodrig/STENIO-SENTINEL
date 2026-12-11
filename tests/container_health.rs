//! GB-847 (`HOST-CONTAINER-HEALTHCHECK-LOOP`): end-to-end fixture tests and mutation proofs.
//!
//! Exercises the compiled binary completely offline using `--input` fixtures and a fake `ssh`
//! binary on `PATH` so nothing touches the host Docker daemon or network.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Scratch {
    dir: PathBuf,
}

impl Scratch {
    fn create(tag: &str) -> std::io::Result<Self> {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("stenio-gb847-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("bin"))?;
        Ok(Self { dir })
    }

    fn put(&self, rel: &str, text: &str) -> std::io::Result<PathBuf> {
        let full = self.dir.join(rel);
        if let Some(p) = full.parent() {
            fs::create_dir_all(p)?;
        }
        fs::write(&full, text)?;
        Ok(full)
    }

    fn install_stub_ssh(&self) -> std::io::Result<()> {
        fs::create_dir_all(self.dir.join("stub"))?;
        let log_file = self.dir.join("ssh.log");
        let stub_dir = self.dir.join("stub");
        let body = format!(
            "#!/bin/sh\nset -eu\ntarget=\"\"\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    -o) shift 2 ;;\n    -*) shift ;;\n    *) target=\"$1\"; break ;;\n  esac\ndone\nprintf '%s\\n' \"$target\" >> '{}'\nfile='{}/'\"$target\".txt\nif [ -f \"$file\" ]; then\n  cat \"$file\"\n  exit 0\nfi\necho \"connection refused: $target\" >&2\nexit 255\n",
            log_file.display(),
            stub_dir.display()
        );
        let bin = self.dir.join("bin/ssh");
        fs::write(&bin, body)?;
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755))?;
        Ok(())
    }

    fn host_reply(&self, host: &str, reply: &str) -> std::io::Result<()> {
        self.put(&format!("stub/{host}.txt"), reply)?;
        Ok(())
    }

    fn ssh_log(&self) -> String {
        fs::read_to_string(self.dir.join("ssh.log")).unwrap_or_default()
    }

    fn exec(&self, args: &[&str]) -> std::io::Result<Output> {
        let orig_path = std::env::var("PATH").unwrap_or_default();
        Command::new(env!("CARGO_BIN_EXE_stenio"))
            .args(args)
            .env(
                "PATH",
                format!("{}:{orig_path}", self.dir.join("bin").display()),
            )
            .env_remove("STENIO_RUN_IPC")
            .env_remove("STENIO_LOCATIONS")
            .env_remove("STENIO_SOURCES")
            .current_dir(&self.dir)
            .output()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

const GLANCES_404_NDJSON: &str = r#"{"name":"/glances","status":"running","restart_count":0,"started_at":"2026-12-10T10:00:00Z","autoheal_label":"true","health":{"Status":"unhealthy","FailingStreak":4,"Log":[{"Start":"2026-12-10T10:02:00Z","End":"2026-12-10T10:02:01Z","ExitCode":22,"Output":"curl: (22) The requested URL returned error: 404 Not Found\n"}]}}"#;

const GLANCES_HEALTHY_NDJSON: &str = r#"{"name":"/glances","status":"running","restart_count":0,"started_at":"2026-12-10T10:00:00Z","autoheal_label":"true","health":{"Status":"healthy","FailingStreak":0,"Log":[{"Start":"2026-12-10T10:02:00Z","End":"2026-12-10T10:02:01Z","ExitCode":0,"Output":"OK\n"}]}}"#;

const HEALTHY_NGINX_NDJSON: &str = r#"{"name":"/nginx","status":"running","restart_count":0,"started_at":"2026-12-10T09:00:00Z","autoheal_label":"true","health":{"Status":"healthy","FailingStreak":0,"Log":[{"ExitCode":0,"Output":"200 OK"}]}}"#;

#[test]
fn input_fixture_reports_404_with_host_name_output_and_mutation_clears_it() -> TestResult {
    let s = Scratch::create("input-404")?;
    let bad_file = s.put(
        "inspect.json",
        r#"[
  {
    "Name": "/glances",
    "RestartCount": 0,
    "State": {
      "Status": "running",
      "StartedAt": "2026-12-10T10:00:00Z",
      "Health": {
        "Status": "unhealthy",
        "FailingStreak": 3,
        "Log": [
          {
            "Start": "2026-12-10T10:01:00Z",
            "End": "2026-12-10T10:01:01Z",
            "ExitCode": 22,
            "Output": "curl: (22) The requested URL returned error: 404 Not Found\n"
          }
        ]
      }
    },
    "Config": { "Labels": { "autoheal": "true" } }
  },
  {
    "Name": "/healthy-api",
    "RestartCount": 0,
    "State": {
      "Status": "running",
      "StartedAt": "2026-12-10T09:00:00Z",
      "Health": {
        "Status": "healthy",
        "FailingStreak": 0,
        "Log": [
          { "ExitCode": 0, "Output": "200 OK" }
        ]
      }
    },
    "Config": { "Labels": {} }
  }
]"#,
    )?;
    let input_arg = bad_file.to_string_lossy().into_owned();

    let out = s.exec(&[
        "hostops",
        "container-health",
        "--host",
        "psicopompo",
        "--input",
        &input_arg,
    ])?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "expected finding:\n{stdout}");
    assert!(
        stdout.contains("HOST-CONTAINER-HEALTHCHECK-LOOP"),
        "{stdout}"
    );
    assert!(stdout.contains("psicopompo/glances"), "{stdout}");
    assert!(stdout.contains("404 Not Found"), "{stdout}");
    assert!(
        !stdout.contains("healthy-api"),
        "healthy container must stay silent:\n{stdout}"
    );

    let json_out = s.exec(&[
        "hostops",
        "container-health",
        "--host",
        "psicopompo",
        "--input",
        &input_arg,
        "--json",
    ])?;
    assert_eq!(json_out.status.code(), Some(1));
    let parsed: serde_json::Value = serde_json::from_slice(&json_out.stdout)?;
    assert_eq!(parsed["checked"], 2);
    assert_eq!(parsed["findings"].as_array().map(Vec::len), Some(1));
    assert_eq!(parsed["findings"][0]["host"], "psicopompo");
    assert_eq!(parsed["findings"][0]["name"], "glances");
    assert!(
        parsed["findings"][0]["healthcheck_output"]
            .as_str()
            .is_some_and(|text| text.contains("404 Not Found"))
    );

    // Mutation proof: fix glances healthcheck to healthy 200 OK -> exit 0, zero findings.
    s.put(
        "inspect.json",
        &format!("{GLANCES_HEALTHY_NDJSON}\n{HEALTHY_NGINX_NDJSON}\n"),
    )?;
    let fixed = s.exec(&[
        "hostops",
        "container-health",
        "--host",
        "psicopompo",
        "--input",
        &input_arg,
    ])?;
    let fixed_out = String::from_utf8_lossy(&fixed.stdout);
    assert_eq!(
        fixed.status.code(),
        Some(0),
        "healthy fixture must pass:\n{fixed_out}"
    );
    assert!(
        !fixed_out.contains("WARN HOST-CONTAINER-HEALTHCHECK-LOOP"),
        "{fixed_out}"
    );
    Ok(())
}

#[test]
fn fleet_probe_catches_autoheal_loop_and_unhealthy_across_hosts() -> TestResult {
    let s = Scratch::create("fleet-ssh")?;
    s.install_stub_ssh()?;
    s.host_reply(
        "psicopompo",
        &format!("{GLANCES_404_NDJSON}\n{HEALTHY_NGINX_NDJSON}\n"),
    )?;
    s.host_reply(
        "kavure",
        concat!(
            r#"{"name":"/glances","status":"running","restart_count":0,"started_at":"2026-12-10T14:25:02Z","autoheal_label":"true","health":{"Status":"starting","FailingStreak":1,"Log":[{"ExitCode":22,"Output":"HTTP/1.1 404 Not Found"}]}}"#,
            "\n",
            "##autoheal|10-12-2026 14:20:01 Container /glances (a1b2c3) found to be unhealthy - Restarting container now\n",
            "##autoheal|10-12-2026 14:25:01 Container /glances (a1b2c3) found to be unhealthy - Restarting container now\n"
        ),
    )?;

    let out = s.exec(&[
        "hostops",
        "container-health",
        "--host",
        "psicopompo",
        "--host",
        "kavure",
    ])?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    assert!(stdout.contains("psicopompo/glances"), "{stdout}");
    assert!(stdout.contains("kavure/glances"), "{stdout}");
    assert!(stdout.contains("autoheal_restarts=2"), "{stdout}");
    assert!(stdout.contains("404 Not Found"), "{stdout}");
    assert!(!stdout.contains("nginx"), "{stdout}");

    // Mutation proof: both hosts healthy -> exit 0 and zero warnings.
    s.host_reply(
        "psicopompo",
        &format!("{GLANCES_HEALTHY_NDJSON}\n{HEALTHY_NGINX_NDJSON}\n"),
    )?;
    s.host_reply("kavure", &format!("{GLANCES_HEALTHY_NDJSON}\n"))?;
    let clean = s.exec(&[
        "hostops",
        "container-health",
        "--host",
        "psicopompo",
        "--host",
        "kavure",
    ])?;
    let clean_out = String::from_utf8_lossy(&clean.stdout);
    assert_eq!(clean.status.code(), Some(0), "{clean_out}");
    assert!(
        !clean_out.contains("WARN HOST-CONTAINER-HEALTHCHECK-LOOP"),
        "{clean_out}"
    );
    Ok(())
}

#[test]
fn pipeline_only_and_homelab_scope_are_report_only_and_offline_without_hosts() -> TestResult {
    let s = Scratch::create("pipeline")?;
    s.install_stub_ssh()?;
    s.put("mnemocine/note.md", "---\ntags: [homelab]\n---\n\n# Note\n")?;

    // Tree with no declared hosts never invokes ssh during --scope homelab.
    let offline = s.exec(&[
        "--scope",
        "homelab",
        "--compact",
        "--path",
        s.dir.to_str().unwrap_or("."),
    ])?;
    assert!(
        s.ssh_log().is_empty(),
        "must stay offline without declared hosts; calls: {}\nstderr: {}",
        s.ssh_log(),
        String::from_utf8_lossy(&offline.stderr)
    );

    // Declare one Docker host via sources.toml -> --only reports WARN with 404 output and exits 0 (report-only).
    s.put(
        "sources.toml",
        "[[source]]\nhost = \"node-hc\"\ntransport = \"ssh\"\nparser = \"docker_names\"\ncommand = \"docker ps\"\n",
    )?;
    s.host_reply(
        "node-hc",
        &format!("{GLANCES_404_NDJSON}\n{HEALTHY_NGINX_NDJSON}\n"),
    )?;

    let only_out = s.exec(&[
        "--only",
        "HOST-CONTAINER-HEALTHCHECK-LOOP",
        "--compact",
        "--path",
        s.dir.to_str().unwrap_or("."),
    ])?;
    let stdout = String::from_utf8_lossy(&only_out.stdout);
    assert_eq!(
        only_out.status.code(),
        Some(0),
        "report-only rule must exit 0:\n{stdout}\n{}",
        String::from_utf8_lossy(&only_out.stderr)
    );
    assert!(stdout.contains("[WARN]"), "{stdout}");
    assert!(
        stdout.contains("[HOST-CONTAINER-HEALTHCHECK-LOOP]"),
        "{stdout}"
    );
    assert!(stdout.contains("node-hc/glances"), "{stdout}");
    assert!(stdout.contains("404 Not Found"), "{stdout}");
    assert!(!stdout.contains("nginx"), "{stdout}");

    // Mutation proof: fix the container -> --only reports 0 findings.
    s.host_reply(
        "node-hc",
        &format!("{GLANCES_HEALTHY_NDJSON}\n{HEALTHY_NGINX_NDJSON}\n"),
    )?;
    let after = s.exec(&[
        "--only",
        "HOST-CONTAINER-HEALTHCHECK-LOOP",
        "--compact",
        "--path",
        s.dir.to_str().unwrap_or("."),
    ])?;
    let after_out = String::from_utf8_lossy(&after.stdout);
    assert_eq!(after.status.code(), Some(0), "{after_out}");
    assert!(
        !after_out.contains("HOST-CONTAINER-HEALTHCHECK-LOOP"),
        "healthy container must clear the finding:\n{after_out}"
    );
    Ok(())
}

#[test]
fn explain_documents_host_container_healthcheck_loop() -> TestResult {
    let s = Scratch::create("explain")?;
    let out = s.exec(&["--explain", "HOST-CONTAINER-HEALTHCHECK-LOOP"])?;
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("HOST-CONTAINER-HEALTHCHECK-LOOP"),
        "{stdout}"
    );
    assert!(stdout.contains("WARNING"), "{stdout}");
    Ok(())
}
