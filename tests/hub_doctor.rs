//! `stenio hub doctor` against a real binary: the wrong key is named, the token file's mode is
//! reported without its content, and a rejected credential is not confused with an absent server.

#[path = "../src/scratch_dir.rs"]
mod scratch;

use serde_json::Value;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::thread::JoinHandle;

type Fallible = Result<(), Box<dyn std::error::Error>>;
type Made<T> = Result<T, Box<dyn std::error::Error>>;

struct Fixture {
    root: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl Fixture {
    fn new(label: &str) -> Made<Self> {
        let root =
            scratch::scratch_dir(&format!("stenio-doctor-{label}")).expect("scratch directory");
        fs::create_dir_all(root.join("home/.config/stenio"))?;
        Ok(Self { root })
    }

    fn config(&self) -> PathBuf {
        self.root.join("home/.config/stenio/hub-remote.toml")
    }

    fn write_config(&self, text: &str) -> Fallible {
        fs::write(self.config(), text)?;
        Ok(())
    }

    /// A token file with the given mode and content.
    fn token(&self, mode: u32, text: &str) -> Made<PathBuf> {
        let path = self.root.join("home/.config/stenio/hub.token");
        fs::write(&path, text)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
        Ok(path)
    }

    fn doctor(&self, extra: &[&str]) -> Made<(i32, String, String)> {
        let out = Command::new(env!("CARGO_BIN_EXE_stenio"))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.root.join("home"))
            .env("XDG_CONFIG_HOME", self.root.join("home/.config"))
            .current_dir(&self.root)
            .args(["hub", "doctor"])
            .args(extra)
            .output()?;
        Ok((
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ))
    }
}

/// One HTTP answer, then the listener goes away. Nothing about the token is echoed back.
fn serve(status: &str, body: &str) -> Made<(String, JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let status = status.to_string();
    let body = body.to_string();
    let handle = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 8192];
            let _ = stream.read(&mut buf);
            let reply = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(reply.as_bytes());
            let _ = stream.flush();
        }
    });
    Ok((format!("http://{address}"), handle))
}

/// A loopback port with nobody listening.
fn closed_port() -> Made<String> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    drop(listener);
    Ok(format!("http://{address}"))
}

const TOKEN: &str = "9f3c1d7e5b2a4c6d8e0f1a3b5c7d9e2f";

#[test]
fn a_wrong_key_is_named_with_the_right_one() -> Fallible {
    let f = Fixture::new("typo")?;
    f.write_config(&format!(
        "url = \"{}\"\ntoken = \"{TOKEN}\"\n",
        closed_port()?
    ))?;
    let (code, out, _) = f.doctor(&[])?;
    assert_eq!(code, 3, "{out}");
    assert!(
        out.contains("`token` is not a key; write `token_file`"),
        "{out}"
    );
    assert!(out.contains("line 2"), "{out}");
    assert!(out.contains("token_file typo"), "{out}");
    assert!(out.contains("fix: set -l cfg"), "{out}");
    Ok(())
}

#[test]
fn a_world_readable_token_reports_its_mode() -> Fallible {
    let f = Fixture::new("mode")?;
    let token = f.token(0o644, TOKEN)?;
    f.write_config(&format!(
        "url = \"{}\"\nworker = \"w-1\"\ntoken_file = \"{}\"\n",
        closed_port()?,
        token.display()
    ))?;
    let (code, out, _) = f.doctor(&[])?;
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("mode 0644, must be 0600"), "{out}");
    assert!(out.contains("chmod 600"), "{out}");
    assert!(out.contains("server not attempted"), "{out}");
    assert!(!out.contains(TOKEN), "{out}");
    Ok(())
}

#[test]
fn rejected_credential_is_not_an_unreachable_server() -> Fallible {
    let rejected = Fixture::new("401")?;
    let token = rejected.token(0o600, TOKEN)?;
    let (url, handle) = serve("401 Unauthorized", "")?;
    rejected.write_config(&format!(
        "url = \"{url}\"\nworker = \"w-1\"\ntoken_file = \"{}\"\n",
        token.display()
    ))?;
    let (code, out, _) = rejected.doctor(&[])?;
    assert_eq!(code, 4, "{out}");
    assert!(out.contains("unauthorized (HTTP 401)"), "{out}");
    assert!(!out.contains("unreachable"), "{out}");
    let _ = handle.join();

    let absent = Fixture::new("away")?;
    let token = absent.token(0o600, TOKEN)?;
    absent.write_config(&format!(
        "url = \"{}\"\nworker = \"w-1\"\ntoken_file = \"{}\"\n",
        closed_port()?,
        token.display()
    ))?;
    let (code, out, _) = absent.doctor(&[])?;
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("server unreachable"), "{out}");
    assert!(!out.contains("unauthorized"), "{out}");
    Ok(())
}

#[test]
fn a_ready_client_reports_ok_and_never_prints_the_token() -> Fallible {
    let f = Fixture::new("ok")?;
    let token = f.token(0o600, TOKEN)?;
    let (url, handle) = serve("200 OK", "{\"exit\":0,\"body\":{\"ok\":true}}")?;
    f.write_config(&format!(
        "url = \"{url}\"\nworker = \"w-1\"\ntoken_file = \"{}\"\n",
        token.display()
    ))?;
    let (code, out, err) = f.doctor(&[])?;
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("server ok (HTTP 200)"), "{out}");
    assert!(out.contains("exit 0 (ready)"), "{out}");
    assert!(!out.contains(TOKEN), "{out}");
    assert!(!err.contains(TOKEN), "{err}");
    let _ = handle.join();
    Ok(())
}

#[test]
fn the_json_report_carries_the_same_verdict() -> Fallible {
    let f = Fixture::new("json")?;
    let token = f.token(0o600, TOKEN)?;
    let (url, handle) = serve("401 Unauthorized", "")?;
    f.write_config(&format!(
        "url = \"{url}\"\nworker = \"w-1\"\ntoken_file = \"{}\"\n",
        token.display()
    ))?;
    let (code, out, _) = f.doctor(&["--json"])?;
    assert_eq!(code, 4, "{out}");
    let value: Value = serde_json::from_str(out.trim())?;
    assert_eq!(value["exit"], 4);
    assert_eq!(value["server"]["state"], "unauthorized");
    assert_eq!(value["server"]["http_status"], 401);
    assert_eq!(value["token"]["mode"], "0600");
    assert!(!out.contains(TOKEN), "{out}");
    let _ = handle.join();
    Ok(())
}

#[test]
fn a_missing_declaration_is_reported_with_a_path() -> Fallible {
    let f = Fixture::new("missing")?;
    let (code, out, _) = f.doctor(&[])?;
    assert_eq!(code, 3, "{out}");
    assert!(out.contains(&f.config().display().to_string()), "{out}");
    assert!(out.contains("config"), "{out}");
    assert!(out.contains("missing"), "{out}");
    Ok(())
}

#[test]
fn an_explicit_file_is_inspected_in_place() -> Fallible {
    let f = Fixture::new("file")?;
    let other = f.root.join("elsewhere.toml");
    fs::write(&other, "url = \"http://127.0.0.1:1\"\ntoken = \"x\"\n")?;
    let (code, out, _) = f.doctor(&["--file", &other.display().to_string()])?;
    assert_eq!(code, 3, "{out}");
    assert!(out.contains(&other.display().to_string()), "{out}");
    assert!(out.contains("`token` is not a key"), "{out}");
    Ok(())
}

#[test]
fn the_config_path_is_used_as_given() -> Fallible {
    let f = Fixture::new("path")?;
    let token = f.token(0o600, TOKEN)?;
    f.write_config(&format!(
        "url = \"{}\"\nworker = \"w-1\"\ntoken_file = \"{}\"\n",
        closed_port()?,
        token.display()
    ))?;
    let (_, out, _) = f.doctor(&[])?;
    let shown = f.config().display().to_string();
    assert!(out.contains(&shown), "{out}");
    Ok(())
}

#[test]
fn a_config_is_only_a_config_when_it_parses() -> Fallible {
    let f = Fixture::new("toml")?;
    fs::write(f.config(), "url = \"http://127.0.0.1:1\"\ntoken = nope\n")?;
    let (code, out, _) = f.doctor(&[])?;
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("not valid TOML at line 2"), "{out}");
    assert!(
        out.contains("'token_file = \"~/.config/stenio/hub.token\"'"),
        "{out}"
    );
    Ok(())
}
