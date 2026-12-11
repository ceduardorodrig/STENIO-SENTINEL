use super::*;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};

const OLD: &str = r#"{"access":"fixture-1","refresh":"fixture-r"}"#;
const NEW: &str = r#"{"access":"fixture-2","refresh":"fixture-r"}"#;
const OTHER: &str = r#"{"access":"fixture-3","refresh":"fixture-r"}"#;

type Outcome = Result<(), Box<dyn std::error::Error>>;

struct Scratch(PathBuf);

impl Scratch {
    /// A home whose persistent antigravity directory holds a login and one session.
    fn new(name: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let home = std::env::temp_dir().join(format!("stenio-homes-{name}-{}", std::process::id()));
        if home.exists() {
            fs::remove_dir_all(&home)?;
        }
        let scratch = Scratch(home);
        fs::create_dir_all(scratch.store().join("brain/earlier/scratch"))?;
        fs::write(scratch.token(), OLD)?;
        fs::write(scratch.store().join("installation_id"), "fixture-install")?;
        fs::write(scratch.store().join("conversation_summaries.db"), "private")?;
        Ok(scratch)
    }

    fn root(&self) -> PathBuf {
        self.0.join(plan::HOME_ROOT).join("antigravity")
    }

    fn store(&self) -> PathBuf {
        self.root().join(".gemini_antigravity-cli")
    }

    fn token(&self) -> PathBuf {
        self.store().join("antigravity-oauth-token")
    }

    fn run(&self, id: &str) -> Result<HarnessHome, String> {
        let profile = plan::profile("antigravity").ok_or("no profile")?;
        open(profile, &self.0, id)?.ok_or_else(|| "no home".to_string())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(e) = fs::remove_dir_all(&self.0) {
            eprintln!("cannot remove {}: {e}", self.0.display());
        }
    }
}

fn dir_of(home: &HarnessHome) -> Result<PathBuf, &'static str> {
    home.mounts
        .first()
        .map(|(dir, _)| dir.clone())
        .ok_or("no mount")
}

fn names(dir: &Path) -> std::io::Result<Vec<String>> {
    let mut found = fs::read_dir(dir)?
        .map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()))
        .collect::<std::io::Result<Vec<_>>>()?;
    found.sort();
    Ok(found)
}

/// Atomically, as the harness writes its token.
fn refresh(dir: &Path, text: &str) -> std::io::Result<()> {
    let next = dir.join("token.tmp");
    fs::write(&next, text)?;
    fs::rename(next, dir.join("antigravity-oauth-token"))
}

#[test]
fn a_second_run_starts_while_the_first_holds_its_home() -> Outcome {
    let s = Scratch::new("second")?;
    let first = s.run("run-1")?;
    let second = s.run("run-2")?;
    let third = s.run("run-3")?;
    assert_eq!(dir_of(&first)?, s.store(), "the first run keeps the home");
    for run in [&second, &third] {
        let token = dir_of(run)?.join("antigravity-oauth-token");
        assert_eq!(fs::read_to_string(&token)?, OLD, "it can authenticate");
        assert_eq!(fs::metadata(&token)?.permissions().mode() & 0o777, 0o600);
        assert_eq!(run.mounts[0].1, first.mounts[0].1, "same place inside");
    }
    Ok(())
}

#[test]
fn no_run_is_given_a_directory_of_another() -> Outcome {
    let s = Scratch::new("apart")?;
    let first = s.run("run-1")?;
    let second = s.run("run-2")?;
    let third = s.run("run-3")?;
    let dirs = [dir_of(&first)?, dir_of(&second)?, dir_of(&third)?];
    for (a, one) in dirs.iter().enumerate() {
        for (b, other) in dirs.iter().enumerate() {
            assert!(a == b || !one.starts_with(other), "{one:?} in {other:?}");
        }
    }
    assert_eq!(
        names(&dirs[1])?,
        ["antigravity-oauth-token", "installation_id"],
        "the login and the identity, no session of anybody"
    );
    Ok(())
}

#[test]
fn a_private_home_is_removed_and_a_refreshed_login_kept() -> Outcome {
    let s = Scratch::new("kept")?;
    let _first = s.run("run-1")?;
    let second = s.run("run-2")?;
    let dir = dir_of(&second)?;
    refresh(&dir, NEW)?;
    assert_eq!(fs::read_to_string(s.token())?, OLD, "not before the end");
    drop(second);
    assert_eq!(fs::read_to_string(s.token())?, NEW);
    assert_eq!(fs::metadata(s.token())?.permissions().mode() & 0o777, 0o600);
    assert!(!s.root().join("runs/run-2").exists(), "no copy is left");
    Ok(())
}

#[test]
fn a_login_refreshed_by_somebody_else_is_not_overwritten() -> Outcome {
    let s = Scratch::new("newer")?;
    let _first = s.run("run-1")?;
    let second = s.run("run-2")?;
    refresh(&dir_of(&second)?, NEW)?;
    refresh(&s.store(), OTHER)?;
    drop(second);
    assert_eq!(fs::read_to_string(s.token())?, OTHER);
    // A logout of the owner of the home is not undone either.
    let third = s.run("run-3")?;
    refresh(&dir_of(&third)?, NEW)?;
    fs::remove_file(s.token())?;
    drop(third);
    assert!(!s.token().exists());
    Ok(())
}

#[test]
fn a_damaged_or_removed_login_never_replaces_the_stored_one() -> Outcome {
    let s = Scratch::new("damaged")?;
    let _first = s.run("run-1")?;
    for (n, bad) in ["", "{\"access\":", "[]", "{\"access\":\"x\"}"]
        .iter()
        .enumerate()
    {
        let run = s.run(&format!("bad-{n}"))?;
        refresh(&dir_of(&run)?, bad)?;
        drop(run);
        assert_eq!(fs::read_to_string(s.token())?, OLD, "{bad:?}");
    }
    let run = s.run("gone")?;
    fs::remove_file(dir_of(&run)?.join("antigravity-oauth-token"))?;
    drop(run);
    assert_eq!(fs::read_to_string(s.token())?, OLD);
    Ok(())
}

#[test]
fn a_link_planted_by_a_run_is_never_followed() -> Outcome {
    let s = Scratch::new("links")?;
    let secret = s.0.join("host-secret");
    fs::write(&secret, NEW)?;
    let _first = s.run("run-1")?;
    // By a concurrent run, to have a host file copied back into the shared login.
    let second = s.run("run-2")?;
    let copy = dir_of(&second)?.join("antigravity-oauth-token");
    fs::remove_file(&copy)?;
    symlink(&secret, &copy)?;
    drop(second);
    assert_eq!(fs::read_to_string(s.token())?, OLD);
    assert_eq!(fs::read_to_string(&secret)?, NEW, "removal did not follow");
    // By the first run, to have a host file copied into the next one: as identity, as login.
    for name in ["installation_id", "antigravity-oauth-token"] {
        let planted = s.store().join(name);
        fs::remove_file(&planted)?;
        symlink(&secret, &planted)?;
        assert!(s.run("run-3").is_err(), "{name}");
        assert!(!s.root().join("runs/run-3").exists(), "{name}: left over");
        fs::remove_file(&planted)?;
        fs::write(&planted, OLD)?;
    }
    Ok(())
}

#[test]
fn without_a_login_the_second_run_is_refused() -> Outcome {
    let s = Scratch::new("nologin")?;
    fs::remove_file(s.token())?;
    let _first = s.run("run-1")?;
    let refused = s.run("run-2").err().unwrap_or_default();
    assert!(refused.contains("no login yet"), "{refused}");
    Ok(())
}

#[test]
fn a_harness_that_declares_no_login_keeps_one_run_at_a_time() -> Outcome {
    let s = Scratch::new("single")?;
    let profile = Profile {
        login: None,
        ..*plan::profile("antigravity").ok_or("no profile")?
    };
    let _first = open(&profile, &s.0, "run-1")?;
    assert!(open(&profile, &s.0, "run-2").is_err());
    Ok(())
}

#[test]
fn the_home_is_free_again_when_its_run_ends() -> Outcome {
    let s = Scratch::new("free")?;
    drop(s.run("run-1")?);
    assert_eq!(dir_of(&s.run("run-2")?)?, s.store());
    assert!(s.store().join("brain/earlier").is_dir(), "sessions persist");
    Ok(())
}

#[test]
fn an_abandoned_private_home_is_removed_and_a_live_one_is_not() -> Outcome {
    let s = Scratch::new("sweep")?;
    let abandoned = s.root().join("runs/killed");
    fs::create_dir_all(&abandoned)?;
    fs::write(abandoned.join("lock"), "")?;
    let _first = s.run("run-1")?;
    let second = s.run("run-2")?;
    assert!(!abandoned.exists(), "its copy of the login is gone");
    let _third = s.run("run-3")?;
    assert!(dir_of(&second)?.is_dir(), "a live run keeps its home");
    Ok(())
}
