//! GB-306 (5.0.0): a run with at least one ERROR exits non-zero without `--strict`.

#[path = "../src/scratch_dir.rs"]
mod scratch;

use std::fs;
use std::path::PathBuf;
use std::process::Command;

type Fallible = Result<(), Box<dyn std::error::Error>>;

struct Tree(PathBuf);

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Tree {
    fn new(label: &str, source: &str) -> std::io::Result<Self> {
        let root =
            scratch::scratch_dir(&format!("stenio-exit-{label}")).expect("scratch directory");
        fs::create_dir_all(root.join("src"))?;
        fs::write(root.join("src/a.rs"), source)?;
        Ok(Tree(root))
    }

    fn run(&self, args: &[&str]) -> Result<(i32, String), Box<dyn std::error::Error>> {
        let out = Command::new(env!("CARGO_BIN_EXE_stenio"))
            .current_dir(&self.0)
            .args(args)
            .output()?;
        Ok((
            out.status.code().ok_or("killed")?,
            String::from_utf8_lossy(&out.stdout).into_owned(),
        ))
    }
}

/// Assembled so that this file holds no line a rule reports.
fn dirty() -> String {
    format!("fn a(x: Option<u8>) -> u8 {{ x.{}() }}\n", "unwrap")
}

#[test]
fn an_error_fails_every_selection_and_output_mode_without_strict() -> Fallible {
    let tree = Tree::new("dirty", &dirty())?;
    for args in [
        &["--path", ".", "--scope", "hub"][..],
        &["--path", ".", "--scope", "project", "--compact"],
        &["--path", ".", "--scope", "project", "--json"],
        &["--path", ".", "--scope", "project", "--github-format"],
        &["--path", ".", "--only", "RUST-NO-UNWRAP"],
        &["--path", "src/a.rs"],
        &["--path", ".", "--scope", "project", "--strict"],
    ] {
        let (code, text) = tree.run(args)?;
        assert_eq!(code, 1, "{args:?}: {text}");
    }
    let (code, text) = tree.run(&[
        "--path",
        ".",
        "--scope",
        "project",
        "--compact",
        "--advisory",
    ])?;
    assert_eq!(code, 0, "{text}");
    assert!(
        text.contains("stenio: FAIL") && text.contains("exit=0"),
        "{text}"
    );
    let (code, _) = tree.run(&["--path", ".", "--advisory", "--gate"])?;
    assert_eq!(code, 2, "advisory cannot soften the gate");
    Ok(())
}

#[test]
fn a_tree_with_warnings_only_exits_zero() -> Fallible {
    let tree = Tree::new("warn", "fn a() {}\n")?;
    fs::write(tree.0.join("run.sh"), "sudo systemctl restart x\n")?;
    let (code, text) = tree.run(&["--path", ".", "--scope", "project", "--compact"])?;
    assert_eq!(code, 0, "{text}");
    assert!(
        text.contains("[WARN]") && text.contains("errors=0"),
        "{text}"
    );
    Ok(())
}
