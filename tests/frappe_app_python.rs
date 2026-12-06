//! GB-181: `ARCH-NO-PYTHON` judged a legitimate Frappe app as 32.791 violations, because the
//! default scope does not know what an app is. The rule now reads the app's signature from the
//! tree — a package with `hooks.py`, `__init__.py` and a DocType — and says nothing about its
//! Python, while a loose `.py` in a Rust repository and a `.py` outside the app package still
//! fail. `--scope frappe` keeps its own verdict.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

type Fallible<T = ()> = Result<T, Box<dyn std::error::Error>>;

const CLEAN_RS: &str = "pub fn f() -> u8 {\n    1\n}\n";
const DOCTYPE: &str = r#"{"doctype": "DocType", "name": "Thing", "fields": []}"#;

fn binary() -> String {
    std::env::var("STENIO_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_stenio").to_string())
}

struct Tree(PathBuf);

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Tree {
    fn new(label: &str) -> Fallible<Self> {
        let root = std::env::temp_dir().join(format!("stenio-fp-{}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root)?;
        Ok(Self(root))
    }

    fn put(&self, name: &str, body: &str) -> Fallible {
        let file = self.0.join(name);
        if let Some(dir) = file.parent() {
            fs::create_dir_all(dir)?;
        }
        fs::write(file, body)?;
        Ok(())
    }

    /// A Frappe app: the package that carries `hooks.py` beside `__init__.py`, one DocType, and
    /// the Python modules of the app.
    fn frappe_app(label: &str) -> Fallible<Self> {
        let tree = Self::new(label)?;
        tree.put("demoapp/hooks.py", "app_name = \"demoapp\"\n")?;
        tree.put("demoapp/__init__.py", "__version__ = \"0.1.0\"\n")?;
        tree.put("demoapp/doctype/thing/thing.json", DOCTYPE)?;
        tree.put("demoapp/thing.py", "VALUE = 1\n")?;
        tree.put("demoapp/api/__init__.py", "")?;
        tree.put("demoapp/api/thing.py", "def load():\n    return 2\n")?;
        Ok(tree)
    }

    fn run(&self, args: &[&str]) -> Fallible<(i32, String)> {
        let out = Command::new(binary())
            .current_dir(&self.0)
            .args(["--path", ".", "--strict", "--compact"])
            .args(args)
            .output()?;
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        Ok((out.status.code().unwrap_or(-1), text))
    }
}

fn count(result: &(i32, String), needle: &str) -> usize {
    result.1.matches(needle).count()
}

#[test]
fn a_frappe_app_is_python_and_not_a_violation() -> Fallible {
    let tree = Tree::frappe_app("valid")?;
    let found = tree.run(&["--scope", "project"])?;
    assert_eq!(
        count(&found, "ARCH-NO-PYTHON"),
        0,
        "the app's Python was judged: {found:?}"
    );
    assert_eq!(found.0, 0, "a legitimate app must pass: {found:?}");
    Ok(())
}

#[test]
fn a_rust_repository_with_a_loose_python_file_still_fails() -> Fallible {
    let tree = Tree::new("rust-stray")?;
    tree.put(
        "Cargo.toml",
        "[package]\nname = \"x\"\nversion = \"0.1.0\"\n",
    )?;
    tree.put("src/lib.rs", CLEAN_RS)?;
    tree.put("tools/transcribe.py", "print('hello')\n")?;
    let found = tree.run(&["--scope", "project"])?;
    assert_eq!(found.0, 1, "the rule vanished: {found:?}");
    assert!(
        found.1.contains("ARCH-NO-PYTHON") && found.1.contains("tools/transcribe.py"),
        "the loose .py was not named: {found:?}"
    );
    Ok(())
}

/// hooks.py alone does not make an app: without a DocType the tree is not a Frappe app, and the
/// `.py` files are judged as before.
#[test]
fn hooks_py_without_a_doctype_is_not_a_frappe_app() -> Fallible {
    let tree = Tree::new("no-doctype")?;
    tree.put("demoapp/hooks.py", "app_name = \"demoapp\"\n")?;
    tree.put("demoapp/__init__.py", "__version__ = \"0.1.0\"\n")?;
    tree.put("demoapp/thing.py", "VALUE = 1\n")?;
    let found = tree.run(&["--scope", "project"])?;
    assert_eq!(found.0, 1, "an unsigned tree passed: {found:?}");
    assert!(
        found.1.contains("ARCH-NO-PYTHON") && found.1.contains("demoapp/thing.py"),
        "the .py of an unsigned tree was not judged: {found:?}"
    );
    Ok(())
}

/// The exception is the app package, not the scanned tree: a `.py` anywhere else still fails.
#[test]
fn a_python_file_outside_the_app_package_still_fails() -> Fallible {
    let tree = Tree::frappe_app("stray")?;
    tree.put("app/server/main.py", "print('not the app')\n")?;
    let found = tree.run(&["--scope", "project"])?;
    assert_eq!(found.0, 1, "a stray .py passed: {found:?}");
    assert_eq!(
        count(&found, "ARCH-NO-PYTHON"),
        1,
        "wanted exactly the stray file: {found:?}"
    );
    assert!(
        found.1.contains("app/server/main.py"),
        "the stray file was not named: {found:?}"
    );
    Ok(())
}

/// `--scope frappe` never ran this rule and must keep its own answer on the same app.
#[test]
fn the_frappe_scope_keeps_its_own_verdict() -> Fallible {
    let tree = Tree::frappe_app("frappe-scope")?;
    let found = tree.run(&["--scope", "frappe"])?;
    assert_eq!(
        count(&found, "ARCH-NO-PYTHON"),
        0,
        "the language gate leaked into the frappe scope: {found:?}"
    );
    assert!(
        found.1.contains("FRAPPE-"),
        "the frappe scope reported no rule at all: {found:?}"
    );
    Ok(())
}

/// The app signature is read from the tree, not from a path name: an app checked out under an
/// unrelated folder (a bench, a mirror) is recognised the same way.
#[test]
fn an_app_inside_a_parent_folder_is_recognised() -> Fallible {
    let tree = Tree::new("nested")?;
    tree.put("bench/apps/demoapp/hooks.py", "app_name = \"demoapp\"\n")?;
    tree.put("bench/apps/demoapp/__init__.py", "")?;
    tree.put(
        "bench/apps/demoapp/demoapp/doctype/thing/thing.json",
        DOCTYPE,
    )?;
    tree.put("bench/apps/demoapp/demoapp/thing.py", "VALUE = 1\n")?;
    let found = tree.run(&["--scope", "project"])?;
    assert_eq!(count(&found, "ARCH-NO-PYTHON"), 0, "{found:?}");
    Ok(())
}
