//! GB-193: a build path that does not exist is caught statically, with `path:line`, and the
//! three shapes only the build can resolve (`--from`, a remote URL, a build variable) are notes
//! instead of findings. The binary is exercised end to end, because the rule has to survive the
//! pipeline's filters (`--only`, `--tag`) to be worth anything.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

struct Tree(PathBuf);

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Tree {
    fn new(label: &str, files: &[(&str, &str)]) -> std::io::Result<Self> {
        static CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "stenio-build-paths-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root)?;
        let tree = Self(root);
        for (name, body) in files {
            tree.put(name, body)?;
        }
        Ok(tree)
    }

    fn put(&self, name: &str, body: &str) -> std::io::Result<()> {
        let file = self.0.join(name);
        if let Some(parent) = file.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(file, body)
    }

    fn dir(&self, name: &str) -> std::io::Result<()> {
        fs::create_dir_all(self.0.join(name))
    }

    fn run(&self, only: &str) -> std::io::Result<(i32, String)> {
        let bin = std::env::var("STENIO_TEST_BIN")
            .unwrap_or_else(|_| env!("CARGO_BIN_EXE_stenio").to_string());
        let out = Command::new(bin)
            .args(["--scope", "hub", "--path"])
            .arg(&self.0)
            .args(["--only", only, "--compact"])
            .output()?;
        let mut text = String::from_utf8_lossy(&out.stdout).to_string();
        text.push_str(&String::from_utf8_lossy(&out.stderr));
        Ok((out.status.code().unwrap_or(-1), text))
    }
}

const DOCKERFILE: &str = r#"FROM alpine AS build
FROM alpine
COPY --from=build /app /app
COPY present.txt /app/
COPY ${SRC}/app /app/
ADD https://example.com/archive.tgz /tmp/
COPY absent.txt /app/
"#;

const COMPOSE: &str = r#"services:
  api:
    build:
      context: .
      dockerfile: Dockerfile
    volumes:
      - ./conf:/etc/conf:ro
      - ./gone/app.conf:/etc/app.conf
      - named:/var/lib/named
"#;

#[test]
fn reports_only_the_paths_the_build_would_miss() -> Result<(), Box<dyn std::error::Error>> {
    let tree = Tree::new(
        "mixed",
        &[
            ("Dockerfile", DOCKERFILE),
            ("compose.yml", COMPOSE),
            ("present.txt", ""),
        ],
    )?;
    tree.dir("conf")?;

    let (code, output) = tree.run("BUILD-PATH-EXISTS")?;
    assert_eq!(code, 1, "{output}");
    assert!(output.contains("BUILD-PATH-EXISTS"), "{output}");

    // The missing COPY source, at its own line.
    assert!(output.contains("absent.txt"), "{output}");
    assert!(output.contains("Dockerfile:7"), "{output}");
    // The context of a root-level Dockerfile is the tree itself, never an empty string, and the
    // remediation names the missing path.
    assert!(output.contains("build context '.'"), "{output}");
    assert!(output.contains("Create 'absent.txt'"), "{output}");
    // The missing bind mount, at its own line.
    assert!(output.contains("./gone"), "{output}");
    assert!(output.contains("compose.yml:8"), "{output}");

    // The three skipped shapes are notes, never findings.
    assert!(!output.contains("'/app'"), "{output}");
    assert!(!output.contains("example.com"), "{output}");
    assert!(!output.contains("${SRC}"), "{output}");
    // A source that exists, and a named volume, stay silent.
    assert!(!output.contains("present.txt"), "{output}");
    assert!(!output.contains("'named'"), "{output}");
    Ok(())
}

#[test]
fn a_tree_whose_paths_exist_is_green() -> Result<(), Box<dyn std::error::Error>> {
    let tree = Tree::new(
        "clean",
        &[
            (
                "Dockerfile",
                "FROM alpine\nCOPY present.txt /app/\nCOPY conf/ /etc/conf/\n",
            ),
            (
                "compose.yml",
                "services:\n  api:\n    build:\n      context: .\n      dockerfile: Dockerfile\n    volumes:\n      - ./conf:/etc/conf:ro\n",
            ),
            ("present.txt", ""),
        ],
    )?;
    tree.dir("conf")?;

    let (code, output) = tree.run("BUILD-PATH-EXISTS")?;
    assert_eq!(code, 0, "{output}");
    assert!(!output.contains("BUILD-PATH-EXISTS"), "{output}");
    Ok(())
}

#[test]
fn resolving_the_service_context_is_what_makes_a_source_exist()
-> Result<(), Box<dyn std::error::Error>> {
    // The Dockerfile lives in `svc/docker/` but its context is `svc/`: the source is relative to
    // the context, so `src/app.rs` is right and `docker/src/app.rs` would be wrong.
    let tree = Tree::new(
        "context",
        &[
            (
                "compose.yml",
                "services:\n  api:\n    build:\n      context: svc\n      dockerfile: docker/Dockerfile\n",
            ),
            (
                "svc/docker/Dockerfile",
                "FROM alpine\nCOPY src/app.rs /app/\n",
            ),
            ("svc/src/app.rs", ""),
        ],
    )?;
    let (code, output) = tree.run("BUILD-PATH-EXISTS")?;
    assert_eq!(code, 0, "{output}");

    // Deleting the source turns it red, naming the Dockerfile and the line.
    fs::remove_file(tree.0.join("svc/src/app.rs"))?;
    let (code, output) = tree.run("BUILD-PATH-EXISTS")?;
    assert_eq!(code, 1, "{output}");
    assert!(output.contains("svc/docker/Dockerfile:2"), "{output}");
    assert!(output.contains("src/app.rs"), "{output}");
    Ok(())
}
