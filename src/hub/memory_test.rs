use super::*;

#[derive(Default)]
struct Fake {
    notes: Vec<String>,
    down: bool,
}

impl Index for Fake {
    fn record(&mut self, _worker: &str, note: &str) -> HubResult<()> {
        if self.down {
            return Err(HubError::Store("down".to_string()));
        }
        self.notes.push(note.to_string());
        Ok(())
    }

    fn notes(&mut self) -> HubResult<Vec<String>> {
        Ok(self.notes.clone())
    }
}

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn dir(label: &str) -> Dir {
    let path = std::env::temp_dir().join(format!("stenio-memory-{}-{label}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    Dir(path)
}

fn new(kind: &str, scope: &str, title: &str) -> New {
    New {
        kind: kind.to_string(),
        scope: scope.to_string(),
        source: "docs/rules.md:3".to_string(),
        title: title.to_string(),
        text: "Merge only with the engine.\n\nSecond paragraph.".to_string(),
        ..New::default()
    }
}

fn code<T: std::fmt::Debug>(result: HubResult<T>) -> String {
    result.map_or_else(|e| e.code().to_string(), |v| format!("accepted: {v:?}"))
}

fn problems(dir: &Path, index: &mut Fake) -> HubResult<Vec<String>> {
    Ok(check(dir, index)?["problems"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|p| p["problem"].as_str().unwrap_or_default().to_string())
        .collect())
}

#[test]
fn an_entry_is_a_reviewable_file_that_reads_back() -> HubResult<()> {
    let (d, mut index) = (dir("roundtrip"), Fake::default());
    let out = add(
        &d.0,
        &mut index,
        "w1",
        &new("instruction", "global", "Merge path: one only"),
    )?;
    assert_eq!(out["id"], "MEM-0001");
    let text = std::fs::read_to_string(d.0.join("MEM-0001.md")).unwrap_or_default();
    assert!(text.starts_with("---\ntags:"), "{text}");
    assert!(text.contains("# Merge path: one only"), "{text}");
    let shown = list(
        &d.0,
        &Query {
            id: Some("MEM-0001".to_string()),
            ..Query::default()
        },
    )?;
    assert_eq!(shown["items"][0]["recorded_by"], "w1");
    assert_eq!(shown["items"][0]["author"], "w1");
    assert_eq!(check(&d.0, &mut index)?["ok"], json!(true));
    Ok(())
}

#[test]
fn nothing_is_stored_for_a_refused_entry_or_an_unavailable_ledger() -> HubResult<()> {
    let (d, mut index) = (dir("refused"), Fake::default());
    let refused = |index: &mut Fake, change: &dyn Fn(&mut New)| {
        let mut n = new("lesson", "global", "A title");
        change(&mut n);
        code(add(&d.0, index, "w1", &n))
    };
    let token = format!("ghp_{}", "a1B2c3D4e5".repeat(4));
    assert_eq!(
        refused(&mut index, &|n| n.text = token.clone()),
        "secret_text"
    );
    let key = format!("-----BEGIN OPENSSH {} KEY-----", "PRIVATE");
    assert_eq!(
        refused(&mut index, &|n| n.source = key.clone()),
        "secret_text"
    );
    assert_eq!(
        refused(&mut index, &|n| n.title = "zero\u{200B}width".to_string()),
        "hidden_characters"
    );
    assert_eq!(
        refused(&mut index, &|n| n.text =
            "Nunca fazer a publicação sem o teste.".to_string()),
        "not_english"
    );
    for bad in [
        &(|n: &mut New| n.kind = "rumour".to_string()) as &dyn Fn(&mut New),
        &|n| n.scope = "everything".to_string(),
        &|n| n.source = " ".to_string(),
        &|n| n.expires = Some("soon".to_string()),
        &|n| n.supersedes = vec!["MEM-0099".to_string()],
        &|n| n.text = "x".repeat(TEXT_BYTES + 1),
    ] {
        assert_eq!(refused(&mut index, bad), "invalid_memory");
    }
    index.down = true;
    assert!(add(&d.0, &mut index, "w1", &new("lesson", "global", "A title")).is_err());
    assert!(read(&d.0)?.entries.is_empty());
    assert!(read(&d.0)?.rejected.is_empty());
    Ok(())
}

#[test]
fn prose_about_a_secret_is_not_a_secret() {
    assert!(!secret_shape(
        "The token lives in the sops store. password: $DB_PASSWORD"
    ));
    assert!(!secret_shape("password: see /etc/service/credentials2"));
    assert!(secret_shape(&format!("pin = {}", "ab12cd34")));
}

#[test]
fn superseded_and_expired_entries_leave_the_answer_but_not_the_disk() -> HubResult<()> {
    let (d, mut index) = (dir("supersede"), Fake::default());
    add(&d.0, &mut index, "w1", &new("decision", "global", "Old"))?;
    let mut newer = new("decision", "global", "New");
    newer.supersedes = vec!["MEM-0001".to_string()];
    add(&d.0, &mut index, "w1", &newer)?;
    add(
        &d.0,
        &mut index,
        "w1",
        &new("lesson", "global", "Short lived"),
    )?;
    expire(&d.0, &mut index, "w2", "MEM-0003")?;
    let ids = |query: &Query| -> HubResult<Vec<String>> {
        Ok(list(&d.0, query)?["items"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|i| i["id"].as_str().unwrap_or_default().to_string())
            .collect())
    };
    assert_eq!(ids(&Query::default())?, ["MEM-0002"]);
    let all = Query {
        all: true,
        ..Query::default()
    };
    assert_eq!(ids(&all)?.len(), 3);
    assert_eq!(check(&d.0, &mut index)?["ok"], json!(true));
    Ok(())
}

#[test]
fn a_scope_narrows_what_a_worker_receives() -> HubResult<()> {
    let (d, mut index) = (dir("scope"), Fake::default());
    add(&d.0, &mut index, "w1", &new("lesson", "global", "For all"))?;
    add(
        &d.0,
        &mut index,
        "w1",
        &new("lesson", "harness:hermes", "For Hermes"),
    )?;
    add(
        &d.0,
        &mut index,
        "w1",
        &new("instruction", "repo:o/n", "For a repo"),
    )?;
    let hermes = digest_of(&d.0, Some("hermes"))?.join("\n");
    assert!(
        hermes.contains("For all") && hermes.contains("For Hermes"),
        "{hermes}"
    );
    assert!(!hermes.contains("For a repo"), "{hermes}");
    let other = digest_of(&d.0, Some("opencode"))?.join("\n");
    assert!(!other.contains("For Hermes"), "{other}");
    Ok(())
}

#[test]
fn the_delivery_is_bounded_and_counts_what_it_leaves_out() -> HubResult<()> {
    let (d, mut index) = (dir("bounded"), Fake::default());
    for n in 0..12 {
        let mut entry = new("lesson", "global", &format!("Entry {n}"));
        entry.text = "word ".repeat(150);
        add(&d.0, &mut index, "w1", &entry)?;
    }
    let lines = digest_of(&d.0, None)?;
    assert!(lines.iter().map(String::len).sum::<usize>() < DIGEST_BYTES + 200);
    assert!(
        lines.last().is_some_and(|l| l.contains("more entries")),
        "{lines:?}"
    );
    let absent = digest_of(&d.0.join("nowhere"), None)?;
    assert!(absent[0].contains("unknown"), "{absent:?}");
    Ok(())
}

#[test]
fn edits_removals_and_hand_written_files_are_seen() -> HubResult<()> {
    let (d, mut index) = (dir("index"), Fake::default());
    add(&d.0, &mut index, "w1", &new("lesson", "global", "First"))?;
    add(&d.0, &mut index, "w1", &new("lesson", "global", "Second"))?;
    let first = d.0.join("MEM-0001.md");
    let original = std::fs::read_to_string(&first).unwrap_or_default();
    let edit = |content: &str| std::fs::write(&first, content).is_ok();
    assert!(edit(&original.replace("only with", "never with")));
    assert_eq!(problems(&d.0, &mut index)?, ["edited since it was indexed"]);
    assert_eq!(
        code(expire(&d.0, &mut index, "w1", "MEM-0001")),
        "unindexed_memory"
    );
    reindex(&d.0, &mut index, "w1", "MEM-0001")?;
    assert!(problems(&d.0, &mut index)?.is_empty());
    // A hand edit that adds a secret is never delivered.
    assert!(edit(&format!("{original}\npassword: {}\n", "Zk39sLm4Qp7v")));
    assert!(!digest_of(&d.0, None)?.join("\n").contains("Zk39"));
    assert!(problems(&d.0, &mut index)?[0].starts_with("rejected"));
    assert!(std::fs::remove_file(&first).is_ok());
    assert_eq!(
        problems(&d.0, &mut index)?,
        ["indexed but the file is missing"]
    );
    // The id of a removed entry is not given again.
    let next = add(&d.0, &mut index, "w1", &new("lesson", "global", "Third"))?;
    assert_eq!(next["id"], "MEM-0003");
    assert!(
        std::fs::copy(
            d.0.join("MEM-0002.md"),
            d.0.join("MEM-0002.sync-conflict-x.md")
        )
        .is_ok()
    );
    assert_eq!(read(&d.0)?.rejected.len(), 1);
    Ok(())
}
