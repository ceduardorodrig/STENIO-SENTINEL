use super::*;
use std::path::{Path, PathBuf};

type Outcome = Result<(), Box<dyn std::error::Error>>;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn collect_prod_rust_files(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            collect_prod_rust_files(&path, out)?;
        } else if path.extension().is_some_and(|e| e == "rs") {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            if name.ends_with("_test.rs") || name == "owner_acts.rs" || name == "owner_acts_test.rs"
            {
                continue;
            }
            out.push(path);
        }
    }
    Ok(())
}

fn load_prod_sources() -> Result<Vec<(String, String)>, Box<dyn std::error::Error>> {
    let root = repo_root();
    let mut paths = Vec::new();
    collect_prod_rust_files(&root.join("src"), &mut paths)?;
    paths.sort();
    let mut files = Vec::with_capacity(paths.len());
    for path in paths {
        let rel = path
            .strip_prefix(&root)?
            .to_string_lossy()
            .replace('\\', "/");
        let text = std::fs::read_to_string(&path)?;
        files.push((rel, text));
    }
    Ok(files)
}

#[test]
fn every_grant_act_in_source_has_a_row() -> Outcome {
    let grant_src = std::fs::read_to_string(repo_root().join("src/hub/grant.rs"))?;
    let found = verify_grant_acts(&grant_src)
        .map_err(|errs| format!("grant act drift:\n{}", errs.join("\n")))?;
    // The count is the catalog's own length (rule 12.3: a declared count is derived, never typed).
    assert_eq!(
        found.len(),
        ACTS.iter().filter(|a| a.grant_const.is_some()).count(),
        "the grant acts found in src/hub/grant.rs and the catalog differ"
    );

    let (never_line, never_rules) = scan_never_grantable(&grant_src)?;
    assert!(never_line.is_some(), "NEVER_GRANTABLE must be present");
    assert_eq!(never_rules, vec!["GATE-TRUST", "GATE-SECRET"]);
    Ok(())
}

#[test]
fn every_terminal_and_confirm_call_site_in_src_is_catalogued() -> Outcome {
    let owned = load_prod_sources()?;
    let borrowed: Vec<(&str, &str)> = owned
        .iter()
        .map(|(p, s)| (p.as_str(), s.as_str()))
        .collect();
    let found = verify_call_sites(&borrowed)
        .map_err(|errs| format!("owner-act call site drift:\n{}", errs.join("\n")))?;
    assert_eq!(
        found.len(),
        EXPECTED_SITES.len() + NON_ACT_SITES.len(),
        "every discovered production site must map 1:1 to EXPECTED_SITES or NON_ACT_SITES"
    );
    Ok(())
}

#[test]
fn adding_an_uncatalogued_grant_act_fails_verification() -> Outcome {
    let mut grant_src = std::fs::read_to_string(repo_root().join("src/hub/grant.rs"))?;
    grant_src.push_str("\npub const NEW_ACT: &str = \"fleet.reboot_now\";\n");
    let errs = match verify_grant_acts(&grant_src) {
        Ok(_) => return Err("expected uncatalogued grant act to fail verification".into()),
        Err(errs) => errs,
    };
    assert!(
        errs.iter()
            .any(|e| e.contains("fleet.reboot_now") && e.contains("src/hub/grant.rs:")),
        "unexpected errors: {errs:?}"
    );
    Ok(())
}

#[test]
fn adding_an_uncatalogued_call_site_fails_verification() -> Outcome {
    let owned = load_prod_sources()?;
    let synthetic = r#"
use std::io::IsTerminal;
pub fn uncatalogued_one() {
    let _ = crate::gate::confirm_owner("EXTRA");
}
pub fn uncatalogued_two() {
    let _ = crate::hub::owner::at_owner_terminal();
}
pub fn uncatalogued_three() -> bool {
    std::io::stdin().is_terminal()
}
"#;
    let mut borrowed: Vec<(&str, &str)> = owned
        .iter()
        .map(|(p, s)| (p.as_str(), s.as_str()))
        .collect();
    borrowed.push(("src/hub/synthetic_owner_act.rs", synthetic));

    let errs = match verify_call_sites(&borrowed) {
        Ok(_) => return Err("expected uncatalogued call sites to fail verification".into()),
        Err(errs) => errs,
    };
    assert!(
        errs.iter()
            .any(|e| e.contains("confirm_owner") && e.contains("src/hub/synthetic_owner_act.rs:4")),
        "missing confirm_owner failure: {errs:?}"
    );
    assert!(
        errs.iter()
            .any(|e| e.contains("at_owner_terminal")
                && e.contains("src/hub/synthetic_owner_act.rs:7")),
        "missing at_owner_terminal failure: {errs:?}"
    );
    assert!(
        errs.iter()
            .any(|e| e.contains("is_terminal") && e.contains("src/hub/synthetic_owner_act.rs:10")),
        "missing is_terminal failure: {errs:?}"
    );
    Ok(())
}

#[test]
fn report_json_and_text_cover_every_act_with_real_file_lines() -> Outcome {
    let root = repo_root();
    let rep = report();
    let doc = rep.document();
    let text = rep.text();

    assert_eq!(doc["ok"], json!(true));
    assert_eq!(doc["count"], json!(ACTS.len()));
    assert_eq!(doc["never_grantable"], json!(["GATE-TRUST", "GATE-SECRET"]));

    let acts = doc["acts"]
        .as_array()
        .ok_or("acts field must be a JSON array")?;
    assert_eq!(acts.len(), ACTS.len());

    for entry in acts {
        let name = entry["act"].as_str().ok_or("act must be a string")?;
        assert!(
            text.contains(name),
            "plain text output missing act '{name}':\n{text}"
        );
        assert!(entry["audit_line_equivalent"].is_boolean());
        assert!(entry["signed_grant_can_lift"].is_boolean());
        let sites = entry["sites"]
            .as_array()
            .ok_or("sites must be a JSON array")?;
        assert!(
            !sites.is_empty(),
            "act '{name}' must have at least one site"
        );

        for site in sites {
            let file = site["file"].as_str().ok_or("site.file must be string")?;
            let line = site["line"].as_u64().ok_or("site.line must be integer")? as usize;
            let kind = site["kind"].as_str().ok_or("site.kind must be string")?;
            let loc = site["location"]
                .as_str()
                .ok_or("site.location must be string")?;
            assert_eq!(loc, format!("{file}:{line}"));
            assert!(
                text.contains(loc),
                "plain text output missing location '{loc}':\n{text}"
            );

            let disk = std::fs::read_to_string(root.join(file))?;
            let source_line = disk
                .lines()
                .nth(line.saturating_sub(1))
                .ok_or_else(|| format!("{loc} is past EOF"))?;
            let token = match kind {
                "grant_act" => "pub const",
                "at_owner_terminal" => "at_owner_terminal",
                "confirm_owner" => "confirm_owner",
                "is_terminal" => "is_terminal",
                other => return Err(format!("unexpected kind {other}").into()),
            };
            assert!(
                source_line.contains(token),
                "{loc} does not contain '{token}': {source_line}"
            );
        }
    }

    let adopt = acts
        .iter()
        .find(|a| a["act"] == "backlog.adopt")
        .ok_or("missing backlog.adopt")?;
    assert_eq!(adopt["audit_line_equivalent"], json!(true));
    assert_eq!(adopt["signed_grant_can_lift"], json!(true));

    let never = acts
        .iter()
        .find(|a| a["act"] == "gate.never_grantable")
        .ok_or("missing gate.never_grantable")?;
    assert_eq!(never["audit_line_equivalent"], json!(false));
    assert_eq!(never["signed_grant_can_lift"], json!(false));

    assert_eq!(
        rep.gate_primitives.len(),
        NON_ACT_SITES
            .iter()
            .filter(|s| s.category == NonActCategory::GatePrimitive)
            .count()
    );
    assert_eq!(
        rep.non_owner_terminal_sites.len(),
        NON_ACT_SITES
            .iter()
            .filter(|s| s.category == NonActCategory::NonOwnerTerminalCheck)
            .count()
    );
    Ok(())
}

#[test]
fn cli_runs_owner_acts_in_plain_and_json_modes() {
    assert_eq!(crate::hub::cli::run_cli(&["owner-acts".to_string()]), 0);
    assert_eq!(
        crate::hub::cli::run_cli(&["owner-acts".to_string(), "--json".to_string()]),
        0
    );
}
