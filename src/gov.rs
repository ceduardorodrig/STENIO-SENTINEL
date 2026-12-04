use std::fs;
use std::path::{Path, PathBuf};

#[allow(dead_code)]
pub struct GovAuditResult {
    pub agents_md_ok: bool,
    pub laws_count: usize,
    pub errors: Vec<String>,
    pub messages: Vec<String>,
    pub naming_warnings: Vec<crate::engine::Violation>,
    /// Absolute path of the `AGENTS.md` the audit read; `None` when no file was found.
    pub agents_md_path: Option<PathBuf>,
}

impl GovAuditResult {
    /// The value the report puts in `Violation::file_path`.
    pub fn file_path(&self) -> String {
        match &self.agents_md_path {
            Some(path) => path.to_string_lossy().into_owned(),
            None => "AGENTS.md".to_string(),
        }
    }
}

pub fn audit_governance(repo_root: &Path) -> GovAuditResult {
    let mut messages = Vec::new();
    let mut errors = Vec::new();
    let mut laws_count = 0;

    let agents_md_path = if repo_root.is_file()
        && repo_root.file_name().and_then(|s| s.to_str()) == Some("AGENTS.md")
    {
        repo_root.to_path_buf()
    } else {
        let base = if repo_root.is_file() {
            repo_root.parent().unwrap_or(repo_root)
        } else {
            repo_root
        };
        if base.join("AGENTS.md").is_file() {
            base.join("AGENTS.md")
        } else if base.join("sumaenima-hub/AGENTS.md").is_file() {
            base.join("sumaenima-hub/AGENTS.md")
        } else if base.join("sumaenimahub/sumaenima-hub/AGENTS.md").is_file() {
            base.join("sumaenimahub/sumaenima-hub/AGENTS.md")
        } else if base.join("SUMAENIMA-HUB/AGENTS.md").is_file() {
            base.join("SUMAENIMA-HUB/AGENTS.md")
        } else if base.join("sumaenimahub/SUMAENIMA-HUB/AGENTS.md").is_file() {
            base.join("sumaenimahub/SUMAENIMA-HUB/AGENTS.md")
        } else {
            // Ascend recursively through directory tree until root AGENTS.md is found (supports deep subfolders)
            let mut curr = base.to_path_buf();
            let mut found = None;
            for _ in 0..10 {
                let candidate = curr.join("AGENTS.md");
                if candidate.is_file() {
                    found = Some(candidate);
                    break;
                }
                if let Some(parent) = curr.parent() {
                    curr = parent.to_path_buf();
                } else {
                    break;
                }
            }
            found.unwrap_or_else(|| base.join("AGENTS.md"))
        }
    };

    if !agents_md_path.is_file() {
        let err = "❌ AGENTS.md not found in repository root!".to_string();
        messages.push(err.clone());
        errors.push(err);
    } else {
        match fs::read_to_string(&agents_md_path) {
            Ok(content) => {
                let (c, msgs, errs) = evaluate_agents_md_content(&content);
                laws_count = c;
                messages.extend(msgs);
                errors.extend(errs);
            }
            Err(e) => {
                let err = format!("❌ Failed to read AGENTS.md: {}", e);
                messages.push(err.clone());
                errors.push(err);
            }
        }
    }

    // Skills audit (completely replaces legacy validate_skills.py)
    let skills_dir = if repo_root.join("sumaenimahub/sumaenima-hub/skills").is_dir() {
        repo_root.join("sumaenimahub/sumaenima-hub/skills")
    } else if repo_root.join("sumaenimahub/SUMAENIMA-HUB/skills").is_dir() {
        repo_root.join("sumaenimahub/SUMAENIMA-HUB/skills")
    } else {
        repo_root.join("skills")
    };
    if skills_dir.is_dir() {
        let mut total_skills = 0;
        let mut valid_skills = 0;
        let mut skill_errors = Vec::new();

        if let Ok(entries) = fs::read_dir(&skills_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    let dir_name = match path.file_name().and_then(|n| n.to_str()) {
                        Some(n) => n.to_string(),
                        None => continue,
                    };
                    total_skills += 1;
                    let skill_md = path.join("SKILL.md");
                    if !skill_md.is_file() {
                        skill_errors.push(format!("❌ Skill '{}': SKILL.md not found", dir_name));
                        continue;
                    }

                    if let Ok(skill_content) = fs::read_to_string(&skill_md) {
                        let has_name = skill_content.contains("name:");
                        let has_desc = skill_content.contains("description:");
                        let has_comp = skill_content.contains("compatibility:");
                        let has_tools = skill_content.contains("allowed-tools:");

                        if !has_name || !has_desc || !has_comp || !has_tools {
                            skill_errors.push(format!(
                                "❌ Skill '{}': incomplete frontmatter metadata",
                                dir_name
                            ));
                        } else {
                            valid_skills += 1;
                        }
                    }
                }
            }
        }

        if skill_errors.is_empty() && total_skills > 0 {
            messages.push(format!(
                "✅ All {} skills in skills/ have valid SKILL.md manifests",
                valid_skills
            ));
        } else {
            for err in &skill_errors {
                messages.push(err.clone());
                errors.push(err.clone());
            }
        }
    }

    // Leftover Test Artifact Audit (AGENTS.md Rule 3)
    let leftover_artifacts = audit_leftover_test_artifacts(repo_root);
    if leftover_artifacts.is_empty() {
        messages
            .push("✅ Zero leftover test artifacts (*.bak, *.tmp, scratch_*) detected".to_string());
    } else {
        for err in &leftover_artifacts {
            messages.push(err.clone());
            errors.push(err.clone());
        }
    }

    // Directory Naming Convention Audit (lowercase, kebab-case)
    let naming_warnings = audit_directory_casing(repo_root);
    if naming_warnings.is_empty() {
        messages.push(
            "✅ Directory naming compliant with standard (lowercase, kebab-case)".to_string(),
        );
    } else {
        for w in &naming_warnings {
            messages.push(format!("⚠️  [GOV-NAMING-KEBAB-CASE] {}", w.message));
        }
    }

    let resolved_agents_md_path = if agents_md_path.is_file() {
        fs::canonicalize(&agents_md_path)
            .or_else(|_| std::path::absolute(&agents_md_path))
            .ok()
    } else {
        None
    };

    GovAuditResult {
        agents_md_ok: laws_count >= 13 && errors.is_empty(),
        laws_count,
        errors,
        messages,
        naming_warnings,
        agents_md_path: resolved_agents_md_path,
    }
}

/// Audit of Test Artifacts and Residual Files (AGENTS.md Rule 3).
/// AI agents and smaller models frequently create temporary test scripts (*.bak, *.tmp, scratch_*, etc.)
/// and fail to delete them, violating the mandatory test artifact cleanup rule.
pub fn audit_leftover_test_artifacts(repo_root: &Path) -> Vec<String> {
    let mut artifact_errors = Vec::new();
    let walker = ignore::WalkBuilder::new(repo_root)
        .hidden(true)
        .parents(true)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .build();

    for entry in walker.flatten() {
        if !entry.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }

        let path = entry.path();
        let path_str = path.to_string_lossy();

        // Ignore legitimate build directories, target, git, obsidian, and caches
        if crate::baseline::is_common_ignored_path(&path_str)
            || path_str.contains("/.stversions/")
            || path_str.contains("/temp/") // canonical Obsidian temp/ directory
            || path_str.contains("/scratch/") // authorized scratch directory
            || path_str.contains("/brain/") // brain artifacts
            || path_str.contains("/legado/") // archived legacy history
            || path_str.contains("/archive/")
        // archived historical files
        {
            continue;
        }

        let file_name = match path.file_name().and_then(|n| n.to_str()) {
            Some(n) => n,
            None => continue,
        };

        let ext = crate::util::lower_ext(path);

        // 1. Temporary/backup file extensions
        let is_temp_ext = matches!(ext.as_str(), "bak" | "tmp" | "orig" | "old" | "swp" | "rej");

        // 2. Loose temporary file names left behind by agents
        let is_scratch_name = file_name.starts_with("scratch_")
            || file_name.starts_with("temp_")
            || file_name.starts_with("tmp_")
            || file_name.starts_with("dummy_")
            || file_name.starts_with("test_dummy")
            || file_name == "temp.txt"
            || file_name == "temp.md"
            || file_name == "temp.sh"
            || file_name == "temp.py"
            || file_name == "scratch.py"
            || file_name == "scratch.sh";

        // 3. Test scripts in repository root/projects outside tests/ directories
        let is_root_test_script = (file_name == "test.py"
            || file_name == "test.sh"
            || file_name == "test.rs"
            || file_name == "test.js")
            && !path_str.contains("/tests/")
            && !path_str.contains("/test/");

        if is_temp_ext || is_scratch_name || is_root_test_script {
            let rel_path = path
                .strip_prefix(repo_root)
                .unwrap_or(path)
                .display()
                .to_string();
            artifact_errors.push(format!(
                "❌ [GOV-LEFTOVER-TEST-ARTIFACTS] Leftover test/scratch artifact detected: '{}'. Violation of AGENTS.md Rule 3 (test artifacts must be cleaned up after task completion).",
                rel_path
            ));
        }
    }

    artifact_errors
}

/// Directory Naming Convention Audit (agent-conventions.md: lowercase, kebab-case).
/// Detects directories with uppercase letters in workspace that violate the standard.
pub fn audit_directory_casing(repo_root: &Path) -> Vec<crate::engine::Violation> {
    let mut violations = Vec::new();
    let walker = ignore::WalkBuilder::new(repo_root)
        .hidden(true)
        .max_depth(Some(4))
        .parents(false)
        .git_ignore(true)
        .build();

    for entry in walker.flatten() {
        if !entry.file_type().is_some_and(|ft| ft.is_dir()) {
            continue;
        }
        let path = entry.path();
        if path == repo_root {
            continue;
        }

        let dir_name = match path.file_name().and_then(|n| n.to_str()) {
            Some(n) => n,
            None => continue,
        };

        // Ignore hidden directories (.git, .github, etc.) and build caches
        if dir_name.starts_with('.')
            || dir_name == "node_modules"
            || dir_name == "target"
            || dir_name == "dist"
        {
            continue;
        }

        // If directory name contains uppercase letters
        if dir_name.chars().any(|c| c.is_ascii_uppercase()) {
            let rel_path = path
                .strip_prefix(repo_root)
                .unwrap_or(path)
                .display()
                .to_string();

            let suggested_kebab = dir_name.to_ascii_lowercase().replace('_', "-");

            violations.push(crate::engine::Violation {
                rule_id: "GOV-NAMING-KEBAB-CASE".to_string(),
                rule_name: "Directory Naming Convention (kebab-case)".to_string(),
                severity: crate::rule::Severity::Warning,
                file_path: rel_path,
                line_number: 1,
                snippet: format!("Directory: {}", dir_name),
                message: format!(
                    "Directory '{}' contains uppercase letters. Homelab standard in governance/agent-conventions.md mandates 'lowercase, kebab-case'.",
                    dir_name
                ),
                suggestion: Some(format!(
                    "Consider standardizing directory name to '{}'.",
                    suggested_kebab
                )),
            });
        }
    }

    violations
}

/// Evaluates AGENTS.md content against universal, satellite, or engineering hub governance rules.
/// Returns (laws_count, messages, errors).
pub fn evaluate_agents_md_content(content: &str) -> (usize, Vec<String>, Vec<String>) {
    let mut messages = Vec::new();
    let mut errors = Vec::new();
    let mut laws_count = 0;

    // If this is the universal AGENTS.md of Vault/Homelab
    if content.contains("agent-conventions.md")
        && !content.contains("StênioBOT")
        && !content.contains("StenioBOT")
    {
        let has_conventions = content.contains("agent-conventions.md");
        // Lowercase forms of the accepted spellings. The comparison is case-insensitive on purpose:
        // the law may be written as "Rust tools", "Rust Tools" or "RUST TOOLS" (GB-541).
        let lowered = content.to_lowercase();
        let has_rust_tools = [
            "ferramentas rust",
            "preferências de terminal",
            "rust tools",
            "terminal preferences",
        ]
        .iter()
        .any(|spelling| lowered.contains(spelling));
        let has_homelab_or_mei = content.contains("Homelab") || content.contains("MEI");

        if has_conventions && has_rust_tools && has_homelab_or_mei {
            messages.push(
                "✅ Universal AGENTS.md intact and aligned with governance conventions".to_string(),
            );
            messages.push("✅ Rust tools and system privilege rules preserved".to_string());
            laws_count = 14;
        } else {
            // GB-223: name the missing literals; "missing conventions" alone forced a hand search.
            let missing: Vec<&str> = [
                (has_conventions, "agent-conventions.md"),
                (
                    has_rust_tools,
                    "Ferramentas Rust | Preferências de Terminal | Rust Tools | Terminal Preferences",
                ),
                (has_homelab_or_mei, "Homelab | MEI"),
            ]
            .iter()
            .filter(|(present, _)| !present)
            .map(|(_, literal)| *literal)
            .collect();
            let err = format!(
                "❌ Universal AGENTS.md missing essential conventions or rules; missing: {}",
                missing.join("; ")
            );
            messages.push(err.clone());
            errors.push(err);
        }
    } else if content.contains("currículo")
        || content.contains("curriculum-vitae")
        || content.contains("WITH-SMOOTH-MOTION")
        || ((content.contains("StenioSentinel") || content.contains("StênioKernel"))
            && !content.contains("Orientação para assistentes")
            && !content.contains("Guidance for AI Assistants")
            && !content.contains("Guidance for assistants")
            && !content.contains("Guidance for Assistants")
            && !content.contains("LEIS ABSOLUTAS DO AGENTE")
            && !content.contains("ABSOLUTE LAWS OF THE AGENT"))
    {
        // Satellite / Specialized Public Repository AGENTS.md
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with(|c: char| c.is_ascii_digit()) && trimmed.contains(". **") {
                laws_count += 1;
            }
        }

        if laws_count >= 5 {
            messages.push(format!(
                "✅ Satellite AGENTS.md intact with {} specific rules preserved",
                laws_count
            ));
        } else {
            let err = format!(
                "❌ Satellite AGENTS.md contains only {} rules (expected >= 5).",
                laws_count
            );
            messages.push(err.clone());
            errors.push(err);
        }
    } else {
        // Engineering Hub AGENTS.md (38 Absolute Laws)
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with(|c: char| c.is_ascii_digit()) && trimmed.contains(". **") {
                laws_count += 1;
            }
        }

        if laws_count >= 13 {
            messages.push(format!(
                "✅ AGENTS.md intact with {} Absolute Laws preserved",
                laws_count
            ));
        } else {
            let err = format!(
                "❌ AGENTS.md contains only {} laws (expected >= 13). Omission of absolute laws!",
                laws_count
            );
            messages.push(err.clone());
            errors.push(err);
        }

        // Vital clauses validation (bilingual PT/EN)
        if content.contains("REGRA DE OURO") || content.contains("GOLDEN RULE") {
            messages.push("✅ Golden Rule clause present".to_string());
        } else {
            let err =
                "❌ Golden Rule clause ('GOLDEN RULE' / 'REGRA DE OURO') missing from AGENTS.md"
                    .to_string();
            messages.push(err.clone());
            errors.push(err);
        }

        if content.contains("HERANÇA DE CONTEXTO") || content.contains("CONTEXT INHERITANCE") {
            messages.push("✅ Context Inheritance clause present".to_string());
        } else {
            let err = "❌ Context Inheritance clause ('CONTEXT INHERITANCE' / 'HERANÇA DE CONTEXTO') missing from AGENTS.md".to_string();
            messages.push(err.clone());
            errors.push(err);
        }
    }

    (laws_count, messages, errors)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_evaluate_agents_md_hub_portuguese() {
        let content = r#"# Orientação para assistentes (StênioBOT)
## 🛑 LEIS ABSOLUTAS DO AGENTE (ANTIGRAVITY / IA) 🛑
1. **DOCS-FIRST:** doc first
2. **RASTREABILIDADE:** ancoras
3. **SINTAXE VISUAL:** glyphs
4. **BACKLOG VIVO:** sb
5. **A REGRA DE OURO (Gatilho Anti-Drift):** stenio
6. **BASE VIVA:** kbase
7. **SEM LEFTOVERS:** clean
8. **LEI 8:** texto
9. **LEI 9:** texto
10. **LEI 10:** texto
11. **LEI 11:** texto
12. **LEI 12:** texto
13. **LEI 13:** texto
14. **HERANÇA DE CONTEXTO OBRIGATÓRIA (ADR-032):** handoff
"#;
        let (laws, _, errs) = evaluate_agents_md_content(content);
        assert_eq!(laws, 14);
        assert!(errs.is_empty(), "Expected 0 errors, got: {:?}", errs);
    }

    #[test]
    fn test_evaluate_agents_md_hub_english() {
        let content = r#"# Guidance for Assistants (StenioBOT)
## 🛑 ABSOLUTE LAWS OF THE AGENT (ANTIGRAVITY / AI) 🛑
1. **DOCS-FIRST:** doc first
2. **TRACEABILITY:** anchors
3. **STRICT VISUAL SYNTAX:** glyphs
4. **LIVING BACKLOG:** sb
5. **THE GOLDEN RULE (Anti-Drift Trigger):** stenio
6. **LIVING KNOWLEDGE BASE:** kbase
7. **NO LEFTOVER ARTIFACTS:** clean
8. **LAW 8:** text
9. **LAW 9:** text
10. **LAW 10:** text
11. **LAW 11:** text
12. **LAW 12:** text
13. **LAW 13:** text
14. **MANDATORY CONTEXT INHERITANCE (ADR-032):** handoff
"#;
        let (laws, _, errs) = evaluate_agents_md_content(content);
        assert_eq!(laws, 14);
        assert!(errs.is_empty(), "Expected 0 errors, got: {:?}", errs);
    }

    #[test]
    fn test_evaluate_agents_md_universal_bilingual() {
        let pt = r#"---
tags: [meta, agents]
---
# AGENTS.md
Este repo segue agent-conventions.md.
## Preferências de Terminal (Ferramentas Rust)
## Homelab
"#;
        let (laws_pt, _, errs_pt) = evaluate_agents_md_content(pt);
        assert_eq!(laws_pt, 14);
        assert!(errs_pt.is_empty());

        let en = r#"---
tags: [meta, agents]
---
# AGENTS.md
This repo follows agent-conventions.md.
## Terminal Preferences (Rust Tools)
## Homelab
"#;
        let (laws_en, _, errs_en) = evaluate_agents_md_content(en);
        assert_eq!(laws_en, 14);
        assert!(errs_en.is_empty());
    }

    #[test]
    fn test_universal_error_names_the_missing_literal() {
        let content = "# AGENTS.md\nSee agent-conventions.md.\n## Homelab\n";
        let (_, _, errs) = evaluate_agents_md_content(content);
        assert_eq!(errs.len(), 1);
        assert!(errs[0].contains("missing: Ferramentas Rust"), "{errs:?}");
        assert!(!errs[0].contains("MEI"), "{errs:?}");
    }

    #[test]
    fn test_evaluate_agents_md_satellite() {
        let content = r#"# AGENTS.md (WITH-SMOOTH-MOTION)
1. **Rule 1:** something
2. **Rule 2:** something
3. **Rule 3:** something
4. **Rule 4:** something
5. **Rule 5:** something
"#;
        let (laws, _, errs) = evaluate_agents_md_content(content);
        assert_eq!(laws, 5);
        assert!(errs.is_empty());
    }

    const BASE_DOC: &str = "# AGENTS.md\nThis repository follows agent-conventions.md.\n## 2. Terminal: Rust before GNU\nRust tools are installed as the preferred alternative.\n## 4. Homelab and MEI\nCNPJ 62.447.037/0001-10.\n";

    fn unique_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or_default();
        let dir =
            std::env::temp_dir().join(format!("stenio-gb541-{tag}-{}-{nanos}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    // GB-541: the law may be written in lower case; one accepted spelling is enough.
    #[test]
    fn test_universal_accepts_lowercase_spelling() {
        let (laws, _, errs) = evaluate_agents_md_content(BASE_DOC);
        assert_eq!(laws, 14);
        assert!(errs.is_empty(), "{errs:?}");
    }

    #[test]
    fn test_universal_names_missing_rust_spelling() {
        let doc = BASE_DOC.replace(
            "## 2. Terminal: Rust before GNU\nRust tools are installed as the preferred alternative.\n",
            "",
        );
        let (_, _, errs) = evaluate_agents_md_content(&doc);
        assert_eq!(
            errs,
            vec![
                "❌ Universal AGENTS.md missing essential conventions or rules; missing: Ferramentas Rust | Preferências de Terminal | Rust Tools | Terminal Preferences"
            ]
        );
    }

    #[test]
    fn test_universal_names_missing_homelab_and_mei() {
        let doc = BASE_DOC.replace("## 4. Homelab and MEI\n", "");
        let (_, _, errs) = evaluate_agents_md_content(&doc);
        assert_eq!(
            errs,
            vec![
                "❌ Universal AGENTS.md missing essential conventions or rules; missing: Homelab | MEI"
            ]
        );
    }

    #[test]
    fn test_universal_joins_both_missing_groups() {
        let doc = BASE_DOC
            .replace(
                "## 2. Terminal: Rust before GNU\nRust tools are installed as the preferred alternative.\n",
                "",
            )
            .replace("## 4. Homelab and MEI\n", "");
        let (_, _, errs) = evaluate_agents_md_content(&doc);
        assert_eq!(
            errs,
            vec![
                "❌ Universal AGENTS.md missing essential conventions or rules; missing: Ferramentas Rust | Preferências de Terminal | Rust Tools | Terminal Preferences; Homelab | MEI"
            ]
        );
    }

    #[test]
    fn test_file_path_renders_absolute_or_fallback() {
        let with_path = GovAuditResult {
            agents_md_ok: true,
            laws_count: 14,
            errors: Vec::new(),
            messages: Vec::new(),
            naming_warnings: Vec::new(),
            agents_md_path: Some(PathBuf::from("/tmp/x/AGENTS.md")),
        };
        assert_eq!(with_path.file_path(), "/tmp/x/AGENTS.md");

        let without_path = GovAuditResult {
            agents_md_ok: false,
            laws_count: 0,
            errors: Vec::new(),
            messages: Vec::new(),
            naming_warnings: Vec::new(),
            agents_md_path: None,
        };
        assert_eq!(without_path.file_path(), "AGENTS.md");
    }

    #[test]
    fn test_audit_without_agents_md_reports_none() {
        let dir = unique_dir("missing");
        let _ = std::fs::create_dir_all(&dir);
        let result = audit_governance(&dir);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(result.agents_md_path, None);
        assert_eq!(result.file_path(), "AGENTS.md");
        assert!(
            result
                .errors
                .iter()
                .any(|err| err.contains("AGENTS.md not found")),
            "{:?}",
            result.errors
        );
    }

    #[test]
    fn test_audit_reports_the_absolute_path() {
        let dir = unique_dir("universal");
        let _ = std::fs::create_dir_all(&dir);
        let file = dir.join("AGENTS.md");
        let doc = BASE_DOC.replace(
            "## 2. Terminal: Rust before GNU\nRust tools are installed as the preferred alternative.\n",
            "",
        );
        let _ = std::fs::write(&file, doc);
        let result = audit_governance(&dir);
        let canonical = std::fs::canonicalize(&file);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(result.errors.len(), 1);
        assert_eq!(result.laws_count, 0);
        assert_eq!(result.agents_md_path, canonical.ok());
        assert!(result.file_path().ends_with("AGENTS.md"));
        assert!(
            result.file_path().starts_with('/'),
            "{}",
            result.file_path()
        );
    }
}
