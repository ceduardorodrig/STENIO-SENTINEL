//! `TEST-FIXTURE-CLEARS-SESSION-ENV` (GB-479).
//!
//! A test fixture that neutralises harness identity must clear every variable of the declared list
//! (`src/hub/defaults.toml` `session.env`) instead of the one harness its author used.

use std::path::Path;
use syn::spanned::Spanned;
use syn::visit::Visit;

use crate::baseline::Whitelist;
use crate::engine::Violation;
use crate::rule::Severity;

pub const RULE_ID: &str = "TEST-FIXTURE-CLEARS-SESSION-ENV";
pub const RULE_NAME: &str = "Test Fixture Incomplete Session Environment Scrub";

struct EnvRemoveCall {
    var: String,
    line: usize,
}

struct Visitor<'a> {
    declared: &'a [String],
    current_scope: Option<String>,
    scope_calls: Vec<EnvRemoveCall>,
    findings: Vec<(String, usize, Vec<String>, Vec<String>)>,
}

impl<'a> Visitor<'a> {
    fn new(declared: &'a [String]) -> Self {
        Self {
            declared,
            current_scope: None,
            scope_calls: Vec::new(),
            findings: Vec::new(),
        }
    }

    fn check_current_scope(&mut self) {
        if self.scope_calls.is_empty() {
            return;
        }
        let calls = std::mem::take(&mut self.scope_calls);
        let mut removed_declared = Vec::new();
        let mut first_line = 1;
        for c in &calls {
            if self.declared.iter().any(|d| d == &c.var) {
                if removed_declared.is_empty() {
                    first_line = c.line;
                }
                if !removed_declared.contains(&c.var) {
                    removed_declared.push(c.var.clone());
                }
            }
        }
        if !removed_declared.is_empty() && removed_declared.len() < self.declared.len() {
            let missing: Vec<String> = self
                .declared
                .iter()
                .filter(|d| !removed_declared.contains(d))
                .cloned()
                .collect();
            let scope = self
                .current_scope
                .clone()
                .unwrap_or_else(|| "test fixture".to_string());
            self.findings
                .push((scope, first_line, removed_declared, missing));
        }
    }
}

impl<'a, 'ast> Visit<'ast> for Visitor<'a> {
    fn visit_item_fn(&mut self, i: &'ast syn::ItemFn) {
        self.check_current_scope();
        let prev_scope = self.current_scope.take();
        self.current_scope = Some(i.sig.ident.to_string());
        syn::visit::visit_item_fn(self, i);
        self.check_current_scope();
        self.current_scope = prev_scope;
    }

    fn visit_impl_item_fn(&mut self, i: &'ast syn::ImplItemFn) {
        self.check_current_scope();
        let prev_scope = self.current_scope.take();
        self.current_scope = Some(i.sig.ident.to_string());
        syn::visit::visit_impl_item_fn(self, i);
        self.check_current_scope();
        self.current_scope = prev_scope;
    }

    fn visit_expr_method_call(&mut self, i: &'ast syn::ExprMethodCall) {
        if i.method == "env_remove" {
            if let Some(syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(s),
                ..
            })) = i.args.first()
            {
                self.scope_calls.push(EnvRemoveCall {
                    var: s.value(),
                    line: s.span().start().line,
                });
            }
        }
        syn::visit::visit_expr_method_call(self, i);
    }
}

pub fn check_file(path: &Path, content: &str, whitelist: &Whitelist) -> Vec<Violation> {
    let path_str = path.to_string_lossy();
    let Ok(file) = syn::parse_file(content) else {
        return Vec::new();
    };

    let declared = match crate::hub::Config::embedded() {
        Ok(cfg) => cfg.session.env,
        Err(_) => vec![
            "CLAUDE_CODE_SESSION_ID".to_string(),
            "HERMES_SESSION_ID".to_string(),
            "OPENCODE_SESSION_ID".to_string(),
            "ANTIGRAVITY_CONVERSATION_ID".to_string(),
        ],
    };

    let mut visitor = Visitor::new(&declared);
    visitor.visit_file(&file);
    visitor.check_current_scope();

    let mut violations = Vec::new();
    for (scope, line, found, missing) in visitor.findings {
        let snippet = content
            .lines()
            .nth(line.saturating_sub(1))
            .unwrap_or("")
            .trim()
            .to_string();
        if whitelist.is_ignored(&path_str, RULE_ID, &snippet) {
            continue;
        }
        let msg = format!(
            "test fixture `{scope}` removes `{}` but not `{}`: a fixture that neutralises harness identity must clear every declared session variable ({})",
            found.join(", "),
            missing.join(", "),
            declared.join(", ")
        );
        let suggestion = format!(
            "call .env_remove(\"{}\") for every declared session variable",
            missing.join("\").env_remove(\"")
        );
        violations.push(Violation {
            rule_id: RULE_ID.to_string(),
            rule_name: RULE_NAME.to_string(),
            severity: Severity::Error,
            file_path: path_str.to_string(),
            line_number: line,
            snippet,
            message: msg,
            suggestion: Some(suggestion),
        });
    }

    violations
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_missing_session_vars_in_fixture() {
        let code = r#"
            impl Fixture {
                fn run(&self) {
                    Command::new("stenio")
                        .env_remove("CLAUDE_CODE_SESSION_ID")
                        .spawn();
                }
            }
        "#;
        let v = check_file(Path::new("tests/foo.rs"), code, &Whitelist::default());
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].rule_id, RULE_ID);
        assert!(v[0].message.contains("test fixture `run` removes `CLAUDE_CODE_SESSION_ID`"));
        assert!(v[0].message.contains("OPENCODE_SESSION_ID"));
    }

    #[test]
    fn passes_when_all_declared_vars_are_removed() {
        let code = r#"
            impl Fixture {
                fn run(&self) {
                    Command::new("stenio")
                        .env_remove("CLAUDE_CODE_SESSION_ID")
                        .env_remove("HERMES_SESSION_ID")
                        .env_remove("OPENCODE_SESSION_ID")
                        .env_remove("ANTIGRAVITY_CONVERSATION_ID")
                        .spawn();
                }
            }
        "#;
        let v = check_file(Path::new("tests/foo.rs"), code, &Whitelist::default());
        assert!(v.is_empty(), "expected no violations, got: {v:?}");
    }

    #[test]
    fn ignores_unrelated_env_removes() {
        let code = r#"
            fn run() {
                Command::new("stenio")
                    .env_remove("OTHER_VAR")
                    .spawn();
            }
        "#;
        let v = check_file(Path::new("tests/foo.rs"), code, &Whitelist::default());
        assert!(v.is_empty());
    }
}
