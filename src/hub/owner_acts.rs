//! `stenio hub owner-acts`: inventory of every act in the engine that still requires a person.
//!
//! Combines a declarative catalogue (whether an audit line is equivalent, whether a signed owner
//! grant can lift the act) with a `syn` AST scan of the compiled source files so every reported
//! `file:line` stays exact without brittle hardcoded line numbers. The accompanying test suite
//! walks the whole `src/` tree and fails whenever a new grant act or `confirm_owner` /
//! `at_owner_terminal` / `is_terminal` call site is added without a catalogue entry.

use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use syn::visit::{self, Visit};

/// What kind of source site requires or checks for the owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SiteKind {
    GrantAct,
    AtOwnerTerminal,
    ConfirmOwner,
    IsTerminal,
}

impl SiteKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SiteKind::GrantAct => "grant_act",
            SiteKind::AtOwnerTerminal => "at_owner_terminal",
            SiteKind::ConfirmOwner => "confirm_owner",
            SiteKind::IsTerminal => "is_terminal",
        }
    }
}

/// One static act row in the owner-acts catalogue.
#[derive(Debug, Clone, Copy)]
pub struct ActSpec {
    pub act: &'static str,
    pub grant_const: Option<&'static str>,
    pub command: &'static str,
    pub audit_line_equivalent: bool,
    pub audit_line_reason: &'static str,
    pub signed_grant_can_lift: bool,
    pub signed_grant_act: Option<&'static str>,
    pub signed_grant_wired: bool,
    pub signed_grant_note: &'static str,
}

/// Expected call site of `confirm_owner`, `at_owner_terminal`, or `is_terminal` belonging to an act.
#[derive(Debug, Clone, Copy)]
pub struct ExpectedSite {
    pub file: &'static str,
    pub enclosing_fn: &'static str,
    /// Substring of the enclosing match arm pattern (or empty when not distinguished by match arm).
    pub arm_hint: &'static str,
    /// Substring of the call expression line (or empty when not needed).
    pub call_hint: &'static str,
    pub kind: SiteKind,
    pub act: &'static str,
    pub label: &'static str,
}

/// An audited non-act occurrence of `confirm_owner`, `at_owner_terminal`, or `is_terminal`.
#[derive(Debug, Clone, Copy)]
pub struct ClassifiedNonActSite {
    pub file: &'static str,
    pub enclosing_fn: &'static str,
    pub kind: SiteKind,
    pub category: NonActCategory,
    pub reason: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NonActCategory {
    GatePrimitive,
    NonOwnerTerminalCheck,
}

/// A grant act constant discovered by parsing `src/hub/grant.rs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundGrantAct {
    pub const_name: String,
    pub act: String,
    pub line: usize,
}

/// A call site discovered by parsing a Rust source file with `syn`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundCallSite {
    pub file: String,
    pub line: usize,
    pub kind: SiteKind,
    pub enclosing_fn: String,
    pub arm_context: String,
    pub snippet: String,
}

/// Resolved location in the rendered report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSite {
    pub file: String,
    pub line: usize,
    pub kind: SiteKind,
    pub context: String,
}

impl ResolvedSite {
    pub fn location(&self) -> String {
        format!("{}:{}", self.file, self.line)
    }
}

/// One resolved act row in the report.
#[derive(Debug, Clone)]
pub struct ResolvedAct {
    pub spec: ActSpec,
    pub sites: Vec<ResolvedSite>,
}

/// Non-act site resolved to its live `file:line`.
#[derive(Debug, Clone)]
pub struct ResolvedNonActSite {
    pub file: String,
    pub line: usize,
    pub kind: SiteKind,
    pub context: String,
    pub reason: &'static str,
}

impl ResolvedNonActSite {
    pub fn location(&self) -> String {
        format!("{}:{}", self.file, self.line)
    }
}

/// Full report produced by `stenio hub owner-acts`.
#[derive(Debug, Clone)]
pub struct Report {
    pub acts: Vec<ResolvedAct>,
    pub never_grantable: Vec<String>,
    pub gate_primitives: Vec<ResolvedNonActSite>,
    pub non_owner_terminal_sites: Vec<ResolvedNonActSite>,
}

/// Every act that still requires a person (or still carries a grant act definition).
pub const ACTS: &[ActSpec] = &[
    ActSpec {
        act: "quota.override",
        grant_const: Some("QUOTA"),
        command: "stenio hub quota override",
        audit_line_equivalent: false,
        audit_line_reason: "Lifting a quota cap authorizes paid API spend beyond the configured budget; an audit line only records spend after the fact.",
        signed_grant_can_lift: true,
        signed_grant_act: Some("quota.override"),
        signed_grant_wired: true,
        signed_grant_note: "Applied in grant::apply via quota::override_tx.",
    },
    ActSpec {
        act: "question.answer",
        grant_const: Some("ANSWER"),
        command: "stenio hub answer",
        audit_line_equivalent: false,
        audit_line_reason: "Records an owner policy, product or security decision that a worker escalated because it cannot decide alone.",
        signed_grant_can_lift: true,
        signed_grant_act: Some("question.answer"),
        signed_grant_wired: true,
        signed_grant_note: "Applied in grant::apply via ledger::answer_tx.",
    },
    ActSpec {
        act: "question.dismiss",
        grant_const: Some("DISMISS"),
        command: "stenio hub dismiss",
        audit_line_equivalent: false,
        audit_line_reason: "Dismisses a waiting question and clears its merge hold; agents already have audited `hub retire` for their own or stale (>24h) questions.",
        signed_grant_can_lift: true,
        signed_grant_act: Some("question.dismiss"),
        signed_grant_wired: true,
        signed_grant_note: "Applied in grant::apply via owner::end_question_tx.",
    },
    ActSpec {
        act: "row.reset_attempts",
        grant_const: Some("RESET"),
        command: "stenio hub reset-attempts",
        audit_line_equivalent: false,
        audit_line_reason: "The attempt cap is the retry circuit-breaker preventing runaway spend loops; a plain audit line lets a stuck loop reset itself.",
        signed_grant_can_lift: true,
        signed_grant_act: Some("row.reset_attempts"),
        signed_grant_wired: true,
        signed_grant_note: "Applied in grant::apply via ledger::reset_tx.",
    },
    ActSpec {
        act: "patch.apply",
        grant_const: Some("PATCH_APPLY"),
        command: "stenio hub grant request --batch",
        audit_line_equivalent: false,
        audit_line_reason: "Writes bytes into a repository, trust anchors included, on the owner's signature; the engine refuses a patch whose sha256 differs, so an audit line alone cannot stand in for the signature.",
        signed_grant_can_lift: true,
        signed_grant_act: Some("patch.apply"),
        signed_grant_wired: true,
        signed_grant_note: "Only inside a batch the owner signed; GATE-TRUST and GATE-SECRET stay ungrantable (NEVER_GRANTABLE).",
    },
    ActSpec {
        act: "batch",
        grant_const: Some("BATCH"),
        command: "stenio hub grant request --batch",
        audit_line_equivalent: false,
        audit_line_reason: "One signature over the digest of every act in the batch; each item is still recorded as its own ledger event.",
        signed_grant_can_lift: true,
        signed_grant_act: Some("batch"),
        signed_grant_wired: true,
        signed_grant_note: "Items are individually revocable before the signature; an item that cannot be granted does not block the others.",
    },
    ActSpec {
        act: "gate.override",
        grant_const: Some("GATE"),
        command: "stenio gate override",
        audit_line_equivalent: false,
        audit_line_reason: "Lifts a host command-gate rule protecting destructive, backup, history or guard actions.",
        signed_grant_can_lift: true,
        signed_grant_act: Some("gate.override"),
        signed_grant_wired: true,
        signed_grant_note: "Installed via `stenio hub grant install`; excludes GATE-TRUST and GATE-SECRET.",
    },
    ActSpec {
        act: "gate.session",
        grant_const: Some("GATE_SESSION"),
        command: "stenio hub grant request --act gate.session",
        audit_line_equivalent: false,
        audit_line_reason: "Lifts a command-gate rule for one harness session; carries the same boundary as gate.override.",
        signed_grant_can_lift: true,
        signed_grant_act: Some("gate.session"),
        signed_grant_wired: true,
        signed_grant_note: "Installed via `stenio hub grant install`; excludes GATE-TRUST and GATE-SECRET.",
    },
    ActSpec {
        act: "gate.never_grantable",
        grant_const: None,
        command: "stenio gate override --rule GATE-TRUST|GATE-SECRET",
        audit_line_equivalent: false,
        audit_line_reason: "Protects trust anchors (gate, grant, signer sources and binary) and clear-text secrets.",
        signed_grant_can_lift: false,
        signed_grant_act: None,
        signed_grant_wired: false,
        signed_grant_note: "No signed grant ever lifts GATE-TRUST or GATE-SECRET (NEVER_GRANTABLE in src/hub/grant.rs).",
    },
    ActSpec {
        act: "release.without_lease",
        grant_const: Some("RELEASE"),
        command: "stenio release-engine --without-lease",
        audit_line_equivalent: false,
        audit_line_reason: "Bypasses the release:<name> claim before tagging and rolling out production hosts; workers holding the claim need no owner act.",
        signed_grant_can_lift: true,
        signed_grant_act: Some("release.without_lease"),
        signed_grant_wired: true,
        signed_grant_note: "Consumed via `stenio release-engine --without-lease --grant <id>`.",
    },
    ActSpec {
        act: "merge.approve",
        grant_const: Some("MERGE"),
        command: "stenio hub approve-merge",
        audit_line_equivalent: false,
        audit_line_reason: "Approves merging a pull request that touches trust anchors, guards, CI checks or publishing workflows.",
        signed_grant_can_lift: true,
        signed_grant_act: Some("merge.approve"),
        signed_grant_wired: true,
        signed_grant_note: "Applied in grant::apply via owner::record_approvals.",
    },
    ActSpec {
        act: "backlog.adopt",
        grant_const: Some("ADOPT"),
        command: "stenio backlog adopt",
        audit_line_equivalent: true,
        audit_line_reason: "Already replaced by an append-only `backlog_adopt` ledger event with per-file hash/row diff and `--force` guard for dropped rows; only `grant::ADOPT` and `GATE-SELF` remain.",
        signed_grant_can_lift: true,
        signed_grant_act: Some("backlog.adopt"),
        signed_grant_wired: false,
        signed_grant_note: "Requestable and signable in grant.rs; `backlog adopt` already runs without a terminal.",
    },
    ActSpec {
        act: "backlog.close_unverified",
        grant_const: Some("CLOSE_UNVERIFIED"),
        command: "stenio backlog close --without-receipt",
        audit_line_equivalent: false,
        audit_line_reason: "Closes a row as resolved with no replay receipt; letting a worker waive proof with an audit line defeats proof-before-close.",
        signed_grant_can_lift: true,
        signed_grant_act: Some("backlog.close_unverified"),
        signed_grant_wired: false,
        signed_grant_note: "Requestable and signable in grant.rs; host-side `--grant` consumption is not yet wired in src/backlog/close.rs.",
    },
    ActSpec {
        act: "dispatch.resume",
        grant_const: Some("RESUME"),
        command: "stenio dispatch resume",
        audit_line_equivalent: false,
        audit_line_reason: "Clears the owner's kill-switch stop file halting unattended dispatch; an agent must not clear the kill-switch alone.",
        signed_grant_can_lift: true,
        signed_grant_act: Some("dispatch.resume"),
        signed_grant_wired: false,
        signed_grant_note: "Requestable and signable in grant.rs; host-side `--grant` consumption is not yet wired in src/hub/dispatch.rs.",
    },
];

/// Every `confirm_owner`, `at_owner_terminal`, and `is_terminal` call site mapped to its act.
pub const EXPECTED_SITES: &[ExpectedSite] = &[
    ExpectedSite {
        file: "src/hub/cli.rs",
        enclosing_fn: "execute_remote",
        arm_hint: "Cmd::Answer",
        call_hint: "",
        kind: SiteKind::AtOwnerTerminal,
        act: "question.answer",
        label: "execute_remote / Cmd::Answer",
    },
    ExpectedSite {
        file: "src/hub/cli.rs",
        enclosing_fn: "execute_remote",
        arm_hint: "Cmd::ResetAttempts",
        call_hint: "",
        kind: SiteKind::AtOwnerTerminal,
        act: "row.reset_attempts",
        label: "execute_remote / Cmd::ResetAttempts",
    },
    ExpectedSite {
        file: "src/hub/cli.rs",
        enclosing_fn: "execute_remote",
        arm_hint: "Cmd::Dismiss",
        call_hint: "",
        kind: SiteKind::AtOwnerTerminal,
        act: "question.dismiss",
        label: "execute_remote / Cmd::Dismiss",
    },
    ExpectedSite {
        file: "src/hub/cli.rs",
        enclosing_fn: "execute_remote",
        arm_hint: "Cmd::ApproveMerge",
        call_hint: "",
        kind: SiteKind::AtOwnerTerminal,
        act: "merge.approve",
        label: "execute_remote / Cmd::ApproveMerge",
    },
    ExpectedSite {
        file: "src/hub/cli.rs",
        enclosing_fn: "execute_remote",
        arm_hint: "QuotaCmd::Override",
        call_hint: "",
        kind: SiteKind::AtOwnerTerminal,
        act: "quota.override",
        label: "execute_remote / QuotaCmd::Override",
    },
    ExpectedSite {
        file: "src/hub/cli.rs",
        enclosing_fn: "execute_local",
        arm_hint: "Cmd::Answer",
        call_hint: "",
        kind: SiteKind::AtOwnerTerminal,
        act: "question.answer",
        label: "execute_local / Cmd::Answer",
    },
    ExpectedSite {
        file: "src/hub/cli.rs",
        enclosing_fn: "execute_local",
        arm_hint: "Cmd::Dismiss",
        call_hint: "",
        kind: SiteKind::AtOwnerTerminal,
        act: "question.dismiss",
        label: "execute_local / Cmd::Dismiss",
    },
    ExpectedSite {
        file: "src/hub/cli.rs",
        enclosing_fn: "execute_local",
        arm_hint: "Cmd::ApproveMerge",
        call_hint: "",
        kind: SiteKind::AtOwnerTerminal,
        act: "merge.approve",
        label: "execute_local / Cmd::ApproveMerge",
    },
    ExpectedSite {
        file: "src/hub/cli.rs",
        enclosing_fn: "execute_local",
        arm_hint: "Cmd::ResetAttempts",
        call_hint: "",
        kind: SiteKind::AtOwnerTerminal,
        act: "row.reset_attempts",
        label: "execute_local / Cmd::ResetAttempts",
    },
    ExpectedSite {
        file: "src/hub/cli.rs",
        enclosing_fn: "execute_local",
        arm_hint: "QuotaCmd::Override",
        call_hint: "",
        kind: SiteKind::AtOwnerTerminal,
        act: "quota.override",
        label: "execute_local / QuotaCmd::Override",
    },
    ExpectedSite {
        file: "src/gate/mod.rs",
        enclosing_fn: "owner_override",
        arm_hint: "",
        call_hint: "confirm_owner",
        kind: SiteKind::ConfirmOwner,
        act: "gate.override",
        label: "owner_override / confirm_owner",
    },
    ExpectedSite {
        file: "src/backlog/close.rs",
        enclosing_fn: "run_cli",
        arm_hint: "",
        call_hint: "UNVERIFIED",
        kind: SiteKind::ConfirmOwner,
        act: "backlog.close_unverified",
        label: "run_cli / confirm_owner(\"UNVERIFIED\")",
    },
    ExpectedSite {
        file: "src/hub/dispatch.rs",
        enclosing_fn: "execute",
        arm_hint: "Cmd::Resume",
        call_hint: "RESUME",
        kind: SiteKind::ConfirmOwner,
        act: "dispatch.resume",
        label: "execute / Cmd::Resume",
    },
    ExpectedSite {
        file: "src/release_engine.rs",
        enclosing_fn: "run_auto",
        arm_hint: "",
        call_hint: "lease_gate",
        kind: SiteKind::IsTerminal,
        act: "release.without_lease",
        label: "run_auto / lease_gate(is_terminal)",
    },
    ExpectedSite {
        file: "src/release_engine.rs",
        enclosing_fn: "run_cli",
        arm_hint: "",
        call_hint: "lease_gate",
        kind: SiteKind::IsTerminal,
        act: "release.without_lease",
        label: "run_cli / lease_gate(is_terminal)",
    },
];

/// Audited non-act occurrences of the owner-check primitives and hook stdin guards.
pub const NON_ACT_SITES: &[ClassifiedNonActSite] = &[
    ClassifiedNonActSite {
        file: "src/hub/owner.rs",
        enclosing_fn: "at_owner_terminal",
        kind: SiteKind::IsTerminal,
        category: NonActCategory::GatePrimitive,
        reason: "Implementation of hub::owner::at_owner_terminal().",
    },
    ClassifiedNonActSite {
        file: "src/gate/grant.rs",
        enclosing_fn: "confirm_owner",
        kind: SiteKind::IsTerminal,
        category: NonActCategory::GatePrimitive,
        reason: "Implementation of gate::grant::confirm_owner().",
    },
    ClassifiedNonActSite {
        file: "src/gate/mod.rs",
        enclosing_fn: "confirm_owner",
        kind: SiteKind::ConfirmOwner,
        category: NonActCategory::GatePrimitive,
        reason: "Wrapper delegating gate::confirm_owner() to gate::grant::confirm_owner().",
    },
    ClassifiedNonActSite {
        file: "src/hub/hooks.rs",
        enclosing_fn: "read_payload_up_to",
        kind: SiteKind::IsTerminal,
        category: NonActCategory::NonOwnerTerminalCheck,
        reason: "Avoid blocking on interactive stdin when no hook payload is piped.",
    },
    ClassifiedNonActSite {
        file: "src/gate/mod.rs",
        enclosing_fn: "read_input",
        kind: SiteKind::IsTerminal,
        category: NonActCategory::NonOwnerTerminalCheck,
        reason: "Avoid blocking on interactive stdin when no gate hook payload is piped.",
    },
];

/// Compiled-in source files scanned at runtime so `file:line` matches the running binary.
const EMBEDDED_SOURCES: &[(&str, &str)] = &[
    ("src/hub/grant.rs", include_str!("grant.rs")),
    ("src/hub/cli.rs", include_str!("cli.rs")),
    ("src/hub/dispatch.rs", include_str!("dispatch.rs")),
    ("src/backlog/close.rs", include_str!("../backlog/close.rs")),
    ("src/gate/mod.rs", include_str!("../gate/mod.rs")),
    (
        "src/release_engine.rs",
        include_str!("../release_engine.rs"),
    ),
    ("src/hub/owner.rs", include_str!("owner.rs")),
    ("src/gate/grant.rs", include_str!("../gate/grant.rs")),
    ("src/hub/hooks.rs", include_str!("hooks.rs")),
];

fn is_cfg_test(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("cfg") {
            return false;
        }
        let mut found = false;
        let _ = attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("test") {
                found = true;
            }
            Ok(())
        });
        found
    })
}

/// Extracts every `pub const <IDENT>: &str = "<act>";` from `src/hub/grant.rs`.
pub fn scan_grant_acts(src: &str) -> Result<Vec<FoundGrantAct>, String> {
    let ast = syn::parse_file(src).map_err(|e| format!("parse src/hub/grant.rs: {e}"))?;
    let mut found = Vec::new();
    for item in ast.items {
        let syn::Item::Const(c) = item else {
            continue;
        };
        if !matches!(c.vis, syn::Visibility::Public(_)) || is_cfg_test(&c.attrs) {
            continue;
        }
        if let syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Str(s),
            ..
        }) = *c.expr
        {
            found.push(FoundGrantAct {
                const_name: c.ident.to_string(),
                act: s.value(),
                line: c.ident.span().start().line,
            });
        }
    }
    Ok(found)
}

/// Extracts the line of `pub const NEVER_GRANTABLE` and its rule literals from `src/hub/grant.rs`.
pub fn scan_never_grantable(src: &str) -> Result<(Option<usize>, Vec<String>), String> {
    let ast = syn::parse_file(src).map_err(|e| format!("parse src/hub/grant.rs: {e}"))?;
    for item in ast.items {
        let syn::Item::Const(c) = item else {
            continue;
        };
        if c.ident != "NEVER_GRANTABLE" {
            continue;
        }
        let line = c.ident.span().start().line;
        let mut rules = Vec::new();
        if let syn::Expr::Array(arr) = *c.expr {
            for elem in arr.elems {
                if let syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(s),
                    ..
                }) = elem
                {
                    rules.push(s.value());
                }
            }
        }
        return Ok((Some(line), rules));
    }
    Ok((None, Vec::new()))
}

struct SiteVisitor<'a> {
    file: &'a str,
    lines: Vec<&'a str>,
    fn_stack: Vec<String>,
    arm_stack: Vec<String>,
    found: Vec<FoundCallSite>,
    seen: BTreeSet<(usize, SiteKind)>,
}

impl<'a> SiteVisitor<'a> {
    fn new(file: &'a str, src: &'a str) -> Self {
        Self {
            file,
            lines: src.lines().collect(),
            fn_stack: Vec::new(),
            arm_stack: Vec::new(),
            found: Vec::new(),
            seen: BTreeSet::new(),
        }
    }

    fn record(&mut self, line: usize, kind: SiteKind) {
        if !self.seen.insert((line, kind)) {
            return;
        }
        let snippet = self
            .lines
            .get(line.saturating_sub(1))
            .map(|l| l.trim().to_string())
            .unwrap_or_default();
        let enclosing_fn = self.fn_stack.last().cloned().unwrap_or_default();
        let arm_context = self.arm_stack.join(" -> ");
        self.found.push(FoundCallSite {
            file: self.file.to_string(),
            line,
            kind,
            enclosing_fn,
            arm_context,
            snippet,
        });
    }
}

impl<'ast> Visit<'ast> for SiteVisitor<'_> {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if is_cfg_test(&node.attrs) {
            return;
        }
        visit::visit_item_mod(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        if is_cfg_test(&node.attrs) {
            return;
        }
        self.fn_stack.push(node.sig.ident.to_string());
        visit::visit_item_fn(self, node);
        self.fn_stack.pop();
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if is_cfg_test(&node.attrs) {
            return;
        }
        self.fn_stack.push(node.sig.ident.to_string());
        visit::visit_impl_item_fn(self, node);
        self.fn_stack.pop();
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        if is_cfg_test(&node.attrs) {
            return;
        }
        visit::visit_item_impl(self, node);
    }

    fn visit_arm(&mut self, node: &'ast syn::Arm) {
        let pat = quote::ToTokens::to_token_stream(&node.pat)
            .to_string()
            .replace(" :: ", "::");
        self.arm_stack.push(pat);
        visit::visit_arm(self, node);
        self.arm_stack.pop();
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = &*node.func
            && let Some(last) = path.path.segments.last()
        {
            let name = last.ident.to_string();
            let line = last.ident.span().start().line;
            if name == "confirm_owner" {
                self.record(line, SiteKind::ConfirmOwner);
            } else if name == "at_owner_terminal" {
                self.record(line, SiteKind::AtOwnerTerminal);
            }
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        if node.method == "is_terminal" {
            self.record(node.method.span().start().line, SiteKind::IsTerminal);
        }
        visit::visit_expr_method_call(self, node);
    }
}

/// Scans one Rust source file (excluding `#[cfg(test)]` items) for `confirm_owner`,
/// `at_owner_terminal`, and `is_terminal` call sites.
pub fn scan_call_sites(rel_path: &str, src: &str) -> Result<Vec<FoundCallSite>, String> {
    let ast = syn::parse_file(src).map_err(|e| format!("parse {rel_path}: {e}"))?;
    let mut visitor = SiteVisitor::new(rel_path, src);
    visitor.visit_file(&ast);
    Ok(visitor.found)
}

fn matches_expected(site: &FoundCallSite, rule: &ExpectedSite) -> bool {
    site.file == rule.file
        && site.kind == rule.kind
        && site.enclosing_fn == rule.enclosing_fn
        && (rule.arm_hint.is_empty() || site.arm_context.contains(rule.arm_hint))
        && (rule.call_hint.is_empty() || site.snippet.contains(rule.call_hint))
}

fn matches_non_act(site: &FoundCallSite, rule: &ClassifiedNonActSite) -> bool {
    site.file == rule.file && site.kind == rule.kind && site.enclosing_fn == rule.enclosing_fn
}

/// Checks that every grant act constant in `grant_src` has a row in `ACTS` and none is stale.
#[cfg(test)]
pub fn verify_grant_acts(grant_src: &str) -> Result<Vec<FoundGrantAct>, Vec<String>> {
    let found = match scan_grant_acts(grant_src) {
        Ok(f) => f,
        Err(e) => return Err(vec![e]),
    };
    let mut errors = Vec::new();
    let catalog_acts: BTreeSet<&str> = ACTS.iter().map(|a| a.act).collect();
    let found_acts: BTreeSet<&str> = found.iter().map(|f| f.act.as_str()).collect();
    for hit in &found {
        if !catalog_acts.contains(hit.act.as_str()) {
            errors.push(format!(
                "uncatalogued grant act '{}' ({}) at src/hub/grant.rs:{}",
                hit.act, hit.const_name, hit.line
            ));
        }
    }
    for spec in ACTS {
        if let Some(const_name) = spec.grant_const
            && !found_acts.contains(spec.act)
        {
            errors.push(format!(
                "stale grant act '{}' ({const_name}) in owner_acts::ACTS: not in src/hub/grant.rs",
                spec.act
            ));
        }
    }
    if errors.is_empty() {
        Ok(found)
    } else {
        Err(errors)
    }
}

/// Checks that every `confirm_owner`, `at_owner_terminal`, and `is_terminal` call site across
/// `sources` is accounted for by `EXPECTED_SITES` or `NON_ACT_SITES`, and no expectation is stale.
#[cfg(test)]
pub fn verify_call_sites(sources: &[(&str, &str)]) -> Result<Vec<FoundCallSite>, Vec<String>> {
    let mut all_found = Vec::new();
    let mut errors = Vec::new();
    for &(rel_path, src) in sources {
        match scan_call_sites(rel_path, src) {
            Ok(mut sites) => all_found.append(&mut sites),
            Err(e) => errors.push(e),
        }
    }
    let mut matched_expected = vec![false; EXPECTED_SITES.len()];
    let mut matched_non_act = vec![false; NON_ACT_SITES.len()];
    for site in &all_found {
        let mut accounted = false;
        for (i, rule) in EXPECTED_SITES.iter().enumerate() {
            if matches_expected(site, rule) {
                matched_expected[i] = true;
                accounted = true;
            }
        }
        for (i, rule) in NON_ACT_SITES.iter().enumerate() {
            if matches_non_act(site, rule) {
                matched_non_act[i] = true;
                accounted = true;
            }
        }
        if !accounted {
            errors.push(format!(
                "uncatalogued {} call site at {}:{} (in fn {}, arm '{}'): {}",
                site.kind.as_str(),
                site.file,
                site.line,
                site.enclosing_fn,
                site.arm_context,
                site.snippet
            ));
        }
    }
    for (i, rule) in EXPECTED_SITES.iter().enumerate() {
        if !matched_expected[i] {
            errors.push(format!(
                "stale expected {} site for '{}' in {}::{} ({})",
                rule.kind.as_str(),
                rule.act,
                rule.file,
                rule.enclosing_fn,
                rule.label
            ));
        }
    }
    for (i, rule) in NON_ACT_SITES.iter().enumerate() {
        if !matched_non_act[i] {
            errors.push(format!(
                "stale non-act {} site in {}::{}",
                rule.kind.as_str(),
                rule.file,
                rule.enclosing_fn
            ));
        }
    }
    if errors.is_empty() {
        Ok(all_found)
    } else {
        Err(errors)
    }
}

/// Builds the live owner-acts report from the compiled-in sources.
pub fn report() -> Report {
    let grant_src = EMBEDDED_SOURCES
        .iter()
        .find(|(p, _)| *p == "src/hub/grant.rs")
        .map(|(_, s)| *s)
        .unwrap_or_default();
    let grant_acts = scan_grant_acts(grant_src).unwrap_or_default();
    let (never_line, never_grantable) = scan_never_grantable(grant_src).unwrap_or_default();

    let mut sites_by_act: BTreeMap<&str, Vec<ResolvedSite>> = BTreeMap::new();
    for hit in &grant_acts {
        if let Some(spec) = ACTS.iter().find(|a| a.act == hit.act) {
            sites_by_act
                .entry(spec.act)
                .or_default()
                .push(ResolvedSite {
                    file: "src/hub/grant.rs".to_string(),
                    line: hit.line,
                    kind: SiteKind::GrantAct,
                    context: hit.const_name.clone(),
                });
        }
    }
    if let Some(line) = never_line {
        sites_by_act
            .entry("gate.never_grantable")
            .or_default()
            .push(ResolvedSite {
                file: "src/hub/grant.rs".to_string(),
                line,
                kind: SiteKind::GrantAct,
                context: "NEVER_GRANTABLE".to_string(),
            });
    }

    let mut gate_primitives = Vec::new();
    let mut non_owner_terminal_sites = Vec::new();

    for &(rel_path, src) in EMBEDDED_SOURCES {
        let Ok(found) = scan_call_sites(rel_path, src) else {
            continue;
        };
        for site in found {
            for rule in EXPECTED_SITES {
                if matches_expected(&site, rule) {
                    let resolved = ResolvedSite {
                        file: site.file.clone(),
                        line: site.line,
                        kind: site.kind,
                        context: rule.label.to_string(),
                    };
                    sites_by_act
                        .entry(rule.act)
                        .or_default()
                        .push(resolved.clone());
                    // `owner_override`'s `confirm_owner` is also the terminal gate for
                    // `GATE-TRUST` and `GATE-SECRET`, which no signed grant lifts.
                    if rule.act == "gate.override" && site.file == "src/gate/mod.rs" {
                        sites_by_act
                            .entry("gate.never_grantable")
                            .or_default()
                            .push(resolved);
                    }
                }
            }
            for rule in NON_ACT_SITES {
                if matches_non_act(&site, rule) {
                    let resolved = ResolvedNonActSite {
                        file: site.file.clone(),
                        line: site.line,
                        kind: site.kind,
                        context: site.enclosing_fn.clone(),
                        reason: rule.reason,
                    };
                    match rule.category {
                        NonActCategory::GatePrimitive => gate_primitives.push(resolved),
                        NonActCategory::NonOwnerTerminalCheck => {
                            non_owner_terminal_sites.push(resolved)
                        }
                    }
                }
            }
        }
    }

    let acts = ACTS
        .iter()
        .map(|&spec| ResolvedAct {
            spec,
            sites: sites_by_act.remove(spec.act).unwrap_or_default(),
        })
        .collect();

    Report {
        acts,
        never_grantable,
        gate_primitives,
        non_owner_terminal_sites,
    }
}

fn site_fields(
    location: String,
    file: &str,
    line: usize,
    kind: &str,
    context: &str,
) -> serde_json::Map<String, Value> {
    let mut m = serde_json::Map::new();
    m.insert("location".into(), json!(location));
    m.insert("file".into(), json!(file));
    m.insert("line".into(), json!(line));
    m.insert("kind".into(), json!(kind));
    m.insert("context".into(), json!(context));
    m
}

fn site_json(s: &ResolvedSite) -> Value {
    Value::Object(site_fields(
        s.location(),
        &s.file,
        s.line,
        s.kind.as_str(),
        &s.context,
    ))
}

fn non_act_json(s: &ResolvedNonActSite) -> Value {
    let mut m = site_fields(s.location(), &s.file, s.line, s.kind.as_str(), &s.context);
    m.insert("reason".into(), json!(s.reason));
    Value::Object(m)
}

impl Report {
    /// Acts with an audit-line equivalent, and acts a signed grant can lift.
    fn counts(&self) -> (usize, usize) {
        let count = |keep: fn(&ActSpec) -> bool| self.acts.iter().filter(|a| keep(&a.spec)).count();
        (
            count(|s| s.audit_line_equivalent),
            count(|s| s.signed_grant_can_lift),
        )
    }
}

impl Report {
    /// Machine-readable JSON output for `stenio hub owner-acts --json`.
    pub fn document(&self) -> Value {
        let (audit_eq, grantable) = self.counts();
        let acts: Vec<Value> = self
            .acts
            .iter()
            .map(|entry| {
                let primary = entry.sites.first();
                let locations: Vec<String> =
                    entry.sites.iter().map(ResolvedSite::location).collect();
                let sites: Vec<Value> = entry.sites.iter().map(site_json).collect();
                json!({
                    "act": entry.spec.act,
                    "grant_const": entry.spec.grant_const,
                    "file": primary.map(|s| s.file.as_str()).unwrap_or(""),
                    "line": primary.map(|s| s.line).unwrap_or(0),
                    "location": primary.map(ResolvedSite::location).unwrap_or_default(),
                    "locations": locations,
                    "command": entry.spec.command,
                    "sites": sites,
                    "audit_line_equivalent": entry.spec.audit_line_equivalent,
                    "audit_line_reason": entry.spec.audit_line_reason,
                    "signed_grant_can_lift": entry.spec.signed_grant_can_lift,
                    "signed_grant_act": entry.spec.signed_grant_act,
                    "signed_grant_wired": entry.spec.signed_grant_wired,
                    "signed_grant_note": entry.spec.signed_grant_note,
                })
            })
            .collect();
        let primitives: Vec<Value> = self.gate_primitives.iter().map(non_act_json).collect();
        let non_owner: Vec<Value> = self
            .non_owner_terminal_sites
            .iter()
            .map(non_act_json)
            .collect();
        json!({
            "ok": true,
            "count": self.acts.len(),
            "audit_line_equivalent_count": audit_eq,
            "signed_grant_count": grantable,
            "never_grantable": self.never_grantable,
            "acts": acts,
            "gate_primitives": primitives,
            "non_owner_terminal_sites": non_owner,
        })
    }

    /// Plain-text report for `stenio hub owner-acts`.
    pub fn text(&self) -> String {
        let (audit_eq, grantable) = self.counts();
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Owner acts ({} acts; {} audit-line equivalent, {} liftable by signed grant)\n",
            self.acts.len(),
            audit_eq,
            grantable
        );
        let _ = writeln!(
            out,
            "{:<25} {:<9} {:<13} LOCATIONS",
            "ACT", "AUDIT_EQ", "SIGNED_GRANT"
        );
        for entry in &self.acts {
            let audit = if entry.spec.audit_line_equivalent {
                "yes"
            } else {
                "no"
            };
            let grant = match (
                entry.spec.signed_grant_can_lift,
                entry.spec.signed_grant_wired,
            ) {
                (true, true) => "yes (wired)",
                (true, false) => "yes (grant)",
                (false, _) => "no",
            };
            let locs = entry
                .sites
                .iter()
                .map(ResolvedSite::location)
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(
                out,
                "{:<25} {:<9} {:<13} {}",
                entry.spec.act, audit, grant, locs
            );
        }
        let _ = writeln!(
            out,
            "\nNever grantable gate rules: {}",
            self.never_grantable.join(", ")
        );
        for (label, sites) in [
            ("Gate primitives", &self.gate_primitives),
            ("Non-owner terminal checks", &self.non_owner_terminal_sites),
        ] {
            let list = sites
                .iter()
                .map(ResolvedNonActSite::location)
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(out, "{label} ({}): {list}", sites.len());
        }
        out
    }
}

#[cfg(test)]
#[path = "owner_acts_test.rs"]
mod tests;
