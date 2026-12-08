//! `HL-DIRECT-SCANOUT-NEEDS-NON-SHADER-CM` (GB-277): direct scanout is enabled while the
//! non-shader composition path is left on, so a Wayland Proton game black-screens.

use super::{SourceFile, case, fixture};
use crate::engine::Violation;
use crate::explain::RuleExplanation;
use crate::rule::Severity;

pub const RULE_ID: &str = "HL-DIRECT-SCANOUT-NEEDS-NON-SHADER-CM";

pub const EXPLAIN: RuleExplanation = RuleExplanation {
    id: RULE_ID,
    name: "Direct Scanout With The Non-Shader Composition Path On",
    severity: "ERROR",
    tag: "gaming",
    summary: "A Hyprland Lua `render` table that sets `direct_scanout = 2` without setting `non_shader_cm = 0` (a value computed at load is not judged).",
    rationale: "GB-277, 2026-11-21 on psicopompo: Returnal (1649240) under PROTON_ENABLE_WAYLAND=1 with direct_scanout=2 stayed black in solitary mode until a scratchpad or workspace switch forced composition; `render:non_shader_cm = 0` fixed it (misc.lua:57). The compositor reads both options from the same table, so a reader that turns direct scanout on and leaves the non-shader path on ships the black screen with it.",
    bad_example: "render = { direct_scanout = 2 }",
    good_example: "render = {\n    direct_scanout = 2,\n    non_shader_cm = 0,\n}",
    remediation: "Set `render:non_shader_cm = 0` in the same render table.",
};

/// A source with its comments blanked: `--` to the end of the line and `--[[ … ]]` blocks. Line
/// count is preserved, so every anchor stays the line the reader sees.
fn without_comments(src: &str) -> String {
    let chars: Vec<char> = src.chars().collect();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied().unwrap_or(' ');
        if c == '-' && next == '-' {
            let long = chars.get(i + 2) == Some(&'[') && chars.get(i + 3) == Some(&'[');
            if long {
                i += 4;
                while i < chars.len() && !(chars[i] == ']' && chars.get(i + 1) == Some(&']')) {
                    if chars[i] == '\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
                i = (i + 2).min(chars.len());
            } else {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

/// True when `line` assigns a table to `render` (`render = {`), the Lua shape Hyprland reads.
fn opens_render(line: &str) -> bool {
    let Some(at) = line.find("render") else {
        return false;
    };
    if line[..at]
        .chars()
        .next_back()
        .is_some_and(|c| c.is_alphanumeric() || c == '_')
    {
        return false;
    }
    let Some(rest) = line[at + "render".len()..].trim_start().strip_prefix('=') else {
        return false;
    };
    rest.trim_start().starts_with('{')
}

/// Bodies of every `render = { … }` table of a Lua source, with the 1-based line of its
/// `direct_scanout` key (or of the `render` key when the table does not name one).
fn render_tables(src: &str) -> Vec<(usize, String)> {
    let code = without_comments(src);
    let lines: Vec<&str> = code.lines().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < lines.len() {
        if !opens_render(lines[i]) {
            i += 1;
            continue;
        }
        let opened = i + 1;
        let mut key_line = None;
        let mut depth = 0i32;
        let mut body = String::new();
        while i < lines.len() {
            depth += lines[i].matches('{').count() as i32 - lines[i].matches('}').count() as i32;
            if key_line.is_none() && lines[i].contains("direct_scanout") {
                key_line = Some(i + 1);
            }
            body.push_str(lines[i]);
            body.push('\n');
            i += 1;
            if depth <= 0 {
                break;
            }
        }
        out.push((key_line.unwrap_or(opened), body));
    }
    out
}

/// Value of `key = <value>` inside a table body, up to the next comma, newline or `}`.
fn assigned(body: &str, key: &str) -> Option<String> {
    let mut from = 0usize;
    while let Some(at) = body[from..].find(key) {
        let start = from + at;
        from = start + key.len();
        if body[..start]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_alphanumeric() || c == '_')
        {
            continue;
        }
        let Some(rest) = body[from..].trim_start().strip_prefix('=') else {
            continue;
        };
        // `==` is a comparison, never the assignment this rule reads
        if rest.starts_with('=') {
            continue;
        }
        let value: String = rest
            .trim_start()
            .chars()
            .take_while(|c| !matches!(c, ',' | '\n' | '}'))
            .collect();
        return Some(value.trim().to_string());
    }
    None
}

pub fn lint(files: &[SourceFile]) -> Vec<Violation> {
    let mut out = Vec::new();
    for f in files.iter().filter(|f| f.path.ends_with(".lua")) {
        for (line, body) in render_tables(&f.content) {
            if assigned(&body, "direct_scanout").as_deref() != Some("2") {
                continue;
            }
            let cm = assigned(&body, "non_shader_cm");
            if cm.as_deref() == Some("0") {
                continue;
            }
            let said = match &cm {
                Some(v) => format!("render:non_shader_cm = {v}"),
                None => "no render:non_shader_cm".to_string(),
            };
            out.push(super::violation(
                RULE_ID,
                Severity::Error,
                &f.path,
                line,
                &format!("direct_scanout = 2, {said}"),
                format!(
                    "direct scanout is on with {said}: a Wayland Proton game stays black until a workspace switch forces composition"
                ),
                "Set render:non_shader_cm = 0 in the same render table.",
            ));
        }
    }
    out
}

pub fn self_test_cases() -> Vec<(String, bool)> {
    let n = |src: &str| lint(&fixture(&[("misc.lua", src)])).len();
    vec![
        case(
            "direct-scanout: 2 without non_shader_cm fires",
            n("hl.config({\n  render = {\n    direct_scanout = 2,\n  },\n})\n") == 1,
        ),
        case(
            "direct-scanout: 2 with non_shader_cm = 1 fires",
            n(
                "hl.config({\n  render = {\n    direct_scanout = 2,\n    non_shader_cm = 1,\n  },\n})\n",
            ) == 1,
        ),
        case(
            "direct-scanout: 2 with non_shader_cm = 0 is clean",
            n(
                "hl.config({\n  render = {\n    direct_scanout = 2,\n    non_shader_cm = 0,\n  },\n})\n",
            ) == 0,
        ),
        case(
            "direct-scanout: a mode computed at load is not judged",
            n("hl.config({\n  render = {\n    direct_scanout = get_scanout_mode(),\n  },\n})\n")
                == 0,
        ),
        case(
            "direct-scanout: a commented-out option is not read",
            n(
                "hl.config({\n  render = {\n    direct_scanout = 2,\n    -- non_shader_cm = 1,\n    non_shader_cm = 0,\n  },\n})\n",
            ) == 0,
        ),
    ]
}
