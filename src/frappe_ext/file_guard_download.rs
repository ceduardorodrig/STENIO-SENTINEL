//! FRAPPE-FILE-GUARD-DOWNLOAD-PATH (GB-821).

use super::*;

pub(super) static ITEM: Item = Item {
    severity: Severity::Warning,
    rule,
    self_test,
    explain: RuleExplanation {
        id: "FRAPPE-FILE-GUARD-DOWNLOAD-PATH",
        name: "File Guard Registered As A Hook With Nothing On The Serving Path",
        severity: "WARNING",
        tag: "frappe",
        summary: "`hooks.py` registers `File` under `has_permission` / `permission_query_conditions` and the app neither overrides the File controller nor has a test that downloads a file: the guard answers on the Desk path, the bytes are served by another path.",
        rationale: "GB-821: miracena ships its consent guard as the `access.file_has_permission` hook. frappe/core/doctype/file/utils.py:500 `find_file_by_url` selects the row by `file_url` and serves it when `File.is_downloadable()` agrees — `return has_permission(self, \"read\")` (frappe/core/doctype/file/file.py:885), the module-level function at file.py:1064, which never consults the app's `has_permission` hook. The guard and the serving route are two different paths, and nothing in the app proves they answer the same.",
        bad_example: "has_permission = {\"File\": \"miracena.access.file_has_permission\"}",
        good_example: "override_doctype_class = {\"File\": \"miracena.access.ConsentFile\"}\n# plus a test that downloads the attachment and asserts 403",
        remediation: "Give the app a File controller (`override_doctype_class`) that answers `is_downloadable`, or prove the hook with a test that downloads the file over HTTP.",
    },
};

/// True when `hooks.py` maps `File` in `override_doctype_class`, comments dropped first.
fn overrides_file(hooks: &str) -> bool {
    let clean: String = hooks
        .lines()
        .map(super::super::strip_comment)
        .map(|line| format!("{line}\n"))
        .collect();
    clean
        .match_indices("override_doctype_class")
        .any(|(at, _)| {
            let rest = clean.get(at..).unwrap_or_default();
            let Some(brace) = rest.find('{') else {
                return false;
            };
            super::super::balanced_at(rest, brace, b'{', b'}')
                .and_then(|(_, end)| rest.get(brace..end))
                .is_some_and(|block| block.contains("\"File\"") || block.contains("'File'"))
        })
}

/// First `tests/` line that fetches a file over HTTP, as `(path, line)`.
///
/// The marker list is the route, not the framework: `download` covers a test named
/// `test_download_*` or a call to `file_manager.download`, `/api/method/` a request to the
/// whitelisted route, and `find_file_by_url` / `is_downloadable` the two functions the serving
/// path runs.
fn download_test(c: &Ctx) -> Option<(String, usize)> {
    const ROUTE: &[&str] = &[
        "download",
        "find_file_by_url",
        "/api/method/",
        "is_downloadable",
    ];
    for (path, _, text) in test_modules(c) {
        for (i, raw) in text.lines().enumerate() {
            let code = super::super::strip_comment(raw);
            if ROUTE.iter().any(|marker| code.contains(marker)) {
                return Some((path, i + 1));
            }
        }
    }
    None
}

/// The line of `hooks.py` that registers the File guard: the first assignment a reader sees.
fn guard_line(hooks: &str) -> (usize, String) {
    for (i, raw) in hooks.lines().enumerate() {
        let code = super::super::strip_comment(raw);
        let head = code.trim_start();
        if head.starts_with("has_permission") || head.starts_with("permission_query_conditions") {
            return (i + 1, head.trim_end().to_string());
        }
    }
    (1, "File".to_string())
}

fn rule(c: &Ctx) -> Vec<Violation> {
    let hooks = super::super::read(&c.pkg.join("hooks.py"));
    if hooks.is_empty() || !super::super::scoped_doctypes(c).contains("File") {
        return Vec::new();
    }
    if overrides_file(&hooks) || download_test(c).is_some() {
        return Vec::new();
    }
    let (line, snippet) = guard_line(&hooks);
    vec![hit(
        &ITEM,
        &rel(&c.root, &c.pkg.join("hooks.py")),
        line,
        &snippet,
        "hooks.py registers `File` (has_permission / permission_query_conditions), and the app has neither an `override_doctype_class` for File nor a test that downloads one: the hook answers on the Desk path, while `find_file_by_url` serves the bytes through `File.is_downloadable()` — the guard and the route can disagree, and nothing here shows they do not.".to_string(),
    )]
}

fn self_test() -> bool {
    let hook =
        "app_name = \"app\"\nhas_permission = {\"File\": \"app.perms.file_has_permission\"}\n";
    let run = |files: &[(&str, &str)]| count(&ITEM, files);
    run(&[("app/hooks.py", hook)]) == Some(1)
        && run(&[(
            "app/hooks.py",
            "app_name = \"app\"\nhas_permission = {\"File\": \"app.perms.file_has_permission\"}\noverride_doctype_class = {\"File\": \"app.perms.ConsentFile\"}\n",
        )]) == Some(0)
        && run(&[
            (
                "app/hooks.py",
                "app_name = \"app\"\nhas_permission = {\"File\": \"app.perms.file_has_permission\"}\noverride_doctype_class = {\"File\": \"app.perms.ConsentFile\"}\n",
            ),
            (
                "app/tests/test_download.py",
                "def test_download_consent_pdf(client):\n\tassert client.get(\"/private/files/x.pdf\").status_code == 403\n",
            ),
        ]) == Some(0)
        && run(&[
            ("app/hooks.py", hook),
            (
                "app/tests/test_download.py",
                "def test_download_consent_pdf(client):\n\tassert client.get(\"/private/files/x.pdf\").status_code == 403\n",
            ),
        ]) == Some(0)
        && run(&[(
            "app/hooks.py",
            "app_name = \"app\"\n# has_permission = {\"File\": \"app.perms.file_has_permission\"}\n",
        )]) == Some(0)
        && run(&[(
            "app/hooks.py",
            "app_name = \"app\"\ndoc_events = {\"Project\": {\"validate\": \"app.p.validate\"}}\n",
        )]) == Some(0)
}
