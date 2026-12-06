//! FRAPPE-TEST-VERDICT (GB-057).

use super::*;

pub(super) static ITEM: Item = Item {
    severity: Severity::Error,
    rule,
    self_test,
    explain: RuleExplanation {
        id: "FRAPPE-TEST-VERDICT",
        name: "Site Test Without A Verdict Line And A Failing Exit",
        severity: "ERROR",
        tag: "frappe",
        summary: "Every module of the rehearsal list (or, without a rehearsal script inside this tree, every `tests/*.py` with `run()` that has half of the contract) must, inside `run()`, print `<module> OK` or `<module> N FAILED` and raise `SystemExit(1)` (or `sys.exit(1 ...)`) on failure. The list is read from the rehearsal script of the tree under audit only: a script that lives in a sibling checkout is not this repository's rehearsal (GB-304).",
        rationale: "GB-057: rehearse.sh accepted a module whose log had no Traceback/FAIL; 12 of 18 modules printed 'expected X, got Y' and exited 0, so '18 module(s) green' proved nothing. FRAPPE-REHEARSAL-VERDICT holds the script side; this holds the module side. GB-304: the search for that script climbed into the parent directory, so the same tree was judged against another checkout's module list on a workstation and against its own in CI.",
        bad_example: "def run():\n\tprint(\"\\n\".join(failures) or \"all good\")",
        good_example: "def run():\n\tprint(\"w4 \" + (\"OK\" if not failures else f\"{len(failures)} FAILED\"))\n\tif failures:\n\t\traise SystemExit(1)",
        remediation: "End `run()` with the `<module> OK` / `<module> N FAILED` print and `raise SystemExit(1)` on failure.",
    },
};

/// `(0-based line, text)` of the top-level `def run(` block.
fn run_body(text: &str) -> Option<(usize, String)> {
    let lines: Vec<&str> = text.lines().collect();
    let (s, e) = functions(&lines)
        .into_iter()
        .find(|(s, _)| lines[*s].starts_with("def run("))?;
    let code: Vec<&str> = lines[s..e]
        .iter()
        .copied()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect();
    Some((s, code.join("\n")))
}

fn rule(c: &Ctx) -> Vec<Violation> {
    let listed: Option<Vec<String>> = super::rehearsal_list(c);
    let mut out = Vec::new();
    for (path, file, text) in test_modules(c) {
        let Some(module) = file.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let Some((at, body)) = run_body(&text) else {
            continue;
        };
        let verdict = body.contains("print(")
            && (body.contains(&format!("\"{module} ")) || body.contains(&format!("{module} OK")))
            && body.contains("OK")
            && body.contains("FAILED");
        let exits = body.contains("SystemExit(1") || body.contains("sys.exit(1");
        let in_scope = match &listed {
            Some(l) => l.iter().any(|m| m == module),
            None => verdict || exits,
        };
        if !in_scope || (verdict && exits) {
            continue;
        }
        let missing = match (verdict, exits) {
            (false, false) => "neither the `<module> OK / N FAILED` print nor `SystemExit(1)`",
            (false, true) => "no `<module> OK / N FAILED` print",
            _ => "no `raise SystemExit(1)` on failure",
        };
        out.push(hit(
            &ITEM,
            &path,
            at + 1,
            "def run(",
            format!(
                "`{module}.run()` has {missing}: the rehearsal cannot tell a failure from a pass."
            ),
        ));
    }
    out
}

fn self_test() -> bool {
    const SCRIPT: &str = "TESTS=(w4)\nfor t in \"${TESTS[@]}\"; do\n  :\ndone\n";
    const GOOD: &str = "def run():\n\tprint(\"w4 \" + (\"OK\" if not f else f\"{len(f)} FAILED\"))\n\tif f:\n\t\traise SystemExit(1)\n";
    const NO_PRINT: &str = "def run():\n\tif f:\n\t\traise SystemExit(1)\n";
    const NO_EXIT: &str =
        "def run():\n\tprint(\"w4 \" + (\"OK\" if not f else f\"{len(f)} FAILED\"))\n";
    const NEITHER: &str = "def run():\n\tprint(\"done\")\n";
    let run = |body: &str, script: &str| {
        count(
            &ITEM,
            &[("app/tests/w4.py", body), ("scripts/rehearse.sh", script)],
        )
    };
    let unlisted = "TESTS=(other)\nfor t in \"${TESTS[@]}\"; do\n  :\ndone\n";
    run(GOOD, SCRIPT) == Some(0)
        && run(NO_PRINT, SCRIPT) == Some(1)
        && run(NO_EXIT, SCRIPT) == Some(1)
        && run(NEITHER, SCRIPT) == Some(1)
        && run(NEITHER, unlisted) == Some(0)
        && count(&ITEM, &[("app/tests/w4.py", NO_PRINT)]) == Some(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A module that prints the verdict line and never fails the exit: half of the contract.
    const HALF: &str =
        "def run():\n\tprint(\"w4 \" + (\"OK\" if not f else f\"{len(f)} FAILED\"))\n";

    /// A rehearsal script that iterates ANOTHER checkout's modules (`member_pure` is not here).
    const OTHER_TREE: &str = "TESTS=(member_pure)\nfor t in \"${TESTS[@]}\"; do\n  python3 -I app/tests/$t.py || rc=$?\ndone\n";

    /// The same minimal app at `repo/`, plus `extra` written beside it.
    fn tree(tag: &str, extra: &[(&str, &str)]) -> Option<PathBuf> {
        let mut files: Vec<(String, String)> = vec![
            (
                "repo/app/__init__.py".into(),
                "__version__ = \"0.1.0\"\n".into(),
            ),
            ("repo/app/hooks.py".into(), "app_name = \"app\"\n".into()),
            ("repo/app/tests/w4.py".into(), HALF.into()),
        ];
        for (p, t) in extra {
            files.push(((*p).to_string(), (*t).to_string()));
        }
        write_fixture(tag, &files)
    }

    fn verdict(root: &Path) -> Vec<(String, String, usize, String)> {
        let cfg = FrappeConfig {
            app: Some("app".into()),
            ..FrappeConfig::default()
        };
        let ctx = build_ctx(root, &cfg);
        assert!(ctx.is_ok(), "the fixture app must build a context");
        let Ok(c) = ctx else {
            return Vec::new();
        };
        super::super::audit(&c)
            .into_iter()
            .filter(|v| v.rule_id == ITEM.explain.id)
            .map(|v| (v.rule_id, v.file_path, v.line_number, v.message))
            .collect()
    }

    /// GB-304: the same tree, twice on the same machine, one copy with a sibling checkout beside it.
    /// The verdict is a function of the tree, so a rehearsal script outside it must change nothing.
    #[test]
    fn a_sibling_checkout_does_not_change_the_verdict() {
        let alone = tree("gb304-alone", &[]);
        let beside = tree(
            "gb304-beside",
            &[(
                "miracena-infra/compose/frappe/scripts/rehearse.sh",
                OTHER_TREE,
            )],
        );
        assert!(
            alone.is_some() && beside.is_some(),
            "the fixtures could not be written"
        );
        let (Some(alone), Some(beside)) = (alone, beside) else {
            return;
        };
        let sibling = beside.join("miracena-infra/compose/frappe/scripts/rehearse.sh");
        assert!(
            sibling.is_file(),
            "the sibling script must exist for the case to bite"
        );
        let (a, b) = (verdict(&alone.join("repo")), verdict(&beside.join("repo")));
        let (clean_a, clean_b) = (
            std::fs::remove_dir_all(&alone),
            std::fs::remove_dir_all(&beside),
        );
        assert!(clean_a.is_ok() && clean_b.is_ok(), "fixture cleanup");
        assert_eq!(
            a.len(),
            1,
            "this tree has no rehearsal script: the half-contract module is judged: {a:?}"
        );
        assert_eq!(
            a, b,
            "a sibling checkout changed the verdict of the same tree"
        );
        assert!(a[0].1.ends_with("tests/w4.py"), "{:?}", a[0]);
    }

    /// The script of THIS tree still scopes the verdict: the fallback is not "ignore every script".
    #[test]
    fn a_script_inside_the_tree_scopes_the_verdict() {
        let inside = tree("gb304-inside", &[("repo/scripts/rehearse.sh", OTHER_TREE)]);
        assert!(inside.is_some(), "the fixture could not be written");
        let Some(inside) = inside else {
            return;
        };
        let found = verdict(&inside.join("repo"));
        let clean = std::fs::remove_dir_all(&inside);
        assert!(clean.is_ok(), "fixture cleanup");
        assert!(
            found.is_empty(),
            "a module the tree's own rehearsal does not iterate is out of scope: {found:?}"
        );
    }

    /// The root spelling never moves the verdict (GB-230 class, held for this rule too).
    #[test]
    fn the_verdict_does_not_depend_on_the_root_spelling() {
        let base = tree("gb304-spelling", &[]);
        assert!(base.is_some(), "the fixture could not be written");
        let Some(base) = base else {
            return;
        };
        let repo = base.join("repo");
        let spelled = repo.join("app").join("..");
        let (a, b) = (verdict(&repo), verdict(&spelled));
        let clean = std::fs::remove_dir_all(&base);
        assert!(clean.is_ok(), "fixture cleanup");
        assert_eq!(
            a,
            b,
            "`{}` and `{}` disagree",
            repo.display(),
            spelled.display()
        );
    }
}
