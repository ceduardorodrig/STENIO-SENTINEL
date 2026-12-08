#!/usr/bin/env bash
# Does the engine pass its own gate?
#
# The engine audits other repositories, and until this script existed nothing
# audited the engine: 67 ARCH-DRY errors lived in this tree with no CI step
# looking at them. A rule the repository never runs is a rule the repository
# cannot satisfy.
#
# The check is a ratchet, not a wall. The tree already carries debt that an
# agent cannot pay alone (GATE-TRUST anchors), so a zero-tolerance step would
# be red on the first run and nobody would read it. Instead the count is
# pinned in governance/gate-baseline.json: a change that adds a finding fails,
# a change that removes one passes and asks for the number to be lowered.
#
# Fast path, opt-in: `--diff [BASE]`. A working session runs this script once per
# edit, and the whole-tree run pays the duplication index pass over every file
# each time (src/pipeline.rs:757-762 indexes the directory in both modes). The
# fast path asks the engine to judge only the files Git reports changed
# (`stenio --diff`, src/gitfiles.rs:127), which is what an edit can regress, and
# keeps the same summary line and the same baseline comparison. It refuses with
# exit 2 when the tree is not a git checkout or BASE does not resolve: falling
# back to a full scan would hide how much time the run really took, and falling
# back to "nothing changed" would be a check that judges nothing. CI keeps the
# full tree -- the baseline in governance/gate-baseline.json is a whole-tree
# number, so a diff run never lowers it.
#
# Usage: scripts/gate-self-check.sh [repo-root] [binary] [--diff | --diff=BASE]
set -euo pipefail

mode=full
diff_base=
diff_word=
paths=()
while [ $# -gt 0 ]; do
    case $1 in
        --diff) mode=diff; shift
                # A word after --diff is read later, against the tree, so that a
                # revision is accepted and a misplaced path is refused by name
                # instead of being guessed into a BASE that judges other files.
                if [ $# -gt 0 ] && [ "${1#-}" = "$1" ]; then
                    diff_word=$1
                    shift
                fi ;;
        --diff=*) mode=diff; diff_base=${1#--diff=}; shift ;;
        -h|--help) echo "usage: scripts/gate-self-check.sh [repo-root] [binary] [--diff[=BASE]]"; exit 0 ;;
        *) paths+=("$1"); shift ;;
    esac
done

root=${paths[0]:-.}
bin=${paths[1]:-$root/target/release/stenio}
baseline_file=$root/governance/gate-baseline.json

for f in "$bin" "$baseline_file"; do
    if [ ! -e "$f" ]; then
        echo "gate-self-check: missing $f" >&2
        exit 2
    fi
done

# The fast path is only honest inside a checkout: `git rev-parse` failing is a
# refusal, never a reason to scan the whole tree instead.
if [ "$mode" = diff ]; then
    if ! git -C "$root" rev-parse --is-inside-work-tree >/dev/null 2>&1 ||
        [ "$(git -C "$root" rev-parse --is-inside-work-tree 2>/dev/null)" != true ]; then
        echo "gate-self-check: $root is not inside a git work tree." >&2
        echo "gate-self-check: --diff judges only files Git reports changed, and there are none to name here." >&2
        echo "gate-self-check: drop --diff to audit the whole tree; a silent full scan is not offered." >&2
        exit 2
    fi
    resolves() { git -C "$root" rev-parse --verify -q "$1^{commit}" >/dev/null 2>&1; }
    # A base is a revision, a range, or `-` for a list on stdin. Anything else
    # is unknown: the engine would judge the wrong files or none at all.
    known_base() {
        local base=$1 left right
        if [ "$base" = "-" ] || resolves "$base"; then
            return 0
        fi
        case $base in
            *..*) ;;
            *) return 1 ;;
        esac
        left=${base%%..*}
        right=${base#*..}
        right=${right#.}
        if [ -z "$left$right" ]; then
            return 1
        fi
        if [ -n "$left" ] && ! resolves "$left"; then
            return 1
        fi
        if [ -n "$right" ] && ! resolves "$right"; then
            return 1
        fi
        return 0
    }
    if [ -n "$diff_word" ] && ! known_base "$diff_word"; then
        if [ -e "$root/$diff_word" ] || [ -e "$diff_word" ]; then
            echo "gate-self-check: '$diff_word' is a path, not a BASE, and it follows --diff." >&2
            echo "gate-self-check: put the repo root and the binary before --diff:" >&2
            echo "gate-self-check:   scripts/gate-self-check.sh [repo-root] [binary] --diff[=BASE]" >&2
            exit 2
        fi
    fi
    if [ -z "$diff_base" ] && [ -n "$diff_word" ]; then
        diff_base=$diff_word
    fi
    if [ -n "$diff_base" ] && ! known_base "$diff_base"; then
        echo "gate-self-check: unknown BASE '$diff_base' in $root: git rev-parse --verify failed." >&2
        echo "gate-self-check: BASE must be a commit, branch or range the tree can resolve;" >&2
        echo "gate-self-check: a wrong base would judge the wrong files, so this refuses." >&2
        exit 2
    fi
fi

report=$(mktemp)
trap 'rm -f "$report"' EXIT

# One printer for the findings, called by both paths: the full run names what
# broke the ratchet, the diff run names what the changed files carry.
list_errors() {
    python3 - "$1" <<'PY'
import json, sys
report = json.load(open(sys.argv[1]))
for v in report["violations"]:
    if v["severity"] == "Error":
        print(f'  {v["rule_id"]}  {v["file_path"]}:{v["line_number"]}')
        print(f'    {v["message"]}')
PY
}

# The engine exits 1 when it finds errors; that is the result, not a failure of
# the check itself, so the exit status is deliberately not consulted here.
# `--diff` with an empty BASE is the working tree; with a BASE it is the range
# Git names. Both hand the file selection to src/gitfiles.rs, not to this script.
if [ "$mode" = diff ] && [ -n "$diff_base" ]; then
    "$bin" --path "$root" --scope rust --diff "$diff_base" --json > "$report" 2>/dev/null || true
elif [ "$mode" = diff ]; then
    "$bin" --path "$root" --scope rust --diff --json > "$report" 2>/dev/null || true
else
    "$bin" --path "$root" --scope rust --json > "$report" 2>/dev/null || true
fi

# An unreadable report is a failed check, not "0 errors": a run that judged
# nothing must never look like a tree that is clean.
counts=$(python3 - "$report" "$baseline_file" <<'PY'
import json, sys
try:
    report = json.load(open(sys.argv[1]))
    baseline = json.load(open(sys.argv[2]))
    print(
        int(report["error_count"]),
        int(baseline["errors"]),
        int(report.get("total_files_scanned", 0)),
    )
except Exception as e:
    sys.exit(f"gate-self-check: cannot read the engine report: {e}")
PY
) || { echo "gate-self-check: the engine printed no report; nothing was judged." >&2; exit 2; }
read -r errors baseline files <<<"$counts"

echo "gate on its own tree: $errors error(s), baseline $baseline"

if [ "$mode" = diff ]; then
    echo "fast path: judged $files changed file(s) against ${diff_base:-the working tree}"
    if [ "$files" -eq 0 ]; then
        echo "fast path: nothing to judge -- the 0 above is an empty change set, not a clean tree."
    fi
    echo "fast path: the baseline pins the whole tree, so this run does not lower it; CI runs the full tree."
    # Few files, few findings: name them here. Only when the count beats the
    # baseline would the full run print the list, and that is rare in a diff.
    if [ "$errors" -gt 0 ]; then
        list_errors "$report"
        echo
    fi
fi

if [ "$errors" -gt "$baseline" ]; then
    echo
    echo "The engine now fails its own gate harder than the baseline allows."
    list_errors "$report"
    echo
    echo "Fix the finding, or lower what it costs. Do not raise governance/gate-baseline.json"
    echo "to make this step green: that is the same suppression this check exists to catch."
    exit 1
fi

if [ "$errors" -lt "$baseline" ]; then
    if [ "$mode" = diff ] && [ "$errors" -gt 0 ]; then
        echo "fast path: fewer findings than the baseline means fewer files were judged, not less debt;"
        echo "fast path: only a full run may lower governance/gate-baseline.json."
    elif [ "$mode" != diff ]; then
        echo "Debt went down: lower \"errors\" in governance/gate-baseline.json to $errors in this change."
    fi
fi

if [ "$mode" = diff ]; then
    echo "ok: the changed files are no worse than the declared baseline"
else
    echo "ok: the tree is no worse than its declared baseline"
fi
