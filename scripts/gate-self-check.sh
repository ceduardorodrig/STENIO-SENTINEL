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
# Usage: scripts/gate-self-check.sh [repo-root] [binary]
set -euo pipefail

root=${1:-.}
bin=${2:-$root/target/release/stenio}
baseline_file=$root/governance/gate-baseline.json

for f in "$bin" "$baseline_file"; do
    if [ ! -e "$f" ]; then
        echo "gate-self-check: missing $f" >&2
        exit 2
    fi
done

report=$(mktemp)
trap 'rm -f "$report"' EXIT

# The engine exits 1 when it finds errors; that is the result, not a failure of
# the check itself, so the exit status is deliberately not consulted here.
"$bin" --path "$root" --scope rust --json > "$report" 2>/dev/null || true

read -r errors baseline <<<"$(python3 - "$report" "$baseline_file" <<'PY'
import json, sys
report = json.load(open(sys.argv[1]))
baseline = json.load(open(sys.argv[2]))
print(report["error_count"], baseline["errors"])
PY
)"

echo "gate on its own tree: $errors error(s), baseline $baseline"

if [ "$errors" -gt "$baseline" ]; then
    echo
    echo "The engine now fails its own gate harder than the baseline allows."
    python3 - "$report" <<'PY'
import json, sys
report = json.load(open(sys.argv[1]))
for v in report["violations"]:
    if v["severity"] == "Error":
        print(f'  {v["rule_id"]}  {v["file_path"]}:{v["line_number"]}')
        print(f'    {v["message"]}')
PY
    echo
    echo "Fix the finding, or lower what it costs. Do not raise governance/gate-baseline.json"
    echo "to make this step green: that is the same suppression this check exists to catch."
    exit 1
fi

if [ "$errors" -lt "$baseline" ]; then
    echo "Debt went down: lower \"errors\" in governance/gate-baseline.json to $errors in this change."
fi

echo "ok: the tree is no worse than its declared baseline"
