#!/usr/bin/env bash
# test-agy-edit-tools.sh (ANTIGRAVITY-GUARD-MATCHER): the clobber guard must run on, and deny, every
# Antigravity full-file write tool. Usage: test-agy-edit-tools.sh <guard> [hooks.json...]
# Last line `agy-edit-tools: N/M cases`.
set -u
guard="$1"; shift
[ "$#" -gt 0 ] || set -- "$HOME/.gemini/config/hooks.json" "$HOME/.agents/hooks.json" /mnt/NVME_PCI/agentic-ai/.agents/hooks.json
work="$(mktemp -d "${TMPDIR:-/tmp}/agy-edit-fixture.XXXXXX")"; trap 'rm -rf "${work:?}"' EXIT
mkdir -p "$work/.config/x"; f="$work/.config/x/conf"; seq 20 > "$f"
ok=0; n=0
case_() { # label want tool args-json
  local got; n=$((n + 1))
  got="$(jq -nc --arg t "$3" --argjson a "$4" '{toolCall:{name:$t,args:$a}}' | HOME="$work" "$guard" 2>/dev/null | jq -r .decision 2>/dev/null)"
  if [ "$got" = "$2" ]; then ok=$((ok + 1)); else echo "FAIL $1: decision '$got', want '$2'"; fi
}
case_ write_to_file-overwrite deny write_to_file "{\"TargetFile\":\"$f\",\"Overwrite\":true,\"CodeContent\":\"x\"}"
case_ write_file-overwrite    deny write_file    "{\"Path\":\"$f\",\"Content\":\"x\"}"
case_ write_to_file-append    ask  write_to_file "{\"TargetFile\":\"$f\",\"Overwrite\":true,\"Append\":true}"
case_ write_to_file-new       ask  write_to_file "{\"TargetFile\":\"$work/.config/x/new\",\"Overwrite\":false}"
files=0
for h in "$@"; do
  [ -f "$h" ] || continue
  files=$((files + 1))
  for t in run_command write_file write_to_file; do
    n=$((n + 1))
    if jq -e --arg t "$t" '[.[] | .PreToolUse[]? | select(any(.hooks[]; .command | endswith("rust-tools-guard.sh"))) | .matcher as $m | $t | test("^(" + $m + ")$")] | any' "$h" >/dev/null; then
      ok=$((ok + 1)); else echo "FAIL matcher $h: rust-tools-guard does not run on $t"; fi
  done
done
[ "$files" -gt 0 ] || { n=$((n + 1)); echo "FAIL no hooks.json checked"; }
echo "agy-edit-tools: $ok/$n cases"; [ "$ok" = "$n" ]
