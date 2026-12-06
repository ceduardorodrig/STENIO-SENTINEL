#!/usr/bin/env bash
# test-never-grant.sh (GB-346): no PreToolUse guard may grant a permission to Antigravity, where a hook
# "allow"/"auto_approve" approves the tool call. A non-blocked payload must answer "ask"; denies stay.
# Usage: test-never-grant.sh [rust-guard] [fanout-gate]   (last line `never-grant: N/M cases`)
set -u
here="$(dirname "$(readlink -f "$0")")"
rust="${1:-$here/rust-tools-guard.sh}"; fan="${2:-$here/fanout-gate.sh}"
stenio="${STENIO_BIN:-$HOME/.cargo/bin/stenio}"
work="$(mktemp -d "${TMPDIR:-/tmp}/gb346-fixture.XXXXXX")"; trap 'rm -rf "${work:?}"' EXIT
export RUST_GUARD_STYLE=deny
export FANOUT_STATE_DIR="$work/fanout" STENIO_HUB_DB="$work/none.db"
ok=0; n=0
agy() { jq -nc --arg t "$1" --argjson a "$2" --arg c "${3:-gb346}" '{conversationId:$c,toolCall:{name:$t,args:$a}}'; }
# want decision, label, payload, command...
case_() {
  local want="$1" label="$2" body="$3" out got; shift 3; n=$((n + 1))
  out="$(printf '%s' "$body" | "$@" 2>/dev/null)"
  got="$(printf '%s' "$out" | jq -rs 'if length == 1 then .[0].decision // "" else "not-one-document" end' 2>/dev/null)"
  if [ "$got" = "$want" ]; then ok=$((ok + 1)); else echo "FAIL $label: decision '$got', want '$want'"; fi
}
cmd="$(agy run_command '{"CommandLine":"echo hello"}')"
empty="$(agy run_command '{}')"
write="$(agy write_file "{\"Path\":\"$work/new.txt\"}")"
case_ ask  rust-command   "$cmd"   "$rust"
case_ ask  rust-empty     "$empty" "$rust"
case_ ask  rust-write     "$write" "$rust"
case_ deny rust-still-deny "$(agy run_command '{"CommandLine":"ls"}')" "$rust"
case_ ask  fanout-command "$cmd"   "$fan"
case_ ask  fanout-write   "$write" "$fan"
case_ ask  fanout-delegate "$(agy invoke_subagent '{}')" "$fan"
case_ ask  fanout-noname  '{"toolCall":{"args":{}}}' "$fan"
FANOUT_THRESHOLD=1 FANOUT_ENFORCE=1 case_ deny fanout-still-deny "$(agy view_file '{"path":"/x"}' gb346-deny)" "$fan"
if [ -x "$stenio" ]; then
  case_ ask hub-guard "$(agy write_to_file "{\"TargetFile\":\"$work/new.txt\"}")" "$stenio" hub guard
fi
# Non-Antigravity harnesses: exit 0 with nothing on stdout (no opinion).
for g in "$rust" "$fan"; do
  n=$((n + 1))
  out="$(printf '%s' '{"tool_name":"Bash","session_id":"gb346","tool_input":{"command":"echo hello"}}' | "$g" 2>/dev/null)"; rc=$?
  if [ "$rc" = 0 ] && [ -z "$out" ]; then ok=$((ok + 1)); else echo "FAIL silent $g rc=$rc"; fi
done
echo "never-grant: $ok/$n cases"; [ "$ok" = "$n" ]
