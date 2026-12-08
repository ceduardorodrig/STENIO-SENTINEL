#!/usr/bin/env bash
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"; guard="${1:-$here/rust-tools-guard.sh}"; ok=0; n=0
case_() { n=$((n+1)); rc=0; jq -nc --arg c "$2" '{tool_name:"Bash",tool_input:{command:$c}}' | "$guard" >/dev/null 2>&1 || rc=$?
  if [ "$rc" = "$1" ]; then ok=$((ok+1)); else echo "FAIL want=$1 got=$rc :: $2"; fi; }
case_ 2 'cargo build --release; git push'
case_ 2 'cargo test
git commit -am x'
case_ 0 'cargo build --release && git push'
case_ 0 'set -euo pipefail; cargo build; git push'
case_ 0 'git commit -m "cargo build; git push"'
case_ 2 'pkill -f stenio-watch'
case_ 2 'ssh h "pkill -f worker"'
case_ 0 'pkill -f "[s]tenio-watch"'
case_ 0 'pkill -x stenio'
echo "$ok/$n cases"; [ "$ok" = "$n" ]
