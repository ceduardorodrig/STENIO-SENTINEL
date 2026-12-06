#!/usr/bin/env bash
# test-rust-tools-guard.sh — regression fixture for rust-tools-guard.sh (GB-268 EDIT-NOOP-GUARD).
# Replays cases as hook payloads on stdin and compares exit code (and, for Antigravity, the JSON
# decision). M is derived from the CASES array actually iterated (rule 12.3). A mutation self-check
# runs the same cases against a copy of the guard with section "3. EDIT-NOOP-GUARD" removed and
# requires the no-match cases to FAIL there (rule 12.2), so a runner that cannot go red is detected.
# The same run also replays the OpenCode plugin (test-opencode-plugin.mjs, no model call) with its own
# mutation proof; OPENCODE_LIVE=1 adds an optional live `opencode run --standalone` smoke (not default).
# Usage: test-rust-tools-guard.sh   (exit 0 = all PASS and mutation detected)
set -u
# The block cases prove detection in deny mode; the warn cases below override it.
export RUST_GUARD_STYLE=deny

here="$(dirname "$(readlink -f "$0")")"
guard="${GUARD:-$here/rust-tools-guard.sh}"
work="$(mktemp -d "${TMPDIR:-/tmp}/gb268-fixture.XXXXXX")"
trap 'rm -rf "$work"' EXIT

f="$work/f.txt"
printf 'alpha\nbeta\ngamma\n' > "$f"
sub="$work/sub"
mkdir -p "$sub"
printf 'zeta\n' > "$sub/f.txt"
printf 'no hunks here\n' > "$work/empty.patch"

# name | kind (bash|agy) | expected exit | expected agy decision | command
# kind bash: payload {tool_name:Bash,tool_input:{command},cwd}; kind agy: {toolCall:{name,args}}
CASES=(
  "newline-nomatch|bash|2||sd 'alpha
gamma' X $f"
  "no-match|bash|2||sd 'zzz' Y $f"
  "match|bash|0||sd 'beta' B $f"
  "escaped-multiline-match|bash|0||sd 'alpha\\nbeta' AB $f"
  "preview|bash|0||sd -p 'zzz' Y $f"
  "stdin-pipe|bash|0||echo hi | sd 'zzz' Y"
  "fixed-no-match|bash|2||sd -F 'zzz' Y $f"
  "chain-second-nomatch|bash|2||sd alpha A $f && sd nope B $f"
  "unrelated|bash|0||echo hello"
  "ls-still-blocked|bash|2||ls"
  "sed-n-print|bash|0||sed -n 1,5p $f"
  "ls-sed-in-place|bash|2||sed -n -i 1p $f"
  "ls-sed-subst|bash|2||sed s/a/b/ $f"
  "function-definition|bash|0||cat() { bat \"\$@\"; }"
  "cat-dev-null|bash|0||cat /dev/null"
  "ls-cat-file|bash|2||cat $f"
  "agy-nomatch-deny|agy|0|deny|sd 'zzz' Y $f"
  "bashc-ls|bash|2||bash -c 'ls x'"
  "bashc-sh-dq|bash|2||sh -c \"grep a x\""
  "bashc-sudo-lc|bash|2||sudo -u root /bin/bash -lc 'cd /tmp && cat x'"
  "bashc-second-line|bash|2||echo hi
bash -c 'find .'"
  "bashc-nested|bash|2||bash -c \"sh -c 'ls x'\""
  "bashc-timeout|bash|2||timeout 5 bash -o pipefail -c 'du x'"
  "bashc-xargs|bash|2||echo a | xargs -I{} sh -c 'ps {}'"
  "bashc-agy|agy|0|deny|bash -c 'ls x'"
  "bashc-ok-rust|bash|0||bash -c 'eza x && echo ls'"
  "bashc-ok-ssh|bash|0||ssh host \"bash -c 'ls x'\""
  "bashc-ok-ssh-plain|bash|0||ssh host 'ls x'"
  "bashc-ok-docker|bash|0||docker exec c sh -c 'ls x'"
  "bashc-ok-script|bash|0||bash script.sh ls"
  "bashc-ok-quoted|bash|0||echo \"bash -c 'ls x'\""
  "bashc-ok-heredoc|bash|0||bash <<EOF
ls x
EOF"
  # GB-314: rule 0 sees through wrappers, shell keywords, a subshell/`$( )` close and an unbalanced
  # `-c` string; the documented exceptions (quotes, ssh, docker) stay allowed.
  "tools-busybox|bash|2||busybox ls"
  "tools-busybox-abs|bash|2||/bin/busybox ls -1"
  "tools-xargs|bash|2||printf a | xargs -0 -n1 ls"
  "tools-subshell|bash|2||(cd /tmp && ls)"
  "tools-subst-close|bash|2||echo \$(ls)"
  "tools-if|bash|2||if [ -d /tmp ]; then ls; fi"
  "tools-do|bash|2||for f in *; do cat \"\$f\"; done"
  "tools-timeout|bash|2||timeout 5 ls"
  "tools-stdbuf|bash|2||stdbuf -oL ls"
  "tools-nohup|bash|2||nohup ls"
  "tools-sudo-user|bash|2||sudo -u root ls /root"
  "tools-unbalanced|bash|2||bash -c \"ls"
  "tools-ok-git|bash|0||git ls-files"
  "tools-ok-ssh-remote|bash|0||ssh host \"bash -c 'ls -1'\""
  # GB-314: edit-noop closes an identity edit and resolves a relative target after `cd`; the
  # shapes deliberately left open (patch, -n 0, a same-content redirect) are pinned below.
  "sd-identity|bash|2||sd beta beta $f"
  "sd-identity-fixed|bash|2||sd -F beta beta $f"
  "sd-cd-nomatch|bash|2||cd $sub && sd zzz Y f.txt"
  "sd-cd-other-file|bash|2||cd $sub && sd beta B f.txt"
  "sd-cd-match|bash|0||cd $sub && sd zeta Z f.txt"
  # Documented open gaps (2026-12-05, GB-314): pinned as ALLOWED so a future fix is a conscious change.
  "open-patch-empty|bash|0||patch -p1 -i $work/empty.patch"
  "open-sd-n0|bash|0||sd -n 0 beta B $f"
  "open-redirect-same|bash|0||cat $f > $work/copy.txt"
)
# Cases that only the EDIT-NOOP section can block (must go red in the mutant).
NOOP_CASES="newline-nomatch no-match fixed-no-match chain-second-nomatch agy-nomatch-deny"
# Cases that only section 2b (GB-301) can block (must go red in its mutant).
BASHC_CASES="bashc-ls bashc-sh-dq bashc-sudo-lc bashc-second-line bashc-nested bashc-timeout bashc-xargs bashc-agy"

payload() { # kind command
  python3 -c '
import json, sys
kind, cmd, cwd = sys.argv[1:4]
if kind == "agy":
    print(json.dumps({"toolCall": {"name": "run_command", "args": {"command": cmd}}, "cwd": cwd}))
else:
    print(json.dumps({"tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": cwd}))
' "$1" "$2" "$work"
}

# run_cases <guard> <quiet|loud> [only]; sets RUN_FAILED (space list of failing names), RUN_TOTAL, RUN_PASSED
run_cases() {
  local g="$1" mode="$2" only="${3:-}" entry name kind want dec cmd out got gotdec ok
  RUN_FAILED=""; RUN_TOTAL=0; RUN_PASSED=0
  for entry in "${CASES[@]}"; do
    # the command may contain newlines: split with parameter expansion, not read
    name="${entry%%|*}"; rest="${entry#*|}"
    kind="${rest%%|*}"; rest="${rest#*|}"
    want="${rest%%|*}"; rest="${rest#*|}"
    dec="${rest%%|*}"; cmd="${rest#*|}"
    if [ -n "$only" ]; then case " $only " in *" $name "*) ;; *) continue ;; esac; fi
    RUN_TOTAL=$((RUN_TOTAL + 1))
    out="$(payload "$kind" "$cmd" | "$g" 2>&1)"; got=$?
    ok=1
    [ "$got" = "$want" ] || ok=0
    if [ -n "$dec" ]; then
      gotdec="$(printf '%s' "$out" | python3 -c 'import json,sys
try: print(json.loads(sys.stdin.read()).get("decision",""))
except Exception: print("")')"
      [ "$gotdec" = "$dec" ] || ok=0
    fi
    # blocking sd cases must name the target file
    case "$name" in
      sd-cd-*) [ "$want" = "2" ] && [[ "$out" != *"$sub"* ]] && ok=0 ;;
      ls-*|bashc-*|tools-*|open-*) ;;
      *) [ "$want" = "2" ] && [[ "$out" != *"$f"* ]] && ok=0 ;;
    esac
    if [ "$ok" = 1 ]; then
      RUN_PASSED=$((RUN_PASSED + 1)); [ "$mode" = loud ] && echo "PASS $name (exit $got)"
    else
      RUN_FAILED="$RUN_FAILED $name"; [ "$mode" = loud ] && echo "FAIL $name (exit $got, want $want${dec:+, decision $dec})"
    fi
  done
}

run_cases "$guard" loud
# The release step hook-fixtures (stenio release-engine) reads the LAST TWO lines: `N/N cases` then `MUTATION OK...`.
# They are held here and printed at the very end, after the OpenCode section, so that contract never moves.
casesline="$RUN_PASSED/$RUN_TOTAL cases"
mutline=""
rc=0
[ "$RUN_PASSED" = "$RUN_TOTAL" ] || rc=1

# ---- mutation self-check: guard with the EDIT-NOOP section removed must go red on no-match cases
mut="$work/guard-mutant.sh"
python3 - "$guard" "$mut" <<'PY'
import re, sys
src = open(sys.argv[1]).read()
start = src.index("# 3. EDIT-NOOP-GUARD")
end = src.index("allow()\nPY", start)
open(sys.argv[2], "w").write(src[:start] + src[end:])
PY
if ! cmp -s "$guard" "$mut" && chmod +x "$mut" && bash -n "$mut"; then
  cp "$here/rust-tools.txt" "$work/rust-tools.txt"
  run_cases "$mut" quiet "$NOOP_CASES"
  missing=""
  for n in $NOOP_CASES; do
    case " $RUN_FAILED " in *" $n "*) ;; *) missing="$missing $n" ;; esac
  done
  if [ -z "$missing" ]; then
    mutline="MUTATION OK: mutant (EDIT-NOOP removed) fails:$RUN_FAILED"
  else
    echo "MUTATION FAIL: runner stayed green on mutant for:$missing"; rc=1
  fi
else
  echo "MUTATION FAIL: could not build mutant (section anchors missing)"; rc=1
fi

# ---- GB-301 mutation: guard without section 2b must go red on every blocking bash -c case
mut2="$work/guard-mutant-bashc.sh"
python3 - "$guard" "$mut2" <<'PY'
import sys
src = open(sys.argv[1]).read()
start = src.index("# 2b. RUST-TOOLS-GUARD-BASH-C")
end = src.index("# 3. EDIT-NOOP-GUARD", start)
open(sys.argv[2], "w").write(src[:start] + src[end:])
PY
if ! cmp -s "$guard" "$mut2" && chmod +x "$mut2" && bash -n "$mut2"; then
  cp "$here/rust-tools.txt" "$work/rust-tools.txt"
  run_cases "$mut2" quiet "$BASHC_CASES"
  missing=""
  for n in $BASHC_CASES; do
    case " $RUN_FAILED " in *" $n "*) ;; *) missing="$missing $n" ;; esac
  done
  if [ -z "$missing" ]; then
    echo "BASH-C MUTATION OK: mutant (2b removed) fails:$RUN_FAILED"
  else
    echo "BASH-C MUTATION FAIL: runner stayed green on mutant for:$missing"; rc=1
  fi
else
  echo "BASH-C MUTATION FAIL: could not build mutant (section anchors missing)"; rc=1
fi

# ---- GB-346: no guard grants a permission to Antigravity; mutants answering "allow" must go red.
fan="${FANOUT_GATE:-$here/fanout-gate.sh}"
grantout="$("$here/test-never-grant.sh" "$guard" "$fan" 2>&1)" || { rc=1; echo "$grantout" | rg '^FAIL'; }
echo "$grantout" | tail -n 1
mut3="$work/guard-mutant-grant.sh"; mut4="$work/fanout-mutant-grant.sh"
cp "$guard" "$mut3"; cp "$fan" "$mut4"
sd -F '"decision": "ask"' '"decision": "allow"' "$mut3" "$mut4"
if ! cmp -s "$guard" "$mut3" && ! cmp -s "$fan" "$mut4"; then
  cp "$here/rust-tools.txt" "$work/rust-tools.txt"
  if "$here/test-never-grant.sh" "$mut3" "$fan" >/dev/null 2>&1 || "$here/test-never-grant.sh" "$guard" "$mut4" >/dev/null 2>&1; then
    echo "GRANT MUTATION FAIL: a guard answering allow stayed green"; rc=1
  else
    echo "GRANT MUTATION OK: guard and fanout mutants answering allow fail"
  fi
else
  echo "GRANT MUTATION FAIL: could not build mutants (anchor missing)"; rc=1
fi

# ---- ANTIGRAVITY-GUARD-MATCHER: full-file write tools reach the clobber guard; a mutant must go red.
agyout="$("$here/test-agy-edit-tools.sh" "$guard" 2>&1)" || { rc=1; echo "$agyout" | rg '^FAIL'; }
echo "$agyout" | tail -n 1
mut5="$work/guard-mutant-agy.sh"; cp "$guard" "$mut5"; sd -F '"write_to_file", ' '' "$mut5"
if ! cmp -s "$guard" "$mut5" && ! "$here/test-agy-edit-tools.sh" "$mut5" >/dev/null 2>&1; then
  echo "AGY-EDIT MUTATION OK: guard without write_to_file fails"
else
  echo "AGY-EDIT MUTATION FAIL: runner stayed green or anchor missing"; rc=1
fi

# ---- GB-314: `sed` is only a WARNING under rule 0, so the no-op finding is proven at the default
# style: an identity substitution must be blocked there and a real one must not.
sed_rc() { # <substitution> <guard> -> exit code
  payload bash "sed -i '$1' $f" | RUST_GUARD_STYLE=warn "$2" >/dev/null 2>&1
  echo $?
}
if [ "$(sed_rc s/beta/beta/ "$guard")" = 2 ] && [ "$(sed_rc s/beta/BETA/ "$guard")" = 0 ]; then
  echo "SED-NOOP OK: identity substitution blocked at warn style, real substitution allowed"
else
  echo "SED-NOOP FAIL: identity=$(sed_rc s/beta/beta/ "$guard") real=$(sed_rc s/beta/BETA/ "$guard")"; rc=1
fi

# ---- GB-314: every shape closed above must go red when its fix is removed (mutation proof, 12.2).
# Each row is one anchor of the fix; the mutant keeps the rest, so only the named cases can move.
mutlist="$work/gap-mutations.txt"
python3 - "$guard" "$work" <<'PY' > "$mutlist"
import sys
src = open(sys.argv[1]).read()
out = sys.argv[2]
TABLE = [
    ("wrappers", "i = command_index(words)", "i = 0", "tools-busybox tools-xargs tools-sudo-user"),
    ("keywords", 'word in KEYWORDS or word[:1] in "({"', "False", "tools-if tools-do"),
    ("closing-punct", '.rstrip(")}`;")', '""', "tools-subshell tools-subst-close"),
    ("unbalanced-quote", "tokens = lex_tokens(closed)", "return", "tools-unbalanced"),
    ("cd-tracking", "cd_dir = resolve_dir(words[i:], cd_dir, cwd)", "cd_dir = None",
     "sd-cd-other-file sd-cd-match"),
    ("sd-identity", "if pattern == replacement:", "if False:", "sd-identity sd-identity-fixed"),
    ("sed-identity", "if not match or match.group(2) != match.group(3):", "if True:", "sed-identity"),
]
for name, old, new, cases in TABLE:
    if old not in src:
        print("MISSING:" + name + "\t" + cases)
        continue
    path = out + "/guard-gap-" + name + ".sh"
    with open(path, "w") as handle:
        handle.write(src.replace(old, new))
    print(path + "\t" + cases)
PY
while IFS=$'\t' read -r mpath mcases; do
  case "$mpath" in
    MISSING:*) echo "GAP MUTATION FAIL: anchor missing for $mcases"; rc=1; continue ;;
  esac
  chmod +x "$mpath"
  if ! bash -n "$mpath"; then echo "GAP MUTATION FAIL: $(basename "$mpath") does not parse"; rc=1; continue; fi
  cp "$here/rust-tools.txt" "$work/rust-tools.txt"
  run_cases "$mpath" quiet "$mcases"
  stubborn=""
  for n in $mcases; do
    if [ "$n" = "sed-identity" ]; then
      [ "$(sed_rc s/beta/beta/ "$mpath")" = 2 ] && stubborn="$stubborn $n"
      continue
    fi
    case " $RUN_FAILED " in *" $n "*) ;; *) stubborn="$stubborn $n" ;; esac
  done
  if [ -z "$stubborn" ]; then
    echo "GAP MUTATION OK ($(basename "$mpath" .sh)): red for $mcases"
  else
    echo "GAP MUTATION FAIL: stayed green for$stubborn ($(basename "$mpath" .sh))"; rc=1
  fi
done < "$mutlist"

# ---- SERIAL-CHAIN-NO-STOP (GB-248) fixtures
serialout="$("$here/test-serial-chain.sh" "$guard" 2>&1)" || rc=1
echo "serial-chain: $serialout"

# ---- OpenCode plugin replay (GB-276 item 3): model-free, via test-opencode-plugin.mjs (stub ctx).
# Mutation: a TEMP COPY of the plugin with the `res.code === 2` check altered must turn the cases red.
ocplugin="${OPENCODE_PLUGIN:-$HOME/.config/opencode/plugins/rust-tools-guard.ts}"
ocrun="$here/test-opencode-plugin.mjs"
if [ ! -f "$ocplugin" ]; then
  echo "OPENCODE SKIP-NOT-APPLICABLE: plugin absent ($ocplugin)"
elif ! command -v node >/dev/null; then
  echo "OPENCODE FAIL: node missing"; rc=1
else
  ocout="$(NODE_NO_WARNINGS=1 PLUGIN="$ocplugin" node "$ocrun" 2>&1)"; ocrc=$?
  echo "$ocout" | tail -n 1
  [ "$ocrc" = 0 ] || { echo "$ocout" | rg '^FAIL'; rc=1; }
  mutplug="$work/rust-tools-guard-mutant.ts"
  python3 - "$ocplugin" "$mutplug" <<'PY'
import sys
s = open(sys.argv[1]).read()
if "res.code === 2" not in s: sys.exit(1)
open(sys.argv[2], "w").write(s.replace("res.code === 2", "res.code === 99"))
PY
  if [ "$?" = 0 ]; then
    mutout="$(NODE_NO_WARNINGS=1 PLUGIN="$mutplug" node "$ocrun" 2>&1)"; mutrc=$?
    if [ "$mutrc" != 0 ]; then
      echo "OPENCODE MUTATION OK: plugin with res.code check altered fails: $(echo "$mutout" | tail -n 1)"
    else
      echo "OPENCODE MUTATION FAIL: replay stayed green on altered plugin"; rc=1
    fi
  else
    echo "OPENCODE MUTATION FAIL: anchor 'res.code === 2' missing in plugin"; rc=1
  fi
fi
# Optional live smoke (needs a model call, NOT default): OPENCODE_LIVE=1 test-rust-tools-guard.sh
if [ "${OPENCODE_LIVE:-0}" = 1 ]; then
  lf="$work/live.txt"; printf 'alpha\n' > "$lf"
  liveout="$(opencode run --standalone "Run exactly this shell command and report the output: sd 'zzz-nomatch' x $lf" 2>&1)"
  if printf '%s' "$liveout" | rg -q "$lf" && [ "$(<"$lf")" = alpha ]; then
    echo "OPENCODE LIVE OK: no-match sd blocked naming the file, file unchanged"
  else
    echo "OPENCODE LIVE FAIL"; rc=1
  fi
fi
echo "$casesline"
[ -z "$mutline" ] || echo "$mutline"
exit "$rc"
