#!/usr/bin/env bash
set -u
# fanout-gate.sh — deterministic counter for rule 6 (governance/agent-global-rules.md).
#
# Contract (same as rust-tools-guard.sh, so every harness that already loads the guard can load this):
#   stdin  : the harness payload (Hermes/Claude Code: .tool_name + .tool_input; Antigravity: .toolCall)
#   output : Antigravity  exit 0 + {"decision":"ask"|"deny","reason":"..."}, never a grant (GB-346)
#            Hermes / CC  exit 0 (no opinion) or exit 2 + the reason on stderr
#
# Modes:
#   (default)   one tool event: counts the turn's distinct targets and, with FANOUT_ENFORCE=1,
#               denies the call that would be the THRESHOLD-th distinct target with no delegation.
#   --verdict   print one line (no mutation): FANOUT: calls=N distinct=M delegated=yes|no verdict=OK|MISS
#   --reset     forget the session counters (new batch of work)
#
# Exempt by design: delegation itself (resets the counter), writes (the parent owns its tree, rule 6.1),
# and a session that created the waiver file — that file IS the declared exception and is auditable.
# Fail-open: any parse/IO error exits 0, so a broken counter never wedges a harness.
#
# Env: FANOUT_THRESHOLD (default 3), FANOUT_ENFORCE (1 to deny), XDG_CACHE_HOME, FANOUT_STATE_DIR,
#      FANOUT_STDIN_TIMEOUT (default 1s; bounds the payload read so a silent pipe cannot hang the hook).

# Resolve the mode BEFORE touching stdin. --verdict/--reset carry no payload, so they must never
# read the harness pipe: an inherited stdin that nobody closes would otherwise wedge them forever.
mode=""
for arg in "$@"; do
  case "$arg" in
    --verdict | --reset) mode="$arg" ;;
  esac
done

payload=""
if [ -z "$mode" ] && [ ! -t 0 ]; then
  # Tool events do need the payload, but the read must be bounded: an open pipe with no writer
  # has no EOF, and a hanging hook costs time on every call. Fail-open on timeout.
  if command -v timeout >/dev/null 2>&1; then
    payload="$(timeout "${FANOUT_STDIN_TIMEOUT:-1}" cat 2>/dev/null || true)"
  else
    payload="$(cat)"
  fi
fi

python3 - "$payload" "$@" <<'PY'
import atexit
import json
import os
import sys
import time

raw = sys.argv[1] if len(sys.argv) > 1 else "{}"
mode = sys.argv[2] if len(sys.argv) > 2 else ""

DELEGATE = {"delegate_task", "Agent", "Task", "task", "invoke_subagent", "subagent"}
WRITE = {
    "write_file", "patch", "Edit", "Write", "MultiEdit", "NotebookEdit",
    "str_replace_editor", "replace_file_content", "multi_replace_file_content",
    "create_file", "apply_patch", "write_to_file",
}
THRESHOLD = int(os.environ.get("FANOUT_THRESHOLD") or 3)
ENFORCE = os.environ.get("FANOUT_ENFORCE") == "1"

try:
    data = json.loads(raw)
except Exception:
    if mode:  # --verdict / --reset do not need a payload
        data = {}
    else:
        sys.exit(0)  # fail-open on a real tool event

is_agy = "toolCall" in data
tool = data.get("toolCall", {}).get("name", "") if is_agy else data.get("tool_name", "")
args = data.get("toolCall", {}).get("args", {}) if is_agy else data.get("tool_input", {})
denied_now = []

if is_agy and not mode:
    # Every non-blocking exit answers "ask": the permission prompt stays, nothing is granted.
    atexit.register(lambda: denied_now or print(json.dumps({"decision": "ask"})))

session = str(
    data.get("session_id") or data.get("sessionId") or data.get("conversationId") or "default"
).replace("/", "_")[:80]

root = os.environ.get("FANOUT_STATE_DIR") or os.path.join(
    os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache"), "agent-hooks", "fanout"
)
try:
    os.makedirs(root, exist_ok=True)
except OSError:
    sys.exit(0)

state_path = os.path.join(root, f"{session}.json")
waiver_path = os.path.join(root, f"{session}.waiver")


def load():
    try:
        with open(state_path, encoding="utf-8") as fh:
            st = json.load(fh)
    except Exception:
        st = {}
    st.setdefault("targets", [])
    st.setdefault("delegated", False)
    st.setdefault("denied", 0)
    st["updated"] = time.time()
    return st


def save(st):
    try:
        with open(state_path, "w", encoding="utf-8") as fh:
            json.dump(st, fh)
    except OSError:
        pass


def identity():
    """A stable label for what this call touches, so repeated calls on one target count once."""
    if tool in ("terminal", "run_command", "Bash"):
        cmd = str(args.get("command") or args.get("CommandLine") or "")
        first = cmd.strip().split()[0] if cmd.strip() else "shell"
        return f"shell:{os.path.basename(first)}"
    for key in ("path", "file_path", "Path", "target", "pattern", "query", "url"):
        if args.get(key):
            return f"{tool}:{str(args[key])[:120]}"
    return f"{tool}:"


def verdict(st):
    return "OK" if st["delegated"] or len(st["targets"]) < THRESHOLD else "MISS"


def report(st):
    print(
        f"FANOUT: calls={len(st['targets'])} distinct={len(st['targets'])} "
        f"delegated={'yes' if st['delegated'] else 'no'} verdict={verdict(st)}"
    )


def ordinal(n):
    return {1: "1st", 2: "2nd", 3: "3rd"}.get(n, f"{n}th")


def block(reason):
    if is_agy:
        denied_now.append(True)
        print(json.dumps({"decision": "deny", "reason": reason}))
        sys.exit(0)
    print(reason, file=sys.stderr)
    sys.exit(2)


state = load()

if mode == "--reset":
    save({"targets": [], "delegated": False, "denied": 0, "updated": time.time()})
    if os.environ.get("FANOUT_VERBOSE") == "1":
        report(load())
    sys.exit(0)

if mode == "--verdict":
    report(state)
    sys.exit(0)

if not tool:
    sys.exit(0)

if tool in DELEGATE:
    state = {"targets": [], "delegated": True, "denied": state.get("denied", 0), "updated": time.time()}
    save(state)
    sys.exit(0)

if tool in WRITE or os.path.exists(waiver_path):
    save(state)
    sys.exit(0)

target = identity()
if target not in state["targets"]:
    state["targets"].append(target)
save(state)

if ENFORCE and verdict(state) == "MISS":
    state["denied"] = state.get("denied", 0) + 1
    save(state)
    block(
        "Blocked by fanout-gate (rule 6 of governance/agent-global-rules.md): this is the "
        f"{ordinal(len(state['targets']))} distinct target of the turn and nothing was delegated. "
        "Independent units must go out in ONE delegation call before the first sequential step "
        "(Hermes delegate_task(tasks=[...]), Claude Code Agent, OpenCode task, Antigravity "
        "invoke_subagent). Either delegate now, or create the waiver file "
        f"{waiver_path} and say 'FANOUT-WAIVED: <reason>' in the answer."
    )
sys.exit(0)
PY
