#!/usr/bin/env bash
set -euo pipefail
# rust-tools-guard.sh — canonical pre-tool-call guard for agent shells.
#
# Enforces:
#   1. Rule 0 (Rust tools first) of governance/agent-global-rules.md. Style only: it WARNS
#      (RUST_GUARD_STYLE=deny blocks again); `sed -n` without -i, function definitions and
#      `cat /dev/null` are not findings (friction review RV1, 2026-11-29). The other guards deny.
#   2. Config Clobber Guard: blocks full-file overwrites (`cat >`, `tee`, `write_file` Overwrite)
#      of existing files >15 lines in ~/.config/, /etc/, governance/ or mnemocine/.
#   3. Edit-noop guard (GB-268, GB-314): blocks an `sd`/`sed -i` that cannot change a byte — a
#      pattern with no match in the target, a substitution whose two sides are identical — because
#      both tools exit 0 and leave the file untouched.
#
# Since GB-314 (2026-12-05) rule 0 judges the command word behind a wrapper (`sudo`, `env`,
# `command`, `nice`, `ionice`, `nohup`, `setsid`, `stdbuf`, `timeout`, `xargs`, `busybox`), behind a
# shell keyword (`if`, `then`, `do`, `for`, ...) and inside a subshell/`$( )`, and an unbalanced
# quote no longer aborts the scan. `sed -i` resolves a relative target after a leading `cd`.
# Deliberately still open (cost/benefit, documented in deploy/agent-hooks/README.md): a GNU tool
# reached through a script file, `python -c`, an alias or a quoted string; `patch` with an empty
# diff (no hunk parser); a redirect that writes identical bytes.
#
# Contract (supports Hermes, Claude Code, and Antigravity):
#   stdin :
#     - Hermes / Claude Code: JSON with .tool_input.command
#     - Antigravity (PreToolUse): JSON with .toolCall.name and .toolCall.args
#   output / exit:
#     - Antigravity: exit 0 + JSON {"decision": "ask"|"deny", "reason": "..."} on stdout, never a grant
#     - Hermes / Claude Code: exit 0 (no opinion) or exit 2 + stderr text (block)
set -u

# Bounded stdin read: a harness that leaves stdin open with no writer never sends EOF, and a
# guard that waits forever blocks every tool call. Fail open (empty payload) on timeout.
read_payload() {
    if command -v timeout >/dev/null 2>&1; then
        timeout "${RUST_GUARD_STDIN_TIMEOUT:-1}" cat 2>/dev/null || true
    else
        cat
    fi
}

payload="$(read_payload)"
script_dir="$(dirname "$(readlink -f "$0")")"
tools_file="${RUST_TOOLS_FILE:-$script_dir/rust-tools.txt}"

python3 - "$payload" "$tools_file" <<'PY'
import json
import os
import re
import shlex
import sys


def lex_tokens(text: str, punctuation: bool = False):
    """shlex tokens of a shell string. punctuation=False splits on `();<>|&`, newline and backtick
    (the separators rule 0 cares about); punctuation=True splits on every punctuation character
    (the shape `sd`/`sed` arguments need). One definition, so the two scanners cannot drift."""
    if punctuation:
        lex = shlex.shlex(text, posix=True, punctuation_chars=True)
        lex.whitespace_split = True
    else:
        lex = shlex.shlex(text, posix=True, punctuation_chars="();<>|&\n`")
        lex.whitespace = " \t\r"
        lex.whitespace_split = True
    lex.commenters = ""
    return list(lex)


def closed_quotes(text: str) -> str:
    """Append a missing closing quote (both kinds) so an unbalanced command string stays judgeable.
    A shell rejects such a string anyway, so reading it is safe; it used to abort the scan (GB-314)."""
    for quote in ('"', "'"):
        if text.count(quote) % 2:
            text += quote
    return text

raw_payload = sys.argv[1] if len(sys.argv) > 1 else "{}"
tools_file = sys.argv[2] if len(sys.argv) > 2 else ""

try:
    data = json.loads(raw_payload)
except Exception:
    sys.exit(0)

is_agy = "toolCall" in data
tool_name = data.get("toolCall", {}).get("name", "") if is_agy else data.get("tool_name", "")
args = data.get("toolCall", {}).get("args", {}) if is_agy else data.get("tool_input", {})

def block(reason: str) -> None:
    if is_agy:
        print(json.dumps({"decision": "deny", "reason": reason}))
        sys.exit(0)
    else:
        print(reason, file=sys.stderr)
        sys.exit(2)

style_warnings = []

def style(reason: str) -> None:
    if os.environ.get("RUST_GUARD_STYLE", "warn") == "deny":
        block(reason)
    style_warnings.append(reason.replace("Blocked by", "Warning from", 1))

def allow() -> None:
    # Not blocked. Never grant (GB-346): to Antigravity "allow" approves the tool call, "ask" keeps
    # the permission prompt. Hermes / Claude Code: silence.
    note = " ".join(dict.fromkeys(style_warnings))
    if is_agy:
        print(json.dumps({"decision": "ask", "reason": note} if note else {"decision": "ask"}))
    elif note and data.get("hook_event_name") == "PreToolUse":
        # Context for the model only: no permissionDecision, so nothing is granted.
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "additionalContext": note}}))
    sys.exit(0)

home = os.path.expanduser("~")
protected_prefixes = (
    os.path.join(home, ".config/"),
    "/etc/",
    "/mnt/NVME_PCI/agentic-ai/governance/",
    "/mnt/NVME_PCI/agentic-ai/mnemocine/",
)

def check_clobber(target_path: str, method: str) -> None:
    expanded = os.path.expanduser(target_path.replace("$HOME", home))
    expanded = os.path.abspath(expanded) if not expanded.startswith("/") else expanded
    if expanded.startswith(protected_prefixes) and os.path.isfile(expanded):
        try:
            with open(expanded, "r", encoding="utf-8", errors="ignore") as f:
                lines = sum(1 for _ in f)
            if lines > 15:
                block(
                    f"Blocked by config-clobber-guard: full-file overwrite of `{expanded}` "
                    f"({lines} lines) via {method} is forbidden. Use `edit_file` "
                    "or `sd` for targeted surgical edits so existing rules/bindings are never lost."
                )
        except OSError:
            pass

# Check native write_file / Write tool calls
if tool_name in ("write_file", "write_to_file", "Write", "write"):
    target = args.get("Path") or args.get("TargetFile") or args.get("file_path") or args.get("path") or ""
    overwrite = args.get("Overwrite", True)
    append = args.get("Append", False)
    if target and overwrite and not append:
        check_clobber(target, f"tool `{tool_name}` (Overwrite=true)")
    allow()

cmd = args.get("CommandLine") or args.get("command") or ""
if not cmd:
    allow()

# 1. Config Clobber Guard on shell commands (`> file` or `tee file`)
cmd_no_heredoc = re.sub(
    r"<<-?\s*(['\"]?)(\w+)\1([^\n]*)\n.*?\n\s*\2\s*(?=\n|$)",
    r" <<HEREDOC\3\n",
    cmd,
    flags=re.S,
)

redirect_targets = re.findall(r"(?<![>0-9&])>\s*(?!>|\&)\s*([^\s;|&\"']+)", cmd_no_heredoc)
tee_targets = re.findall(r"\btee\s+(?!-a\b|--append\b)([^\s;|&\"'-][^\s;|&\"']*)", cmd_no_heredoc)

for raw_target in redirect_targets + tee_targets:
    check_clobber(raw_target, "shell redirect/tee")

# 1b. SERIAL-CHAIN-NO-STOP (GB-248): `build; git push` publishes after a red build, and
# `pkill -f X` matches the agent shell that carries X in its own command line.
unquoted = re.sub(r'"(?:[^"\\]|\\.)*"|\'[^\']*\'', " ", cmd_no_heredoc)
if not re.search(r"\bset\s+(?:-\w*e\w*|(?:-\w+\s+)*-o\s+errexit)", unquoted):
    built = False
    for part in re.split(r";|\n", unquoted):
        if built and re.search(r"\bgit\s+(?:-C\s+\S+\s+)?(?:commit|tag|push)\b", part):
            block("Blocked by SERIAL-CHAIN-NO-STOP: `;` or a newline runs git commit/tag/push even when "
                  "the build or test before it failed. Chain with && or start with `set -euo pipefail`.")
        if re.search(r"\b(?:cargo\s+(?:build|test|clippy)|npm\s+(?:run\s+build|test)|pytest|docker\s+build)\b", part) and "||" not in part:
            built = True
for m in re.finditer(r"(?:^|[;&|(\n]|\bssh\s+\S+\s+[\"'])\s*(?:sudo\s+)?pkill\s+(?:-\w+\s+)*-\w*f\w*\s+([\"']?)([^\s\"';|&]+)", cmd_no_heredoc):
    if "[" not in m.group(2):
        block("Blocked by SERIAL-CHAIN-NO-STOP: `pkill -f` matches this shell's own command line. "
              "Write the pattern as '[n]ame', or use pkill -x / a PID file.")

# 2. Rust tools first (Rule 0)
REPLACEMENTS = {
    "ls": "eza --icons --group-directories-first",
    "cat": "bat --paging=never --style=plain",
    "find": "fd",
    "grep": "rg",
    "sed": "sd",
    "diff": "delta",
    "du": "dust",
    "df": "duf",
    "ps": "procs",
    "top": "btm",
    "htop": "btm",
}

if tools_file:
    loaded = {}
    try:
        with open(tools_file, encoding="utf-8") as handle:
            for raw in handle:
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                name, replacement = line.split("=", 1)
                if name.strip() and replacement.strip():
                    loaded[name.strip()] = replacement.strip()
    except OSError:
        loaded = {}
    if loaded:
        REPLACEMENTS = loaded

# Wrapper programs that run the next word on THIS machine, with the option letters that consume
# that next word. One table for rule 0 and for the local `-c` scanner (2b), so they cannot drift.
WRAPPERS = {
    "sudo": {"-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U"}, "env": {"-u", "-C"},
    "command": set(), "exec": {"-a"}, "nice": {"-n"}, "ionice": {"-c", "-n", "-p"}, "nohup": set(),
    "setsid": set(), "stdbuf": {"-i", "-o", "-e"}, "time": {"-o", "-f"}, "timeout": {"-s", "-k"},
    "xargs": {"-a", "-d", "-E", "-I", "-L", "-n", "-P", "-s"}, "busybox": set(),
}
# Words that stand BEFORE a command instead of being one: shell keywords and the punctuation a
# subshell or a `$( )` leaves behind.
KEYWORDS = {
    "if", "elif", "then", "else", "do", "while", "until", "for", "case", "esac", "fi", "done",
    "{", "}", "(", ")", "!",
}


def command_index(words) -> int:
    """Index of the word that names the command, skipping wrappers, shell keywords, assignments,
    options and the numeric argument of `timeout`. `busybox ls` resolves to the applet."""
    i, valued = 0, set()
    while i < len(words):
        word = words[i]
        base = word.lstrip("\\").rsplit("/", 1)[-1]
        if base in WRAPPERS:
            valued = WRAPPERS[base]
            i += 2 if base == "timeout" and i + 1 < len(words) and words[i + 1][:1].isdigit() else 1
        elif word in KEYWORDS or word[:1] in "({":
            i += 1
        elif word.startswith("-"):
            i += 2 if word in valued else 1
        elif re.match(r"^\w+=", word) or re.match(r"^\d+(\.\d+)?[smhd]?$", word):
            i += 1
        else:
            break
    return i


def check_rust_tools(text: str, where: str = "") -> None:
    cmd_stripped = re.sub(r"'[^']*'|\"(?:[^\"\\]|\\.)*\"", "''", text)
    # `name() {` defines a function; it runs nothing called `name`.
    cmd_stripped = re.sub(r"(?:\bfunction\s+)?\b[\w-]+[ \t]*\(\s*\)", " ", cmd_stripped)

    for segment in re.split(r"\n|;|&&|\|\||\||\$\(|`|\(", cmd_stripped):
        words = segment.strip().lstrip("!{").split()
        i = command_index(words)
        if i >= len(words):
            continue
        # A subshell or a `$( )` close leaves its punctuation attached to the last word.
        first = words[i].lstrip("\\").rstrip(")}`;")
        first = first.rsplit("/", 1)[-1]
        if first == "cat" and (re.search(r"<<|(?<![\d&])>", segment) or words[i + 1:] == ["/dev/null"]):
            continue
        # Rule 0 exempts `sed` without substitution: `sed -n <range>` that edits no file.
        if first == "sed":
            opts = [w for w in words[i + 1:] if w.startswith("-")]
            if any(re.match(r"^-[a-zA-Z]*n", o) or o in ("--quiet", "--silent") for o in opts) and not any(
                re.match(r"^-[a-zA-Z]*i", o) or o.startswith("--in-place") for o in opts
            ):
                continue
        if first in REPLACEMENTS:
            style(
                f"Blocked by rust-tools-guard: `{first}`{where} -> use `{REPLACEMENTS[first]}` "
                "(rule 0, governance/agent-global-rules.md). Inside scripts, quotes or on "
                "hosts without the tool the rule does not apply."
            )

check_rust_tools(cmd_no_heredoc)

# 2b. RUST-TOOLS-GUARD-BASH-C (GB-301): the string given to a LOCAL `bash -c` / `sh -c` runs on this
# machine, so rule 0 applies inside it. Strings that run elsewhere (ssh, docker exec) and scripts or
# heredocs keep the documented exceptions: only a shell in command position is inspected.
SHELLS = ("bash", "sh", "zsh", "dash")


def dash_c_strings(text: str):
    """Yield the command string of every local `<shell> -c STRING` (quote-aware)."""
    text = re.sub(r"(?m)^[ \t]*#.*$", "", text.replace("\\\n", " "))
    try:
        tokens = lex_tokens(text)
    except ValueError:
        closed = closed_quotes(text)
        if closed == text:
            return
        try:
            tokens = lex_tokens(closed)
        except ValueError:
            return
    words = []
    for tok in tokens + [";"]:
        if not (tok and all(ch in "();<>|&\n`" for ch in tok)):
            words.append(tok)
            continue
        cur, words = words, []
        i = command_index(cur)
        if i >= len(cur) or cur[i].lstrip("\\").rsplit("/", 1)[-1] not in SHELLS:
            continue
        i, has_c = i + 1, False
        while i < len(cur) and len(cur[i]) > 1 and cur[i][0] in "-+":
            opt = cur[i]
            i += 1
            if opt == "--":
                break
            if not opt.startswith("--"):
                has_c = has_c or "c" in opt[1:]
                if opt[-1] in "oO":
                    i += 1
            elif opt in ("--rcfile", "--init-file"):
                i += 1
        if has_c and i < len(cur):
            yield cur[i]

def check_dash_c(text: str, depth: int = 0) -> None:
    for inner in dash_c_strings(text):
        check_rust_tools(inner, " inside a local `-c` string")
        if depth < 4:
            check_dash_c(inner, depth + 1)

check_dash_c(cmd_no_heredoc)

# 3. EDIT-NOOP-GUARD (GB-268, GB-314): `sd` and `sed -i` edit in place and exit 0 when nothing
# changed, so a pattern that never matches (typically one with a literal newline) or a substitution
# that replaces a string by itself reads as success. A PreToolUse guard cannot see the result, so it
# dry-runs the pattern with `rg -U -c` (same Rust regex engine and multi-line default as sd) on each
# target file, blocks when a file has no match, and blocks an identity substitution.
SED_SUBST = re.compile(r"^s(.)((?:\\.|(?!\1).)*)\1((?:\\.|(?!\1).)*)\1[a-zA-Z0-9]*$")


def resolve_dir(words, base: str, cwd: str) -> str:
    """Directory after `cd <path>`; a bare `cd` means home."""
    target = os.path.expanduser(words[1] if len(words) > 1 else "~")
    return target if os.path.isabs(target) else os.path.normpath(os.path.join(base or cwd, target))


def edit_invocations(text: str, cwd: str):
    """Yield (name, args, cwd) for every `sd` / `sed` in a shell string, following a leading `cd`.
    Without the `cd` the target of a relative path was resolved against the session cwd (GB-314)."""
    try:
        tokens = lex_tokens(text, punctuation=True)
    except ValueError:
        closed = closed_quotes(text)
        if closed == text:
            return
        try:
            tokens = lex_tokens(closed, punctuation=True)
        except ValueError:
            return
    current, cd_dir = [], None
    for tok in tokens + [";"]:
        if not (tok and all(ch in "();&|<>" for ch in tok)):
            current.append(tok)
            continue
        words, current = list(current), []
        i = command_index(words)
        if i >= len(words):
            continue
        name = words[i].lstrip("\\").rsplit("/", 1)[-1].rstrip(")}")
        if name == "cd":
            cd_dir = resolve_dir(words[i:], cd_dir, cwd)
        elif name in ("sd", "sed"):
            yield name, words[i + 1:], cd_dir or cwd


def sed_noop_check(sed_args, cwd: str) -> None:
    """Block `sed -i 's/X/X/'`: both sides are identical, so the file stays byte-identical."""
    inplace, scripts, positional = False, [], []
    i = 0
    while i < len(sed_args):
        a = sed_args[i]
        if a in ("-f", "--file"):
            return  # the script lives in a file: not read here, so not judged (documented fail-open)
        if a.startswith("--in-place"):
            inplace = True
        elif a.startswith("-") and not a.startswith("--") and "i" in a[1:]:
            inplace = True  # -i, -i.bak, or clustered -ni
        elif a in ("-e", "--expression") and i + 1 < len(sed_args):
            scripts.append(sed_args[i + 1])
            i += 1
        elif a.startswith("--expression="):
            scripts.append(a.split("=", 1)[1])
        elif a.startswith("-") and len(a) > 1:
            pass  # -n, -E, -r, -s, ... change no file
        else:
            positional.append(a)
        i += 1
    if not inplace or not positional:
        return
    script = scripts[0] if scripts else positional[0]
    targets = positional if scripts else positional[1:]
    match = SED_SUBST.match(script)
    if not match or match.group(2) != match.group(3):
        return
    where = f" of `{targets[0]}`" if targets else ""
    block(
        "Blocked by edit-noop-guard (GB-314): this `sed -i` substitutes a pattern by itself "
        f"({script}){where}; every target stays byte-identical while sed exits 0. "
        "Change the replacement, or drop the edit."
    )


def sd_noop_check(sd_args, cwd: str) -> None:
    fixed, preview, flags, positional = False, False, "", []
    i = 0
    while i < len(sd_args):
        a = sd_args[i]
        if a == "--":
            positional += sd_args[i + 1:]
            break
        if a in ("-p", "--preview"):
            preview = True
        elif a in ("-F", "--fixed-strings"):
            fixed = True
        elif a in ("-f", "--flags") and i + 1 < len(sd_args):
            flags += sd_args[i + 1]
            i += 1
        elif a.startswith("--flags="):
            flags += a.split("=", 1)[1]
        elif a in ("-n", "--max-replacements") and i + 1 < len(sd_args):
            i += 1
        elif a.startswith("-") and len(a) > 1 and not positional:
            # clustered short flags such as -pF
            if "p" in a[1:] and not a.startswith("--"):
                preview = True
            if "F" in a[1:] and not a.startswith("--"):
                fixed = True
        else:
            positional.append(a)
        i += 1
    if preview or len(positional) < 3:
        return  # preview, or stdin/stdout use: nothing is edited in place
    pattern, replacement, files = positional[0], positional[1], positional[2:]
    if pattern == replacement:
        where = f" on `{files[0]}`" if files else ""
        block(
            f"Blocked by edit-noop-guard (GB-314): `sd` replaces its pattern by itself{where}, so "
            "the target stays byte-identical while sd exits 0. Change the replacement, or drop the edit."
        )
    rg_args = ["rg", "-U", "-c", "--no-messages"]
    if fixed:
        rg_args.append("-F")
    else:
        on = "".join(c for c in flags if c in "ims")
        off = "-m" if "e" in flags else ""
        if "c" in flags:
            on = on.replace("i", "")
            off += "i"
        if on or off:
            pattern = f"(?{on}{off}){pattern}"
    for raw in files:
        path = os.path.expanduser(raw)
        path = path if os.path.isabs(path) else os.path.join(cwd, path)
        if not os.path.isfile(path):
            continue
        # Imported here on purpose: `import subprocess` costs ~0.4 s in this environment and the
        # guard runs on every tool call, so only an `sd` on a real file pays for it.
        import subprocess
        try:
            res = subprocess.run(
                rg_args + ["-e", pattern, "--", path],
                capture_output=True, text=True, timeout=10,
            )
        except (OSError, subprocess.SubprocessError):
            continue  # rg missing or hung: fail open
        if res.returncode == 1:  # rg: 1 = ran fine, no match
            hint = " (pattern contains a literal newline; sd regexes run over the whole file, use \\n)" if "\n" in pattern else ""
            block(
                f"Blocked by edit-noop-guard (GB-268): `sd` pattern does not match `{path}`; "
                f"sd would exit 0 and leave the file byte-identical{hint}. "
                "Fix the pattern (check with `rg -U -c`) before editing."
            )

cwd = data.get("cwd") or os.getcwd()
for _name, _args, _dir in edit_invocations(cmd_no_heredoc, cwd):
    if _name == "sd":
        sd_noop_check(_args, _dir)
    else:
        sed_noop_check(_args, _dir)

allow()
PY
