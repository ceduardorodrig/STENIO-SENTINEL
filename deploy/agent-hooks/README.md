# Agent hooks — versioned copy of the pre-tool-call guards

The guards that run on **every** tool call of the harnesses (Hermes, Claude Code, Antigravity,
OpenCode) live in the vault at `scripts/agent-hooks/`. They were never under version control, so a
change to them had no diff, no review and no CI. This directory holds the reviewed copy of the
rule-0 / edit-noop bundle; the rest of the harness (`rituals-reminder.sh`, `turn-ledger.sh`,
`hypr-config-verify.sh`, `unattended-checkpoint.sh`, …) stays in the vault.

## What the copy is for

- **A diff a human can read** before the guard changes under their feet.
- **The fixture runs in one command** (`test-rust-tools-guard.sh`), including its mutation proofs.
- **GB-314** closed the shapes measured on 2026-12-05; the "left open" list below is what a future
  item has to pick up, not a silent gap.

## Install into a host (owner step)

A write to `**/scripts/agent-hooks/**` is `GATE-SELF` (`src/gate/policy.toml`, `guard_files`), so an
agent cannot install this copy: the owner copies the files and checks the diff.

```sh
cp deploy/agent-hooks/rust-tools-guard.sh deploy/agent-hooks/rust-tools.txt \
   deploy/agent-hooks/test-rust-tools-guard.sh ~/…/agentic-ai/scripts/agent-hooks/
bash ~/…/agentic-ai/scripts/agent-hooks/test-rust-tools-guard.sh | tail -2   # N/N cases + MUTATION OK
```

`~/.claude/hooks/rust-tools-guard.sh` and the OpenCode plugin
(`~/.config/opencode/plugins/rust-tools-guard.ts`) are separate copies: the shell guard here is the
reference, the others follow it.

## Measure, then trust

`test-rust-tools-guard.sh` reads the last two lines:

```
54/54 cases
MUTATION OK: mutant (EDIT-NOOP removed) fails: newline-nomatch no-match …
```

It also proves, per closed shape, that removing the fix turns the case red (`GAP MUTATION OK`), and
it replays the OpenCode plugin when it is installed (`OPENCODE SKIP-NOT-APPLICABLE` otherwise).

## Closed by GB-314 (2026-12-05)

| Shape that used to pass | Now |
|---|---|
| `sudo -u root ls`, `timeout 5 ls`, `stdbuf -oL ls`, `nohup ls`, `setsid ls`, `ionice … ls`, `xargs ls`, `busybox ls` | the command word behind the wrapper is judged |
| `if …; then ls; fi`, `for f in *; do cat "$f"; done` | the shell keyword is skipped, the command after it is judged |
| `(cd /tmp && ls)`, `echo $(ls)` | the punctuation a subshell/`$()` leaves on the last word is stripped |
| `bash -c "ls` (unbalanced quote) | the dangling quote is closed and the string is judged instead of aborting the scan |
| `sd X X file`, `sed -i 's/X/X/' file` | both sides identical ⇒ blocked (the file cannot change) |
| `cd /tmp/x && sd … rel.txt` | the relative target resolves after the `cd`, not against the session cwd |

## Deliberately left open

| Shape | Why it stays open |
|---|---|
| `sh script.sh` where the script calls `ls` | reading every script the tool call names is a second parser and a per-call file read; the guard runs on every tool call |
| `python -c "…os.listdir()"`, `alias l=ls`, `"ls"` in quotes | not a shell command word; the documented exceptions of rule 0 |
| `ssh host ls`, `docker exec c ls` | runs elsewhere, where the Rust tool may not exist (rule 0's own exception) |
| `patch -p1 -i empty.diff`, `git apply` of a no-op | needs a hunk parser to know the diff changes nothing |
| `cat same > file` (identical bytes) | hashing both sides inside a hook costs more than the no-op it catches |
| `sd -n 2 X Y file` with fewer than 2 matches | `-n` only limits replacements; the no-match check already covers "nothing matched" |

`sd -n 0` is **not** a no-op: per `sd --help` v1.0.0, `0 indicates unlimited replacements` (the
default). It is pinned as allowed in the fixture so a future change is a conscious one.

## Latency

The guard runs on every tool call, so the budget is the interpreter start, not the checks. Measured
2026-12-05 with `hyperfine` (25 runs, same PATH) and in-process (120 iterations per payload):

| Path | Before | After |
|---|---|---|
| process, benign `echo hi` | 258 ms mean | 200 ms mean (noise; ~99% is `python3` start-up) |
| body, benign | 0.179 ms | 0.173 ms |
| body, `ls -1` (blocked) | 0.177 ms | 0.187 ms |
| body, `sd` on a real file (spawns `rg`) | 3.94 ms | 3.55 ms |

`import subprocess` costs ~0.4 s in this environment, so it is imported **inside** the `sd` file
loop: only a command that actually dry-runs a pattern pays for it.
