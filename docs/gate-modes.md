# Gate modes: `audit`, `enforce`, and the shape of the record

`stenio gate` judges every tool call a harness hands it and appends what it judged to a chained
audit record. What it does with a command that matches the declared list is now a **host
decision**, made in `~/.config/stenio/gate.toml`, and the default is to record and let it run.

## The default is audit

The owner's instruction of 2026-12-06: an agent must be able to run any command, and the audit
record is what replaces the refusal. So a host that declares nothing gets `audit`.

| Key | Absent | `audit` | `enforce` |
|---|---|---|---|
| `mode` | same as `audit` | record the rule, the verbatim command and the decision, then exit 0 | deny, as the list reads (the behaviour before this change) |
| `deny_rules` | `["GATE-TRUST"]` | rules kept enforced although the mode audits | rules kept refused although the mode allows the rest |
| `allow_rules` | `[]` | rules allowed although the mode audits them (redundant, kept for symmetry) | rules allowed although the mode enforces the rest |

`deny_rules` wins over `allow_rules`, so one line keeps one rule hard while everything else runs.

```toml
# ~/.config/stenio/gate.toml
mode = "enforce"                                  # opt into the old behaviour
# mode = "audit"                                  # the default; written out only to be explicit
deny_rules = ["GATE-TRUST", "GATE-DESTROY"]       # audit everything but these two
allow_rules = []                                  # with mode = "enforce", let these pass anyway
```

A host file is additive for paths, as before: it can add protected trees and guard files, never
remove them. `mode`, `allow_rules` and `deny_rules` are the only keys that change what happens to
a match.

An older engine reports `mode` as an unknown key on every call and makes `gate check` exit 1, so
the binary and the host file change together: install the engine first, then write the key.

## What an audit entry carries

One JSON line per judged call, append-only, hash-chained to the previous line, with a `.head`
anchor beside each day's file. Every entry carries:

| Field | Meaning |
|---|---|
| `ts` / `at` | when the call was judged (RFC 3339, UTC) |
| `host` | the machine, so a synchronised folder never merges two writers |
| `rule` | the first rule the mode allowed, when there is one |
| `rules` | every rule the judge matched |
| `command` | the verbatim command text, with secret shapes removed and **not truncated** (past 1 MB the entry says how long the whole text was) |
| `mode` | `audit` or `enforce`, as the host declared it |
| `decision` | `allowed`, `allowed_by_audit`, `allowed_by_override`, `allowed_by_lease`, `denied`, `authorized` |
| `reason` | the text the caller passed with `--reason`, verbatim; absent when it passed none |
| `worker` | `STENIO_WORKER` when the harness names one, else the session, else `unbound` |
| `cwd` | the directory the call would run in |
| `harness`, `agent`, `session` | who called the gate |
| `prev`, `hash`, `anchored` | the chain, so a removed or edited line is visible |

A harness passes the reason on the hook call: `stenio gate hook --reason "<why>"`. A command that
audit mode allows leaves the judge's entry and the mode's `allowed_by_audit` entry, in that order:
the pair is the record of what the list matched and why it still ran.

## Reading the stream

```console
$ stenio gate audit --since 24h          # one line per authorization and per denial
$ stenio gate audit --since 24h --json   # the same entries as one JSON object
$ stenio gate report --since 24h         # summary by verdict and rule, and the chain check
```

`gate audit` prints authorizations, denials and audit-mode passes in one chronological stream, so
"the owner authorised once at 22:41, and here are the nine commands that used it" is one query.
A broken chain prints `chain FAIL` and exits 1: an audit that silently lost a line is not an audit.

## `gate authorize`: the owner's words, not a key

```console
$ stenio gate authorize --reason "pode rodar o backup do cliente, eu confiro depois" --for 3h
$ stenio gate authorize --reason "..." --for 3h --rules GATE-SELF --dry-run
```

This writes one `authorized` entry into the same stream: `ts`, `worker`, the owner's words
**verbatim and never paraphrased**, the rules it is about, the window, and
`source = "owner-message"`. It lifts nothing. With `audit` as the default there is nothing to
unlock, and an `enforce` host keeps refusing exactly as before; the entry exists so a later reader
can check *why* a command ran against the transcript.

`--reason` must be at least 12 characters and more than one word: `--reason "ok"` and
`--reason "autorizado"` are refused, because a record nobody can check is worse than no record.

**The limit, stated plainly:** an agent can mint this entry. It is traceability, not prevention.
A record the owner never wrote is a finding against the agent, and it is visible in one query
(`gate audit --since 24h --json | jq '.entries[] | select(.source == "owner-message")'`), which is
what the owner asked for: 100% automatic, with the trace to check it by.

## The floor, and why it is one line

GATE-TRUST — writing the engine binary, the owner signer file, or the gate's own sources — is the
one rule an audit cannot cover, because the record is written by the thing being changed: an
audit an agent can edit is not an audit. It is the only default entry in `deny_rules`, so audit
mode still refuses it. Removing the auditor is the one change that destroys the traceability the
owner asked for; it is one line in `~/.config/stenio/gate.toml` for the owner to change, and that
line is itself recorded.

## The vault page

`governance/agent-command-gate.md` lives in the vault, not in this repository. It needs this
document's "The default is audit", "What an audit entry carries" and "The floor" sections
verbatim, plus the `gate authorize` limit paragraph; until then the vault still describes the
enforcement-only gate.

## Migration

- Hosts that relied on the old refusal add `mode = "enforce"` to `~/.config/stenio/gate.toml`.
- The gate tests that assert a refusal write that line into their temporary host file, so the
  behaviour they pin stays the behaviour they pin.
- The floor is unchanged on every host: `GATE-TRUST` is refused unless the owner removes it from
  `deny_rules`.
