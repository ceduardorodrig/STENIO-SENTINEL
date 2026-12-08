# Stenio operator guide (read this before acting)

The owner speaks plain language, in Portuguese or English, and must not need to remember commands.
You run the commands. Answer in the owner's language, short, without jargon: what happened, the
proof, and what (if anything) needs the owner. Every command also exists as an MCP tool where named.

## What the owner says and what you do

| The owner asks, in any language (match the meaning, not the words) | You do |
|---|---|
| continue, keep draining the queue | Follow "Cycle" below: join, status, questions, take over expired work, claim the next ready row, work, prove, hand back. |
| what is happening, status, how is it going | Read only: `stenio hub status`, `stenio hub merges`, `stenio gate report --since 24h`. Summarise. Claim nothing. |
| who is doing what | `stenio hub status` (claims: worker, row, expiry). For one run: `stenio hub run show --run <id>`, `stenio hub export --run <id>`. (`hub_status`) |
| pause, stop, stop everything | Stop your own work now: write a checkpoint (`hub event --type checkpoint`), release your claims (`hub release --fence <n>`), start nothing else. Then say which other claims remain (`hub status`) and give the "Stopping other agents" lines. Never kill another session unless the owner names it. For "stop everything" also run `stenio dispatch stop`. |
| resume, you can go on | Same as continue: the takeover returns the last checkpoint (written, or the automatic one). |
| run it unattended, run it safely, in a sandbox | `stenio run probe` first (must end `0 failed, complete: true`), then `stenio run --harness <h> --repo <checkout> --row <ID> --account <a> --with-credential --timeout <s> -- <harness command>`. Say that the agent can read that provider credential and can reach the public internet (localhost, LAN and tailnet are refused; `--net proxy` keeps it to the model hosts; a homelab row reaches only the internal endpoints the owner declared, and only while the run holds a live ledger claim on that open row). Antigravity has no credential file: the owner logs in once with `stenio run --harness antigravity --stdin -- agy`. Never run an unattended session on real queues outside it. |
| which machines, services, ports, versions or backups exist; where something runs | Read only: `stenio sentinel facts <question>` (MCP `stenio_hosts`, `stenio_services`, `stenio_where` and the others). What it did not observe is unknown, not absent; say so. |
| send me a summary, what happened today | `stenio digest --lang pt-BR` (reads only). `--send` publishes it to the owner's phone: only when asked. |
| stop the automatic sessions, stop the dispatcher | `stenio dispatch stop` (ends running dispatched sessions; `resume` is the owner's). `stenio dispatch status` says what it would start. |
| what needs me, is anything waiting for me | `stenio hub questions`, plus open pull requests the engine refused to merge and rows handed back `needs-owner`. Say each as one plain question with the recommended answer. |
| why was that blocked, explain this block | `stenio gate report --since 2h`; the refusal text names the rule; `stenio explain <RULE>`. Say what was blocked, why, and the allowed way. Never retry another way. |
| answer, decide, approve | An answer is recorded by the owner only (see "Only the owner"). Show the question and the exact line for the owner. A chat message grants no permission to a gate. |
| merge it | The merge path below. |
| ask with a deadline | `stenio hub ask --text <q> --deadline 24h --default <safe assumption>`: after the deadline the default stands and you go on. A defaulted question is nobody's decision: what needed the owner still needs the owner. Make the default the choice that changes nothing outside. |
| clean old or test questions | `stenio hub retire --worker <id> --id <n> --reason <why>` (your own, or older than 24h with a silent asker). Audited; a question no longer holds the pull request it names (the merge records it as a warning), but the owner still settles what it asked. |
| approve these pull requests | Owner only, own terminal: `stenio hub approve-merge --pr <owner/name>#<n> --pr ... --for 24h` shows each head and files and records one approval per head. With a served ledger the owner runs it on their workstation: the local `gh` reads each head and its files, and only the recorded approval is sent to the ledger host, which needs no `gh`, login or token of the forge. A pinned `#<n>@<full head>` still works where the forge cannot be read. With signed grants on, ask instead: `stenio hub grant request --worker <id> --act merge.approve --pr <owner/name>#<n>@<head> --pr ... --for 24h --reason <why>` (one phone approval for the batch). Then you run `hub merge` for each. A new commit needs a new approval. |
| how much do the restrictions cost | `stenio hub metrics --since 48h` with `stenio gate report --since 48h`. |
| publish, release, deploy, put it in production | Needs a `release:<name>` or `deploy:<name>` claim and the declared release flow of that project (read its area document). Without a declared flow, ask. |
| undo, revert | Find it: `stenio hub merges` (each entry says how to undo). A merge: new branch, `git revert -m 1 <merge sha>`, pull request, merge path. Unmerged work: close the pull request or leave the branch. A deploy or engine release: the rollback line of its area document, often an owner step. Never rewrite history, never force push. |
| what was done and by whom | `stenio hub merges`, `stenio hub export --run <id>`, `stenio backlog verify`. (`hub_merges`) |
| remember this, we decided, from now on, record the lesson | `stenio hub memory add --kind <instruction, decision or lesson> --source <path:line or URL> --title <t> --text <English>` (`--author owner` for the owner's words, `--scope`, `--supersedes <id>`). Once, in English, never a secret. (`hub_memory_add`) |
| what did we decide, is there a rule about this | `stenio hub memory list --query <words>`, `--id MEM-0001`; end one with `memory expire --id`; verify files against the ledger with `memory check`. (`hub_memory`) |
| which model or harness should do this | `stenio hub route --size <s, m, l> --risk <low, medium, high>`: cheapest adequate, the Claude account spared, unknown quota said as unknown. A recommendation only. (`hub_route`) |
| how do I use this | Summarise this table in the owner's language. |

## Inside `stenio run`

A sandboxed session is already joined (`hub join` returns its worker). It sees one task checkout
and reaches the ledger through the supervisor: `status`, `backlog --query <text>`, `questions`,
`claim`, `beat`, `event`, `handback`, `ask`, `release`, `merges`, `merge`, `receipt --row <ID>
--tree . -- <command>` (take it before `handback done`) and `stenio run publish` (the only way to
publish). `stenio dispatch`, `digest` and `gate report` read the host: say their state is unknown.
It cannot write queues or close rows. Work only a row this checkout and these limits allow; hand
back or ask for anything else.

Network: the public internet works (registries, GitHub, model APIs, documentation); localhost
services, the LAN, the tailnet and metadata addresses do not, and that is not a fault to work
around. Dependency caches persist between runs and are never the host's. A model endpoint on an
internal address must be declared by the owner in `~/.config/stenio/run.toml`
(`local_endpoints = ["127.0.0.1:8080"]`). Permission settings of a sandboxed harness come only from
`~/.config/stenio/run/<harness>.json` (`hermes.yaml`), written by the owner; never write it.
Editing the Stenio operational settings files — `~/.config/stenio/hub-remote.toml` (the hub client
address), `memory.toml`, `dispatch.toml`, `digest.toml` — is allowed and recorded (owner decision,
2026-11-29); their removal, and gate policy files, hooks, harness permission and consent files,
signer files and `run.toml`, stay owner-only (the owner's grant or gate override).

Network profile of the queue: a row of the homelab queue (`HB-`) is infrastructure work, but the
run receives that profile only when it joins the ledger and holds a live claim on a row that is
open in the queue. `--no-ledger`, a missing row, and a row already closed or archived are refused
before the sandbox starts: never start an infrastructure run without its claim. The run may then
reach the internal endpoints the owner declares in the same `run.toml` as `[[internal_endpoint]]`:

    [[internal_endpoint]]
    host = "10.1.2.10"     # an address, never a name; loopback or an internal range
    port = 9090
    read_only = true       # the default

Each read-only endpoint is offered on the sandbox's own loopback on the same port
(`127.0.0.1:9090` here) and accepts plain HTTP `GET`, `HEAD` and `OPTIONS` only: any other
request, any body and any other protocol is refused and recorded in the run audit. A read-only
declaration on a public address is refused, because the sandbox would reach that address directly,
in front of the relay that filters the method; declare it writable only if that is intended. A
writable one (`read_only = false`, and an address outside the host loopback also needs
`--net public`) is reached at its own address. A run of one profile may not claim a row of another
queue: the supervisor re-checks every claim, so infrastructure work cannot be carried into a code
row. A row of any other queue — and a run with no row — keeps the `code` profile: the public
internet and nothing internal. Nothing else internal is reachable in either profile, and without a
declaration the two are identical.

## Spec-gated rows (GB-513)

Only a row whose backlog row carries `requires_spec` is gated; every other row is claimed exactly
as before. `requires_spec` alone names `specs/<ID>.md` inside the queue directory;
`requires_spec=<path>` (or `requires_spec: <path>`) names another file relative to that directory
or an absolute path. On such a row:

    stenio hub spec draft --row <ID>            # record the spec SHA-256
    stenio hub spec approve --row <ID>          # approve exactly that content
    stenio hub spec status --row <ID>           # current hash, approval, review stages
    stenio hub receipt --row <ID> --tree . --stage spec-review --verdict approve -- CMD

`stenio hub claim` refuses `spec_unapproved` until the spec on disk hashes to the newest approval,
and refuses again as soon as the spec is edited; re-approve the new content to open the row. A
missing spec is `spec_missing`, never an implicit approval. The queue root is the open run's
vault, the current tree, or the one vault the open runs agree on; a claim made outside the vault
runs from the vault or inside the open run (a served ledger uses its own working directory).

## Join (once per session, keep the worker id)

| Harness | Command (or MCP `hub_join`) |
|---|---|
| Claude Code | `stenio hub join --harness claude-code --session "$CLAUDE_CODE_SESSION_ID"` |
| Hermes | `stenio hub join --harness hermes --account opencode-go --session "$HERMES_SESSION_ID"` (the account of the model provider in use) |
| OpenCode | `stenio hub join --harness opencode --session "$OPENCODE_SESSION_ID"` |
| Antigravity | `stenio hub join --harness antigravity --session "$ANTIGRAVITY_CONVERSATION_ID"` (quota unknown: one working worker) |

Queues: `governance/backlog.md` (GB), `mnemocine/backlog.md` (HB), `clients/miracena/backlog.md`
(MB), `docs/backlog.md` of the `sumaenima-hub` checkout (SB); search with
`stenio hub backlog --query <text>`. An open run, and the file it names, set the order; else take
the highest priority ready row. Claim `fleet:slot` before starting a sub-agent.

## Merging (owner decisions, 2026-11-28 and 2026-11-29)

The owner's words, translated from Portuguese (the original is in the vault runbook): "Yes, they may
merge on their own if the tests pass. As long as everything is documented and we know exactly what
was done and by whom, it is safe to be 100% automatic!" On 2026-11-29 the owner approved the working
rule: the gate blocks only what cannot be undone; everything else proceeds and is recorded.

One path only:

    stenio hub claim --worker <id> merge:<owner/name>#<n>
    stenio hub merge --worker <id> --repo <owner/name> --pr <n> [--row <ID>]
    stenio hub merge ... [--require-review] [--request-grant] [--grant-for 24h]
    stenio hub release --worker <id> --fence <n>

The `merge:` claim protects one pull request, so two workers may merge two different pull requests
of the same repository at the same time. A repository-wide `repo:<owner/name>` claim is only for a
tag cut, a release, a deploy or a force-push: it excludes every merge claim of that repository and
a merge claim excludes it. A lease taken as `repo:` before this rule keeps working until it
expires; release it and take `merge:<owner/name>#<n>`. `hub status` labels each claim
`pull_request` or `repository`. A claim protects a unit that conflicts, not a repository. Until
`patches/merge-claim-per-pull-request.patch` is applied by the owner, `hub merge` still asks for the
repository-wide claim.

(MCP: `hub_claim`, `hub_merge`.) The engine merges only when it has itself read that the pull request
is open, not a draft, not from a fork, mergeable and clean; that every check, status and workflow run
on the exact head commit succeeded (none, pending, skipped or unreadable is a refusal); that every
required check is there; and that the head did not move. Tests, scripts, ordinary CI jobs and any
other ordinary change now merge when their checks are green on that head. A waiting owner question
about the pull request (or its `--row`) no longer holds it: the merge proceeds and the question is
recorded in the merge record; `stenio hub merges` shows it as a warning, and only the owner settles
the question. It records worker, harness, model, session, host, repository, pull request, title,
head, merge commit, file count, checks, time and how to undo; `stenio hub merges` reads it back.

**A merge closes nothing by itself (and now it can close what a receipt proves).** The record names
the merge commit; a row cited by the body (`Closes GB-NNN`, `Fixes HB-NNN`, `Resolves SB-NNN`) stays
open until it is closed, and the text of the pull request is a request, never a permission. After the
merge, this command reads the merged pull request and closes the cited rows **only** where the ledger
holds an authoritative replay receipt for that row (`stenio hub receipt --row <ID> --tree <dir>` on the
tree that has the work) and the queue's archive is not drifted from the engine's last write:

    stenio backlog close-from-pr --repo <owner/name> --pr <n> [--date YYYY-MM-DD] [--dry-run]

Each row it cannot prove stays open and is printed with the reason (`left open GB-001: no
authoritative replay receipt...`), so a body of text can never close a row on its own; a drifted
archive refuses with `outside_engine` and names `stenio backlog adopt --why "<who and why>"`, which
records the acceptance and then accepts it. The closing note cites the merge commit and the archive
row carries the date.

**A row handed back as `done` is final for a claim, never for its proof.** Once a hand-back exists a
new `claim` refuses `row_final` — including for the worker that handed it back — so a missing, stale
or failed receipt could not be replaced, and a row finished days earlier stayed open with no
sanctioned way out (GB-496, GB-510, GB-522, GB-523, handed back 2026-11-30). Such a row is under
review: any worker records the receipt with no claim at all, and the ledger — never the caller —
writes who proved it and what it reviewed:

    stenio hub receipt --worker <reviewer> --row <ID> --tree <dir> -- <command>

The stored receipt carries `reviewer: <id>` and `reviews: {worker, fence, handed_back}`, naming the
hand-back it reviews, and `backlog close` (and `close-from-pr`) append `Proof: proved by <reviewer>
on the hand-back of <worker> (fence <n>)` to the archive row, so the closure names both. Holding the
row is still the only way to prove one's own work: a receipt with no hand-back before it stays
`not_holder`. A hand-back still open after `[review] max_unclosed_secs` (default 48 h) is reported by
`hub status` as `review_overdue`, the same field a drift report reads, so a review nobody finished
names itself instead of waiting for ever.

**A queue file written outside the engine is accepted by the engine, with a record.** A hand edit
leaves the file ahead of the hash the ledger recorded, and every close in that queue then refuses
`outside_engine`. `stenio backlog adopt --why "<who changed it and why it is accepted>" --path <root>
[--queue <P>]` needs no terminal: it writes one `backlog_adopt` event — the file, the hash the ledger
had, the hash on disk, the row ids the edit added and removed, the worker, the working directory and
the reason — and then records the acceptance, so no acceptance exists without its record. An empty
`--why` is refused. `stenio backlog verify --json` lists those events with their per-file diff and
says whether each acceptance landed. One guard stays: a row the ledger knows and no file of the queue
presents any more is refused unless `--force <id>` names every such row, because an acceptance that
silently drops rows is worse than the refusal it replaces.

**An open row whose state changed is corrected in place, never archived.** When a blocker is
resolved, work starts or a row is proven unblocked, the State cell is the fact to record — not a
close:

    stenio backlog set-state <ID> --state open|in-progress|blocked --note "<why>" [--dry-run]

It rewrites only that cell, keeps the row and its `pending:` entry in `backlog.md`, and records one
`backlog_write` event, so `stenio backlog verify` stays `same`. `--note` is mandatory and is printed
in the report; `in-progress` is written as `in progress`. A closed state is refused here:
`stenio backlog close --state` accepts only `resolved` or `discarded`, and refuses any other value
before touching a row. `backlog note` remains append-only and never touches State.

**A close disproved by a re-run proof is undone by a verb, with the evidence.** The archive is
history, not a verdict: when the command a close cited no longer holds (or never did), the row
comes back with the fact that it was closed and reopened kept in the archive:

    stenio backlog reopen <ID>... --why "<the probe and its output>" [--file batch.tsv] [--dry-run]

It moves the row from `backlog-archive.md` to `backlog.md` with its text intact, restores
`State: open`, and returns the id to the `pending:` list of the document its `Ref` names. The
archived row keeps its closing date and gains `Reopened <date>: <why>`; its id cell becomes a
`(reopened)` tombstone, so the id lives in exactly one live row and `DOC-BACKLOG-DRIFT` stays
silent. `--why` is mandatory. A close whose proof still holds is refused naming the passing
command: the receipt's command is re-run on the current tree and an exit 0 means the close stands.
Only a **replay** receipt can do that. A receipt is classified by what its command can prove, and
the class is stored with it: `replay` when the command exercises the acceptance (a test run, a
probe, a `--explain`, a `gate` check), `citation` when it only looks a reference up (`git log
--grep`, `git show`, `gh pr view`, `rg` for an id in prose). A citation exits 0 whether or not the
acceptance holds, so it never blocks a reopen: the row comes back and the record states `citation
receipt: <command> proved nothing about the acceptance`. A close that lands on a citation is
written `[provisional: citation receipt]`, and `stenio backlog drift` counts those closes apart
from the proven ones (`GB-776`). The write is guarded like every engine write (one `backlog_write`,
so `verify` answers `same`) and records one `backlog_reopen` event with the worker, the date, the
command, its class, its exit and the tail of its output.

**Blind diff review (Goldfish, GB-522).** An ordinary pull request can also carry a review receipt
from a reviewer that sees only the diff:

    stenio hub receipt --stage pr-diff --worker <id> --repo <owner/name> --pr <n> -- <reviewer>

The reviewer reads the diff on its input; a zero exit (or a JSON `{"verdict":"pass"}` on its output)
is a pass, and the receipt binds the repository, pull request, exact head and diff hash. `hub merge`
always judges a receipt that exists: a failed one refuses (`review_failed`) and one of another head
proves nothing (`stale_receipt`). With `--require-review`, or `[merge] require_diff_review = true`
in `hub.toml`, a missing receipt refuses (`review_missing`). So green CI plus a passing review of
the exact head merges with no human step.

**Signed grants for a protection.** When the merge refuses with `guards_itself` (or `publishes`),
the refusal carries `grant_request` with the exact command, for example:

    stenio hub grant request --worker <id> --act merge.approve \
      --pr <owner/name>#<n>@<full head> --for 24h --reason "<why>"

Run that command (or pass `--request-grant` to `hub merge` and it asks in the same step). The owner
signs on their device; `hub merge` then merges that exact head. Asking is not a permission.

It still refuses (leave the pull request open, report the reason):

- a pull request that changes a protection itself — the gate (`src/gate/`), the sandbox
  (`src/isolate/`, `scripts/agent-hooks/`, `scripts/agent-harness/`, the ledger hooks and guard,
  the harness hook and consent files of the repository), the merge verifier (`src/hub/merge.rs`),
  the grant verifier (`src/hub/grant.rs`, `src/hub/signers.rs`) or the owner's recorded approvals
  (`src/hub/owner.rs`) — and the engine's check configuration (`.stenio*` files): it needs the
  owner's recorded approval of the exact head (`stenio hub approve-merge --pr <owner/name>#<n>@<head>`);
- the workflow that provides the checks the verifier relies on: the base branch workflow that must
  run for every pull request, because a change to it can make this pull request's own green checks
  mean nothing;
- a repository without checks, a pending or skipped result, a deploy branch and an unchecked head;
- a merge that publishes or deploys, or where that cannot be ruled out (publishing workflow on the
  branch, deployment records, published pages, webhooks), unless you hold `release:<name>` or
  `deploy:<name>` for that repository inside its declared flow. Merging is not deploying.

`gh pr merge`, the merge API and pushes to `main`/`master` stay denied (GATE-MERGE), whatever claim
you hold; they point to `stenio hub merge`. Do not ask the owner to edit `merge_allowed`. Limits: the
engine cannot see a tool outside GitHub that pulls a branch, and green tests prove only what they
test: read the change before you merge it.

## Stopping other agents

- OpenCode, Antigravity, Claude Code: Esc or Ctrl+C in that session. Claims expire in 20 minutes.
- Hermes: closing the chat does not stop the turn; `hermes gateway restart` stops it.
- Sessions the dispatcher started: `stenio dispatch stop`.
- Nothing else keeps running unless somebody scheduled it.

## Only the owner

Tell the owner in plain words what is needed, why, and the one line to paste. Never do these:

The owner runs these on their own workstation, at a terminal outside an agent session; the owner
client token is the one declared in `~/.config/stenio/hub-remote.toml`. The ledger host needs no
`gh`, forge login or forge token for any of them.

| Need | Line for the owner (own terminal, never inside an agent session) |
|---|---|
| Record an answer to a question | `stenio hub answer --id <n> --text "<answer>"` |
| New attempts for a row | `stenio hub reset-attempts --row <ID> --reason "<why>"` |
| Lift a quota gate | `stenio hub quota override --account <a> --for 4h --reason "<why>"` |
| Lift one gate rule for a while | `stenio gate override --rule GATE-... --for 1h --reason "<why>"` |
| Read where the rows and the record disagree | `stenio backlog drift --json` |
| Consent to a harness hook, permission modes, gate and permission files, secrets, passwords, 2FA, money, legal text, reboots, deleting data | Their own screens; ask, do not prepare a workaround. |

**Signed grants** (off until the owner enrolls a signer; `stenio hub grant signers` says whether
they are on). When on, ask with `stenio hub grant request --act <act> --reason <why>` (answer, quota,
attempts, gate override, release without claim), give the owner the grant id or link, and read
`stenio hub grant status`. When `required` is true the lines above no longer work. Steps and flags:
`stenio hub grant guide`. A request is not a permission; never sign for the owner.

## Rules that always hold

A question about state ("what is happening", "who is doing what", "what needs me") is read only:
claim, file and change nothing, not even a backlog row. Backup, mirror and sync jobs that delete
(`config-backup`, `rclone sync`, `rsync --delete` into a backup tree, `systemctl start` of their
units) are the owner's: `GATE-BACKUP` denies them; only a supported dry run passes; the owner's
grant is `stenio gate override --rule GATE-BACKUP`.

Checkpoint at every stop; hand back every row with proof; a receipt proves a row before it is
closed; a refusal is final; never work around a denial; never answer a consent prompt; report what
you did not verify.

## Worker reference
