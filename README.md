# 🛡️ StenioSentinel — High-Performance AI Governance Engine in Rust

[![CI](https://img.shields.io/badge/build-passing-brightgreen?style=flat-square&logo=githubactions)](https://github.com/ceduardorodrig/STENIO-SENTINEL)
[![Rust 2024](https://img.shields.io/badge/rust-edition%202024-orange?style=flat-square&logo=rust)](https://www.rust-lang.org)
[![License](https://img.shields.io/badge/license-AGPL--3.0-blue?style=flat-square)](LICENSE)
[![Audit Speed](https://img.shields.io/badge/scan%20latency-%3C1ms%20to%20%3C200ms-purple?style=flat-square&logo=speedtest)](https://github.com/ceduardorodrig/STENIO-SENTINEL)
[![Quality Gate](https://img.shields.io/badge/rule%200-anti--bypass-red?style=flat-square&logo=securityscorecard)](https://github.com/ceduardorodrig/STENIO-SENTINEL)

> **"Sub-millisecond static governance engine, anti-bypass quality gate, and architectural integrity sentinel for AI coding agents written in Rust 2024."**

---

## 📑 Table of Contents

- 🎯 [Overview & Purpose](#-overview--purpose)
- ⚡ [Key Capabilities](#-key-capabilities)
- 📐 [Architecture](#-architecture)
- 🚀 [Installation & Quick Start](#-installation--quick-start)
- 🛠️ [CLI Command Reference](#️-cli-command-reference)
- 🧪 [Isolated Runs for Unattended Agents](#-isolated-runs-for-unattended-agents)
- 🛰️ [Sentinel Discovery](#-sentinel-discovery)
- 🔐 [Signed Owner Grants](#-signed-owner-grants)
- 🔍 [Built-in Rule Catalog & Scopes](#-built-in-rule-catalog--scopes)
- 🖥️ [Host & Operations Checks](#-host--operations-checks)
- 📄 [Document Rules](#-document-rules)
- 🌐 [English by Default](#-english-by-default)
- 🧱 [Security Model & Limits](#-security-model--limits)
- 🗺️ [Roadmap](ROADMAP.md)
- 📜 [License](#-license)
- 📬 [Author & Community](#-author--community)

---

## 🎯 Overview & Purpose

**StenioSentinel** is a deterministic, ultra-fast static analysis engine, live container inspector, relational schema auditor, and architectural governance sentinel written in pure **Rust 2024**.

It pairs with autonomous AI agents (Claude Code, Gemini CLI, Cursor, Codex, OpenCode, and local LLMs) as an unyielding **Quality Gate (Rule 0)**. It enforces architectural sovereignty, catches silent bypasses, validates documentation integrity, prevents runtime panic risks, and eliminates code duplication — scanning thousands of files in **1 to 200 milliseconds**.

Beyond the static scan, the same binary provides a shared work ledger, a verified-merge path for pull requests, signed owner grants, an unprivileged sandbox for unattended agents, read-only infrastructure discovery, and a command gate for harnesses that run with automatic approval.

---

## ⚡ Key Capabilities

### 1. Sub-Millisecond Multi-Threaded Engine
Rayon and the memory-mapped `ignore` walker traverse directories concurrently while honouring `.gitignore` and Syncthing `.stignore` rules. Full audits complete in **1 ms to 200 ms**; single-file checks stay in the sub-millisecond range.

### 2. Rule 0 Quality Gate & Anti-Bypass
Rule 0 enforces that no agent claims completion without passing static verification. Unhandled `unwrap`/`expect`, skipped tests, suppressed lint flags, architectural drift, and broken documentation are blocking errors. A run with at least one `ERROR` exits `1` in every scope; `--advisory` is the explicit report-only mode.

### 3. Didactic Remediation (`--explain`)
Every rule has a rationale, bad and good examples, and an exact remediation recipe:

```bash
stenio --explain <RULE_ID>
```

### 4. Knowledge Graph Engine (`--graph`, `--graph-orphans`, `--graph-dot`)
Builds a directed graph of Markdown documents and cross-links with `petgraph`: network density, cyclic clusters (Tarjan SCC), most-referenced hubs, unreferenced orphan notes, and Graphviz DOT export.

### 5. Local Offline Semantic Search (`--semantic`)
Pure-Rust in-memory TF-IDF vectorizer and cosine ranking (<250 ms). Answers natural-language queries over the vault or codebase offline, with no API keys, token costs, or cloud leakage.

### 6. Live Infrastructure Inspection
- `--docker`: connects to `/var/run/docker.sock` through `bollard`, catches dead/exited containers and insecure `0.0.0.0` binds.
- `--health`, `--gaming`: NVMe, RAM, GPU, services, session-aware VRAM and game-stack diagnostics.
- `--mesh`: concurrent Tailscale/WireGuard socket probes across homelab nodes.
- `--ports`: local and remote attack-surface audit against the canonical port catalogue.
- `--reconcile`, `--tools`: compare observed reality (containers, units, sockets, binaries) with the declared documents and versioned state.
- `stenio hostops`: static operations lints plus read-only probes, including the boot abrupt-end audit (`BOOT-ABRUPT-END-AUDIT`, GB-155) that pairs wtmp boots with clean-shutdown records.

### 7. MCP Interface (`--mcp`, `--mcp-sse`)
A stdio server and an HTTP/SSE server expose the engine to OpenCode, Claude Code, Antigravity, Cursor, and remote agents. The HTTP transport speaks JSON-RPC 2.0 over Server-Sent Events (`/sse`, `/message`, `/health`) and follows the MCP 2026-07-28 [Streamable HTTP security guidance](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http):

- `--mcp-host` is an IP literal, default `127.0.0.1`; anything else stops the start.
- `Host` must be loopback, the bound IP, or listed in `STENIO_MCP_ALLOWED_HOSTS` (comma separated, no port), otherwise `403`. A server bound to `0.0.0.0` needs the list for remote clients.
- A request carrying an `Origin` header gets `403` unless it is listed in `STENIO_MCP_ALLOWED_ORIGINS`. No CORS headers are sent.
- With `STENIO_MCP_TOKEN` set (at least 32 characters, from an env file, never a flag), every route except `/health` needs `Authorization: Bearer <token>`. Without it a non-loopback bind starts with a warning and is unauthenticated.
- The container runs as UID 1000 and needs no Docker socket; `stenio_docker` reports an error there.

### 8. Frappe Application Governance
`--scope frappe` covers DocType integrity, permissions, translations, desk assets, release ordering, and test parity. Recent rules include `FRAPPE-UI-ONLY-HIDE` (GB-039): a field hidden from a role only by `depends_on` or `mandatory_depends_on` is still writable through `doc.save()`, so the rule requires a server-side permission boundary.

### 9. Shared Work Ledger & Verified Merges
`stenio hub` is a local SQLite ledger of claims, fences, runs, questions, quota, receipts, and memory. `stenio hub merge` merges only an open, clean, non-fork pull request whose checks the engine verified green on the exact head, and records who, what, and how to undo. Blind diff-review receipts (`--stage pr-diff`, GB-522) bind a review to the exact head and diff hash; `--require-review` makes one mandatory.

### 10. Signed Owner Grants (`stenio hub grant`)
Owner acts — quota override, answer or dismissal, attempt reset, gate override or session, release without claim, merge approval or unverified close, dispatcher resume — can be requested by an agent and signed by the owner with an SSH key or passkey. A grant has a scope, expires, is used once, and is re-verified by `hub audit`. Match-pinned `gate.override`/`gate.session` grants may lift `GATE-SELF` for configuration and hook edits (GB-524); the signer file, engine binary, and gate/grant sources remain `GATE-TRUST`, which no grant lifts.

### 11. Isolated Runs for Unattended Agents (`stenio run`)
An unprivileged [bubblewrap](https://github.com/containers/bubblewrap) sandbox with its own network namespace, persistent dependency caches, read-only toolchains, and supervisor-held credentials. The gate still judges every command the sandbox asks to run.

### 12. Sentinel Discovery (`stenio sentinel`)
Read-only discovery of hosts, services, units, ports, backups, versions, and checkouts from bounded local snapshots. It compares reality with intent, reports coverage, and exits `3` with the blind list when something was not observed. Unknown, stale, or unreachable is never reported as healthy.

### 13. Repair, Generation & Hygiene
`--fix` applies surgical repairs; `--typegen` generates TypeScript types from Rust DTOs; `--context` emits canonical Markdown context for LLMs; `--watch` audits saved files through inotify; `--clean` and `--dry-run` reclaim disk safely; `--deploy` drives the Sumænimá deployment flow.

---

## 📐 Architecture

```mermaid
flowchart TD
    subgraph INPUT ["📂 Workspaces & Targets"]
        CODE["Rust / TypeScript / Python / Go Code"]
        DOCS["Markdown Docs & Vault Notes"]
        INFRA["Compose, Systemd, SOPS Envs"]
        LEDGER["Backlog Queues & Work Ledger"]
    end

    subgraph ENGINE ["🛡️ StenioSentinel Core (Rust 2024)"]
        direction TB
        PARSER["Rayon Multi-Threaded Scanner<br/>(honours .gitignore and .stignore)"]

        subgraph AUDITORS ["Parallel Audit Subsystems"]
            RUST_RULE["🦀 Rust Sovereignty & Unwraps"]
            DRY_RULE["🔄 DRY Token & AST Engines"]
            DOC_RULE["📑 Link, Backlog & Disclaimer Sentinel"]
            GOV_RULE["⚖️ Agent Laws, Gate & Language"]
            INFRA_RULE["🔒 Docker, Ports, SOPS & Topology"]
        end

        PARSER --> AUDITORS
    end

    subgraph GATE ["🚦 Quality Gate (Rule 0)"]
        DECISION{"Any Blocking Errors?"}
        AUDITORS --> DECISION
        DECISION -- "Yes" --> FAIL["❌ Task Blocked<br/>Exit 1 + Didactic Remediation"]
        DECISION -- "No" --> PASS["✅ Gate Approved<br/>Exit 0"]
    end

    LEDGER --> HUB["🧾 `stenio hub`<br/>claims · receipts · merges · grants"]
    HUB --> GATE
```

---

## 🚀 Installation & Quick Start

### Build from Source (Cargo)

Requires Rust 1.85+ (Rust 2024 edition):

```bash
git clone https://github.com/ceduardorodrig/STENIO-SENTINEL.git
cd STENIO-SENTINEL

cargo build --release --locked
cp target/release/stenio ~/.cargo/bin/
```

### Quick Run

```bash
# Audit the current directory with the configured scope
stenio

# Audit a specific tree, scope, tag or single rule
stenio --path /path/to/project
stenio --scope all --path /path/to/project
stenio --tag sec --path /path/to/project
stenio --only RUST-NO-UNWRAP --path src/

# Pre-delivery gate and Git-diff scan
stenio --gate
stenio --diff staged

# Understand a finding
stenio --explain DOC-VIBE-DISCLAIMER

# Shared ledger and operator guide
stenio hub guide
stenio hub status
```

---

## 🛠️ CLI Command Reference

```text
StenioSentinel v5.7.0 — Universal AI Governance & Static Sentinel

Usage: stenio [OPTIONS]

Options:
  -s, --scope <SCOPE>   Audit scope: all, hub, homelab, mnemocine, vault, docs, cv, fork, derived,
                        mirror, snapshot, generated, frappe, project, rust [default: configured or by path]
  -t, --tag <TAG>       Filter rules by tag (sec, arch, frontend, infra, gov, gpu, doc, db, custom)
      --path <PATH>     Root path [default: .]; prints relative paths and names the tree (`Scan target:`)
      --only <RULE_ID>  Run one rule; --list enumerates every active rule
      --diff [<REF>]    Audit Git-modified files (e.g. HEAD~1 or staged)
      --fast            Scan only Git-modified files
      --compact         One line per violation plus `stenio: PASS|FAIL ... exit=C`
      --json            One JSON document on stdout and nothing else: honoured by the scan,
                        --gate (entries equal to the text report one for one, `class` per
                        finding), --reconcile and --scope frappe; every mode that prints prose
                        refuses it with exit 2 instead of ignoring it
      --github-format   GitHub Actions annotations (text modes only)
      --strict / --advisory                ERROR always fails; --advisory reports without failing
      --gate            Pre-delivery quality gate
      --fix / --dry     Surgical repairs / duplication audit
      --learn <JSON> / --config <FILE>     Persist a rule / override steniocheck.toml
      --history         Scan `git log -p --all` for credential shapes
      --self-test       Synthetic rule integrity suite
      --health / --gaming / --mesh / --ports / --reconcile / --sources <FILE> / --tools
      --graph / --graph-orphans / --graph-dot
      --semantic <QUERY> / --top-k <N>     Offline TF-IDF search and result count [default: 5]
      --docker          Live container, failed-service and wildcard-bind audit
      --mcp / --mcp-sse / --mcp-host <HOST> [default: 127.0.0.1] / --mcp-port <PORT> [default: 9099]
      --typegen / --context / --watch
      --clean [<MODE>] / --dry-run / --deploy [<TARGET>]
      --guardian / --pre-commit <install|check>
      --backlog / --search <TERM> / --next-id <PREFIX> / --backlog-new <PREFIX> / --backlog-name <NAME>
      --explain [<RULE_ID>] / --list
  -h, --help / -V, --version
```

Subcommands: `opportunity add`, `hub`, `run`, `sentinel`, `sweep`, `compare-engines`, `backlog`, `backlog close`, `backlog close-from-pr`, `backlog ghost`, `backlog note`, `backlog repair-text`, `backlog reopen`, `backlog set-state`, `release-bump`, and `preflight`.

- `--scope` selects the rule set; `--path` fixes the tree; `--only`, `--tag`, and `--list` narrow or enumerate rules. Unknown values exit `2`.
- The nearest `steniocheck.toml` up to the repository root applies, and `--config` is honoured by every audit. A broken or missing configuration exits `2`; an unknown key is `SCAN-CONFIG-UNKNOWN-KEY` (error), an unused declared key is `SCAN-CONFIG-UNUSED-KEY` (warning). `stenio config show [--path D] [--config F]` prints every effective key, value, source, and effect.
- `.steniocheck-whitelist-registry.json` keys are exact relative paths; an empty key or non-object exits `2`, and an entry naming no file is `SCAN-EXEMPTION-STALE`.
- `--diff`, `--fast`, and `--history` exit `2` when Git fails or the tree is not a work tree. Staged content is audited from a private temporary checkout of the index when the working copy differs; `--fix` then exits `2`.

### Self-Test Scratch

`stenio --self-test` runs its fixtures in a child process whose `TMPDIR` is one directory created for that run, and the parent removes the whole tree when the child ends — including a child that panics (release builds use `panic = "abort"`), aborts or is signalled, which a destructor inside the child could not survive. Concurrent runs therefore cannot read or delete each other's files, and a `stenio-*` directory left by another agent no longer makes a clean run look dirty (GB-303). `--verbose` prints the path; `STENIO_SELF_TEST_DIR` pins it and accepts only an absent or empty directory. The proof scoped to one run:

```bash
SELF_TEST_DIR=$(mktemp -d)
STENIO_SELF_TEST_DIR="$SELF_TEST_DIR" stenio --self-test >/dev/null && ! ls -d "$SELF_TEST_DIR"
```

### Frappe Release Flow

Configured by the `[frappe]` table of the app's `steniocheck.toml` (no project name in the engine; `--config <file>` overrides).

- `stenio --scope frappe [--path <app root>]` runs every rule tagged `Frappe`.
- `stenio --scope frappe --fix` adds `search_fields` to a DocType that `FRAPPE-LINK-TITLE` flags (bumping `modified`), and appends missing msgids to the catalogue with an empty `msgstr` under `# stenio-fix: translation needed`. A second run changes nothing.
- `stenio pre-release --repo <app root> --tag vX [--prev vY] [--after-build] [--tagged]` runs the frappe, fork, and custom-rule scopes in parallel and checks `__version__`, tag usage, clean tree, `HEAD = origin/main`, FULL/TEXT-ONLY classification, translated msgids, credential shapes in the diff, Dockerfile `APP_REF`, and the built image marker.
- `stenio pre-release --repo <this repository> --tag vX [--tagged]` checks the `Cargo.toml` version and tag, then runs every `run:` step of `.github/workflows/ci.yml` locally.
- `stenio frappe-drift --repo <dir with the Dockerfile> [--runtime-frappe X] (--latest X | --latest-file F | --online)` compares the pinned `BASE_IMAGE` with the newest stable release of the same major and, optionally, with the running image.
- `stenio frappe-cabal --records <snapshot|-> [--policy <doc>] [--as-of YYYY-MM-DD] [--json]` audits every active cabal inside its mandate against the two tables of `## Cabal requirements` in the governance document (`clients/miracena/plataforma/acesso-por-funcao.md`): the minimum active members of each function it carries, and the function the document gives that cabal. The numbers are read from the document, never from the engine; the snapshot is a Cabal list with the child rows inside, the shape Frappe returns for a document. `MIRACENA-CABAL-SENSITIVE-MIN-MEMBERS` and `MIRACENA-CABAL-MISSING-FUNCTION`, exit `1` on any finding (GB-219).

### Release Verification & Operations

- `stenio verify-host --host H --config <toml> --repo-root <dir>`: `[[parity.files]]` hashes over SSH, container restart policies, engine-version parity (`stenio_container`), unit restart limits (`unit_restarts_max`), failed-unit limits (`failed_units_max`), and effective unit start/stop timeouts (`[[parity.unit_timeouts]]`, GB-315).
- `stenio verify-release --host H --tag T [--project-dir D] [--repo R] [--public-url https://…] [--repo-compose F] [--host-compose F] [--protected-record 'DocType:name:modified'] [--expect-main] [--wait-secs N]`: read-only post-deploy checks over SSH, one PASS/FAIL/WARN line each, exit `1` on any FAIL. Covers backup age (manual and scheduled), host-name parity, compose key parity, compose hash parity, and polling service convergence.
- `stenio release-engine --tag vX [--repo .] [--host H] [--container C] [--compose-dir D] [--service S] [--image-repo R] [--wait-secs N] [--build-timeout-secs N] [--install-dir D] [--rollout <file>] [--skip-ci] [--dry-run]`: tag-to-hosts release with rollback copies, image retag/pull, rollout parity across `deploy/rollout.toml` targets, rollback retention, self-test, hook fixtures, and vault/homelab scopes.
- `stenio release-engine --auto [--tag vX] [--branch main] [--remote origin] [--yes] [--dry-run]`: the same sequence, with the tag created and pushed for you. It derives the tag from `Cargo.toml` when `--tag` is omitted, proves every precondition from the repository state (clean tree, `HEAD` on `--branch`, `HEAD` = `<remote>/<branch>`, `[package] version` already bumped by `release-bump`, the tag absent here and on the remote, at least one commit since the last `v*` tag, every run of the commit green), prints the whole plan first, and only with `--yes` creates an annotated tag and pushes that one ref (`--tags` and `-f` are never used). Any failed precondition is one `REFUSE <name> <why>` line and exit 1 with nothing touched; without `--yes` it prints the plan and exits 2. It keeps the `release:<name>` claim and refuses `--skip-ci`.
- `stenio release-bump --to <X.Y.Z> [--path .] [--dry-run] [--no-pr]`: the version bump as one command. It writes the three files a release must agree on — `Cargo.toml` (`[package] version`), the `stenio-sentinel` entry of `Cargo.lock`, and the `stenio-check` action default (`VERSION="${INPUT_VERSION:-vX.Y.Z}"`) — as one `chore(release): X.Y.Z` commit, and opens the pull request. Before writing it refuses when another tracked file still names the old version (`target/`, `.git/` and `CHANGELOG*` are not read) and when `--to` does not move forward; the same version on all three is a no-op that exits 0; `--dry-run` prints the three diffs; `--no-pr` stops after the commit.
- `stenio binary-parity --installed <bin> [--built <bin>]`: same bytes and every subcommand answers. `stenio drift --repo <scripts dir> --deployed <dir>`: behaviour differences between versioned and deployed scripts, comments ignored.
- `stenio sweep [--days 7] [--owner <login>]...`: GitHub network sweep through `gh api` for red runs, failing PR checks, Dependabot alerts without a PR, and conflicting lockfile PRs. A failed `gh` call is `unverified` and fails the sweep.
- `stenio compare-engines --old <bin> --new <bin> [--owner <login>]... [--repo <owner/name>]... [--tree PATH[=scope,...]]... [--trees <list>]... [--clone-timeout N] [--allow-skip owner/name]`: shallow-clones each repository, reads its CI scope, runs both engines, and fails when the new engine adds an `ERROR`, a passing run starts failing, an exit code is outside `0|1`, or a declared tree is missing. Branches the workflows trigger on are compared too.
- MCP tools mirror the release path: `stenio_pre_release`, `stenio_verify_release`, and `stenio_verify_host` run the same argv-validated checks and return the exit code plus PASS/FAIL lines.

### Secrets & Environment Guards

- `stenio secrets-drift --store S [--master M] [--mirror HOST=F] [--consumer L=F] [--require KEY] [--decrypt]`: key and value drift across the master env, encrypted store, host mirrors, and consumers. Reports keys and hosts only.
- `stenio secret-dumps --root DIR [--allow PREFIX]`: scans scratch space for files named after a secret key or carrying a credential (`SEC-SECRET-WRITTEN-TO-DISK`). Without `--root` it scans the harness scratch roots.
- `stenio secret-identities [--env L=F] [--auth-json F] [--store F] [--decrypt] [--same A=B]`: one credential value under two names, or a provider not provisioned in the store (`SEC-ONE-VALUE-MANY-NAMES`).
- `stenio redact --store F [--decrypt] [--tool N]` filters stdin to `[REDACTED:NAME]` (exit `3` on replacement, `2` drops output); `stenio redact --store F --scan PATH` finds stored values in transcripts and state databases, names only.
- `stenio secrets-helper-check [--min N] [--state F] [--copy P --vault D] -- <helper>` counts what a helper yields without printing it (`SECRETS-HELPER-HAS-NO-FALLBACK`).
- `stenio secrets-guard --repo <path> [--baseline <file>] [--scope mirror] [--history] [--history-baseline <file>] [--require-counts]`: gate for mirrored configuration repositories. It fails on tracked plaintext secrets outside the baseline, credential-shaped ignored paths (`git ls-files -ci --exclude-standard`), credential-shaped tracked paths, and (with `--history`) committed secret lines. The baseline never excuses credential-shaped paths, and the output is paths, lines, and rule ids only. A test file that must carry a fake credential declares it with a header comment `# stenio:synthetic-fixture reason="..."` (first 10 lines); the declaration is honoured only when a path segment is `tests/`, `fixtures/` or `examples/`, is refused as `FAIL (e)` anywhere else or without a `reason=`, and never excuses the credential-shaped path rule (GB-313).

### Backlog Queues & Opportunities

- `stenio --backlog --next-id <HB|SB|MB|GB>` prints the next free id across the queue and its archive. `stenio backlog --fix` adds missing ids to `pending:` frontmatter without touching other keys.
- `stenio backlog close <ID>... --note "..." [--state resolved|discarded] [--file batch.tsv] [--date YYYY-MM-DD] [--path <vault>] [--dry-run]` moves rows from `backlog.md` to `backlog-archive.md`, removes the ids from every `pending:` list in the same operation, and refuses the whole batch on any unknown, duplicated, or already archived id. `--state` accepts only `resolved` or `discarded`: any other value is a usage error before a row is touched, because an active state belongs to `set-state`. With `--state discarded` it also resolves the mother the note names (the first `row:<ID>`, else the first id of a declared queue) against the active queue **and** the archive, and writes nothing when that row is absent (`mother_missing`), discarded (`mother_discarded`), archived as resolved (`mother_closed`), or declares a class outside `D`/`R`/`J` (`mother_class`); the dry run prints the check, and whether the mother really covers the row stays a human judgement (GB-673).
- `stenio backlog reopen <ID>... --why "<evidence>" [--file batch.tsv] [--date YYYY-MM-DD] [--path <vault>] [--worker <id>] [--dry-run]` is the inverse of `close`: it moves the row from `backlog-archive.md` back to `backlog.md` with its text intact (the closing sentence is undone, `Status: closed.` returns to `Status: open.`, and a `Recurrence` the close folded into the text comes back as a column), restores `State: open`, and returns the id to the `pending:` list of the document its `Ref` names. The archived row stays as the history: it keeps its `Closed` date and gains `Reopened <date>: <why>`, and its id cell becomes a `**GB-184** (reopened)` tombstone that no longer *claims* the id, so `DOC-BACKLOG-DRIFT` stays silent and the row can be closed again. `--why` is mandatory (an empty one is refused); a close whose proof still holds is refused naming the passing command — the receipt's command is re-run on the current tree, and an exit 0 (with a `pass` verdict when the receipt has a stage) means the close stands, which is the counter-rule of `backlog-method.md` §10. The write is one merged operation under the queue lock (active file first, archive second, so an interruption leaves drift and never a lost row), it records one `backlog_write` (so `backlog verify` answers `same`) and one `backlog_reopen` event with the worker, the date, the disproving command, its exit and the tail of its output (GB-769).
- `stenio backlog set-state <ID> --state open|in-progress|blocked --note "<why>" [--path <vault>] [--dry-run]` rewrites **only** the State cell of one open row, keeps the row in `backlog.md`, and records one `backlog_write` event (the queue file's hash keeps `DOC-BACKLOG-OUTSIDE-ENGINE` silent). `--note` is mandatory; `in-progress` is written as the table's `in progress`. A closed state is refused — use `backlog close`.
- `stenio backlog ghost [--queue GB] [--json] [--only-obsolete] [--close-obsolete] [--duplicates] [--dry-run] [--today YYYY-MM-DD] [--facts <file>] [--engine <dir>] [--path <vault>]` audits **existence** for every open row: a rule id against the compiled catalogue and the engine source, a subcommand against the source literal, a path against the queue directory and the vault, ``service: `name` `` against `docker ps -a` and `systemctl list-units`, ``host: `name` `` against the topology document. It prints `id | object | exists? | class | age | verdict | proof` and a `close_command` per row; only `obsolete` (class `X`) and `obsolete-unclassed` (no class, the `QUEUE-TRIAGE-SLA` of GB-662) can be closed, and only after 7 days with a proved-absent object. The footer always counts the whole open queue and states the printed subset as `N of M open row(s) shown`, so `--only-obsolete` on a quiet week reads `0 of 40 open row(s) shown`, never `0 open row(s)` (GB-695). It proposes: `--close-obsolete` runs `backlog close --state discarded` per row, which still checks receipts, the ledger and the queue lock. `--duplicates` is a different question and a pure text pass over the queue: it lists the pairs of open rows that cite the same artefact — a `file:line`, a function, a file or module, a subcommand — whatever their titles say, prints one `overlap artefact="..." rows="A,B"` line per pair for the interference panorama, names the artefacts too broad to pair (cited by more than three open rows), and exits `2` when a pair exists, `0` when none.
- `stenio backlog drift [--queue <P>] [--json] [--path <vault>]` compares the **rows** with the ledger, which `backlog verify` (a file hash) cannot. Per queue: `done_not_closed` (the last event is a hand-back, or the `release` it appends, and the id is still open), `closed_no_event` (the id is in the archive with no `backlog_write` naming it, above the newest id the ledger recorded writing or already known to it — the wave that wrote rows it could not record), `claimed_abandoned` (a claim whose lease expired with no hand-back and no release) and `orphan_events` (events for ids in neither file). Exit `0` every count is zero, `1` any is not, `2` usage, `3` the ledger could not be read — and then it prints no report and never the word `clean`. Read-only: it writes no queue file and does not sweep the expired claim it reports. `backlog verify` adds one line pointing here when a count is not zero, so the two verbs cannot disagree in silence. The archive is judged from the newest id the ledger recorded writing, so an archive that predates the record is not reported wholesale.
- `stenio backlog note <ID> --note "<text>" [--date YYYY-MM-DD] [--path <vault>] [--dry-run]` appends the text to the notes cell of one open row **byte for byte**: a `|` is stored as `\|` (the one escape a Markdown cell needs, rendered back as a pipe) and a note that already opens with its own `YYYY-MM-DD: ` keeps that date instead of receiving a second one, so a proof command such as `rg -c "a|b" f || true` is replayable from the row (GB-691). `--repair-dates [--dry-run]` removes one duplicated date prefix from each row the earlier verb damaged — only that 12-byte prefix, every other byte untouched, a duplicate inside a quotation left as evidence — through the same guarded write path, so `backlog verify` answers `same`.
- `stenio backlog adopt --why "<who changed it and why>" [--path <root>] [--queue <P>] [--force <ID>,...]` accepts a queue file written outside the engine and records the acceptance in the ledger as one `backlog_adopt` event: the file, the hash the ledger had, the hash on disk, the row ids the edit added and removed, the worker, the working directory and the reason (`--why` is required, and an empty one is refused). It needs no terminal. One guard stays: a row the ledger knows and no file of the queue presents any more is refused unless `--force` names every such row, because an acceptance that silently drops rows is worse than the refusal it replaces. With no change to accept (`not watched`), the verb only starts watching the queue, asks for no reason and claims no row.
- `stenio backlog verify [--json] [--path <root>] [--queue <P>]` compares every queue file with the hash the engine last recorded and, with `--json`, lists the `adopt` events with the per-file row diff (`added`, `removed`, `dropped`, `forced`) and whether each acceptance landed. It also counts the row-level disagreements of `stenio backlog drift` and names them — one line in the text report, a `drift` key in `--json` — so a file that answers `same` cannot stay silent about rows the ledger disagrees with.
- `stenio backlog repair-text <ID> --queue <GB|HB|MB|SB> --text "<English text>" [--by <who>] [--date YYYY-MM-DD] [--path <vault>] [--dry-run]` rewrites **only** the Item cell of one row — in `backlog.md`, or in `backlog-archive.md` when the row is already archived — and appends one dated note naming who translated it. ID, Ref, Sev, State, Origin and Recurrence/Closed stay byte-identical and the row keeps its place, so a row written in Portuguese is repaired instead of discarded. It records one `backlog_write` event (both queue files keep `DOC-BACKLOG-OUTSIDE-ENGINE` silent) and runs under the same lock as every writer (`backlog:<prefix>:write`, `--worker`). `--dry-run` prints the cell before and after and writes nothing.
- `stenio opportunity add --title '<RULE-ID>' --evidence ... --desired ... --acceptance ... [--origin 'agent, harness'] [--priority 🟠] [--ref <doc>] [--duplicate-of <id>] [--queue <P>] [--json] [--path <vault>] [--dry-run]` allocates the next `GB-` id, refuses an open or semantically duplicate title (unless `--duplicate-of`), inserts the formatted row after the last `GB` row, and adds the id to the referenced document's `pending:` list.
- `stenio --scope homelab` audits the linked homelab queue with the same lifecycle model; `backlog-queues.toml` declares every queue, prefix, and network profile.

### Shared Work Ledger (`stenio hub`)

The ledger is a local SQLite file written only by the engine (`$STENIO_HUB_DB`, else `$XDG_STATE_HOME/stenio/hub.db`; refused on network filesystems and synchronised folders). Exit codes: `0` done, `1` refused, `2` usage, `3` ledger unavailable or `UNKNOWN`.

- An audit answers three ways, never two: `PASS N items`, `FAIL N items`, or `UNKNOWN (nothing to verify)` with exit `3`. `hub audit` and `hub metrics` open the ledger read-only (`PRAGMA query_only`) and never create it: a path with no ledger is exit `3` naming the file that was not made. `hub status` prints `counted_from`, the table totals behind its counts, so a count of zero never reads as proof.
- `stenio hub <command> [--json]`: `join`, `run start|show|close`, `claim`, `beat` (`--from-hook`), `release`, `status`, `event`, `handback`, `ask`/`answer`/`questions`, `backlog`, `quota refresh|put|show`, `audit`, `export`, `guide`. A claim without a row joins a run only by `--run`; `export --run` includes the joins and refusals of its members.
- Claims are all-or-nothing with one fence per call, leases, and takeover. A row left to expire or handed back `failed` three times is refused until the owner runs `reset-attempts`. `backlog close` and `opportunity add` lock queue directories and refuse while another worker holds `backlog:<prefix>:write`. A `merge:<owner/name>#<n>` claim protects one pull request: two pull requests of the same repository may be merged at the same time, and a repository-wide `repo:<owner/name>` claim is only for a tag cut, a release, a deploy or a force-push. `hub status` labels every claim as `pull_request` or `repository`. A claim protects a unit that conflicts, not a repository.
- `stenio hub receipt --row R --tree DIR -- CMD` records commit, tree fingerprint, exit, and output hash; `--stage S --verdict V` records a review stage; `--spec` pins the spec. `stenio hub closable` and `backlog close` refuse a stale, failed, or tree-changing receipt.
- `stenio hub spec draft|approve|status`: a row carrying `requires_spec` (optionally `=<path>`) is spec-gated; claim refuses until the current spec SHA-256 is approved, and editing the spec invalidates the approval.
- `stenio hub memory add|list|expire|index|check` keeps decisions, owner instructions, and lessons in `<vault>/governance/memory/` (override: `$STENIO_MEMORY_DIR` or `~/.config/stenio/memory.toml`). Secret shapes, hidden characters, and non-English text are refused.
- `stenio hub route --size s|m|l --risk low|medium|high [--harness <name>]` recommends the cheapest adequate harness and model from `src/hub/routing.toml`; it is advisory only.
- `stenio hub merge --repo <owner/name> --pr <n>` merges only a verified green head and records the decision (`stenio hub merges`). It requires the live `merge:<owner/name>#<n>` claim of that pull request; the repository-wide `repo:<owner/name>` claim is for a tag cut, a release, a deploy or a force-push, and excludes every merge claim of that repository until it is released. A publishing merge also needs `release:<name>` or `deploy:<name>`. `--require-review` or `[merge] require_diff_review = true` demands a blind diff-review receipt; `--request-grant` asks the owner for the exact `stenio hub grant request --act merge.approve --pr <owner/name>#<n>@<head>` grant when a protected change is refused.
- Integration (prepared, pending the owner): the change to `stenio hub merge` that asks for the `merge:` claim instead of the repository-wide one is `patches/merge-claim-per-pull-request.patch`, **not applied**, because `src/hub/merge.rs` is a `GATE-TRUST` anchor that no agent write or grant may touch. The patch applies cleanly (`git apply --check`); until the owner applies it, the claim layer is per-pull-request and `hub merge` still requires `repo:<owner/name>`.
- `stenio digest [--since 24h] [--lang en|pt-BR] [--send] [--test]`: what was done and by whom, merges, blocks, incidents, and what needs the owner. `--send` publishes to the ntfy topic of `~/.config/stenio/digest.toml` (examples and units in `deploy/digest/`).
- `stenio dispatch status|once|stop|resume`: headless sessions for ready rows. Disabled until `~/.config/stenio/dispatch.toml` says `enabled = true`; every session runs through `stenio run`, needs measured quota room, a fleet slot, no stop file, and a caller outside any harness session. `resume` is owner-only at a terminal (`deploy/dispatch/`).
- Limits: one ledger per server or host and one Unix user, so edits are detected, not prevented. Unknown quota is never `0%`.

### Gate for Unattended Agents (`stenio gate`)

`stenio gate hook|check|report|override|policy` is the command gate for agents that run with automatic approval.

- `hook` is a harness hook for shell commands and file tools (Claude Code, Hermes, OpenCode: exit `2` and the reason on stderr; Antigravity: `{"decision":"deny"}`, otherwise `ask`, never `allow`).
- `check --command <text>|--script <file>|--write <file>|--read <file>` judges without running or recording. `report --since 24h` summarises the hash-chained audit and exits `1` on a broken chain, a folder with no record, or a lost end anchor.
- `override --rule <ID> --for 1h --reason <why> [--match <text>]` is owner-only: it needs a terminal, refuses inside an agent session, expires within 24 hours, and is logged. `--match` is compared with the denied command alone.
- `policy` prints the rule list. The gate denies only what is declared in `src/gate/policy.toml`: `GATE-DESTROY`, `GATE-STORAGE`, `GATE-BACKUP`, `GATE-HISTORY`, `GATE-SECRET`, `GATE-POWER`, `GATE-DB`, `GATE-PUBLISH`, `GATE-TEARDOWN`, `GATE-LOAD`, `GATE-SELF`, `GATE-TRUST`, `GATE-MERGE`, `GATE-QUEUE`, `GATE-EXCLUDED`, and `GATE-UNREAD`. Everything else proceeds.
- `GATE-PUBLISH` accepts a caller holding a live `release:<name>` or `deploy:<name>` claim that names the target. `GATE-SELF` covers the guard, harness hook and permission files, owner-only commands, and Stenio configuration/state files; since the 2026-11-29 decision the four operational settings files (`hub-remote.toml`, `memory.toml`, `dispatch.toml`, `digest.toml`) may be edited and recorded, while their removal and every other configuration file stay denied. A match-pinned grant (GB-524) may lift a configuration or hook edit. `GATE-TRUST` (the signer file, engine binary, and gate/grant sources) is lifted by no grant.
- `$XDG_CONFIG_HOME/stenio/gate.toml` may add `protected_trees`, `protected_roots`, `guard_files`, `secret_files`, `small_hosts`, and set `audit_dir`; it cannot remove an entry. A broken file keeps its usable entries, is reported on every judged call, makes `gate check` exit `1`, and until fixed denies recursive deletes outside scratch areas as `GATE-UNREAD`.
- Every judged command and edit is appended to a hash-chained JSON line file per host and day (`$STENIO_GATE_AUDIT_DIR`, `audit_dir`, else `$XDG_STATE_HOME/stenio/gate/audit`) with secrets redacted by pattern. Every gate entry names the harness.
- **Remote anchor.** When a ledger server is declared (`~/.config/stenio/hub-remote.toml`, or `$STENIO_HUB_URL` with `$STENIO_HUB_TOKEN_FILE`), every gate entry is also sent, as it is written, to `POST /v1/op` as an event of its own type (`gate_audit`). The local write happens first; the send never changes the decision, and a send that fails is never dropped: it appends a `forward_failed` entry carrying the reason. Each forwarded record carries the hash of the entry forwarded before it, so the server holds a chain the local side cannot rewrite without the server noticing. The hash of an entry is computed over its content with the keys in sorted order, so anyone holding the line — months later, on another machine — recomputes the same hash from the line alone. `STENIO_GATE_FORWARD=0` turns the send off.
- `stenio gate-audit [--since 24h] [--remote] [--verify-chain] [--compare] [--forward]` — the same command as `stenio gate audit` once the owner lands `patches/gate-audit-remote-anchor.patch`. `--remote` reads the server's stream; `--verify-chain` checks it end to end (every ledger record follows the hash of the one before, every forwarded record follows the hash of the forwarded one before, and each stored entry still hashes to the hash it names); `--compare` lists the local entries the server does not hold, the entries the server holds that no local line carries, and the local lines whose content no longer hashes to the hash they claim; `--forward` sends what the server lacks, which is how the entries written while forwarding was off are anchored.
- What that buys, exactly: with forwarding on and the remote chain intact, a local audit entry that disappears or changes is detectable. That is the condition that would let the owner relax `GATE-TRUST` later — it is not a relaxation by itself, and it proves nothing about a gate call that never happened, so the limits below still hold.
- **Limits:** it reads text, it is not a sandbox. It does not see a deletion or command computed by an interpreter or built at run time, a script written and run by the same command, a script named through an unknown variable, a download piped into a shell, a non-shell script, aliases, shell functions, `base64 | sh`, git aliases, `docker run`, `docker inspect`, a program that prints or deletes by itself, MCP or browser tools, sub-processes of an allowed program, a harness that does not call the hook or ignores its answer, or a hook that crashes or times out. A process of the same Unix user can edit the grants and the audit file; the chain and anchor show edits and cuts, they do not prevent them and cannot show a record removed together with its anchor.

### Configuration, Fail-Closed Behaviour & One Pipeline

- The command-line scan, `--gate`, `--pre-commit check`, and the MCP tools `stenio_scan`, `stenio_diff`, and `stenio_gate` run the same audits.
- `#[cfg(test)]` covers only its item; a file a rule should read and cannot is `SCAN-FILE-UNREADABLE`; `--fix` counts only what reached disk (`SCAN-FIX-NOT-WRITTEN`, exit `1`); `--pre-commit check` exits `1` on an error.
- A full scan, `--gate`, and `stenio_scan` read every dot file and dot folder Git does not ignore, and every tracked one, for the `SEC-SECRET*` rules regardless of extension, plus the `SEC-PLAINTEXT-SECRET` key-name heuristic for dotenv files. No value is printed.
- Since 5.0.0, a run with at least one `ERROR` exits `1` in every scope, with `--only`, `--path`, and every output mode, without `--strict`. `--advisory` is report-only; warnings alone exit `0`.
- A closed output pipe ends a command quietly (status `141`). A full scan that selects no file exits `2`.
- `INFRA-TOPOLOGY-COMPLIANCE` reads a `[topology]` table and flags a `DEPLOY_TARGET`, `DEPLOY_HOST`, or `DEPLOY_NODES` assignment naming an undeclared host; without the table it judges nothing.

---

## 🧪 Isolated Runs for Unattended Agents (`stenio run`)

A text gate judges commands it can read. `stenio run` limits what a process can do at all, with
[bubblewrap](https://github.com/containers/bubblewrap) and no privilege:

```bash
stenio run probe                      # harmless attempts on this host; every one must fail
stenio run probe --check              # the same attempts' command lines, parsed without a sandbox (CI)
stenio run --harness opencode --repo ./project --row GB-1 -- opencode run --auto "<task>"
stenio run publish --branch agent/<name> --title "<title>"   # typed inside the sandbox
```

- `stenio run probe --check` is the runner-compatible form: it parses every attempt's command line
  with the same parser `stenio run` uses, so a probe that could not start (for example the
  `--net infrastructure` regression of GB-515) fails without bubblewrap, pasta or nftables. The
  `cargo test` step of CI runs it; the full probe remains the proof on a capable host.

- The sandbox sees `/usr`, a few files of `/etc`, an empty home directory and one task clone.
  No sudo, no service manager, no container socket, no secret store, backup tree or harness file.
- `--ro` and `--rw` add paths; dangerous ones are refused, secrets inside them are masked, and each
  writable path is copied first (undo). The source checkout is never written: delete the clone.
- Network: by default (`--net public`) the public internet in a network namespace of its own
  ([pasta](https://passt.top/passt/about/) and an nftables filter, no privilege): localhost
  services, private and carrier-grade ranges (LAN, tailnet), link-local and metadata addresses and
  the networks the host is attached to are refused, and no port is forwarded. `--net proxy` keeps
  a run to the model API of the harness through the supervisor's CONNECT proxy (`--allow-host`);
  `--net none` or `--net host` (unrestricted).
- Internal model endpoints: only those the owner declares in `~/.config/stenio/run.toml`
  (`local_endpoints = ["127.0.0.1:8080"]`).
- Network profile of the queue: a row of the homelab queue (`HB-`) is infrastructure work, but the
  profile is granted only to a run that joins the ledger and holds a live claim on a row that
  exists and is open in the queue. `--no-ledger`, a missing row and a row that is already closed or
  archived are refused before anything starts. The run may then reach the endpoints the owner
  declares as `[[internal_endpoint]]` (`host` — an address, `port`, and `read_only`, true unless
  the owner writes `read_only = false`). A read-only endpoint is offered on the sandbox's own
  loopback on the same port and accepts plain HTTP `GET`, `HEAD` and `OPTIONS` only — every other
  request is refused and recorded in the run audit; a writable one needs `read_only = false`, and
  an address outside the host loopback also needs `--net public`. A read-only declaration on a
  public address is refused: the sandbox would reach it directly, in front of the relay. A row of
  any other queue, and a run with no row, keeps the `code` profile: the public internet and nothing
  internal. A run of one profile may not claim a row of another queue (the supervisor re-checks
  every claim), so the reach cannot be carried into unrelated work. Nothing else internal is
  reachable in either profile, and with no declaration the two are identical.
- Speed: dependency caches (cargo, npm, pnpm, yarn, uv, pip, Go) persist in
  `~/.cache/stenio-run-cache`, shared by sandboxed runs and never the host's (`--no-cache`).
  Toolchains of `~/.rustup` and `~/.cargo/bin` are visible; writes to them are discarded.
- Harness setup: the owner may declare permission settings for sandboxed runs in
  `~/.config/stenio/run/<harness>.json` (`hermes.yaml`), mounted read-only. Antigravity keeps its
  login and sessions in a private persistent directory (first login: `--stdin`). Several runs may
  go at once: the first one gets that directory; each further one gets a home of its own with a
  copy of the login and of the installation identity, and none of the sessions. If it refreshed the
  login, the new one is copied back when it ends (unless the stored one changed meanwhile), and its
  home is removed, so its conversations are not kept. Every harness is told to read
  `stenio hub guide`. With `--with-credential`, variables the owner names in `run.toml`
  (`[credential_env.hermes]`, `file` and `names`) are handed over in the process environment; no
  environment value is ever written on a command line. Hermes refreshes `~/.hermes/auth.json` at
  start-up, so its sandbox gets a writable copy of that file under the run state; the host
  `~/.hermes` is never mounted writable.
- Receipts (`stenio hub receipt` inside) run the command in a second sandbox with the same limits.
  Ctrl+C or a stop of the supervisor checkpoints and releases every claim of the run.
  `stenio dispatch`, `digest` and `gate report` are refused inside: they read the host.
- The ledger, `stenio hub merge` and publication (branch `agent/...`, no CI changes) run in the
  supervisor, which keeps every credential. Release, deploy and queue claims are refused.
- Audit: `~/.local/state/stenio/runs/<id>/audit.jsonl`, outside the sandbox.

Limits: it is only as strong as the kernel and the arguments; `--with-credential` lets the agent
read that credential; the public internet can receive everything the run can read, and a public
run records no per-connection audit; a service of the host published on a public address stays
reachable; caches are shared between sandboxed runs, so one run can poison what a later one
builds; never run `git` or build tools in a task
directory on the host (its hooks and configuration are the agent's). A read-only declared endpoint
is read-only by its HTTP method: a service that changes state on a `GET` is still changed, the flag
speaks for the request and not for the service, and a read-only endpoint that speaks TLS cannot be
inspected (declare it writable, or leave it out). A read-only endpoint declared on a public address
is refused rather than promised, because the sandbox reaches that address directly; declare it
writable if that is intended. The infrastructure profile is fixed for the life of a run: the
supervisor refuses a claim of a row of another queue, and a run that releases the row keeps its
network until it ends. No CPU, memory or disk quota.
Linux only; Ubuntu 24.04 needs an AppArmor profile that lets `bwrap` create user namespaces.

## 🛰️ Sentinel Discovery (`stenio sentinel`)

Discover, compare with intent, report coverage. Exit 0 clean, 1 findings, 3 incomplete (the blind list names every object that was not observed; findings take precedence). Unknown, stale or unreachable is never reported as healthy.

- `stenio sentinel collect [--registry F] [--root DIR] [--state-dir DIR]`: this host writes its own snapshot (`<host>.json`, mode 0600, in `$STENIO_SENTINEL_DIR`, else `$XDG_STATE_HOME/stenio/sentinel`). Sources are local and read-only, each bounded by `--timeout-ms`: `tailscale status --json`, `docker ps` (named fields only), `systemctl list-units --failed` and `list-timers`, success receipts (`*-last-ok`, names and times), `df`, `/proc/meminfo`, `ss`, and `.git/config` and `HEAD` below the declared roots. No connection to another host is opened; a host whose snapshot is not in the directory is blind.
- `stenio sentinel check`: coverage of every host of the listing, the snapshots and the registry; `LOC-DUPLICATE-CHECKOUT` and `LOC-NO-REMOTE`.
- `stenio sentinel literals [--path DIR] [--against REV] [--write-baseline]`: `ARCH-NO-HARDCODED-TOPOLOGY`. Host names (from the listing, snapshots and registry), tailnet addresses and `/mnt`, `/home`, `/srv` paths are counted per file against `.stenio-topology-baseline.json`, which holds counts only and may only shrink (`ARCH-TOPOLOGY-BASELINE-GREW`). A tree that holds the baseline is also judged on every ordinary scan. In CI pass `--against origin/<base>` and a registry or host listing; without host names the rule is `ARCH-TOPOLOGY-UNJUDGED` and the command exits 3.
- `stenio sentinel facts <question>` and the MCP tools `stenio_hosts`, `stenio_services`, `stenio_units`, `stenio_health`, `stenio_backups`, `stenio_ports`, `stenio_versions`, `stenio_map`, `stenio_where`, `stenio_drift`: answered from the snapshots. The tools run no command and write nothing. Secret shapes and credential names are replaced by `[withheld]` when a snapshot is written and again when it is read; environments, command lines, labels (except the compose project) and logs are never collected. Over HTTP the tools answer only on a server bound to loopback or requiring `STENIO_MCP_TOKEN`; the transport rules are unchanged.

The registry (`governance/locations.toml` at or above the working or served directory, `$STENIO_LOCATIONS`, or `~/.config/stenio/locations.toml`) holds every private fact; the engine holds none:

An answer is `OK` only when everything expected was observed and judged: a container without a passing health check, a receipt without a declared age limit and a disk or memory figure without `max_used_percent` keep it `INCOMPLETE`.

```toml
max_age_minutes = 30
max_used_percent = 90
receipt_dirs = ["<dir>"]
[[receipt]]
name = "nightly-backup"
max_age_hours = 26
[[host]]
name = "node-b"
offline_ok = "powered on demand"   # waived until the date, listed, never counted as observed
until = "2027-01-31"
[roots."node-a"]
repos = ["<dir>"]
workdirs = ["<dir>/work"]
[[duplicate_ok]]
remote = "forge.example/owner/repo"
reason = "deployment source"
```

## 🔐 Signed Owner Grants (`stenio hub grant`)

Off until the owner enrolls a signer in a root-owned `owner-signers.toml`; then an agent can ask for
one owner act (quota override, answer or dismissal, attempt reset, gate override or session, release
without claim, merge approval or unverified close, dispatcher resume) and the owner
signs the exact bytes with an SSH key or a passkey. A grant has a scope, expires, is used once and is
verified again by `hub audit`. With `enforce = true` a terminal or the owner client role no longer
suffices. The gate installs approved `gate.override`/`gate.session` grants from the ledger before it
refuses, and `GET /approve` on the approval page lists every waiting request with its one-click
passkey link; notices may use HTTPS, loopback, or plain HTTP on the tailnet (`100.64.0.0/10`,
`*.ts.net`). A match-pinned grant can lift `GATE-SELF` for configuration and hook edits; the signer
file, the engine binary and the gate/grant engine sources stay `GATE-TRUST`, which no grant lifts.
It does not stop whoever can become root on the verifying host. Steps: `stenio hub grant guide`
(source `src/hub/owner-grants.md`).

## 🔍 Built-in Rule Catalog & Scopes

| Rule ID | Category | Severity | Description |
|---|:---:|:---:|---|
| `RUST-NO-UNWRAP` | Rust | **ERROR** | Strictly forbids `.unwrap()` and `.expect()` in production code. |
| `ARCH-NO-PYTHON` | Arch | **ERROR** | Enforces 100% native Rust backend sovereignty (ADR-036). A recognised Frappe app (`hooks.py` + a DocType) is exempt as expected Python; a `.py` outside the app package still fails (GB-181). |
| `ARCH-DRY-DUPLICATION` | Code | **ERROR/WARN** | Two-layer detection with adaptive severity: substantial logic duplication → ERROR; low-density or short structural matches → WARN. Two branches that extract the same helper still owe one owner at rebase time: keep the helper already on `main` and delete the twin (recipe in `governance/stenio-troubleshooting.md` §6.2). |
| `DOC-VIBE-DISCLAIMER` | Docs | **ERROR** | Enforces the standardized human-AI governance disclaimer across all repositories. |
| `DOC-BACKLOG-DRIFT` | Docs | **ERROR/WARN** | Backlog traceability: the active queue (`mnemocine/backlog.md`) and each document's `pending:` frontmatter must agree bidirectionally. Adaptive severity — a drift on a 🔴 item blocks; any other drift warns. |
| `DOC-BACKLOG-QUEUE-PARITY` | Docs | **ERROR** | The `## 2. Queues` table of `governance/backlog-method.md` and the embedded registry (`backlog-queues.toml`) must agree queue by queue: same queues, same prefixes, the label must be the registry `name` and `Location` must resolve to its `dir`. Silent when the document or the table is absent (hub/product repos). Born from GB-066, where the table said "SUMÆNIMÁ Hub" while the TOML said `hub`. |
| `BACKLOG-TABLE-INTEGRITY` | Backlog | **ERROR** | A blank or non-row line must not interrupt a queue table, and every id row has exactly as many cells as the header (Error in backlog.md, Warning in backlog-archive.md). Runs on every queue and on `--path <queue>.md`. |
| `DOC-BACKLOG-FOREIGN-ROW` | Backlog | **WARN** | Every row of a queue file carries the prefix of that queue. |
| `BACKLOG-ID-CONTIGUOUS` | Backlog | **ERROR** | No id may jump more than 50 above its predecessor (across the queue and its archive). `--next-id` reads id cells only and ignores such outliers. |
| `BACKLOG-DUPLICATE-DEFECT` | Backlog | **ERROR** | Two open rows must not describe one defect: an identical `Stenio:` slug or a declared duplicate is an Error; a slug that extends another, or a shared file:line in the evidence, is a Warning unless one row records `Related: <id>`. |
| `BACKLOG-DEDUP-FOLD-LOSSLESS` | Backlog | **ERROR** | A row archived as `duplicate of <id>` must not carry a commit sha, rc= value, file:line or count that the open surviving row lacks. |
| `BACKLOG-CROSS-REF` | Backlog | **WARN** | An item citing an id of another queue must find it in that queue or its archive. Inert when that queue is not under the audited path; at most one finding per cited id per queue. |
| `I18N-PO-INCOMPLETE` | i18n | **ERROR** | Gettext catalogues (`locale/*.po`) must be complete: no empty or fuzzy `msgstr` (plural forms included), every static string passed to `_()`, `__()`, `_lt()` or `{% trans %}` in the sources next to the catalogue must be a `msgid` (with its `msgctxt`), and `{0}`, `%s`, `%(name)s` placeholders must match. Tests and vendored code are skipped. No suppression directive exists for it. |
| `FRAPPE-DOCTYPE-CONTROLLER` | Frappe | **ERROR** | Scope `frappe`: every DocType folder with a `.json` has `<name>.py` defining a class and an `__init__.py` (the rc68 migrate break). |
| `FRAPPE-LINK-TITLE` | Frappe | **ERROR** | A Link field whose target DocType in the app has neither `title_field` + `show_title_field_in_link` nor `search_fields`. Core targets are allowlisted. |
| `FRAPPE-PATCH-REGISTERED` | Frappe | **ERROR** | Every `patches/*.py` is in `patches.txt` and every `patches.txt` line resolves to a module. |
| `FRAPPE-HOOK-TARGETS` | Frappe | **ERROR** | Every dotted app path in `hooks.py` resolves to an existing module and function (static lookup). |
| `FRAPPE-TEST-REGISTERED` | Frappe | **ERROR** (the `*_pure.py` finding is **WARN** while rolled out) | Every `tests/*.py` with `run()` is in the test-list section named by `[frappe] test_list_file` / `test_list_anchor`; every `tests/*_pure.py` is run by the release battery (`names`/`cmds`, same discovery as FRAPPE-TEST-PARITY) or declared `site-only` / `skipped` in that section (GB-150, absorbing GB-139 and GB-220). A `test_list_file` outside the repository that does not exist (the owner's vault on a CI runner) skips visibly with one **WARN** `SKIPPED` instead of an ERROR; a missing in-repo list stays an ERROR (GB-280). |
| `FRAPPE-TEST-PARITY` | Frappe | **ERROR** | The pure-test set the `test_list` section declares (`without a site`) and the modules the release battery runs (`names`/`cmds` of `[frappe] battery_file`, else `scripts/release-checks.sh` or the one above the app) must be one set, compared in both directions; unequal arrays, a mislabelled slot and a slot without its file also fail. One side missing → inert WARN that says why. The sibling-repository search resolves the root to its real path, so `--repo .` and `--repo /abs/path` give the same verdict (GB-230). |
| `FRAPPE-SIDEBAR-COVERAGE` | Frappe | **ERROR** | Every non-child DocType is in the sidebar JSON or in the allowlist file (with a reason); every sidebar label has a msgid. |
| `FRAPPE-ROLE-DEFINED` | Frappe | **ERROR** | Every role named in DocType permissions exists in a Role fixture, a patch, or the core list. |
| `FRAPPE-SELECT-CASE` | Frappe | **ERROR** | Select option translations keep the capitalisation pattern of the source. |
| `FRAPPE-FIELD-ORDER` | Frappe | **ERROR** | A DocType JSON whose `field_order` and `fields[]` name different fieldnames (a field missing from `field_order` is appended at the end of the form on import, an entry without a field is dropped; frappe v16.60.2 `doctype.py:878-931`). Fields without a fieldname and a missing/empty `field_order` are skipped, as Frappe does (GB-263). |
| `FRAPPE-FIELDNAME-UNIQUE` | Frappe | **ERROR** | A DocType JSON that names the same `fieldname` in two entries of `fields[]` (Frappe throws `UniqueFieldnameError` on save; frappe v16.60.2 `doctype.py:1361-1371`). JSON that does not parse is reported by `FRAPPE-DOCTYPE-HEADER-KEYS`, so the pair replaces an inline "JSON is valid and fieldnames are unique" CI step (GB-279). |
| `FRAPPE-WHITELIST-PERMISSION` | Frappe | **WARN** | A `@frappe.whitelist()` function with no permission check. |
| `FRAPPE-DOCTYPE-LABEL-TRANSLATED` | Frappe | **ERROR** | Every label, description, Select option and chart/card label in DocType, sidebar, workspace, number card and dashboard chart JSON has a msgid with a non-empty translation in the app `.po`. |
| `FRAPPE-JSON-MODIFIED-BUMP` | Frappe | **ERROR** | `stenio pre-release --prev`: a changed DocType/Sidebar/Workspace/card/chart/fixture JSON must carry a strictly newer `modified` (Frappe imports only newer files); `[frappe] modified_allowlist` for forced reloads. Also runs in `pre-release --static-only --prev <tag>` / `preflight --prev <tag>` against the working tree (uncommitted edits included), before any tag exists (GB-049). |
| `FRAPPE-FETCH-PARITY` | Frappe | **ERROR** | A child DocType (istable) whose snake_case name matches `doctype_pattern` of a `[[frappe.fetch_parity]]` entry in `steniocheck.toml` (e.g. `*_member`) lacks the entry's `field` (e.g. `role`), or declares it without the expected `fetch_from` (e.g. `member.role`), or without `fetch_if_empty: 1` (relaxed by `fetch_if_empty = false`). No table, no check: the expected values are data, not engine code (GB-241). |
| `JS-DESK-WEB-ONLY-API` | Frappe | **ERROR** | A JS file listed in `app_include_js` of hooks.py (loaded on every Desk page) that calls or reads the website / web-form APIs `frappe.ready`, `frappe.ready_events` or `frappe.web_form`, which the Desk never defines (the rc124 TypeError in nav_permissions.js, fixed in rc125 with the `startup` event). A use is guarded when the same API is tested on its own line or in the 5 lines before; comments, `web_include_js` files and files no hook loads are silent (GB-240). |
| `FRAPPE-REHEARSAL-VERDICT` | Frappe | **ERROR** | The rehearsal script (`[frappe] rehearsal_file`, else `scripts/rehearse.sh`, `compose/frappe/scripts/rehearse.sh` or the one above the app) must derive each module's verdict from a positive signal: one loop over one array, the exit status captured (`\|\| rc=$?`), one `if` requiring status 0 AND a success marker (`=~ (OK\|PASS)$`), failures counted into a non-zero exit, and totals taken from `${#ARRAY[@]}`, never typed. "No Traceback/FAIL" alone, status-only, `\|\| true` and typed totals fail. Script absent → inert WARN (GB-055, rule 12.3). |
| `FRAPPE-RELEASE-ORDER` | Frappe | **ERROR** | The release orchestrator (`[frappe] release_file` / `STENIO_FRAPPE_RELEASE`, else `scripts/release.sh`, `compose/frappe/scripts/release.sh` or the one above the app) must run the offline battery (`release-checks.sh`) before any tag push or `docker build` (GB-165) and before the `__version__` bump or `git tag` (GB-214, a number is spent only after a green battery). Script or battery call not found → inert WARN that says why. |
| `FRAPPE-RELEASE-TAG-BEFORE-REHEARSAL` | Frappe | **ERROR** | The same script pushes the tag before it calls the rehearsal: a failed rehearsal then burns a published number (rc125, 2026-11-09). A reminder until `release.sh` publishes the tag after the rehearsal, which needs a Dockerfile change too (GB-196). A rehearsal is a line that runs `rehearse.sh`; `scp`, `rm` and `--dry-run` lines do not count (GB-196). |
| `RELEASE-BATTERY-BEFORE-TAG`, `RELEASE-TAG-PUBLISHED-AFTER-REHEARSAL` | Frappe | **ERROR** | `stenio --path <dir>/release.sh` (that one file, no app tree): fails on a tag push, image build, bump or tag creation before `release-checks.sh`, a tag push before the `rehearse.sh` run, a rehearsal skip not restricted to TEXT-ONLY, or an order it cannot prove (GB-165, GB-196) |
| `FRAPPE-REHEARSAL-PARITY` | Frappe | **ERROR** | The module array of `rehearse.sh` (resolved like FRAPPE-REHEARSAL-VERDICT) is reconciled with the other two test lists. (a) A module declared `site-only`/`skipped` in section 2 of the test-list document but missing from the rehearsal list runs nowhere. (b) A rehearsal module with no `tests/<module>.py` runs nothing. (c) A rehearsal module in neither the release battery nor section 2 runs only in the rehearsal. Script, section or battery not found → inert WARN (GB-137, GB-218, rule 12.4). |
| `FRAPPE-WHITELIST-METHODS` | Frappe | **ERROR** | A `@frappe.whitelist()` function that calls `.save/.insert/.delete/.db_set/frappe.delete_doc/frappe.db.set_value` and declares no `methods` (the default accepts GET, POST, PUT and DELETE). The decorator is read over several lines and the `@whitelist` alias is accepted; a writer hidden behind a helper is not seen (GB-052). |
| `FRAPPE-WHITELIST-WRITE-POST` | Frappe | **ERROR** | A state-changing whitelisted function whose explicit `methods` list holds a verb other than POST. With the rule above, a writer must declare `methods=["POST"]` exactly (GB-056). |
| `FRAPPE-WHITELIST-NO-CALLER` | Frappe | **WARN** | A whitelisted function whose dotted path no `.js`/`.html`/`.json` (report, card, chart) or other app code names; module and function named apart (a JS helper, `from m import f`) count and whole-line comments are ignored; `[frappe] whitelist_external` exempts an endpoint called from outside (GB-054). |
| `FRAPPE-CURRENCY-THRESHOLD-UNSET` | Frappe | **ERROR** | A threshold comparison over a Currency field resolved against the app's DocType JSONs (`(x or 0) >= LIMIT`, `flt(x) >= LIMIT`, the mirrored form, or an attribute read) with no earlier branch for the empty value: Frappe stores an unfilled Currency as 0.0, so an empty value silently reads zero (GB-123/GB-133). A zero-test (`x <= 0`, `x > 0`) and a name that is not Currency are never accused. |
| `FRAPPE-PERMISSION-SCOPE` | Frappe | **ERROR** | A DocType (not a child table, not a Single) with a field that identifies a person — a Link whose `options` is `Member`/`User`, or a fieldname from the person vocabulary — that grants `read`/`write` to a broad role (`Miracena Member`, `Miracena Freelancer`, `Desk User`, `All`, `Guest`) while `hooks.py` registers neither `permission_query_conditions` nor `has_permission` for it. The allowlist is data (`permissions-public.txt` at the root of the app, one DocType per line with the reason after `#`); a missing file is an empty allowlist. `if_owner` does not silence it: the flag narrows one permission row, not the DocType. |
| `FRAPPE-DOCTYPE-DECLARED-EVERYWHERE` | Frappe | **ERROR** | Every non-child DocType must appear in each registry the app has: `MATRIX` of tests/w5_permissions.py, `const INFO` of public/js/<app>.js, a translated msgid in the pt_BR catalogue, and a sidebar link or an allowlist (`sidebar_allowlist` file or a test `NO_SIDEBAR`). One finding per DocType lists every gap. Stale names in `MATRIX` and `INFO` are reported too. A registry the app does not have is not judged. (GB-208) |
| `FRAPPE-PATCH-ORDER-DEPENDENCY` | Frappe | **ERROR** | A patch listed in patches.txt reads `DocType.field` (get_all, get_list, get_value, count, exists with a literal DocType) that a patch listed LATER writes with `frappe.db.set_value`, and the reader does not write it itself. (GB-201) |
| `MIRACENA-DOCTYPE-NO-RULES` | Frappe | **ERROR** | A key of `RULES` (including `rules[...] =` extensions) names no DocType JSON of the app and no Frappe core DocType. The opposite direction, a DocType without an entry, is FRAPPE-RULES-COVERAGE. (GB-160) |
| `FRAPPE-SIDEBAR-ALLOWLIST-PARITY` | Frappe | **WARN** | A `NO_SIDEBAR` collection in a test module names a DocType that the `[frappe] sidebar_allowlist` file lacks. (GB-027) |
| `FRAPPE-PRIVACY-LIST-NAMES-EXIST` | Frappe | **ERROR** | Module-level DocType collections named `*PERSONAL*`, `*PRIVACY*` or `EXCLUDED` (two or more entries that are app DocTypes) must name only existing DocTypes; and every such list must be covered by the app's block list (`*PERSONAL_NAMES` / `*PERSONAL_SOURCES` outside tests). (GB-210) |
| `FRAPPE-TEST-VERDICT` | Frappe | **ERROR** | Every module of the rehearsal list (or, without a reachable rehearsal script, every `tests/*.py` with `run()` that has half of the contract) must, inside `run()`, print `<module> OK` or `<module> N FAILED` and raise `SystemExit(1)` (or `sys.exit(1 ...)`) on failure. (GB-057) |
| `FRAPPE-TEST-CLEANUP-DEFERRED` | Frappe | **ERROR** | A test inserts a DocType whose name is deterministic (`autoname` `field:` or `format:` without a series) with no protection at the insert: no enclosing `try`/`finally` that deletes, no earlier `exists`/delete of that DocType in the same function, and no run-unique identity in the module (`fixture.mail(`, `fixture.TAG`, `generate_hash`, `uuid`). Inserts expected to be refused (`_fails(`, `assertRaises`) are ignored. (GB-043) |
| `FRAPPE-ACCESS-LOG-SYNC-ASSERT` | Frappe | **ERROR** | A test function reads `Access Log` (count, exists, get_all, get_list, get_value) and neither sets `frappe.in_test = True` (or calls `toggle_test_mode(True)`) nor flushes the deferred queue. Applies to Frappe 16 or later (Dockerfile `BASE_IMAGE`; every version when unpinned). (GB-065) |
| `FRAPPE-DEAD-EXCEPT` | Frappe | **ERROR** | An `except` clause names a Frappe exception that the pinned Frappe major (Dockerfile `BASE_IMAGE`; every version when unpinned) no longer raises. Versioned table: `assign_to.DuplicateToDoError`, dead since Frappe 15. (GB-063) |
| `TEST-NO-MASKED-LITERAL` | Frappe | **ERROR** | A quoted string in a Python module under `<app>/tests` carries a redaction mask: four or more asterisks, three or more asterisks glued to a digit, letter, `+` or `@`, or an upper-case `[REDACTED]`. (GB-061) |
| `FRAPPE-DOCPERM-ROW` | Frappe | **ERROR** | A permission row Frappe's `validate_permissions` refuses: duplicate (role, permlevel, if_owner), no basic permission, level above 0 without level 0, broken submit/cancel/import dependencies (GB-059). |
| `FRAPPE-PERMLEVEL-ROW-PARITY` | Frappe | **ERROR** | A field level with no reading permission row, a level row without `read`, or a row for a role listed in `permlevel-deny.txt` (GB-146). |
| `FRAPPE-PERMLEVEL-WRITE-PARITY` | Frappe | **ERROR** | An editable field above level 0 that no role can write: a save silently restores it (GB-186). |
| `FRAPPE-PERMLEVEL-IN-LIST-VIEW` | Frappe | **ERROR** | A field with `permlevel` > 0 and `in_list_view` or `in_standard_filter` (GB-203). |
| `FRAPPE-UI-ONLY-HIDE` | Frappe | **ERROR** | A field at permlevel 0 whose `depends_on` or `mandatory_depends_on` hides it from a role through `frappe.user_roles`, while a level-0 permission row grants that role write=1: the Desk hides it but `doc.save()` still writes it (GB-039). |
| `FRAPPE-PUBLIC-ALLOWLIST-REASON` | Frappe | **ERROR** | A `permissions-public.txt` line without `# reason` (GB-147). |
| `FRAPPE-PUBLIC-FIELD-DRIFT` | Frappe | **ERROR** | E-mail, CPF, RG, phone or User link at permlevel 0 on a DocType declared public, unless `DocType.field # reason` is declared (GB-178). |
| `FRAPPE-PERM-MATRIX-GUARD` | Frappe | **ERROR** | A broad role holds delete (no `has_permission`, `if_owner` or `on_trash`) or write/create (no `has_permission`, `if_owner` or `RULES` entry) (GB-053). |
| `FRAPPE-WHITELIST-GUEST` | Frappe | **ERROR** | `allow_guest=True` on a whitelisted function. `FRAPPE-WHITELIST-PERMISSION` also accepts a guard one same-module helper away (GB-021). |
| `FRAPPE-PATCH-SERVER-OWNED-WRITE` | Frappe | **ERROR** | A patch assigns a read-only field that app code restores from `get_doc_before_save()` and calls `.save()` (GB-217). |
| `FRAPPE-PO-CATALOGUE-RESOLVES` | Frappe | **ERROR** | Scope `frappe`: The `locale_file` of `[frappe]` resolves neither inside the package nor under the app root (ERROR), or none is configured and no `.po` exists in `<package>/locale` or `<app>/locale` (WARN). Every catalogue rule would otherwise compare against nothing. (GB-084) |
| `FRAPPE-REQD-MESSAGES` | Frappe | **ERROR** | Scope `frappe`: A visible field with `reqd` or `mandatory_depends_on` has no `label`, or its label has no msgid / an empty translation in the app catalogue: Frappe builds the mandatory message from the label. (GB-011) |
| `FRAPPE-FIELDNAME-COLLIDES-WITH-PROPERTY` | Frappe | **ERROR** | Scope `frappe`: A DocType fieldname equals a reserved Document keyword, a restricted column, or `fieldtype`/`fieldname`, `depends_on`, `mandatory_depends_on`, `read_only_depends_on`, `fetch_from` or `permlevel`. Only the last five can be a documented exception, one `DocType.fieldname \| reason` per line in `fieldname-shadow-allowlist.txt` at the app root; an entry without a reason or matching no field is an ERROR. `description`, `label` and `options` are ordinary field names and are not reported. (GB-089) |
| `FRAPPE-TABLE-NEEDS-SECTION` | Frappe | **ERROR** | Scope `frappe`: A Table / Table MultiSelect field whose preceding field (in `field_order`) is neither a Section Break nor a Tab Break. Documented exceptions go in `table-section-allowlist.txt` at the app root, one `DocType.fieldname  # reason` per line. (GB-168) |
| `FRAPPE-DESK-FIELD-REAL` | Frappe | **ERROR** | Scope `frappe`: A shipped Dashboard Chart, Dashboard, Number Card, Workspace, Kanban Board or List Filter record (or one of its child rows) carries a key that is not a field of that DocType in Frappe v16. Silent for an app whose Dockerfile pins an older major. (GB-092) |
| `FRAPPE-DESK-LAYOUT-FIELDS` | Frappe | **ERROR** | Scope `frappe`: A shipped List Filter must declare `reference_doctype` and `for_user` (empty = global), and every `filters` row and `columns[].fieldname` must be a column of that DocType. A DocType the app does not ship is not resolved. (GB-102) |
| `FRAPPE-DESK-OBJECT-GRAPH` | Frappe | **ERROR** | Scope `frappe`: a shipped desk card, chart, shortcut, link or Kanban Board must point at a DocType, report or board the app actually ships, and an object may not be shipped twice after a rename (GB-672). |
| `DASHBOARD-REPORT-RESOLVES` | Frappe | **ERROR** | Scope `frappe`: A Dashboard Chart with `chart_type: Report` names a report the app does not ship, or (with `use_report_chart` off) an `x_field` / `y_axis[].y_field` that the report declares no column for. Columns are read from the report JSON and from `fieldname` literals of its .py/.js; a report with none readable is not judged on columns. (GB-103) |
| `FRAPPE-SINGLE-NO-COUNT` | Frappe | **ERROR** | Scope `frappe`: A Single DocType of the app is asked for rows: a Number Card or a Group By / Count chart over it, a Workspace shortcut declaring `stats_filter` or `format` for it, or a literal `db.count("X")` / `get_count("X")` in the app code. (GB-107) |
| `FRAPPE-CALENDAR-FIELD-MAP` | Frappe | **ERROR** | Scope `frappe`: In a `*_calendar.js` of the app, `frappe.views.calendar["<DocType>"].field_map` uses a key Frappe does not read and that is no field, misses `start` or `end`, maps a key to a field the DocType does not have, or maps `start`/`end` to a field that is not Date/Datetime. With `get_events_method` the values are the method's business and are not resolved. (GB-091) |
| `FRAPPE-INCLUDE-TARGET-EXISTS` | Frappe | **ERROR** | Scope `frappe`: A JS/CSS path of an asset hook in hooks.py (app_include_*, web_include_*, webform_include_*, doctype_*_js, page_js, email_css) that is this app's and has no file: `/assets/<app>/x` and `public/x` resolve under the package, a bare `*.bundle.*` name anywhere under public/. Other apps' assets are not judged. (GB-105) |
| `FRAPPE-DOCTYPE-JS-REGISTERED` | Frappe | **ERROR** | Scope `frappe`: A file of `public/js/` that no asset hook of hooks.py names and no template, page, script or bundle import of the app references (tests and comments do not count). `*.bundle.*` files are built entries and are skipped. (GB-095) |
| `UI-ASSET-VERSION-PARITY` | Frappe | **ERROR** | Scope `frappe`: hooks.py cache-busts an include with `?v={...}` but no `@frappe.whitelist` function of the app (allowing GET) returns `__version__`, so an open tab cannot learn that it is stale. (GB-170) |
| `ARCH-PRINT-QTWEBKIT` | Frappe | **ERROR** | Scope `frappe`: A page of the app declaring `@page` or `@media print` lays paper content out with `display: grid` / `grid-template*`. Screen-only rules (`@media screen`, or under a class that print hides) are not reported; flexbox is not reported. (GB-174) |
| `FRAPPE-PRINT-NO-CSS-VAR` | Frappe | **ERROR** | Scope `frappe`: A page declaring `@page` uses `var()` inside a `border*` or `background` shorthand that reaches paper. Screen-only rules and a background on html/body alone (paper is white without it) are not reported. (GB-192) |
| `FRAPPE-TEMPLATE-LITERALS-TRANSLATED` | Frappe | **ERROR** | Scope `frappe`: A literal passed to `_()` or `__()` in an `.html` of www/ or templates/, or in a `.js` of public/js/, has no msgid in the app catalogue. Computed arguments and concatenations are skipped; an app with no catalogue is silent (FRAPPE-PO-CATALOGUE-RESOLVES reports that). (GB-204) |
| `I18N-NO-UNTRANSLATED-INTERPOLATION` | Frappe | **ERROR** | Scope `frappe`: `frappe.throw` / `frappe.msgprint` whose message starts with a literal or an f-string (not `_(...)`), or a `get_label(...)` passed raw into `.format(...)` or a `label=` argument. Tests and patches are skipped; a variable message is not judged. (GB-083) |
| `FRAPPE-PUBLISHED-CONTENT-FOLLOWS-THE-IMAGE` | Frappe | **ERROR** | A module in `patches/` listed in `patches.txt` that reads a file shipped in the image (`Path(__file__)`, `read_text`, `open`, `pkgutil.get_data`) and writes a long-text field of a record (`content`, `body`, `html`, `markup`, `page_content`, `long_description`) must also be in `after_migrate` of hooks.py: a patch runs once, so the second edition of the document never reaches the site (GB-142, the stale manual of rc114). A patch that reads no file, a patch that writes no long-text field, and a module in `after_migrate` with no patch line are silent; a commented `after_migrate` registers nothing. |
| `published-content` (verify-release) | Frappe | **FAIL** | For each `[[frappe.published_content]]` entry (`doctype`, `field`, `file`), size and sha256 of the Single on the live site must equal the file inside the running image; WARN with the reason when either side is unreachable (GB-149) |
| `I18N-CASE` | i18n | **ERROR** | `.po` pairs: uppercase first letter follows the msgid; Title Case msgids (2 to 6 words) need a Title Case msgstr except small Portuguese words; sentence case is not forced. |
| `AGENT-ENTRYPOINT-RULES` | Agent | **ERROR** (WARN for optional entries) | Every harness entry file listed in `governance/agent-entrypoints.toml` (Claude Code, OpenCode, Antigravity, Hermes) exists and contains its `must_reference` strings (`agent-global-rules.md`, the rituals reminder); `host_only` entries are skipped with INFO on other hosts. Scopes `vault` and `homelab` (v4.17.0). |
| `DEPENDABOT-LOCKFILE-COVERAGE` | Deps | **ERROR** (WARN for a stale exclusion or an orphan member lock) | Every `Cargo.lock` next to a `Cargo.toml` and every `package-lock.json` next to a `package.json` must be in a directory covered by an `updates:` entry of `.github/dependabot.yml` with the matching `package-ecosystem` (`cargo`, `npm`): literal `directory`, or a `directories` item (globs `*`/`**` and the `/`-rooted form accepted; a glob in `directory` is not expanded, as in Dependabot). A deliberate gap is declared in `steniocheck.toml` with `[[dependabot.exclude]]` (`directory`, optional `ecosystem`, mandatory `reason`); an exclusion with no reason is an ERROR, a stale one a WARN. Inert without a Dependabot config. **Cargo workspaces (GB-270):** a crate that is a member of a workspace whose root has a `Cargo.lock` (`members` with `*`/`?` globs minus `exclude`, `path` dependencies inside the workspace, or `package.workspace = "<path>"`) needs no entry; a nested `Cargo.lock` in a member is an orphan **WARN** (cargo ignores it) and listing the member directory in `dependabot.yml` is an **ERROR** (`dependency_file_not_resolvable`); a standalone crate keeps needing its entry. Offline part of GB-264. |
| `DEPENDABOT-IGNORE-MAJOR` | Deps | **WARN** | An `ignore` entry of `.github/dependabot.yml` with `update-types` containing `version-update:semver-major`, or a bare `dependency-name: "*"`, also suppresses security-update PRs (github/docs `dependabot-options-reference.md` lines 24 and 387). Use `groups` with `update-types: [minor, patch]` instead. Silence a deliberate one with `[[dependabot.exclude]]` `rule = "ignore-major"`, `ecosystem`, `directory` and a mandatory `reason` in `steniocheck.toml` (GB-269). |
| `AGENT-HOOK-FIXTURES-IN-PIPELINE` | Agent | **WARN** | In `--scope vault`/`homelab` the engine runs `scripts/agent-hooks/test-rust-tools-guard.sh` from the scanned vault root and requires exit 0, a last-but-one line `N/N cases` (equal, non-zero, read from the runner) and a last line starting with `MUTATION OK`; inert (INFO) when the script is absent (external `--path`). The same verdict is the `hook-fixtures` step of `stenio release-engine` (FAIL there). Declared in `governance/agent-entrypoints.toml` as `canonical-hook-fixtures` (GB-275). |
| `CI-STEP-STENIO-PARITY` | Ci | **WARN** | A workflow `run:` script (python, jq, rg, grep, awk, node, ruby, perl) that contains all the markers of one Stenio subject (`FRAPPE-LINK-TITLE`, `FRAPPE-FIELD-ORDER`, `FRAPPE-FETCH-PARITY`, `DEPENDABOT-LOCKFILE-COVERAGE`, `I18N-PO-INCOMPLETE`) re-implements it, so CI can be stricter or looser than the engine (Miracena: 57 of 60 runs red). Steps that invoke `stenio` are exempt. Declare a deliberate copy with `[[ci.parity_exclude]]` `rule`, optional `step`, mandatory `reason` (GB-262). |
| `CI-RUST-COMPILE-ON-DEPENDENCY-PR` | Ci | **WARN** | A repo with `Cargo.lock` and a dependabot `cargo` entry needs a `pull_request` (or reusable-workflow) job that compiles Rust (`cargo check/build/test/clippy/nextest`, `docker build`, a script or Makefile target that does). Declare a repo without compiling CI with `[[dependabot.exclude]]` `rule = "cargo-compile"` and a mandatory `reason` in `steniocheck.toml`; stale exclusions are reported (GB-272). |
| `CI-RULE-SCOPE-NEVER-INVOKED` | Ci | **WARN** | A repo with a Frappe app (`[frappe]` table or `doctype/<n>/<n>.json`) and workflows, none of which runs `stenio --scope frappe` (also `--scope=frappe`, `pre-release`, `verify-release`, the stenio-check action with `scope: frappe`, a script a step calls, or `[general] scope = "frappe"`): its `FRAPPE-*` rules exist only in that scope and never run in CI. Reusable-workflow jobs count as possibly covering; no workflows, no check (GB-283). The same rule also reports a `[[custom_rules]]` tag whose rules no stenio call of any workflow executes: scopes `fork`, `mirror` and `frappe` drop custom rules and a `--tag` run of another tag skips them (GB-283 residual, GB-284). |
| `AGENT-FANOUT-WIRED` | Agent | **ERROR** | Each [[fanout]] line of governance/agent-entrypoints.toml says which script a harness runs on which event; the hook file is parsed and checked, the canonical vault script must exist and carry its marker, and every name in fanout_harnesses needs a line. |
| `HOOK-EVENT-COVERAGE` | Agent | **ERROR** | The same check as AGENT-FANOUT-WIRED for [[hook]] lines, such as a turn ledger on subagent_stop and on_session_end. |
| `HOOK-STDIN-UNBOUNDED` | Shell | **ERROR** | A script under a *hooks* directory assigning $(cat) or $(</dev/stdin) at top level. |
| `INFRA-BASH-PIPEFAIL-QUIET-MATCH` | Shell | **WARN** | Under set -o pipefail, a pipeline into rg -q, grep -q or head used as a condition (if, while, &&). echo, printf and head -n1 producers are exempt. |
| `INFRA-NET-NO-TIMEOUT` | Shell | **WARN** | `curl`/`xh`/`wget`/`ssh`/`tailscale ssh` in a script or in a unit's `ExecStart=` with no time bound: no `timeout N` in front, no `--max-time`/`--timeout`/`-T` after it, no `-o ConnectTimeout=` for ssh, and no `$CURL[@]`-style option bag carrying one. `--connect-timeout` alone is not a bound. Declare a deliberate one with `# net-timeout-exempt: <reason>` on the call's line or on the line above it; a reason-less marker silences nothing (GB-317). |
| `SH-SERIAL-CHAIN-NO-STOP` | Shell | **WARN** | `build; git commit\|tag\|push` in a script without set -e, and pkill -f inside ssh or sh -c without the [x] bracket form. |
| `SH-DEPLOY-CONVERGENCE` | Shell | **ERROR** | docker stack deploy with neither --detach=false nor a later read of RUNNING/DESIRED (captured stack services Replicas) or UpdateStatus, in the flow or in a called function. |
| `DEPLOY-SUCCESS-AFTER-WARN` | Shell | **ERROR** | In deploy, failover, release, swarm and *-ctl scripts: a failure branch that only prints, `cmd \|\| echo warning`, `\|\| true` followed by a check mark, a warning followed by exit 0, an unreadable value reported as absent, or a deploy banner in a script that deploys nothing. A branch that exits non-zero or records the failure in a variable is handled. |
| `LOCK-VERSION-PARITY` | Deps | **ERROR** | The [package] version of every Cargo.toml (workspace inheritance included) equals the one its local entry has in the nearest Cargo.lock. |
| `CI-TAG-STEP-MUST-BE-ABLE-TO-FAIL` | Ci | **WARN** | A workflow step `stenio --tag <tag> --strict` where every rule of that tag (custom and built-in) has severity warning can never fail, because `--strict` exits non-zero on errors only; raise one rule to `error` (GB-288). Calls without `--strict` are not judged. |
| `GOV-LOG-EN-PRINT-COVERAGE` | Ci | **WARN** | A custom rule whose id contains `LOG-EN`, scanning `py` files, whose pattern has no `print(`: a Portuguese Python `print('Falha ...')` is never reported. The wordlist stays per repository (no canonical GOV-LOG-EN in the engine); the engine only refuses a pattern that cannot reach its declared extension (GB-289). |
| `CODE-NO-PORTUGUESE-COMMENTS` | Gov | **ERROR** | Portuguese comments (GB-287: every hit of the wide detector is an ERROR). Two signals per comment: distinct Portuguese function words, accented words (proper nouns such as Brasília excluded), distinct prepositions `de`/`da`/`em` before a lowercase word (before a Title Case word or acronym only next to a function word), or a `de X de Y` chain. Short all-caps and non-initial capitalised tokens are skipped. `DOC-LANGUAGE-EN` keeps the narrow detector. |
| `STENIO-ITEM-FORMAT` | Backlog | **ERROR** | A backlog row titled `Stenio:` must contain `Evidence:`, `Desired behaviour:`, `Acceptance:`, `Origin:` and `Status:` (v4.17.0). |
| `INFRA-COMPOSE-RESTART-POLICY` | Infra | **ERROR** (WARN in the read-only mirror) | Long-running compose services must be `unless-stopped` or `always`; exempt: profiles `cold`/`tunnel`, one-shots awaited with `service_completed_successfully`, label `homelab.restart-exempt`. |
| `COMPOSE-FILE-REF-EXISTS` | Infra | **ERROR** | An `env_file`, a `configs`/`secrets` `file`, an `include` path and an `extends.file` must exist, resolved against the compose file's own directory. A `${VAR}` placeholder, an absolute path and an `external`/inline source are notes (GB-655). |
| `BUILD-PATH-EXISTS` | Infra | **ERROR** | A Dockerfile `COPY`/`ADD` source, a compose `build.context`/`build.dockerfile` and a relative compose bind mount must exist. A source resolves against the service's build context, never the Dockerfile's directory; `--from`, a remote URL and a `${ARG}` source are notes, and a generated path is declared in `build-path-allowlist.txt` (GB-193). |
| `INFRA-COMPOSE-SOCKET-PROXY` | Infra | **ERROR** (WARN in the read-only mirror) | A Docker socket proxy (tecnativa's image, or any service mounting `docker.sock` with the API toggles) must keep `POST=0` and `EXEC=0` and publish its port on `127.0.0.1` or a tailnet address only. A wildcard bind (no host IP, `0.0.0.0`, `::`), a LAN address, or `network_mode: host` without a loopback/tailnet `BIND_CONFIG` is a finding naming the bind (GB-323). |
| `INFRA-COMPOSE-SOCKET-PROXY-INSPECT` | Infra | **WARN** | `CONTAINERS=1` with reads enabled (`GET` not `0`) on a bind another machine reaches: `GET /containers/{id}/json` returns `Config.Env`, the container's secrets. Silent on a loopback-only bind, with no published port, or with the label `homelab.socket-proxy.guard` (an L7 guard in front). |
| `DOC-BACKLOG-RECURRENCE` | Docs | **ERROR/WARN** | Backlog recurrence: a `Recurrence` / `Recurred-by` pair must agree — a recurring item points at an *archived* item, and that archived item points back. Adaptive severity. |
| `DOC-UNVERIFIED-INTERFACE` | Docs | **WARN** | A server/service document names a sysfs path, an I2C address or a charger/PMIC chip with no verification marker in the same section. Silenced by `verified\|measured\|implemented\|confirmed\|checked\|read on` plus an ISO date, in the claim's section or in an ancestor heading. Born from GB-007: notes claimed an `axp20x` PMIC with a `voltage_max` knob on a device whose charger is a Summit SMB327. |
| `DOC-STALE-ACCESS-CLAIM` | Docs | **WARN** | A document asserts that a host has no administrative path or access with nothing saying when that was last true. Matches the claim shape only (`no administrative path/access`, `no admin path`, `sem caminho administrativo`), never the ordinary word "unreachable", which is legitimate alert prose. Same date-marker escape as the rule above. |
| `HOMELAB-BACKLOG-STATE` | Homelab | **WARN** | Backlog split: an id must live in exactly one file, and its state must match (a closed state in the queue, an active state in the archive). |
| `HOMELAB-GPU-UNIFIED` | Homelab | **WARN** | GPU unification: a compose service claiming the GPU (`runtime: nvidia`, `gpus:`, `deploy` device reservations or `NVIDIA_VISIBLE_DEVICES`) must be a registered consumer of the centralized gateway (`hl-infer`, ADR-020). The allowlist is a data file (`mnemocine/network/gpu-consumers.txt`) with an engine fallback. |
| `HOMELAB-LLM-GATEWAY` | Homelab | **WARN** | LLM single gateway (GB-172): a compose service, systemd unit or shell script that names an external provider endpoint (`api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com`, `openrouter.ai`, `opencode.ai` and peers) must go through the declared gateway (`hl-infer` / `stenio-hub`); a workload that consumes a model without being declared is reported too. Allowlist: `mnemocine/network/llm-consumers.txt`, with an engine fallback. |
| `UWSM-APP-EXEC` | Homelab | **WARN** | On a host where UWSM manages the Hyprland session: a `hl.exec_cmd` GUI launch in `~/.config/hypr/config/*.lua` without `uwsm app --`, a redundant `dbus-update-activation-environment`, or Noctalia not launching apps as systemd services. `--health` and `--gaming` also report apps left in the compositor cgroup (GB-273). |
| `SEC-SECRETS` | Security | **ERROR** | Blocks plain-text credentials by shape in every file type: GitHub tokens (`gh[opsur]_`, `github_pat_`), AWS key ids, Tailscale keys, Google API keys, Slack tokens, GitLab PATs, JWTs, `Authorization: Bearer` headers, SSH/EC/DSA/RSA private-key headers and keyword-anchored passwords. Scans `.env`, `.env.*`, `*.env`, `*.pem`, `*.key` and the phone-synced `.obsidian/*.json` and `.pandoc/*.json`. SOPS ciphertext never fires. |
| `SEC-PLAINTEXT-SECRET` | Security | **ERROR** | Literal credentials in infrastructure files (`*_PASSWORD`, `*_PASS`, `*_PWD`, `*_SECRET`, `*_SECRET_KEY`, `*_API_KEY`, `*_ACCESS_KEY`, `*PRIVATE_KEY`, `*_AUTHKEY`, `*_AUTH_KEY`, `*_CREDENTIALS`, `*_TOKEN`) plus the token shapes; every hit is reported, not one per file. Obvious non-secrets stay silent (empty, `$VAR`, `${VAR:-}`, `<...>`, `...`, `xxx`, `changeme`, `null`, 4 characters or fewer, SQL `= NULL`); password hashes stay findings. The JSON `snippet` keeps the key and shows `***` for the value, but a JSON secret report is still sensitive. **Basename trap:** excluding the exact name `.env` does not cover `n8n.env` or `.env.bak-*`; exclude `*.env` and `.env.*` and gate mirrors with `stenio secrets-guard` (GB-285). |
| `SEC-SOPS-STORE-RECIPIENTS` | Security | **ERROR** | The central dotenv store `mnemocine/secrets.enc.env` must keep at least two distinct age recipients (scopes `vault`, `homelab`; GB-206). |
| `ENV-VAR-WIRED` | Env | **WARN** | An environment variable read by Python/Rust code that no compose/stack file, Dockerfile or unit passes and no env example declares; compose may come from the sibling `<name>-infra` repository; `[env_wiring] ignore` silences a name (GB-187). |
| `STACK-ENV-REQUIRED-HAS-CONSUMER` | Env | **WARN** | A `${VAR:?...}` passed to the environment key `VAR` in a `stacks/*.yml` file must be read by some code file; common third-party image settings and `[stack_env] external` names are exempt (GB-190). |
| `COMPOSE-ENV-EXAMPLE-PARITY` | Env | **ERROR** (WARN when the use has a default) | Every variable interpolated in a compose file is declared in the sibling `.env.example` (GB-195). |
| `PROVIDER-ERROR-NO-EMPTY-DETAIL` | Rust | **WARN** | A provider failure must not take its only detail from a child's stderr; read the stdout error event or check emptiness (GB-205). |
| `SEC-PERM-LEAK` | Security | **ERROR** | Secret-bearing files must not be group-writable or reachable by others: `.env`, `*.env`, `*.pem`, `*.key`, `.docker/config.json` (and `secrets.env`, `keys.txt`, SSH keys, which must be 0600). |
| `SEC-SECRETS-HISTORY` | Security | **ERROR** | Opt-in (`--history`): a credential shape added in any commit of `git log -p --all`, even if deleted later. |
| `SEC-SOPS-UNENCRYPTED` | Security | **ERROR** | Prevents committing unencrypted `.enc.*` files; a dotenv is accepted as encrypted with `sops_mac=`/`sops_version=` markers or `ENC[AES256_GCM` values. |
| `GOV-AGENT-LAWS` | Gov | **ERROR** | Validates agent constitution and governance rules in `AGENTS.md`. |
| `VAULT-TAG-TAXONOMY` | Docs | **WARN** | Restricts tags to canonical taxomony cataloged in `_tags.md`. |

## 🖥️ Host & Operations Checks (`stenio hostops`)

Static lints run in `--scope homelab` (as warnings, except `SOCKET-NO-AFTER-NETWORK` and `BACKUP-ARTIFACT-VERIFY`, which keep their ERROR there outside mirrored repository checkouts), with `stenio --only <RULE_ID> --path <dir>` and with `stenio hostops lint --path <dir>` (declared severity). Probes are read-only and run on request; they exit 1 on findings and 2 when the input cannot be read. `stenio --explain <RULE_ID>` has the details.

| Rule | Runs as |
|---|---|
| `SOCKET-NO-AFTER-NETWORK`, `UNIT-PROXY-ENV-MUST-REACH-SOCKET-OWNER`, `SESSION-TARGET-ORPHAN`, `SESSION-SAVE-SHRINK-GUARD`, `HL-LUA-RUNTIME-API-AT-LOAD`, `HL-LUA-NO-HYPRCTL-IN-SHUTDOWN`, `HL-DIRECT-SCANOUT-NEEDS-NON-SHADER-CM`, `BACKUP-ARTIFACT-VERIFY`, `OPS-ALERT-INDEPENDENCE`, `FUNDAMENTAL-NO-OFFHOST-PROBE`, `ROUTER-IDENTITY-DRIFT` | static lint |
| `DOC-PORTS-VS-SS` | `hostops ports --host H --vault DIR` |
| `MONITOR-TARGET-LOOPBACK`, `MONITOR-NO-NOTIFICATION` | `hostops kuma --db SNAPSHOT --kuma-node H=IP [--node H=IP]` |
| `SYSTEMD-NO-ONFAILURE` | `hostops onfailure --host H` |
| `DOCKER-FALSE-ALIVE` | `hostops false-alive --host H` |
| `BOOT-ABRUPT-END-AUDIT` | `hostops boots --host H [--since DATE]` |
| `AUTOPILOT-LAST-PUBLISH` | `hostops autopilot-last --dir RUNS` (0 fresh, 2 stale or error, 1 unreadable) |
| `PUNKTFUNK-VDISPLAY-EMPTY-WORKSPACE` | `hostops vdisplay` |
| `MTU-BUDGET-PRECHECK` | `hostops mtu --need N --iface IF` |
| `OPS-COLLECTOR-COST-BUDGET` | `hostops collector-budget --host H [--budgets FILE] [--units-file F] [--stats-file F]` — ceiling read from `mnemocine/network/collector-budgets.txt`, compared with each collector unit's `CPUQuota`/`MemoryMax` and with `docker stats` |
| `BLOCKLIST-DOMAIN-VERIFY` | `hostops domains --file LIST` |
| `OPS-STATIC-PARITY-BUILD-AGE` | infrastructure audit and `hostops build-age --dir FE` |
| `HERMES-RELEASE-TAG-DRIFT` | `hostops hermes-release-tag [--bin PATH]` |
| `HARNESS-UNATTENDED-APPROVALS` | `hostops harness-approvals [--dir DIR] [--project DIR] [--harness NAME] [--probe CMD] [--json]`, `--only HARNESS-UNATTENDED-APPROVALS`, `--gate`, and `--scope homelab` |
| `HOST-AGENT-CLUTTER-OUTSIDE-SCRATCH` | `hostops agent-clutter [--config FILE] [--scratch-root DIR] [--scan-root DIR]... [--home DIR] [--declared-repo DIR]... [--btrfs-excluded DIR]... [--accepted FILE] [--json]` and `hostops agent-clutter accept <PATH>` (report-only, exits 0) |
| `BACKUP-SRC-COVERAGE` | `--scope homelab` (ERROR for uncovered/stale stacks, blind spot for uninspectable hosts) and `stenio backups` |
| `HOST-CONTAINER-HEALTHCHECK-LOOP` | `hostops container-health [--host H\|all] [--input FILE] [--json]`, `--only HOST-CONTAINER-HEALTHCHECK-LOOP`, and `--scope homelab` (report-only warning) |

---

## 📄 Document Rules (`src/docrules/`)

One file per rule, each carrying its audit, mutation proof (`--self-test`) and reference (`stenio --explain <ID>`).
They run on any `--path` (a directory or one document) and stay silent where they have nothing to judge.
A rule writes through `mod::Report` — `Report::new(out, &RULE.explain, ctx)` once, then
`report.at(path, idx, line, severity, message)` — instead of assembling its own `finding(..)` call. A reader of
table cells shared by two rules lives beside `cells`/`tables` in `contract_parity` (`without_notes`), not copied
into each rule that needs it.

| Rule | Severity | Judges |
|---|---|---|
| `DOC-INCIDENT-REGISTER` | error | incident entries: four sections, a real mechanism, README row |
| `DOC-RULE-COUNT-DERIVED` | error | global rule numbering and typed rule counts |
| `DOC-NO-INLINE-STYLE` | error | `docs/*.html` of an app, under `--tag <app tag>` |
| `DOC-DELIVERABLE-CONTRACT-PARITY` | error / warn | declared line and column contract; table shape |
| `DOC-LIVE-CLAIM` | warn | undated "rcNN is live" sentences |
| `DOC-BIND-CLAIM` | warn | service bind address against the mirrored compose file |
| `DOC-RACI-CITATION` | error | matrix and spec documents: `file:line` citations, one A per row |
| `DOC-CITATION-OFFSET-HINT` | warn | citation past the end of its file, or off by a constant offset (reports the offset and the corrected line) |
| `DOC-TABLE-TOTAL-ARITHMETIC` | **ERROR** | a Markdown table's declared total row must equal the sum of its column (GB-679) |
| `DOC-ADR-NO-REJECTED-ROADMAP` | warn | ADR planning what it rejects |
| `DOC-HOMELAB-ROUTE-DRIFT` | error | service endpoint tables against the axum router source |
| `DOC-ASSERTED-COUNT-DRIFT` | warn | typed counts of a declared bash array |
| `DOC-ENGLISH-ONLY-CODEBASE` | warn | Portuguese prose under a `Language tier: A` declaration |
| `DOC-PANEL-LABEL-EXISTS` | error | panel names in client documents |
| `DOC-PANEL-PARITY` | warn | manual menu and permission tables against the app |
| `DOC-PDF-COVERS-SOURCE` | error | `##` headings present in the published HTML and PDF |
| `DOC-PUBLISH-OPEN-WEAKNESS` | error | published queue folders: a missing protection described beside a credential name (block a publication with `--strict`) |
| `DOC-RESEARCH-CITE-CURRENT` | error (no URL or date), warn (stale) | research claims: URL, access date, 180 days |
| `DOC-OFFSET-SANITY` | error | declared flash size against partition ranges |
| `LANG-ENGLISH-REQUIRED` | error | new or changed Portuguese in any tree (see below) |

## 🌐 English by Default (`LANG-ENGLISH-REQUIRED`, `stenio language`)

New or changed Portuguese is an error in every scope, in `--gate`, `--scope frappe` and the MCP
`stenio_scan`, `stenio_diff` and `stenio_gate` tools. Judged: Markdown, text and HTML (frontmatter
and tables included), source comments, log/CLI strings, JSON `description` values, file and folder
names, commit messages and pull request text, with or without diacritics. Not judged: code spans,
code fences, quoted spans and blockquotes, translation catalogues and third-party trees (the
built-in list), and the paths a `steniocheck.toml` allows with a reason:

```toml
[language]
baseline = "language-debt-ledger.txt"   # optional: required for trees outside git
allow = [{ path = "deliverables/**", reason = "client deliverable" }]
```

Existing text is debt. With a `baseline` (the ledger: totals, per-file counts and line hashes) a
line outside it fails, an entry that no longer exists fails as stale, and the file only shrinks.
Without one, what a git tree gained since its default branch (and since the rule took effect) fails.
When that history cannot be read, the ledger of the nearest enclosing tree judges the lines.

```bash
stenio language --path <tree>...                  # debt report per tree, tier and file (--lines)
stenio language --path <tree> --init|--prune      # create the ledger once, then only shrink it
stenio language next --path <tree> --budget 150 --claim <agent>   # one claimed batch
stenio language verify --path <tree> --file <rel> # structure kept, no Portuguese, ledger lowered
stenio language --message <file>                  # commit-msg hook, PR text
```

Priority of `next`: agent rule files, runbooks, the rest, personal and archived notes. `--backlog`
prints the ledger totals.

---

## 🧱 Security Model & Limits

StenioSentinel is deliberately explicit about what each mechanism can and cannot prove.

- **The static engine reads text.** It does not execute the code it audits, so a rule proves only the pattern it matches. `--explain <RULE_ID>` states each rule's exact scope and blind spots.
- **The command gate is not a sandbox.** `stenio gate` judges the commands and file writes a harness presents to it; an interpreter, an unknown variable, a downloaded script, a harness that ignores the hook, or a process of the same Unix user can step outside the judgement. The hash chain and anchor reveal edits and cuts; they do not prevent them.
- **`stenio run` is the sandbox.** It is only as strong as the kernel and the arguments. `--with-credential` lets the agent read that credential; the public internet can receive anything the run can read; caches are shared between sandboxed runs, so one run can poison what a later one builds. Never run `git` or build tools in a task directory on the host. No CPU, memory, or disk quota is enforced. Linux only; Ubuntu 24.04 needs an AppArmor profile that lets `bwrap` create user namespaces.
- **The ledger detects, it does not prevent.** One ledger per server or host and one Unix user means concurrent edits are visible in the audit, not impossible. Unknown quota is reported as unknown, never as `0%`.
- **Verified merges prove only what the checks prove.** The engine reads the forge's check results on the exact head; it cannot see an external tool that pulls a branch and trusts the `gh` of the machine.
- **Grants are scoped and single-use.** The signer file, engine binary, and gate/grant sources remain `GATE-TRUST`; a grant cannot lift them. A grant does not stop whoever can become root on the verifying host.
- **Secrets are never echoed.** Secret rules report paths, line numbers, and key names only; redaction replaces values with `[REDACTED:NAME]`.
- **Language and documentation checks are textual.** They judge new or changed Portuguese and declared counts; a generated or quoted span may be outside their reach, and the ledger records debt rather than pretending it is gone.

---

## 📜 License

Licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)** — see [LICENSE](LICENSE).

For proprietary integrations, enterprise compliance, or sovereign deployments without copyleft requirements, contact **SUMÆNIMÁ** ([ceduardorodrig@gmail.com](mailto:ceduardorodrig@gmail.com)).

---

## 📬 Author & Community

- **Creator & Maintainer:** **Carlos Eduardo Rodrigues** ([@ceduardorodrig](https://github.com/ceduardorodrig))
- **Portfolio & Profile:** [ceduardorodrig](https://github.com/ceduardorodrig/ceduardorodrig)
- **Venture:** [Sumænimá](https://sumaenima.chimaera-heptatonic.ts.net)

---

<div align="center">

### 🛡️ Human-in-the-Loop Agentic Engineering

Developed by [Carlos Eduardo Rodrigues](https://github.com/ceduardorodrig) with AI coding agents.
Every change is verified by the deterministic quality gate [StenioSentinel](https://github.com/ceduardorodrig/STENIO-SENTINEL).

</div>
