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
- 🧠 [The AI Coding Problem (Why StenioSentinel?)](#-the-ai-coding-problem-why-steniosentinel)
- ⚡ [Key Capabilities](#-key-capabilities)
- 📐 [Architecture Diagram](#-architecture-diagram)
- 🚀 [Installation & Quick Start](#-installation--quick-start)
- 🛠️ [CLI Command Reference](#️-cli-command-reference)
- 🔍 [Built-in Rule Catalog & Scopes](#-built-in-rule-catalog--scopes)
- 🗺️ [Roadmap (v4.0.0 Migration)](ROADMAP.md)
- 📜 [License](#-license)
- 📬 [Author & Community](#-author--community)

---

## 🎯 Overview & Purpose

**StenioSentinel** is a deterministic, ultra-fast static analysis engine, live container inspector, relational schema auditor, and architectural governance sentinel developed in pure **Rust 2024**. 

Built to pair with autonomous AI agents (Claude Code, Gemini CLI, Cursor, Codex, OpenCode, and local LLMs), StenioSentinel acts as an unyielding **Quality Gate (Rule 0)**. It enforces architectural sovereignty, catches silent bypasses, validates documentation integrity, prevents runtime panic risks, and eliminates code duplication — scanning thousands of files in under **10 to 200 milliseconds**.

---

## ⚡ Key Capabilities

### 1. Sub-Millisecond Multi-Threaded Engine
Leveraging Rayon and the memory-mapped `ignore` walker, StenioSentinel traverses directories concurrently while honoring `.gitignore` and Syncthing `.stignore` rules. Full audits complete in **1ms to 200ms**.

### 2. Knowledge Graph Engine (`--graph`, `--graph-orphans`)
Constructs a directed graph of all Markdown documents and cross-links via `petgraph`. Computes network density, cyclic clusters (Tarjan's SCC), top referenced knowledge hubs, unreferenced orphan notes, and exports Graphviz DOT topologies (`--graph-dot`).

### 3. Docker Live Drift Inspector (`--docker`)
Connects directly to the local Docker socket (`/var/run/docker.sock`) via `bollard` in **19ms**. Inspects container exit states (catches dead/exited containers with error codes) and alerts on insecure `0.0.0.0` wildcard port exposures vs. loopback/Tailscale binds.

### 4. Native MCP SSE Network Server (`--mcp-sse`)
Built on `axum` and `tokio`, exposes a local Model Context Protocol (MCP) server over Server-Sent Events (SSE) and JSON-RPC 2.0 (`/sse`, `/message`, `/health`). Allows OpenCode, Claude Code, and remote agents on the Tailnet to invoke all 10 Stenio tools remotely without personal API keys.

Transport security (MCP 2026-07-28, [Streamable HTTP, Security & Endpoint](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http)):

- `--mcp-host` is an IP literal, default `127.0.0.1`; anything else stops the start.
- `Host` must be loopback, the bound IP or listed in `STENIO_MCP_ALLOWED_HOSTS` (comma separated, no port), otherwise 403. A server bound to `0.0.0.0` (the container) needs the list for remote clients.
- A request carrying an `Origin` header gets 403 unless it is listed in `STENIO_MCP_ALLOWED_ORIGINS`. No CORS headers are sent.
- With `STENIO_MCP_TOKEN` set (at least 32 characters, from an env file, never a flag), every route except `/health` needs `Authorization: Bearer <token>`. Without it a non-loopback bind starts with a warning and is not authenticated.
- The container runs as UID 1000 and needs no Docker socket; `stenio_docker` reports an error there.

### 5. Local Offline Semantic Search (`--semantic`)
Pure Rust in-memory TF-IDF vectorizer and cosine similarity ranking (<250ms). Answers natural language queries over the entire vault/codebase offline, with zero external API calls, zero token costs, and zero cloud leaks.

### 6. Mandatory Quality Gate & Anti-Bypass (Rule 0)
Rule 0 enforces that no AI agent can claim task completion without passing Stênio's static verification. Unhandled unwraps, skipped tests, and suppressed linter flags are treated as critical blocking failures.

### 7. Interactive Didactic Remediation (`--explain`)
Whenever a rule violation occurs, agents and developers can execute:
```bash
stenio --explain <RULE_ID>
```
Stênio prints the rule's rationale, bad code examples, good code examples, and the exact remediation recipe.

### 8. Tailscale Mesh & Homelab Observability (`--mesh`, `--health`)
Performs concurrent asynchronous socket probes across distributed infrastructure nodes (Tailscale / WireGuard) in under **30ms to 100ms**, delivering instant health telemetry of NVMe storage, RAM, and GPU accelerators (NVIDIA RTX).
```bash
stenio --explain <RULE_ID>
```
Stênio prints the rule's rationale, bad code examples, good code examples, and the exact remediation recipe.

### 4. Surgical Auto-Fixing (`--fix`)
Fixes common formatting issues, tag discrepancies, and syntax divergences atomically on disk without manual intervention.

### 5. Tailscale Mesh & Homelab Observability (`--mesh`, `--health`)
Performs concurrent asynchronous socket probes across distributed infrastructure nodes (Tailscale / WireGuard) in under **30ms to 100ms**, delivering instant health telemetry of NVMe storage, RAM, and GPU accelerators (NVIDIA RTX).

---

## 📐 Architecture Diagram

```mermaid
flowchart TD
    subgraph INPUT ["📂 Workspaces & Targets"]
        CODE["Rust / TypeScript / Go Code"]
        DOCS["Markdown Docs & Vault Notes"]
        INFRA["Compose, Systemd, SOPS Envs"]
    end

    subgraph ENGINE ["🛡️ StenioSentinel Core (Rust 2024)"]
        direction TB
        PARSER["Rayon Multi-Threaded Scanner<br/>(ignores .stversions, target, gitignored)"]
        
        subgraph AUDITORS ["Parallel Audit Subsystems"]
            RUST_RULE["🦀 Rust Sovereignty & Unwraps"]
            DRY_RULE["🔄 DRY Token Hash Engine"]
            DOC_RULE["📑 Link & Disclaimer Sentinel"]
            GOV_RULE["⚖️ Agent Laws & Governance"]
            INFRA_RULE["🔒 SOPS & Port Sentinel"]
        end

        PARSER --> AUDITORS
    end

    subgraph GATE ["🚦 Quality Gate (Rule 0)"]
        DECISION{"Any Blocking Errors?"}
        AUDITORS --> DECISION
        DECISION -- "Yes (Violations Found)" --> FAIL["❌ Task Blocked<br/>Exit Code 1 + Didactic Suggestion"]
        DECISION -- "No (100% Clean)" --> PASS["✅ Quality Gate Approved<br/>Exit Code 0 (<20ms)"]
    end
```

---

## 🚀 Installation & Quick Start

### Build from Source (Cargo)

Ensure you have Rust 1.85+ installed (Rust 2024 edition compatible):

```bash
# Clone the repository
git clone https://github.com/ceduardorodrig/STENIO-SENTINEL.git
cd STENIO-SENTINEL

# Build optimized release binary
cargo build --release

# Install to user PATH
cp target/release/stenio ~/.cargo/bin/
```

### Quick Run

```bash
# Run contextual audit on current directory
stenio

# Audit specific directory or repository
stenio --path /path/to/project

# Run git diff staged audit (pre-commit hook)
stenio --diff

# Explain any rule
stenio --explain DOC-VIBE-DISCLAIMER
```

---

## 🛠️ CLI Command Reference

```text
StenioSentinel v4.14.0 — Universal AI Governance & Static Sentinel

Usage: stenio [OPTIONS]

Options:
      --path <PATH>          Target directory to scan [default: .]; when given, every scope scans exactly this tree, prints paths relative to it and names it in the header (`Scan target:`, GB-271)
      --scope <SCOPE>        Audit scope: [hub, homelab, vault, doc, cv, all]
      --rule <RULE_ID>       Execute only a specific rule by ID
      --diff [<REF>]         Audit only files modified relative to git ref (e.g., HEAD~1 or staged)
      --compact              One line per violation, then always one summary line `stenio: PASS|FAIL rules=N files=M violations=V ... exit=C` (GB-266; `--explain COMPACT-PASS-SUMMARY`)
      --fix                  Apply automatic surgical repairs to violations
      --fast                 Fast mode (skip deep cross-linking and token hash checks)
      --clean                Sanitize debug artifacts, leftover test files, and reclaim disk
      --mesh                 Concurrent socket probe across Tailscale network nodes
      --health               Full-spectrum system diagnostic (NVMe, RAM, GPU, services)
      --graph                Audit knowledge graph topology (nodes, edges, hubs, density)
      --graph-orphans        List all unreferenced orphan documents in the vault
      --graph-dot            Export the vault knowledge graph in Graphviz DOT format
      --docker               Audit live Docker containers, failed services, and wildcard binds (bollard)
      --mcp-sse              Run Model Context Protocol HTTP Server-Sent Events daemon
      --mcp-host <HOST>      Host IP for MCP SSE server [default: 0.0.0.0]
      --mcp-port <PORT>      Port for MCP SSE server [default: 9099]
      --semantic <QUERY>     Local offline semantic search over vault documents (TF-IDF vectorizer)
      --top-k <N>            Number of top semantic matches to return [default: 5]
      --typegen              Generate TypeScript types from Rust DTO structs
      --explain <RULE_ID>    Explain why a rule exists with bad/good examples
      --self-test            Run built-in synthetic rule integrity tests
      --history              Also scan `git log -p --all` of --path for credential shapes (default off)
  -h, --help                 Print help
  -V, --version              Print version
```

---

### Frappe release flow (v4.15.0)

Configured by the `[frappe]` table of the app's `steniocheck.toml` (no project name in the engine; `--config <file>` overrides).

- `stenio --scope frappe [--path <app root>]`: every rule tagged `Frappe` in the rule table below (the count lives in the table, not in this sentence).
- `stenio --scope frappe --fix`: before the audit, adds `search_fields` (first Data, else Link field) to a DocType FRAPPE-LINK-TITLE flags, bumping its `modified`, and appends every msgid FRAPPE-DOCTYPE-LABEL-TRANSLATED misses to the catalogue with an empty `msgstr` under a `# stenio-fix: translation needed` comment; a second run changes nothing (GB-024).
- `stenio pre-release --repo <app root> --tag vX [--prev vY] [--after-build] [--tagged]`: frappe, fork and custom-rule scopes in parallel, `__version__` = tag, tag unused (or at HEAD with `--tagged`), clean tree, HEAD = origin/main, FULL/TEXT-ONLY classification (fail-safe FULL), new msgids translated and cased, no credential shape in the diff, Dockerfile `APP_REF`, built image `.built-from`.
- `stenio pre-release --repo <this repository> --tag vX [--tagged]`: on the engine tree it checks the `Cargo.toml` version and the tag, then runs every `run:` step of `.github/workflows/ci.yml` locally (GB-247).
- `stenio binary-parity --installed <bin> [--built <bin>]`: same bytes and every subcommand answers (GB-067); a `release-engine` step.
- `stenio drift --repo <scripts dir> --deployed <dir>`: behaviour differences between versioned scripts and their deployed copies, comments ignored (GB-295).
- `stenio --backlog --next-id <HB|SB|MB|GB>`: next free id counting the active file and the archive; `stenio backlog --fix` adds missing ids to the `pending:` frontmatter (DOC-BACKLOG-DRIFT) without touching other keys (v4.16.0). Since v4.18.0 the documented subcommand form (`stenio backlog --next-id GB`) defaults `--path` to the vault root found from the working directory (else the standard vault), so it works from any directory (GB-031).
- `stenio backlog close <ID>... --note "..." [--state resolved|discarded] [--file batch.tsv] [--date YYYY-MM-DD] [--path <vault>] [--dry-run]`: moves rows from `backlog.md` to `backlog-archive.md` (columns follow the archive header) and removes the ids from every `pending:` list in the same operation. All ids are validated before the first write; a duplicated, unknown or already archived id refuses the whole batch. Batch lines are `ID<TAB>note` or `ID<TAB>state<TAB>note`.
- `stenio opportunity add --title '<RULE-ID>' --evidence ... --desired ... --acceptance ... [--origin 'agent, harness'] [--priority 🟠] [--ref <doc>] [--duplicate-of <id>] [--queue <P>] [--json] [--path <vault>] [--dry-run]`: the one command every agent uses to log a Stenio opportunity. Allocates the next `GB-` id and refuses a title that is already open, and also refuses a *semantic* duplicate of an open row (GB-265: two or more shared title words covering 60% of the shorter title, or six shared evidence words) naming the candidate ids; `--duplicate-of <id>` is the deliberate override and is recorded in the row as `Related: <id>`; inserts the formatted row after the last `GB` row of `governance/backlog.md` (read, insert one line, guarded write; refused if the file changed meanwhile; no `.bak`), adds the id to `pending:` of the `--ref` document (default `governance/stenio-troubleshooting.md`); the row links that document from the directory of the queue file that receives the row, and a name that exists only next to that file is resolved there, so `--ref egm-method-with-stenio.md` with the queue `governance/backlog.md` links `egm-method-with-stenio.md`, not `../egm-method-with-stenio.md` (GB-520); runs the backlog audit and prints the id (v4.17.0). `--queue HB|MB|SB` writes that queue instead (`--ref` is then required; `pending:` only in linked queues); `--json` prints the id or the refusal; a dry run reports the same ledger refusal as the real run.
- `stenio verify-host --host H --config <toml> --repo-root <dir>`: `[[parity.files]]` (host, path, repo) compared by sha256 over ssh (PASS/FAIL/DRIFT with both hashes) plus restart policies of all containers (v4.16.0). With `[parity] stenio_container = "<name>"` it also compares the engine version inside that container with the local binary and fails on DRIFT (v4.18.0, GB-030). With `unit_restarts_max` it fails on a service above that many restarts or unable to execute its program (status 203), and with `failed_units_max` on more failed units than that, grouped by unit pattern (4.62.0, GB-424, GB-425). `release-engine` also runs one vault scan inside the redeployed container (4.62.0, GB-459).
- `stenio verify-release --host H --tag T [--project-dir D] [--repo R] [--public-url https://…] [--repo-compose F] [--host-compose F] [--protected-record 'DocType:name:modified'] [--expect-main]`: read-only post-deploy checks over ssh from a fixed command allowlist; one PASS/FAIL/WARN line each, exit 1 on any FAIL. Since v4.18.0 it prints two backup lines: `backup-age` (newest `bench backup`) and `backup-age-scheduled` (newest dump matched by `[frappe] scheduled_backup_glob`, limit `scheduled_backup_max_age_hours`, default 26 h), so a fresh manual backup never masks a stopped timer (GB-032). Since v4.26.0 it also compares two artifacts nobody was comparing: `host-name` reads `host_name` from the site's `site_config.json` (through the backend container) and FAILs naming both values when it is not the declared public URL — `--public-url`, else `[frappe] public_url`, else WARN: the engine does not know the Funnel and never invents a host (GB-127); and `compose-parity` compares the environment **keys** of the repository compose (`--repo-compose`, default `<repo>/compose/frappe/compose.yml` then `<repo>/../miracena-infra/compose/frappe/compose.yml`) with the host's (`--host-compose`, default `<project-dir>/compose.yml`), naming at most 10 keys per side, values never compared (GB-096). Since v4.31.0 the `services` check polls: `--wait-secs N` (default 120, 0 = one single read) re-reads every 5 s until every service is healthy or the deadline passes, the verdict is the last read, and the line ends `(waited Ns)` or `(not converged after Ns)` while still naming the services that did not converge (GB-045). Since v4.32.0 `compose-hash` also compares the SHA-256 of the repository compose with the content read from the host (the same `cat` the parity check uses, no new remote command): PASS prints both 12-hex prefixes, FAIL names both when they differ, WARN when either side cannot be read. The comparison is byte-exact, with no whitespace or line-ending normalisation, because the deploy copies the file as it is and `release.sh` step 9 hashes the same bytes; it closes the gap where `compose-parity` (keys only) passed a changed healthcheck, command or image (GB-229).
- `stenio release-engine --tag vX [--repo .] [--host kuaray] [--container miracena-stenio] [--compose-dir /srv/data/miracena] [--service stenio] [--image-repo ghcr.io/ceduardorodrig/stenio-sentinel] [--wait-secs N] [--build-timeout-secs N] [--install-dir D] [--skip-ci] [--dry-run]`: the release pass from tag to both hosts — local tag at HEAD, tag pushed to origin, the three GitHub runs (`gh run list`, waits), `cargo build --release --locked`, install with a rollback copy `stenio.prev-<old>` (FAIL before overwriting a binary that reports no version; SKIP saying so when the installed binary already was the new version), kuaray image retag/pull (exact version, retagged to the moving major the compose file references)/`compose up`, container version parity, `rollout` and `rollout-parity` (the released binary on every target of `deploy/rollout.toml`, or `--rollout <file>`: scp, version check, rollback copy `<path>.prev-<old>`, swap, restart and health, restore and stop on the first failure, then version and sha256 parity; skipped after a failed step or without a declaration), `rollback-kept` (FAIL unless `stenio.prev-<old>` and, when the retag ran, the kuaray `prev-<old>` tag exist; GB-274), `--self-test`, the agent-hook fixture runner (`hook-fixtures`: `N/N cases` and `MUTATION OK`, SKIP when the vault has no such script; GB-275) and the `vault`/`homelab` scopes (21 steps, the list `--dry-run` prints); one PASS/FAIL/SKIP line per step, exit 1 on any FAIL (v4.18.0, GB-034; the major retag since v4.18.1).
- `stenio sweep [--days 7] [--owner <login>]...`: network sweep of GitHub through `gh api` (GB-267, GB-264 a and c). Enumerates the authenticated account and every org of `gh api user/orgs`, then for each non-archived repository: the latest completed run of every workflow on every branch and tag inside the window when it is not success/skipped/neutral (a failure already superseded by a later run of the same workflow and ref is history), open PRs with failing check runs, the open Dependabot alert count, alerts whose package no open Dependabot PR mentions, and lockfile paths touched by two or more open PRs of which one is `dirty`. Prints one `owner=` line per owner with counts derived from the repositories iterated, then `PASS sweep` or `FAIL sweep` with `owners declared=N iterated=N`; a gh call that fails is `unverified` and fails the sweep (alerts disabled on a repo are `n/a`, not a failure). `--explain sweep`. Offline logic is proven by `--self-test` on canned gh JSON (v4.36.0 candidate).
- `stenio compare-engines --old <bin> --new <bin> [--owner <login>]... [--repo <owner/name>]... [--tree PATH[=scope,...]]... [--trees <list>]...` (GB-290; since 4.56.0 also local checkouts, read only, and the `--gate` verdict of every target: it fails on an added error line, a passing run that starts failing, an exit code other than 0 or 1, or a declared tree that is missing): shallow-clones (`timeout 60 gh repo clone`, a hung clone is reported and fails the run unless allowed) every non-archived repository of the owners, reads each repo's CI scope(s) from its workflows (`--scope`, the stenio-check `scope:` input, scripts a step calls; `all` by default), runs both binaries with `--scope <s> --strict --compact` and prints per target `old_err`/`new_err` plus the `[ERROR]` lines the new engine adds. A target is the default branch and every other remote branch the workflows trigger on (`push` / `pull_request` branch filters, `owner/name@branch` in the report; a trigger without a filter selects every branch; a selected branch with no branch-triggered workflow of its own is listed as `NOCI` and not compared, GB-298). Exit 1 when any target gains an ERROR line, or an engine run or a branch listing fails; the final line carries `repos=N ci_branches=N targets declared=N compared=N skipped=N no_ci=N` derived from the lists iterated. Proven by `--self-test` with two fake shell-script engines and a stubbed `gh`. Not yet a `release-engine` step.
- `stenio frappe-drift --repo <dir with the Dockerfile> [--runtime-frappe X] (--latest X | --latest-file F | --online)`: compares the `ARG BASE_IMAGE=<img>:vX.Y.Z` pin with the newest stable release of the same major (`FAIL behind: pin -> latest`) and, with `--runtime-frappe`, with the Frappe version the running image reports (`FAIL pin-vs-runtime`); one line, exit 0 PASS / 1 FAIL / 2 no pin or no latest; offline through `--latest`/`--latest-file`, the GitHub releases API through `--online` (v4.30.1, GB-242).
- `stenio secrets-drift --store S [--master M] [--mirror HOST=F] [--consumer L=F] [--require KEY] [--decrypt]`: compares key names (always) and values (same-form files, or `--decrypt`) across the master env, the encrypted store, host mirrors and consumers; reports keys and hosts only, silent and exit 0 when consistent (GB-177).
- `stenio secret-dumps --root DIR [--allow PREFIX]`: scans scratch space for files named after a secret key or carrying a credential (`SEC-SECRET-WRITTEN-TO-DISK`); paths, lines and key names only (GB-226). Without `--root` it scans the harness scratch roots `~/.hermes/{cache,tmp,logs}` for environment snapshots that carry values (GB-189). Compare env files by name with `stenio secrets-drift`, never by dumping values.
- `stenio secret-identities [--env L=F] [--auth-json F] [--store F] [--decrypt] [--same A=B]`: fails when one credential value lives under two names or a provider is not provisioned in the store; prints names and sources only (`SEC-ONE-VALUE-MANY-NAMES`, GB-227).
- `stenio redact --store F [--decrypt] [--tool N]` (stdin filter, `[REDACTED:NAME]`, exit 3 on replacement, 2 means drop the output) and `stenio redact --store F --scan PATH` (finds stored values in transcripts and state databases, names only); engine findings of secret rules no longer echo any value (GB-184).
- `stenio secrets-helper-check [--min N] [--state F] [--copy P --vault D] -- <helper>`: counts what a secrets helper yields and fails with one warning when it is zero or fewer than known, without printing output (`SECRETS-HELPER-HAS-NO-FALLBACK`, GB-164).
- `stenio secrets-guard --repo <path> [--baseline <file>] [--scope mirror]`: gate for a repository that mirrors configs. FAIL when (a) a tracked file has a SEC-PLAINTEXT-SECRET finding and its path is not in the baseline (one repo-relative path per line, `#` comments), (b) a tracked-but-ignored path (`git ls-files -ci --exclude-standard`) is credential-shaped or carries a finding outside the baseline (harmless ones are only counted), (c) a tracked path is credential-shaped (`*.env` except examples, `.env.*`, `*.pem`, `*.key`, `*.kdbx`, `*.p12`, `*.pfx`, `*.ovpn`, `id_rsa*`/`id_ed25519*`, `secrets.*.{yml,yaml,json,env}` except sops `*.enc.*`); the baseline never excuses (c). A baseline entry may be `path count=N` (more than N findings in that file fails; bare `path` stays accepted but is reported unbounded, and `--require-counts` fails it). `--history` also judges every commit of `git log --all` (credential-shaped paths added and secret lines added), failing on any `commit:path` not listed in `--history-baseline`. Prints paths, line numbers and rule ids only, never a value or snippet; last line `stenio: PASS|FAIL secrets-guard ...`, exit 1 on FAIL (v4.40.0, GB-285).
- MCP: `stenio_pre_release`, `stenio_verify_release` and `stenio_verify_host` are tools of the MCP server (stdio and `--mcp-sse`), so an agent on any harness calls them instead of shelling out; arguments are validated and run as an argv vector, and the tool returns the exit code plus the PASS/FAIL lines (v4.18.0, GB-022).
- Unattended guarantees (v5.1.0): `GATE-MERGE` denies raw merging into a default branch (`gh pr merge`, the merge and ref APIs, a push to `main`/`master`; since 5.2.0 the agent path is `stenio hub merge`) unless `merge_allowed = ["owner/name"]` in `gate.toml` or a held `release:` claim naming the repository; `GATE-QUEUE` denies shell, script and file-tool writes to backlog queue files; `backlog close` resolves a row only with a replay receipt; `stenio backlog verify|adopt` compares queue files with the ledger (`DOC-BACKLOG-OUTSIDE-ENGINE`); `hub guide` and `hub join` deliver the standing exclusions (`exclusions.toml`), enforced as `GATE-EXCLUDED` where they list commands or paths. All of it reads text and is not a sandbox.
- Plain-language operation (v5.2.0): `stenio hub guide` (MCP `hub_guide`) is the one operator guide: Portuguese or English requests mapped to commands, what only the owner can do, how to undo. `stenio hub skill` prints the short harness skill that points to it; `stenio hub skill --check` (also appended to the guide) reports a missing or edited copy.
- Shared memory (after v5.2.0): `stenio hub memory add|list|expire|index|check` (MCP `hub_memory`, `hub_memory_add`) keeps decisions, owner instructions and lessons as one Markdown file each (source, date, author, scope, supersede/expire) in `<vault>/governance/memory/` (override: `$STENIO_MEMORY_DIR` or `dir` in `~/.config/stenio/memory.toml`), with their hashes indexed as ledger events. Secret shapes, hidden characters and non-English text are refused; `hub guide` and `hub join` deliver the relevant entries. An entry grants no permission, and the filters read text: they cannot prove a value is not a secret or that an author is who it says.
- Model routing (after v5.2.0): `stenio hub route --size s|m|l --risk low|medium|high [--harness <name>]` (MCP `hub_route`) recommends the cheapest adequate harness and model from `src/hub/routing.toml` (override: `$STENIO_ROUTING_CONFIG` or `~/.config/stenio/routing.toml`), checks the declared live catalogue, ranks the spared accounts last, drops exhausted ones and reports unread quota as unknown. A recommendation only.
- Verified merges (v5.2.0, owner decision 2026-11-28, widened 2026-11-29): `stenio hub merge --repo <owner/name> --pr <n>` (MCP `hub_merge`) merges only when the engine reads an open, clean, non-fork pull request with every check, status and workflow run successful on the exact head, required checks present, and the caller holding `repo:<owner/name>`; it pins that head, records who, what, any open owner question (as a recorded warning, since 2026-11-29) and how to undo (`stenio hub merges`). Since the 2026-11-29 decision (GB-496) a pull request that changes tests, scripts, ordinary CI jobs, code ownership or git hooks merges when its checks are green — the gate blocks only what cannot be undone. It still refuses, without the owner's recorded approval of that exact head (`stenio hub approve-merge`): a change to a protection itself (the gate `src/gate/`, the sandbox `src/isolate/` with the agent hook and harness scripts, the ledger hooks and guard, the harness hook and consent files, the merge verifier `src/hub/merge.rs`, the grant verifier `src/hub/grant.rs`/`src/hub/signers.rs`, the owner's recorded approvals `src/hub/owner.rs`, the engine's `.stenio*` check configuration) or the workflow that provides the checks (the base branch workflow that must run for every pull request); and it refuses, whatever the files: a repository without checks, a pending or skipped result, a deploy branch, an unchecked head, or a merge that publishes or deploys (or cannot be judged) without the `release:`/`deploy:` claim. `gh pr merge`, the merge API and pushes to a default branch stay denied (`GATE-MERGE`) and point here. It does not see external tools that pull a branch, and trusts the `gh` of the machine. Since GB-510 the owner's `stenio hub approve-merge` also runs on the owner's workstation: the local `gh` reads each head and its files, and only the pinned approval is sent to the ledger host, which needs no `gh`, forge login or forge token. Since GB-522 an ordinary pull request may also carry a blind diff-review receipt (`stenio hub receipt --stage pr-diff --repo <owner/name> --pr <n> -- <reviewer>`): the reviewer reads only the diff, the receipt binds the exact head and diff hash, and `hub merge` always judges one that exists (a failed or stale review refuses); `--require-review` or `[merge] require_diff_review = true` makes it mandatory. A `guards_itself` or `publishes` refusal carries a structured `grant_request` with the exact `stenio hub grant request --act merge.approve --pr <owner/name>#<n>@<head>` command, and `--request-grant` asks for it in the same step; the merge happens only after the owner signs.
- Operational settings editable (owner decision 2026-11-29): the gate records every command and file action it judges; since GB-496 an unattended agent may edit the four Stenio operational settings files — `~/.config/stenio/hub-remote.toml` (the hub client address), `memory.toml`, `dispatch.toml`, `digest.toml` — and the write proceeds with the verdict `allow` and a note naming the file; removal, moving away and permission changes of those files, and any write to gate policy files (`gate.toml`, `exclusions.toml`), the harness hook and permission files, the signer files and `run.toml`, stay `GATE-SELF`; the signer file, the engine binary and the gate/grant engine sources are `GATE-TRUST`, which no grant lifts. A host `gate.toml` cannot widen the list, only add protections.
- Sandbox network (v5.5.0): `stenio run` gives the public internet and refuses the host's internal networks by default, keeps dependency caches, mounts toolchains and the Hermes environment, takes the owner's per-harness settings and keeps the Antigravity login.
- Sandbox instructions (v5.4.0): a run gives its harness the operator skill, and `hub backlog` inside a run searches the supervisor's vault queues.
- Sandbox review (v5.3.0): the gate judges the command after `--` of a `stenio run` that has `--rw` or `--net host`; a sandbox cannot claim a tree through a link or publish from a git directory that holds links.
- Deleting jobs (v5.2.1): `GATE-BACKUP` also denies `config-backup`, the homelab backup, mirror and sync scripts and `systemctl start` of their units, and `rclone bisync`; `rsync` and `config-backup` dry runs pass. The lists are command names, so an unlisted script still passes.
- Takeover without a checkpoint (v5.2.0): the heartbeat hook records branch, HEAD, changed paths and last event of the claimed trees; the next claimant receives them (a written checkpoint stays first).
- `stenio gate hook|check|report|override|policy` (v4.52.0): the command gate for agents that run with automatic approval. `hook` is a harness hook for shell commands and file tools (Claude Code, Hermes, OpenCode: exit 2 and the reason on stderr; Antigravity: `{"decision":"deny"}`, otherwise `ask`, never `allow`). It denies only the list in `src/gate/policy.toml` (`stenio gate policy`): `GATE-DESTROY` (recursive delete, move or re-own of protected directories; anything under backup and version trees; git history directories), `GATE-STORAGE` (format, wipe, repartition, shred), `GATE-BACKUP` (snapshots, backups, volumes, remote data), `GATE-HISTORY` (force push, remote ref deletion, history rewrite), `GATE-SECRET` (a secret printed or written in clear text, or a secret file opened), `GATE-POWER`, `GATE-DB`, `GATE-PUBLISH` (publish, deploy, release, tag push: allowed to a caller holding a live `release:<name>` or `deploy:<name>` claim whose name is a word of the command, of its directory or of a Git remote path there, denied when the ledger cannot answer), `GATE-TEARDOWN` (stack and service removal, `terraform destroy`, `kubectl delete`, `helm uninstall`: no lease lifts it), `GATE-LOAD` (4.62.0: `journalctl` over `ssh` on a host named in `small_hosts` of the host file without both `--since` and `--lines`), `GATE-SELF` (the guard, harness hook and permission files, owner-only commands, and the stenio configuration and state files — except that since the 2026-11-29 decision the four operational settings files `hub-remote.toml`, `memory.toml`, `dispatch.toml`, `digest.toml` may be edited, recorded with a note, while their removal and every other stenio configuration file stay denied; since GB-524 a match-pinned `gate.override` or `gate.session` grant the owner signed may lift a `GATE-SELF` configuration or hook edit), `GATE-TRUST` (the signer file `owner-signers.toml`, the engine binary and the `src/gate/` plus `src/hub/{grant,signers,owner,merge,hooks,guard}.rs` sources: no grant lifts it) and `GATE-UNREAD` (something that would run was not judged: a shell script over 512 KiB or a SQL file over 16 MiB, a file that cannot be read, a shell fed by a special file, nesting beyond 12 levels, too much text or a judgement longer than 6 seconds, a tool call over 32 MiB; bytes that are not UTF-8 are replaced and the rest is judged). Everything else proceeds. Text sent to `ssh` (here-document, redirected local file, pipe) is judged as the remote shell receives it; common wrappers, a program held in a known variable, `for` loops over known words and subshell directories are followed. The list is evaluated locally and needs no ledger. `$XDG_CONFIG_HOME/stenio/gate.toml` may add `protected_trees`, `protected_roots`, `guard_files`, `secret_files`, `small_hosts` and set `audit_dir`; it cannot remove an entry. A file with a mistake keeps its usable entries, is reported on every judged call and in the audit, makes `gate check` exit 1, and until it is fixed every recursive delete outside the scratch areas is denied as `GATE-UNREAD`. Every judged command and edit is appended to a hash-chained JSON line file per host and day (`$STENIO_GATE_AUDIT_DIR`, `audit_dir`, else `$XDG_STATE_HOME/stenio/gate/audit`) with secrets redacted by pattern; `stenio gate report --since 24h` summarises it and exits 1 on a broken chain, on a folder with no record, and on a record that lost its end (each record has a `.head` anchor with its line count and last hash; a folder still being synchronised can fail until both files arrive). Secrets given in tool password flags (`curl -u`, `redis-cli -a`, `docker login -p` and similar) are redacted. `stenio gate override --rule <ID> --for 1h --reason <why> [--match <text>]` is the owner's: it needs a terminal, refuses inside an agent session, expires within 24h and is logged; `--match` is compared with the denied command alone (its words with known variables replaced and quotes removed, preceded by the `ssh` host, container or script that runs it), not with the whole command line. `stenio gate check --command <text>|--script <file>|--write <file>|--read <file>` judges without running or recording. **Limits: it reads text, it is not a sandbox.** It does not see a deletion or a command computed by an interpreter or built at run time (only literal commands passed to `system`/`run`/`terminal` and `rmtree` in inline code), a script written and run by the same command, a script named through an unknown variable, a download piped into a shell, a script that is not shell, aliases, shell functions, `base64 | sh`, `git` aliases, `docker run`, `docker inspect`, a program that prints or deletes by itself, MCP and browser tools, sub-processes of an allowed program, a harness that does not call the hook or ignores its answer, or a hook that crashes or times out (every harness then proceeds). In scripts, secret reads, secret-variable echoes and unknown-variable deletes are not judged. A process of the same Unix user can edit the grants and the audit file; the chain and the anchor show edits and cuts, they do not prevent them and cannot show a record removed together with its anchor.
- Fail closed (v4.53.0): a `steniocheck.toml` that exists but cannot be parsed, or a `--config` that does not exist, exits 2 in every command (a broken one deeper in the tree is `SCAN-CONFIG-INVALID`); `--learn` serializes and re-parses before replacing the file; `--diff`, `--fast` and `--history` exit 2 when Git fails or the tree is not a work tree, and list changed and untracked files relative to `--path` (NUL separated); no file name or line of content exempts a consumer file (`fixtures/`, `archive/`, `cold-storage/` and the engine rule sources are judged by the credential rules only); `#[cfg(test)]` covers only its item; an unknown `--only`, `--tag` or `--scope` exits 2 and `--only` filters every finding; a file a rule should read and cannot is `SCAN-FILE-UNREADABLE`; `--fix` counts only what reached the disk (`SCAN-FIX-NOT-WRITTEN`, exit 1); `--pre-commit check` exits 1 on an error.
- One pipeline (v4.54.0): the command line scan, `--gate`, `--pre-commit check` and the MCP tools `stenio_scan`, `stenio_diff` and `stenio_gate` run the same audits; the nearest `steniocheck.toml` up to the repository root applies and `--config` is honoured by every audit; an unknown configuration key is `SCAN-CONFIG-UNKNOWN-KEY` (error), a declared key no code applies is `SCAN-CONFIG-UNUSED-KEY` (warning), and `stenio config show [--path D] [--config F]` prints every key the file sets with its effect, file and line; `.steniocheck-whitelist-registry.json` keys are exact relative paths (an empty key or a non-object exits 2, an entry naming no file is `SCAN-EXEMPTION-STALE`); `cargo test` holds a positive and a negative fixture for each rule of the catalogue (`INFRA-TOPOLOGY-COMPLIANCE` is listed and has no emitter).
- What is judged (v4.55.0): a full scan, `--gate` and `stenio_scan` also read every dot file and dot folder that Git does not ignore, and every tracked one, for the `SEC-SECRET*` rules whatever the extension, plus the `SEC-PLAINTEXT-SECRET` key-name heuristic for dotenv files (not `.example`, `.sample` or `.template`; `.git` and `.stversions` are skipped; no value is printed). `--diff staged` and `--pre-commit check` audit the staged content: when the working copy differs from the index, a private temporary checkout of the index is audited (configuration still comes from the working copy; `--fix` then exits 2). `--dry` and the duplication findings of `--gate` are identical for an unchanged tree. `general.name` and `general.version` are reported as `SCAN-CONFIG-UNUSED-KEY`.
- Since 4.56.0 the `SEC-PLAINTEXT-SECRET` key-name heuristic judges every dotenv file the scan walks (`prod.env`, `secrets.env`), not only the dot ones.
- Since 4.57.0 `stenio config show` prints every effective value with its source (`file:line` or `built-in default`).
- `INFRA-TOPOLOGY-COMPLIANCE` (enforced since 4.57.0): with a `[topology]` table (`authorized_hub_nodes`, `edge_nodes`, `backend_nodes`, `dev_gpu_nodes`), a `DEPLOY_TARGET`, `DEPLOY_HOST` or `DEPLOY_NODES` assignment in `.sh`, `.ini`, `.yml` or `.yaml` that names an undeclared host is an error; without the table the rule judges nothing. Variables are not resolved.
- **5.0.0 (breaking):** a run with at least one ERROR exits 1 in every scope, with `--only`, `--path` and every output mode, without `--strict` (still accepted). `--advisory` is the explicit report-only mode (exit 0; a failed `--fix` still exits 1; refused with `--gate` and `--pre-commit`). Warnings alone exit 0. The stenio-check action gains `advisory`; the container image major tag becomes `:5` (`:4` stays on the last 4.x), and the action track is `@v2` (`@v1` stays on 4.x).
- Since 4.58.0 the ledger refuses text with a secret shape or an invisible or bidirectional character (nothing is stored) and labels answers that carry worker text as `untrusted`; `stenio hub receipt --row R --tree DIR -- CMD` records commit, tree fingerprint, exit and output hash, and `stenio hub closable` and `stenio backlog close` refuse a stale, failed or tree-changing receipt (4.59.0: also for clients of a served ledger; 4.58.0 receipts worked only on the ledger host and `backlog close` failed there). A tree that is not a Git checkout, such as the Obsidian vault, is fingerprinted by the content hash of its delivered files; hidden editor and VCS state is left out, and a changed file turns the receipt stale.
- Unreleased (GB-513): a backlog row that carries `requires_spec` (optionally `=<path>`) is a spec-gated, large/risky row — `stenio hub spec draft` and `spec approve` record `spec.drafted` / `spec.approved` pinned to the spec SHA-256, `stenio hub claim` refuses until the current hash is approved and refuses again as soon as the spec is edited, and `stenio hub receipt --stage S --verdict V` records a Goldfish review stage. Rows without the token keep the old claim path with no extra step.
- Since 4.59.0: `stenio <subcommand> --help` names the subcommand on its first line (`backlog` and `preflight` print their own text), the `--scope` help is derived from the accepted scopes, `GOV-LOG-EN-PRINT-COVERAGE` cites the pattern line, and the version stated by the gate banner, this README and `AGENTS.md` comes from `Cargo.toml` (a stale one fails the self-test).
- 4.59.1: the container image builds again (the page version check moved to `cargo test`, and pull requests now build the image), and `binary-parity` accepts the help of `preflight`.
- Since 4.60.0 the quota gate is the declared `[quota]` policy of the hub configuration, shipped as: refuse only an exhausted window (`stop_percent = 100`), warn from `advisory_percent = 80` (checkpoint; do not start a release that cannot be finished), with `[[quota.limit]]` entries per account or window; `stenio config show` and `hub status` print the values in force. A served ledger applies the declaration of its own host.
- Since 4.60.0 a closed output pipe ends a command quietly (status 141); the `stenio-check` action serves the release of its own commit (`@v1` stays on 4.x, `@v2` is 5.x), so a consumer changes major only by changing its pin.
- Since 4.61.0: a claim without a row joins a run only by `--run` or through the run its coordinator holds claims in; refused claims and hand-backs are `refused` events (a write refused for secret or hidden text still stores nothing), `join` records the session, and `export --run` holds the joins and refusals of its members; a takeover receives the newest checkpoint of the resource with its author and host; commands infer the worker of a bound session; every gate audit entry names the harness.
- Since 4.61.0 a run without `--path` inside a Git checkout audits that checkout; the default Hub tree answers only outside every checkout and the run warns that it audits another directory. A gate rule id before prose is not a secret.
- Since 4.62.0: a `STENIO_HUB_CONFIG` file may tighten the shipped limits, never loosen them; a quota reading does not fall inside its window; the served ledger believes only the workers of the calling client; a receipt must name its command, tree and output, and a checkout with assume-unchanged or skip-worktree files cannot be fingerprinted; a row handed back `done` stays closed outside a new run that lists it; `backlog close` names the rows that have no receipt; `hub answer` on a local ledger needs a terminal, and owner acts record who ran them as unverified; a named ledger that does not exist writes no queue; a full scan that selects no file exits 2. Also: a claim of new work is judged by the account of the worker and by the account declared for its harness; a served client with an `accounts` list in the client file pushes only those readings; the quota override is read from its recorded event; `hub audit` compares every result column, the questions, the overrides and the session bindings; claims released without a result and `blocked` hand-backs spend a separate budget (`attempts.churn`, 6); `backup --check` refuses a snapshot that does not hold the history of the live ledger; the gate lifts `GATE-PUBLISH` only for a lease that names the target and has the new `GATE-TEARDOWN` rule.
- `compare-engines` (4.59.0) counts the frappe scope `ERROR [RULE]` lines, and a clone that fails or exceeds `--clone-timeout` (180 s) fails the comparison unless `--allow-skip owner/name` names it.
- Since 4.59.0 a `$VAR` reference before a command (`NAME="$VAR" cmd`) is not a literal secret.
- The scan and the gate report the same errors under `--scope all` (tested on every rule fixture, 4.57.0). Under a narrower scope the gate also judges governance, documentation and the queues, and it alone adds duplication and engine integrity.
- A binary file that no rule reads is left after its first block (4.57.0): a vault scan went from about 1 GB of peak memory to 83 MB.
- `stenio hub <command> [--json]`: the shared work ledger (v4.46.0), a local SQLite file written only by the engine (`$STENIO_HUB_DB`, else `$XDG_STATE_HOME/stenio/hub.db`; refused on network filesystems and synchronised folders). Commands: `join`, `run start|show|close`, `claim` (all or nothing, one fence per call, leases with expiry and takeover), `beat` (`--from-hook` for harness hooks), `release`, `status`, `event` (checkpoint handed to the successor), `handback` (refused for a stale fence; recorded, not replayed), `ask`/`answer`/`questions`, `backlog`, `quota refresh|put|show` (a source that cannot be read is `unknown`, never 0%), `audit` (hash chain plus state tables), `export` (JSON lines), `guide`. Exit codes: 0 done, 1 refused, 2 usage, 3 ledger unavailable. `backlog close` and `opportunity add` lock the queue directories and refuse to write while another worker holds `backlog:<prefix>:write` (`claim --path <root>` binds the claim to one queue directory). `handback` without `--row` returns a fence that holds no row. A claim of a row or slot reads the account's declared quota source when no fresh sample exists. Policy and quota sources are declared in `src/hub/defaults.toml` (override: `$STENIO_HUB_CONFIG` or `~/.config/stenio/hub.toml`). Since v4.51.0 the harness hook `guard` also refuses a file edit (every path argument and every file of a patch) inside the live `tree:` claim of another worker; `join` binds the declared session variable of its harness (`[session.harness]`) and warns when the worker is not bound; a row left to expire or handed back `failed` three times (`[attempts]`) is refused until the owner runs `reset-attempts`. Limits: one ledger per server or host and one Unix user, so edits are detected, not prevented.
- MCP over **stdio** also offers `hub_join`, `hub_status`, `hub_claim`, `hub_beat`, `hub_release`, `hub_event`, `hub_handback`, `hub_ask`, `stenio_quota` and `stenio_backlog` (`structuredContent`, `isError`, paged); the HTTP server does not. Every tool result now carries `isError`: a rejected gate, a scan with errors, a missing path, invalid arguments, an unknown tool or a failed subcommand.
- `stenio digest [--since 24h] [--lang en|pt-BR] [--send] [--test]`: what was done and by whom (harness, model, host), merges, blocks, incidents and what needs the owner, from the ledger, the gate record and the dispatcher record. Reads only; `--send` publishes to the ntfy topic of `~/.config/stenio/digest.toml` (silent priorities 1 and 2). Sentences come from `src/hub/locales/`. Example: `templates/digest.toml.example`; timer units: `deploy/digest/` (shipped disabled). Agent-written text is cut, stripped and redacted; the dispatcher section covers the machine that runs the digest.
- `stenio dispatch status|once|stop|resume`: starts headless harness sessions for the ready rows of the open runs. Disabled until `~/.config/stenio/dispatch.toml` says `enabled = true`; every session runs through `stenio run` of the same binary and nothing starts unless `stenio run probe` proves its limits; it also needs measured quota room, a ledger fleet slot, no stop file and a caller outside any harness session. Time limit, stop switch (`stop`; `resume` is owner only, at a terminal) and a chained record under `~/.local/state/stenio/dispatch/`. Hermes is refused (killing it does not end its turn). The caller's environment still selects the ledger. Example: `templates/dispatch.toml.example`; units: `deploy/dispatch/`.

### Isolated runs for unattended agents (`stenio run`)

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
  login in a private persistent directory (first login: `--stdin`). Every harness is told to read
  `stenio hub guide`. With `--with-credential`, variables the owner names in `run.toml`
  (`[credential_env.hermes]`, `file` and `names`) are handed over in the process environment; no
  environment value is ever written on a command line.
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

## Sentinel: discovery and read-only infrastructure facts (`stenio sentinel`)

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

### Signed owner grants (`stenio hub grant`)

Off until the owner enrolls a signer in a root-owned `owner-signers.toml`; then an agent can ask for
one owner act (quota override, answer or dismissal, attempt reset, gate override or session, release
without claim, merge approval, backlog adoption or unverified close, dispatcher resume) and the owner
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
| `ARCH-NO-PYTHON` | Arch | **ERROR** | Enforces 100% native Rust backend sovereignty (ADR-036). |
| `ARCH-DRY-DUPLICATION` | Code | **ERROR/WARN** | Two-layer detection with adaptive severity: substantial logic duplication → ERROR; low-density or short structural matches → WARN. |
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
| `SH-SERIAL-CHAIN-NO-STOP` | Shell | **WARN** | `build; git commit\|tag\|push` in a script without set -e, and pkill -f inside ssh or sh -c without the [x] bracket form. |
| `SH-DEPLOY-CONVERGENCE` | Shell | **ERROR** | docker stack deploy with neither --detach=false nor a later read of RUNNING/DESIRED (captured stack services Replicas) or UpdateStatus, in the flow or in a called function. |
| `DEPLOY-SUCCESS-AFTER-WARN` | Shell | **ERROR** | In deploy, failover, release, swarm and *-ctl scripts: a failure branch that only prints, `cmd \|\| echo warning`, `\|\| true` followed by a check mark, a warning followed by exit 0, an unreadable value reported as absent, or a deploy banner in a script that deploys nothing. A branch that exits non-zero or records the failure in a variable is handled. |
| `LOCK-VERSION-PARITY` | Deps | **ERROR** | The [package] version of every Cargo.toml (workspace inheritance included) equals the one its local entry has in the nearest Cargo.lock. |
| `CI-TAG-STEP-MUST-BE-ABLE-TO-FAIL` | Ci | **WARN** | A workflow step `stenio --tag <tag> --strict` where every rule of that tag (custom and built-in) has severity warning can never fail, because `--strict` exits non-zero on errors only; raise one rule to `error` (GB-288). Calls without `--strict` are not judged. |
| `GOV-LOG-EN-PRINT-COVERAGE` | Ci | **WARN** | A custom rule whose id contains `LOG-EN`, scanning `py` files, whose pattern has no `print(`: a Portuguese Python `print('Falha ...')` is never reported. The wordlist stays per repository (no canonical GOV-LOG-EN in the engine); the engine only refuses a pattern that cannot reach its declared extension (GB-289). |
| `CODE-NO-PORTUGUESE-COMMENTS` | Gov | **ERROR** | Portuguese comments (GB-287: every hit of the wide detector is an ERROR). Two signals per comment: distinct Portuguese function words, accented words (proper nouns such as Brasília excluded), distinct prepositions `de`/`da`/`em` before a lowercase word (before a Title Case word or acronym only next to a function word), or a `de X de Y` chain. Short all-caps and non-initial capitalised tokens are skipped. `DOC-LANGUAGE-EN` keeps the narrow detector. |
| `STENIO-ITEM-FORMAT` | Backlog | **ERROR** | A backlog row titled `Stenio:` must contain `Evidence:`, `Desired behaviour:`, `Acceptance:`, `Origin:` and `Status:` (v4.17.0). |
| `INFRA-COMPOSE-RESTART-POLICY` | Infra | **ERROR** (WARN in the read-only mirror) | Long-running compose services must be `unless-stopped` or `always`; exempt: profiles `cold`/`tunnel`, one-shots awaited with `service_completed_successfully`, label `homelab.restart-exempt`. |
| `DOC-BACKLOG-RECURRENCE` | Docs | **ERROR/WARN** | Backlog recurrence: a `Recurrence` / `Recurred-by` pair must agree — a recurring item points at an *archived* item, and that archived item points back. Adaptive severity. |
| `DOC-UNVERIFIED-INTERFACE` | Docs | **WARN** | A server/service document names a sysfs path, an I2C address or a charger/PMIC chip with no verification marker in the same section. Silenced by `verified\|measured\|implemented\|confirmed\|checked\|read on` plus an ISO date, in the claim's section or in an ancestor heading. Born from GB-007: notes claimed an `axp20x` PMIC with a `voltage_max` knob on a device whose charger is a Summit SMB327. |
| `DOC-STALE-ACCESS-CLAIM` | Docs | **WARN** | A document asserts that a host has no administrative path or access with nothing saying when that was last true. Matches the claim shape only (`no administrative path/access`, `no admin path`, `sem caminho administrativo`), never the ordinary word "unreachable", which is legitimate alert prose. Same date-marker escape as the rule above. |
| `HOMELAB-BACKLOG-STATE` | Homelab | **WARN** | Backlog split: an id must live in exactly one file, and its state must match (a closed state in the queue, an active state in the archive). |
| `HOMELAB-GPU-UNIFIED` | Homelab | **WARN** | GPU unification: a compose service claiming the GPU (`runtime: nvidia`, `gpus:`, `deploy` device reservations or `NVIDIA_VISIBLE_DEVICES`) must be a registered consumer of the centralized gateway (`hl-infer`, ADR-020). The allowlist is a data file (`mnemocine/network/gpu-consumers.txt`) with an engine fallback. |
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

### Host and operations checks (`stenio hostops`)

Static lints run in `--scope homelab` (as warnings, except `SOCKET-NO-AFTER-NETWORK` and `BACKUP-ARTIFACT-VERIFY`, which keep their ERROR there outside mirrored repository checkouts), with `stenio --only <RULE_ID> --path <dir>` and with `stenio hostops lint --path <dir>` (declared severity). Probes are read-only and run on request; they exit 1 on findings and 2 when the input cannot be read. `stenio --explain <RULE_ID>` has the details.

| Rule | Runs as |
|---|---|
| `SOCKET-NO-AFTER-NETWORK`, `UNIT-PROXY-ENV-MUST-REACH-SOCKET-OWNER`, `SESSION-TARGET-ORPHAN`, `SESSION-SAVE-SHRINK-GUARD`, `HL-LUA-RUNTIME-API-AT-LOAD`, `HL-LUA-NO-HYPRCTL-IN-SHUTDOWN`, `BACKUP-ARTIFACT-VERIFY`, `OPS-ALERT-INDEPENDENCE`, `FUNDAMENTAL-NO-OFFHOST-PROBE`, `ROUTER-IDENTITY-DRIFT` | static lint |
| `DOC-PORTS-VS-SS` | `hostops ports --host H --vault DIR` |
| `MONITOR-TARGET-LOOPBACK`, `MONITOR-NO-NOTIFICATION` | `hostops kuma --db SNAPSHOT --kuma-node H=IP [--node H=IP]` |
| `SYSTEMD-NO-ONFAILURE` | `hostops onfailure --host H` |
| `DOCKER-FALSE-ALIVE` | `hostops false-alive --host H` |
| `BOOT-ABRUPT-END-AUDIT` | `hostops boots --host H [--since DATE]` |
| `AUTOPILOT-LAST-PUBLISH` | `hostops autopilot-last --dir RUNS` (0 fresh, 2 stale or error, 1 unreadable) |
| `PUNKTFUNK-VDISPLAY-EMPTY-WORKSPACE` | `hostops vdisplay` |
| `MTU-BUDGET-PRECHECK` | `hostops mtu --need N --iface IF` |
| `BLOCKLIST-DOMAIN-VERIFY` | `hostops domains --file LIST` |
| `OPS-STATIC-PARITY-BUILD-AGE` | infrastructure audit and `hostops build-age --dir FE` |

---

## Document rules (`src/docrules/`)

One file per rule, each carrying its audit, mutation proof (`--self-test`) and reference (`stenio --explain <ID>`).
They run on any `--path` (a directory or one document) and stay silent where they have nothing to judge.

| Rule | Severity | Judges |
|---|---|---|
| `DOC-INCIDENT-REGISTER` | error | incident entries: four sections, a real mechanism, README row |
| `DOC-RULE-COUNT-DERIVED` | error | global rule numbering and typed rule counts |
| `DOC-NO-INLINE-STYLE` | error | `docs/*.html` of an app, under `--tag <app tag>` |
| `DOC-DELIVERABLE-CONTRACT-PARITY` | error / warn | declared line and column contract; table shape |
| `DOC-LIVE-CLAIM` | warn | undated "rcNN is live" sentences |
| `DOC-BIND-CLAIM` | warn | service bind address against the mirrored compose file |
| `DOC-RACI-CITATION` | error | matrix and spec documents: `file:line` citations, one A per row |
| `DOC-QUOTE-SOURCE-RESOLVES` | warn | quoted phrase at the cited line; ambiguous source names |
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

## English by default (`LANG-ENGLISH-REQUIRED`, `stenio language`)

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

## 📜 License

Licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)** — see [LICENSE](LICENSE).

For proprietary integrations, enterprise compliance, or sovereign deployments without copyleft requirements, contact **SUMÆNIMÁ** ([ceduardorodrig@gmail.com](mailto:ceduardorodrig@gmail.com)).

---

## 📬 Author & Community

- **Creator & Maintainer:** **Carlos Eduardo Rodrigues** ([@ceduardorodrig](https://github.com/ceduardorodrig))
- **Portfolio & Profile:** [ceduardorodrig](https://github.com/ceduardorodrig/ceduardorodrig)
- **Venture:** [Sumænimá](https://sumaenima.chimaera-heptatonic.ts.net)

---

🛡️ Human-in-the-Loop Agentic Engineering

Developed by Carlos Eduardo Rodrigues with AI coding agents.
Every change is verified by the deterministic quality gate StenioSentinel.
