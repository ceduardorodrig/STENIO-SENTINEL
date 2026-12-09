---
tags: [meta, agents, governance, rust, engine]
pending: [GB-528]
---

# AGENTS.md — StenioSentinel Engine Governance Rules

This directory contains **StenioSentinel** (Rust engine; the version is `Cargo.toml`), the universal static verification, architectural enforcement, and health monitoring engine for the entire ecosystem.

When modifying any file in this repository, follow these mandatory governance rules:

**Language Tier:** A (Public OSS) — see [language-policy.md](../language-policy.md). All logs, CLI strings, documentation, and comments MUST be in English. As of v4.0.0, the engine is 100% native English (see [ROADMAP.md](ROADMAP.md)).

## 🦀 Rust Sovereignty & Architectural Laws

1. **PURE NATIVE RUST (RUST 2024):** All engine code must remain in high-performance native compiled Rust (`edition = "2024"`). Zero runtime Python dependencies (`ARCH-NO-PYTHON`).

2. **PROHIBITION OF UNWRAP/EXPECT IN PRODUCTION (`RUST-NO-UNWRAP`):**
   - In production code, both `.unwrap()` and `.expect()` cause unconditional runtime panics.
   - Replacing `.unwrap()` with `.expect()` is categorized as a bypass attempt and blocked.
   - All errors must be handled with `?`, `match`, or safe fallbacks (`unwrap_or_default()`).

3. **SCOPE ISOLATION (`ARCH-SCOPE-ISOLATION`):**
   - The engine architecture is strictly isolated. AI models are strictly prohibited from altering governance rules or engine internals to make tests pass during product work.

4. **SUB-MILLISECOND PERFORMANCE TARGET:**
   - Single-file checks must complete in under 5ms. Full ecosystem scans must execute in under 500ms using `rayon` multi-threading and regex pre-compilation.

5. **MANDATORY QUALITY GATE VERIFICATION (RULE 0):**
   - Always run `cargo check`, `cargo test`, and `stenio --diff` before concluding any turn.

## Context-aware rules (2026-10-07)

A `Rule` may declare an optional **context**, so a text pattern is not blindly applied to every file:

- `requires_pattern: Option<String>` — a second regex describing the context in which the rule keeps its **full severity** (e.g. a Rust file that is actually async: `async fn`, `.await`, `tokio::`, `async_std::`, `smol::`, `futures::`).
- `severity_without_requires: Option<Severity>` — severity used when the context does **not** match. `None` means "do not report"; `Some(Warning)` keeps the finding **visible** instead of dropping it silently (no silent gap).

Applied to **`RUST-ASYNC-SLEEP`**: `std::thread::sleep` is an **Error** in async code and only a **Warning** in synchronous code — so synchronous CLIs have a sanctioned path without `stenio-ignore` (which the homelab `AGENTS.md` forbids). The two fields are **engine-only**: they are *not* exposed in the `--learn` payload, so learned rules cannot carry artificial contexts.

> Residual, documented limitation: a **synchronous helper** (no async marker) called from async code stays a Warning rather than an Error — inherent to a per-file heuristic. Visibility is never lost.

## Compose hygiene coverage (`INFRA-COMPOSE-HEALTHCHECK`, 2026-10-07)

The `INFRA-COMPOSE-*` checks (YAML syntax, restart policy, **healthcheck presence**) live in `check_compose_file()` and are shared by `audit_infrastructure()` and `audit_compose_dir()`. The latter runs them over the **NAS mirror** of the hosts' composes (`/mnt/BACKUP/configs-homelab`), which the `homelab` scope merges into its infrastructure audit — the vault itself contains **no** compose files, so without the mirror the rules would never see a real service.

- The mirror scan skips `golden/` (duplicate copies) and only runs when the target is the **real vault layout** (an external `--path` does not drag the NAS in).
- `SEC-*` rules are deliberately **not** run on the mirror: it is captured content, not our authored tree.
- A service may declare the documented exception for **distroless** images instead of a healthcheck: `labels: {homelab.healthcheck: watchdog}` (covered by an external watchdog — the `dns-watchdog` crate in `MNEMOCINE-OPS/provisioning/`).

## Build paths resolved statically (`BUILD-PATH-EXISTS`, GB-193 — 2026-12-04)

`src/build_paths.rs` resolves every path a build would read and reports the ones that do not
exist, with `path:line`. `docker compose config`, `docker build --check` and even `docker build
--dry-run` accept a broken path; only the real build fails, usually mid-release.

- **Dockerfile `COPY`/`ADD`** — each source is resolved against the **build context**, never the
  Dockerfile's directory: the context comes from the compose service that builds it
  (`build.context`, `dockerfile`); with no compose declaration it is the Dockerfile's parent.
  A leading `/` and every `../` are stripped, as Docker does
  ([Dockerfile reference](https://docs.docker.com/reference/dockerfile/#copy)).
- **Compose** — `build.context`, `build.dockerfile` (relative to its context) and every relative
  bind mount of a **file** (`./conf/app.conf:/etc/app.conf` and the long `type: bind` form) are
  checked against the compose file's directory. A missing bind **directory** (`./logs`,
  `./models`) is a note: Docker creates it empty on first start, so it never fails the start.
- **Skipped with a note, never accused:** `COPY --from=` (another stage or image), a remote
  `ADD` URL, a source carrying a build variable (`${ARG}`), a wildcard (resolved through its
  literal directory prefix), an absolute host path, a named volume, `dockerfile_inline`, a
  remote build context, and a **variant** Dockerfile (`Dockerfile.umami`) that no compose build
  declares and whose sources resolve nowhere in the tree — an upstream recipe kept for
  reference, not ours to judge. The note is one line per file in the `Build Path Subsystem`
  section.
- **Generated paths are declared, not tolerated:** `build-path-allowlist.txt` at the audit root,
  one repository-relative prefix per line, `#` starts a comment.
- Runs in the `hub` and `homelab` scopes (`--tag infra`, `--only BUILD-PATH-EXISTS`); the read-only
  mirror and `golden/` copies are not walked, because their paths belong to the source host.

## DRY engine coverage (`ARCH-DRY-DUPLICATION`, v4.1 — 2026-10-09)

The DRY engine runs in **two layers** and grades severity (it never silences):

- **Line/token layer** (`src/dry.rs`) — every eligible language (`rs, ts, tsx, js, jsx, py, sh, css`): stable **FNV-1a** window hashing (replacing the non-stable `DefaultHasher`). A block made only of **declarative** lines (struct-field initializers / bare field shorthand) is **not reported**; a block that is **≥50% logic** is an `Error`, otherwise a `Warning`.
- **AST layer** (`src/dry_ast.rs`, Rust only) — `syn` fingerprints each statement subtree **formatting-invariantly** (identifiers/literals preserved for precision) and reports identical units shared by two or more files. Emitted as **`Warning` during rollout**; promote to `Error` after a fleet audit with zero false positives.

`run_quality_gate` blocks **only** on `Error` DRY findings; `Warning` findings are counted and surfaced without rejecting delivery.

See the vault runbook [`../stenio-troubleshooting.md`](../stenio-troubleshooting.md) §6 for the "single emission point" remediation recipe and the multi-language (Fase 4) decision.

## Shared helpers of the analysis tools (2026-12-04)

The graph, semantic, CI and release tools each carried a private copy of the same prologues; they
now call one implementation. A change to either side goes to the shared owner, never to a second
copy — the gate is what caught the duplicates in the first place:

| Repetition | Single owner |
|---|---|
| Vault corpus walk (the skipped folders live in one list; `.md` files only) | `vault::markdown_notes` — `graph.rs` and `semantic.rs` read it, so the graph and the index can never see a different corpus |
| Resolving one wikilink or relative `.md` link (edge, dedupe, broken link) | `graph::LinkSink::connect` |
| clap parse where `--help`/`--version` is a successful run | `util::parse_cli` (exit code from `util::usage_exit`) |
| `pre-release`/`verify-release` prologue (argv + the `[frappe]` config section) | `config::release_prologue` over `config::ReleaseArgs` |
| Rule-id prefixes a narrowed scope keeps | `selectors::scope_keeps` — `pipeline.rs` and `ci.rs` both read it |
| A GB-272 Cargo compile exclusion finding | `ci::exclusion_violation` |
| The `.sh` scripts a CI step calls, one level deep | `ci::scan_called_scripts` |

Measured with `stenio --gate --path .` on 2026-12-04: **80 findings before, 69 after**; every
finding that named `graph.rs`, `semantic.rs`, `compare_engines.rs`, `sweep.rs`, `ci.rs` or
`verify_release.rs` is gone and no new one appeared. Two of the 15 were echoes: a cross-file
finding is printed once, but a per-file tally that greps the whole line counts the duplicate target
too, so a slice's size is the finding's **left-hand path**, not every path the line mentions.

## Backlog traceability coverage (`DOC-BACKLOG-*`, v4.4.0 — 2026-10-12)

`src/backlog.rs` cross-checks the homelab backlog against the per-document
`pending: [HB-xxx]` frontmatter field, in **both** directions — the same "drift by
cross-reference" pattern as `DOC-SERVICE-UNINDEXED`. Since v4.4.0 the backlog is **two files**:
the **active queue** (`mnemocine/backlog.md`, states `open`/`in progress`/`blocked`) and the
**history** (`mnemocine/backlog-archive.md`, `resolved`/`discarded` with a date). An id lives
in exactly one of them; a closed item leaves the document's `pending:` list.

- **`DOC-BACKLOG-DRIFT`** — a `Ref` points to a missing document, an **active** item's
  document does not declare it, or a document declares an id the queue lacks (or declares an
  **archived** id).
  **Adaptive severity**: the drift inherits the item's severity — 🔴 is an `Error` (blocks
  `run_quality_gate` and `--scope homelab`), everything else stays a `Warning`.
- **`HOMELAB-BACKLOG-MALFORMED`** — a row missing its `Ref`, carrying an unknown severity or an
  invalid state, or a table with no recognizable header (a header-less table is **not** a silent
  "zero items" pass).
- **`HOMELAB-BACKLOG-LIFECYCLE`** — a closed item (`resolved`/`discarded`) with no closing date
  (`YYYY-MM-DD`).
- **`HOMELAB-BACKLOG-STATE`** — an id in **both** files, or a state that does not match its file
  (a closed state in the queue, an active state in the archive).
- **`DOC-BACKLOG-RECURRENCE`** — a `Recurrence` / `Recurred-by` pair that does not agree (a
  recurring item must point at an *archived* item, and that archived item must point back).

The **columns are read from the table header**, so the layout can grow (e.g. the `Recurrence`
column) with no engine change. The audit is inert when the scope has no mnemocine tree or no
adopted index. Three IDs are pinned as Guardian anchors in `src/guardian.rs`
(`DOC-BACKLOG-DRIFT`, `HOMELAB-BACKLOG-MALFORMED`, `HOMELAB-BACKLOG-LIFECYCLE`), so deleting
them trips the tamper alert. CLI: `stenio --backlog` (queue) and
`stenio --backlog --search <term>` (queue + archive). Runbook:
`mnemocine/guides/backlog-routine.md`.

## Tools catalog discovery (`--tools`, 2026-10-12)

`--tools` no longer assumes a fixed `provisioning/` layout. The catalog
(`install-homelab-tools.sh`) is resolved by, in order: the **`STENIO_TOOLS_CATALOG`**
environment variable (installer path, or the tools root that contains `scripts/`),
then a **bounded (depth ≤ 4), gitignore-aware discovery** of the installer anywhere
in the tree. The tools root is derived from the installer's location (its `scripts/`
parent). This lets the operational tooling live in a dedicated repository
(`MNEMOCINE-OPS`) — or move again — **without an engine change**.

`src/tools.rs` carries **no Guardian anchors**, so the change is tamper-neutral
(verified with `stenio --guardian`: 13 modules, zero tampering).

## Docker socket proxy coverage (`INFRA-COMPOSE-SOCKET-PROXY*`, v5.9.0 — 2026-12-04)

Nothing in the engine read a compose file for `POST` or for the port bind, so the fleet's
Docker socket proxies were audited by hand for months and the leak in `GET /containers/{id}/json`
went unseen (GB-323). Two rules now read the proxy's own compose, from the same
`check_compose_file()` materialization point as the other `INFRA-COMPOSE-*` checks — so they
also cover the NAS mirror (`audit_compose_dir()`):

- **`INFRA-COMPOSE-SOCKET-PROXY`** (**ERROR**, WARN in the read-only mirror) — a service that
  proxies the daemon (`docker-socket-proxy` image, or any service mounting
  `/var/run/docker.sock` and declaring `POST`/`EXEC`/`CONTAINERS`/`GET`) must keep
  `POST=0` and `EXEC=0`: tecnativa's `haproxy.cfg` denies every non-GET request unless
  `env(POST)` is truthy, and `EXEC` is a shell inside any container. The published port must be
  loopback (`127.0.0.0/8`, `::1`, `localhost`) or a tailnet address
  (`100.64.0.0/10`, `*.ts.net`) — a wildcard (`0.0.0.0`, `::`, no host IP) or a LAN address is
  a finding naming the bind. Under `network_mode: host` the image listens on `:2375` unless
  `BIND_CONFIG` says otherwise, so a host-networked proxy without a loopback/tailnet
  `BIND_CONFIG` is the wildcard.
- **`INFRA-COMPOSE-SOCKET-PROXY-INSPECT`** (**WARN**) — `POST=0` makes the proxy read-only, not
  safe: `GET /containers/{id}/json` is a read under `/containers` and returns `Config.Env`
  (`BORG_PASSPHRASE` on psicopompo, `MYSQL_ROOT_PASSWORD` on kuaray). The warning fires when
  `CONTAINERS=1`, `GET` is not `0`, and the bind is reachable from another machine. It is
  silent on a loopback-only bind, when no port is published, when `GET=0`, or when the compose
  declares the L7 guard in front with the label `homelab.socket-proxy.guard: <service>`.

Exemptions are data, not code: the guard label is read from the compose like
`homelab.restart-exempt` and `homelab.healthcheck`. No new dependency, no Guardian anchor.

## GPU unification coverage (`HOMELAB-GPU-UNIFIED`, v4.5.0 — 2026-10-12)

The RTX 5050 is a single, scarce device arbitrated by the `hl-infer` gateway (ADR-020, no
CPU fallback). Two independent audits now keep GPU work inside that gateway:

- **Static rule** (`src/infra.rs`) — `HOMELAB-GPU-UNIFIED`: a compose service that claims the
  GPU (`runtime: nvidia`, `gpus:`, `deploy` device reservations or `NVIDIA_VISIBLE_DEVICES`)
  must be a **registered consumer** of the gateway. It is emitted from `check_compose_file()`
  (the same single materialization point shared by `audit_infrastructure()` and
  `audit_compose_dir()`), so it also covers the NAS compose mirror. Severity is **Warning**
  during rollout — promote after a fleet audit with zero false positives.
- **Consumer allowlist is data, not code** — the fleet's known consumers live in
  `mnemocine/network/gpu-consumers.txt` (one per line, lowercase, `#` comments). The engine
  resolves it once per audit and falls back to a built-in list when the file is absent, so
  registering a new consumer is a **data edit** that never needs an engine change.
- **Live drift audit** (`src/gpu.rs`, surfaced through `--health`) — queries the gateway at
  `HL_INFER_URL` (default `http://127.0.0.1:9095`) for `/v1/ready`, `/v1/gpu/consumers` and
  `/v1/queue`, and reports who holds VRAM. Any process classified **`unmanaged`** (holding
  VRAM with no lease) becomes an audit error carrying its pid, name, MiB and a remediation
  pointer to `mnemocine/guides/gpu-centralization.md`. An absent gateway degrades to
  "at rest" and never fails the audit.

HTTP is reused from the existing Rust `xh` client via the shared
`crate::health::http_get_body` helper and parsed with the already-present `serde_json`; no new
dependency is introduced. `src/gpu.rs` and `src/infra.rs` carry **no new Guardian anchors**.

## Service naming coverage (`HOMELAB-NAMING-SERVICE`, v4.6.0 — 2026-10-13)

Every **Mnemocine infrastructure service** — a systemd unit (service or timer) — carries the
**`hl-`** prefix (canonized 2026-10-12; fleet migrated under HB-019). `src/infra.rs` enforces it
in `check_service_naming()`, called from the same systemd block that already runs
`INFRA-SYSTEMD-SYNTAX`, so a unit without the prefix is a `HOMELAB-NAMING-SERVICE` **Warning**
(rollout) wherever our own units are audited.

- **Exempt by design** (documented in `mnemocine/guides/ferramentas-de-operacao.md` § Service
  Naming Convention): template / instance units (`wol@<iface>`, `notify-backup-failure@<unit>`),
  SUMÆNIMÁ / Miracena products (`sae-*`, `sumaenima-*`, `miracena-*`) and host-tuning helpers
  (`tailscaled-wait`, `disable-acpi-spurious-wakeup`). The prefix lives on the **unit**, never on
  the binary — renaming is runtime-transparent to the executable and to port-based consumers.
- The check is gated by `code_debt`, so captured mirrors and upstream forks (whose units are not
  ours to rename) are never flagged, and `golden/` copies are skipped. The dynamic counterpart is
  `stenio --reconcile` (the service catalogue is the declaration it checks reality against).
- The live `MNEMOCINE-OPS/provisioning/systemd/` tree is clean: 70 `hl-*` units + the exempt
  `notify-backup-failure@.service`. `src/infra.rs` carries **no new Guardian anchors**.

## Port-view consistency (`HB-054`, v4.6.0 — 2026-10-13)

`health.rs::check_ports_health` no longer keeps a second, parallel port heuristic. It consumes the
`--ports` auditor's single source of truth — `ports::load_port_catalog()`,
`ports::load_port_exceptions()` (the §4 table parsed from `mnemocine/network/ports.md`) and
`ports::is_unauthorized_wildcard_bind()` — and only adds the two *uncatalogued* dispositions the
auditor renders inline (loopback, client/ephemeral range). The former hardcoded `2049`/`111`/
`20048` exemptions and the catalogue-text `tailscale0` heuristic are gone, so `--health` and
`--ports` can never disagree on the same live state.


## Backlog queues as data (`backlog-queues.toml`, 2026-10-30)

The canonical method is [`../backlog-method.md`](../backlog-method.md). `src/backlog.rs` audits **every queue declared in `backlog-queues.toml`** with one lifecycle model; the registry is embedded with `include_str!`, so the set of queues is versioned with the engine and reproducible from a clean build.

| Queue | Location | Prefix | Traced via `pending:` |
|---|---|---|---|
| Homelab | `mnemocine/backlog.md` | `HB-` | yes (bidirectional) |
| sumaenima | `<hub>/docs/backlog.md` (needs `app/`) | `SB-` | no |
| Miracena | `clients/miracena/backlog.md` | `MB-` | no |

- `audit_backlog()` audits the **linked** queues (homelab); `audit_product_queues()` audits the rest and is called from `audit_documentation()`, so it runs in the `hub`, `homelab` and `vault` scopes without duplicating messages.
- Product queues are checked for structure, lifecycle, state, recurrence and `Ref` resolution (`HOMELAB-BACKLOG-MALFORMED`, `-LIFECYCLE`, `-STATE`, `DOC-BACKLOG-RECURRENCE`, `DOC-BACKLOG-DRIFT`); the reverse document walk is skipped.
- Tables accept the English state words **or** the glyphs ⏳ 🏗 ⏸ ✅ ✗, the severities 🔴🟠🟡🟢🔵💡 and Portuguese header synonyms. Columns are resolved from the header.
- **CLI:** `stenio --backlog [--search <term>]` covers all queues found under `--path`; `stenio --backlog-new <PREFIX> --path <dir> [--backlog-name N]` scaffolds a queue from `templates/backlog*.md.tpl` (refuses to overwrite or to reuse a prefix).
- **Adding a queue:** scaffold it, append it to `backlog-queues.toml`, rebuild, run `stenio --guardian`. Tests guard the registry (parses, unique prefixes, only `HB-` linked) and the scaffolder (a fresh queue audits clean; never overwrites).
- Rule ids keep their `HOMELAB-` prefix for compatibility (Guardian anchors); they apply to every queue.
- Authorization: extending the engine was explicitly authorized by the owner on 2026-10-30 (`ARCH-SCOPE-ISOLATION` otherwise forbids engine edits during product work).


## Release 4.41.0 (GB-287, GB-298, GB-273, GB-035, GB-196)

### `CODE-NO-PORTUGUESE-COMMENTS`: wide tier precision, recall and ERROR (GB-287)

The narrow detector still decides `DOC-LANGUAGE-EN`; for source comments the wide detector
(`comments.rs::detect_portuguese`) decides and **every hit is an ERROR**.

- Precision: a wide function word counts once per comment (`pop que, push que`); all-caps tokens of
  up to four letters (`DOS`, `DAS`, `ELE`) and capitalised tokens after the first word are not
  signals; `de`/`da`/`em` count once each; `de facto`, `de jure`, `de novo` are loanwords.
- Recall: before a Title Case word or acronym a preposition counts only next to a standalone
  Portuguese function word (`Deploy da API para`); a `de X de Y` chain inside one clause counts on
  its own (`Filtro de Tipo de Carta`; `em ... em` alone does not); an all-caps word of five or more
  letters is emphasis (`SEMPRE`).
- Measured 2026-11-25 against 4.40.0: SUMAENIMA-HUB `f7b964a` (scope `hub`) 42 of 42 hits kept;
  1568 third-party crates: 17 wide hits become 0, no new hit; MNEMOCINE-CONFIGS (scope `all`) 8 of
  249 wide hits lost and 1 gained.
- Known limits: an English comment with a name chain (`Maria da Silva de Souza`) is flagged; the
  narrow detector still flags some lines of bare URLs (`com` twice), as 4.40.0 does.

### `compare-engines` covers CI branches (GB-298)

Run `stenio compare-engines` before every release: it now compares each non-default branch the
workflows trigger on. Branch filters are read from the default branch and from every branch selected
through them. A branch without a workflow of its own is listed as `NOCI`
(`macrokey-driver@feat/media-keys`, a merged branch, 2026-11-25).

### `--guardian` fails on a tamper alert (GB-035)

`--guardian` exits 1 on any alert, with or without `--strict`, so the CI, release and
`release-engine` `integrity` steps can now fail. It audits `--path`, else the checkout the binary
was built from: a checkout on another branch than the binary reports false alerts. Pinned by
`tests/guardian_exit.rs`.

### `FRAPPE-RELEASE-TAG-BEFORE-REHEARSAL` finds the real run (GB-196)

The first line naming `rehearse.sh` was the `scp` that copies it, so a tag push between the copy
and the run was silent. Still a WARNING.

### `UWSM-APP-EXEC` (GB-273)

Host-only WARNING (it runs only while `wayland-wm@hyprland.desktop.service` is active). Covered by
unit tests in `homelab.rs` and `gaming.rs`.

## Release 4.42.0 (wave 1, PRs #2 to #9)

Each rule is listed in the `README.md` catalog and answers `stenio --explain <RULE_ID>`.

- Backlog: safe row close (`stenio backlog close`) and queue integrity rules (#2).
- Shell, lockfile and harness self-gates, `binary-parity`, `drift`, `preflight` on the engine (#3).
- Frappe desk, UI and i18n rules (#4); permission and security rules (#5); release, rehearsal,
  test and patch rules (#7).
- Secret and environment gates and their subcommands (#6).
- Host and operations lints (`stenio hostops`) (#8).
- Document rules in `src/docrules/` (#9).

Known at release time (measured 2026-11-27 against 4.41.0): SUMAENIMA-HUB `--scope hub --strict`
gains 13 `DEPLOY-SUCCESS-AFTER-WARN` / `SH-DEPLOY-CONVERGENCE` errors; the fix belongs to that
repository. `compare-engines` does not count `--scope frappe` errors (their output is `ERROR [..]`),
so compare that scope by exit code.

## Release 4.43.0 (promotions)

- `DOC-PDF-COVERS-SOURCE` is an ERROR; `DOC-RESEARCH-CITE-CURRENT` is an ERROR without URL or
  date and a WARNING when the date is older than 180 days.
- `SOCKET-NO-AFTER-NETWORK` and `BACKUP-ARTIFACT-VERIFY` keep ERROR in the aggregate homelab scope.
  Mirrored repository checkouts (`<host>/homelab/…`) stay WARNING there: the repository's own scan
  is the authority.
- `I18N-NO-UNTRANSLATED-INTERPOLATION` is an ERROR. `FRAPPE-FIELDNAME-COLLIDES-WITH-PROPERTY` is an
  ERROR in every tier; a DocField-property name can be declared with a reason in
  `fieldname-shadow-allowlist.txt`, and a dead or reasonless entry is an ERROR.

## Shared work ledger (`src/hub/`)

`stenio hub` and the `hub_*` stdio MCP tools. Invariants a change must keep:

- One live holder per resource is enforced by the unique index `claims_one_holder`, nothing else;
  fences come from one counter and only grow; a hand-back needs the newest fence of its row.
- Every state change appends one event inside the same write transaction; `hub audit` replays the
  events and compares them with the tables, so a new column that carries state needs its event.
- Fail closed: any database error is exit 3 and nothing is assumed. Unknown quota is never 0%.
- `hub answer` is command line only. The ledger tools exist on the stdio transport only.
- `Faults` (the deliberate defects) is settable only from code; `--self-test` proves that the
  exclusivity and fence checks turn red when their mechanism is removed.
- Paths, accounts, quota commands and limits come from the environment, discovery or
  `src/hub/defaults.toml`, never from a constant naming a host.

Acceptance tests: `tests/hub_ledger.rs` (design A1 to A18).

## Release 4.44.0 (English by default)

- `LANG-ENGLISH-REQUIRED` is an ERROR in every scope, `--gate`, `--scope frappe` and the MCP
  tools: new or changed Portuguese in documents, comments, log/CLI strings, JSON descriptions, file
  names, commit messages and pull request text.
- Existing text is debt: the `[language] baseline` ledger, or in a git tree without one, what was
  committed before 2026-11-27T12:00:00Z or is on the default branch.
- `stenio language` reports the ledger, claims the next translation batch and verifies it.
- Known limits: hidden folders and files over 1 MB are not read; a shallow CI checkout without a
  ledger has no history to compare with; code fences, quoted spans and blockquotes are not judged.

## Release 4.45.0 (HTTP MCP transport security)

- `--mcp-host` defaults to `127.0.0.1` and an unparseable value stops the start.
- `Host` and `Origin` are validated (403) and no CORS header is sent. A server bound to
  `0.0.0.0` needs `STENIO_MCP_ALLOWED_HOSTS` or remote clients are refused.
- `STENIO_MCP_TOKEN` enables bearer authentication; without it a non-loopback bind warns and is
  not authenticated.
- The image runs as UID 1000. Pinned by `tests/mcp_http.rs`.
- Known limits: the transport still has the legacy HTTP+SSE shape, and MCP path arguments are not
  confined to the served tree.

## Release 4.47.0 (ledger friction, publication and deploy guards)

- `opportunity add --queue <P>` writes any registered queue under its claim; `--json`; a dry run
  reports the refusal of the real run.
- `backlog_write` events carry the row ids and file hashes; a fence without a row is handed back
  without `--row`; `claim --path` binds a backlog claim to one queue directory; a voluntary
  release records `lease_until`, only an expiry records `expired_at`.
- A claim of new work reads the declared quota source of the account when no fresh sample exists;
  `claude-code` and `opencode` have a declared account.
- `DOC-PUBLISH-OPEN-WEAKNESS`: published queue directories (`published = true`). It blocks a
  publication only where the gate runs with `--strict`.
- `OPS-STATIC-PARITY` advises `--deploy front` only for a build that is not older than production
  nor than its sources; `--deploy front|sync` refuses otherwise, also when an age is unknown.
- A tree whose git history cannot be read is judged by an enclosing `[language]` ledger.
- Known limits: the deploy age is the file time of `dist/index.html`, so a rebuild of an old
  checkout looks new; no harness hook renews leases; no Claude status line feeds the quota.

## Release 4.46.0 (shared work ledger, first release)

- `stenio hub` and the stdio MCP tools `hub_*`, `stenio_quota`, `stenio_backlog`; every MCP tool
  result carries `isError`.
- `backlog close` and `opportunity add` lock the queue directories and honour
  `backlog:<prefix>:write`.
- Known limits: one host and one Unix user (edits are detected, not prevented); no proof replay,
  signed grants, worker sandbox or remote ledger; the HTTP server has no ledger tools; a quota
  sample older than five minutes counts as unknown until `hub quota refresh`.

## Unreleased (GB-496): the gate blocks only what cannot be undone (owner decision, 2026-11-29)

The owner approved, verbatim in Portuguese: "ta aprovada sua sugestao! continue." The approved
proposal: the gate blocks only what cannot be undone; everything else proceeds and is recorded.
Still denied, unchanged: deleting or purging data, backups, snapshots, volumes or cloud files;
backup or sync jobs that delete; formatting or repartitioning storage; printing or writing secrets;
force push and history rewrite; production deploy, publish, release or tag push without the
existing claim or grant; reboot and power off; database drop or truncate; declared host exclusions.

- `hub merge` (CHANGE 1): a pull request whose checks the engine verified green on the exact head
  now merges whatever ordinary files it changes — tests, scripts, ordinary CI jobs, code ownership,
  git hooks. A waiting owner question about that pull request (or its row) no longer refuses: the
  merge proceeds and the question is recorded in the merge record (`stenio hub merges` shows it as
  a warning). Still refused for self-merge: a change to the protections themselves — the gate
  (`src/gate/`), the sandbox (`src/isolate/`, `scripts/agent-hooks/`, `scripts/agent-harness/`, the
  ledger hooks and guard, the harness hook and consent files), the merge verifier
  (`src/hub/merge.rs`), the grant verifier (`src/hub/grant.rs`, `src/hub/signers.rs`) or the
  owner's recorded approvals (`src/hub/owner.rs`) — the engine's `.stenio*` check configuration, and
  the workflow that provides the checks the verifier relies on (the base branch workflow that must
  run for every pull request). Also unchanged: a repository without checks, a pending or skipped
  result, a deploy branch and an unchecked head stay refused; `gh pr merge`, the merge API and
  pushes to `main`/`master` stay denied (GATE-MERGE) and point to `hub merge`; the owner's
  recorded approval of the exact head still accepts a protected change.
- Gate settings files (CHANGE 2): editing the Stenio operational settings — the hub client address
  file `~/.config/stenio/hub-remote.toml`, `memory.toml`, `dispatch.toml`, `digest.toml` — is
  allowed and recorded (verdict `allow` plus a note naming the file, in the chained audit record).
  Their removal, moving away and permission changes stay denied, as do gate policy files
  (`gate.toml`, `exclusions.toml`), hooks, harness permission and consent files, signer files and
  `run.toml`: changing those still needs the owner's grant or the existing owner override. A host
  `gate.toml` cannot widen the settings list (it can only add protections).
- Proof: every relaxed rule has a case that still refuses and a mutation proof — the merge
  self-test shows a copy of the protections with any single entry removed lets its file through
  (so each refusal is owed to its entry) and an empty checks list lets the checks workflow
  through; the gate self-test shows a widened settings list lets `run.toml` through. The good
  fixtures prove what now merges: a test, a CI script, an ordinary path-filtered workflow,
  code ownership, a renamed git hook, and a questioned pull request whose warning is recorded.
- Known limits, unchanged: green tests prove only what they test (read the change; the mandatory
  checks workflow cannot be edited by the pull request itself, but the scripts it calls can);
  the engine cannot see a tool outside GitHub that pulls a branch; the gate reads text only.

## Network profile per queue (`stenio run`, 2026-11-29; claim gate 2026-11-30)

A sandboxed run gets its network from the queue of the row it works, so infrastructure work can
reach an internal endpoint without opening the internal network to code work. The profile is a
consequence of a live ledger claim, not of the text of `--row`:

- The registry (`backlog-queues.toml`) carries `network` per queue: `"code"` (default) or
  `"infrastructure"`. Only the homelab queue (`HB-`) is infrastructure. `src/backlog.rs`
  answers `network_profile(row)`; the profile follows the row id, and no row (or an id of no
  queue) is `code`.
- The infrastructure profile needs a row that exists and is **open** in an active queue under the
  run's queue root, and a **live ledger claim** on it. `net::grant()` refuses `--no-ledger`, a
  missing row and a row in the archive before anything starts; after `join`, `live_row_claim()`
  reads `hub status` and refuses a claim that is not live for this worker and fence. The probe is
  not a bypass: it builds a throwaway queue and ledger, claims a real open row there, and proves
  the normal path. A claim of a row of another queue is refused by the supervisor
  (`broker::vet_claim`), so an infrastructure run cannot carry its reach into code work.
- `~/.config/stenio/run.toml` carries two different declarations and they must not be mixed:
  `local_endpoints` are the model endpoints the harness needs and every profile reaches (the
  shipped policy); `[[internal_endpoint]]` is `host` (an IP, never a name), `port` and
  `read_only` (default true), and only an infrastructure run reaches it. With none declared the
  two profiles produce the same filter and the same relays — a queue flag alone widens nothing.
- `net::reach()` is the single decision point: it returns the addresses the packet filter
  accepts and the endpoints the supervisor relays on the sandbox loopback (a loopback endpoint
  of the host is never the loopback of the sandbox). Read-only endpoints are relayed and
  filtered by `proxy::relay_read_only` — plain HTTP `GET`/`HEAD`/`OPTIONS`, no announced body, no
  protocol upgrade — and every request is an audit event (`read_only_endpoint`). A writable
  declared endpoint needs `read_only = false`; an address outside the host loopback also needs
  `--net public`.
- A read-only declaration on a public address is **refused** (`net::read_only_public`), because
  the packet filter accepts public destinations and the sandbox would reach it directly, in front
  of the relay. Loopback and the ranges the filter already refuses are safe; a public endpoint
  the owner really wants is declared writable and named explicitly.
- Fail closed: a host name, a port of 0, a privileged relay port (below 1024), two relayed
  endpoints on one port, one address declared both read-only and writable, a public read-only
  declaration, or an infrastructure row without the ledger or without an open row refuses the
  run. Declarations are never applied on the `code` profile or with `--net none`; a `run.toml`
  that does not parse refuses every run.
- The profile is fixed for the life of a run. A run that releases its row keeps the network until
  it ends; a claim of another queue is refused, so the reach cannot be mixed into unrelated
  work.
- Proof: `stenio run probe` builds a temporary queue and ledger, declares its own canary endpoint
  in a temporary home, and works an open row of the infrastructure queue: the read passes, the
  write is refused (405), every other internal target stays closed, a code run cannot reach the
  canary, a run without the ledger is refused, a read-only public declaration is refused, and a
  claim of another queue is refused from inside. Offline cases in `src/isolate/selftest.rs`
  (`isolate-net-*`, `isolate-queue-network-profile`, `isolate-run-infrastructure-needs-open-row`,
  `isolate-live-row-claim-page`, `isolate-broker-claim-queue-profile`),
  `tests/run_network.rs` and `src/isolate/proxy.rs` (a live relay) run under `cargo test`.
  `src/isolate/` carries no Guardian anchors.

## Unreleased (GB-510): owner actions from the workstation

`stenio hub approve-merge` runs at the owner's terminal on the workstation when a ledger server is
declared: the local `gh` reads each pull request head and its files, the owner confirms, and only
the pinned approvals are sent (`merge_approve`) to the ledger host. The host records them with
`via = "workstation"` and needs no `gh`, forge login or forge token. `answer`, `reset-attempts`,
`quota override`, `dismiss` and the grant commands use the same owner client token. Every owner
command is refused inside an agent session or without an interactive terminal, on the remote path
as well as the local one; the mutation proofs are in `src/hub/owner_test.rs` and
`tests/hub_remote.rs`.

## Unreleased (GB-317): a network call with no time bound

`INFRA-NET-NO-TIMEOUT` (WARNING during rollout) lives in `src/shell.rs` (`net_findings`,
`unit_check`) and is registered in `shell::IDS`, so it runs with `--tag shell` and with any
`--path`. It judges `curl`, `xh`, `wget`, `ssh` and `tailscale ssh` in shell scripts and in a
unit's `ExecStart=`:

- Bound: `timeout N` in front (also `timeout -k N M`), `--max-time`/`-m` for curl,
  `--timeout`/`-t` for xh, `--timeout`/`-T`/`--read-timeout` for wget, `-o ConnectTimeout=N`
  for ssh, or an option bag (`CURL=(-s -m 25 …)` with `curl "${CURL[@]}"`). `--connect-timeout`
  alone does not count: it bounds the handshake, not a transfer that stalls afterwards.
- Declared exception: `# net-timeout-exempt: <reason>` on the call's line or alone on the line
  above it. A marker with no reason silences nothing, the same rule `[[ci.parity_exclude]]` and
  `homelab.restart-exempt` follow.
- `ExecStart=` is joined across continuations, so a bound written on the second physical line
  counts; `TimeoutStartSec` is unlimited when the unit declares none.
- Motivation: the ntfy publisher's `curl`, the `xh` poll and the Kuma dump's `tailscale ssh` each
  hung in the fleet (guide `notification-load-reduction.md` §F9, HB-150). Measured on
  psicopompo 2026-12-04: the three pre-fix lines fire; the shipped, bounded versions are silent;
  `scripts/sync-opencode-go-models.sh` (an unbounded `xh`) and
  `scripts/agent-harness/push-host.sh` (`ssh` without `ConnectTimeout`) are the first real
  findings of the rollout.

## Unreleased (GB-513): the spec approval gate

A row opts in to the gate only by carrying the explicit `requires_spec` metadata token in its
backlog row; routine rows gain no step. `requires_spec` alone names `specs/<ID>.md` inside the
queue directory, and `requires_spec=<path>` (or `requires_spec: <path>`) names another file
relative to that directory or an absolute path.

- `stenio hub spec draft --row <ID>` records `spec.drafted` with the exact spec SHA-256 and size;
  `stenio hub spec approve --row <ID>` records `spec.approved` with the same pin.
- `stenio hub claim` judges only a marked row. It hashes the spec as it is now and refuses with
  `spec_unapproved` unless the newest approval carries that same SHA-256. Editing an approved
  spec therefore invalidates the approval; approving the new content opens the row again. A
  missing or empty spec is `spec_missing` / `spec_empty`, never an approval.
- `stenio hub receipt` gains `--stage`, `--verdict` and `--spec`: the payload records the Goldfish
  review stage and its verdict, and `spec_sha256` pins the receipt to the spec when one is given
  or the marked row names one. `stenio hub spec status` prints the current hash, the newest draft
  and approval, and the newest receipt of each stage.
- The queue root comes from the vault of the open run, the current tree, or the one vault on
  which every open run agrees; the served ledger uses its own working directory. Without a
  readable queue root no marker is judged — the engine never guesses a root.
- Proof: `tests/hub_spec.rs` claims a routine row with no spec step, refuses the marked row before
  approval, records a staged receipt, edits the approved spec and proves both the stale
  `spec_unapproved` refusal and the re-approval that opens the row. `src/hub/spec.rs` carries the
  marker, hash and gate unit tests.
