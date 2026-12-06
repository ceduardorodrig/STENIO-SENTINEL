# Gate audit: the remote anchor, wired into the gate itself

`gate-audit-remote-anchor.patch` changes the gate's own sources (`src/gate/audit.rs`,
`src/gate/mod.rs`) and the sandbox guard of `src/main.rs`, so an agent cannot write it: `GATE-TRUST`
refuses every path under `src/gate/` (no grant lifts it). The change is carried here as a patch for
the owner to apply and review. `gate-audit-remote-anchor.land.sh` applies it and runs the checks.

## What it changes

- `src/gate/audit.rs`: `append` keeps its signature and delegates to a new `append_written`, which
  returns the entry it wrote (`Written { path, entry }`) — the caller that must forward it needs
  the entry as it was hashed, not a re-read of the file. `digest` delegates to
  `hub::gate_audit::entry_hash`, so the local line and the forwarded copy have one hash rule and
  cannot disagree about what a hash means.
- `src/gate/mod.rs`: `mod audit` becomes `pub(crate) mod audit`; `append_forwarded` writes the
  entry, then sends it to the declared ledger server, and records a failed send as a local
  `forward_failed` entry with the reason. `record()` and `owner_override()` both go through it, so
  every gate entry is forwarded, and neither path can fail the gate call.
- `src/gate/mod.rs`: `stenio gate audit` — the command the PR ships as `stenio gate-audit` — with
  `--since`, `--dir`, `--show`, `--remote`, `--verify-chain`, `--compare`, `--forward`, delegating
  to `hub::gate_audit::run` (one implementation, two spellings).
- `src/main.rs`: `gate audit` is as host-bound as `gate report` inside a sandbox: refused.

## Why this is the patch and not the PR

Everything the anchor needs on the ledger side — the `gate_audit_forward` and `gate_audit_stream`
operations, the server-side chain, `--verify-chain`, `--compare`, `--forward` and their tests — is
in the PR, in `src/hub/gate_audit.rs` and `src/hub/server.rs`. Only the two call sites inside the
gate's own writer (write, then send) and the CLI spelling live here, because those are the files an
audit an agent can edit would not be an audit.

## Verify

```sh
patches/gate-audit-remote-anchor.land.sh --check   # applies cleanly, writes nothing
patches/gate-audit-remote-anchor.land.sh           # applies, then fmt, clippy, tests, stenio --diff
```

## Verification done before handing it over

- The patch applies to the merge of this PR (`git apply --check`) and `cargo fmt --check` passes on
  the patched files (`rustfmt --edition 2024 --config skip_children=true`).
- The patched tree **compiles**: the three files were applied to a copy of the same sources at a
  path outside the engine (`/tmp/gc/sources/…`, which is not a `src/gate` component and so is not
  an anchor path), and `cargo check` and `cargo clippy --all-targets` were run there: no error and
  no diagnostic from the patched files. The engine's own `src/gate/` was never written.
- The PR's own tests pass without the patch: `cargo test --bin stenio gate_audit` → 4 passed.

## What it does not do

It does not lift `GATE-TRUST`, and nothing in it is a reason by itself to do so. It makes the local
record checkable against a copy the local side cannot rewrite alone; with forwarding on and the
remote chain intact, an entry that disappears or changes locally is visible
(`stenio gate audit --compare`). A gate call that never happened still leaves nothing to compare.
