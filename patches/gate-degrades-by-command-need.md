# Gate: degrade by what the command needs, and name the missing dependency

`gate-degrades-by-command-need.patch` changes the guard's own sources, so an agent cannot write
it: `GATE-TRUST` refuses every path under `src/gate/` (no grant lifts it). The change is carried
here as a patch for the owner to apply and review.

## What it fixes

A hub declaration that does not parse made the fail-closed hook refuse tool calls that have
nothing to do with the ledger, and the refusal blamed `GATE-PUBLISH` with the parser report buried
in a multi-line paragraph — a harness that keeps the first 400 characters of stderr lost the
cause. The gate does not need the ledger to judge a `chmod`, a document write or a test: only the
lease a published rule names.

## What changes

- `src/gate/degrade.rs` (new): the ledger's two dependencies (`hub configuration <path>`, the
  lease list), probed once per process, plus `say()`, which prints a diagnostic line once.
- `src/gate/mod.rs`: `decide` asks for a lease only when a rule that grants one matched; when the
  lease cannot be read the verdict is `cannot-decide` and the dependency travels with it. A rule
  that stands for itself still denies and still names itself. The hook prints
  `hub unavailable: <reason>` once for a command that proceeds, and refuses a lease command with
  `cannot decide <RULE>: ... missing dependency <dependency>: <reason>`.
- `src/gate/mod.rs` `check`: `--json` prints one document with `decision`, `rule`, `reason`,
  `dependency`; the text form names the dependency instead of a rule nobody broke.
- `src/gate/policy.rs`, `src/gate/mod.rs`: the host-file and exclusion diagnostics go through
  `say()`, so the same line is not repeated within one process.
- `tests/gate_hooks.rs`: an unparsable hub declaration allows `chmod 644 /tmp/x` with one warning,
  denies `git push --force` naming `GATE-HISTORY`, and stops `gh release create` naming the
  dependency; a second case checks the four JSON fields.
- `src/gate/selftest.rs`: the two `Decision` fixtures carry `dependency: None`, and a unit test
  holds `cannot_decide` to naming the dependency and never the owner's list.

## Verify

```sh
git apply --check patches/gate-degrades-by-command-need.patch
git apply patches/gate-degrades-by-command-need.patch
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --test gate_hooks
cargo test --lib gate::
stenio --diff
```

Then, with a broken declaration:

```sh
printf 'this is [ not toml ==\n' > /tmp/hub.toml
STENIO_HUB_CONFIG=/tmp/hub.toml stenio gate check --command 'chmod 644 /tmp/x'   # allow + one warning
STENIO_HUB_CONFIG=/tmp/hub.toml stenio gate check --command 'git push --force'   # deny GATE-HISTORY
STENIO_HUB_CONFIG=/tmp/hub.toml stenio gate check --json --command 'gh release create v9'
```

## Verification done before handing it over

`src/gate/degrade.rs` was compiled and unit-tested on its own against a stub of the ledger (two
tests: the parser report collapses to one line naming the file, and a long report is cut so its
head survives truncation). Every touched file was parsed and formatted with
`rustfmt --edition 2024`. The full build and `cargo test` were **not** run: both need the changed
files under `src/gate/`, and `GATE-TRUST` refuses any write to that path, in this checkout and in
any copy (`/tmp` included). The route around it was not taken.
