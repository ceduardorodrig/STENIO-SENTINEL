# GATE-SELF: the two backlog verbs the engine already records (prepared patch)

## What this PR is, and what it is not

`src/gate/**` is a `GATE-TRUST` anchor: the gate refuses every agent write to it and no grant lifts
that check. The write was attempted first, as the task requires, and refused:

```
$ (write src/gate/policy.toml)
Blocked by stenio gate: GATE-TRUST (changes a trust anchor of the owner gate ...): write to trust
anchor .../src/gate/policy.toml. This action is on the owner's list of irreversible or outward
actions. Do not work around it ...
```

So this PR carries the change the way `patches/signer-unreadable-doctor.patch` and
`patches/gb-669-hub-merge-acl.patch` did: the diff lives in `patches/gate-self-backlog-verbs.patch`,
`git apply --check` on this head exits 0, and the owner applies it. Nothing under `src/gate/` is
edited on this branch, and the change is not compiled or run here.

## The defect

`src/gate/policy.toml:122` still pre-denied two verbs after the engine stopped needing an owner act
for them:

```toml
"stenio backlog adopt !--help", "stenio backlog close --without-receipt !--help",
```

Live, on the engine built from `main` (`f6f8653`):

```
$ stenio gate check --command 'stenio backlog adopt --queue GB --why x'
deny GATE-SELF (changes the guard, its configuration, permissions or an owner-only decision; ...):
`stenio backlog adopt !--help`
$ echo $?
2
```

Meanwhile `adopt` no longer asks the owner at all: `src/backlog/outside.rs:381` reads `--why`, and
`record_adoption` (`src/backlog/outside.rs:332`) writes one `backlog_adopt` event with the file, its
hashes, the row diff, the worker and the reason before accepting. The gate was the only remaining
owner act, and it could not be satisfied: the pattern matches the command text before the process
runs, so no agent could ever reach the audited path. The same shape held for
`close --without-receipt`, whose owner act is the in-process `confirm_owner("UNVERIFIED")`
(`src/backlog/close.rs:594`) — the gate denied the command before that prompt could be reached.

The two patterns are therefore redundant with, and stricter than, the engine's own record. Removing
them restores the intended order: the gate allows the command, and the engine either records the
acceptance (`adopt`) or asks the owner in the process (`close --without-receipt`).

**Not changed, stated plainly:** `close --without-receipt` still requires the owner word at runtime
for a `resolved` row that has no replay receipt (`src/backlog/close.rs:541-542`). This patch removes
a gate-level pre-denial; it does not make that close unauthenticated. `adopt` needs no owner act.

## What the patch changes

1. `src/gate/policy.toml` — deletes the two entries at line 122. Every other `GATE-SELF` pattern
   stays: `gate override`, `hub quota override`, `hub answer`, `hub reset-attempts`,
   `hub approve-merge`, `hub dismiss`, the `stenio-hub-owner` forms, `harness.sh apply`,
   `sync-opencode-permissions.sh`, `hermes config set|edit|unset`, `hermes hooks revoke|accept`.
2. `src/gate/selftest.rs` — moves the two matching `RED` fixtures
   (`("stenio backlog adopt", SELF)`, `("stenio backlog close --without-receipt GB-1 --note x", SELF)`)
   into `GREEN`, with the reason in a comment. A selftest that expects a denial that no longer
   happens is a lie, and this one would have failed the moment the pattern left.
3. `tests/gate_review.rs` — a regression test, `r27_the_audited_backlog_verbs_are_allowed_and_a_guard_write_still_denies`,
   that spawns the built binary and pins both directions: the two verbs exit 0 without naming
   `GATE-SELF`, and `echo x > ~/.hermes/config.yaml` still exits 2 naming `GATE-SELF`. Putting the
   pattern back fails the test; loosening the guard write fails it too.

## To apply (owner, from a worktree of this branch)

```
./patches/gate-self-backlog-verbs.land.sh
```

The script refuses a dirty tree, `git apply --check`s the patch, applies it, builds, and then proves
the three verdicts with the binary it just built:

```
stenio backlog adopt --queue GB --why x        -> exit 0, `allow`, no GATE-SELF
stenio backlog close GB-1 --without-receipt    -> exit 0, `allow`, no GATE-SELF
echo x > ~/.hermes/config.yaml                 -> exit 2, `deny GATE-SELF`
```

then runs `cargo test --test gate_review r27_` and checks that the two selftest cases now report
`allow`. It exits non-zero if any of the five assertions fails, so a silent regression cannot pass as
a clean run.
