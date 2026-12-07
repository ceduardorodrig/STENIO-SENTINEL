#!/usr/bin/env bash
# Land the remote anchor of the gate audit record: the part of the change that lives under
# src/gate/ and the sandbox guard of src/main.rs. `GATE-TRUST` refuses an agent those paths, so
# they travel as a patch the owner applies by hand. Run it from anywhere; it works in this repo.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd "$here/.." && pwd)
cd "$repo"

if [ -n "$(git status --porcelain -- src/gate src/main.rs)" ]; then
    echo "refused: src/gate or src/main.rs already has changes; land this on a clean tree" >&2
    exit 1
fi

echo "== checking the patch"
git apply --check "$here/gate-audit-remote-anchor.patch"

if [ "${1:-}" = "--check" ]; then
    echo "ok: the patch applies and nothing was written"
    exit 0
fi

echo "== applying the patch"
git apply "$here/gate-audit-remote-anchor.patch"

echo "== formatting"
cargo fmt --check

echo "== clippy"
cargo clippy --all-targets -- -D warnings

echo "== the anchor's tests"
cargo test --bin stenio gate_audit

echo "== the gate audit on the merged tree"
cargo test --bin stenio gate

echo "== stenio --diff"
stenio --diff

echo
echo "landed. \`stenio gate audit --remote --since 24h\` is now the same command as"
echo "\`stenio gate-audit --remote --since 24h\`, and every gate entry forwards as it is written"
echo "when a ledger server is declared."
