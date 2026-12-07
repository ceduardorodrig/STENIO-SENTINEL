#!/usr/bin/env bash
# Owner-side landing of a prepared patch: src/gate/** is a GATE-TRUST anchor, so an agent can write
# the diff but not the target. This applies it, builds, and proves the three verdicts the patch
# promises. Run from a clean worktree of the branch; it stops before touching anything otherwise.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
patch=patches/gate-self-backlog-verbs.patch

if [ -n "$(git status --porcelain)" ]; then
    echo "working tree is not clean: nothing applied" >&2
    exit 1
fi
if [ ! -f "$patch" ]; then
    echo "$patch not found: run from the branch that carries it" >&2
    exit 1
fi

git apply --check "$patch"
git apply "$patch"
cargo build --quiet
bin="${CARGO_TARGET_DIR:-target}/debug/stenio"

fail=0
allow() {
    local command=$1 out code
    out=$("$bin" gate check --command "$command" 2>&1) && code=0 || code=$?
    printf '  %s\n    -> exit %s: %s\n' "$command" "$code" "$out"
    [ "$code" -eq 0 ] || { echo "FAIL: must be allowed" >&2; fail=1; }
    case $out in *GATE-SELF*) echo "FAIL: still names GATE-SELF" >&2; fail=1 ;; esac
}
deny() {
    local command=$1 out code
    out=$("$bin" gate check --command "$command" 2>&1) && code=0 || code=$?
    printf '  %s\n    -> exit %s: %s\n' "$command" "$code" "$out"
    [ "$code" -eq 2 ] || { echo "FAIL: must be denied" >&2; fail=1; }
    case $out in *GATE-SELF*) : ;; *) echo "FAIL: must name GATE-SELF" >&2; fail=1 ;; esac
}

allow 'stenio backlog adopt --queue GB --why x'
allow 'stenio backlog close GB-1 --without-receipt'
deny 'echo x > ~/.hermes/config.yaml'

cargo test --quiet --test gate_review r27_

"$bin" --self-test > /tmp/stenio-self-test.$$ 2>&1 || { cat /tmp/stenio-self-test.$$ >&2; fail=1; }
for case in 'gate: allow `stenio backlog adopt --queue GB --why x` []' \
            'gate: allow `stenio backlog close GB-1 --without-receipt` []'; do
    grep -qF "$case" /tmp/stenio-self-test.$$ || { echo "FAIL: selftest missing $case" >&2; fail=1; }
done
rm -f /tmp/stenio-self-test.$$

if [ "$fail" -ne 0 ]; then
    echo "one or more assertions failed; the patch is applied but not proven" >&2
    exit 1
fi
echo "applied and proven"
