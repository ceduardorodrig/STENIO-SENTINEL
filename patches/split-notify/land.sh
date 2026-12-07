#!/usr/bin/env bash
# Lands the ntfy-topic split. The four source files under src/hub and src/gate are GATE-TRUST
# anchors: no agent may write them, and no grant lifts that. This is the owner's half.
#
#   bash patches/split-notify/land.sh
#
# It applies the patch, proves the formatting and runs the engine's unit suite. The version bump is
# not part of it: the change is behaviour, not a release, and the tag belongs to release-engine.
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo=$(git -C "$here" rev-parse --show-toplevel)
cd "$repo"

patch="$here/split-notify.patch"
if ! git apply --check "$patch"; then
  echo "refused: $patch does not apply to this tree; nothing changed" >&2
  exit 1
fi
git apply "$patch"
echo "applied $patch"

cargo fmt --check
TMPDIR=/tmp cargo test --locked --no-fail-fast --bin stenio

echo
echo "landed. rollback:"
echo "  git checkout -- README.md src/ && rm -f src/gate/doctor.rs src/gate/split.rs"
echo
echo "next, on each host that verifies grants, as root (the topic file is 0600 and stays out of git):"
echo "  stenio gate split-notify --from /etc/stenio/owner-signers.toml --to /etc/stenio/owner-signers.notify"
echo "  stenio gate doctor            # 0644 is now safe: the file carries no inline topic"
