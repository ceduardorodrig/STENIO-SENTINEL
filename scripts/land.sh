#!/usr/bin/env bash
# The one command a rule batch runs before it opens its PR (GB-772).
#
# A rule, a dispatch arm or a policy pattern enters the tree with two shared catalogues:
# `src/registry.rs` (`IDS`) and `src/cli_help.rs` (`SUBCOMMANDS`). Eight builders editing them at
# once is how a branch goes red for a missing entry that nobody wrote. This refuses the diff
# before the commit exists, naming each missing entry and the file that has to gain it.
#
#   bash scripts/land.sh              # the staged diff (what the commit would take)
#   bash scripts/land.sh --worktree   # the working tree against the index
#
# The pre-commit hook written by `stenio --pre-commit install` runs the same check; this is the
# path for a checkout whose hook was installed before this verb existed, and for proving the tree
# without committing.
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo=$(git -C "$here" rev-parse --show-toplevel)
cd "$repo"

mode=${1:---staged}
case "$mode" in
  --staged | --worktree) ;;
  *)
    echo "usage: bash scripts/land.sh [--staged|--worktree]" >&2
    exit 2
    ;;
esac

# An installed engine that predates the verb is not an answer: build the tree's own.
if command -v stenio >/dev/null 2>&1 && stenio catalogue --help >/dev/null 2>&1; then
  exec stenio catalogue "$mode"
fi
exec cargo run --quiet --bin stenio -- catalogue "$mode"
