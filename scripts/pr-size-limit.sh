#!/usr/bin/env bash
# Fails when the change from <base> adds more than <limit> lines under src/.
set -euo pipefail
base=${1:?usage: pr-size-limit.sh <base> <limit> [head]}
limit=${2:?usage: pr-size-limit.sh <base> <limit> [head]}
head=${3:-HEAD}
stat=$(git diff --numstat "$base...$head" -- src)
added=$(awk '{ total += $1 } END { print total + 0 }' <<<"$stat")
if [ "$added" -gt "$limit" ]; then
  echo "FAIL: $added lines added under src/, the limit is $limit. Split the change."
  exit 1
fi
echo "PASS: $added lines added under src/ (limit $limit)"
