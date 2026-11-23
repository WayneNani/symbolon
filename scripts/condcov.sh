#!/usr/bin/env bash
# Condition coverage gate (necessary condition for MC/DC), using gobco.
# Usage: scripts/condcov.sh <min-percent> <package>...
set -euo pipefail
min="$1"; shift
root="$(cd "$(dirname "$0")/.." && pwd)"
# CONDCOV_DIR runs gobco in another module of the repository (desktop/); the packages are relative to it.
dir="${CONDCOV_DIR:-$root}"
out="$(cd "$dir" && go tool -modfile="$root/tools/go.mod" gobco -test=-count=1 "$@" 2>&1)" || { echo "$out"; exit 1; }
echo "$out" | grep -E "^(Condition|Branch) coverage" || true
line="$(echo "$out" | grep -E "^Condition coverage: [0-9]+/[0-9]+" | tail -1 || true)"
if [ -z "$line" ]; then echo "$out"; echo "condcov: no coverage line found"; exit 1; fi
covered="$(echo "$line" | sed -E 's/^Condition coverage: ([0-9]+)\/([0-9]+).*/\1/')"
total="$(echo "$line" | sed -E 's/^Condition coverage: ([0-9]+)\/([0-9]+).*/\2/')"
if [ "$total" -eq 0 ]; then exit 0; fi
pct=$(( covered * 100 / total ))
if [ "$pct" -lt "$min" ]; then
  echo "$out" | grep -vE "^(ok|PASS|---)" | head -60
  echo "condcov: ${pct}% < ${min}% for $*"
  exit 1
fi
echo "condcov: ${pct}% (>= ${min}%) for $*"
