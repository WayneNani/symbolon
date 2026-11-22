#!/usr/bin/env bash
# Statement coverage gate per package. Usage: scripts/stmtcov.sh <min-percent> <package>...
set -euo pipefail
min="$1"; shift
fail=0
for p in "$@"; do
  line="$(go test -count=1 -cover "$p" 2>&1 | tail -1)"
  echo "$line"
  pct="$(echo "$line" | grep -oE 'coverage: [0-9.]+%' | grep -oE '[0-9.]+' || echo 0)"
  if ! awk -v p="$pct" -v m="$min" 'BEGIN{exit !(p+0 >= m+0)}'; then
    echo "stmtcov: $p at ${pct}% < ${min}%"
    fail=1
  fi
done
exit "$fail"
