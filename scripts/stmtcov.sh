#!/usr/bin/env bash
# Statement coverage gate per package: 100 % for the strict packages, <min-percent> for the others. Every package is
# tested once, all in one go test run. Usage: scripts/stmtcov.sh <min-percent> "<strict package>..." <package>...
set -euo pipefail
min="$1"; strict="$2"; shift 2
# A package without a passed test run or without a percentage counts as 0 %.
go test -count=1 -cover "$@" 2>&1 | LC_ALL=C awk -v min="$min" -v strict="${strict//$'\n'/ }" -v pkgs="$*" '
  { print }
  $1 == "ok" && match($0, /coverage: [0-9.]+%/) { pct[$2] = substr($0, RSTART + 10, RLENGTH - 11) }
  END {
    n = split(pkgs, p, " ")
    for (i = 1; i <= n; i++) want[p[i]] = min
    m = split(strict, s, " ")
    for (i = 1; i <= m; i++) {
      if (!(s[i] in want)) { print "stmtcov: strict package " s[i] " was not tested"; bad = 1 }
      want[s[i]] = 100
    }
    for (i = 1; i <= n; i++)
      if (pct[p[i]] + 0 < want[p[i]] + 0) {
        print "stmtcov: " p[i] " at " pct[p[i]] + 0 "% < " want[p[i]] "%"
        bad = 1
      }
    exit bad
  }'
