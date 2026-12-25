#!/usr/bin/env bash
# Shares units (tests or packages, one per line on stdin) out to parallel parts by their duration and prints one part.
# Usage: scripts/share-out.sh <part> <parts> "<unit>=<duration>..."
# A unit without a duration counts as 1, a duration without a unit is skipped. The longest unit goes first, each to the
# part with the least to do, so the parts 1 to <parts> together hold every unit exactly once.
set -euo pipefail
if ! [[ "$#" -eq 3 && "$1" =~ ^[1-9][0-9]?$ && "$2" =~ ^[1-9][0-9]?$ ]] || [ "$1" -gt "$2" ]; then
  echo "share-out: no part ${1:-} of ${2:-}" >&2
  exit 1
fi
awk -v durations="$3" '
  BEGIN { k = split(durations, d, " "); for (j = 1; j <= k; j++) { split(d[j], e, "="); w[e[1]] = e[2] } }
  NF { print ($0 in w ? w[$0] : 1), $0 }' | LC_ALL=C sort -k1,1nr -k2,2 | awk -v i="$1" -v n="$2" '
  { min = 1; for (s = 2; s <= n; s++) if (load[s] + 0 < load[min] + 0) min = s
    load[min] += $1; if (min == i) print $2 }'
