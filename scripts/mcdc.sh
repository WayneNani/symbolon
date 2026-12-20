#!/usr/bin/env bash
# MC/DC and condition coverage with mutonce (-ops none -mcdc: one build, one run of each test, no mutants).
# Usage: scripts/mcdc.sh <min-percent> <package>...   (0 = no floor for the conditions, gate 2 only)
# Environment: MUTONCE (binary; default: the pinned version via go tool), MUTONCE_JOBS, MUTONCE_MEM, MCDC_JSON
# (keep the report), MCDC_DIR (module directory, e.g. desktop; the packages are relative to it).
#
# mutonce (>= v0.3.0) counts every decision: if, for and switch conditions, comparisons and ! expressions with a
# single condition (MC/DC of one condition: seen true and false, as gobco's condition coverage) and expressions
# with && or ||. Two gates (docs/engineering.md, testing standard 5):
#   1. <min-percent> of the conditions of every package on its own (-mcdc-per-package);
#   2. every decision with && or || fully covered in every package, whatever <min-percent> is (MC/DC 100 %,
#      as before v0.3.0).
# Decisions mutonce cannot instrument are listed with the reason and count as not covered; a package without
# decisions passes. mutonce exits with 3 below the minimum.
set -euo pipefail
min="$1"; shift
root="$(cd "$(dirname "$0")/.." && pwd)"
if [ -n "${MUTONCE:-}" ]; then
  cmd=("$MUTONCE")
else
  cmd=(go tool -modfile="$root/tools/go.mod" mutonce)
fi
json="${MCDC_JSON:-}"
if [ -z "$json" ]; then
  json="$(mktemp)"
  trap 'rm -f "$json"' EXIT
fi
args=(-ops none -mcdc -j "${MUTONCE_JOBS:-4}" -mem-budget "${MUTONCE_MEM:-4G}" -json "$json")
# mutonce reads -mcdc-min 0 as no gate, and -mcdc-per-package needs a gate.
if [ "$min" != "0" ]; then args+=(-mcdc-min "$min" -mcdc-per-package); fi
if [ -n "${MCDC_DIR:-}" ]; then args+=(-C "$MCDC_DIR"); fi
rc=0
nice -n 10 "${cmd[@]}" "${args[@]}" "$@" || rc=$?
case "$rc" in
  0) ;;
  3) echo "mcdc: below ${min} % for $*"; exit 1 ;;
  *) echo "mcdc: mutonce failed (exit $rc)"; exit 1 ;;
esac
# Decisions with && or || (two or more conditions): every condition covered, none skipped.
gaps="$(jq -r '[(.mcdc // [])[] | select((.conditions | length) >= 2)
                | select(.covered < (.conditions | length))
                | "\(.file):\(.line): \(.expr) (\(.covered) of \(.conditions | length))"]
              + [(.mcdcSkipped // [])[] | select((.conditions | length) >= 2)
                | "\(.file):\(.line): \(.expr) (not measured: \(.reason))"] | .[]' "$json")"
if [ -n "$gaps" ]; then
  echo "$gaps"
  echo "mcdc: decisions with && or || not fully covered in $*"
  exit 1
fi
echo "mcdc: conditions >= ${min} % per package, && and || decisions 100 %, for $*"
