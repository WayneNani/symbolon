#!/usr/bin/env bash
# MC/DC coverage with mutonce (-ops none -mcdc: one build, one run of each test, no mutants).
# Usage: scripts/mcdc.sh <min-percent> <package>...   (0 = report only)
# Environment: MUTONCE (binary; default: the pinned version via go tool), MUTONCE_JOBS, MUTONCE_MEM, MCDC_JSON.
# Measures the decisions with && or ||; the strict packages have none (singlecond), there gobco's condition coverage
# is already MC/DC. A package without such decisions passes.
set -euo pipefail
min="$1"; shift
if [ -n "${MUTONCE:-}" ]; then
  cmd=("$MUTONCE")
else
  cmd=(go tool -modfile=tools/go.mod mutonce)
fi
args=(-ops none -mcdc -j "${MUTONCE_JOBS:-4}" -mem-budget "${MUTONCE_MEM:-4G}")
if [ -n "${MCDC_JSON:-}" ]; then args+=(-json "$MCDC_JSON"); fi
out="$(nice -n 10 "${cmd[@]}" "${args[@]}" "$@" 2>&1)" || { echo "$out" | tail -40; exit 1; }
echo "$out"
line="$(echo "$out" | grep -E '^MC/DC: ' | head -1 || true)"
if [ -z "$line" ]; then echo "mcdc: no decisions with && or || in $*"; exit 0; fi
score="$(echo "$line" | grep -oE '\(([0-9]+\.[0-9]+) %\)' | grep -oE '[0-9]+\.[0-9]+')"
if ! awk -v s="$score" -v m="$min" 'BEGIN{exit !(s+0 >= m+0)}'; then
  echo "mcdc: ${score} % < ${min} % for $*"; exit 1
fi
echo "mcdc: ${score} % (>= ${min} %) for $*"
