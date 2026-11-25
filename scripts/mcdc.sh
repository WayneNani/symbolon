#!/usr/bin/env bash
# MC/DC coverage with mutonce (-ops none -mcdc-min: one build, one run of each test, no mutants).
# Usage: scripts/mcdc.sh <min-percent> <package>...   (0 = report only)
# Environment: MUTONCE (binary; default: the pinned version via go tool), MUTONCE_JOBS, MUTONCE_MEM, MCDC_JSON.
# A decision is a boolean expression with && or ||. Decisions mutonce cannot instrument are listed with the reason
# and count as not covered; a package without decisions passes. mutonce exits with 3 below the minimum.
set -euo pipefail
min="$1"; shift
if [ -n "${MUTONCE:-}" ]; then
  cmd=("$MUTONCE")
else
  cmd=(go tool -modfile=tools/go.mod mutonce)
fi
args=(-ops none -mcdc -mcdc-min "$min" -j "${MUTONCE_JOBS:-4}" -mem-budget "${MUTONCE_MEM:-4G}")
if [ -n "${MCDC_JSON:-}" ]; then args+=(-json "$MCDC_JSON"); fi
rc=0
nice -n 10 "${cmd[@]}" "${args[@]}" "$@" || rc=$?
case "$rc" in
  0) echo "mcdc: >= ${min} % for $*" ;;
  3) echo "mcdc: below ${min} % for $*"; exit 1 ;;
  *) echo "mcdc: mutonce failed (exit $rc)"; exit 1 ;;
esac
