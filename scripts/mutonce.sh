#!/usr/bin/env bash
# Mutation testing with mutonce (mutant schemata, github.com/WayneNani/mutonce, pinned in tools/go.mod).
# Usage: scripts/mutonce.sh <min-score-percent> <package>...   (e.g. 90 ./core/crypto ./core/cbor)
# Environment: MUTONCE (binary; default: the pinned version via go tool), MUTONCE_FLAGS (extra flags, e.g.
# "-diff main"), MUTONCE_JSON (report file), MUTONCE_JOBS, MUTONCE_MEM.
# The gate is the total score (killed, timed out or over the memory limit, over all mutants that are not flaky);
# a -diff run without changed lines in the packages passes.
set -euo pipefail
min="$1"; shift
if [ -n "${MUTONCE:-}" ]; then
  cmd=("$MUTONCE")
else
  cmd=(go tool -modfile=tools/go.mod mutonce)
fi
args=(-j "${MUTONCE_JOBS:-4}" -mem-budget "${MUTONCE_MEM:-4G}" -recheck)
if [ -n "${MUTONCE_JSON:-}" ]; then args+=(-json "$MUTONCE_JSON"); fi
# shellcheck disable=SC2206 # intentional word splitting of extra flags
extra=(${MUTONCE_FLAGS:-})
out="$(nice -n 10 "${cmd[@]}" "${args[@]}" "${extra[@]}" "$@" 2>&1)" || { echo "$out" | tail -40; exit 1; }
echo "$out"
if echo "$out" | grep -q '^No mutants to check'; then
  echo "mutonce: no mutants in $*"; exit 0
fi
line="$(echo "$out" | grep -E '^[[:space:]]+Total[[:space:]]' | head -1 || true)"
if [ -z "$line" ]; then echo "mutonce: no summary line"; exit 1; fi
score="$(echo "$line" | grep -oE '[0-9]+\.[0-9]+ %' | tail -1 | grep -oE '[0-9]+\.[0-9]+')"
if ! awk -v s="$score" -v m="$min" 'BEGIN{exit !(s+0 >= m+0)}'; then
  echo "mutonce: score ${score} % < ${min} % for $*"; exit 1
fi
echo "mutonce: score ${score} % (>= ${min} %) for $*"
