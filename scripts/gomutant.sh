#!/usr/bin/env bash
# Mutation testing with gomutant (mutant schemata, github.com/WayneNani/go-mutatns once published).
# Usage: scripts/gomutant.sh <min-score-percent> <package>...   (e.g. 90 ./core/crypto ./core/cbor)
# Environment: GOMUTANT (binary), GOMUTANT_FLAGS (extra flags, e.g. "-diff main"), GOMUTANT_JSON (report file).
set -euo pipefail
min="$1"; shift
bin="${GOMUTANT:-$HOME/Projects/go-mutatns/bin/gomutant}"
if [ ! -x "$bin" ]; then
  echo "gomutant not found at $bin (set GOMUTANT)"; exit 2
fi
args=(-j "${GOMUTANT_JOBS:-4}" -mem-budget "${GOMUTANT_MEM:-4G}" -recheck)
if [ -n "${GOMUTANT_JSON:-}" ]; then args+=(-json "$GOMUTANT_JSON"); fi
# shellcheck disable=SC2206 # intentional word splitting of extra flags
extra=(${GOMUTANT_FLAGS:-})
out="$(nice -n 10 "$bin" "${args[@]}" "${extra[@]}" "$@" 2>&1)" || { echo "$out" | tail -40; exit 1; }
echo "$out"
line="$(echo "$out" | grep -E '^[[:space:]]+Summe' | tail -1 || true)"
if [ -z "$line" ]; then echo "gomutant: no summary line"; exit 1; fi
score="$(echo "$line" | grep -oE '[0-9]+\.[0-9]+ %' | tail -1 | grep -oE '[0-9]+\.[0-9]+')"
if ! awk -v s="$score" -v m="$min" 'BEGIN{exit !(s+0 >= m+0)}'; then
  echo "gomutant: score ${score} % < ${min} % for $*"; exit 1
fi
echo "gomutant: score ${score} % (>= ${min} %) for $*"
