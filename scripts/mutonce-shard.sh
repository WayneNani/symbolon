#!/usr/bin/env bash
# One of several parallel parts of the mutation tests of the strict packages (nightly.yml, job mutation; make
# mutonce-shard). Every package runs on its own, so the minimum score holds for each.
# Usage: scripts/mutonce-shard.sh list <shard> <shards>                the units of the shard, one per line
#        scripts/mutonce-shard.sh run <min-score> <shard> <shards>    run them; fails if one is below <min-score>
# Environment, set by the Makefile:
#   MUTONCE_UNITS    every unit: a package directory (core/cbor) or a part of one, core/sync:1/3 (mutonce -shard)
#   MUTONCE_MINUTES  <unit>=<minutes> of the slow units; the others count as 1. Only the balance depends on it: a new
#                    package is in a shard without an entry, an entry without a unit is skipped.
#   MUTONCE_OUT      directory of the JSON reports (default out/mutation)
# The longest unit goes first, each to the shard with the least to do, so the shards 1 to <shards> together hold every
# unit exactly once (TestMutonceShards in internal/releaseflow).
set -euo pipefail

usage() {
  sed -n 's/^# Usage: \|^#        \(scripts\)/\1/p' "$0" >&2
  exit 2
}

list() {
  if ! [[ "$1" =~ ^[1-9][0-9]?$ && "$2" =~ ^[1-9][0-9]?$ ]] || [ "$1" -gt "$2" ]; then
    echo "mutonce-shard: no shard $1 of $2" >&2
    return 1
  fi
  tr -s ' \n' '\n' <<< "${MUTONCE_UNITS:?}" | sed '/^$/d' | awk -v minutes="${MUTONCE_MINUTES:-}" '
    BEGIN { k = split(minutes, m, " "); for (j = 1; j <= k; j++) { split(m[j], e, "="); w[e[1]] = e[2] } }
    { print ($0 in w ? w[$0] : 1), $0 }' | LC_ALL=C sort -k1,1nr -k2,2 | awk -v i="$1" -v n="$2" '
    { min = 1; for (s = 2; s <= n; s++) if (load[s] + 0 < load[min] + 0) min = s
      load[min] += $1; if (min == i) print $2 }'
}

run() {
  local min="$1" units u out fail=0 start
  units="$(list "$2" "$3")"
  [ -n "$units" ] || { echo "mutonce-shard: shard $2 of $3 is empty: use fewer" >&2; exit 1; }
  out="${MUTONCE_OUT:-out/mutation}"
  mkdir -p "$out"
  for u in $units; do
    echo "::group::$u"
    start="$SECONDS"
    MUTONCE_JSON="$out/$(tr '/:' '-' <<< "$u").json" MUTONCE_FLAGS="${MUTONCE_FLAGS:-}$(sed -nE 's/^[^:]+:/ -shard /p' <<< "$u")" \
      scripts/mutonce.sh "$min" "./${u%%:*}" || { echo "::error::mutation testing of $u failed"; fail=1; }
    echo "$u: $(((SECONDS - start + 59) / 60)) min"
    echo "::endgroup::"
  done
  return "$fail"
}

cd "$(dirname "$0")/.."
case "${1:-}" in
  list)
    [ "$#" -eq 3 ] || usage
    list "$2" "$3"
    ;;
  run)
    [ "$#" -eq 4 ] || usage
    shift
    run "$@"
    ;;
  *) usage ;;
esac
