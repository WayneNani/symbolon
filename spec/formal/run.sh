#!/usr/bin/env bash
# Runs every ProVerif model in spec/formal and fails if any query is not proven.
# Each model states its expected results in comments of the form:  (* EXPECT: <query-substring> => true|false *)
# Queries marked "=> false" are intentional sanity checks (e.g. that an attack is found without a mitigation).
set -euo pipefail
cd "$(dirname "$0")"
# Command used to run ProVerif; locally e.g. PROVERIF="distrobox-host-exec podman run --rm -v $PWD:/work:Z localhost/symbolon-proverif:latest"
PROVERIF="${PROVERIF:-proverif}"
shopt -s nullglob
models=(*.pv)
if [ "${#models[@]}" -eq 0 ]; then echo "no models"; exit 0; fi
fail=0
for m in "${models[@]}"; do
  echo "== $m"
  out="$(timeout 900 $PROVERIF "$m" 2>&1)" || { echo "$out" | tail -40; echo "FAIL: proverif error in $m"; fail=1; continue; }
  results="$(echo "$out" | grep -E '^RESULT ' || true)"
  echo "$results"
  if echo "$results" | grep -qE 'cannot be proved'; then
    echo "FAIL: unresolved query in $m"; fail=1
  fi
  while IFS= read -r exp; do
    q="$(echo "$exp" | sed -E 's/.*EXPECT: (.*) => (true|false).*/\1/')"
    want="$(echo "$exp" | sed -E 's/.*=> (true|false).*/\1/')"
    line="$(echo "$results" | grep -F -- "$q" | head -1 || true)"
    if [ -z "$line" ]; then echo "FAIL: expected query not found in $m: $q"; fail=1; continue; fi
    if ! echo "$line" | grep -qE "is ${want}\.?$"; then echo "FAIL: $m: '$q' expected $want: $line"; fail=1; fi
  done < <(grep -E '\(\* EXPECT: .* => (true|false)' "$m" || true)
  while IFS= read -r falseline; do
    [ -z "$falseline" ] && continue
    ok=0
    while IFS= read -r exp; do
      q="$(echo "$exp" | sed -E 's/.*EXPECT: (.*) => false.*/\1/')"
      if echo "$falseline" | grep -qF -- "$q"; then ok=1; fi
    done < <(grep -E '\(\* EXPECT: .* => false' "$m" || true)
    if [ "$ok" -eq 0 ]; then echo "FAIL: unexpected attack in $m: $falseline"; fail=1; fi
  done < <(echo "$results" | grep -E 'is false' || true)
done
exit "$fail"
