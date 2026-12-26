#!/usr/bin/env bash
# Runs every ProVerif model in spec/formal and fails if any query is not proven.
# Each model states its expected results in comments of the form:  (* EXPECT: <query-substring> => true|false *)
# Queries marked "=> false" are intentional sanity checks (e.g. that an attack is found without a mitigation).
# Usage: ./run.sh [model.pv ...]   (no arguments: every *.pv in this directory)
set -euo pipefail
cd "$(dirname "$0")"
# Command used to run ProVerif; locally e.g. PROVERIF="distrobox-host-exec podman run --rm -v $PWD:/work:Z localhost/symbolon-proverif:latest"
PROVERIF="${PROVERIF:-proverif}"
shopt -s nullglob
# Models every full run must find (a deleted or renamed model fails the suite instead of silently passing).
required=(m1-pairing.pv m2-signcryption.pv m3-fork-old-rules.pv m3-fork-resolution.pv m3-log-authorisation.pv
  m4-authorities-recovery.pv m5-epochs.pv m6-share-link.pv m7-request-link.pv m8-history-attachments.pv
  m9-emergency-access.pv m10-browser-pairing.pv m11-break-glass.pv m12-mail-confirmation.pv
  m13-log-fork-resolution.pv m14-transparency.pv m15-broker.pv m16-agent-approval.pv
  m17-anchor-release.pv m18-agent-broker.pv m18b-agent-ssh.pv m19-crypto-recovery.pv
  m20-head-binding.pv)
if [ "$#" -gt 0 ]; then
  models=("$@")
else
  models=(*.pv)
  for r in "${required[@]}"; do
    [ -f "$r" ] || { echo "FAIL: required model $r is missing"; exit 1; }
  done
fi
if [ "${#models[@]}" -eq 0 ]; then echo "no models"; exit 0; fi
fail=0
for m in "${models[@]}"; do
  echo "== $m"
  # shellcheck disable=SC2086 # PROVERIF is a command with its arguments
  out="$(timeout 900 $PROVERIF "$m" 2>&1)" || { echo "$out" | tail -40; echo "FAIL: proverif error in $m"; fail=1; continue; }
  results="$(echo "$out" | grep -E '^RESULT ' || true)"
  echo "$results"
  if grep -qE 'cannot be proved' <<< "$results"; then
    echo "FAIL: unresolved query in $m"; fail=1
  fi
  while IFS= read -r exp; do
    q="$(echo "$exp" | sed -E 's/.*EXPECT: (.*) => (true|false).*/\1/')"
    want="$(echo "$exp" | sed -E 's/.*=> (true|false).*/\1/')"
    line="$(echo "$results" | grep -F -- "$q" | head -1 || true)"
    if [ -z "$line" ]; then echo "FAIL: expected query not found in $m: $q"; fail=1; continue; fi
    if ! grep -qE "is ${want}\.?$" <<< "$line"; then echo "FAIL: $m: '$q' expected $want: $line"; fail=1; fi
  done < <(grep -E '\(\* EXPECT: .* => (true|false)' "$m" || true)
  while IFS= read -r falseline; do
    [ -z "$falseline" ] && continue
    ok=0
    while IFS= read -r exp; do
      q="$(echo "$exp" | sed -E 's/.*EXPECT: (.*) => false.*/\1/')"
      if grep -qF -- "$q" <<< "$falseline"; then ok=1; fi
    done < <(grep -E '\(\* EXPECT: .* => false' "$m" || true)
    if [ "$ok" -eq 0 ]; then echo "FAIL: unexpected attack in $m: $falseline"; fail=1; fi
  done < <(echo "$results" | grep -E 'is false' || true)
done
exit "$fail"
