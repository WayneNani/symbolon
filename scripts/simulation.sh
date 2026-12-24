#!/usr/bin/env bash
# Long run of the simulation of several accounts and devices (testing/harness/simulation_test.go, spec/harness.md).
# Usage: scripts/simulation.sh [duration] [seed]   (default: 18m and a random seed)
# Environment: SIMULATION_STEPS (average steps per run, default 60).
# The groups run side by side until the time is up. A failure prints the seed and writes a fail file to
# testing/harness/testdata/rapid/; repeat it with the same number of steps (the file holds the draws only):
#   go test ./testing/harness -v -run 'TestSimulation$/<group>' -rapid.steps=60 \
#     -rapid.failfile=testdata/rapid/<test>/<file>
set -euo pipefail
time="${1:-18m}"
seed="${2:-$(od -An -N4 -tu4 /dev/urandom | tr -d ' ')}"
steps="${SIMULATION_STEPS:-60}"
echo "simulation: seed $seed, $steps steps, $time per group"
dir="$(mktemp -d)"
trap 'rm -rf "$dir"' EXIT
nice -n 10 go test -c -o "$dir/harness.test" ./testing/harness
cd testing/harness
groups=(vaults devices lies barriers)
pids=()
for g in "${groups[@]}"; do
  # rapid ends a run without an error shortly before the test's time limit.
  GOMAXPROCS=2 nice -n 10 "$dir/harness.test" -test.run "TestSimulation\$/^$g\$" -test.v -test.timeout "$time" \
    -rapid.checks 1000000000 -rapid.steps "$steps" -rapid.seed "$seed" >"$dir/$g.log" 2>&1 &
  pids+=("$!")
done
fail=0
for i in "${!groups[@]}"; do
  wait "${pids[$i]}" || fail=1
  echo "== ${groups[$i]}"
  grep -v '\[rapid\] draw' "$dir/${groups[$i]}.log" || true
done
if [ "$fail" != 0 ]; then echo "simulation: repeat a failure with -rapid.steps=$steps and its fail file"; fi
exit "$fail"
