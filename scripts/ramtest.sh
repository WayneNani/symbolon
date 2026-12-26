#!/usr/bin/env bash
# Runs a test command with the tests' files in RAM: the fault sweeps write and fsync thousands of small files, which
# takes minutes on a disk and seconds in RAM. Compiler output stays where GOTMPDIR or TMPDIR point to.
# Usage: scripts/ramtest.sh <command>...    e.g. scripts/ramtest.sh go test ./core/sync, scripts/ramtest.sh make race-core
# The command is stopped when its files exceed RAMTEST_MAX_MB (default 3000; a full run needs about 700) or less than
# RAMTEST_FREE_MB (default 2000) of memory is left. With less than twice that free at the start, or without a tmpfs
# that allows programs (macOS), the files stay on the disk. What a killed run left behind is removed by the next one.
set -euo pipefail
max="${RAMTEST_MAX_MB:-3000}" free="${RAMTEST_FREE_MB:-2000}" dir=
available() { awk '/^MemAvailable/ { print int($2 / 1024) }' /proc/meminfo; }

for place in /dev/shm /tmp; do # containers mount /dev/shm noexec, and some tests start programs they wrote
  [ "$(stat -f -c %T "$place" 2>/dev/null)" = tmpfs ] || continue
  for old in "$place"/symbolon-test.*; do
    if [ -O "$old" ] && ! kill -0 "${old##*.}" 2>/dev/null; then rm -rf "$old"; fi
  done
  [ -z "$dir" ] || continue
  dir="$place/symbolon-test.$$"
  mkdir -m 0700 "$dir"
  printf '#!/bin/sh\n' > "$dir/probe"
  chmod 0700 "$dir/probe"
  if "$dir/probe" 2>/dev/null; then rm "$dir/probe"; else rm -r "$dir"; dir=; fi
done
[ -n "$dir" ] || exec "$@"
if [ "$(available)" -lt $((2 * free)) ]; then
  echo "ramtest: only $(available) MB of memory left, the tests' files stay on the disk" >&2
  rmdir "$dir"
  exec "$@"
fi
# testing.TempDir prefers GOTMPDIR to TMPDIR, so the test binary must not see it.
export GOFLAGS="${GOFLAGS:-} '-exec=env -u GOTMPDIR TMPDIR=$dir'"
setsid "$@" &
run=$!
stop() { kill -- "-$run" 2>/dev/null || true; }
trap 'stop; wait "$run" 2>/dev/null || true; rm -rf "$dir"' EXIT
trap 'exit 130' INT TERM
while kill -0 "$run" 2>/dev/null; do
  used="$(du -sm "$dir" 2>/dev/null | cut -f1)" || true
  if [ "${used:-0}" -gt "$max" ] || [ "$(available)" -lt "$free" ]; then
    echo "ramtest: stopped, ${used:-0} MB of test files and $(available) MB of memory left" >&2
    exit 1
  fi
  sleep 1
done
wait "$run"
