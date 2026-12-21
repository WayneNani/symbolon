#!/bin/sh
# The test generation (spec/28 CM-17, tag symbolon_testgen) is never part of a release. This script checks the three
# guards (make test-testgen, CI job testgen):
#   1. scripts/build-release.sh refuses build tags in RELEASE_GOFLAGS;
#   2. a release binary has no test generation, and a binary built with the tag has its marker (so the marker check
#      of build-release.sh can see it);
#   3. the tags symbolon_testgen and production (the desktop app's release build) do not compile together.
# Run from the repository root.
set -eu
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
pkg=cmd/symbolon-witness # small, links core/crypto
marker='symbolon/testgen-'

if RELEASE_GOFLAGS=-tags=symbolon_testgen scripts/build-release.sh "$tmp/tagged" "$pkg" 2>"$tmp/err"; then
  echo "testgen-guard: build-release.sh accepted build tags" >&2
  exit 1
fi
grep -q 'must not set build tags' "$tmp/err"

GOFLAGS=-tags=symbolon_testgen scripts/build-release.sh "$tmp/release" "$pkg"
if grep -q -a -F "$marker" "$tmp/release/$(basename "$pkg")"; then
  echo "testgen-guard: a release binary contains the test generation" >&2
  exit 1
fi

CGO_ENABLED=0 go build -tags symbolon_testgen -o "$tmp/testgen" "./$pkg"
if ! grep -q -a -F "$marker" "$tmp/testgen"; then
  echo "testgen-guard: a binary with the test generation has no marker; build-release.sh could not see it" >&2
  exit 1
fi

if go build -tags symbolon_testgen,production ./core/crypto 2>/dev/null; then
  echo "testgen-guard: the test generation compiles into a production build" >&2
  exit 1
fi
echo "testgen-guard: release builds cannot contain the test generation"
