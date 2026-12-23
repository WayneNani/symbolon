#!/usr/bin/env bash
# Statement coverage gate for server/ as a whole (the test-database helper and appdriver, a program of the version
# tests, excluded; the generated API code lives in api/gen, outside server/).
# Usage: scripts/servercov.sh <min-percent>
# Needs SYMBOLON_TEST_DATABASE_URL (superuser URL of a disposable Postgres): without it the database tests skip,
# so the gate refuses to run instead of passing on unit tests alone.
set -euo pipefail
min="$1"
if [ -z "${SYMBOLON_TEST_DATABASE_URL:-}" ]; then
  echo "servercov: SYMBOLON_TEST_DATABASE_URL is not set"
  exit 1
fi
pkgs="$(go list ./server/... | grep -v -e /internal/testdb -e /internal/e2e/versions/appdriver)"
profile="$(mktemp)"
trap 'rm -f "$profile"' EXIT
go test -p 4 -count=1 -coverpkg="$(echo $pkgs | tr ' ' ',')" -coverprofile="$profile" ./server/... >/dev/null
pct="$(go tool cover -func="$profile" | awk '/^total:/ {sub("%", "", $3); print $3}')"
echo "server statement coverage: ${pct}%"
if ! awk -v p="$pct" -v m="$min" 'BEGIN{exit !(p+0 >= m+0)}'; then
  echo "servercov: ${pct}% < ${min}%"
  exit 1
fi
