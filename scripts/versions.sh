#!/usr/bin/env bash
# Older states of Symbolon for the version tests (server/internal/e2e/versions, docs/release.md "Versionstests"). A
# state is a tag or commit of the list in server/internal/e2e/versions/states_test.go; its programs are built from
# git archive in a temporary directory and never committed.
# Usage: scripts/versions.sh test            build every state and run all version tests (every night, make test-matrix)
#        scripts/versions.sh freeze <state>  write the test data of a state (once per state; testdata/README.md there)
#        scripts/versions.sh build <dir>     only build: <dir>/<state>/{symbolon,symbolon-server,symbolon-admin,appdriver}
# test and freeze need SYMBOLON_TEST_DATABASE_URL (superuser URL of a disposable cluster), freeze also pg_dump and
# swtpm.
set -euo pipefail
cd "$(dirname "$0")/.."
pkg=server/internal/e2e/versions
tpm=internal/keystore/tpmstore

usage() {
  sed -n '/^# Usage/,/^# swtpm/s/^# //p' "$0" >&2
  exit 2
}

states() {
  sed -nE 's/^\t\{name: "([0-9A-Za-z._-]+)".*/\1/p' "$pkg/states_test.go"
}

# source_of <state> <dir>: the tree of the state, with today's driver of the app's backend.
source_of() {
  mkdir -p "$2"
  git archive "$1^{commit}" | tar -x -C "$2"
  mkdir -p "$2/$pkg"
  cp -r "$pkg/appdriver" "$2/$pkg/"
}

# build <state> <source dir> <dir for the programs>
build() {
  mkdir -p "$3"
  echo "versions: building $1" >&2
  (cd "$2" && go build -o "$3/" ./cmd/symbolon ./server/cmd/symbolon-server ./server/cmd/symbolon-admin "./$pkg/appdriver")
}

need_database() {
  if [ -z "${SYMBOLON_TEST_DATABASE_URL:-}" ]; then
    echo "versions: SYMBOLON_TEST_DATABASE_URL is not set" >&2
    exit 1
  fi
}

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
export SYMBOLON_TEST_VERSIONS=1

case "${1:-}" in
build)
  [ $# -eq 2 ] || usage
  mkdir -p "$2"
  out="$(cd "$2" && pwd)"
  for s in $(states); do
    source_of "$s" "$work/$s"
    build "$s" "$work/$s" "$out/$s"
  done
  ;;
test)
  [ $# -eq 1 ] || usage
  need_database
  for s in $(states); do
    source_of "$s" "$work/$s"
    build "$s" "$work/$s" "$work/bin/$s"
    rm -rf "${work:?}/$s"
  done
  SYMBOLON_VERSIONS_BIN="$work/bin" go test -count=1 -timeout 20m -v -run '^(TestFrozen|TestMatrix)$' "./$pkg" >"$work/log" 2>&1 ||
    { grep -v -e '^=== ' "$work/log"; exit 1; }
  # Both ran: a skipped test passes too.
  grep -e '^--- PASS: TestFrozen ' "$work/log"
  grep -e '^--- PASS: TestMatrix ' "$work/log"
  ;;
freeze)
  [ $# -eq 2 ] || usage
  states | grep -qxF -- "$2" || { echo "versions: add $2 to $pkg/states_test.go first" >&2; exit 1; }
  need_database
  source_of "$2" "$work/src"
  build "$2" "$work/src" "$work/bin/$2"
  if [ ! -e "$pkg/testdata/$2" ]; then
    SYMBOLON_VERSIONS_BIN="$work/bin" SYMBOLON_VERSIONS_FREEZE="$2" go test -count=1 -timeout 10m -run '^TestFreeze$' "./$pkg"
  fi
  if [ -d "$work/src/$tpm" ] && [ ! -e "$tpm/testdata/$2" ]; then
    mkdir -p "$tpm/testdata/$2"
    cp "$tpm/freeze_test.go" "$work/src/$tpm/zz_freeze_test.go" # older trees: the generator only, no other new file
    (out="$PWD/$tpm/testdata/$2" && cd "$work/src" &&
      SYMBOLON_TEST_SWTPM="${SYMBOLON_TEST_SWTPM:-1}" SYMBOLON_TPM_FREEZE="$out" go test -count=1 -run '^TestFreeze$' "./$tpm")
  fi
  du -sh "$pkg/testdata/$2" "$tpm/testdata/$2" 2>/dev/null || true
  ;;
*) usage ;;
esac
