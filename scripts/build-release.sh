#!/bin/sh
# Reproducible release build: the only place that sets the release build flags. Used by `make release-binaries`,
# `make verify-reproducible`, server/deploy/Containerfile and .github/workflows/release.yml, so the binaries in the
# container image are byte-identical to the release binaries (the release workflow compares them).
#
# Usage: scripts/build-release.sh <outdir> <package>...   (packages relative to the repository root)
# GOOS and GOARCH select the target (default: the host). Run from the repository root.
#
# Reproducibility: exact Go toolchain from go.mod (downloaded and checksum-verified by the go command if the local
# one differs), no cgo, -trimpath (no local paths), -buildvcs=false (no dependence on .git or a dirty tree), no
# build id, module graph read-only (go.sum decides).
set -eu

if [ "$#" -lt 2 ]; then
  echo "usage: scripts/build-release.sh <outdir> <package>..." >&2
  exit 2
fi
out="$1"
shift

toolchain="$(awk '$1 == "toolchain" {print $2}' go.mod)"
if [ -z "$toolchain" ]; then
  toolchain="go$(awk '$1 == "go" {print $2}' go.mod)"
fi

# SYMBOLON_VERSION (the release tag without "v") and SYMBOLON_COMMIT (the full commit hash) are embedded into every
# binary that links internal/version (the CLI and symbolon-nm for --version and the updater, spec/16; symbolon-server
# and symbolon-admin for the start-up log and `symbolon-admin status`). release.yml sets both for the release
# binaries and passes the same values as build arguments to the image build, so the binaries of the image stay
# byte-identical to the release binaries; scripts/release-verify.sh sets them from the tag. Unset: "dev" and no
# commit (make verify-reproducible). -X on a binary without internal/version changes nothing, and -trimpath keeps
# the flags out of the embedded build info.
version="${SYMBOLON_VERSION:-}"
case "$version" in
  *[!0-9A-Za-z.-]*)
    echo "build-release: SYMBOLON_VERSION may only contain 0-9, A-Z, a-z, '.' and '-'" >&2
    exit 2
    ;;
esac
commit="${SYMBOLON_COMMIT:-}"
case "${#commit}:$commit" in
  0: | 40:* | 64:*) ;;
  *)
    echo "build-release: SYMBOLON_COMMIT must be a full commit hash (40 or 64 lowercase hex digits)" >&2
    exit 2
    ;;
esac
case "$commit" in
  *[!0-9a-f]*)
    echo "build-release: SYMBOLON_COMMIT must be a full commit hash (40 or 64 lowercase hex digits)" >&2
    exit 2
    ;;
esac

ldflags='-s -w -buildid='
if [ -n "$version" ]; then
  ldflags="$ldflags -X github.com/WayneNani/symbolon/internal/version.Version=$version"
fi
if [ -n "$commit" ]; then
  ldflags="$ldflags -X github.com/WayneNani/symbolon/internal/version.Commit=$commit"
fi

# RELEASE_GOFLAGS may add flags that do not change the output (make passes -p=4). Build tags are refused: a release
# is built without any, so that the test generation of spec/28 CM-17 (tag symbolon_testgen) can never be in it.
case "${RELEASE_GOFLAGS:-}" in
  *tags*)
    echo "build-release: RELEASE_GOFLAGS must not set build tags (spec/28 CM-17)" >&2
    exit 2
    ;;
esac
export GOTOOLCHAIN="$toolchain" CGO_ENABLED=0 GOFLAGS="-mod=readonly${RELEASE_GOFLAGS:+ $RELEASE_GOFLAGS}"
# Everything else the go command takes from the environment or the user's settings and that changes the binaries
# is fixed too, so that a rebuilder's shell cannot make a release differ (AP 5.2): GOENV=off ignores the settings
# of `go env -w`, GOWORK=off a go.work in a parent directory (it would replace module versions), GOAMD64 and
# GOARM64 are the baselines the releases target, GOFIPS140=off, no GOROOT of another Go and exactly one experiment.
unset GOEXPERIMENT GOROOT
export GOENV=off GOWORK=off GOAMD64=v1 GOARM64=v8.0 GOFIPS140=off
# runtimesecret erases what the key operations leave in registers, stack and heap (spec/01 §14 MH-4); `go version
# <binary>` names it. An older go command crashes when it switches the toolchain with an experiment it does not know,
# so the pinned toolchain is called itself.
PATH="$(go env GOROOT)/bin:$PATH"
export PATH GOTOOLCHAIN=local GOEXPERIMENT=runtimesecret
mkdir -p "$out"
# The label prefix of the test generation (core/crypto TestGenerationMarker): every binary built with the tag
# symbolon_testgen contains it, a release binary never (spec/28 CM-17).
testgen_marker='symbolon/testgen-'
for pkg in "$@"; do
  bin="$out/$(basename "$pkg")"
  go build -trimpath -buildvcs=false -ldflags="$ldflags" -o "$bin" "./$pkg"
  if grep -q -a -F "$testgen_marker" "$bin"; then
    rm -f "$bin"
    echo "build-release: $pkg contains the test generation (spec/28 CM-17); refusing the binary" >&2
    exit 1
  fi
done
