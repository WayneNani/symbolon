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

# SYMBOLON_VERSION (the release tag without "v"; release.yml and scripts/release-verify.sh set it) is embedded
# into the client binaries only (symbolon, symbolon-nm; internal/version, read by --version and the updater,
# spec/16). The server
# binaries never get it, so they stay byte-identical to the ones of the image build, which does not set it.
version="${SYMBOLON_VERSION:-}"
case "$version" in
  *[!0-9A-Za-z.-]*)
    echo "build-release: SYMBOLON_VERSION may only contain 0-9, A-Z, a-z, '.' and '-'" >&2
    exit 2
    ;;
esac

# RELEASE_GOFLAGS may add flags that do not change the output (make passes -p=4).
export GOTOOLCHAIN="$toolchain" CGO_ENABLED=0 GOFLAGS="-mod=readonly${RELEASE_GOFLAGS:+ $RELEASE_GOFLAGS}"
mkdir -p "$out"
for pkg in "$@"; do
  ldflags='-s -w -buildid='
  if [ -n "$version" ]; then
    case "$pkg" in
      cmd/symbolon | cmd/symbolon-nm)
        ldflags="$ldflags -X github.com/WayneNani/symbolon/internal/version.Version=$version"
        ;;
    esac
  fi
  go build -trimpath -buildvcs=false -ldflags="$ldflags" -o "$out/$(basename "$pkg")" "./$pkg"
done
