#!/bin/sh
# Distribution packages of a release (OI-76, docs/release.md "Pakete"): deb and rpm of "symbolon" (CLI,
# symbolon-nm, symbolon-proxy) and "symbolon-server" (server, symbolon-admin, symbolon-witness, symbolon-broker) for amd64 and arm64, and of
# "symbolon-desktop" for amd64, packed by nfpm (packaging/nfpm/*.yaml) from the release binaries. Used by
# release.yml (job packages) and scripts/release-verify.sh; run from the repository root.
#
#   scripts/packages.sh build <outdir>
#       Needs out/release/linux_{amd64,arm64}/ (make release-binaries) and out/desktop/symbolon-desktop
#       (make desktop), SYMBOLON_VERSION (the tag without "v") and SOURCE_DATE_EPOCH (the commit time of the tag:
#       file times and build time in the packages). NFPM names the nfpm binary (default: nfpm; release.yml and
#       release-verify.sh install the version pinned there). With SYMBOLON_PACKAGE_KEY (an ASCII-armored OpenPGP
#       private key file without passphrase) the packages get their native signature: rpm a header signature, deb
#       a debsign signature (ar member _gpgorigin, a detached signature over debian-binary, control.tar.gz and
#       data.tar.gz).
#   scripts/packages.sh names
#       Prints the file names that build makes for SYMBOLON_VERSION.
#   scripts/packages.sh verify <package> <unsigned package> <public key file>
#       The check of a package from elsewhere. Without the key file (release/packages.asc, checked in once packages are
#       signed) <package> must be <unsigned package> byte for byte. With it, <package> may also carry a native
#       signature: `compare` must succeed and the signature must verify with a key of the file (deb: gpg; rpm:
#       rpmkeys with a key database of its own). release.yml checks the signed packages, release-verify.sh the assets.
#   scripts/packages.sh compare <package> <unsigned package>
#       Succeeds if <package> is <unsigned package> or that package with its native signature: a deb is the
#       unsigned one plus a trailing ar member _gpgorigin, an rpm has the same lead, header and payload (only the
#       signature header differs). It says nothing about who signed: that is `verify`.
#
# Reproducible: the same binaries, version and SOURCE_DATE_EPOCH give the same unsigned packages byte for byte.
set -eu

usage() {
  echo "usage: scripts/packages.sh build <outdir> | names | verify <package> <unsigned package> <key file> |" \
    "compare <package> <unsigned package>" >&2
  exit 2
}

# rpm_body FILE: the rpm without its signature header (lead, then header and payload). The signature header follows
# the 96-byte lead: 8 bytes magic, 4 bytes index count, 4 bytes data size (big endian), 16 bytes per index entry,
# the data, padded to a multiple of 8.
rpm_body() {
  magic="$(od -An -tx1 -j96 -N8 "$1" | tr -d ' \n')"
  if [ "$magic" != "8eade80100000000" ]; then
    echo "packages: $1 is not an rpm with a signature header" >&2
    return 1
  fi
  # shellcheck disable=SC2046 # split on purpose: the eight bytes become $2 to $9
  set -- "$1" $(od -An -tu1 -j104 -N8 "$1")
  count=$((($2 << 24) | ($3 << 16) | ($4 << 8) | $5))
  size=$((($6 << 24) | ($7 << 16) | ($8 << 8) | $9))
  end=$((96 + 16 + 16 * count + size))
  end=$(((end + 7) / 8 * 8))
  head -c 96 "$1"
  tail -c +$((end + 1)) "$1"
}

compare() {
  pkg="$1"
  ref="$2"
  if cmp -s "$pkg" "$ref"; then
    return 0
  fi
  case "$ref" in
    *.deb)
      n="$(wc -c < "$ref")"
      # Same leading bytes, then exactly one more member, the debsign signature.
      cmp -s -n "$n" "$pkg" "$ref" || return 1
      [ "$(ar t "$pkg" | tr '\n' ' ')" = "$(ar t "$ref" | tr '\n' ' ')_gpgorigin " ] || return 1
      # Nothing after it: a member is a 60-byte header and the content, padded to an even length.
      s="$(ar p "$pkg" _gpgorigin | wc -c)"
      [ "$(wc -c < "$pkg")" -eq $((n + 60 + s + s % 2)) ] || return 1
      ;;
    *.rpm)
      tmp="$(mktemp -d)"
      ok=0
      if rpm_body "$pkg" > "$tmp/a" && rpm_body "$ref" > "$tmp/b" && cmp -s "$tmp/a" "$tmp/b"; then ok=1; fi
      rm -rf -- "$tmp"
      [ "$ok" -eq 1 ] || return 1
      ;;
    *) return 1 ;;
  esac
}

verify() {
  pkg="$1"
  ref="$2"
  key="$3"
  if cmp -s "$pkg" "$ref"; then
    return 0
  fi
  if [ ! -f "$key" ]; then
    echo "packages: $pkg differs from the local build, and there is no key for package signatures ($key)" >&2
    return 1
  fi
  if ! compare "$pkg" "$ref"; then
    echo "packages: $pkg is not the local build plus a signature" >&2
    return 1
  fi
  tmp="$(mktemp -d)"
  ok=0
  case "$ref" in
    *.deb)
      ar p "$pkg" _gpgorigin > "$tmp/sig"
      if gpg --batch --quiet --homedir "$tmp" --import "$key" 2>/dev/null &&
        ar p "$pkg" debian-binary control.tar.gz data.tar.gz |
        gpg --batch --homedir "$tmp" --verify "$tmp/sig" - 2>"$tmp/log"; then ok=1; fi
      ;;
    *.rpm)
      # Without a signature rpmkeys succeeds too ("digests OK"), so the word is required (LC_ALL=C: its text
      # is translated).
      if ! command -v rpmkeys >/dev/null; then
        echo "packages: rpmkeys (package rpm) is needed for the signature of $pkg" >"$tmp/log"
      elif rpmkeys --dbpath "$tmp/db" --import "$key" 2>"$tmp/log" &&
        LC_ALL=C rpmkeys --dbpath "$tmp/db" --checksig "$pkg" >"$tmp/log" 2>&1 &&
        grep -q ': digests signatures OK$' "$tmp/log"; then ok=1; fi
      ;;
  esac
  [ "$ok" -eq 1 ] || cat "$tmp/log" >&2 || true
  rm -rf -- "$tmp"
  if [ "$ok" -ne 1 ]; then
    echo "packages: the signature of $pkg does not verify with $key" >&2
    return 1
  fi
}

need_version() {
  case "${SYMBOLON_VERSION:-}" in
    "" | *[!0-9A-Za-z.-]*)
      echo "packages: SYMBOLON_VERSION must be set (0-9, A-Z, a-z, '.', '-')" >&2
      exit 2
      ;;
  esac
}

build() {
  out="$1"
  need_version
  case "${SOURCE_DATE_EPOCH:-}" in
    "" | *[!0-9]*)
      echo "packages: SOURCE_DATE_EPOCH must be set (seconds; the commit time of the tag)" >&2
      exit 2
      ;;
  esac
  nfpm="${NFPM:-nfpm}"
  desktop="out/desktop/symbolon-desktop"
  # The newest glibc symbol version the desktop binary references (its version needs; the binary is dynamic).
  glibc="$(grep -ao 'GLIBC_2\.[0-9][0-9.]*' "$desktop" | sed 's/^GLIBC_//' | sort -u -t. -k1,1n -k2,2n -k3,3n | tail -n 1)"
  if [ -z "$glibc" ]; then
    echo "packages: no glibc version needs in $desktop" >&2
    exit 1
  fi
  export SYMBOLON_VERSION SOURCE_DATE_EPOCH SYMBOLON_PACKAGE_KEY="${SYMBOLON_PACKAGE_KEY:-}" GLIBC_MIN="$glibc"
  mkdir -p "$out"
  packages | while read -r name arch bindir; do pack "$name" "$arch" "$bindir"; done
  (cd "$out" && sha256sum -- *)
}

# packages: one line "NAME ARCH BINDIR" per pair of a deb and an rpm.
packages() {
  for a in amd64 arm64; do
    echo "symbolon $a out/release/linux_$a"
    echo "symbolon-server $a out/release/linux_$a"
  done
  echo "symbolon-desktop amd64 out/desktop"
}

# deb_name, rpm_name NAME ARCH: NAME_<version>_<arch>.deb and NAME-<version>.<rpm arch>.rpm (fixed names: nfpm's own
# would carry "~" for a pre-release, which is no TUF target path character and which GitHub renames).
deb_name() { echo "$1_${SYMBOLON_VERSION}_$2.deb"; }
rpm_name() {
  case "$2" in
    amd64) echo "$1-$SYMBOLON_VERSION.x86_64.rpm" ;;
    arm64) echo "$1-$SYMBOLON_VERSION.aarch64.rpm" ;;
    *) return 1 ;;
  esac
}

names() {
  need_version
  packages | while read -r name arch _; do
    deb_name "$name" "$arch"
    rpm_name "$name" "$arch"
  done
}

# pack NAME ARCH BINDIR
pack() {
  PKG_ARCH="$2" BIN_DIR="$3" "$nfpm" package --config "packaging/nfpm/$1.yaml" --packager deb \
    --target "$out/$(deb_name "$1" "$2")" >/dev/null
  PKG_ARCH="$2" BIN_DIR="$3" "$nfpm" package --config "packaging/nfpm/$1.yaml" --packager rpm \
    --target "$out/$(rpm_name "$1" "$2")" >/dev/null
}

case "${1:-}" in
  build)
    [ "$#" -eq 2 ] || usage
    build "$2"
    ;;
  names)
    [ "$#" -eq 1 ] || usage
    names
    ;;
  verify)
    [ "$#" -eq 4 ] || usage
    verify "$2" "$3" "$4"
    ;;
  compare)
    [ "$#" -eq 3 ] || usage
    compare "$2" "$3"
    ;;
  *) usage ;;
esac
