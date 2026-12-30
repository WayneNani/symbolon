#!/bin/sh
# Builds the Flatpak bundles of the desktop app and its FIDO device broker (docs/release.md "Flatpak", OI-162). Runs inside the pinned
# flatpak-github-actions image (make flatpak, release.yml job flatpak; privileged, flatpak-builder runs bubblewrap)
# with the source tree read-only at /src and the output directory at /out.
#
#   SYMBOLON_VERSION   release version without "v" (default: dev)
#   SYMBOLON_COMMIT    full commit hash (default: none)
#   SOURCE_DATE_EPOCH  build time and commit time of the OSTree commit (required: the commit time of the source)
#
# Output: /out/symbolon-desktop.flatpak, /out/symbolon-hid.flatpak (the FIDO device broker, spec/27) and their
# .files lists (every file of the bundle with its OSTree content checksum and mode). Reproducible: the same source, version, commit and SOURCE_DATE_EPOCH give the
# same OSTree commit and, after bundle-timestamp.py, the same bundle byte for byte; release.yml builds it on two
# runners and compares, scripts/release-verify.sh rebuilds it. The installed bundle must answer --version with the
# version inside the sandbox.
set -eu

version="${SYMBOLON_VERSION:-dev}"
commit="${SYMBOLON_COMMIT:-}"
case "$version" in
  "" | *[!0-9A-Za-z.-]*)
    echo "flatpak: SYMBOLON_VERSION may only contain 0-9, A-Z, a-z, '.' and '-'" >&2
    exit 2
    ;;
esac
case "${#commit}:$commit" in
  0: | 40:* | 64:*) ;;
  *)
    echo "flatpak: SYMBOLON_COMMIT must be a full commit hash" >&2
    exit 2
    ;;
esac
case "$commit" in
  *[!0-9a-f]*)
    echo "flatpak: SYMBOLON_COMMIT must be a full commit hash" >&2
    exit 2
    ;;
esac
case "${SOURCE_DATE_EPOCH:-}" in
  "" | *[!0-9]*)
    echo "flatpak: SOURCE_DATE_EPOCH must be set (seconds)" >&2
    exit 2
    ;;
esac

export HOME=/out/home
arch="$(flatpak --default-arch)"
rm -rf /out/repo

# bundle APP NAME builds packaging/flatpak/APP.yml into /out/repo and /out/NAME.flatpak with its file list.
bundle() {
  app="$1"
  name="$2"
  # The manifest with the version and commit filled in and the source directory as an absolute path (/src is
  # read-only, so the copy lives in /out).
  manifest="/out/$app.yml"
  sed -e "s|^        SYMBOLON_VERSION: dev\$|        SYMBOLON_VERSION: \"$version\"|" \
    -e "s|^        SYMBOLON_COMMIT: \"\"\$|        SYMBOLON_COMMIT: \"$commit\"|" \
    -e 's|^        path: \.\./\.\.$|        path: /src|' "/src/packaging/flatpak/$app.yml" > "$manifest"
  for want in "SYMBOLON_VERSION: \"$version\"" "SYMBOLON_COMMIT: \"$commit\"" "path: /src"; do
    grep -qF "$want" "$manifest" || {
      echo "flatpak: could not set '$want' in $app.yml" >&2
      exit 1
    }
  done
  rm -rf /out/build /out/state
  flatpak-builder --disable-rofiles-fuse --disable-cache --force-clean --state-dir=/out/state \
    --override-source-date-epoch="$SOURCE_DATE_EPOCH" --default-branch=stable --repo=/out/repo /out/build "$manifest"
  flatpak build-bundle /out/repo "/out/$name.flatpak" "$app" stable
  # build-bundle stamps the bundle with the clock; the OSTree commit already carries SOURCE_DATE_EPOCH.
  python3 -P /src/packaging/flatpak/bundle-timestamp.py "/out/$name.flatpak"
  ref="app/$app/$arch/stable"
  ostree --repo=/out/repo ls -R -C "$ref" > "/out/$name.flatpak.files"
  ostree --repo=/out/repo show "$ref"
}

# smoke APP NAME COMMAND... installs the bundle for a throwaway user and asks each COMMAND for the version in the sandbox.
smoke() {
  app="$1"
  flatpak --user install --noninteractive --no-related "/out/$2.flatpak"
  shift 2
  for command; do
    got="$(flatpak run --command="$command" "$app" --version)"
    if [ "$got" != "$command $version" ]; then
      echo "flatpak: the sandboxed $command reports '$got', want '$command $version'" >&2
      exit 1
    fi
    echo "flatpak: $got"
  done
}

desktop-file-validate /src/packaging/flatpak/space.symbolon.Desktop.desktop
appstreamcli validate --no-net /src/packaging/flatpak/space.symbolon.Desktop.metainfo.xml

rm -rf "$HOME"
mkdir -p "$HOME"
bundle space.symbolon.Desktop symbolon-desktop
smoke space.symbolon.Desktop symbolon-desktop symbolon-desktop symbolon-nm

# The FIDO device broker (spec/27 HB-9): its own bundle; its permissions must be exactly those of HB-9 and its D-Bus
# service file must be exported (activation on demand).
hid=space.symbolon.Desktop.Hid
bundle "$hid" symbolon-hid
smoke "$hid" symbolon-hid symbolon-hid
perms="$(flatpak --user info --show-permissions "$hid")"
fail_perms() {
  echo "flatpak: $hid: $1 (spec/27 HB-9 allows devices=all and its own name only):" >&2
  printf '%s\n' "$perms" >&2
  exit 1
}
printf '%s\n' "$perms" | grep -qx 'devices=all;' || fail_perms "no devices=all"
printf '%s\n' "$perms" | grep -qx "$hid=own" || fail_perms "does not own its name"
# Every other line is a section header, empty, or a "shared" list of unshared namespaces only (!network;!ipc;).
printf '%s\n' "$perms" | grep -vx -e 'devices=all;' -e "$hid=own" -e '\[Context\]' -e '\[Session Bus Policy\]' \
  -e '' -e 'shared=\(![a-z]*;\)*' | grep -q . && fail_perms "other permissions"
service="$HOME/.local/share/flatpak/exports/share/dbus-1/services/$hid.service"
grep -q "^Name=$hid\$" "$service" || {
  echo "flatpak: $hid exports no D-Bus service file" >&2
  exit 1
}

rm -rf "$HOME" /out/build /out/state
sha256sum /out/symbolon-desktop.flatpak /out/symbolon-hid.flatpak
