#!/bin/sh
# Builds the Flatpak bundle of the desktop app (docs/release.md "Flatpak", OI-162). Runs inside the pinned
# flatpak-github-actions image (make flatpak, release.yml job flatpak; privileged, flatpak-builder runs bubblewrap)
# with the source tree read-only at /src and the output directory at /out.
#
#   SYMBOLON_VERSION   release version without "v" (default: dev)
#   SYMBOLON_COMMIT    full commit hash (default: none)
#   SOURCE_DATE_EPOCH  build time and commit time of the OSTree commit (required: the commit time of the source)
#
# Output: /out/symbolon-desktop.flatpak and /out/symbolon-desktop.flatpak.files (every file of the app with its
# OSTree content checksum and mode). Reproducible: the same source, version, commit and SOURCE_DATE_EPOCH give the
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

app=space.symbolon.Desktop
# The manifest with the version and commit filled in and the source directory as an absolute path (/src is
# read-only, so the copy lives in /out).
manifest="/out/$app.yml"
sed -e "s|^        SYMBOLON_VERSION: dev\$|        SYMBOLON_VERSION: \"$version\"|" \
  -e "s|^        SYMBOLON_COMMIT: \"\"\$|        SYMBOLON_COMMIT: \"$commit\"|" \
  -e 's|^        path: \.\./\.\.$|        path: /src|' "/src/packaging/flatpak/$app.yml" > "$manifest"
for want in "SYMBOLON_VERSION: \"$version\"" "SYMBOLON_COMMIT: \"$commit\"" "path: /src"; do
  grep -qF "$want" "$manifest" || {
    echo "flatpak: could not set '$want' in the manifest" >&2
    exit 1
  }
done

desktop-file-validate "/src/packaging/flatpak/$app.desktop"
appstreamcli validate --no-net "/src/packaging/flatpak/$app.metainfo.xml"

rm -rf /out/repo /out/build /out/state
flatpak-builder --disable-rofiles-fuse --disable-cache --force-clean --state-dir=/out/state \
  --override-source-date-epoch="$SOURCE_DATE_EPOCH" --repo=/out/repo /out/build "$manifest"
flatpak build-bundle /out/repo /out/symbolon-desktop.flatpak "$app"
# build-bundle stamps the bundle with the clock; the OSTree commit already carries SOURCE_DATE_EPOCH.
python3 -P /src/packaging/flatpak/bundle-timestamp.py /out/symbolon-desktop.flatpak
ref="app/$app/$(flatpak --default-arch)/master"
ostree --repo=/out/repo ls -R -C "$ref" > /out/symbolon-desktop.flatpak.files
ostree --repo=/out/repo show "$ref"

# Smoke test in the sandbox: install the bundle for a throwaway user and ask for the version.
export HOME=/out/home
rm -rf "$HOME"
mkdir -p "$HOME"
flatpak --user install --noninteractive --no-related /out/symbolon-desktop.flatpak
got="$(flatpak run --command=symbolon-desktop "$app" --version)"
if [ "$got" != "symbolon-desktop $version" ]; then
  echo "flatpak: the sandboxed app reports '$got', want 'symbolon-desktop $version'" >&2
  exit 1
fi
echo "flatpak: $got"
rm -rf "$HOME" /out/build /out/state
sha256sum /out/symbolon-desktop.flatpak
