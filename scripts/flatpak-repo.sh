#!/usr/bin/env bash
# The Flatpak repository https://updates.symbolon.space/flatpak (OI-161, docs/release.md "Flatpak"). Its content comes
# from the bundles of a release. What makes a client take it is small and signed offline by the owner: the summary, which
# names the commit of each app, and a signature of each commit. These files are checked in under release/flatpak/repo, so
# the CI can only publish what the owner signed.
#
# Usage: scripts/flatpak-repo.sh sign <tag> <directory> <key id>
#            Signs the bundles in <directory> (out/flatpak after scripts/release-verify.sh <tag>) and writes
#            release/flatpak/. Needs flatpak, ostree and gpg; <key id> is one of the keys in release/flatpak/keys.asc.
#        scripts/flatpak-repo.sh site <directory> <output>
#            Builds the repository from the bundles in <directory> and release/flatpak/ (tuf.yml) and pulls it as a
#            client does. Needs ostree and gpg.
# Environment (for the test): FLATPAK_DIR (default: release/flatpak), FLATPAK_URL (default: the address above).
set -euo pipefail
signed="${FLATPAK_DIR:-release/flatpak}"
url="${FLATPAK_URL:-https://updates.symbolon.space/flatpak}"

# apps prints the app id and the bundle of every app.
apps() { printf '%s\n' "space.symbolon.Desktop symbolon-desktop" "space.symbolon.Desktop.Hid symbolon-hid"; }

sign() {
  local tag="$1" dir="$2" key="$3" repo="$work/repo" app name
  ostree init --repo="$repo" --mode=archive
  while read -r app name; do
    flatpak build-import-bundle --no-update-summary --gpg-sign="$key" "$repo" "$dir/$name.flatpak"
  done < <(apps)
  # The signed summary carries every key: a client takes over one that was added after its installation.
  flatpak build-update-repo --no-update-appstream --no-summary-index --title=Symbolon --gpg-import="$keys" \
    --gpg-sign="$key" "$repo"
  rm -rf "$signed/repo"
  mkdir -p "$signed/repo"
  (cd "$repo" && { find summary summary.sig refs -type f; find objects -name '*.commitmeta'; } | tar -c -T -) |
    tar -x -C "$signed/repo"
  printf '%s\n' "$tag" > "$signed/tag"
  site "$dir" "$work/site"
  echo "flatpak-repo: $signed holds the signatures for $tag; submit it as a pull request"
}

site() {
  local dir="$1" out="$2" app name
  ostree init --repo="$out" --mode=archive
  while read -r app name; do
    ostree static-delta apply-offline --repo="$out" "$dir/$name.flatpak"
  done < <(apps)
  cp -R "$signed/repo/." "$out/"
  # As a client: signatures of the summary and of the commits, and every object against its hash.
  ostree init --repo="$work/client" --mode=bare-user-only
  ostree remote add --repo="$work/client" --gpg-import="$keys" --set=gpg-verify=true --set=gpg-verify-summary=true \
    symbolon "file://$(realpath "$out")"
  while read -r app name; do
    ostree pull --repo="$work/client" symbolon "app/$app/x86_64/stable"
    cat > "$out/$name.flatpakref" << EOF
[Flatpak Ref]
Name=$app
Branch=stable
Url=$url
SuggestRemoteName=symbolon
IsRuntime=false
RuntimeRepo=https://dl.flathub.org/repo/flathub.flatpakrepo
GPGKey=$(base64 -w 0 "$keys")
EOF
  done < <(apps)
}

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
keys="$work/keys.gpg"
if [ $# -gt 2 ]; then gpg --batch --dearmor -o "$keys" "$signed/keys.asc"; fi
case "${1:-}:$#" in
  sign:4) sign "$2" "$3" "$4" ;;
  site:3) site "$2" "$3" ;;
  *)
    sed -n 's/^# Usage: \|^#        \(scripts\)/\1/p' "$0" >&2
    exit 2
    ;;
esac
