#!/bin/bash
# Test of scripts/flatpak-repo.sh with the flatpak client (make flatpak-repo-test): runs in the pinned
# flatpak-github-actions image without a network, the source tree read-only at /src. Two versions of a tiny app stand in
# for the bundles of two releases. The app installed from the .flatpakref gets the second one with `flatpak update`; a
# repository that the owner did not sign is neither built nor accepted.
set -euo pipefail
work="$(mktemp -d)"
trap 'kill "${web:-}" 2> /dev/null || true; rm -rf "$work"' EXIT
export HOME="$work/home" GNUPGHOME="$work/gpg" FLATPAK_DIR="$work/release" FLATPAK_URL=http://127.0.0.1:8099/repo
mkdir -p "$HOME" "$FLATPAK_DIR" "$work/www"
mkdir -m 700 "$GNUPGHOME"
app=space.symbolon.Desktop
fail() { echo "flatpak-repo-test: $1" >&2; exit 1; }

key() {
  gpg --batch --quiet --passphrase '' --quick-gen-key "$1 <$1@example.org>" ed25519 sign never
  gpg --list-keys --with-colons "$1@example.org" | awk -F: '$1 == "fpr" { print $10; exit }'
}

# bundles VERSION writes both bundles of a release with that version.
bundles() {
  local id name repo="$work/build-$1"
  mkdir -p "$work/v$1"
  while read -r id name; do
    rm -rf "$work/app"
    flatpak build-init "$work/app" "$id" org.gnome.Sdk org.gnome.Platform 50
    install -D /dev/stdin "$work/app/files/bin/$name" <<< "#!/bin/sh
echo $name $1"
    flatpak build-finish --command="$name" "$work/app"
    flatpak build-export "$repo" "$work/app" stable
    flatpak build-bundle "$repo" "$work/v$1/$name.flatpak" "$id" stable
  done << EOF
$app symbolon-desktop
$app.Hid symbolon-hid
EOF
}

# release VERSION KEY [KEY...] signs the release with that version with the first key and publishes it with all of them.
release() {
  gpg --armor --export "${@:2}" > "$FLATPAK_DIR/keys.asc"
  /src/scripts/flatpak-repo.sh sign "v$1" "$work/v$1" "$2"
  rm -rf "$work/www/repo"
  /src/scripts/flatpak-repo.sh site "$work/v$1" "$work/www/repo"
}
installed() { [ "$(flatpak run --command=symbolon-desktop "$app")" = "symbolon-desktop $1" ] || fail "version $1 is not installed"; }

owner="$(key owner)"
other="$(key other)"
bundles 1
sleep 1 # flatpak takes a commit only if it is newer
bundles 2
sleep 1
bundles 3
python3 -m http.server -b 127.0.0.1 -d "$work/www" 8099 2> /dev/null &
web=$!

release 1 "$owner"
flatpak --user install --noninteractive --no-deps "$FLATPAK_URL/symbolon-desktop.flatpakref"
installed 1
flatpak --user install --noninteractive --no-deps symbolon "$app.Hid"

# Not signed by the owner: no repository is built, and a client that is served one keeps its version.
if /src/scripts/flatpak-repo.sh site "$work/v2" "$work/mixed"; then fail "took the bundles of another release"; fi
if /src/scripts/flatpak-repo.sh sign v2 "$work/v2" "$other"; then fail "took a key that is not in keys.asc"; fi
release 2 "$other"
flatpak --user update --noninteractive "$app" || true
installed 1

release 2 "$owner" "$other" # adds a key
flatpak --user update --noninteractive "$app"
installed 2
release 3 "$other" "$owner"
flatpak --user update --noninteractive "$app"
installed 3

release 1 "$owner" # signed, but older
flatpak --user update --noninteractive "$app" || true
installed 3
echo "flatpak-repo-test: ok"
