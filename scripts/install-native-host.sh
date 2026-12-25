#!/usr/bin/env bash
# Installs the native-messaging manifests of the Symbolon browser extension for the current user on Linux
# and macOS (spec/14 BX-30, docs/extension.md). The manifests name the absolute path of symbolon-nm and allow only the
# Symbolon extension: Chromium-based browsers by extension origin (allowed_origins), Firefox by add-on id
# (allowed_extensions).
#
#   scripts/install-native-host.sh [--host /abs/path/symbolon-nm] [--chromium-id <32 letters a-p>]... [--uninstall]
#
# Without --host the program is looked up as ~/.local/bin/symbolon-nm (macOS: in /Applications/Symbolon.app), then on
# PATH. --chromium-id adds a further extension id (for example a store listing, OI-131) next to the development id
# pinned in the template.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
templates="$here/extension/native"
host=""
uninstall=0
ids=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    --host) host="$2"; shift 2 ;;
    --chromium-id) ids+=("$2"); shift 2 ;;
    --uninstall) uninstall=1; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

chromium_dirs=(
  "$HOME/.config/google-chrome/NativeMessagingHosts"
  "$HOME/.config/chromium/NativeMessagingHosts"
  "$HOME/.config/microsoft-edge/NativeMessagingHosts"
  "$HOME/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts"
)
firefox_dirs=("$HOME/.mozilla/native-messaging-hosts")
installed="$HOME/.local/bin/symbolon-nm"
if [ "$(uname)" = Darwin ]; then
  support="$HOME/Library/Application Support"
  chromium_dirs=(
    "$support/Google/Chrome/NativeMessagingHosts"
    "$support/Chromium/NativeMessagingHosts"
    "$support/Microsoft Edge/NativeMessagingHosts"
    "$support/BraveSoftware/Brave-Browser/NativeMessagingHosts"
  )
  firefox_dirs=("$support/Mozilla/NativeMessagingHosts")
  installed="/Applications/Symbolon.app/Contents/MacOS/symbolon-nm"
fi
name="space.symbolon.nm.json"

if [ "$uninstall" -eq 1 ]; then
  for d in "${chromium_dirs[@]}" "${firefox_dirs[@]}"; do
    rm -f "$d/$name"
  done
  echo "removed $name"
  exit 0
fi

if [ -z "$host" ]; then
  if [ -x "$installed" ]; then
    host="$installed"
  else
    host="$(command -v symbolon-nm || true)"
  fi
fi
case "$host" in
  /*) ;;
  *) echo "symbolon-nm not found; pass --host /absolute/path/symbolon-nm" >&2; exit 1 ;;
esac
if [ ! -x "$host" ]; then
  echo "$host is not an executable" >&2; exit 1
fi
case "$host" in
  *'"'*|*'\'*|*'&'*|*'|'*) echo "the path must not contain quotes, backslashes, & or |" >&2; exit 1 ;;
esac
for id in ${ids[@]+"${ids[@]}"}; do # bash 3.2 of macOS: an empty array counts as unset
  if ! [[ "$id" =~ ^[a-p]{32}$ ]]; then
    echo "invalid Chromium extension id: $id" >&2; exit 1
  fi
done

origins=""
for id in ${ids[@]+"${ids[@]}"}; do
  origins+=", \"chrome-extension://$id/\""
done

install() { # template, directory
  mkdir -p "$2"
  sed -e "s|@PATH@|$host|" -e "s|\(\"chrome-extension://[a-p]*/\"\)\]|\1$origins]|" "$1" > "$2/$name.tmp"
  chmod 0644 "$2/$name.tmp"
  mv "$2/$name.tmp" "$2/$name"
  echo "installed $2/$name"
}
for d in "${chromium_dirs[@]}"; do
  install "$templates/space.symbolon.nm.chromium.json" "$d"
done
for d in "${firefox_dirs[@]}"; do
  install "$templates/space.symbolon.nm.firefox.json" "$d"
done
