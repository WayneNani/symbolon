#!/bin/sh
# Entry of the container of make extension-e2e (docs/extension.md "Ende-zu-Ende-Test", OI-133). The repository is
# mounted read-only at /src with the extension built (extension/dist/chromium), the binaries of out/extension-e2e
# and extension/e2e/node_modules installed from the lockfile. Everything the test writes (home, profile, socket)
# lives in a fresh directory of the container and is gone with it.
set -eu
src=/src
out="$src/out/extension-e2e"
work="$(mktemp -d)"
export HOME="$work/home" XDG_RUNTIME_DIR="$work/run"
mkdir -p "$HOME"
mkdir -m 0700 "$XDG_RUNTIME_DIR"

# The host as a user installs it: the manifest names symbolon-nm and allows only the pinned extension id. Chromium
# looks for user-level manifests in <user data dir>/NativeMessagingHosts; the profile below is ~/.config/chromium.
"$src/scripts/install-native-host.sh" --host "$out/symbolon-nm" >/dev/null

export E2E_EXTENSION="$src/extension/dist/chromium" \
  E2E_APP="$out/vaultapp.test" \
  E2E_PROFILE="$HOME/.config/chromium" \
  E2E_SOCKET="$XDG_RUNTIME_DIR/symbolon/browser.sock" \
  E2E_PAGE="$src/extension/src/content/corpus/simple.html"
cd "$work"
exec node --test --test-reporter=spec "$src/extension/e2e/e2e.test.mjs"
