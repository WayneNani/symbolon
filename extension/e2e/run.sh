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
"$out/symbolon-nm" install >/dev/null

# Nobody can click the browser's question for a host here (spec/14 BX-43): the copy has the test site's from the start.
cp -R "$src/extension/dist/chromium" "$work/extension"
node -e 'const fs = require("fs"), f = process.argv[1], m = JSON.parse(fs.readFileSync(f));
  fs.writeFileSync(f, JSON.stringify({ ...m, host_permissions: ["https://login.localhost/*"] }))' "$work/extension/manifest.json"

export E2E_EXTENSION="$work/extension" \
  E2E_APP="$out/vaultapp.test" \
  E2E_PROFILE="$HOME/.config/chromium" \
  E2E_SOCKET="$XDG_RUNTIME_DIR/symbolon-browser/browser.sock" \
  E2E_PAGE="$src/extension/src/content/corpus/simple.html"
cd "$work"
exec node --test --test-reporter=spec "$src/extension/e2e/e2e.test.mjs"
