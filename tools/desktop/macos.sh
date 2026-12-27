#!/bin/sh
# Builds out/desktop/Symbolon.app on a Mac with Apple silicon (Command Line Tools and Go, no Xcode). The UI must be in
# desktop/frontend/dist already (docs/desktop.md). The app is signed ad hoc, for this Mac: a release needs a Developer
# ID and notarization.
set -eu
cd "$(dirname "$0")/../.."
app="$PWD/out/desktop/Symbolon.app"
[ -f desktop/frontend/dist/index.html ] || { echo "desktop/frontend/dist has no UI (docs/desktop.md)" >&2; exit 1; }
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources" "$work/i.iconset"

export CGO_ENABLED=1 CGO_CFLAGS="-O2 -mmacosx-version-min=13.0" CGO_LDFLAGS="-mmacosx-version-min=13.0"
(cd desktop && go generate ./internal/enclave && go build -trimpath -buildvcs=false -ldflags "-s -w" \
  -tags desktop,production -o "$app/Contents/MacOS/symbolon-desktop" .)
# The CLI, with cgo: security keys through IOKit and the sandbox of the import (spec/05 §2.1, spec/11 IE-2a).
go build -trimpath -buildvcs=false -ldflags "-s -w" -o "$app/Contents/MacOS/symbolon" ./cmd/symbolon
# The native-messaging host of the browser extension (docs/extension.md).
CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-s -w" -o "$app/Contents/MacOS/symbolon-nm" ./cmd/symbolon-nm

for s in 16 32 128 256 512; do
  for x in 1 2; do
    n="icon_${s}x${s}"; [ $x = 1 ] || n="$n@2x"
    sips -s format png -z $((s * x)) $((s * x)) packaging/flatpak/space.symbolon.Desktop.svg \
      --out "$work/i.iconset/$n.png" >/dev/null
  done
done
iconutil -c icns -o "$app/Contents/Resources/symbolon.icns" "$work/i.iconset"

cat >"$app/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDevelopmentRegion</key><string>de</string>
	<key>CFBundleExecutable</key><string>symbolon-desktop</string>
	<key>CFBundleIconFile</key><string>symbolon</string>
	<key>CFBundleIdentifier</key><string>space.symbolon.Desktop</string>
	<key>CFBundleName</key><string>Symbolon</string>
	<key>CFBundlePackageType</key><string>APPL</string>
	<key>LSMinimumSystemVersion</key><string>13.0</string>
	<key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST
# The hardened runtime keeps debuggers of the same user out of the app's memory (spec/09 SA-21).
codesign --force --options runtime --sign - "$app/Contents/MacOS/symbolon" "$app/Contents/MacOS/symbolon-nm"
codesign --force --options runtime --sign - "$app"
echo "built $app"
