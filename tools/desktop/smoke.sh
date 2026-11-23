#!/bin/sh
# Headless smoke test of the desktop app (docs/desktop.md): starts the binary under Xvfb with a private session
# bus, a temporary data directory and the file key store (there is no Secret Service in the build container), and
# checks that it is still running after a few seconds and has mapped its window "Symbolon". It does not pair or
# unlock (that needs a server and a second device; docs/desktop.md lists the manual steps).
set -eu
bin="$1"
work="$(mktemp -d)"
trap 'kill "${app:-0}" "${xvfb:-0}" 2>/dev/null || true; rm -rf "$work"' EXIT
export HOME="$work/home" XDG_RUNTIME_DIR="$work/run" SYMBOLON_DESKTOP_HOME="$work/data" SYMBOLON_KEY_STORE=file
mkdir -p "$HOME" "$XDG_RUNTIME_DIR" && chmod 700 "$XDG_RUNTIME_DIR"
Xvfb :91 -screen 0 1280x800x24 -nolisten tcp >"$work/xvfb.log" 2>&1 &
xvfb=$!
export DISPLAY=:91 WEBKIT_DISABLE_COMPOSITING_MODE=1 LIBGL_ALWAYS_SOFTWARE=1
sleep 2
dbus-run-session -- "$bin" >"$work/app.log" 2>&1 &
app=$!
found=""
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
  sleep 1
  if ! kill -0 "$app" 2>/dev/null; then
    echo "smoke: the app exited early"; cat "$work/app.log"; exit 1
  fi
  if xwininfo -root -tree 2>/dev/null | grep -q '"Symbolon"'; then found=1; break; fi
done
if [ -z "$found" ]; then
  echo "smoke: no window \"Symbolon\""; cat "$work/app.log"; exit 1
fi
echo "smoke: symbolon-desktop is running with its window"
