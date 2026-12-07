#!/bin/sh
# Smoke test of the sandboxed desktop app (OI-162, docs/release.md "Flatpak"). Runs inside the pinned
# flatpak-github-actions image as an unprivileged user (make flatpak-smoke, release.yml job flatpak-smoke) with the
# bundle and the test binary of server/internal/e2e/flatpak read-only at /out and a throwaway Postgres in the same
# network namespace (SYMBOLON_TEST_DATABASE_URL). It installs the bundle for a throwaway user (the GNOME runtime
# comes from the image's system installation, nothing is downloaded) and runs the test, which starts the API server,
# the buses and the driver in the app's sandbox (see the test's package comment for what it checks).
set -eu
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
export HOME="$work/home" XDG_RUNTIME_DIR="$work/run" SYMBOLON_FLATPAK_SMOKE=1 SYMBOLON_REQUIRE_DBUS=1
mkdir -p "$HOME" "$XDG_RUNTIME_DIR"
chmod 700 "$XDG_RUNTIME_DIR"
flatpak --user install --noninteractive --no-related /out/symbolon-desktop.flatpak
/out/smoke/flatpak.test -test.run '^TestFlatpakSandbox$' -test.count=1 -test.v -test.timeout=6m
