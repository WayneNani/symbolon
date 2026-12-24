#!/usr/bin/env bash
# Mutation testing of a TypeScript package with Stryker (tools/stryker: own package and lockfile, never shipped).
# Usage: scripts/stryker.sh extension|share|ui [stryker options]   (e.g. --mutate src/content/forms.ts)
# Environment: STRYKER_JOBS (test runners at the same time, default 4), NPM.
# Needs `npm ci --ignore-scripts` in the package and in tools/stryker. Works on a copy in out/stryker/<package>, the
# checkout stays as it is; the reports are out/stryker/<package>-mutation.{json,html}. Fails below the package's
# threshold (tools/stryker/stryker.config.mjs).
set -euo pipefail
cd "$(dirname "$0")/.."
pkg="${1:-}"
case "$pkg" in
  extension | share | ui) shift ;;
  *) echo "usage: scripts/stryker.sh extension|share|ui [stryker options]" >&2; exit 2 ;;
esac
root="$PWD"
for d in "$pkg" tools/stryker; do
  if [ ! -d "$d/node_modules" ]; then echo "stryker: run npm ci --ignore-scripts in $d first" >&2; exit 2; fi
done
work="$root/out/stryker/$pkg"
rm -rf "$work"
mkdir -p "$work"
# Relative imports of the tests reach the shared vectors (spec/, core/browserext), so the copy keeps the layout.
git ls-files -z --cached --others --exclude-standard -- "$pkg" spec/test-vectors core/browserext/testdata |
  tar --null --ignore-failed-read -T - -cf - 2>/dev/null | tar -xf - -C "$work"
cp -a --reflink=auto "$pkg/node_modules" "$work/$pkg/node_modules"
status=0
(cd "$work/$pkg" && STRYKER_PACKAGE="$pkg" nice -n 10 \
  node "$root/tools/stryker/node_modules/@stryker-mutator/core/bin/stryker.js" run \
  "$root/tools/stryker/stryker.config.mjs" "$@") || status=$?
for f in json html; do
  if [ -f "$work/$pkg/reports/mutation.$f" ]; then
    cp "$work/$pkg/reports/mutation.$f" "$root/out/stryker/$pkg-mutation.$f"
  fi
done
exit "$status"
