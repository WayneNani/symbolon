#!/usr/bin/env bash
# Reproducible build of the share-link recipient page symbolon-share (spec/08 §7, SL-1) and of the submitter page of
# request links (spec/18 §8, the second entry point of this package).
#
#   share/build.sh           build dist/{index.html,share.js,share.css,request.html,request.js,request.css} and print
#                            their SHA-256
#   share/build.sh --check   build and compare with the published hashes in share/SHA256SUMS
#
# Needs the dependencies from the lockfile (npm ci --ignore-scripts; make share-page does both). The output depends
# only on the sources and the locked tool versions: no timestamps, no absolute paths, fixed file names. The server
# serves the files from SYMBOLON_SHARE_DIR (the request page only with SYMBOLON_REQUEST_LINKS=on) and logs their
# SHA-256 at start.
set -euo pipefail
cd "$(dirname "$0")"
export TZ=UTC LC_ALL=C SOURCE_DATE_EPOCH=0
npm run --silent build >/dev/null
cp src/style.css dist/share.css
cat src/style.css src/request.css > dist/request.css
node scripts/finalize.mjs
(cd dist && sha256sum index.html share.js share.css request.html request.js request.css) > dist/SHA256SUMS
cat dist/SHA256SUMS
if [ "${1:-}" = "--check" ]; then
  diff -u SHA256SUMS dist/SHA256SUMS
  echo "share and request pages: identical to the published hashes"
fi
