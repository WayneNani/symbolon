#!/usr/bin/env bash
# Adds a published release to the TUF repository (spec/16 §4, docs/release.md "Update-Metadaten"): after
# scripts/release-verify.sh <tag> has checked the draft and the owner signed SHA256SUMS, this writes the next
# release/tuf/<n>.targets.json with every asset of the release (checked against SHA256SUMS and its signature by a
# release key of the newest root) and signs it with a targets key (PIN and touch). Then open a pull request with
# the new file; the workflow tuf publishes it after the merge.
#
# Usage: scripts/tuf/add-release.sh <tag> <targets key file>   (run from the repository root, after release-verify)
set -euo pipefail
tag="${1:?usage: scripts/tuf/add-release.sh <tag> <targets key file>}"
key="${2:?usage: scripts/tuf/add-release.sh <tag> <targets key file>}"
assets="out/release-verify/$tag/assets"
if [ ! -f "$assets/SHA256SUMS.sig" ]; then
  echo "add-release: $assets/SHA256SUMS.sig is missing; run scripts/release-verify.sh $tag and sign first" >&2
  exit 1
fi
tool=(go run ./cmd/symbolon-tuf)
out="$("${tool[@]}" release -dir release/tuf -tag "$tag" -assets "$assets" -expires 90d)"
echo "$out"
file="${out%% written*}"
"${tool[@]}" sign -dir release/tuf -key "$key" "$file"
echo
echo "Next: git checkout -b tuf-$tag && git add $file && git commit -S -m \"TUF: $tag\" && open a pull request."
echo "After the merge the workflow tuf publishes the metadata; check with: symbolon update check"
