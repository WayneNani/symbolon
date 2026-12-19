#!/usr/bin/env bash
# Owner step between the release workflow and publishing (spec/review-draft0.md H6b, docs/betrieb.md):
# downloads the draft release <tag>, checks SHA256SUMS against the assets and the cosign signature against the
# release workflow's identity, rebuilds locally from the tagged commit and compares byte for byte: the binaries, the
# desktop app (podman, tools/desktop/Containerfile; its embedded UI bundle is part of the binary, OI-76), the
# Flatpak bundle (podman, privileged), the deb and rpm packages (a native signature on the asset is allowed, the
# rest must match: scripts/packages.sh compare) and the browser extension packages (needs node of
# extension/.nvmrc). It pulls the server image by the digest that SHA256SUMS covers and checks its content against
# the local build (scripts/image-verify.sh: platforms, base layers, file system, binaries, link pages,
# configuration). SHA256SUMS must list exactly the expected assets. Only if everything matches it prints the
# command for the offline signature with the hardware key.
#
# Usage: scripts/release-verify.sh <tag>      (clean checkout of exactly that tag; needs gh, cosign, sha256sum,
#                                              podman, jq, GNU tar, ar, go; PODMAN overrides the podman command,
#                                              e.g. PODMAN="distrobox-host-exec podman")
# Output and the downloaded assets: out/release-verify/<tag>/
set -euo pipefail

tag="${1:?usage: scripts/release-verify.sh <tag>}"
repo="$(gh repo view --json nameWithOwner --jq .nameWithOwner)"

if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
  echo "release-verify: the working tree has changes; check out $tag cleanly" >&2
  exit 1
fi
if [ "$(git rev-parse HEAD)" != "$(git rev-parse "$tag^{commit}")" ]; then
  echo "release-verify: HEAD is not $tag; run: git checkout $tag" >&2
  exit 1
fi

dir="out/release-verify/$tag"
mkdir -p "$dir/assets"
echo "== downloading the draft release $tag"
gh release download "$tag" --repo "$repo" --dir "$dir/assets" --clobber

cd "$dir/assets"
echo "== SHA256SUMS covers every asset and matches"
sha256sum --strict -c SHA256SUMS
ls -1 | grep -v -x -e SHA256SUMS -e SHA256SUMS.sig -e SHA256SUMS.sigstore.json | sort > ../have
awk '{sub(/^\*/, "", $2); print $2}' SHA256SUMS | sort > ../listed
diff -u ../listed ../have

echo "== cosign signature of SHA256SUMS (release workflow at $tag)"
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/$repo/.github/workflows/release.yml@refs/tags/$tag" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
cd - >/dev/null

echo "== rebuilding locally (make release-binaries, version ${tag#v}, commit of $tag) and comparing"
SYMBOLON_VERSION="${tag#v}" SYMBOLON_COMMIT="$(git rev-parse HEAD)" make release-binaries >/dev/null
fail=0
for bin in out/release/linux_*/*; do
  plat="$(basename "$(dirname "$bin")")"
  asset="$dir/assets/$(basename "$bin")_$plat"
  if ! cmp -s "$bin" "$asset"; then
    echo "MISMATCH: $bin differs from $(basename "$asset")" >&2
    fail=1
  fi
done
for asset in "$dir"/assets/symbolon*_linux_*; do
  case "$asset" in *.json | *.txt | */symbolon-desktop_linux_amd64) continue ;; esac
  name="$(basename "$asset")"
  plat="linux_${name##*_linux_}"
  if [ ! -f "out/release/$plat/${name%_linux_*}" ]; then
    echo "MISSING: no local build for $name" >&2
    fail=1
  fi
done
podman="${PODMAN:-podman}"
commit="$(git rev-parse HEAD)"
echo "== rebuilding the desktop app (make desktop, $podman) and comparing"
SYMBOLON_VERSION="${tag#v}" SYMBOLON_COMMIT="$commit" make desktop PODMAN="$podman" >/dev/null
if ! cmp -s out/desktop/symbolon-desktop "$dir/assets/symbolon-desktop_linux_amd64"; then
  echo "MISMATCH: out/desktop/symbolon-desktop differs from symbolon-desktop_linux_amd64" >&2
  fail=1
fi
echo "== rebuilding the Flatpak bundles (make flatpak, $podman) and comparing"
SYMBOLON_VERSION="${tag#v}" SYMBOLON_COMMIT="$commit" make flatpak PODMAN="$podman" >/dev/null
for b in symbolon-desktop.flatpak symbolon-hid.flatpak; do
  if ! cmp -s "out/flatpak/$b" "$dir/assets/$b"; then
    echo "MISMATCH: out/flatpak/$b differs from the release asset" >&2
    fail=1
  fi
done
echo "== rebuilding the deb and rpm packages (make packages) and comparing"
rm -rf out/packages
SYMBOLON_VERSION="${tag#v}" make packages >/dev/null
for pkg in out/packages/*; do
  asset="$dir/assets/$(basename "$pkg")"
  if [ ! -f "$asset" ] || ! scripts/packages.sh compare "$asset" "$pkg"; then
    echo "MISMATCH: $pkg differs from the release asset (apart from a native signature)" >&2
    fail=1
  fi
done
for asset in "$dir"/assets/*.deb "$dir"/assets/*.rpm; do
  if [ -e "$asset" ] && [ ! -f "out/packages/$(basename "$asset")" ]; then
    echo "MISSING: no local build for $(basename "$asset")" >&2
    fail=1
  fi
done
echo "== rebuilding the browser extension packages (npm ci --ignore-scripts, npm run zip) and comparing"
want_node="v$(cat extension/.nvmrc)"
if [ "$(node --version)" != "$want_node" ]; then
  echo "warning: node $(node --version), the release uses $want_node (extension/.nvmrc)" >&2
fi
(cd extension && npm ci --ignore-scripts >/dev/null && npm run zip >/dev/null)
for z in symbolon-chromium.zip symbolon-firefox.zip; do
  if ! cmp -s "extension/dist/$z" "$dir/assets/$z"; then
    echo "MISMATCH: extension/dist/$z differs from the release asset" >&2
    fail=1
  fi
done

echo "== SHA256SUMS lists exactly the expected assets"
{
  for bin in out/release/linux_*/*; do
    name="$(basename "$bin")_$(basename "$(dirname "$bin")")"
    printf '%s\n%s.spdx.json\n' "$name" "$name"
  done
  printf '%s\n' symbolon-desktop_linux_amd64 symbolon-desktop_linux_amd64.spdx.json symbolon-desktop.flatpak \
    symbolon-hid.flatpak \
    symbolon-chromium.zip symbolon-firefox.zip symbolon-server-image.txt \
    symbolon-server-image_linux_amd64.spdx.json symbolon-server-image_linux_arm64.spdx.json
  for pkg in out/packages/*; do basename "$pkg"; done
} | LC_ALL=C sort > "$dir/expected"
LC_ALL=C sort "$dir/listed" > "$dir/listed.sorted"
if ! diff -u "$dir/expected" "$dir/listed.sorted"; then
  echo "MISMATCH: SHA256SUMS does not list exactly the expected assets (- missing, + unexpected)" >&2
  fail=1
fi

image="$(cat "$dir/assets/symbolon-server-image.txt")"
case "$image" in
  "ghcr.io/${repo,,}/symbolon-server@sha256:"*) ;;
  *)
    echo "MISMATCH: symbolon-server-image.txt is not ghcr.io/${repo,,}/symbolon-server by digest: $image" >&2
    fail=1
    ;;
esac
echo "== server image: content (scripts/image-verify.sh, $podman)"
if ! PODMAN="$podman" scripts/image-verify.sh "$image" "$dir/image"; then
  fail=1
fi

if [ "$fail" -ne 0 ]; then
  echo "release-verify: the release assets are NOT reproducible from $tag; do not sign" >&2
  exit 1
fi
echo "release-verify: all binaries, the desktop app, the Flatpak bundle, the deb and rpm packages, the extension packages and the content of the server image match the local build of $tag"
echo "image: $image (its digest is covered by SHA256SUMS; content checked above)"
cat <<EOF

Next (offline signature, touch and PIN on YubiKey A or B; SSH_AUTH_SOCK= keeps a desktop agent out of the way):
  SSH_AUTH_SOCK= ssh-keygen -Y sign -f ~/.ssh/id_ed25519_sk_symbolon_release_yubikey-a -n symbolon-release $dir/assets/SHA256SUMS
  ssh-keygen -Y verify -f release/allowed_signers -I release@symbolon.space -n symbolon-release \\
    -s $dir/assets/SHA256SUMS.sig < $dir/assets/SHA256SUMS
  gh release upload $tag $dir/assets/SHA256SUMS.sig --repo $repo
Then approve the "publish" job of the release workflow (environment "release"), or re-run it if it already failed.

After the release is published, add it to the update repository (docs/release.md, "Update-Metadaten"):
  go run ./cmd/symbolon-tuf release -dir release/tuf -tag $tag -assets $dir/assets -expires 90d
  SSH_AUTH_SOCK= go run ./cmd/symbolon-tuf sign -dir release/tuf -key ~/.ssh/id_ed25519_sk_symbolon_tuf_targets_yubikey-a release/tuf/<n>.targets.json
and open a pull request with release/tuf/<n>.targets.json; the workflow tuf publishes it after the merge.
EOF
