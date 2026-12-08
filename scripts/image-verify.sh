#!/usr/bin/env bash
# Content check of the released server image (docs/betrieb.md "Release", scripts/release-verify.sh): the digest in
# symbolon-server-image.txt is covered by the owner's offline signature over SHA256SUMS, so the image must be what
# server/deploy/Containerfile builds from the tag, not only what the release workflow says it built. Pulls the image
# by digest (podman checks the index against the digest) and fails unless
#   - the index has exactly linux/amd64 and linux/arm64;
#   - each platform's layers are those of the pinned distroless base (last FROM of the Containerfile) plus two;
#   - each platform's file system is the base's, unchanged (mode, owner, size, link target, content), plus only
#     /usr/local/bin/symbolon-server and symbolon-admin byte-identical to out/release/linux_<arch>/, the link pages
#     of share/SHA256SUMS in /usr/share/symbolon/share and their directories (owned by root, no special bits);
#   - the configuration is the base's with User 65532:65532, Entrypoint /usr/local/bin/symbolon-server, no Cmd, no
#     volumes, the base's working directory and the base's environment plus SYMBOLON_LISTEN_ADDR=0.0.0.0:8080.
# No container is started: the file systems come from `podman create` and `podman export`.
#
# Usage: scripts/image-verify.sh <image@sha256:digest> <work dir>
#   run from the repository root at the release tag after `make release-binaries` with the tag's version and commit;
#   needs podman (PODMAN overrides the command, e.g. PODMAN="distrobox-host-exec podman"), jq, GNU tar, sha256sum.
set -euo pipefail

image="${1:?usage: scripts/image-verify.sh <image@sha256:digest> <work dir>}"
img="${2:?usage: scripts/image-verify.sh <image@sha256:digest> <work dir>}"
read -r -a pm <<< "${PODMAN:-podman}" # the command as words (PODMAN may carry a prefix)
fail=0

base="$(awk '$1 == "FROM" && $2 ~ /^gcr\.io\/distroless\// {ref = $2} END {print ref}' server/deploy/Containerfile)"
case "$base" in
  *@sha256:????????????????????????????????????????????????????????????????) ;;
  *)
    echo "image-verify: no distroless base pinned by digest in server/deploy/Containerfile" >&2
    exit 1
    ;;
esac
case "$image" in
  *@sha256:????????????????????????????????????????????????????????????????) ;;
  *)
    echo "MISMATCH: not an image reference by digest: $image" >&2
    exit 1
    ;;
esac
rm -rf "$img"
mkdir -p "$img"

# rootfs_list TAR: one line per entry of a container export, "name<TAB>mode<TAB>uid/gid<TAB>size" (a link's target
# is part of its name; times are left out), sorted.
rootfs_list() {
  tar --numeric-owner -tvf "$1" | awk -v OFS='\t' '{
    name = $6; for (i = 7; i <= NF; i++) name = name " " $i
    sub(/^\.\//, "", name); sub(/\/$/, "", name)
    if (name != "" && name != ".") print name, $1, $2, $3
  }' | LC_ALL=C sort
}
# rootfs_hashes TAR: "name<TAB>sha256" of every regular file of a container export, sorted.
rootfs_hashes() {
  # shellcheck disable=SC2016 # expanded by the shell tar starts for each file
  tar -xf "$1" --to-command='printf "%s\t%s\n" "${TAR_FILENAME#./}" "$(sha256sum | cut -c1-64)"' | LC_ALL=C sort
}
# image_export ID TAR: the file system of an image (a container is created, never started).
image_export() {
  local ctr
  ctr="$("${pm[@]}" create "$1")"
  "${pm[@]}" export -o "$2" "$ctr"
  "${pm[@]}" rm "$ctr" >/dev/null
}
# in_names NAMES FILE: the lines of FILE whose first field is a line of NAMES (-v: is not).
in_names() {
  local neg=0
  if [ "$1" = -v ]; then
    neg=1
    shift
  fi
  awk -F '\t' -v neg="$neg" 'NR == FNR {keep[$1]; next} (($1 in keep) != neg)' "$1" "$2"
}

echo "== image $image (base $base)"
# Fetching by digest makes podman check the index against the digest that SHA256SUMS covers.
"${pm[@]}" manifest inspect "$image" > "$img/index.json"
platforms="$(jq -r '[.manifests[] | .platform.os + "/" + .platform.architecture] | sort | join(" ")' "$img/index.json")"
if [ "$platforms" != "linux/amd64 linux/arm64" ]; then
  echo "MISMATCH: the image index has the platforms '$platforms', want exactly linux/amd64 and linux/arm64" >&2
  fail=1
fi

{
  printf '%s\n' usr usr/local usr/local/bin usr/local/bin/symbolon-server usr/local/bin/symbolon-admin \
    usr/share usr/share/symbolon usr/share/symbolon/share
  awk '{print "usr/share/symbolon/share/" $2}' share/SHA256SUMS
} > "$img/allowed"

for arch in amd64 arm64; do
  echo "== linux/$arch: layers, configuration, file system, binaries, link pages"
  id="$("${pm[@]}" pull -q --platform "linux/$arch" "$image")"
  bid="$("${pm[@]}" pull -q --platform "linux/$arch" "$base")"
  "${pm[@]}" image inspect "$id" | jq '.[0]' > "$img/$arch.json"
  "${pm[@]}" image inspect "$bid" | jq '.[0]' > "$img/base-$arch.json"
  got="$(jq -r '.Os + "/" + .Architecture' "$img/$arch.json")"
  if [ "$got" != "linux/$arch" ]; then
    echo "MISMATCH: the image for linux/$arch is $got" >&2
    fail=1
  fi
  # The base's layers unchanged, then exactly the two COPY layers of the final stage.
  if ! jq -e --slurpfile b "$img/base-$arch.json" '.RootFS.Layers as $l | $b[0].RootFS.Layers as $bl |
    ($l | length) == ($bl | length) + 2 and $l[:($bl | length)] == $bl' "$img/$arch.json" >/dev/null; then
    echo "MISMATCH: linux/$arch: the layers are not those of $base plus two" >&2
    fail=1
  fi
  # The configuration of server/deploy/Containerfile on top of the base's.
  if ! jq -e --slurpfile b "$img/base-$arch.json" '.Config as $c | $b[0].Config as $bc |
    $c.User == "65532:65532" and $c.Entrypoint == ["/usr/local/bin/symbolon-server"] and
    ($c.Cmd // []) == [] and ($c.Volumes // {}) == {} and ($c.WorkingDir // "") == ($bc.WorkingDir // "") and
    (($c.Env // []) | sort) == (($bc.Env // []) + ["SYMBOLON_LISTEN_ADDR=0.0.0.0:8080"] | sort)' \
    "$img/$arch.json" >/dev/null; then
    echo "MISMATCH: linux/$arch: the configuration differs from server/deploy/Containerfile:" >&2
    jq '.Config | {User, Entrypoint, Cmd, Env, WorkingDir, Volumes}' "$img/$arch.json" >&2
    fail=1
  fi
  image_export "$id" "$img/$arch.tar"
  image_export "$bid" "$img/base-$arch.tar"
  rootfs_list "$img/$arch.tar" > "$img/$arch.list"
  rootfs_list "$img/base-$arch.tar" > "$img/base-$arch.list"
  rootfs_hashes "$img/$arch.tar" > "$img/$arch.sums"
  rootfs_hashes "$img/base-$arch.tar" > "$img/base-$arch.sums"
  cut -f1 "$img/base-$arch.list" > "$img/base-$arch.names"
  # Every entry of the base is there, unchanged.
  if ! in_names "$img/base-$arch.names" "$img/$arch.list" | diff -u "$img/base-$arch.list" -; then
    echo "MISMATCH: linux/$arch: the image changes or removes entries of the base" >&2
    fail=1
  fi
  if ! in_names "$img/base-$arch.names" "$img/$arch.sums" | diff -u "$img/base-$arch.sums" -; then
    echo "MISMATCH: linux/$arch: the image changes the content of files of the base" >&2
    fail=1
  fi
  # Added: only the binaries, the link pages and their directories, plain and owned by root.
  in_names -v "$img/base-$arch.names" "$img/$arch.list" > "$img/$arch.added"
  if cut -f1 "$img/$arch.added" | grep -v -x -F -f "$img/allowed" >&2; then
    echo "MISMATCH: linux/$arch: the image adds the entries above" >&2
    fail=1
  fi
  if awk -F '\t' '$3 != "0/0" || $2 !~ /^[-d]rw[-x]r-[-x]r-[-x]$/' "$img/$arch.added" | grep . >&2; then
    echo "MISMATCH: linux/$arch: the added entries above are not plain files or directories owned by root" >&2
    fail=1
  fi
  for b in symbolon-server symbolon-admin; do
    want="$(sha256sum < "out/release/linux_$arch/$b" | cut -c1-64)"
    if ! grep -q -x -F "usr/local/bin/$b"$'\t'"$want" "$img/$arch.sums"; then
      echo "MISMATCH: linux/$arch: /usr/local/bin/$b differs from out/release/linux_$arch/$b" >&2
      fail=1
    fi
  done
  if ! awk -v OFS='\t' '{print "usr/share/symbolon/share/" $2, $1}' share/SHA256SUMS | LC_ALL=C sort |
    diff -u - <(grep '^usr/share/symbolon/share/' "$img/$arch.sums"); then
    echo "MISMATCH: linux/$arch: /usr/share/symbolon/share differs from share/SHA256SUMS" >&2
    fail=1
  fi
done

if [ "$fail" -ne 0 ]; then
  echo "image-verify: $image is NOT the image of server/deploy/Containerfile with the local binaries" >&2
  exit 1
fi
echo "image-verify: $image matches (platforms, base layers, file system, binaries, link pages, configuration)"
