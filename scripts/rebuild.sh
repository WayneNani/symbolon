#!/usr/bin/env bash
# Independent rebuild of a Symbolon release or commit (umsetzungsplan AP 5.2, docs/release.md "Selbst nachbauen"):
# anyone with git, podman (or docker) and network access repeats the build with one command and sees, artifact by
# artifact, whether the result is byte-identical.
#
#   scripts/rebuild.sh [--release] [--twice] [--desktop] [--keep] <tag|commit>
#   scripts/rebuild.sh --parts <dir> <tag|commit>
#   make rebuild REF=<tag|commit> [REBUILD_FLAGS="--twice --desktop"]
#
#   --release   compare with the published release: download SHA256SUMS and SHA256SUMS.sig of <tag>, check the
#               offline signature against release/allowed_signers of the tag (ssh-keygen) and compare every rebuilt
#               artifact with its line in SHA256SUMS. Default for a tag vX.Y.Z.
#   --twice     build twice in two different environments and compare the builds with each other. Default for
#               anything that is not a release tag. With --release, both comparisons run.
#   --desktop   also the desktop app (tools/desktop/Containerfile, about 3 GB of images and 20 minutes per build)
#               and the deb and rpm packages, which contain it. Without it both are listed as not rebuilt.
#   --parts     for scripts/release-verify.sh: only the two stages that run third-party build tools (npm; nfpm, built
#               from its module), each in a fresh container that gets copies and mounts nothing, so they see neither
#               the user's home nor any credential. Writes the browser extension packages and the deb and rpm
#               packages to <dir>. The programs in the packages are those of out/release/ and
#               out/desktop/symbolon-desktop in the working tree (make release-binaries, make desktop). No comparison.
#   --keep      keep the work directory (out/rebuild.XXXXXX) also when everything matches. After a mismatch it is
#               always kept, so the artifacts can be compared with diffoscope.
#
# What it does: the source is `git archive` of the commit (nothing untracked, no .git), unpacked inside a fresh
# container. The build environment is pinned by the commit itself: the Go and Node images of
# server/deploy/Containerfile (by digest), the Go toolchain of go.mod, the npm lockfiles, the release flags of the
# commit's scripts/build-release.sh and the package list RELEASE_PKGS of its Makefile. So an old tag is rebuilt with
# the tools it was released with. Rebuilt: the Go release binaries (linux amd64 and arm64), the link pages (compared
# with share/SHA256SUMS of the commit), the browser extension packages and, with --desktop, the desktop app and the
# deb and rpm packages. Not rebuilt (listed in the report with the reason): the SBOMs (syft writes a creation time
# and a random document namespace), the server image (its content is checked by scripts/image-verify.sh), the
# Flatpak bundles (make flatpak, privileged container; release.yml builds them twice).
#
# The two builds of --twice differ in what must not matter: directory (and its length), user (root and
# uid 4711), umask (022 and 077), file times of the source (commit time and now), time zone (UTC and New Zealand),
# locale, host name, parallelism (-p 4 and -p 2), cold caches, and the wall clock (they run one after the other).
#
# Environment: PODMAN (default podman; in a distrobox "distrobox-host-exec podman"; in CI "docker"),
# REBUILD_MEMORY (memory limit per container, default 6g), REBUILD_MIN_AVAILABLE_GB (wait before each container
# until /proc/meminfo reports this much available memory; default 0, no check), REBUILD_RELEASE_URL (default
# https://github.com/WayneNani/symbolon/releases/download). Only one container runs at a time.
#
# Exit status: 0 all compared artifacts identical, 1 a mismatch or a missing artifact, 2 usage or environment error.
set -euo pipefail

usage() {
  echo "usage: scripts/rebuild.sh [--release] [--twice] [--desktop] [--keep] <tag|commit> |" \
    "--parts <dir> <tag|commit>" >&2
  exit 2
}

want_release=0 want_twice=0 want_desktop=0 keep=0 ref="" parts=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --release) want_release=1 ;;
    --twice) want_twice=1 ;;
    --desktop) want_desktop=1 ;;
    --keep) keep=1 ;;
    --parts)
      [ "$#" -ge 2 ] && [ -n "$2" ] || usage
      parts="$2"
      shift
      ;;
    -h | --help) usage ;;
    -*) usage ;;
    *)
      [ -z "$ref" ] || usage
      ref="$1"
      ;;
  esac
  shift
done
[ -n "$ref" ] || usage
if [ -n "$parts" ]; then
  [ "$((want_release + want_twice + want_desktop))" -eq 0 ] || usage
  mkdir -p "$parts"
  parts="$(cd "$parts" && pwd)"
fi

root="$(git rev-parse --show-toplevel)"
cd "$root"
commit="$(git rev-parse --verify --quiet "$ref^{commit}")" || {
  echo "rebuild: $ref is no commit or tag in this repository (git fetch --tags?)" >&2
  exit 2
}
version=""
if [[ "$ref" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  version="${ref#v}"
fi
if [ -z "$parts" ] && [ "$want_release" -eq 0 ] && [ "$want_twice" -eq 0 ]; then
  if [ -n "$version" ]; then want_release=1; else want_twice=1; fi
fi
if [ "$want_release" -eq 1 ] && [ -z "$version" ]; then
  echo "rebuild: --release needs a release tag vX.Y.Z, not $ref" >&2
  exit 2
fi
envs=(a)
if [ "$want_twice" -eq 1 ]; then envs=(a b); fi

read -r -a podman <<< "${PODMAN:-podman}" # the command as words (PODMAN may carry a prefix)
memory="${REBUILD_MEMORY:-6g}"
min_gb="${REBUILD_MIN_AVAILABLE_GB:-0}"
release_url="${REBUILD_RELEASE_URL:-https://github.com/WayneNani/symbolon/releases/download}"
for tool in git tar sha256sum awk "${podman[0]}"; do
  command -v "$tool" >/dev/null || { echo "rebuild: $tool is missing" >&2; exit 2; }
done
if [ "$want_release" -eq 1 ]; then
  for tool in curl ssh-keygen; do
    command -v "$tool" >/dev/null || { echo "rebuild: $tool is missing (needed for --release)" >&2; exit 2; }
  done
fi

mkdir -p out
work="$(mktemp -d "$root/out/rebuild.XXXXXX")"
containers=()
images=()
cleanup() {
  local c
  [ "$keep" -eq 1 ] || rm -rf -- "$work"
  for c in "${containers[@]}"; do "${podman[@]}" rm -f "$c" >/dev/null 2>&1 || true; done
  for c in "${images[@]}"; do "${podman[@]}" rmi -f "$c" >/dev/null 2>&1 || true; done
}
trap cleanup EXIT

say() { printf '== %s\n' "$*"; }

# --- source and the build environment pinned by the commit -------------------------------------------------------
say "source: $ref = $commit${version:+ (version $version)}"
mkdir -p "$work/in" "$work/src"
# tar.umask 022: the modes of a fresh checkout with the usual umask (git's default 002 would make files 0664).
git -c tar.umask=0022 archive --format=tar "$commit" > "$work/in/src.tar"
tar -xf "$work/in/src.tar" -C "$work/src"
if git grep -qE 'export-(ignore|subst)' "$commit" -- '*.gitattributes'; then
  echo "rebuild: .gitattributes with export-ignore or export-subst: git archive would differ from the commit" >&2
  exit 2
fi
src="$work/src"
epoch="$(git log -1 --format=%ct "$commit")"

image_of() { # the image of server/deploy/Containerfile whose reference starts with $1, pinned by digest
  awk -v p="$1" '$1 == "FROM" { for (i = 2; i <= NF; i++) if (index($i, p) == 1) print $i }' \
    "$src/server/deploy/Containerfile" | grep -E '@sha256:[0-9a-f]{64}$' | head -n 1
}
go_image="$(image_of docker.io/library/golang:)"
node_image="$(image_of docker.io/library/node:)"
if [ -z "$go_image" ] || [ -z "$node_image" ]; then
  echo "rebuild: server/deploy/Containerfile of $commit pins no golang and node image by digest" >&2
  exit 2
fi
node_version="$(sed -n 's|^docker\.io/library/node:\([0-9.]*\)-.*|\1|p' <<< "$node_image")"
for f in share/.nvmrc extension/.nvmrc; do
  if [ -f "$src/$f" ] && [ "$(cat "$src/$f")" != "$node_version" ]; then
    echo "warning: $f says $(cat "$src/$f"), the pinned node image is $node_version; the release used $f" >&2
  fi
done
# RELEASE_PKGS and RELEASE_ARCHS of the commit's Makefile ($(wildcard dir) means: if the directory exists).
make_list() {
  local v w out=()
  v="$(sed -n "s/^$1[[:space:]]*:=[[:space:]]*//p" "$src/Makefile")"
  v="${v//\$(wildcard /}"
  v="${v//)/}"
  for w in $v; do
    if [ "$1" != RELEASE_PKGS ] || [ -d "$src/$w" ]; then out+=("$w"); fi
  done
  echo "${out[*]}"
}
pkgs="$(make_list RELEASE_PKGS)"
archs="$(make_list RELEASE_ARCHS)"
nfpm_version="$(sed -n 's/^NFPM_VERSION[[:space:]]*?=[[:space:]]*//p' "$src/Makefile")"
if [ -z "$pkgs" ] || [ -z "$archs" ]; then
  echo "rebuild: no RELEASE_PKGS or RELEASE_ARCHS in the Makefile of $commit" >&2
  exit 2
fi
say "go image:   $go_image"
say "node image: $node_image"
say "binaries:   $pkgs ($archs)"

# --- the stage scripts, run inside the containers ----------------------------------------------------------------
# Common part: the environment's umask, the source unpacked into the environment's directory (env b: file times of
# now instead of the commit time).
cat > "$work/in/unpack.sh" << 'EOF'
umask "$R_UMASK"
mkdir -p "$HOME" "$R_WORK" /tmp/out
if [ "$R_MTIME" = now ]; then tar -x -m -f /in/src.tar -C "$R_WORK"; else tar -x -f /in/src.tar -C "$R_WORK"; fi
cd "$R_WORK"
echo "rebuild env $R_ENV: $(id -u):$(id -g) umask $(umask) in $R_WORK, TZ=$TZ LANG=$LANG, $(date)"
EOF
cat > "$work/in/go.sh" << 'EOF'
set -eu
. /in/unpack.sh
for a in $R_ARCHS; do
  # R_PKGS unquoted: a list of packages
  GOOS=linux GOARCH="$a" RELEASE_GOFLAGS="-p=$R_JOBS" nice -n 10 \
    scripts/build-release.sh "/tmp/out/bin/linux_$a" $R_PKGS
done
EOF
cat > "$work/in/node.sh" << 'EOF'
set -eu
# zip for the extension packages (release.yml uses the runner's), from the Debian snapshot the image was built
# from, so a later rebuild gets the same package. Root only for this; the build runs as the environment's user.
sed -i -e '/^URIs: /d' -e 's|^# \(http://snapshot\.debian\.org/archive/[a-z-]*/[0-9]\{8\}T[0-9]\{6\}Z\)$|URIs: \1|' \
  /etc/apt/sources.list.d/debian.sources
test "$(grep -c '^URIs: http://snapshot\.debian\.org/' /etc/apt/sources.list.d/debian.sources)" -eq 2
printf 'Acquire::Check-Valid-Until "false";\nAcquire::Retries "5";\n' > /etc/apt/apt.conf.d/80snapshot
apt-get update -qq >/dev/null
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends zip >/dev/null
if [ "$R_UID" = 0 ]; then
  exec sh /in/node-user.sh
fi
exec setpriv --reuid "$R_UID" --regid "$R_UID" --clear-groups sh /in/node-user.sh
EOF
cat > "$work/in/node-user.sh" << 'EOF'
set -eu
. /in/unpack.sh
export NPM_CONFIG_UPDATE_NOTIFIER=false NPM_CONFIG_FUND=false NPM_CONFIG_AUDIT=false
mkdir -p /tmp/out/share /tmp/out/extension
cd "$R_WORK/share"
npm ci --ignore-scripts >/dev/null
nice -n 10 ./build.sh
for f in index.html share.js share.css request.html request.js request.css; do cp "dist/$f" /tmp/out/share/; done
cd "$R_WORK/extension"
npm ci --ignore-scripts >/dev/null
nice -n 10 npm run --silent zip
cp dist/symbolon-*.zip /tmp/out/extension/
EOF
cat > "$work/in/pkg.sh" << 'EOF'
set -eu
. /in/unpack.sh
mkdir -p out/release out/desktop /tmp/bin
cp -r /in/pkg/bin/. out/release/
cp /in/pkg/symbolon-desktop out/desktop/
GOBIN=/tmp/bin go install "github.com/goreleaser/nfpm/v2/cmd/nfpm@$R_NFPM"
SYMBOLON_VERSION="${SYMBOLON_VERSION:-0.0.0-rebuild}" SOURCE_DATE_EPOCH="$R_EPOCH" NFPM=/tmp/bin/nfpm \
  nice -n 10 scripts/packages.sh build /tmp/out/packages
EOF
chmod -R a+rX "$work/in"

# --- running one stage in a fresh container ----------------------------------------------------------------------
env_opts() { # the options of build environment $1
  case "$1" in
    a)
      printf '%s\n' --hostname rebuild-a -e R_ENV=a -e R_UID=0 -e HOME=/root \
        -e R_WORK=/build/symbolon -e R_UMASK=022 -e R_MTIME=commit -e R_JOBS=4 \
        -e TZ=UTC -e LANG=C.UTF-8 -e LC_ALL=C.UTF-8
      ;;
    b)
      printf '%s\n' --hostname rebuild-b-other-machine -e R_ENV=b -e R_UID=4711 -e HOME=/tmp/home-b \
        -e R_WORK=/tmp/rebuild-b/a-different/and-longer-path/to-the/source -e R_UMASK=077 -e R_MTIME=now \
        -e R_JOBS=2 -e TZ=Pacific/Auckland -e LANG=de_DE.UTF-8 -e LC_ALL=de_DE.UTF-8
      ;;
  esac
}

wait_for_memory() {
  [ "$min_gb" -gt 0 ] 2>/dev/null || return 0
  local kb
  while :; do
    kb="$(awk '$1 == "MemAvailable:" {print $2}' /proc/meminfo)"
    [ "$((kb / 1048576))" -lt "$min_gb" ] || return 0
    echo "   waiting: $((kb / 1048576)) GB available, need $min_gb GB"
    sleep 60
  done
}

# run_stage NAME IMAGE ENV SCRIPT USER: runs /in/SCRIPT in IMAGE with the options of ENV as USER and copies the
# container's /tmp/out into $work/ENV/out.
run_stage() {
  local name="$1" image="$2" env="$3" script="$4" user="$5" cid status opts
  mapfile -t opts < <(env_opts "$env")
  say "build $env: $name"
  wait_for_memory
  cid="$("${podman[@]}" create --memory "$memory" --pids-limit 4096 --security-opt label=disable \
    "${opts[@]}" --user "$user" -e "R_ARCHS=$archs" -e "R_PKGS=$pkgs" -e "R_NFPM=$nfpm_version" -e "R_EPOCH=$epoch" \
    -e "SYMBOLON_VERSION=$version" -e "SYMBOLON_COMMIT=$commit" "$image" /bin/sh "/in/$script")"
  containers+=("$cid")
  "${podman[@]}" cp "$work/in/." "$cid:/in"
  mkdir -p "$work/$env/out"
  status=0
  "${podman[@]}" start -a "$cid" > "$work/$env/$name.log" 2>&1 || status=$?
  if [ "$status" -eq 0 ]; then
    status="$("${podman[@]}" inspect --format '{{.State.ExitCode}}' "$cid")"
  fi
  if [ "$status" -ne 0 ]; then
    tail -n 40 "$work/$env/$name.log" >&2
    echo "rebuild: stage $name of build $env failed (exit $status); log: $work/$env/$name.log" >&2
    keep=1
    exit 2
  fi
  "${podman[@]}" cp "$cid:/tmp/out/." "$work/$env/out/"
  "${podman[@]}" rm -f "$cid" >/dev/null
}

# The desktop app: the commit's tools/desktop/Containerfile (its own pinned Debian snapshot, Go and Node); build b
# from another copy of the source without the build cache.
build_desktop() {
  local env="$1"
  local ctx="$work/$env/desktop-context" flags=()
  say "build $env: desktop app (tools/desktop/Containerfile)"
  mkdir -p "$ctx" "$work/$env/out/desktop"
  tar -xf "$work/in/src.tar" -C "$ctx"
  case "${podman[*]}" in
    *docker*) ;; # docker finds tools/desktop/Containerfile.dockerignore itself and has no memory limit for builds
    *) flags=(--memory "$memory" --ignorefile "$ctx/tools/desktop/Containerfile.dockerignore" --layers=false
      --iidfile "$work/$env/desktop.iid") ;;
  esac
  if [ "$env" = b ]; then flags+=(--no-cache); fi
  wait_for_memory
  if ! "${podman[@]}" build "${flags[@]}" -f "$ctx/tools/desktop/Containerfile" --target binaries \
    --build-arg "SYMBOLON_VERSION=$version" --build-arg "SYMBOLON_COMMIT=$commit" \
    --output "type=local,dest=$work/$env/out/desktop" "$ctx" > "$work/$env/desktop.log" 2>&1; then
    tail -n 40 "$work/$env/desktop.log" >&2
    echo "rebuild: desktop build $env failed; log: $work/$env/desktop.log" >&2
    keep=1
    exit 2
  fi
  if [ -s "$work/$env/desktop.iid" ]; then images+=("$(cat "$work/$env/desktop.iid")"); fi
  rm -rf "$ctx"
  mkdir -p "$work/in/pkg"
  rm -rf "$work/in/pkg/bin"
  cp -R "$work/$env/out/bin" "$work/in/pkg/bin"
  cp "$work/$env/out/desktop/symbolon-desktop" "$work/in/pkg/symbolon-desktop"
  chmod -R a+rX "$work/in"
  run_stage packages "$go_image" "$env" pkg.sh "$(user_of "$env")"
}

if [ -n "$parts" ]; then
  mkdir -p "$work/in/pkg/bin"
  cp -R out/release/linux_* "$work/in/pkg/bin/"
  cp out/desktop/symbolon-desktop "$work/in/pkg/"
  chmod -R a+rX "$work/in"
  run_stage node "$node_image" a node.sh 0:0
  run_stage packages "$go_image" a pkg.sh 0:0
  cp "$work"/a/out/extension/*.zip "$work"/a/out/packages/*.deb "$work"/a/out/packages/*.rpm "$parts/"
  exit 0
fi

user_of() { if [ "$1" = a ]; then echo 0:0; else echo 4711:4711; fi; }

for env in "${envs[@]}"; do
  run_stage go "$go_image" "$env" go.sh "$(user_of "$env")"
  run_stage node "$node_image" "$env" node.sh 0:0
  if [ "$want_desktop" -eq 1 ]; then build_desktop "$env"; fi
done

# --- the artifacts of a build, by their release asset names ------------------------------------------------------
manifest() { # NAME<TAB>SHA256<TAB>PATH of every artifact of build $1
  local o="$work/$1/out" f a
  for f in "$o"/bin/linux_*/*; do
    [ -f "$f" ] || continue
    a="$(basename "$(dirname "$f")")"
    printf '%s\t%s\t%s\n' "$(basename "$f")_$a" "$(sha256sum < "$f" | cut -d' ' -f1)" "$f"
  done
  for f in "$o"/share/* "$o"/extension/* "$o"/packages/*; do
    [ -f "$f" ] || continue
    case "$f" in */share/*) a="share/$(basename "$f")" ;; *) a="$(basename "$f")" ;; esac
    printf '%s\t%s\t%s\n' "$a" "$(sha256sum < "$f" | cut -d' ' -f1)" "$f"
  done
  if [ -f "$o/desktop/symbolon-desktop" ]; then
    printf '%s\t%s\t%s\n' symbolon-desktop_linux_amd64 "$(sha256sum < "$o/desktop/symbolon-desktop" | cut -d' ' -f1)" \
      "$o/desktop/symbolon-desktop"
  fi
}
for env in "${envs[@]}"; do manifest "$env" | LC_ALL=C sort > "$work/$env/manifest"; done

fail=0
hints=()
has() { awk -F'\t' -v n="$1" '$1 == n {f = 1} END {exit !f}' "$work/$2/manifest"; }
report() { printf '%-11s %-46s %s\n' "$1" "$2" "$3"; }

# The link pages against the hashes the commit publishes (share/SHA256SUMS), for every build.
say "link pages against share/SHA256SUMS of the commit"
for env in "${envs[@]}"; do
  while IFS=$'\t' read -r name sum path; do
    case "$name" in share/*) ;; *) continue ;; esac
    want="$(awk -v f="${name#share/}" '$2 == f {print $1}' "$src/share/SHA256SUMS")"
    if [ "$sum" = "$want" ]; then
      report identical "$name ($env)" "$sum"
    else
      report MISMATCH "$name ($env)" "built $sum, share/SHA256SUMS ${want:-has no line}"
      hints+=("diffoscope $path <the file served by a server of $ref>")
      fail=1
    fi
  done < "$work/$env/manifest"
done

if [ "$want_release" -eq 1 ]; then
  say "release $ref: SHA256SUMS and its offline signature ($release_url/$ref/)"
  mkdir -p "$work/release"
  for f in SHA256SUMS SHA256SUMS.sig; do
    curl -fsSL --proto '=https' --tlsv1.2 -o "$work/release/$f" "$release_url/$ref/$f" || {
      echo "rebuild: cannot download $f of $ref (published release?)" >&2
      exit 2
    }
  done
  if ! ssh-keygen -Y verify -f "$src/release/allowed_signers" -I release@symbolon.space -n symbolon-release \
    -s "$work/release/SHA256SUMS.sig" < "$work/release/SHA256SUMS"; then
    echo "rebuild: SHA256SUMS.sig of $ref does not verify against release/allowed_signers of the tag" >&2
    exit 1
  fi
  say "rebuilt artifacts against SHA256SUMS of $ref"
  awk '{sub(/^\*/, "", $2); print $2 "\t" $1}' "$work/release/SHA256SUMS" | LC_ALL=C sort > "$work/release/sums"
  while IFS=$'\t' read -r name sum path; do
    case "$name" in share/*) continue ;; esac
    want="$(awk -F'\t' -v n="$name" '$1 == n {print $2}' "$work/release/sums")"
    if [ -z "$want" ]; then
      report NOT-LISTED "$name" "built, but not in the release's SHA256SUMS"
      fail=1
    elif [ "$sum" = "$want" ]; then
      report identical "$name" "$sum"
    else
      report MISMATCH "$name" "built $sum, release $want"
      hints+=("curl -fLO $release_url/$ref/$name && diffoscope $name $path")
      case "$name" in *.deb | *.rpm) hints+=("  (a signed package: scripts/packages.sh compare $name $path)") ;; esac
      fail=1
    fi
  done < "$work/a/manifest"
  while IFS=$'\t' read -r name _; do
    has "$name" a && continue
    case "$name" in
      SHA256SUMS*) continue ;;
      *.spdx.json) why="SBOM: syft writes a creation time and a random namespace" ;;
      symbolon-server-image.txt) why="image by digest: content check with scripts/image-verify.sh" ;;
      *.flatpak) why="Flatpak: make flatpak (privileged), scripts/release-verify.sh" ;;
      symbolon-desktop_* | *.deb | *.rpm) why="needs --desktop" ;;
      *) why="no rebuild for this asset"; fail=1 ;;
    esac
    report not-rebuilt "$name" "$why"
  done < "$work/release/sums"
fi

if [ "$want_twice" -eq 1 ]; then
  say "build a against build b"
  while IFS=$'\t' read -r name sum path; do
    osum="" opath=""
    IFS=$'\t' read -r osum opath < <(awk -F'\t' -v n="$name" '$1 == n {print $2 "\t" $3}' "$work/b/manifest") || true
    if [ -z "$osum" ]; then
      report MISSING "$name" "only in build a"
      fail=1
    elif [ "$osum" = "$sum" ]; then
      report identical "$name" "$sum"
    else
      report MISMATCH "$name" "a $sum, b $osum"
      hints+=("diffoscope $path $opath")
      fail=1
    fi
  done < "$work/a/manifest"
  while IFS=$'\t' read -r name _; do
    has "$name" a || { report MISSING "$name" "only in build b"; fail=1; }
  done < "$work/b/manifest"
fi

if [ "$fail" -ne 0 ]; then
  keep=1
  echo
  echo "rebuild: NOT reproducible from $ref ($commit). Artifacts and logs: $work"
  [ "${#hints[@]}" -eq 0 ] || printf '  %s\n' "${hints[@]}"
  exit 1
fi
echo
echo "rebuild: every compared artifact of $ref ($commit) is byte-identical"
if [ "$keep" -eq 1 ]; then echo "artifacts and logs: $work"; fi
