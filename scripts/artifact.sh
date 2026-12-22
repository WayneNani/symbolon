#!/usr/bin/env bash
# Files that go from one job of release.yml to the next (docs/ci.md "Release"). Every job of a run can replace the
# artifacts of the others, but not their outputs: the job that builds something publishes the checksum of its files as
# a job output, and every job that uses them compares before it reads anything else.
#
#   scripts/artifact.sh sum <dir> [<file>...]     one SHA-256 over names and contents of the files (paths in <dir>;
#                                                 default: every file below it), on stdout; the list on stderr
#   scripts/artifact.sh check <dir> <sum>         fails unless `sum <dir>` gives <sum>
#   scripts/artifact.sh take <from> <to> <file>...
#                                                 copies the files; fails unless <from> holds exactly these and <to>
#                                                 has none of them yet
#
# Only regular files and directories are accepted (no links), with plain names (A-Z a-z 0-9 . _ - + ~ and /).
set -euo pipefail
shopt -s inherit_errexit
export LC_ALL=C

usage() {
  sed -n 's/^#   scripts/usage: scripts/p' "$0" >&2
  exit 2
}
die() {
  echo "artifact: $*" >&2
  exit 1
}

# files DIR: the paths of all files below DIR, sorted.
files() {
  local odd
  [ -d "$1" ] && [ ! -L "$1" ] || die "$1 is not a directory"
  odd="$(find "$1" -mindepth 1 \( ! -type f ! -type d -o -name '*[!A-Za-z0-9._+~-]*' \) -printf '%P\n' | head -n 5 | cat -v)"
  [ -z "$odd" ] || die "$1 holds something that is no plain file: $odd"
  find "$1" -type f -printf '%P\n' | sort
}

sum() {
  local dir="$1" all list f
  shift
  all="$(files "$dir")"
  if [ "$#" -gt 0 ]; then
    list="$(printf '%s\n' "$@" | sort)"
    for f in "$@"; do grep -q -x -F -e "$f" <<< "$all" || die "$dir has no file $f"; done
  else
    list="$all"
  fi
  [ -n "$list" ] || die "$dir is empty"
  while IFS= read -r f; do
    printf '%s  %s\n' "$(sha256sum < "$dir/$f" | cut -c1-64)" "$f"
  done <<< "$list" | tee /dev/stderr | sha256sum | cut -c1-64
}

check() {
  local got
  [[ "$2" =~ ^[0-9a-f]{64}$ ]] || die "no checksum for $1 from the job that built it"
  got="$(sum "$1")"
  [ "$got" = "$2" ] || die "$1 is not what the job that built it uploaded (checksum $got, want $2)"
}

take() {
  local from="$1" to="$2" have want f
  shift 2
  have="$(files "$from")"
  want="$(printf '%s\n' "$@" | sort)"
  if [ "$have" != "$want" ]; then
    diff <(echo "$want") <(echo "$have") >&2 || true
    die "$from does not hold exactly the expected files (< missing, > unexpected)"
  fi
  for f in "$@"; do
    [ ! -e "$to/$f" ] && [ ! -L "$to/$f" ] || die "$to/$f exists already"
    cp -- "$from/$f" "$to/$f"
  done
}

case "${1:-}" in
  sum)
    [ "$#" -ge 2 ] || usage
    shift
    sum "$@"
    ;;
  check)
    [ "$#" -eq 3 ] || usage
    check "$2" "$3"
    ;;
  take)
    [ "$#" -ge 4 ] || usage
    shift
    take "$@"
    ;;
  *) usage ;;
esac
