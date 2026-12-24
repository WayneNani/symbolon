#!/usr/bin/env bash
# Long fuzzing of every Fuzz target of the root module (nightly.yml, jobs fuzz-jobs and fuzz).
# Usage: scripts/fuzz.sh jobs <fuzztime>                          the jobs of the matrix as a JSON list
#        scripts/fuzz.sh run <package> <fuzztime> <target>...     fuzz these targets of a package one after the other
# <fuzztime> is the time per target (90s, 10m, 1h).
#
# jobs finds the targets itself: a new target or package needs no change here. A package whose targets need more than
# JOB_MINUTES is dealt out over several jobs. A job: {"name", "package", "targets" (separated by spaces), "timeout"
# (minutes: the fuzzing and SPARE_MINUTES for the build, the baseline and the minimising)}; the longest come first.
set -euo pipefail
JOB_MINUTES=50
SPARE_MINUTES=30
MAX_TIMEOUT=360 # a GitHub-hosted job ends after six hours

usage() {
  sed -n 's/^# Usage: \|^#        \(scripts\)/\1/p' "$0" >&2
  exit 2
}

# seconds <duration>
seconds() {
  if ! [[ "$1" =~ ^([1-9][0-9]{0,5})(s|m|h)$ ]]; then echo "fuzz: invalid fuzztime $1" >&2; return 1; fi
  case "${BASH_REMATCH[2]}" in
    s) echo "${BASH_REMATCH[1]}" ;;
    m) echo "$((BASH_REMATCH[1] * 60))" ;;
    h) echo "$((BASH_REMATCH[1] * 3600))" ;;
  esac
}

# targets: "<package> <target>" for every Fuzz target of the root module, sorted.
targets() {
  local files dir file
  # The files go test compiles here, so a build tag counts.
  # shellcheck disable=SC2016 # a Go template, nothing for the shell
  files="$(go list -f '{{$d := .Dir}}{{range .TestGoFiles}}{{$d}}/{{.}}{{"\n"}}{{end}}{{range .XTestGoFiles}}{{$d}}/{{.}}{{"\n"}}{{end}}' ./...)"
  while IFS= read -r file; do
    [ -n "$file" ] || continue
    dir="$(dirname "${file#"$PWD"/}")"
    sed -nE "s|^func (Fuzz[A-Za-z0-9_]*)\(.*|./$dir \1|p" "$file"
  done <<< "$files" | LC_ALL=C sort
}

jobs() {
  local per list
  per="$(seconds "$1")"
  if [ "$((per / 60 + SPARE_MINUTES))" -ge "$MAX_TIMEOUT" ]; then echo "fuzz: $1 per target does not fit into a job" >&2; exit 1; fi
  list="$(targets)"
  [ -n "$list" ] || { echo "fuzz: no targets found" >&2; exit 1; }
  jq -Rnc --argjson per "$per" --argjson max "$((JOB_MINUTES * 60))" --argjson spare "$SPARE_MINUTES" '
    ([($max / $per | floor), 1] | max) as $k
    | [inputs | split(" ") | {package: .[0], target: .[1]}]
    | group_by(.package)
    | map(. as $all | (length / $k | ceil) as $n
          | range($n) as $i
          | [$all | to_entries[] | select(.key % $n == $i) | .value.target] as $t
          | {name: "\($all[0].package | ltrimstr("./") | gsub("/"; "-"))-\($i + 1)", package: $all[0].package,
             targets: ($t | join(" ")), timeout: (($t | length) * $per / 60 + $spare | ceil)})
    | sort_by(-.timeout)' <<< "$list"
}

run() {
  local pkg="$1" time="$2" have f fail=0
  shift 2
  seconds "$time" >/dev/null
  # go test -fuzz passes when no target matches: every name must exist.
  have="$(go test -list '^Fuzz' "$pkg")"
  for f in "$@"; do
    grep -q -x -F -e "$f" <<< "$have" || { echo "::error::$pkg has no target $f"; exit 1; }
  done
  for f in "$@"; do
    echo "::group::$pkg $f"
    go test -run='^$' -fuzz="^$f\$" -fuzztime="$time" -fuzzminimizetime=10s "$pkg" || { echo "::error::$pkg $f failed"; fail=1; }
    echo "::endgroup::"
  done
  return "$fail"
}

cd "$(dirname "$0")/.."
case "${1:-}" in
  jobs)
    [ "$#" -eq 2 ] || usage
    jobs "$2"
    ;;
  run)
    [ "$#" -ge 4 ] || usage
    shift
    run "$@"
    ;;
  *) usage ;;
esac
