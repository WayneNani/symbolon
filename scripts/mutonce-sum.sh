#!/usr/bin/env bash
# The mutation score of several mutonce reports together (the parts of the CI job mutation-diff-part).
# Usage: scripts/mutonce-sum.sh <min-score-percent> <report.json>...
# Fails without the reports of all parts of one run. The score is that of scripts/mutonce.sh: detected mutants over all
# that are not flaky.
set -euo pipefail
min="$1"; shift
jq -rs --argjson min "$min" '
  (map(.shard // "missing") | sort) as $parts | length as $n
  | if $parts != [range(1; $n + 1) | "\(.)/\($n)"] then error("not the parts of one run: \($parts | join(" "))") else . end
  | [.[].outcomes // [] | .[] | select(.status != "FLAKY")] as $all
  | [$all[] | select(.status | IN("KILLED", "TIMEOUT", "MEMORY") | not)] as $left
  | ($left[] | "\(.status) \(.file):\(.line) \(.func): \(.original) -> \(.mutated)"),
    if ($all | length) == 0 then "mutonce: no mutants"
    else (100 * (1 - ($left | length) / ($all | length))) as $score
    | "mutonce: score \($score * 10 | floor / 10) % of \($all | length) mutants, at least \($min) %"
      | if $score < $min then error(.) else . end
    end' "$@"
