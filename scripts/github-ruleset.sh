#!/usr/bin/env bash
# GitHub rulesets as code (docs/konzept.md 12.5 "Merge-Schutz", docs/ci.md "Einrichtung", spec/16 §4). Idempotent:
# creates the rulesets or updates them by name.
#
#   symbolon-main           default branch: no deletion, no force push, signed commits only, every job of
#                           .github/workflows/ci.yml as required check (from GitHub Actions, branch up to date);
#                           no bypass
#   symbolon-main-review    default branch: changes only through pull requests, with an approval of a code owner
#                           (.github/CODEOWNERS), stale approvals dismissed, conversations resolved; no bypass,
#                           except with --solo
#   symbolon-tags-create    tags v*: only repository admins create them (release.yml starts on them)
#   symbolon-tags-immutable tags v*: no update, no deletion, no force push; no bypass
#
# --solo: GitHub never counts an author's approval of their own pull request, so while the owner is the only
# maintainer a required review would block every change. With --solo the admin role may merge a pull request
# without that approval (bypass mode "pull_request": only by merging a pull request, never by a direct push).
# Everything in symbolon-main (checks, signatures, history) still applies. Without --solo, a later run removes the
# bypass.
#
# Signed commits: a pull request with unsigned commits can only be squash-merged (GitHub signs the squash commit).
#
# Usage: scripts/github-ruleset.sh [--dry-run] [--solo] [OWNER/REPO]   (needs gh with admin rights on the repository)
set -euo pipefail

dry=0
solo=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --dry-run) dry=1 ;;
    --solo) solo=1 ;;
    *) break ;;
  esac
  shift
done
repo="${1:-$(gh repo view --json nameWithOwner --jq .nameWithOwner)}"

# The jobs of ci.yml (job ids; the jobs have no name, so the id is the check's name), bound to GitHub Actions. Not the
# job mutation-diff-part: its checks have the shard in their names, and mutation-diff needs all of them.
actions_app=15368
checks="$(awk '/^jobs:/ {j = 1; next} j && /^[^ #]/ {j = 0} j && /^  [A-Za-z0-9_-]+:[[:space:]]*$/ && !/-part:/ {
    sub(/^  /, ""); sub(/:[[:space:]]*$/, ""); printf "%s{\"context\":\"%s\",\"integration_id\":'"$actions_app"'}", sep, $0; sep = ","
  }' .github/workflows/ci.yml)"
if [ -z "$checks" ]; then
  echo "github-ruleset: no jobs found in .github/workflows/ci.yml" >&2
  exit 1
fi

call() { # method path [json body on stdin]
  if [ "$dry" -eq 1 ]; then
    echo "gh api -X $1 $2"
    cat
    echo
    return
  fi
  gh api -X "$1" "$2" --input - >/dev/null
}

# put NAME: create the repository ruleset NAME from the body on stdin, or replace the one of that name.
put() {
  local id=""
  if [ "$dry" -eq 0 ]; then
    id="$(gh api "repos/$repo/rulesets?includes_parents=false" --paginate \
      --jq ".[] | select(.name == \"$1\" and .source_type == \"Repository\") | .id")"
  fi
  if [ -n "$id" ]; then
    call PUT "repos/$repo/rulesets/$id"
  else
    call POST "repos/$repo/rulesets"
  fi
}

admin='{"actor_id":5,"actor_type":"RepositoryRole","bypass_mode":"always"}'
review_bypass='[]'
if [ "$solo" -eq 1 ]; then
  review_bypass='[{"actor_id":5,"actor_type":"RepositoryRole","bypass_mode":"pull_request"}]'
fi
main='"conditions":{"ref_name":{"include":["~DEFAULT_BRANCH"],"exclude":[]}}'
tags='"conditions":{"ref_name":{"include":["refs/tags/v*"],"exclude":[]}}'

put symbolon-main <<JSON
{"name":"symbolon-main","target":"branch","enforcement":"active","bypass_actors":[],$main,
 "rules":[{"type":"deletion"},{"type":"non_fast_forward"},{"type":"required_signatures"},
  {"type":"required_status_checks","parameters":{"strict_required_status_checks_policy":true,
   "do_not_enforce_on_create":false,"required_status_checks":[$checks]}}]}
JSON
put symbolon-main-review <<JSON
{"name":"symbolon-main-review","target":"branch","enforcement":"active","bypass_actors":$review_bypass,$main,
 "rules":[{"type":"pull_request","parameters":{"required_approving_review_count":1,"require_code_owner_review":true,
  "dismiss_stale_reviews_on_push":true,"require_last_push_approval":false,
  "required_review_thread_resolution":true}}]}
JSON
put symbolon-tags-create <<JSON
{"name":"symbolon-tags-create","target":"tag","enforcement":"active","bypass_actors":[$admin],$tags,
 "rules":[{"type":"creation"}]}
JSON
put symbolon-tags-immutable <<JSON
{"name":"symbolon-tags-immutable","target":"tag","enforcement":"active","bypass_actors":[],$tags,
 "rules":[{"type":"update"},{"type":"deletion"},{"type":"non_fast_forward"}]}
JSON

cat <<EOF
Rulesets of $repo are set (required checks: the jobs of .github/workflows/ci.yml). Still to do by hand
(docs/ci.md, docs/release.md):
  - Settings > General > Releases: "Immutable releases" on
  - after changing the jobs of ci.yml: run this script again
EOF
