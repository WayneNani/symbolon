#!/usr/bin/env bash
# GitHub environments as code (spec/16 §2, docs/release.md "Einmalige Einrichtung", konzept 12.5). Idempotent:
# creates or updates the environments and their deployment rules; secrets are set separately by the owner.
#
#   release             publish job of release.yml: required reviewer (the owner), only tags v*.*.*
#   tuf-online          tuf.yml: secret TUF_ONLINE_KEY (online key of snapshot and timestamp), only the default
#                       branch, no reviewer (runs every 6 hours)
#   release-packages    packages job of release.yml: optional secret PACKAGE_SIGNING_KEY (native deb/rpm
#                       signatures, OI-76), only tags v*.*.*, no reviewer
#                       (tags are admin-only, and the owner's offline signature over SHA256SUMS still decides)
#   release-apple, release-windows, release-android, release-extensions
#                       later signing and store jobs (OI-166…OI-168, OI-90): required reviewer, only tags v*.*.*
#
# Usage: scripts/github-environments.sh [--dry-run] [OWNER/REPO]   (needs gh with admin rights on the repository)
set -euo pipefail

dry=0
if [ "${1:-}" = "--dry-run" ]; then
  dry=1
  shift
fi
repo="${1:-$(gh repo view --json nameWithOwner --jq .nameWithOwner)}"
branch="$(gh api "repos/$repo" --jq .default_branch)"
reviewer="$(gh api user --jq .id)"

call() { # method path [json body on stdin]
  if [ "$dry" -eq 1 ]; then
    echo "gh api -X $1 $2"
    cat
    echo
    return
  fi
  gh api -X "$1" "$2" --input - >/dev/null
}

# env NAME REVIEWED(0|1): environment with custom deployment policies, optionally with the owner as reviewer.
env_put() {
  local reviewers='[]'
  if [ "$2" -eq 1 ]; then reviewers="[{\"type\":\"User\",\"id\":$reviewer}]"; fi
  call PUT "repos/$repo/environments/$1" <<JSON
{"wait_timer":0,"prevent_self_review":false,"reviewers":$reviewers,
 "deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true}}
JSON
}

# policy ENV NAME TYPE(branch|tag): add a deployment policy unless it exists.
policy() {
  if [ "$dry" -eq 0 ]; then
    local id
    id="$(gh api "repos/$repo/environments/$1/deployment-branch-policies" \
      --jq ".branch_policies[] | select(.name == \"$2\" and .type == \"$3\") | .id")"
    if [ -n "$id" ]; then return; fi
  fi
  call POST "repos/$repo/environments/$1/deployment-branch-policies" <<JSON
{"name":"$2","type":"$3"}
JSON
}

env_put release 1
policy release 'v*.*.*' tag
env_put tuf-online 0
policy tuf-online "$branch" branch
env_put release-packages 0
policy release-packages 'v*.*.*' tag
for e in release-apple release-windows release-android release-extensions; do
  env_put "$e" 1
  policy "$e" 'v*.*.*' tag
done

cat <<EOF
Environments of $repo are set. Still to do by hand (docs/release.md):
  - Settings > Pages: Source "GitHub Actions", custom domain updates.symbolon.space, "Enforce HTTPS"
  - gh secret set TUF_ONLINE_KEY --env tuf-online --repo $repo < <online private key file>
  - optional, native deb/rpm signatures (docs/release.md "Pakete"): public key as release/packages.asc by pull
    request, then gh secret set PACKAGE_SIGNING_KEY --env release-packages --repo $repo < <armored private key>
  - Settings > Environments > github-pages: deployment branches "$branch" only (created by Pages)
EOF
