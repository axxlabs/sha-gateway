#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Copyright (C) 2026 Axxlabs Limited
# The weekly promotion to stable, run by .github/workflows/promote-stable.yml in a clone of this repo:
#   promote-stable.sh <repo name> [repo it follows]
# Signs stable-N with the promotion key ($PROMOTION_KEY) at the commit of release-N, checks it as the servers will
# (deploy/pick-release.sh) and pushes it. N is the newest signed release here; with a repo to follow, the newest
# signed stable of that repo, so the two never promote different releases. Nothing to do when N is stable already.
# DRY_RUN=true signs and checks, pushes nothing, and follows the other repo's newest signed release: what its next
# promotion will make stable. Identical in sha-gateway and sha-app.
set -euo pipefail
repo="${1:?usage: promote-stable.sh <repo name> [repo it follows]}"
follows="${2:-}"
dry="${DRY_RUN:-}"
deploy="$(cd "$(dirname "$0")" && pwd)"
pick() { "$deploy/pick-release.sh" "$deploy/release-signers" "$@" "$deploy/promotion-signers"; }
die() { echo "promote-stable: $*" >&2; exit 1; }

read -r stable _ < <(pick "$repo" 0 stable) || true
stable="${stable:-0}"
if [[ -n $follows ]]; then
  leader="$(mktemp -d)"
  git clone -q --bare "$(dirname "$(git remote get-url origin)")/$follows" "$leader"
  if [[ $dry == true ]]; then followed=release; else followed=stable; fi
  read -r n _ < <(cd "$leader" && pick "$follows" "$stable" "$followed") || true
  rm -rf "$leader"
else
  read -r n _ < <(pick "$repo" "$stable" release) || true
fi
if [[ -z ${n:-} ]]; then
  echo "Nothing to promote: stable is release $stable" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
  exit 0
fi
commit="$(git rev-parse -q --verify "release-$n^{commit}")" || die "no release-$n in $repo"

umask 077
key="$(mktemp)"
trap 'rm -f "$key"' EXIT
printf '%s\n' "${PROMOTION_KEY:?no promotion key}" > "$key"
git -c gpg.format=ssh -c user.signingkey="$key" -c user.name="sha promotion" -c user.email=promotion@axxlabs.ai \
  tag -s "stable-$n" -m "$repo stable $n" "$commit"
rm -f "$key"
[[ "$(pick "$repo" "$stable" stable)" == "$n $commit" ]] || die "stable-$n doesn't pass pick-release.sh as the servers run it"

push=(git -c credential.helper='!f() { echo username=x-access-token; echo "password=$GITHUB_TOKEN"; }; f' push)
if [[ $dry == true ]]; then
  "${push[@]}" --dry-run origin "refs/tags/stable-$n"
  echo "Dry run: stable-$n signed and verified at ${commit:0:12}, not pushed" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
  exit 0
fi
"${push[@]}" origin "refs/tags/stable-$n"
echo "Release $n is stable in $repo (was $stable)" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
