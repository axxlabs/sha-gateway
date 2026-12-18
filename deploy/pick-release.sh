#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Copyright (C) 2026 Axxlabs Limited
# Pick the release a server builds, in the git checkout of the current folder:
#   pick-release.sh <allowed signers> <repo name> <number of the release that runs> [release|stable]
# Prints "<number> <commit>" of the newest tag of the series (release-N, or stable-N: release N promoted to the
# stable hosts) that passes every check, or nothing. Identical in sha-gateway and sha-app. The checks, in order:
#   1. N is a plain number above the release that runs: no older or equal tag is looked at.
#   2. The tag object verifies against the signers file (namespace git).
#   3. The signed object names itself <series>-N, and the first line of its message is "<repo name> <series> N":
#      a signed tag of another release, another series or another repo under this name is refused.
#   4. stable only: release-N passes 2 and 3 too and is the same commit, so stable never runs anything but a release.
# A tag that fails is reported and skipped, so a bad newer tag never hides a good older one.
set -euo pipefail
usage="usage: pick-release.sh <allowed signers> <repo name> <running release> [release|stable]"
signers="${1:?$usage}"
repo="${2:?$usage}"
running="${3:-0}"
series="${4:-release}"
[[ $series == release || $series == stable ]] || { echo "$usage" >&2; exit 2; }
[[ $running =~ ^[0-9]{1,9}$ ]] || running=0
[[ -s $signers ]] || { echo "pick-release: no release keys at $signers" >&2; exit 1; }

signed_commit() {  # series, N: the commit of that tag, when it passes checks 2 and 3
  local tag="$1-$2" oid body name first
  oid="$(git rev-parse -q --verify "refs/tags/$tag")" || { echo "pick-release: no $tag" >&2; return 1; }
  if [[ "$(git cat-file -t "$oid")" != tag ]]; then
    echo "pick-release: refused $tag: not a signed tag" >&2; return 1
  fi
  if ! git -c gpg.ssh.allowedSignersFile="$signers" verify-tag "$oid" >/dev/null 2>&1; then
    echo "pick-release: refused $tag: not signed by a release key" >&2; return 1
  fi
  body="$(git cat-file tag "$oid")"
  name="$(sed -n '/^$/q; s/^tag //p' <<< "$body")"
  first="$(sed -n '/^$/{n;p;q}' <<< "$body")"
  if [[ $name != "$tag" || $first != "$repo $1 $2" ]]; then
    echo "pick-release: refused $tag: it is signed as \"${first:-?}\" ($name)" >&2; return 1
  fi
  git rev-parse "$oid^{commit}"
}

for tag in $(git tag -l "$series-*" | sort -V -r); do
  n="${tag#"$series"-}"
  [[ $n =~ ^[1-9][0-9]{0,8}$ ]] || continue
  (( 10#$n > 10#$running )) || continue
  commit="$(signed_commit "$series" "$n")" || continue
  if [[ $series == stable && "$(signed_commit release "$n")" != "$commit" ]]; then
    echo "pick-release: refused $tag: not the commit of a signed release-$n" >&2; continue
  fi
  echo "$n $commit"
  exit 0
done
