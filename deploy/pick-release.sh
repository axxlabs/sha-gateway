#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Copyright (C) 2026 Axxlabs Limited
# Pick the release a server builds (SPEC §10.2), in the git checkout of the current folder:
#   pick-release.sh <allowed signers> <repo name> <number of the release that runs>
# Prints "<number> <commit>" of the newest release-N tag that passes every check, or nothing. Identical in
# sha-gateway and sha-app. The checks, in order:
#   1. N is a plain number above the release that runs: no older or equal tag is looked at.
#   2. The tag object verifies against the signers file (namespace git).
#   3. The signed object names itself release-N, and the first line of its message is "<repo name> release N":
#      a signed tag of another release or another repo under this name is refused.
# A tag that fails is reported and skipped, so a bad newer tag never hides a good older one.
set -euo pipefail
signers="${1:?usage: pick-release.sh <allowed signers> <repo name> <running release>}"
repo="${2:?usage: pick-release.sh <allowed signers> <repo name> <running release>}"
running="${3:-0}"
[[ $running =~ ^[0-9]{1,9}$ ]] || running=0
[[ -s $signers ]] || { echo "pick-release: no release keys at $signers" >&2; exit 1; }

for tag in $(git tag -l 'release-*' | sort -V -r); do
  n="${tag#release-}"
  [[ $n =~ ^[1-9][0-9]{0,8}$ ]] || continue
  (( 10#$n > 10#$running )) || continue
  oid="$(git rev-parse -q --verify "refs/tags/$tag")" || continue
  if [[ "$(git cat-file -t "$oid")" != tag ]]; then
    echo "pick-release: refused $tag: not a signed tag" >&2; continue
  fi
  if ! git -c gpg.ssh.allowedSignersFile="$signers" verify-tag "$oid" >/dev/null 2>&1; then
    echo "pick-release: refused $tag: not signed by a release key" >&2; continue
  fi
  body="$(git cat-file tag "$oid")"
  name="$(sed -n '/^$/q; s/^tag //p' <<< "$body")"
  first="$(sed -n '/^$/{n;p;q}' <<< "$body")"
  if [[ $name != "$tag" || $first != "$repo release $n" ]]; then
    echo "pick-release: refused $tag: it is signed as \"${first:-?}\" ($name)" >&2; continue
  fi
  echo "$n $(git rev-parse "$oid^{commit}")"
  exit 0
done
