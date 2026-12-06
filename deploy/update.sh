#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Axxlabs Limited
# Build and run the gateway for one channel on the hosted server (SPEC §7.2, §10.2):
#   sha-gateway-update release [--force]         the newest signed release-N tag (none: nothing built) → `gateway`
#   sha-gateway-update main <commit> [--force]   that commit of main → `gateway-staging` (compose profile `staging`)
# release runs from sha-gateway-update@release.timer every minute and does nothing when its tag hasn't moved; main
# runs only when the developer asks (scripts/staging.sh in sha-root), never on a timer. A new commit is tested and
# built from a clean copy first; only then does its service restart, so a broken commit never stops the running
# gateway. Before a release restarts the gateway, the running one tells its computers which release is coming.
# Nothing from the repo runs outside a container: this script is the operator's copy (/usr/local/bin), and so are
# the deploy files it uses (compose.yaml, Caddyfile, .env, secrets in /opt/sha-gateway-live), replaced by hand when
# they change. The checkout is only fetched and archived.
set -euo pipefail
channel="${1:?usage: sha-gateway-update release [--force] | sha-gateway-update main <commit> [--force]}"
shift
commit_arg=""
force=""
for a in "$@"; do
  case "$a" in
    --force) force=--force ;;
    *) commit_arg="$a" ;;
  esac
done
# One run at a time on this server, whichever channel: two at once recreate the same containers (seen 2026-12-01:
# a run by hand during the timer's failed with a name conflict). A run that finds the lock taken leaves it.
exec 9>"${SHA_GW_UPDATE_LOCK:-/tmp/sha-gateway-update.lock}"
# The timer's runs (release) leave a busy lock; one asked for by hand (main, scripts/staging.sh) waits its turn
# (seen 2026-12-03: a staging deploy during a timer run did nothing and said nothing).
if [[ $channel == main ]]; then flock 9; else flock -n 9 || exit 0; fi
case "$channel" in
  release) service=gateway ;;
  main) service=gateway-staging ;;
  *) echo "update.sh: the channel is release or main" >&2; exit 2 ;;
esac
SRC="${SHA_GW_SRC:-/opt/sha-gateway}"
LIVE="${SHA_GW_LIVE:-/opt/sha-gateway-live}"
STATE="${SHA_GW_STATE:-/var/lib/sha-gateway-update}"
PYTHON_IMAGE="docker.io/library/python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b"  # python:3.12-slim, pinned
UV_IMAGE="ghcr.io/astral-sh/uv@sha256:d3b601f0c7b118bc1753febf7c41cc80981df678445e0254284eecf84db79a7d"

cd "$SRC"
git fetch -q --tags --prune --prune-tags origin main
number=""
ref="origin/main"
if [[ $channel == main ]]; then
  # Staging builds only the commit the developer names (scripts/staging.sh, SPEC §7.6), and only one already on main.
  [[ $commit_arg =~ ^[0-9a-f]{7,40}$ ]] || { echo "update.sh: main needs the commit to build" >&2; exit 2; }
  git cat-file -e "$commit_arg^{commit}" 2>/dev/null || { echo "update.sh: no commit $commit_arg here" >&2; exit 1; }
  git merge-base --is-ancestor "$commit_arg" origin/main || { echo "update.sh: $commit_arg isn't on main" >&2; exit 1; }
  ref="$commit_arg"
fi
if [[ $channel == release ]]; then
  # The newest release-N tag signed by a release key (SPEC §10.2), checked against the keys this server was given,
  # never against anything from the repo. No verified tag, nothing built: never main.
  SIGNERS="${SHA_RELEASE_SIGNERS:-/etc/sha/release-signers}"
  tags="$(git tag -l 'release-*' | sort -V -r)"
  [[ -n $tags ]] || { echo "update.sh: no release tag; nothing built" >&2; exit 1; }
  if [[ -n $tags ]]; then
    [[ -s $SIGNERS ]] || { echo "update.sh: no release keys at $SIGNERS; nothing built" >&2; exit 1; }
    for tag in $tags; do
      if git -c gpg.ssh.allowedSignersFile="$SIGNERS" verify-tag "$tag" >/dev/null 2>&1; then
        ref="refs/tags/$tag"; number="${tag#release-}"; break
      fi
      echo "update.sh: refused $tag: not signed by a release key" >&2
    done
    [[ -n $number ]] || { echo "update.sh: no release tag verifies; nothing built" >&2; exit 1; }
  fi
fi
commit="$(git rev-parse "$ref^{commit}")"
# The commit and its release number: a tag on a commit already built from main is still built as that release
# (seen 2026-12-01: release-1 was skipped, the gateway went on saying hot-staging).
built="$STATE/built-$channel"
if [[ "$(cat "$built" 2>/dev/null)" == "$commit $number" && $force != --force ]]; then exit 0; fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
git archive "$commit" | tar -x -C "$work"
# The tests, in a throwaway container as this user, with uv taken from its pinned image.
cid="$(docker create "$UV_IMAGE" /uv)"
docker cp -q "$cid:/uv" "$work/.uv"
docker rm -f "$cid" >/dev/null
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e UV_CACHE_DIR=/tmp/uv -v "$work:/src" -w /src \
  "$PYTHON_IMAGE" sh -c "./.uv sync -q --frozen && ./.uv run -q pytest -q -p no:cacheprovider"
docker build -q -t "localhost/sha-gateway:$channel" -f "$work/deploy/Containerfile" \
  --build-arg SHA_BUILD="${commit:0:7}" --build-arg SHA_RELEASE="$number" "$work" >/dev/null
# The project keeps its name ("deploy"), so its volumes (the gateways' keys) are the same ones.
compose=(docker compose -p deploy --project-directory "$LIVE" -f "$LIVE/compose.yaml" --profile staging)
if [[ $channel == release ]]; then
  # A new release, built and about to run: first the running gateway tells its connected computers its number,
  # so those that match their gateway start on it now (SPEC §3.9). Asked inside its container, over its control
  # socket; a few seconds at most. No answer (a gateway from before this, one that isn't running, a stuck one)
  # changes nothing here: the update goes on, and computers learn the release when they connect again.
  timeout 20 "${compose[@]}" exec -T "$service" python -m sha_gateway.announce "$number" \
    || echo "update.sh: release $number not announced; computers learn it when they connect again" >&2
fi
"${compose[@]}" up -d --no-build "$service" caddy
echo "$commit $number" > "$built"
echo "running ${commit:0:12} as $service${number:+ (release $number)}"
