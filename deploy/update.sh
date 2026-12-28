#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Copyright (C) 2026 Axxlabs Limited
# Build and run the gateway for one channel on the hosted server:
#   sha-gateway-update release                   the newest signed release-N tag above the running one → `gateway`
#   sha-gateway-update stable                    the newest signed stable-N tag above the running one (release N,
#                                                promoted each week) → `gateway-stable`
#   sha-gateway-update main <commit> [--force]   that commit of main → `gateway-staging` (compose profile `staging`)
# release and stable run from sha-gateway-update@<channel>.timer every minute and do nothing when their tag hasn't
# moved; main runs only when the developer asks, never on a timer. A new commit is built
# from a clean copy first; only then does its service restart, so a broken commit never stops the running
# gateway. Before a release restarts a gateway, the running one tells its computers which release is coming.
# Nothing from the repo runs outside a container: this script is the operator's copy (/usr/local/bin), and so are
# the deploy files it uses (compose.yaml, Caddyfile, .env, secrets in /opt/sha-gateway-live), replaced by hand when
# they change. The checkout is only fetched and archived.
set -euo pipefail
channel="${1:?usage: sha-gateway-update release|stable [--force] | sha-gateway-update main <commit> [--force]}"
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
STATE="${SHA_GW_STATE:-/var/lib/sha-gateway-update}"
lock="${SHA_GW_UPDATE_LOCK:-$STATE/update.lock}"
(umask 077 && : >> "$lock")
[[ $EUID -ne 0 ]] || chown --reference="$STATE" "$lock"
exec 9>>"$lock"
# The timer's runs (release, stable) leave a busy lock; one asked for by hand (main, scripts/staging.sh) waits its turn
# (seen 2026-12-03: a staging deploy during a timer run did nothing and said nothing).
if [[ $channel == main ]]; then flock 9; else flock -n 9 || exit 0; fi
case "$channel" in
  release) service=gateway ;;
  stable) service=gateway-stable ;;
  main) service=gateway-staging ;;
  *) echo "update.sh: the channel is release, stable or main" >&2; exit 2 ;;
esac
SRC="${SHA_GW_SRC:-/opt/sha-gateway}"
LIVE="${SHA_GW_LIVE:-/opt/sha-gateway-live}"

cd "$SRC"
git fetch -q --tags --prune --prune-tags origin main
number=""
ref="origin/main"
if [[ $channel == main ]]; then
  # Staging builds only the commit the developer names (scripts/staging.sh), and only one already on main.
  [[ $commit_arg =~ ^[0-9a-f]{7,40}$ ]] || { echo "update.sh: main needs the commit to build" >&2; exit 2; }
  git cat-file -e "$commit_arg^{commit}" 2>/dev/null || { echo "update.sh: no commit $commit_arg here" >&2; exit 1; }
  git merge-base --is-ancestor "$commit_arg" origin/main || { echo "update.sh: $commit_arg isn't on main" >&2; exit 1; }
  ref="$commit_arg"
fi
if [[ $channel != main ]]; then
  # The newest release-N (stable: stable-N) tag above the running release, signed by a release key as this repo's
  # release N, checked against the keys this server was given, never against anything from the repo, by the
  # operator's copy of deploy/pick-release.sh. Nothing newer verifies: nothing built, never main. A stable-N tag
  # may be signed by the promotion key instead; its release-N is still checked against the release keys alone.
  SIGNERS="${SHA_RELEASE_SIGNERS:-/etc/sha/release-signers}"
  PROMOTION_SIGNERS="${SHA_PROMOTION_SIGNERS:-/etc/sha/promotion-signers}"
  PICK="${SHA_PICK_RELEASE:-/usr/local/bin/sha-pick-release}"
  [[ -s $SIGNERS ]] || { echo "update.sh: no release keys at $SIGNERS; nothing built" >&2; exit 1; }
  [[ -x $PICK ]] || { echo "update.sh: no $PICK; nothing built" >&2; exit 1; }
  running="$(cut -d' ' -f2 -s "$STATE/built-$channel" 2>/dev/null || true)"
  read -r number commit_picked < <("$PICK" "$SIGNERS" sha-gateway "${running:-0}" "$channel" "$PROMOTION_SIGNERS" || true) || true
  [[ -n ${number:-} ]] || exit 0
  ref="$commit_picked"
fi
commit="$(git rev-parse "$ref^{commit}")"
# The commit and its release number: a tag on a commit already built from main is still built as that release
# (seen 2026-12-01: release-1 was skipped, the gateway went on saying hot-staging).
built="$STATE/built-$channel"
if [[ "$(cat "$built" 2>/dev/null)" == "$commit $number" && $force != --force ]]; then exit 0; fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
git archive "$commit" | tar -x -C "$work"
docker build -q -t "localhost/sha-gateway:$channel" -f "$work/deploy/Containerfile" \
  --build-arg SHA_BUILD="${commit:0:7}" --build-arg SHA_RELEASE="$number" "$work" >/dev/null
# The project keeps its name ("deploy"), so its volumes (the gateways' keys) are the same ones.
compose=(docker compose -p deploy --project-directory "$LIVE" -f "$LIVE/compose.yaml" --profile staging --profile stable)
if [[ $channel != main ]]; then
  # A new release, built and about to run: first the running gateway tells its connected computers its number,
  # so those that match their gateway start on it now. Asked inside its container, over its control
  # socket; a few seconds at most. No answer (a gateway from before this, one that isn't running, a stuck one)
  # changes nothing here: the update goes on, and computers learn the release when they connect again.
  timeout 20 "${compose[@]}" exec -T "$service" python -m sha_gateway.announce "$number" \
    || echo "update.sh: release $number not announced; computers learn it when they connect again" >&2
fi
"${compose[@]}" up -d --no-build "$service" caddy
echo "$commit $number" > "$built"
echo "running ${commit:0:12} as $service${number:+ (release $number)}"
