#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Copyright (C) 2026 Axxlabs Limited
# Run a development gateway on this machine (SPEC §7.6): TCP on 127.0.0.1:8700, plus a Unix socket at
# $XDG_RUNTIME_DIR/sha-gateway/gateway.sock that a local sha computer uses. The app runs from sha-app's own
# dev server (npm run dev, http://127.0.0.1:5173). SHA_GW_HOST=0.0.0.0 listens on the LAN too.
set -euo pipefail
umask 077  # the socket and the keys are for this user only
cd "$(dirname "$0")/.."
DATA="${SHA_GW_DEV_DATA:-$HOME/.local/share/sha-gateway-dev}"
export SHA_GW_SIGNING_KEY_FILE="${SHA_GW_SIGNING_KEY_FILE:-$DATA/gateway.key}"
export SHA_GW_VAPID_KEY_FILE="${SHA_GW_VAPID_KEY_FILE:-$DATA/vapid.pem}"
export SHA_GW_UNIX_SOCKET="${SHA_GW_UNIX_SOCKET:-${XDG_RUNTIME_DIR:-/tmp}/sha-gateway/gateway.sock}"
mkdir -p "$(dirname "$SHA_GW_UNIX_SOCKET")"
chmod 700 "$(dirname "$SHA_GW_UNIX_SOCKET")"  # uvicorn makes the socket itself 0666
export SHA_GW_PUBLIC_URL="${SHA_GW_PUBLIC_URL:-http://127.0.0.1:8700}"
rm -f "$SHA_GW_UNIX_SOCKET"
exec uv run python -m sha_gateway
