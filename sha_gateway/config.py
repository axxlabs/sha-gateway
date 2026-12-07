# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Axxlabs Limited
"""Gateway settings, from environment variables only (SPEC §7.2)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

DEFAULT_ORIGINS = "https://app.sha.axxlabs.ai,http://127.0.0.1:5173,http://localhost:5173"


@dataclass(frozen=True)
class Settings:
    signing_key_file: Path
    public_url: str
    vapid_key_file: Path = Path("/run/secrets/sha-gateway-vapid.pem")
    vapid_subject: str = "https://axxlabs.ai/sha/"
    billing: str = "off"  # the only value for now (SPEC §8)
    # Where this gateway's source is (AGPL §13; SPEC §10.1).
    source_url: str = "https://github.com/axxlabs/sha-gateway"
    # Browser origins allowed to open /v1/device (the app's own origin(s)); non-browser clients send none.
    app_origins: tuple[str, ...] = tuple(DEFAULT_ORIGINS.split(","))
    # Problem reports (SPEC §7.7): a private GitHub repository and a token file; without both, reports are off.
    reports_repo: str = ""
    github_token_file: Path | None = None
    # The control socket's name (SPEC §7.2): an abstract Unix socket, for the operator's update script. "" is off.
    control_socket: str = ""
    # Open connections (SPEC §7.1.12-14): in total, from one source, and the life of a tunnel with no pairing
    max_connections: int = 10_000
    max_connections_per_source: int = 100
    unpaired_seconds: float = 900

    @classmethod
    def from_env(cls) -> Settings:
        billing = os.environ.get("SHA_GW_BILLING", "off")
        if billing != "off":
            raise SystemExit("SHA_GW_BILLING has one value for now: off (SPEC §8)")
        origins = tuple(
            o.strip() for o in os.environ.get("SHA_GW_APP_ORIGINS", DEFAULT_ORIGINS).split(",") if o.strip()
        )
        return cls(
            signing_key_file=Path(os.environ.get("SHA_GW_SIGNING_KEY_FILE", "/run/secrets/sha-gateway-key")),
            public_url=os.environ.get("SHA_GW_PUBLIC_URL", "http://127.0.0.1:8700"),
            vapid_key_file=Path(os.environ.get("SHA_GW_VAPID_KEY_FILE", "/run/secrets/sha-gateway-vapid.pem")),
            vapid_subject=os.environ.get("SHA_GW_VAPID_SUBJECT", "https://axxlabs.ai/sha/"),
            billing=billing,
            source_url=os.environ.get("SHA_GW_SOURCE_URL", "https://github.com/axxlabs/sha-gateway"),
            app_origins=origins,
            reports_repo=os.environ.get("SHA_GW_REPORTS_REPO", ""),
            github_token_file=Path(t) if (t := os.environ.get("SHA_GW_GITHUB_TOKEN_FILE")) else None,
            control_socket=os.environ.get("SHA_GW_CONTROL_SOCKET", "sha-gateway-control"),
            max_connections=int(os.environ.get("SHA_GW_MAX_CONNECTIONS", "10000")),
            max_connections_per_source=int(os.environ.get("SHA_GW_MAX_CONNECTIONS_PER_SOURCE", "100")),
            unpaired_seconds=float(os.environ.get("SHA_GW_UNPAIRED_SECONDS", "900")),
        )
