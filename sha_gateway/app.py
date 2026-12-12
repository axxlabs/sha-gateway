# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Copyright (C) 2026 Axxlabs Limited
"""The gateway app (SPEC §7). It serves no web pages or scripts: only the two WebSocket endpoints, the
public key information and a health check (§7.1, §9.1)."""

from __future__ import annotations

import asyncio
import contextlib
import logging

import httpx
from fastapi import FastAPI, WebSocket
from fastapi.responses import JSONResponse

from . import __version__, control
from .billing import Billing, make_billing
from .certs import load_or_create_key, public_b64
from .config import Settings
from .device import serve_device
from .hub import Hub
from .protocol import PROTOCOL_VERSION
from .push import Vapid
from .reports import Reports
from .tunnel import serve_tunnel

log = logging.getLogger("sha.gateway")


def create_app(settings: Settings, billing: Billing | None = None) -> FastAPI:
    # httpx logs every request URL at INFO, and Web Push endpoint URLs identify devices (SPEC §6.7).
    for noisy in ("httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    key = load_or_create_key(settings.signing_key_file)
    vapid = Vapid.load_or_create(settings.vapid_key_file, settings.vapid_subject)
    hub = Hub(settings.max_connections, settings.max_connections_per_source, settings.unpaired_seconds)
    billing = billing or make_billing(settings.billing)
    http = httpx.AsyncClient(timeout=10, follow_redirects=False, headers={"User-Agent": "sha-gateway"})
    reports = Reports.from_settings(settings.reports_repo, settings.github_token_file, http)
    if reports.issues is None:
        log.info("problem reports are off (no SHA_GW_REPORTS_REPO / SHA_GW_GITHUB_TOKEN_FILE)")

    @contextlib.asynccontextmanager
    async def lifespan(_app: FastAPI):
        sweeper = asyncio.create_task(reports.sweep_forever())
        unpaired = asyncio.create_task(_close_unpaired_forever(hub))
        server = await control.serve(hub, settings.control_socket)
        yield
        if server is not None:
            server.close()
        sweeper.cancel()
        unpaired.cancel()
        await http.aclose()

    app = FastAPI(
        title="sha gateway", version=__version__, docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan
    )
    app.state.hub = hub
    app.state.reports = reports

    @app.websocket("/v1/tunnel")
    async def tunnel(ws: WebSocket) -> None:
        await serve_tunnel(ws, hub, key, billing, vapid, http, reports)

    @app.websocket("/v1/device")
    async def device(ws: WebSocket) -> None:
        await serve_device(ws, hub, key, settings, vapid.public_b64url)

    @app.get("/.well-known/sha-gateway.json")
    def well_known() -> JSONResponse:
        ws_base = settings.public_url.rstrip("/").replace("http", "ws", 1)
        return JSONResponse(
            {
                "gateway": public_b64(key),
                "vapid": vapid.public_b64url,
                "version": __version__,
                "protocol": PROTOCOL_VERSION,
                "source": settings.source_url,
                "licence": "PolyForm-Noncommercial-1.0.0",
                "tunnel": ws_base + "/v1/tunnel",
                "device": ws_base + "/v1/device",
            },
            headers={"Access-Control-Allow-Origin": "*"},
        )

    @app.get("/healthz")
    def healthz() -> JSONResponse:
        return JSONResponse({"ok": True})  # how many are connected is not public (SPEC §7.1)

    return app


async def _close_unpaired_forever(hub: Hub, every: float = 30) -> None:
    """Close tunnels past their unpaired life, and log what the limits did: counts only (SPEC §6.7)."""
    while True:
        await asyncio.sleep(every)
        try:
            await hub.close_unpaired_tunnels()
        except Exception:
            log.exception("closing unpaired tunnels failed")
        for kind, n in hub.connections.take_counts().items():
            if n:
                log.info("%s: %d", kind, n)
