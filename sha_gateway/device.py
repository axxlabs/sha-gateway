# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Copyright (C) 2026 Axxlabs Limited
"""Devices' connections: certificate + signature authentication, or joining a pairing."""

from __future__ import annotations

import asyncio
import logging
import os

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import WebSocket, WebSocketDisconnect
from pydantic import ValidationError

from .certs import cert_valid, device_message, gateway_proof_message, public_b64, sign, verify
from .config import Settings
from .hub import Bucket, Hub, Opened
from .protocol import (
    E2E,
    FROM_DEVICE,
    GATEWAY_FEATURES,
    MAX_FRAME_BYTES,
    ComputerStatus,
    DevAuth,
    DevE2E,
    DeviceReady,
    DevPair,
    Hello,
    Notice,
    Pair,
    PairHello,
    Ping,
    Pong,
    b64,
)
from .sources import source_of
from .tunnel import WsConn

log = logging.getLogger("sha.gateway")

AUTH_TIMEOUT = 10


def origin_allowed(origin: str | None, settings: Settings) -> bool:
    """Browsers must come from the app's origin (no cross-site WebSocket use); non-browser clients send none."""
    return origin is None or origin in settings.app_origins


async def serve_device(ws: WebSocket, hub: Hub, key: Ed25519PrivateKey, settings: Settings, vapid_public: str) -> None:
    # A refusal for a limit is 4429, never 4403: 4403 tells the app its device was removed
    if not origin_allowed(ws.headers.get("origin"), settings):
        await ws.close(code=4401)
        return
    src = source_of(ws)
    if not hub.conns_per_source.allow(src):
        await ws.close(code=4429)
        return
    entry = await hub.connections.admit(src, "device")
    if entry is None:
        await ws.close(code=4429)
        return
    try:
        await ws.accept()
        conn = entry.conn = WsConn(ws)
        if entry.evicted:  # closed to make room while it was opening
            await conn.close(4429)
            return
        await _device(ws, conn, entry, hub, key, src, vapid_public)
    finally:
        hub.connections.release(entry)


async def _device(
    ws: WebSocket, conn: WsConn, entry: Opened, hub: Hub, key: Ed25519PrivateKey, src: str, vapid_public: str
) -> None:
    gateway_public = public_b64(key)
    nonce = b64(os.urandom(32))
    await conn.send_frame(
        Hello(gateway=gateway_public, nonce=nonce, vapid=vapid_public, features=list(GATEWAY_FEATURES))
    )
    try:
        raw = await asyncio.wait_for(ws.receive_text(), timeout=AUTH_TIMEOUT)
        first = FROM_DEVICE.validate_json(raw)
    except (TimeoutError, ValidationError, WebSocketDisconnect, RuntimeError):
        await conn.close(4401)
        return
    match first:
        case DevAuth():
            await _authenticated(conn, entry, hub, key, gateway_public, nonce, first)
        case PairHello():
            await _pairing(conn, hub, key, src, first)
        case _:
            await conn.close(4401)


def _proof(key: Ed25519PrivateKey, device_nonce: str | None) -> str | None:
    """The gateway proves it holds the key the device pinned."""
    return sign(key, gateway_proof_message(device_nonce)) if device_nonce else None


async def _authenticated(
    conn: WsConn, entry: Opened, hub: Hub, key: Ed25519PrivateKey, gateway_public: str, nonce: str, auth: DevAuth
) -> None:
    dev = auth.cert.device
    if not cert_valid(auth.cert, gateway_public) or not verify(dev, device_message(nonce, dev), auth.sig):
        log.info("device rejected: bad authentication")
        await conn.close(4401)
        return
    instance = auth.cert.instance
    online = await hub.attach_device(entry, dev, instance)
    if online is None:  # the computer is connected and doesn't list this device: revoked
        await conn.close(4403)
        return
    frames = Bucket(rate=10, burst=40)
    await conn.send_frame(DeviceReady(online=online, sig=_proof(key, auth.nonce)))
    try:
        while True:
            try:
                raw = await conn.ws.receive_text()
            except (WebSocketDisconnect, RuntimeError):
                return
            if not frames.allow() or len(raw) > MAX_FRAME_BYTES:
                await conn.close(4429)
                return
            try:
                frame = FROM_DEVICE.validate_json(raw)
            except ValidationError:
                await conn.close(4400)
                return
            match frame:
                case DevE2E():
                    comp = hub.computer(instance)
                    if (
                        comp is None
                        or dev not in comp.devices
                        or not await hub.deliver(comp.conn, E2E(dev=dev, box=frame.box))
                    ):
                        await conn.send_frame(ComputerStatus(online=False))
                case Ping():
                    await conn.send_frame(Pong())
                case Pong() | None:  # None: a frame type this version doesn't know
                    pass
                case _:
                    await conn.close(4400)
                    return
    finally:
        await hub.detach_device(entry, dev)


async def _pairing(conn: WsConn, hub: Hub, key: Ed25519PrivateKey, src: str, hello: PairHello) -> None:
    # Only a guess that fails costs, and only its own source: no bucket that all sources share
    code = hello.code
    if not hub.pair_attempts.would_allow(src):
        await conn.send_frame(Notice(code="pair_rate_limited"))
        await conn.close(4429)
        return
    joined = hub.pairing.join(code, conn)
    if joined is None:
        hub.pair_attempts.allow(src)
        await conn.send_frame(Notice(code="pair_unknown"))
        await conn.close(4404)
        return
    instance, replaced = joined
    try:
        if replaced is not None:
            hub.cut(replaced, 4409)
        comp = hub.computer(instance)
        if comp is None:
            await conn.send_frame(Notice(code="pair_unknown"))
            await conn.close(4404)
            return
        frames = Bucket(rate=10, burst=40)
        if hello.nonce:
            await conn.send_frame(DeviceReady(online=True, sig=_proof(key, hello.nonce)))
        if not await hub.deliver(comp.conn, Pair(code=code, body={"t": "hello"})):
            await conn.send_frame(Notice(code="pair_unknown"))
            return
        while True:
            try:
                raw = await asyncio.wait_for(conn.ws.receive_text(), timeout=600)
            except (TimeoutError, WebSocketDisconnect, RuntimeError):
                return
            if not frames.allow() or len(raw) > 64_000:
                await conn.close(4429)
                return
            try:
                frame = FROM_DEVICE.validate_json(raw)
            except ValidationError:
                await conn.close(4400)
                return
            match frame:
                case DevPair():
                    comp = hub.computer(instance)
                    if (
                        comp is None
                        or hub.pairing.device_for(code, instance) is not conn
                        or not await hub.deliver(comp.conn, Pair(code=code, body=frame.body))
                    ):
                        await conn.send_frame(Notice(code="pair_unknown"))
                        return
                case Ping():
                    await conn.send_frame(Pong())
                case None:
                    pass
                case _:
                    await conn.close(4400)
                    return
    finally:
        hub.pairing.leave(code, conn)
