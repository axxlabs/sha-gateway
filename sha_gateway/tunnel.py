# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Copyright (C) 2026 Axxlabs Limited
"""Computers' tunnels: mutual key authentication, then routing of opaque frames."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import time

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import WebSocket, WebSocketDisconnect
from pydantic import ValidationError

from . import __version__
from . import push as push_relay
from .billing import Billing
from .certs import cert_valid, handshake_message, issue_cert, public_b64, sign, verify
from .hub import Hub, Opened
from .protocol import (
    E2E,
    FROM_COMPUTER,
    GATEWAY_FEATURES,
    MAX_FRAME_BYTES,
    REPORTS_ON,
    CertIssued,
    CertRequest,
    DevE2E,
    DeviceStatus,
    DevPair,
    GatewayRelease,
    Hello,
    Notice,
    Pair,
    PairCode,
    PairStart,
    Ping,
    Pong,
    Push,
    Ready,
    Report,
    ReportResult,
    Revoke,
    Source,
    b64,
)
from .reports import Reports
from .sources import address_of, source_of

log = logging.getLogger("sha.gateway")

AUTH_TIMEOUT = 10
PAIRING_ENDS = ("ok", "error")
QUEUE_BYTES = 4_000_000  # frames waiting for one connection; one frame always fits
WRITE_SECONDS = 30  # one write that takes longer: the connection is stuck
MESSAGE_LIMIT = "sha.message_limit"  # in the scope's extensions: sets the largest message of this connection
FIRST_MESSAGE_BYTES = 512_000  # until a connection says who it is: room for a computer's certificates
UNPAIRED_MESSAGE_BYTES = 64_000  # a pairing device, and a computer with no device yet


class WsConn:
    """One WebSocket. Frames wait in its own queue and one task writes them, so a slow peer holds up nobody
    else: whoever sends to it waits only for room in the queue, and only a write that doesn't finish closes it."""

    def __init__(self, ws: WebSocket) -> None:
        self.ws = ws
        self._outbox: asyncio.Queue[str | None] = asyncio.Queue()
        self._queued = 0
        self._room = asyncio.Event()
        self._closing = False
        self._done = False
        self._writer = asyncio.create_task(self._write())

    async def send_frame(self, frame, patience: float | None = None) -> None:
        """Queue a frame, waiting up to `patience` seconds (None: as long as it takes) for room. Raises when
        the connection is closed or no room came."""
        text = frame.model_dump_json(exclude_none=True)
        async with asyncio.timeout(patience):
            while self._queued and self._queued + len(text) > QUEUE_BYTES and not self._closing:
                self._room.clear()
                await self._room.wait()
        if self._closing:
            raise ConnectionError("closed")
        self._queued += len(text)
        self._outbox.put_nowait(text)

    async def _write(self) -> None:
        try:
            while (text := await self._outbox.get()) is not None:
                async with asyncio.timeout(WRITE_SECONDS):
                    await self.ws.send_text(text)
                self._queued -= len(text)
                self._room.set()
        except Exception:
            self._closing = True
            with contextlib.suppress(Exception):
                await self.ws.close(code=4408)
        finally:
            self._closing = self._done = True
            self._room.set()

    def limit_messages(self, size: int) -> None:
        """The largest message this connection may send from now on, where the server can set it."""
        limit = self.ws.scope.get("extensions", {}).get(MESSAGE_LIMIT)
        if limit is not None:
            limit(size)

    async def close(self, code: int = 1000) -> None:
        """Write what is queued, then close."""
        if not self._closing:
            self._closing = True
            self._room.set()
            self._outbox.put_nowait(None)
        if not self._done:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self._writer, WRITE_SECONDS)
        with contextlib.suppress(Exception):  # already closed, or the peer is gone
            await self.ws.close(code=code)


async def serve_tunnel(
    ws: WebSocket,
    hub: Hub,
    key: Ed25519PrivateKey,
    billing: Billing,
    vapid: push_relay.Vapid,
    http: httpx.AsyncClient,
    reports: Reports | None = None,
) -> None:
    if ws.headers.get("origin") is not None:
        await ws.close(code=4401)
        return
    src = source_of(ws)
    if not hub.tunnels_per_source.allow(src):
        await ws.close(code=4429)
        return
    entry = await hub.connections.admit(src, "tunnel")
    if entry is None:
        await ws.close(code=4429)
        return
    try:
        await ws.accept()
        conn = entry.conn = WsConn(ws)
        try:
            if entry.evicted:  # closed to make room while it was opening
                await conn.close(4429)
                return
            with contextlib.suppress(ConnectionError):
                await _tunnel(ws, conn, entry, hub, key, billing, vapid, http, reports or Reports(None), src)
        finally:
            await conn.close()
    finally:
        hub.connections.release(entry)


async def _tunnel(
    ws: WebSocket,
    conn: WsConn,
    entry: Opened,
    hub: Hub,
    key: Ed25519PrivateKey,
    billing: Billing,
    vapid: push_relay.Vapid,
    http: httpx.AsyncClient,
    reports: Reports,
    src: str,
) -> None:
    gateway_public = public_b64(key)
    nonce = b64(os.urandom(32))
    features = [*GATEWAY_FEATURES, *([REPORTS_ON] if reports.on else [])]
    await conn.send_frame(Hello(gateway=gateway_public, nonce=nonce, features=features))
    try:
        raw = await asyncio.wait_for(ws.receive_text(), timeout=AUTH_TIMEOUT)
        auth = FROM_COMPUTER.validate_json(raw)
    except (TimeoutError, ValidationError, WebSocketDisconnect, RuntimeError):
        await conn.close(4401)
        return
    if auth is None or auth.t != "auth" or not verify(auth.instance, handshake_message(nonce, auth.instance), auth.sig):
        log.info("tunnel rejected: bad authentication")
        await conn.close(4401)
        return
    if not await billing.active(auth.instance):
        await conn.send_frame(Notice(code="not_subscribed", detail="subscription not active"))
        await conn.close(4402)
        return
    instance = auth.instance
    certs = [c for c in auth.certs if cert_valid(c, gateway_public, instance)]
    routes = [c.device for c in certs]
    rejected = [c.device for c in auth.certs if c.device not in routes]
    await conn.send_frame(Ready(sig=sign(key, handshake_message(auth.nonce)), routes=routes, rejected=rejected))
    # After Ready: it may send device statuses
    if "gateway_release" in auth.features:  # on every connection: a computer that was away catches up
        await conn.send_frame(GatewayRelease(version=__version__))
    if "source" in auth.features and (address := address_of(ws)):
        await conn.send_frame(Source(address=address))
    entry.instance = instance
    if routes:  # a computer people use, not a fresh key
        conn.limit_messages(MAX_FRAME_BYTES)
        hub.connections.pair(entry, min(c.issued for c in certs))
    else:
        conn.limit_messages(UNPAIRED_MESSAGE_BYTES)
    await hub.attach_computer(conn, instance, set(routes), frozenset(auth.features))
    log.info("computer connected (%d devices, %d rejected)", len(routes), len(rejected))
    try:
        await _frames(conn, hub, key, instance, vapid, http, reports, src, entry)
    finally:
        await hub.detach_computer(conn, instance)
        if hub.computers.get(instance) is None:  # no newer tunnel took over: its pairing codes go with it
            hub.pairing.drop_instance(instance)
        log.info("computer disconnected")


async def _frames(
    conn: WsConn,
    hub: Hub,
    key: Ed25519PrivateKey,
    instance: str,
    vapid: push_relay.Vapid,
    http: httpx.AsyncClient,
    reports: Reports,
    src: str,
    entry: Opened,
) -> None:
    pending: set[asyncio.Task] = set()
    while True:
        try:
            raw = await conn.ws.receive_text()
        except (WebSocketDisconnect, RuntimeError):
            return
        if not hub.computer_frames.allow(instance):
            await conn.close(4429)
            return
        if len(raw) > MAX_FRAME_BYTES:
            await conn.close(4413)
            return
        try:
            frame = FROM_COMPUTER.validate_json(raw)
        except ValidationError:
            log.info("tunnel closed: invalid frame")
            await conn.close(4400)
            return
        comp = hub.computer(instance)
        if comp is None or comp.conn is not conn:
            return  # replaced by a newer connection
        match frame:
            case E2E():
                if not hub.computer_bytes.allow(instance, len(raw)):  # over its rate: read it more slowly
                    await asyncio.sleep(len(raw) / hub.computer_bytes.rate)
                dconn = hub.device_conn(frame.dev, instance) if frame.dev in comp.devices else None
                if dconn is None or not await hub.deliver(dconn, DevE2E(box=frame.box)):
                    await conn.send_frame(DeviceStatus(dev=frame.dev, online=False))
            case PairStart():
                if not hub.codes_per_source.allow(src):
                    await conn.send_frame(Notice(code="pairing_busy", detail="try again later"))
                    continue
                try:
                    code = hub.pairing.create(instance)
                except RuntimeError:
                    await conn.send_frame(Notice(code="pairing_busy", detail="try again later"))
                    continue
                await conn.send_frame(PairCode(code=code, expires_in=600))
            case Pair():
                dconn = hub.pairing.device_for(frame.code, instance)
                if dconn is None or not await hub.deliver(dconn, DevPair(body=frame.body)):
                    await conn.send_frame(Notice(code="pair_gone", detail=frame.code))
                if frame.body.get("t") in PAIRING_ENDS:
                    hub.pairing.finish(frame.code, instance)
            case CertRequest():
                if not hub.cert_requests.allow(instance):
                    await conn.send_frame(Notice(code="cert_rate_limited", detail=frame.id))
                    continue
                # Only what there's a reason to sign: a device that joined this computer's live code (once), or
                # a renewal of a device already routed to it.
                renewal = frame.device in comp.devices
                if not renewal and not (frame.code and hub.pairing.claim_cert(frame.code, instance)):
                    await conn.send_frame(Notice(code="cert_refused", detail=frame.id))
                    continue
                cert = issue_cert(key, frame.device, instance, frame.tag)
                comp.devices.add(frame.device)
                if not entry.paired:
                    conn.limit_messages(MAX_FRAME_BYTES)
                    hub.connections.pair(entry, time.time())
                await conn.send_frame(CertIssued(id=frame.id, cert=cert))
            case Push():
                # Only for a computer that has a pairing: a fresh key can't make the gateway sign pushes
                if (
                    not entry.paired
                    or not hub.pushes.allow(instance)
                    or not push_relay.endpoint_allowed(frame.endpoint)
                ):
                    await conn.send_frame(Notice(code="push_refused"))
                    continue
                task = asyncio.create_task(push_relay.deliver(http, vapid, frame))
                pending.add(task)
                task.add_done_callback(pending.discard)
            case Revoke():
                await hub.revoke(frame.dev, instance)
            case Report():
                if reports.issues is None:
                    await conn.send_frame(ReportResult(id=frame.id, ok=False, code="reports_off"))
                elif (
                    not entry.paired
                    or not hub.reports.allow(instance)
                    or not hub.reports_per_source.allow(src)
                    or not hub.reports_of(entry).allow("all")
                ):
                    await conn.send_frame(ReportResult(id=frame.id, ok=False, code="rate_limited"))
                else:
                    task = asyncio.create_task(_report(conn, reports, frame))
                    pending.add(task)
                    task.add_done_callback(pending.discard)
            case Ping():
                await conn.send_frame(Pong())
            case Pong() | None:  # None: a frame type this version doesn't know
                pass
            case _:
                await conn.close(4400)
                return


async def _report(conn: WsConn, reports: Reports, frame: Report) -> None:
    code = await reports.send(frame)
    with contextlib.suppress(Exception):
        await conn.send_frame(ReportResult(id=frame.id, ok=not code, code=code))
    log.info("problem report %s", "passed on" if not code else f"not sent ({code})")
