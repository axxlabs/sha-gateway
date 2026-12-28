# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Copyright (C) 2026 Axxlabs Limited
"""The gateway's whole state: who is connected, and which device routes to which computer. Memory only.

Nothing here is ever written to disk or logged with identifiers. Routes come from the binding
certificates computers present when they connect; certificates only route, they never grant trust.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Protocol

from .pairing import PairingCodes

log = logging.getLogger("sha.gateway")


class Conn(Protocol):
    async def send_frame(self, frame) -> None: ...
    async def close(self, code: int = 1000) -> None: ...


class Bucket:
    """One token bucket, held by whoever it limits (a connection holds its own: no table keyed by objects)."""

    __slots__ = ("burst", "last", "rate", "tokens")

    def __init__(self, rate: float, burst: float, now: float | None = None) -> None:
        self.rate, self.burst = rate, burst
        self.tokens = burst
        self.last = time.monotonic() if now is None else now

    def allow(self, cost: float = 1, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        self.tokens = min(self.burst, self.tokens + (now - self.last) * self.rate)
        self.last = now
        if self.tokens < cost:
            return False
        self.tokens -= cost
        return True


class RateLimiter:
    """Token buckets keyed by a value (a source, an instance key), in memory, with a fixed maximum of keys.

    A bucket that has filled up again is the same as no bucket, so it lapses then and no earlier. At the maximum,
    the least recently used bucket goes; the table is never rebuilt. While even that bucket hasn't filled up
    again, a key it doesn't hold starts empty, so a key pushed out never comes back to a full bucket.
    """

    def __init__(self, rate: float, burst: float, max_keys: int = 100_000) -> None:
        self.rate, self.burst, self.max_keys = rate, burst, max_keys
        self._buckets: OrderedDict[str, tuple[float, float]] = OrderedDict()  # key → (tokens, last use)

    def _tokens(self, key: str, now: float) -> float:
        entry = self._buckets.get(key)
        if entry is None:
            return 0.0 if self._saturated(now) else self.burst
        tokens, last = entry
        return min(self.burst, tokens + (now - last) * self.rate)

    def _saturated(self, now: float) -> bool:
        if len(self._buckets) < self.max_keys:
            return False
        tokens, last = next(iter(self._buckets.values()))
        return tokens + (now - last) * self.rate < self.burst

    def would_allow(self, key: str, cost: float = 1, now: float | None = None) -> bool:
        """Whether `allow` would pass, without spending anything."""
        return self._tokens(key, time.monotonic() if now is None else now) >= cost

    def allow(self, key: str, cost: float = 1, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        tokens = self._tokens(key, now)
        allowed = tokens >= cost
        if allowed:
            tokens -= cost
        if tokens >= self.burst:  # full again: lapsed
            self._buckets.pop(key, None)
            return allowed
        self._buckets[key] = (tokens, now)
        self._buckets.move_to_end(key)
        while len(self._buckets) > self.max_keys:
            self._buckets.popitem(last=False)
        return allowed

    def __len__(self) -> int:
        return len(self._buckets)


@dataclass(eq=False)
class Opened:
    """One open WebSocket in the registry."""

    source: str
    kind: str  # "tunnel" or "device"
    opened: float
    conn: Conn | None = None
    instance: str = ""  # its computer, once it authenticated
    paired: bool = False  # a computer with one or more routes, or a device its connected computer lists
    evicted: bool = False  # closed to make room; closed again on accept if it wasn't open yet
    released: bool = False


class Connections:
    """The one registry of open sockets: a maximum for each source and a maximum in total.

    At the total maximum, the oldest connection with no pairing is closed to admit the new one, so strangers can
    fill the room only with connections that are the first to go.
    """

    def __init__(self, total: int, per_source: int, clock=time.monotonic) -> None:
        self.total, self.per_source, self.clock = total, per_source, clock
        self._open: dict[Opened, None] = {}  # oldest first
        self._unpaired: dict[Opened, None] = {}  # oldest first
        self._per_source: dict[str, int] = {}
        self.counts = {"refused: source limit": 0, "refused: total limit": 0, "closed: unpaired": 0}

    def __len__(self) -> int:
        return len(self._open)

    def from_source(self, source: str) -> int:
        return self._per_source.get(source, 0)

    async def admit(self, source: str, kind: str, conn: Conn | None = None) -> Opened | None:
        """Before `accept()`. None: refuse it (4429)."""
        if self._per_source.get(source, 0) >= self.per_source:
            self.counts["refused: source limit"] += 1
            return None
        if len(self._open) >= self.total:
            if not self._unpaired:
                self.counts["refused: total limit"] += 1
                return None
            victim = next(iter(self._unpaired))
            self.counts["closed: unpaired"] += 1
            await self.evict(victim)
        entry = Opened(source, kind, self.clock(), conn)
        self._open[entry] = None
        self._unpaired[entry] = None
        self._per_source[source] = self._per_source.get(source, 0) + 1
        return entry

    def pair(self, entry: Opened) -> None:
        entry.paired = True
        self._unpaired.pop(entry, None)

    def unpair(self, entry: Opened) -> None:
        if not entry.paired:
            return
        entry.paired = False
        if not entry.released:
            entry.opened = self.clock()
            self._unpaired[entry] = None

    async def evict(self, entry: Opened) -> None:
        """Close it (4429) and free its place now; its own `release` later changes nothing."""
        entry.evicted = True
        self.release(entry)
        if entry.conn is not None:
            await _safe_close(entry.conn, 4429)

    def release(self, entry: Opened) -> None:
        """In the `finally` of each connection."""
        if entry.released:
            return
        entry.released = True
        self._open.pop(entry, None)
        self._unpaired.pop(entry, None)
        left = self._per_source.get(entry.source, 0) - 1
        if left > 0:
            self._per_source[entry.source] = left
        else:
            self._per_source.pop(entry.source, None)

    def unpaired_since(self, cutoff: float) -> list[Opened]:
        """Connections with no pairing, opened at or before `cutoff`, oldest first."""
        out = []
        for entry in self._unpaired:
            if entry.opened > cutoff:
                break
            out.append(entry)
        return out

    def take_counts(self) -> dict[str, int]:
        counts, self.counts = self.counts, dict.fromkeys(self.counts, 0)
        return counts


@dataclass
class Computer:
    conn: Conn
    instance: str
    devices: set[str] = field(default_factory=set)  # device keys whose certificates it presented or was issued
    features: frozenset[str] = frozenset()  # what it said it supports
    paired_devices: int = 0


class Hub:
    def __init__(
        self,
        max_connections: int = 10_000,
        max_per_source: int = 100,
        unpaired_seconds: float = 900,
        paired_devices_per_computer: int = 64,
    ) -> None:
        self.computers: dict[str, Computer] = {}  # instance → computer
        self.devices: dict[str, Opened] = {}  # device key → its connection, with its instance
        self.paired_devices_per_computer = paired_devices_per_computer
        self.pairing = PairingCodes()
        self.cut_conns: dict[Conn, asyncio.Task] = {}
        self.connections = Connections(max_connections, max_per_source)
        self.unpaired_seconds = unpaired_seconds
        self.computer_frames = RateLimiter(rate=200, burst=400)  # per computer
        self.cert_requests = RateLimiter(rate=30 / 60, burst=30)  # per computer
        self.pushes = RateLimiter(rate=2, burst=60)  # per computer
        self.reports = RateLimiter(rate=5 / 3600, burst=5)  # per computer
        self.reports_global = RateLimiter(rate=100 / 86400, burst=100)
        # Per source: new connections, failed pairing guesses, pairing codes asked for, reports
        self.conns_per_source = RateLimiter(rate=1, burst=30)
        self.tunnels_per_source = RateLimiter(rate=10 / 60, burst=10)
        self.pair_attempts = RateLimiter(rate=5 / 60, burst=5)  # charged only for a code that isn't live
        self.codes_per_source = RateLimiter(rate=10 / 3600, burst=10)
        self.reports_per_source = RateLimiter(rate=5 / 3600, burst=5)

    def cut(self, conn: Conn, code: int) -> None:
        if conn not in self.cut_conns:
            closing = self.cut_conns[conn] = asyncio.create_task(_safe_close(conn, code))
            closing.add_done_callback(lambda _: self.cut_conns.pop(conn, None))

    async def deliver(self, conn: Conn, frame) -> bool:
        if conn in self.cut_conns:
            return False
        if not await _safe_send(conn, frame):
            self.cut(conn, 4408)
            return False
        return True

    async def close_unpaired_tunnels(self, now: float | None = None) -> int:
        """Close each tunnel that has had no pairing for its whole unpaired life, unless it has a live pairing
        code. A new computer that hasn't paired yet simply connects again."""
        now = self.connections.clock() if now is None else now
        closed = 0
        for entry in self.connections.unpaired_since(now - self.unpaired_seconds):
            if entry.kind != "tunnel":
                continue
            comp = self.computers.get(entry.instance) if entry.instance else None
            if comp is not None and comp.conn is entry.conn and comp.devices:
                self.connections.pair(entry)
                continue
            if entry.instance and self.pairing.live_for(entry.instance, now):
                continue
            await self.connections.evict(entry)
            closed += 1
        self.connections.counts["closed: unpaired"] += closed
        return closed

    # -- computers

    async def attach_computer(
        self, conn: Conn, instance: str, devices: set[str], features: frozenset[str] = frozenset()
    ) -> None:
        old = self.computers.get(instance)
        comp = self.computers[instance] = Computer(conn, instance, set(devices), features)
        if old is not None:
            self.cut(old.conn, 4409)
        # Devices already connected for this instance: tell them, and drop any the computer no longer lists.
        for dev, dentry in list(self.devices.items()):
            if dentry.instance != instance:
                continue
            self.connections.unpair(dentry)
            if dev in devices:
                self._pair_device(comp, dentry)
                await self.deliver(dentry.conn, _computer_status(True))
                await _safe_send(conn, _device_status(dev, True))
            else:
                self.cut(dentry.conn, 4403)

    async def detach_computer(self, conn: Conn, instance: str) -> None:
        current = self.computers.get(instance)
        if current is None or current.conn is not conn:
            return
        del self.computers[instance]
        for dentry in list(self.devices.values()):
            if dentry.instance == instance:
                self.connections.unpair(dentry)
                await self.deliver(dentry.conn, _computer_status(False))

    def computer(self, instance: str) -> Computer | None:
        return self.computers.get(instance)

    async def announce_release(self, number: int) -> int:
        """Tell every connected computer that understands it which release this gateway is about to run:
        all at once, each send given a few seconds, so one stuck connection holds nobody up. Returns
        how many were told."""
        from .protocol import GatewayRelease

        frame = GatewayRelease(version=f"release {number}")
        conns = [c.conn for c in self.computers.values() if "gateway_release" in c.features]
        sent = await asyncio.gather(*(_safe_send(conn, frame) for conn in conns))
        return sum(sent)

    # -- devices

    def _pair_device(self, comp: Computer, entry: Opened) -> None:
        if not entry.paired and comp.paired_devices < self.paired_devices_per_computer:
            self.connections.pair(entry)
            comp.paired_devices += 1

    def _unpair_device(self, entry: Opened) -> None:
        comp = self.computers.get(entry.instance)
        if entry.paired and comp is not None:
            comp.paired_devices -= 1
        self.connections.unpair(entry)

    async def attach_device(self, entry: Opened, dev: str, instance: str) -> bool | None:
        """Returns whether the computer is online; None if the computer is online and doesn't list the device.
        The connection counts as paired only while its computer is online and lists it."""
        comp = self.computers.get(instance)
        if comp is not None and dev not in comp.devices:
            return None
        entry.instance = instance
        old = self.devices.get(dev)
        self.devices[dev] = entry
        if old is not None and old is not entry:
            self._unpair_device(old)
            self.cut(old.conn, 4409)
        if comp is not None:
            self._pair_device(comp, entry)
            await _safe_send(comp.conn, _device_status(dev, True))
        return comp is not None

    async def detach_device(self, entry: Opened, dev: str) -> None:
        if self.devices.get(dev) is not entry:
            return
        del self.devices[dev]
        self._unpair_device(entry)
        comp = self.computers.get(entry.instance)
        if comp is not None:
            await _safe_send(comp.conn, _device_status(dev, False))

    def device_conn(self, dev: str, instance: str) -> Conn | None:
        entry = self.devices.get(dev)
        if entry is None or entry.instance != instance:
            return None
        return entry.conn

    async def revoke(self, dev: str, instance: str) -> None:
        comp = self.computers.get(instance)
        if comp is not None:
            comp.devices.discard(dev)
        conn = self.device_conn(dev, instance)
        if conn is not None:
            self.cut(conn, 4403)

    def counts(self) -> dict[str, int]:
        return {"computers": len(self.computers), "devices": len(self.devices)}


def _computer_status(online: bool):
    from .protocol import ComputerStatus

    return ComputerStatus(online=online)


def _device_status(dev: str, online: bool):
    from .protocol import DeviceStatus

    return DeviceStatus(dev=dev, online=online)


SEND_TIMEOUT = 5


async def _safe_send(conn: Conn, frame) -> bool:
    try:
        await asyncio.wait_for(conn.send_frame(frame), timeout=SEND_TIMEOUT)
    except Exception:
        return False
    return True


async def _safe_close(conn: Conn, code: int) -> None:
    with contextlib.suppress(Exception):
        await conn.close(code)
