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

SEND_TIMEOUT = 5  # how long a frame waits for room in a connection's queue
YOUNG_PAIRING = 86_400


class Conn(Protocol):
    async def send_frame(self, frame, patience: float | None = None) -> None: ...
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
    since: float = 0.0  # when its oldest certificate was signed: the gateway's own date, which nobody can backdate
    evicted: bool = False  # closed to make room; closed again on accept if it wasn't open yet
    released: bool = False


class Connections:
    """The one registry of open sockets: a maximum for each source and a maximum in total.

    At the total maximum, the oldest connection with no pairing is closed to admit the new one, so strangers can
    fill the room only with connections that are the first to go. Anyone can pair a computer and a device of
    their own, so among paired connections the newest pairing goes first: a new connection is let in above the
    maximum, and once it has shown its pairing the one whose certificate is newest is closed. Filling the room
    with pairings made today closes nobody who paired before.
    """

    def __init__(self, total: int, per_source: int, lone_tunnels: int = 3, clock=time.monotonic) -> None:
        self.total, self.per_source, self.lone_tunnels, self.clock = total, per_source, lone_tunnels, clock
        self._lone_tunnels: dict[str, int] = {}  # source → tunnels with no pairing
        self._evicting: set[asyncio.Task] = set()
        self._open: dict[Opened, None] = {}  # oldest first
        self._unpaired: dict[Opened, None] = {}  # oldest first
        self._per_source: dict[str, int] = {}
        self.counts = {
            "refused: source limit": 0,
            "refused: total limit": 0,
            "closed: unpaired": 0,
            "closed: newest pairing": 0,
        }

    def __len__(self) -> int:
        return len(self._open)

    def from_source(self, source: str) -> int:
        return self._per_source.get(source, 0)

    async def admit(self, source: str, kind: str, conn: Conn | None = None) -> Opened | None:
        """Before `accept()`. None: refuse it (4429)."""
        if self._per_source.get(source, 0) >= self.per_source:
            self.counts["refused: source limit"] += 1
            return None
        if kind == "tunnel" and self._lone_tunnels.get(source, 0) >= self.lone_tunnels:
            self.counts["refused: source limit"] += 1
            return None
        if len(self._open) >= self.total:
            if self._unpaired:
                victim = next(iter(self._unpaired))
                self.counts["closed: unpaired"] += 1
                await self.evict(victim)
            elif len(self._open) >= self.total + self.per_source:
                self.counts["refused: total limit"] += 1
                return None
        entry = Opened(source, kind, self.clock(), conn)
        self._open[entry] = None
        self._lone(entry, True)
        self._per_source[source] = self._per_source.get(source, 0) + 1
        return entry

    def _lone(self, entry: Opened, lone: bool) -> None:
        if lone == (entry in self._unpaired):
            return
        if lone:
            self._unpaired[entry] = None
        else:
            del self._unpaired[entry]
        if entry.kind == "tunnel":
            left = self._lone_tunnels.get(entry.source, 0) + (1 if lone else -1)
            if left > 0:
                self._lone_tunnels[entry.source] = left
            else:
                self._lone_tunnels.pop(entry.source, None)

    def pair(self, entry: Opened, since: float) -> None:
        """`since`: when the gateway signed the oldest certificate of this pairing."""
        if entry.released:
            return
        entry.paired, entry.since = True, since
        self._lone(entry, False)
        if len(self._open) > self.total:
            newest = max((e for e in self._open if e.paired), key=lambda e: e.since)
            self.counts["closed: newest pairing"] += 1
            closing = asyncio.ensure_future(self.evict(newest))
            self._evicting.add(closing)
            closing.add_done_callback(self._evicting.discard)

    def unpair(self, entry: Opened) -> None:
        if not entry.paired:
            return
        entry.paired = False
        if not entry.released:
            entry.opened = self.clock()
            self._lone(entry, True)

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
        self._lone(entry, False)
        self._open.pop(entry, None)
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
        unpaired_seconds: float = 300,
        paired_devices_per_computer: int = 64,
    ) -> None:
        self.computers: dict[str, Computer] = {}  # instance → computer
        self.devices: dict[str, Opened] = {}  # device key → its connection, with its instance
        self.devices_of: dict[str, dict[str, Opened]] = {}  # instance → the same connections, by device key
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
        self.reports_young = RateLimiter(rate=20 / 86400, burst=20)  # all pairings under a day old together
        self.computer_bytes = RateLimiter(rate=4_000_000, burst=64_000_000)  # per computer, relayed to devices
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

    async def deliver(self, conn: Conn, frame, patience: float | None = SEND_TIMEOUT) -> bool:
        """Queue a frame for a connection. One that makes no room within `patience` seconds is cut; None waits
        for room as long as the connection lives."""
        if conn in self.cut_conns:
            return False
        if not await _safe_send(conn, frame, patience):
            self.cut(conn, 4408)
            return False
        return True

    def reports_of(self, entry: Opened) -> RateLimiter:
        """The daily room for problem reports this computer draws on: pairings made in the last day share a
        small one of their own, so a pairing made for the purpose can't use up everybody's."""
        return self.reports_young if entry.since > time.time() - YOUNG_PAIRING else self.reports_global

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
                self.connections.pair(entry, entry.since or time.time())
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
        for dev, dentry in list(self.devices_of.get(instance, {}).items()):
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
        for dentry in list(self.devices_of.get(instance, {}).values()):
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
            self.connections.pair(entry, entry.since)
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
        if old is not None and old is not entry:
            self._forget_device(old, dev)
            self.cut(old.conn, 4409)
        self.devices[dev] = entry
        self.devices_of.setdefault(instance, {})[dev] = entry
        if comp is not None:
            self._pair_device(comp, entry)
            await _safe_send(comp.conn, _device_status(dev, True))
        return comp is not None

    async def detach_device(self, entry: Opened, dev: str) -> None:
        if self.devices.get(dev) is not entry:
            return
        self._forget_device(entry, dev)
        comp = self.computers.get(entry.instance)
        if comp is not None:
            await _safe_send(comp.conn, _device_status(dev, False))

    def _forget_device(self, entry: Opened, dev: str) -> None:
        del self.devices[dev]
        siblings = self.devices_of[entry.instance]
        del siblings[dev]
        if not siblings:
            del self.devices_of[entry.instance]
        self._unpair_device(entry)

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


async def _safe_send(conn: Conn, frame, patience: float | None = SEND_TIMEOUT) -> bool:
    try:
        await conn.send_frame(frame, patience)
    except Exception:
        return False
    return True


async def _safe_close(conn: Conn, code: int) -> None:
    with contextlib.suppress(Exception):
        await conn.close(code)
