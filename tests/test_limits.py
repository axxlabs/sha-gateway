# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Axxlabs Limited
"""Limits for each source and for open connections, behind a proxy (SPEC §7.1)."""

import asyncio
import re
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
import websockets
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

import sha_gateway
from sha_gateway.__main__ import PRIVATE_NETWORKS
from sha_gateway.certs import new_key
from sha_gateway.config import Settings
from sha_gateway.device import serve_device
from sha_gateway.hub import Connections, Hub, RateLimiter
from sha_gateway.protocol import Notice, PairHello, PairStart, Ping, Push
from sha_gateway.sources import source

from .conftest import Computer, Device
from .test_tunnel import NONCE, paired_device


async def wait_for(condition, timeout: float = 2) -> None:
    for _ in range(int(timeout / 0.02)):
        if condition():
            return
        await asyncio.sleep(0.02)
    raise AssertionError("condition not met")


async def client_seen(peer: str, forwarded: str) -> str:
    seen = {}

    async def app(scope, _receive, _send):
        seen["client"] = scope["client"][0]

    mw = ProxyHeadersMiddleware(app, trusted_hosts=PRIVATE_NETWORKS)
    scope = {"type": "http", "client": (peer, 1234), "headers": [(b"x-forwarded-for", forwarded.encode())]}
    await mw(scope, None, None)
    return seen["client"]


async def test_the_proxy_on_a_private_network_names_the_client_and_no_one_else_can():
    assert await client_seen("172.18.0.2", "203.0.113.9") == "203.0.113.9"  # Caddy, on the container network
    assert await client_seen("198.51.100.1", "203.0.113.9") == "198.51.100.1"  # anyone else: their own address


async def test_new_computer_connections_are_limited_per_address(gateway):
    refused = 0
    for _ in range(12):
        c = Computer(gateway)
        try:
            await c.connect()
            await c.close()
        except Exception:
            refused += 1
    assert refused == 2  # ten at once, then one every six seconds


async def test_a_computers_code_goes_when_its_tunnel_closes(gateway, computer):
    await computer.connect()
    await computer.send(PairStart())
    code = (await computer.recv()).code
    assert gateway.hub.pairing._codes.get(code) is not None
    await computer.close()
    for _ in range(50):
        if gateway.hub.pairing._codes.get(code) is None:
            break
        await asyncio.sleep(0.02)
    assert gateway.hub.pairing._codes.get(code) is None


@pytest.mark.parametrize("n", [11])
async def test_pairing_codes_are_limited_per_address(gateway, computer, n):
    await computer.connect()
    busy = 0
    for _ in range(n):
        await computer.send(PairStart())
        if (await computer.recv()).t == "notice":
            busy += 1
    assert busy == 1


# -- sources


def test_a_source_is_an_ipv4_address_or_an_ipv6_64():
    assert source("203.0.113.9") == "203.0.113.9"
    assert source("2001:db8:1:2:aaaa::1") == source("2001:db8:1:2:ffff:ffff:ffff:ffff") == "2001:db8:1:2::/64"
    assert source("2001:db8:1:3::1") != source("2001:db8:1:2::1")
    assert source("::ffff:203.0.113.9") == "203.0.113.9"
    assert source("not an address") == source("") == source(None) == "?"


def test_the_client_address_is_read_in_one_place():
    package = Path(sha_gateway.__file__).parent
    readers = sorted(p.name for p in package.glob("*.py") if re.search(r"\.client\b|[\"']client[\"']", p.read_text()))
    assert readers == ["sources.py"]


# -- the limiter


def test_an_hourly_limit_is_not_reset_by_many_keys():
    hourly = RateLimiter(rate=5 / 3600, burst=5)
    for _ in range(5):
        assert hourly.allow("a", now=0)
    assert not hourly.allow("a", now=0)
    for i in range(60_000):
        hourly.allow(f"k{i}", now=400)
    assert not hourly.allow("a", now=401)


def test_the_limiter_table_has_a_fixed_maximum():
    limiter = RateLimiter(rate=1, burst=1, max_keys=10)
    for i in range(50):
        limiter.allow(f"k{i}", now=0)
        assert len(limiter) <= 10
    assert limiter.allow("k0", now=0)  # the least recently used went
    assert not limiter.allow("k49", now=0)


def test_a_bucket_lapses_only_when_full_again():
    limiter = RateLimiter(rate=1, burst=2)
    limiter.allow("a", now=0)
    assert len(limiter) == 1
    limiter.allow("b", now=0.5)
    limiter.allow("b", now=0.6)
    assert not limiter.would_allow("b", now=0.6)
    assert limiter.would_allow("b", now=1.6)


async def test_no_limiter_key_is_a_connection(gateway, computer):
    await computer.connect()
    dev, cert = await paired_device(gateway, computer)
    phone = Device(gateway)
    phone.key, phone.dev = dev.key, dev.dev
    await phone.auth(cert)
    await phone.send(Ping())
    await phone.recv()
    limiters = [v for v in vars(gateway.hub).values() if isinstance(v, RateLimiter)]
    assert limiters and all(isinstance(k, str) for lim in limiters for k in lim._buckets)


# -- pairing guesses


async def guess(gateway, address: str, code: str = "ZZZ-ZZZ") -> str:
    dev = Device(gateway, address=address)
    await dev.open()
    await dev.send(PairHello(code=code, nonce=NONCE))
    frame = await dev.recv()
    await dev.ws.close()
    return frame.t if frame.t != "notice" else frame.code


async def test_addresses_in_one_ipv6_64_are_one_source(gateway):
    seen = [await guess(gateway, f"2001:db8:0:7::{i:x}") for i in range(1, 21)]
    assert seen[:5] == ["pair_unknown"] * 5
    assert set(seen[5:]) == {"pair_rate_limited"}


async def test_failed_guesses_from_many_sources_dont_block_pairing_from_another(gateway, computer):
    for s in range(20):
        seen = [await guess(gateway, f"198.51.100.{s}") for _ in range(5)]
        assert seen == ["pair_unknown"] * 5
    await computer.connect()
    await computer.send(PairStart())
    code = (await computer.recv()).code
    assert await guess(gateway, "203.0.113.9", code) == "ready"


async def test_joining_a_live_code_costs_nothing(gateway, computer):
    await computer.connect()
    for _ in range(7):
        await computer.send(PairStart())
        code = (await computer.recv()).code
        assert await guess(gateway, "203.0.113.9", code) == "ready"
        await computer.recv()  # the pairing's hello
    assert await guess(gateway, "203.0.113.9") == "pair_unknown"


# -- open connections


class Fake:
    def __init__(self) -> None:
        self.closed: int | None = None

    async def close(self, code: int = 1000) -> None:
        self.closed = code


async def test_connections_from_one_source_have_a_maximum():
    conns = Connections(total=10_000, per_source=100)
    opened = [await conns.admit("203.0.113.9", "device") for _ in range(100)]
    assert all(opened)
    assert await conns.admit("203.0.113.9", "device") is None
    assert await conns.admit("203.0.113.10", "device") is not None
    conns.release(opened[0])
    conns.release(opened[0])  # a second release changes nothing
    assert await conns.admit("203.0.113.9", "device") is not None
    assert await conns.admit("203.0.113.9", "device") is None


async def test_at_the_total_the_oldest_unpaired_connection_goes_first():
    conns = Connections(total=3, per_source=100)
    a, b, c = [await conns.admit(f"s{i}", "tunnel") for i in range(3)]
    for entry in (a, b, c):
        entry.conn = Fake()
    conns.pair(b)  # a paired computer
    d = await conns.admit("s3", "device")
    assert a.conn.closed == 4429 and a.evicted and len(conns) == 3
    d.conn = Fake()
    conns.pair(d)  # an authenticated device
    await conns.admit("s4", "tunnel")
    assert c.conn.closed == 4429
    assert b.conn.closed is None and d.conn.closed is None
    e = next(iter(conns._unpaired))
    conns.pair(e)
    assert await conns.admit("s5", "device") is None  # only paired connections are open: refused
    assert b.conn.closed is None and d.conn.closed is None and len(conns) == 3


async def test_a_new_connection_closes_an_unpaired_one_and_never_a_paired_computer(gateway, computer):
    await computer.connect()
    _, cert = await paired_device(gateway, computer)
    computer.certs = [cert]
    await computer.close()
    await computer.connect()  # with a route: paired
    await wait_for(lambda: len(gateway.hub.connections) == 1)
    stranger = Device(gateway, address="198.51.100.1")
    await stranger.open()
    gateway.hub.connections.total = 2
    newcomer = Device(gateway, address="198.51.100.2")
    await newcomer.open()
    assert await stranger.closed_with() == 4429
    await computer.send(Ping())
    assert (await computer.recv()).t == "pong"


async def test_the_per_source_maximum_holds_end_to_end(make_gateway):
    gateway = await make_gateway(max_connections_per_source=3)
    devices = [Device(gateway, address="2001:db8:0:9::1") for _ in range(3)]
    for d in devices:
        await d.open()
    with pytest.raises(websockets.InvalidStatus):
        await Device(gateway, address="2001:db8:0:9::2").open()
    await Device(gateway, address="2001:db8:0:a::1").open()  # another source
    await devices[0].ws.close()
    await wait_for(lambda: gateway.hub.connections.from_source("2001:db8:0:9::/64") == 2)
    await Device(gateway, address="2001:db8:0:9::3").open()


async def test_an_unpaired_tunnel_is_closed_after_its_life(gateway):
    hub = gateway.hub
    hub.connections.clock = lambda: time.monotonic() - hub.unpaired_seconds  # these tunnels opened 15 minutes ago
    fresh = Computer(gateway, address="198.51.100.1")
    await fresh.connect()
    pairing = Computer(gateway, address="198.51.100.2")
    await pairing.connect()
    await pairing.send(PairStart())
    await pairing.recv()
    used = Computer(gateway, address="198.51.100.3")
    await used.connect()
    await paired_device(gateway, used)  # a route, from this session's pairing
    assert await hub.close_unpaired_tunnels(now=time.monotonic() - 1) == 0  # not yet
    assert await hub.close_unpaired_tunnels(now=time.monotonic() + 1) == 1
    assert await fresh.closed_with() == 4429
    for alive in (pairing, used):
        await alive.send(Ping())
        assert (await alive.recv()).t == "pong"


async def test_a_push_needs_a_pairing(gateway, computer):
    await computer.connect()
    await computer.send(Push(endpoint="https://fcm.googleapis.com/fcm/send/x", body="AAAA"))
    assert (await computer.recv()) == Notice(code="push_refused")


# -- close codes


class RefusedWs:
    """Just enough of a WebSocket for a refusal before `accept()`."""

    def __init__(self, origin: str | None = None, host: str = "203.0.113.9") -> None:
        self.headers = {"origin": origin} if origin else {}
        self.client = SimpleNamespace(host=host, port=1234)
        self.closed: int | None = None

    async def close(self, code: int = 1000) -> None:
        self.closed = code

    async def accept(self) -> None:
        raise AssertionError("accepted")


async def refused(hub: Hub, ws: RefusedWs) -> int | None:
    settings = Settings(signing_key_file=Path("/nonexistent"), public_url="http://x")
    await serve_device(ws, hub, new_key(), settings, "")
    return ws.closed


async def test_device_refusals_say_why_and_never_say_revoked():
    assert await refused(Hub(), RefusedWs(origin="https://evil.example")) == 4401
    hub = Hub()
    while hub.conns_per_source.allow(source("203.0.113.9")):
        pass
    assert await refused(hub, RefusedWs()) == 4429
    full = Hub(max_per_source=0)
    assert await refused(full, RefusedWs()) == 4429
