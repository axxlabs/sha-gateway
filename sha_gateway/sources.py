# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Copyright (C) 2026 Axxlabs Limited
"""What one client is, for every per-address limit: an IPv4 address, or the /64 network of an
IPv6 address. One IPv6 client holds a whole /64, so a full IPv6 address would let it walk around any limit.

This is the one place that reads a client's address."""

from __future__ import annotations

import ipaddress

UNKNOWN = "?"  # every address that can't be read is one shared source


def source(address: str | None) -> str:
    try:
        ip = ipaddress.ip_address(address or "")
    except ValueError:
        return UNKNOWN
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return str(ip.ipv4_mapped)
        return str(ipaddress.IPv6Network((int(ip), 64), strict=False))
    return str(ip)


def address_of(ws) -> str:
    """The client's own address, "" when it can't be read: said back to a computer, never kept."""
    client = getattr(ws, "client", None)
    try:
        ip = ipaddress.ip_address(client.host if client else "")
    except ValueError:
        return ""
    return str(getattr(ip, "ipv4_mapped", None) or ip)


def source_of(ws) -> str:
    """The source of a WebSocket's client, as the proxy in front names it (see `__main__`)."""
    client = getattr(ws, "client", None)
    return source(client.host if client else None)
