# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Axxlabs Limited
"""The gateway's control socket (SPEC §7.2): how the operator's update script asks the running gateway to tell its
computers a release may be out, before it restarts onto it (`python -m sha_gateway.announce`, run inside the
container).

It is an abstract Unix socket: no file (the container's filesystem is read-only), no port, and reachable only from
the gateway's own network namespace, which for a container means `docker exec`. A caller must also be the
gateway's own user or root (the kernel says who is on the other end). It takes one command and answers with a
count; nothing about who is connected."""

from __future__ import annotations

import asyncio
import logging
import os
import socket
import struct
import sys

from .hub import Hub

log = logging.getLogger("sha.gateway")

COMMAND = b"release\n"


def peer_uid(sock: socket.socket) -> int:
    """The user on the other end of a Unix socket, from the kernel (SO_PEERCRED: pid, uid, gid)."""
    creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    return struct.unpack("3i", creds)[1]


def allowed(uid: int) -> bool:
    return uid in (0, os.getuid())


async def serve(hub: Hub, name: str) -> asyncio.Server | None:
    """Listen on the abstract socket `name` ("" or not Linux: no socket). A name already taken (another gateway in
    the same network namespace) leaves this one without: its computers then find releases on their own."""
    if not name or sys.platform != "linux":
        return None

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            if not allowed(peer_uid(writer.get_extra_info("socket"))):
                log.info("control socket: refused another user")
                return
            if await asyncio.wait_for(reader.readline(), timeout=5) != COMMAND:
                return
            told = await hub.announce_release()
            log.info("release hint sent to %d computer(s)", told)
            writer.write(f"ok {told}\n".encode())
            await writer.drain()
        except (OSError, TimeoutError, asyncio.IncompleteReadError, ValueError):
            pass
        finally:
            writer.close()

    try:
        return await asyncio.start_unix_server(handle, path="\0" + name)
    except OSError as e:
        log.warning("no control socket (%s)", type(e).__name__)
        return None
