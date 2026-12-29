# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Copyright (C) 2026 Axxlabs Limited
"""Run the gateway: `python -m sha_gateway`.

Listens on SHA_GW_HOST:SHA_GW_PORT, and also on the Unix socket SHA_GW_UNIX_SOCKET when set. The socket lets
a computer on the same machine (development) connect without the gateway listening on the network.
"""

import asyncio
import logging
import os

import uvicorn
from uvicorn.protocols.websockets.websockets_sansio_impl import WebSocketsSansIOProtocol

from .app import create_app
from .config import Settings
from .tunnel import FIRST_MESSAGE_BYTES, MESSAGE_LIMIT

# Proxies the gateway believes about the client's address: loopback and private networks only (a container network)
PRIVATE_NETWORKS = "127.0.0.1,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7"


class LimitedMessages(WebSocketsSansIOProtocol):
    """A connection starts with a small message limit, and the app raises it once it knows who connected: what
    the server holds of a message still arriving is what a stranger can make it hold."""

    def handle_connect(self, event) -> None:
        self.limit_messages(FIRST_MESSAGE_BYTES)
        super().handle_connect(event)
        if self.response.status_code == 101:
            self.scope["extensions"][MESSAGE_LIMIT] = self.limit_messages

    def limit_messages(self, size: int) -> None:
        if not hasattr(self.conn, "max_message_size"):
            raise RuntimeError("this websockets version has no per-connection message limit")
        self.conn.max_message_size = size


def main() -> None:
    # Logs carry counts and error kinds only; access logs are off because URLs and clients
    # would identify people.
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    app = create_app(Settings.from_env())
    common = {
        "access_log": False,
        "log_level": "warning",
        "ws": LimitedMessages,
        "ws_max_size": 3_000_000,
        # Frames are ciphertext and don't compress; the compressor would only cost memory on each connection
        "ws_per_message_deflate": False,
        "lifespan": "on",
        # The client's own address, for the per-address limits: the proxy in front (Caddy, on a private network)
        # says it in X-Forwarded-For; anyone else's header is ignored
        "proxy_headers": True,
        "forwarded_allow_ips": os.environ.get("SHA_GW_FORWARDED_ALLOW_IPS", PRIVATE_NETWORKS),
    }
    configs = [
        uvicorn.Config(
            app,
            host=os.environ.get("SHA_GW_HOST", "127.0.0.1"),
            port=int(os.environ.get("SHA_GW_PORT", "8700")),
            **common,
        )
    ]
    if socket_path := os.environ.get("SHA_GW_UNIX_SOCKET"):
        configs.append(uvicorn.Config(app, uds=socket_path, **common))

    async def serve() -> None:
        await asyncio.gather(*(uvicorn.Server(c).serve() for c in configs))

    asyncio.run(serve())


if __name__ == "__main__":
    main()
