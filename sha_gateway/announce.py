# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Axxlabs Limited
"""`python -m sha_gateway.announce`: ask the gateway running in this container to tell its computers a release may
be out (SPEC §3.9, §7.2). Run by the operator's update script through `docker exec`, just before the gateway
restarts onto the new release. It waits for the answer a few seconds at most, and fails (exit 1) rather than
hang: the update goes on either way."""

from __future__ import annotations

import os
import socket
import sys

from .control import COMMAND

TIMEOUT = 10


def announce(name: str, timeout: float = TIMEOUT) -> int:
    """How many computers were told. Raises OSError (no gateway, no answer in time) or ValueError (a bad answer)."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect("\0" + name)
        s.sendall(COMMAND)
        answer = s.makefile("rb").readline().split()
    if len(answer) != 2 or answer[0] != b"ok":
        raise ValueError("the gateway refused")
    return int(answer[1])


def main() -> int:
    try:
        told = announce(os.environ.get("SHA_GW_CONTROL_SOCKET", "sha-gateway-control"))
    except (OSError, ValueError) as e:
        print(f"no release hint sent: {e}", file=sys.stderr)
        return 1
    print(f"release hint sent to {told} computer(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
