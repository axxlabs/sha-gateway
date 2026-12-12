# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Copyright (C) 2026 Axxlabs Limited
"""`python -m sha_gateway.announce <number>`: ask the gateway running in this container to tell its computers the
release it is about to run (SPEC §3.9, §7.2). Run by the operator's update script through `docker exec`, just
before the gateway restarts onto the new release. It waits for the answer a few seconds at most, and fails
(exit 1) rather than hang: the update goes on either way."""

from __future__ import annotations

import os
import socket
import sys

from .control import command

TIMEOUT = 10


def announce(name: str, number: int, timeout: float = TIMEOUT) -> int:
    """How many computers were told. Raises OSError (no gateway, no answer in time) or ValueError (a bad answer)."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect("\0" + name)
        s.sendall(command(number))
        answer = s.makefile("rb").readline().split()
    if len(answer) != 2 or answer[0] != b"ok":
        raise ValueError("the gateway refused")
    return int(answer[1])


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1 or not args[0].isdigit() or len(args[0]) > 9:
        print("no release announced: usage: python -m sha_gateway.announce <release number>", file=sys.stderr)
        return 1
    try:
        told = announce(os.environ.get("SHA_GW_CONTROL_SOCKET", "sha-gateway-control"), int(args[0]))
    except (OSError, ValueError) as e:
        print(f"no release announced: {e}", file=sys.stderr)
        return 1
    print(f"release {args[0]} announced to {told} computer(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
