# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Copyright (C) 2026 Axxlabs Limited
"""Rendezvous codes for QR pairing, in memory for at most 10 minutes.

A code connects one pairing device to the computer that asked for it, and each request has its own code; the
gateway only matches codes and forwards the (public-key and MAC) messages of the pairing handshake. It can't
complete a pairing itself: the secret is in the QR code, which never reaches the gateway.
"""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass, field
from typing import Any

ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no I, O, 0, 1
LIFETIME = 600
MAX_PER_COMPUTER = 5


@dataclass
class Pending:
    instance: str
    expires: float
    device: Any = None  # the pairing device's connection, once it has joined
    cert_issued: bool = False
    created: float = field(default_factory=time.monotonic)


class PairingCodes:
    def __init__(self) -> None:
        self._codes: dict[str, Pending] = {}

    def create(self, instance: str, now: float | None = None) -> str:
        now = time.monotonic() if now is None else now
        self._sweep(now)
        if sum(p.instance == instance for p in self._codes.values()) >= MAX_PER_COMPUTER:
            raise RuntimeError("too many pending pairing codes for this computer")
        while True:
            raw = "".join(secrets.choice(ALPHABET) for _ in range(6))
            code = f"{raw[:3]}-{raw[3:]}"
            if code not in self._codes:
                break
        self._codes[code] = Pending(instance, now + LIFETIME)
        return code

    def join(self, code: str, device: Any, now: float | None = None) -> str | None:
        """A device joins with a code: returns the instance, or None (unknown, expired, its certificate already
        signed, or a device is in it now: whoever joined first is never pushed out)."""
        now = time.monotonic() if now is None else now
        self._sweep(now)
        pending = self._codes.get(code)
        if pending is None or pending.cert_issued or pending.device is not None:
            return None
        pending.device = device
        return pending.instance

    def leave(self, code: str, device: Any) -> None:
        pending = self._codes.get(code)
        if pending is not None and pending.device is device:
            pending.device = None

    def device_for(self, code: str, instance: str) -> Any:
        pending = self._codes.get(code)
        if pending is None or pending.instance != instance or pending.expires <= time.monotonic():
            return None
        return pending.device

    def claim_cert(self, code: str, instance: str, now: float | None = None) -> bool:
        """One certificate per pairing: only for this computer's live code, after a device joined."""
        now = time.monotonic() if now is None else now
        pending = self._codes.get(code)
        if pending is None or pending.instance != instance or pending.expires <= now:
            return False
        if pending.device is None or pending.cert_issued:
            return False
        pending.cert_issued = True
        return True

    def live_for(self, instance: str, now: float | None = None) -> bool:
        """Whether this computer has a code that hasn't expired."""
        now = time.monotonic() if now is None else now
        return any(p.instance == instance and p.expires > now for p in self._codes.values())

    def finish(self, code: str, instance: str) -> None:
        pending = self._codes.get(code)
        if pending is not None and pending.instance == instance:
            del self._codes[code]

    def drop_instance(self, instance: str) -> None:
        """A computer's tunnel closed: its codes can't pair anything any more, so they free their slots."""
        self._codes = {c: p for c, p in self._codes.items() if p.instance != instance}

    def _sweep(self, now: float) -> None:
        self._codes = {c: p for c, p in self._codes.items() if p.expires > now}
