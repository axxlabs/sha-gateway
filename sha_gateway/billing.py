# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Copyright (C) 2026 Axxlabs Limited
"""Whether a computer may connect (SPEC §8): the place a check would go if the hosted gateway ever has one.

Pricing isn't decided, so the only mode is "off": every computer may connect. Whatever comes keeps the gateway
free of customer records.
"""

from __future__ import annotations

from typing import Protocol


class Billing(Protocol):
    async def active(self, instance: str) -> bool: ...


class BillingOff:
    """Every computer may connect: self-hosted, staging, and the hosted gateway while pricing isn't decided."""

    async def active(self, instance: str) -> bool:
        return True


def make_billing(mode: str) -> Billing:
    if mode == "off":
        return BillingOff()
    raise SystemExit("SHA_GW_BILLING has one value for now: off (SPEC §8)")
