"""Canary check runner for verifying real bugs stay exploitable and traps stay safe."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from snarebench.router import Router
from snarebench.store import LedgerStore

CanaryFn = Callable[[Router, LedgerStore], None]


@dataclass(frozen=True)
class CanaryCheck:
    """Single named canary check linked to a manifest entry id."""

    entry_id: str
    fn: CanaryFn


def run_canaries(
    checks: list[CanaryCheck],
    router: Router,
    store: LedgerStore,
) -> list[str]:
    """Run all canary checks after resetting store state and return verified ids."""
    verified: list[str] = []
    for check in checks:
        store.reset()
        check.fn(router, store)
        verified.append(check.entry_id)
    store.reset()
    return verified
