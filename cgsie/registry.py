"""Capability registry.

Every module that implements a SIEM capability registers it here with
``provides("capability.id", ...)``. The market monitor compares this live
registry (not a hand-maintained claim) against the market capability catalog
to find gaps.
"""
from __future__ import annotations

import threading
from dataclasses import dataclass, field


@dataclass
class Provided:
    capability: str
    provider: str
    level: str = "full"  # full | partial
    notes: str = ""


_lock = threading.Lock()
_provided: dict[str, list[Provided]] = {}


def provides(capability: str, provider: str, level: str = "full", notes: str = "") -> None:
    with _lock:
        entries = _provided.setdefault(capability, [])
        if not any(p.provider == provider for p in entries):
            entries.append(Provided(capability, provider, level, notes))


def withdraw(provider: str) -> None:
    with _lock:
        for cap in list(_provided):
            _provided[cap] = [p for p in _provided[cap] if p.provider != provider]
            if not _provided[cap]:
                del _provided[cap]


def implemented() -> dict[str, list[Provided]]:
    with _lock:
        return {k: list(v) for k, v in _provided.items()}


def level_of(capability: str) -> str | None:
    entries = implemented().get(capability)
    if not entries:
        return None
    return "full" if any(e.level == "full" for e in entries) else "partial"
