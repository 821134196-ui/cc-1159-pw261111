"""Fake time and scripted catalogues for deterministic resolver tests."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Dict, List, Optional, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sdproxy.resolver import (  # noqa: E402
    Address,
    CatalogueAnswer,
    DiscoverySource,
    DiscoveryUnreachable,
)


class FakeClock:
    def __init__(self, start: float = 0.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        self.now += seconds
        return self.now


class ScriptedSource(DiscoverySource):
    """A catalogue that can be edited between lookups, or made unreachable."""

    def __init__(self) -> None:
        self.entries: Dict[str, CatalogueAnswer] = {}
        self.unreachable = False
        self.error = "connection refused"
        self.calls: Dict[str, int] = {}

    def set(
        self,
        name: str,
        instances: Sequence[Address] = (),
        version: Optional[str] = None,
    ) -> None:
        self.entries[name] = CatalogueAnswer(tuple(instances), version)

    def delete(self, name: str) -> None:
        self.entries.pop(name, None)

    def lookup(self, name: str) -> CatalogueAnswer:
        self.calls[name] = self.calls.get(name, 0) + 1
        if self.unreachable:
            raise DiscoveryUnreachable(self.error)
        if name not in self.entries:
            # A real catalogue answers 404/empty for an unknown name.  The
            # version of the last-known state is supplied by tests that care.
            return CatalogueAnswer((), None)
        return self.entries[name]

    def total_calls(self) -> int:
        return sum(self.calls.values())


def addr(i: int, health: str = "passing", port_base: int = 7000) -> Address:
    return Address(host=f"10.0.0.{i}", port=port_base + i, health=health)
