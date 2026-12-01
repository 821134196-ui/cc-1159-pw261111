"""Adapters from real discovery back-ends to CatalogueAnswer.

Everything here is driven by stdlib HTTP so the resolver can be exercised
against a genuinely separate process rather than a mocked function.  The
adapters must classify *transport* failure as DiscoveryUnreachable; anything
else (404, empty list, stale JSON) is an answer the resolver reasons about.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Dict, List, Optional

from .resolver import Address, CatalogueAnswer, DiscoverySource, DiscoveryUnreachable


class HttpDiscoverySource(DiscoverySource):
    """GET {base}/v1/names/{name} expecting {"version": ..., "instances": [...]}.

    A connection refusal, timeout or 5xx means the *source* is unreachable.
    A 404 means the source answered and does not know the name -- that is an
    answer, not an outage, which is exactly the distinction the proxy needs
    in order not to stall a live service during a catalogue blip.
    """

    def __init__(self, base: str, timeout_s: float = 1.0) -> None:
        self._base = base.rstrip("/")
        self._timeout_s = timeout_s

    def lookup(self, name: str) -> CatalogueAnswer:
        url = f"{self._base}/v1/names/{urllib.request.quote(name, safe='')}"
        req = urllib.request.Request(url, headers={"Accept": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self._timeout_s) as resp:
                body = resp.read()
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return CatalogueAnswer(instances=(), version=None)
            raise DiscoveryUnreachable(f"http {exc.code} for {name}") from exc
        except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as exc:
            raise DiscoveryUnreachable(f"transport: {exc}") from exc
        try:
            doc = json.loads(body)
        except ValueError as exc:
            raise DiscoveryUnreachable(f"malformed body: {exc}") from exc
        try:
            instances = tuple(
                Address(host=str(i["host"]), port=int(i["port"]),
                        health=str(i.get("health", "passing")))
                for i in doc.get("instances", [])
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise DiscoveryUnreachable(f"malformed instances: {exc}") from exc
        version = doc.get("version")
        return CatalogueAnswer(instances=instances,
                               version=None if version is None else str(version))


class InProcessSource(DiscoverySource):
    """Deterministic in-process catalogue used by unit tests and the harness.

    `mode` per name switches between ok / refuse / slow / garbage so one source
    object can model a flaky control plane.
    """

    def __init__(self, catalogue: Optional[Dict[str, CatalogueAnswer]] = None) -> None:
        self.catalogue: Dict[str, CatalogueAnswer] = dict(catalogue or {})
        self.modes: Dict[str, str] = {}
        self.calls = 0
        self.calls_by_name: Dict[str, int] = {}

    def set(self, name: str, instances, version: Optional[str] = None) -> None:
        self.catalogue[name] = CatalogueAnswer(
            instances=tuple(instances), version=version
        )

    def remove(self, name: str) -> None:
        self.catalogue.pop(name, None)

    def set_mode(self, name: str, mode: str) -> None:
        """mode in {"ok", "refuse", "garbage"}"""
        self.modes[name] = mode

    def lookup(self, name: str) -> CatalogueAnswer:
        self.calls += 1
        self.calls_by_name[name] = self.calls_by_name.get(name, 0) + 1
        mode = self.modes.get(name, "ok")
        if mode == "refuse":
            raise DiscoveryUnreachable("connection refused")
        if mode == "garbage":
            raise DiscoveryUnreachable("malformed body")
        if name not in self.catalogue:
            return CatalogueAnswer(instances=(), version=None)
        return self.catalogue[name]
