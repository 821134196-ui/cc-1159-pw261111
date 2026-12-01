"""Real-socket adapter tests: a separately-running catalogue, no mocks.

These are deterministic -- they assert what the adapter does with each HTTP
outcome (200 / 404 / 5xx / connection refused / garbage), which is the layer
where "service does not exist" and "discovery source is unreachable" get
separated in the first place.
"""

from __future__ import annotations

import socket
import subprocess
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sdproxy.resolver import (  # noqa: E402
    Address,
    CacheConfig,
    Outcome,
    Resolver,
)
from sdproxy.sources import HttpDiscoverySource  # noqa: E402


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _wait(port: int, deadline_s: float = 5.0) -> None:
    end = time.time() + deadline_s
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.02)
    raise RuntimeError("catalogue did not start")


class TestHttpAdapter(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.port = _free_port()
        cls.base = f"http://127.0.0.1:{cls.port}"
        cls.proc = subprocess.Popen(
            [sys.executable, "-m", "sdproxy.catalogue_server",
             "--port", str(cls.port)],
            cwd=str(Path(__file__).resolve().parents[2]),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        _wait(cls.port)

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        try:
            cls.proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            cls.proc.kill()

    def setUp(self):
        self.src = HttpDiscoverySource(self.base, timeout_s=0.3)
        from sdproxy.bench.scenario import Ctl  # reuse the control client
        self.ctl = Ctl(self.base)
        self.ctl.mode("ok")

    def test_404_is_an_answer_not_an_outage(self):
        answer = self.src.lookup("never-existed")
        self.assertEqual(answer.instances, ())
        res = Resolver(self.src, CacheConfig())
        self.assertIs(res.resolve("never-existed").outcome, Outcome.NOT_FOUND)

    def test_transport_down_raises_unreachable(self):
        self.ctl.mode("down")
        with self.assertRaises(Exception) as ctx:
            self.src.lookup("orders")
        # The adapter must raise DiscoveryUnreachable, never return empties.
        from sdproxy.resolver import DiscoveryUnreachable
        self.assertIsInstance(ctx.exception, DiscoveryUnreachable)

    def test_resolver_maps_outage_to_upstream_unreach(self):
        self.ctl.mode("down")
        res = Resolver(self.src, CacheConfig())
        r = res.resolve("orders")
        self.assertIs(r.outcome, Outcome.UPSTREAM_UNREACH)
        self.assertNotEqual(r.outcome, Outcome.NOT_FOUND)

    def test_fresh_catalogue_answer_over_http(self):
        self.ctl.set("orders", [Address("10.0.0.10", 8010)], "5")
        res = Resolver(self.src, CacheConfig())
        r = res.resolve("orders")
        self.assertIs(r.outcome, Outcome.FOUND)
        self.assertEqual([a.key for a in r.addresses], ["10.0.0.10:8010"])

    def test_garbage_body_is_unreachable_not_an_empty_answer(self):
        self.ctl.mode("garbage")
        with self.assertRaises(Exception) as ctx:
            self.src.lookup("orders")
        from sdproxy.resolver import DiscoveryUnreachable
        self.assertIsInstance(ctx.exception, DiscoveryUnreachable)

    def test_all_critical_over_http_is_no_healthy(self):
        self.ctl.set("orders", [Address("10.0.0.10", 8010, "critical")], "5")
        res = Resolver(self.src, CacheConfig())
        r = res.resolve("orders")
        self.assertIs(r.outcome, Outcome.NO_HEALTHY)
        self.assertFalse(r.routable)


if __name__ == "__main__":
    unittest.main(verbosity=2)
