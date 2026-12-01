"""Resolver behaviour tests (stdlib unittest; runs with or without pytest)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sdproxy.resolver import (  # noqa: E402
    CacheConfig,
    Outcome,
    Policy,
    Resolver,
)
from sdproxy.tests.support import FakeClock, ScriptedSource, addr  # noqa: E402

A = addr(1)
B = addr(2)
C = addr(3)


def make(
    policy: Policy = Policy.CAUSE_SCOPED, clock: FakeClock | None = None, **kw
) -> tuple[Resolver, ScriptedSource, FakeClock]:
    clock = clock or FakeClock()
    src = ScriptedSource()
    cfg = CacheConfig(policy=policy, **kw)
    res = Resolver(src, cfg, clock=clock)
    return res, src, clock


class TestCauseSeparation(unittest.TestCase):
    def test_unknown_name_is_not_found_and_cached(self):
        res, src, clk = make()
        r = res.resolve("ghost")
        self.assertIs(r.outcome, Outcome.NOT_FOUND)
        self.assertEqual(r.addresses, ())
        self.assertFalse(r.routable)
        calls = src.total_calls()
        res.resolve("ghost")
        self.assertEqual(src.total_calls(), calls, "negative answer should be cached")

    def test_source_outage_is_not_found_found(self):
        res, src, clk = make()
        src.unreachable = True
        r = res.resolve("orders")
        self.assertIs(r.outcome, Outcome.UPSTREAM_UNREACH)
        self.assertNotEqual(r.outcome, Outcome.NOT_FOUND)

    def test_all_unhealthy_is_not_not_found_nor_routable(self):
        res, src, clk = make()
        src.set("orders", [addr(1, health="critical"), addr(2, health="critical")], "5")
        r = res.resolve("orders")
        self.assertIs(r.outcome, Outcome.NO_HEALTHY)
        self.assertFalse(r.routable)
        self.assertEqual(r.addresses, ())

    def test_mixed_health_returns_only_passing(self):
        res, src, clk = make()
        src.set("orders", [addr(1), addr(2, health="critical")], "5")
        r = res.resolve("orders")
        self.assertIs(r.outcome, Outcome.FOUND)
        self.assertEqual([a.key for a in r.addresses], [A.key])

    def test_found_addresses_served_from_cache_inside_lease(self):
        res, src, clk = make(found_ttl_s=10)
        src.set("orders", [A], "5")
        res.resolve("orders")
        clk.advance(9)
        r = res.resolve("orders")
        self.assertIs(r.outcome, Outcome.FOUND)
        self.assertEqual(r.source, "cache")
        self.assertEqual(src.total_calls(), 1)


class TestStaleJournal(unittest.TestCase):
    def test_outage_serves_journal_while_inside_lease(self):
        res, src, clk = make(found_ttl_s=5, stale_lease_s=60, unreachable_ttl_s=3)
        src.set("orders", [A], "5")
        res.resolve("orders")
        clk.advance(10)  # past fresh validity, inside the stale lease
        src.unreachable = True
        r = res.resolve("orders")
        self.assertIs(r.outcome, Outcome.FOUND)
        self.assertEqual(r.source, "stale-fallback")
        self.assertEqual(r.addresses, (A,))
        # Cached stale answer; repeated lookups cost no upstream calls.
        n = src.total_calls()
        res.resolve("orders")
        self.assertEqual(src.total_calls(), n)

    def test_journal_never_served_past_lease(self):
        res, src, clk = make(found_ttl_s=5, stale_lease_s=30, lease_cap_s=30,
                             unreachable_ttl_s=3)
        src.set("orders", [A], "5")
        res.resolve("orders")
        clk.advance(31)
        src.unreachable = True
        r = res.resolve("orders")
        self.assertIs(r.outcome, Outcome.UPSTREAM_UNREACH)
        self.assertEqual(r.addresses, ())
        self.assertFalse(r.routable)

    def test_lease_cap_bounds_even_if_ttl_is_larger(self):
        res, src, clk = make(found_ttl_s=5, stale_lease_s=600, lease_cap_s=20,
                             unreachable_ttl_s=3)
        src.set("orders", [A], "5")
        res.resolve("orders")
        clk.advance(25)
        src.unreachable = True
        r = res.resolve("orders")
        self.assertIs(r.outcome, Outcome.UPSTREAM_UNREACH)

    def test_stale_answer_expires_and_forces_retry(self):
        # A stale cache entry must not outlive the journal's lease, or an
        # outage would pin old addresses indefinitely via repeated stale hits.
        res, src, clk = make(found_ttl_s=5, stale_lease_s=30, lease_cap_s=30,
                             unreachable_ttl_s=25)
        src.set("orders", [A], "5")
        res.resolve("orders")
        clk.advance(20)
        src.unreachable = True
        self.assertEqual(res.resolve("orders").source, "stale-fallback")
        self.assertEqual(res.resolve("orders").source, "stale-fallback")
        clk.advance(11)  # journal now 31s old: past its lease
        r = res.resolve("orders")
        self.assertIs(r.outcome, Outcome.UPSTREAM_UNREACH)
        self.assertFalse(r.routable)

    def test_recovered_source_replaces_journal(self):
        res, src, clk = make(found_ttl_s=5, stale_lease_s=60, unreachable_ttl_s=3)
        src.set("orders", [A], "5")
        res.resolve("orders")
        src.unreachable = True
        clk.advance(6)
        self.assertEqual(res.resolve("orders").source, "stale-fallback")
        src.unreachable = False
        src.set("orders", [B], "6")
        clk.advance(4)  # past the unreachable cache window
        r = res.resolve("orders")
        self.assertIs(r.outcome, Outcome.FOUND)
        self.assertEqual(r.source, "fresh")
        self.assertEqual(r.addresses, (B,))


class TestDeleteRecreateOutage(unittest.TestCase):
    """The requested scenario: delete, recreate, source blips, old empty result."""

    def test_replay_of_old_empty_result_does_not_refuse_recreated_service(self):
        res, src, clk = make(found_ttl_s=30, not_found_ttl_s=5,
                             fence_grace_s=10, unreachable_ttl_s=3)
        src.set("orders", [A], "5")
        res.resolve("orders")
        # Deletion observed out of band at version 6.
        src.delete("orders")
        res.observe_deletion("orders", "6")
        clk.advance(1)
        # Re-created with a new address, version 7 -- but the catalogue the
        # resolver can reach is momentarily blipping.
        src.set("orders", [B], "7")
        src.unreachable = True
        # Old addresses must not be served: the fence purged the journal.
        r = res.resolve("orders")
        self.assertNotEqual(r.addresses, (A,))
        self.assertFalse(r.routable)
        # Source comes back but serves a replayed *old empty result* (v6).
        src.unreachable = False
        src.set("orders", [], "6")
        clk.advance(4)  # past the unreachable-answer cache window
        r = res.resolve("orders")
        self.assertIs(r.outcome, Outcome.UPSTREAM_UNREACH,
                      "replayed pre-deletion empty answer must be rejected, "
                      "not cached as a long-lived NOT_FOUND")
        self.assertEqual(r.source, "rejected")
        # Now the catalogue catches up: version 7 with the live address.
        src.set("orders", [B], "7")
        clk.advance(4)  # past the rejection's hold
        r = res.resolve("orders")
        self.assertIs(r.outcome, Outcome.FOUND)
        self.assertEqual(r.addresses, (B,))
        self.assertTrue(r.routable)

    def test_versioned_replay_cannot_resurrect_deleted_addresses(self):
        res, src, clk = make(fence_grace_s=10)
        src.set("orders", [A], "5")
        res.resolve("orders")
        src.delete("orders")
        res.observe_deletion("orders", "6")
        # Replay of the pre-deletion answer (v5) while source is reachable.
        src.set("orders", [A], "5")
        clk.advance(1)
        r = res.resolve("orders")
        self.assertNotIn(A, r.addresses)
        self.assertIs(r.outcome, Outcome.UPSTREAM_UNREACH)

    def test_recreate_with_same_address_becomes_routable(self):
        res, src, clk = make(fence_grace_s=10)
        src.set("orders", [A], "5")
        res.resolve("orders")
        src.delete("orders")
        res.observe_deletion("orders", "6")
        src.set("orders", [A], "7")
        clk.advance(1)
        r = res.resolve("orders")
        self.assertIs(r.outcome, Outcome.FOUND)
        self.assertEqual(r.addresses, (A,))

    def test_recreate_without_version_event_detected_by_emptiness(self):
        res, src, clk = make(fence_grace_s=10, unreachable_ttl_s=3)
        src.set("orders", [A], "5")
        res.resolve("orders")
        src.delete("orders")
        res.observe_deletion("orders")  # unversioned event
        clk.advance(1)
        src.unreachable = True
        r = res.resolve("orders")
        self.assertFalse(r.routable, "deleted addresses must not survive an outage")
        self.assertNotEqual(r.addresses, (A,))
        src.unreachable = False
        src.set("orders", [B], None)
        clk.advance(4)  # past the unreachable-answer cache window
        r = res.resolve("orders")
        self.assertIs(r.outcome, Outcome.FOUND)
        self.assertEqual(r.addresses, (B,))

    def test_versionless_replay_of_fenced_addresses_rejected(self):
        res, src, clk = make(fence_grace_s=10)
        src.set("orders", [A], None)
        res.resolve("orders")
        src.delete("orders")
        res.observe_deletion("orders")
        clk.advance(1)
        src.set("orders", [A], None)  # replay carrying the fenced address
        r = res.resolve("orders")
        self.assertNotIn(A, r.addresses)
        self.assertEqual(r.source, "rejected")

    def test_stale_answer_regressing_version_is_refused(self):
        res, src, clk = make(fence_grace_s=10)
        src.set("orders", [A], "5")
        res.resolve("orders")
        src.set("orders", [B], "7")
        clk.advance(31)
        r = res.resolve("orders")
        self.assertEqual(r.addresses, (B,))
        # A replica serves an older snapshot.
        src.set("orders", [A], "4")
        clk.advance(31)
        r = res.resolve("orders")
        self.assertIs(r.outcome, Outcome.UPSTREAM_UNREACH)
        self.assertNotIn(A, r.addresses)


class TestAllUnhealthy(unittest.TestCase):
    def test_transition_to_unhealthy_purges_journal(self):
        res, src, clk = make(found_ttl_s=30)
        src.set("orders", [A], "5")
        res.resolve("orders")
        src.set("orders", [addr(1, health="critical")], "6")
        clk.advance(31)
        r = res.resolve("orders")
        self.assertIs(r.outcome, Outcome.NO_HEALTHY)
        # While the NO_HEALTHY answer is still inside its own short lease it
        # is the correct non-routable answer, not stale routing.
        self.assertFalse(r.routable)
        clk.advance(3)  # past no_healthy_ttl_s
        src.unreachable = True
        r = res.resolve("orders")
        self.assertIs(r.outcome, Outcome.UPSTREAM_UNREACH,
                      "a failed address must never be re-served via the journal")
        self.assertEqual(r.addresses, ())

    def test_unhealthy_answer_short_lived(self):
        res, src, clk = make(no_healthy_ttl_s=2)
        src.set("orders", [addr(1, health="critical")], "6")
        res.resolve("orders")
        r = res.resolve("orders")
        self.assertEqual(r.source, "cache")
        clk.advance(3)
        self.assertNotEqual(res.resolve("orders").source, "cache")


class TestPolicyDifference(unittest.TestCase):
    def test_negative_cache_window_differs_by_policy(self):
        """No watch event: deletion seen as an empty answer, then re-created.

        The TTL policy keeps the absence for `ttl_s`; cause-scoped for
        `not_found_ttl_s`.  During that window a live re-created service is
        falsely refused -- exactly the false-block the comparison measures.
        """
        cfg = dict(ttl_s=10, found_ttl_s=10, not_found_ttl_s=1,
                   unreachable_ttl_s=1)
        res_ttl, src_ttl, clk_ttl = make(Policy.TTL, **cfg)
        res_cs, src_cs, clk_cs = make(Policy.CAUSE_SCOPED, **cfg)
        for res, src in ((res_ttl, src_ttl), (res_cs, src_cs)):
            src.set("orders", [A], "5")
            res.resolve("orders")
            src.delete("orders")   # discovered by lookup, no watch event
        clk_ttl.advance(11)
        clk_cs.advance(11)
        # Both learn the absence and cache it.
        self.assertIs(res_ttl.resolve("orders").outcome, Outcome.NOT_FOUND)
        self.assertIs(res_cs.resolve("orders").outcome, Outcome.NOT_FOUND)
        # Re-created 0.2s later at a new address.
        src_ttl.set("orders", [B], "7")
        src_cs.set("orders", [B], "7")
        clk_ttl.advance(2)
        clk_cs.advance(2)
        # Cause-scoped has expired its negative: sees the live service.
        self.assertIs(res_cs.resolve("orders").outcome, Outcome.FOUND)
        # TTL is still holding a 10s negative: falsely refuses.
        self.assertIs(res_ttl.resolve("orders").outcome, Outcome.NOT_FOUND)
        clk_ttl.advance(9)
        self.assertIs(res_ttl.resolve("orders").outcome, Outcome.FOUND)

    def test_unreachable_cache_window_differs_by_policy(self):
        """After source recovery, the cached outage is reused for its validity.

        A name that had never been seen before the outage has no journal to
        fall back on, so the cached UPSTREAM_UNREACH is what delays recovery.
        """
        cfg = dict(ttl_s=10, found_ttl_s=10, unreachable_ttl_s=1,
                   not_found_ttl_s=1, fence_grace_s=1)
        res_ttl, src_ttl, clk_ttl = make(Policy.TTL, **cfg)
        res_cs, src_cs, clk_cs = make(Policy.CAUSE_SCOPED, **cfg)
        src_ttl.unreachable = True
        src_cs.unreachable = True
        self.assertIs(res_ttl.resolve("reports").outcome, Outcome.UPSTREAM_UNREACH)
        self.assertIs(res_cs.resolve("reports").outcome, Outcome.UPSTREAM_UNREACH)
        # Service comes up and the source recovers 0.5s later.
        src_ttl.unreachable = False
        src_cs.unreachable = False
        src_ttl.set("reports", [C], "5")
        src_cs.set("reports", [C], "5")
        clk_ttl.advance(1.05)
        clk_cs.advance(1.05)  # past cause-scoped unreachable_ttl_s=1
        self.assertIs(res_cs.resolve("reports").outcome, Outcome.FOUND)
        self.assertIs(res_ttl.resolve("reports").outcome, Outcome.UPSTREAM_UNREACH,
                      "TTL policy still serving the cached outage")
        clk_ttl.advance(10)
        self.assertIs(res_ttl.resolve("reports").outcome, Outcome.FOUND)

    def test_found_lease_identical_across_policies(self):
        for policy in (Policy.TTL, Policy.CAUSE_SCOPED):
            res, src, clk = make(policy, found_ttl_s=20, ttl_s=20)
            src.set("orders", [A], "5")
            res.resolve("orders")
            clk.advance(19)
            self.assertEqual(res.resolve("orders").source, "cache")
            clk.advance(2)
            self.assertEqual(res.resolve("orders").source, "fresh")


class TestConcurrencyAndPressure(unittest.TestCase):
    def test_single_flight_per_name(self):
        import threading

        res, src, clk = make()
        src.set("orders", [A], "5")
        barrier = threading.Barrier(8)
        results = []

        def worker():
            barrier.wait()
            results.append(res.resolve("orders"))

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(results), 8)
        self.assertTrue(all(r.outcome is Outcome.FOUND for r in results))
        self.assertEqual(src.calls["orders"], 1, "burst must collapse to one lookup")

    def test_negative_cache_bounds_repeated_misses(self):
        res, src, clk = make(not_found_ttl_s=5)
        for _ in range(100):
            res.resolve("ghost")
            clk.advance(0.04)  # 4s total, inside the negative lease
        self.assertEqual(src.calls["ghost"], 1)

    def test_journal_bounded(self):
        res, src, clk = make(max_entries=4)
        for i in range(10):
            src.set(f"svc{i}", [addr(i)], "5")
            res.resolve(f"svc{i}")
        self.assertLessEqual(len(res._journal), 4)


if __name__ == "__main__":
    unittest.main(verbosity=2)
