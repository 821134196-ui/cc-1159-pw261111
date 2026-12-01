"""Compare fixed-TTL and cause-scoped caching on real local traffic.

A real catalogue process is started (separate process, real sockets); the
stdlib HTTP discovery adapter resolves against it; an identical request
schedule drives both policies.  Three phases, each with its own ground truth:

  P1 delete -> immediate recreate -> catalogue outage -> lagging replica
     replays the pre-deletion EMPTY answer -> catalogue catches up.
     This is the scenario in the brief.  Run twice: once with the deletion
     delivered as an out-of-band watch event, once without (deletion learned
     by lookup only).

  P2 delete -> recreate delayed by 0.6s, catalogue always reachable, no watch.
     The *avoidable* false-refusal window is the cache validity of the
     negative answer: ttl_s for the fixed policy, not_found_ttl_s for the
     cause-scoped one.  This is the measurement that separates the policies.

  P3 a name that never exists, looked up continuously: query pressure of
     repeated misses (ttl_s vs not_found_ttl_s).

Ground truth per sample is scripted, and every sample is classified:

  WRONG_ROUTE          routable, catalogue reachable and the answer is *fresh*,
                       but the address set is not the live healthy set
                                                           -> defect
  STALE_ROUTE_CACHE    routable from the positive cache while the catalogue is
                       up, inside found_ttl_s.  Every cache does this; identical
                       in both policies because found_ttl_s is shared.
                                                           -> expected cost
  WRONG_BLOCK          non-routable while a healthy instance is live, the
                       catalogue is reachable AND serving a fresh answer
                                                           -> defect
  STALE_ROUTE_OFFLINE  routable while the source is unreachable (old addresses
                       still inside their lease; the proxy cannot see health
                       changes)                           -> expected cost
  BLOCKED_OFFLINE      non-routable while something is live but the source is
                       unreachable (lease forbids serving it)
                                                           -> expected cost
  BLOCKED_STALE_SRC    non-routable while the source is reachable but replaying
                       pre-deletion state                    -> correct refusal
  OK_ROUTE / OK_BLOCK  correct

Usage:
    python3 -m sdproxy.bench.scenario [--json] [--duration-per-phase N]
"""

from __future__ import annotations

import argparse
import json
import socket
import subprocess
import sys
import time
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from sdproxy.resolver import Address, CacheConfig, Policy, Resolver
from sdproxy.sources import HttpDiscoverySource

ROOT = Path(__file__).resolve().parents[2]

ORDERS, PAYMENTS, GHOST = "orders", "payments", "ghost"
OLD = Address("10.0.0.10", 8010)
NEW = Address("10.0.0.20", 8020)
PAY = Address("10.0.0.30", 8030)


# ---- catalogue control over its real HTTP surface --------------------------

class Ctl:
    def __init__(self, base: str) -> None:
        self.base = base

    def _post(self, path: str, payload: dict) -> None:
        req = urllib.request.Request(
            self.base + path, data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"}, method="POST",
        )
        with urllib.request.urlopen(req, timeout=2) as r:
            r.read()

    def set(self, name: str, instances: Sequence[Address], version) -> None:
        self._post("/ctl/set", {
            "name": name, "version": version,
            "instances": [{"host": a.host, "port": a.port, "health": a.health}
                          for a in instances],
        })

    def delete(self, name: str) -> None:
        self._post("/ctl/delete", {"name": name})

    def mode(self, mode: str) -> None:
        self._post("/ctl/mode", {"mode": mode})

    def stats(self) -> dict:
        with urllib.request.urlopen(self.base + "/ctl/stats", timeout=2) as r:
            return json.loads(r.read())

    def reset(self) -> None:
        urllib.request.urlopen(
            urllib.request.Request(self.base + "/ctl/reset_stats", data=b"{}",
                                   method="POST"), timeout=2).read()


def start_catalogue() -> Tuple[subprocess.Popen, str]:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    proc = subprocess.Popen(
        [sys.executable, "-m", "sdproxy.catalogue_server", "--port", str(port)],
        cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    deadline = time.time() + 5
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                break
        except OSError:
            if proc.poll() is not None:
                raise RuntimeError(f"catalogue died: {proc.communicate()}")
            time.sleep(0.02)
    else:
        proc.kill()
        raise RuntimeError("catalogue did not start")
    return proc, f"http://127.0.0.1:{port}"


# ---- phases ----------------------------------------------------------------
# Each event: (time_s, name_or_None, op, args)
#   op "delete_watch"  catalog delete + out-of-band watch event at version args
#   op "delete_only"   catalog delete, no watch
#   op "replay_empty"  catalog set to a pre-deletion empty answer (version)

PHASES = {
    "p1_watch": dict(
        label="P1 delete->recreate->outage->replay (delete via watch event)",
        duration=5.0,
        names=(ORDERS, PAYMENTS, GHOST),
        events=[
            (0.00, ORDERS, "set", ("5", [OLD])),
            (0.00, PAYMENTS, "set", ("5", [PAY])),
            (1.00, ORDERS, "delete_watch", ("6",)),
            (1.05, ORDERS, "set", ("7", [NEW])),
            (1.80, None, "mode", ("down",)),
            (2.80, None, "mode", ("ok",)),
            (2.80, ORDERS, "replay_empty", ("6",)),
            (3.50, ORDERS, "set", ("7", [NEW])),
            (2.00, PAYMENTS, "set", ("6", [Address(PAY.host, PAY.port, "critical")])),
            (4.00, None, "mode", ("down",)),
            (4.60, None, "mode", ("ok",)),
            (4.60, PAYMENTS, "set", ("6", [Address(PAY.host, PAY.port, "critical")])),
        ],
        down=((1.80, 2.80), (4.00, 4.60)),
        stale_src=((2.80, 3.50),),
        live=lambda ts, name: (
            (True, frozenset({OLD.key})) if ts < 1.00 else
            (False, frozenset()) if ts < 1.05 else
            (True, frozenset({NEW.key}))
        ) if name == ORDERS else (
            (True, frozenset({PAY.key})) if ts < 2.00 else (False, frozenset())
        ) if name == PAYMENTS else (False, frozenset()),
    ),
    "p2_no_watch": dict(
        label="P2 delete->delayed recreate, no watch, source always reachable",
        duration=3.0,
        names=(ORDERS,),
        events=[
            (0.00, ORDERS, "set", ("5", [OLD])),
            (0.50, ORDERS, "delete_only", ("6",)),
            (1.10, ORDERS, "set", ("7", [NEW])),
        ],
        down=(),
        stale_src=(),
        live=lambda ts, name: (
            (True, frozenset({OLD.key})) if ts < 0.50 else
            (False, frozenset()) if ts < 1.10 else
            (True, frozenset({NEW.key}))
        ),
    ),
    "p3_misses": dict(
        label="P3 never-existing name, continuous lookups",
        duration=2.0,
        names=(GHOST,),
        events=[],
        down=(),
        stale_src=(),
        live=lambda ts, name: (False, frozenset()),
    ),
}


def in_windows(ts: float, windows) -> bool:
    return any(lo <= ts < hi for lo, hi in windows)


@dataclass
class Sample:
    t: float
    name: str
    routable: bool
    served: frozenset
    live: frozenset
    up: bool
    fresh: bool
    outcome: str
    source: str


def classify(s: Sample) -> str:
    if s.routable:
        if s.served == s.live and s.live:
            return "OK_ROUTE"
        if not s.up:
            return "STALE_ROUTE_OFFLINE"
        if not s.fresh:
            return "STALE_ROUTE_OFFLINE"
        if s.source == "cache":
            # Positive cache, source reachable: the normal found_ttl_s cost,
            # identical under both policies.
            return "STALE_ROUTE_CACHE"
        return "WRONG_ROUTE"
    if not s.live:
        return "OK_BLOCK"
    if not s.up or not s.fresh:
        return "BLOCKED_OFFLINE" if not s.up else "BLOCKED_STALE_SRC"
    if s.source == "cache":
        # Negative/unhealthy answer still cached while the service came up;
        # the difference between the policies lives here.
        return "BLOCKED_CACHE"
    return "WRONG_BLOCK"


@dataclass
class PhaseResult:
    phase: str
    policy: Policy
    classes: Dict[str, int] = field(default_factory=dict)
    queries: Dict[str, int] = field(default_factory=dict)
    resolver_stats: Dict[str, int] = field(default_factory=dict)
    samples: List[dict] = field(default_factory=list)

    def bump(self, cls: str) -> None:
        self.classes[cls] = self.classes.get(cls, 0) + 1

    def defect_counts(self) -> Tuple[int, int]:
        return (self.classes.get("WRONG_ROUTE", 0),
                self.classes.get("WRONG_BLOCK", 0))


def run_phase(
    phase_name: str, policy: Policy, base: str, cfg_kw: dict, step: float
) -> PhaseResult:
    spec = PHASES[phase_name]
    events = sorted(spec["events"], key=lambda e: e[0])
    res = Resolver(HttpDiscoverySource(base, timeout_s=0.3),
                   CacheConfig(policy=policy, **cfg_kw))
    ctl = Ctl(base)
    out = PhaseResult(phase_name, policy)
    start = time.monotonic()
    event_i = 0
    while (ts := time.monotonic() - start) < spec["duration"]:
        while event_i < len(events) and events[event_i][0] <= ts:
            _, name, op, args = events[event_i]
            if op == "set":
                ctl.set(name, args[1], args[0])
            elif op == "delete_watch":
                ctl.delete(name)
                res.observe_deletion(name, args[0])
            elif op == "delete_only":
                ctl.delete(name)
            elif op == "replay_empty":
                ctl.set(name, [], args[0])
            elif op == "mode":
                ctl.mode(args[0])
            event_i += 1
        for name in spec["names"]:
            r = res.resolve(name)
            live, live_addrs = spec["live"](ts, name)
            up = not in_windows(ts, spec["down"])
            fresh = not in_windows(ts, spec["stale_src"])
            sample = Sample(
                t=ts, name=name, routable=r.routable,
                served=frozenset(a.key for a in r.addresses),
                live=live_addrs, up=up, fresh=fresh,
                outcome=r.outcome.value, source=r.source,
            )
            cls = classify(sample)
            out.bump(cls)
            if cls in ("WRONG_ROUTE", "WRONG_BLOCK"):
                out.samples.append({
                    "t": round(ts, 3), "name": name, "cls": cls,
                    "served": sorted(a.key for a in r.addresses),
                    "live": sorted(live_addrs), "up": up, "fresh": fresh,
                    "source": r.source, "outcome": r.outcome.value,
                })
        time.sleep(step)
    out.queries = dict(ctl.stats()["lookups_by_name"])
    out.resolver_stats = res.stats_snapshot()
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--step", type=float, default=0.05)
    args = ap.parse_args()

    proc, base = start_catalogue()
    cfg_kw = dict(
        ttl_s=1.0, found_ttl_s=1.0, not_found_ttl_s=0.3, no_healthy_ttl_s=0.3,
        unreachable_ttl_s=0.5, fence_grace_s=1.5, stale_lease_s=20.0,
        lease_cap_s=20.0, reject_hold_s=0.15,
    )
    results: List[PhaseResult] = []
    try:
        for phase in PHASES:
            for policy in (Policy.TTL, Policy.CAUSE_SCOPED):
                ctl = Ctl(base)
                for name in PHASES[phase]["names"]:
                    ctl.delete(name)
                ctl.mode("ok")
                ctl.reset()
                results.append(run_phase(phase, policy, base, cfg_kw, args.step))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()

    if args.json:
        print(json.dumps([{
            "phase": r.phase, "policy": r.policy.value, "classes": r.classes,
            "queries": r.queries, "resolver_stats": r.resolver_stats,
            "defects": {"wrong_route": r.defect_counts()[0],
                        "wrong_block": r.defect_counts()[1]},
        } for r in results], indent=2))
        return

    cur = None
    cols = [("WRONG_ROUTE", "wrong_route"), ("WRONG_BLOCK", "wrong_block"),
            ("STALE_ROUTE_CACHE", "stale_route"), ("STALE_ROUTE_OFFLINE", "stale_off"),
            ("BLOCKED_CACHE", "blocked_cache"), ("BLOCKED_OFFLINE", "blocked_off"),
            ("BLOCKED_STALE_SRC", "block_stale_src"), ("OK_ROUTE", "ok_route"),
            ("OK_BLOCK", "ok_block")]
    for r in results:
        if r.phase != cur:
            cur = r.phase
            print(f"\n=== {PHASES[cur]['label']} ===")
            print(f"{'policy':<15}" + "".join(f"{c[1]:>16}" for c in cols))
        print(f"{r.policy.value:<15}" + "".join(
            f"{r.classes.get(k, 0):>16}" for k, _ in cols))
        q = "  queries: " + " ".join(
            f"{n}={c}" for n, c in r.queries.items()) + \
            f" total={sum(r.queries.values())}"
        print(q)
        if r.samples:
            for s in r.samples[:6]:
                print("   ", s)
            if len(r.samples) > 6:
                print(f"    ... {len(r.samples) - 6} more")
    print()


if __name__ == "__main__":
    main()
