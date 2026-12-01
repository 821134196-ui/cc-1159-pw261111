"""Resolution core for a service-discovery proxy.

A proxy that collapses distinguishable causes ends up either routing to dead
addresses or refusing live ones.  This resolver keeps the causes separate:

  FOUND            the catalogue answered and at least one instance is healthy
  NOT_FOUND        the catalogue answered and the name has no instances
  NO_HEALTHY       the name exists but no instance passes its health check
  UPSTREAM_UNREACH the catalogue itself failed, or answered untrustworthily

State that makes the hard cases safe:

  journal      last healthy addresses confirmed for a name, with the catalogue
               version they came with, their generation, and the wall-clock
               time of confirmation.  It is the only thing that may be served
               while the source is down, and only while it is inside its lease
               (`min(found_ttl_s, lease_cap_s)`), never beyond it.

  fence        a deletion boundary we know about: an out-of-band deletion
               event, or a rejected answer at/below an epoch already trusted.
               Creating a fence purges the journal, so deleted addresses can
               never be revived, and for a grace window it marks answers that
               predate the boundary as untrustworthy.  Rejecting those as a
               short-lived retryable outcome -- rather than caching them as
               NOT_FOUND -- is what stops "delete, recreate, source blips, old
               empty result arrives" from becoming a sustained false refusal
               of the re-created, live service.

Two cache policies are provided so they can be compared on identical traffic:

  TTL          one validity (`ttl_s`) for every outcome.
  CAUSE_SCOPED a validity per cause, so a transient outage, a rejected replay
               or a negative answer is not remembered as long as a genuine
               absence.  Found addresses keep the same lease in both policies,
               which isolates the effect of cause scoping from address
               freshness.

Deliberate limitations (documented, and measured by bench/compare_policies.py):

  * Without an out-of-band deletion event, an authoritative-looking empty
    answer that is *newer* than anything observed cannot be distinguished from
    a genuine deletion.  Negative answers are therefore cached briefly, and the
    difference between the two policies is exactly how long a re-created
    service can be falsely refused.
  * A source whose version numbers go backwards is treated as untrustworthy
    (fail closed): an old answer must never resurrect addresses from a deleted
    epoch.  Recovery happens when the source returns a version at or above the
    highest accepted one.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from enum import Enum
from typing import Callable, Dict, Optional, Sequence, Tuple


class Outcome(Enum):
    FOUND = "found"
    NOT_FOUND = "not_found"
    NO_HEALTHY = "no_healthy"
    UPSTREAM_UNREACH = "upstream_unreach"

    @property
    def routable(self) -> bool:
        return self is Outcome.FOUND


class Policy(Enum):
    TTL = "ttl"
    CAUSE_SCOPED = "cause_scoped"


@dataclass(frozen=True)
class Address:
    host: str
    port: int
    health: str = "passing"  # "passing" | "critical"

    @property
    def healthy(self) -> bool:
        return self.health == "passing"

    @property
    def key(self) -> str:
        return f"{self.host}:{self.port}"


@dataclass(frozen=True)
class CatalogueAnswer:
    """What one lookup of a discovery source returned.

    `version` is the catalogue's epoch/index for the name when it has one.
    Versionless sources still work, but deletion identity can then only be
    reasoned about by content (see `_is_suspect`).
    """

    instances: Tuple[Address, ...] = ()
    version: Optional[str] = None


def version_cmp(a: str, b: str) -> int:
    """Compare version strings numerically when possible, lexically otherwise."""
    try:
        ka = tuple(int(p) for p in a.split("."))
        kb = tuple(int(p) for p in b.split("."))
    except ValueError:
        return (a > b) - (a < b)
    return (ka > kb) - (ka < kb)


class DiscoveryUnreachable(Exception):
    """The discovery source could not produce an answer at all."""


class DiscoverySource:
    def lookup(self, name: str) -> CatalogueAnswer:
        raise NotImplementedError


@dataclass
class CacheConfig:
    policy: Policy = Policy.CAUSE_SCOPED
    # Fixed policy: one validity for every outcome.
    ttl_s: float = 30.0
    # Cause-scoped policy: one validity per cause.  Measured from the moment
    # the answer was accepted, so these are also the windows in which a
    # re-created service can still be seen as missing.
    found_ttl_s: float = 30.0
    not_found_ttl_s: float = 5.0
    no_healthy_ttl_s: float = 2.0
    unreachable_ttl_s: float = 3.0
    # How long confirmed addresses may keep being served when the source is
    # unreachable.  This is the lease the user's "old addresses may be kept,
    # but not past their lease" refers to.  Identical under both policies so
    # that the comparison isolates failure-cause scoping, not address
    # freshness.
    stale_lease_s: float = 60.0
    # How long an answer that predates a known deletion stays suspect.
    fence_grace_s: float = 10.0
    # How long a *rejected* (suspect-replay) answer is held in cache.
    reject_hold_s: float = 0.25
    # Hard local bound: addresses confirmed longer ago than this are never
    # served again, even if a source would keep vouching for them.
    lease_cap_s: float = 120.0
    max_entries: int = 4096

    def lease_for(self, outcome: Outcome) -> float:
        if self.policy is Policy.TTL:
            return self.ttl_s
        return {
            Outcome.FOUND: self.found_ttl_s,
            Outcome.NOT_FOUND: self.not_found_ttl_s,
            Outcome.NO_HEALTHY: self.no_healthy_ttl_s,
            Outcome.UPSTREAM_UNREACH: self.unreachable_ttl_s,
        }[outcome]

    @property
    def stale_lease(self) -> float:
        """Longest confirmed addresses may ever be served, from confirmation."""
        return min(self.stale_lease_s, self.lease_cap_s)


@dataclass(frozen=True)
class Result:
    outcome: Outcome
    addresses: Tuple[Address, ...]
    source: str  # "cache" | "fresh" | "stale-fallback" | "rejected" | "none"
    age_s: float = 0.0
    detail: str = ""
    generation: int = 0

    @property
    def routable(self) -> bool:
        return self.outcome is Outcome.FOUND and bool(self.addresses)


@dataclass
class _Entry:
    outcome: Outcome
    addresses: Tuple[Address, ...]
    version: Optional[str]
    stored_at: float
    expires_at: float
    detail: str
    generation: int
    stale: bool = False


@dataclass
class _Journal:
    addresses: Tuple[Address, ...]
    version: Optional[str]
    confirmed_at: float
    generation: int


@dataclass
class _Fence:
    cutoff_version: Optional[str]
    fenced_keys: frozenset
    created_at: float
    grace_until: float
    generation: int


@dataclass
class Stats:
    cache_hits: int = 0
    upstream_lookups: int = 0
    upstream_failures: int = 0
    stale_served: int = 0
    suspect_refused: int = 0
    fences: int = 0
    evictions: int = 0

    def as_dict(self) -> Dict[str, int]:
        return {
            "cache_hits": self.cache_hits,
            "upstream_lookups": self.upstream_lookups,
            "upstream_failures": self.upstream_failures,
            "stale_served": self.stale_served,
            "suspect_refused": self.suspect_refused,
            "fences": self.fences,
            "evictions": self.evictions,
        }


class Resolver:
    """Single-flight, cause-aware resolver with a lease-bounded stale journal."""

    def __init__(
        self,
        source: DiscoverySource,
        config: Optional[CacheConfig] = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._source = source
        self._cfg = config or CacheConfig()
        self._clock = clock
        self._lock = threading.RLock()
        self._name_locks_lock = threading.Lock()
        self._name_locks: Dict[str, threading.Lock] = {}
        self._entries: Dict[str, _Entry] = {}
        self._journal: Dict[str, _Journal] = {}
        self._fences: Dict[str, _Fence] = {}
        self._generations: Dict[str, int] = {}
        self._max_version: Dict[str, str] = {}
        self.stats = Stats()

    def resolve(self, name: str) -> Result:
        now = self._clock()
        hit = self._fresh_entry(name, now)
        if hit is not None:
            return hit
        # One upstream call per name at a time: a burst of lookups during an
        # outage must not multiply into a burst of catalogue queries.
        with self._name_lock(name):
            hit = self._fresh_entry(name, self._clock())
            if hit is not None:
                return hit
            try:
                self.stats.upstream_lookups += 1
                answer = self._source.lookup(name)
            except DiscoveryUnreachable as exc:
                self.stats.upstream_failures += 1
                return self._on_unreachable(name, str(exc))
            except Exception as exc:  # adapter misbehaviour is also unreach
                self.stats.upstream_failures += 1
                return self._on_unreachable(name, f"adapter error: {exc!r}")
            return self._on_answer(name, answer)

    def invalidate(self, name: str) -> None:
        """Forget the cached outcome but keep the journal and its lease."""
        with self._lock:
            self._entries.pop(name, None)

    def observe_deletion(self, name: str, version: Optional[str] = None) -> None:
        """A deletion was learned out of band (watch event).  Fences the name.

        `version`, when the watch supplies it, is the catalogue version at
        which the deletion happened.  Answers at or below it can no longer be
        trusted; answers above it are from the re-created epoch.
        """
        now = self._clock()
        with self._lock:
            self._fence(name, now, cutoff=version, count=True)

    def stats_snapshot(self) -> Dict[str, int]:
        with self._lock:
            return self.stats.as_dict()

    def journal_snapshot(self, name: str) -> Optional[Dict[str, object]]:
        with self._lock:
            j = self._journal.get(name)
            if j is None:
                return None
            return {
                "addresses": tuple(a.key for a in j.addresses),
                "version": j.version,
                "confirmed_at": j.confirmed_at,
                "generation": j.generation,
            }

    # -- cache --------------------------------------------------------------

    def _name_lock(self, name: str) -> threading.Lock:
        with self._name_locks_lock:
            lock = self._name_locks.get(name)
            if lock is None:
                if len(self._name_locks) >= self._cfg.max_entries:
                    self._name_locks.pop(next(iter(self._name_locks)))
                lock = threading.Lock()
                self._name_locks[name] = lock
            return lock

    def _fresh_entry(self, name: str, now: float) -> Optional[Result]:
        with self._lock:
            entry = self._entries.get(name)
            if entry is None:
                return None
            if now >= entry.expires_at:
                del self._entries[name]
                return None
            if entry.stale:
                # A stale fallback may only be re-served while the journal
                # still vouches for the addresses.  Once the lease is up it
                # must cost a fresh catalogue attempt.
                valid = self._stale_journal(name, now)
                if valid is None:
                    del self._entries[name]
                    return None
            self.stats.cache_hits += 1
            if entry.stale:
                self.stats.stale_served += 1
            return Result(
                entry.outcome,
                entry.addresses,
                "stale-fallback" if entry.stale else "cache",
                age_s=now - entry.stored_at,
                detail=entry.detail,
                generation=entry.generation,
            )

    def _cache(
        self,
        name: str,
        outcome: Outcome,
        addresses: Sequence[Address],
        version: Optional[str],
        detail: str,
        now: float,
        lease: float,
        stale: bool = False,
        source: str = "fresh",
    ) -> Result:
        with self._lock:
            lease = min(lease, self._cfg.lease_cap_s)
            if len(self._entries) >= self._cfg.max_entries and name not in self._entries:
                self._entries.pop(next(iter(self._entries)))
                self.stats.evictions += 1
            gen = self._generations.get(name, 0)
            self._entries[name] = _Entry(
                outcome=outcome,
                addresses=tuple(addresses),
                version=version,
                stored_at=now,
                expires_at=now + lease,
                detail=detail,
                generation=gen,
                stale=stale,
            )
            return Result(outcome, tuple(addresses), source,
                          age_s=0.0, detail=detail, generation=gen)

    def _store(
        self,
        name: str,
        outcome: Outcome,
        addresses: Sequence[Address],
        version: Optional[str],
        detail: str,
        now: float,
        lease: Optional[float] = None,
        stale: bool = False,
        source: str = "fresh",
    ) -> Result:
        if lease is None:
            lease = self._cfg.lease_for(outcome)
        return self._cache(name, outcome, addresses, version, detail, now,
                           lease, stale=stale, source=source)

    # -- source failure -----------------------------------------------------

    def _on_unreachable(self, name: str, detail: str) -> Result:
        now = self._clock()
        hold = self._cfg.lease_for(Outcome.UPSTREAM_UNREACH)
        with self._lock:
            journal = self._stale_journal(name, now)
        if journal is not None:
            # Keep serving for at most one unreachable-validity window and
            # never beyond the journal's own lease.  Repeated lookups during
            # an outage then cost no extra catalogue queries.
            lease_left = journal.confirmed_at + self._cfg.stale_lease - now
            return self._store(
                name, Outcome.FOUND, journal.addresses, journal.version,
                f"source unreachable: {detail} (serving stale)",
                now, lease=min(hold, lease_left), stale=True,
                source="stale-fallback",
            )
        return self._store(name, Outcome.UPSTREAM_UNREACH, (), None,
                           f"source unreachable: {detail}", now, lease=hold,
                           source="none")

    def _stale_journal(self, name: str, now: float) -> Optional[_Journal]:
        """Journal addresses that may still be served for this name, or None.

        Requires a journal in the current generation (fences, absences and
        all-unhealthy answers purge it) and a confirmation no older than the
        found lease, itself capped by `lease_cap_s`.
        """
        journal = self._journal.get(name)
        if journal is None or not journal.addresses:
            return None
        if journal.generation != self._generations.get(name, 0):
            return None
        if now >= journal.confirmed_at + self._cfg.stale_lease:
            return None
        return journal

    # -- source answers -----------------------------------------------------

    def _on_answer(self, name: str, answer: CatalogueAnswer) -> Result:
        now = self._clock()
        with self._lock:
            version = answer.version
            fence = self._fences.get(name)

            if version is not None and self._max_version.get(name) is not None \
                    and version_cmp(version, self._max_version[name]) < 0:
                # The source answered from an epoch older than one already
                # trusted.  Accepting it could resurrect deleted addresses, so
                # fail closed until the source catches up.
                return self._reject(name, version,
                                    "answer regressed to an older catalogue version",
                                    now, fence)

            if fence is not None and self._is_suspect(fence, answer, now):
                return self._reject(name, version,
                                    "answer predates the known deletion epoch",
                                    now, fence)

            if fence is not None:
                # Trusted answer at/after the boundary: the fence is obsolete.
                # The answer is adopted as a fresh epoch (see `_adopt`), so
                # nothing journaled before the deletion can be re-served.
                self._fences.pop(name, None)
                if version is not None:
                    known = self._max_version.get(name)
                    if known is None or version_cmp(version, known) > 0:
                        self._max_version[name] = version

            if version is not None:
                known = self._max_version.get(name)
                if known is None or version_cmp(version, known) >= 0:
                    self._max_version[name] = version

            return self._admit(name, answer, now, after_fence=fence)

    def _admit(
        self,
        name: str,
        answer: CatalogueAnswer,
        now: float,
        after_fence: Optional[_Fence],
    ) -> Result:
        version = answer.version
        instances = answer.instances
        if instances:
            healthy = tuple(a for a in instances if a.healthy)
            if healthy:
                gen = self._adopt(name, healthy, version, after_fence)
                self._journal[name] = _Journal(
                    addresses=healthy, version=version,
                    confirmed_at=now, generation=gen,
                )
                if len(self._journal) > self._cfg.max_entries:
                    self._journal.pop(next(iter(self._journal)))
                return self._store(
                    name, Outcome.FOUND, healthy, version,
                    f"{len(healthy)} healthy of {len(instances)}", now,
                )
            # The name exists but nothing passes its health check.  Purge the
            # journal: the old healthy addresses are exactly the ones that
            # just failed, and they must not be served on a later outage.
            self._bump_generation(name)
            self._journal.pop(name, None)
            return self._store(
                name, Outcome.NO_HEALTHY, (), version,
                "instances exist but all are failing health checks", now,
            )

        # An authoritative empty answer: the name has no instances.
        self._bump_generation(name)
        self._journal.pop(name, None)
        return self._store(name, Outcome.NOT_FOUND, (), version,
                           "no instances reported", now)

    def _adopt(
        self,
        name: str,
        healthy: Sequence[Address],
        version: Optional[str],
        after_fence: Optional[_Fence],
    ) -> int:
        """Generation for a trusted healthy answer; a new epoch gets a new one."""
        if after_fence is not None:
            return self._bump_generation(name)
        journal = self._journal.get(name)
        if journal is None:
            return self._bump_generation(name)
        if set(a.key for a in healthy) == set(a.key for a in journal.addresses):
            return journal.generation
        if version is not None and journal.version is not None:
            if version_cmp(version, journal.version) > 0:
                return self._bump_generation(name)
            return journal.generation
        return self._bump_generation(name)

    def _reject(
        self,
        name: str,
        version: Optional[str],
        detail: str,
        now: float,
        fence: Optional[_Fence],
    ) -> Result:
        """A retryable refusal; never cached as NOT_FOUND.

        Held for at most `reject_hold_s`, so a re-created service is picked up
        promptly once the catalogue catches up.  (Holding a refusal for the
        whole fence grace would false-block the live service for the rest of
        that window -- exactly the failure the fence is meant to prevent.)
        """
        self.stats.suspect_refused += 1
        if fence is not None and now >= fence.grace_until:
            # The boundary window closed without a trusted answer; an answer
            # at/below it is now a genuinely re-created or regressed epoch.
            # Drop the fence so the next attempt is evaluated on its merits.
            self._fences.pop(name, None)
        return self._store(
            name, Outcome.UPSTREAM_UNREACH, (), version, detail, now,
            lease=self._cfg.reject_hold_s, source="rejected",
        )

    def _is_suspect(
        self,
        fence: _Fence,
        answer: CatalogueAnswer,
        now: float,
    ) -> bool:
        if now >= fence.grace_until:
            return False
        if answer.version is not None and fence.cutoff_version is not None:
            # A version after the deletion proves the answer comes from the
            # post-deletion epoch.  Anything at or before the cutoff may be a
            # replay of the deleted state -- including the old empty result
            # that arrives after a recreate while the catalogue lags.
            return version_cmp(answer.version, fence.cutoff_version) <= 0
        # Versionless source, or a deletion event without a version: reason by
        # content.  An empty answer or one still advertising a fenced address
        # is a replay; a wholly new address set is a genuine re-creation.
        if not answer.instances:
            return True
        return any(a.key in fence.fenced_keys for a in answer.instances)

    def _fence(
        self,
        name: str,
        now: float,
        cutoff: Optional[str],
        count: bool,
    ) -> None:
        """Purge the name and quarantine answers at/below `cutoff`."""
        journal = self._journal.pop(name, None)
        fenced_keys = frozenset(a.key for a in journal.addresses) if journal else frozenset()
        cutoff_version = cutoff if cutoff is not None else (
            journal.version if journal else None
        )
        if cutoff_version is not None:
            known = self._max_version.get(name)
            if known is None or version_cmp(cutoff_version, known) >= 0:
                self._max_version[name] = cutoff_version
        gen = self._bump_generation(name)
        self._fences[name] = _Fence(
            cutoff_version=cutoff_version,
            fenced_keys=fenced_keys,
            created_at=now,
            grace_until=now + self._cfg.fence_grace_s,
            generation=gen,
        )
        self._entries.pop(name, None)
        self._prune_locked(now)
        if count:
            self.stats.fences += 1

    def _prune_locked(self, now: float) -> None:
        """Bound auxiliary state so long-lived churn cannot grow unbounded.

        Fences and generations for names nobody asks about again are dropped
        once their grace has passed and they are beyond the cache bound.
        """
        if len(self._fences) > self._cfg.max_entries:
            expired = [n for n, f in self._fences.items() if now >= f.grace_until]
            for n in expired or list(self._fences)[: len(self._fences) // 2]:
                self._fences.pop(n, None)
        if len(self._max_version) > self._cfg.max_entries:
            # Drop version history for names we no longer cache or journal;
            # a name that comes back simply re-establishes its baseline.
            for n in list(self._max_version):
                if n not in self._entries and n not in self._journal:
                    self._max_version.pop(n, None)
                if len(self._max_version) <= self._cfg.max_entries:
                    break
        if len(self._generations) > 4 * self._cfg.max_entries:
            for n in list(self._generations):
                if n not in self._entries and n not in self._journal \
                        and n not in self._fences:
                    self._generations.pop(n, None)
                if len(self._generations) <= 4 * self._cfg.max_entries:
                    break

    def _bump_generation(self, name: str) -> int:
        gen = self._generations.get(name, 0) + 1
        self._generations[name] = gen
        return gen
