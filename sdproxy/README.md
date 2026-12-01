# Service-discovery proxy resolution core

A proxy-side resolver that distinguishes the three causes a naive cache
collapses, so it neither routes to dead addresses nor refuses live services:

| outcome | meaning |
| --- | --- |
| `FOUND` | catalogue answered; healthy instances returned |
| `NOT_FOUND` | catalogue answered; the name has no instances |
| `NO_HEALTHY` | name exists but no instance passes its health check |
| `UPSTREAM_UNREACH` | the discovery source failed, or answered untrustworthily |

Python 3.11 stdlib only, no installs required.

## Run

```sh
python3 -m unittest discover -s sdproxy/tests -p 'test_*.py'   # 30 tests
python3 -m sdproxy.bench.scenario                              # comparison
python3 -m sdproxy.catalogue_server --port 8788                # the fake source
```

## Design

`sdproxy/resolver.py`

* **Cause-separated outcomes.** A 404 is an answer (`NOT_FOUND`); a refused
  connection, timeout, 5xx or malformed body is `UPSTREAM_UNREACH` (see
  `sources.HttpDiscoverySource`). All-health-critical is `NO_HEALTHY`, which
  is not routable but also not "missing".
* **Journal.** Last healthy addresses per name, with the catalogue version
  they came with, a generation, and the wall-clock time they were confirmed.
  This is the *only* thing that may be served while the source is down, and
  only while confirmed less than `stale_lease_s` ago (itself capped by
  `lease_cap_s`). The lease is never renewed by serving — each stale hit
  re-checks the confirmation clock, so old addresses cannot outlive it.
* **Fence.** A deletion learned out of band (`observe_deletion`), or a
  version roll-back, purges the journal and the cache and opens a short
  `fence_grace_s` window. During the window, answers at or below the
  deletion version — including the *replayed old empty result* that arrives
  after a recreate — are **rejected as `UPSTREAM_UNREACH`** (`reject_hold_s`),
  not cached as `NOT_FOUND`. A version above the fence, or a wholly new
  address set in a versionless source, proves the post-deletion epoch and is
  adopted under a new generation.
* **Generations.** Every epoch break (delete, absence, all-unhealthy, new
  address set at a newer version) bumps a per-name counter. The journal is
  only served if its generation still matches, which is the belt to the
  fence's braces.
* **Single-flight.** One upstream lookup per name at a time; a burst during
  an outage collapses to one query.
* **Two policies.** `TTL` uses one `ttl_s` for every outcome. `CAUSE_SCOPED`
  uses `found_ttl_s`, `not_found_ttl_s`, `no_healthy_ttl_s`,
  `unreachable_ttl_s`. Found addresses keep the same intended lease, which
  isolates the effect of failure-cause scoping.

## Measured on real local traffic

`bench/scenario.py` starts a real catalogue process, resolves over real HTTP
sockets, and replays the same schedule against both policies. Classification
per sample (ground truth scripted from the schedule):

* `WRONG_ROUTE` / `WRONG_BLOCK` — genuine defects (fresh answer contradicts
  reality).
* `STALE_ROUTE_CACHE` / `BLOCKED_CACHE` — price of any positive/negative cache
  inside its own validity. *This is where the policies differ.*
* `STALE_ROUTE_OFFLINE` / `BLOCKED_OFFLINE` — price of the lease rule while
  the source is down; identical across policies, and zero wrong-route is
  impossible there without a second observer.
* `BLOCKED_STALE_SRC` — correctly refusing a replayed pre-deletion answer.

A representative run (`python3 -m sdproxy.bench.scenario`):

| phase | policy | WRONG_ROUTE | WRONG_BLOCK | BLOCKED_CACHE | catalogue queries |
| --- | --- | --- | --- | --- | --- |
| P1 delete→recreate→outage→replay (watch) | ttl | 0 | 0 | 4 | 14 |
| | cause-scoped | 0 | 0 | 2 | 23 |
| P2 delete→recreate, no watch, source up | ttl | 0 | 0 | **18** | 3 |
| | cause-scoped | 0 | 0 | **4** | 4 |
| P3 never-existent name | ttl | 0 | 0 | 0 | 2 |
| | cause-scoped | 0 | 0 | 0 | **7** |

Reading:

* **Misroutes (wrong routing).** Zero in both policies across all phases —
  neither serves a dead address while the source is reachable, and the
  replayed old empty result never resurrects deleted addresses.
* **Misblocks (false refusals).** In the requested scenario (P1) the fence
  prevents a long false refusal after the replay; both policies behave
  identically there because the replay is rejected on its version, not
  cached. Where the deletion must be discovered by lookup alone (P2),
  cause-scoped cuts avoidable false refusals from 18 to 4 samples (~2s →
  ~0.4s of a live-but-refused service) by remembering an absence for
  `not_found_ttl_s` instead of `ttl_s`.
* **Query pressure.** Cause-scoped pays for its shorter negative/outage
  windows with more catalogue queries: 23 vs 14 in P1, 7 vs 2 for a
  continuously-missing name in P3. That is the trade the policy makes
  explicit; tune `not_found_ttl_s`/`unreachable_ttl_s` against your source's
  capacity.

Sample counts are coarse (one sample per 50ms); the numbers are indicative
of the *shape* of the trade-off, not precise timings.

## Known limitations

* **A new empty answer with no watch event cannot be distinguished from a
  genuine deletion.** It is cached briefly as `NOT_FOUND`; the only defence
  is the watch stream. P2 measures exactly that window, and it is why
  `not_found_ttl_s` is the single most important knob.
* **During an outage the proxy cannot see health changes.** Old addresses
  are served inside their lease; if an instance dies in that window the
  proxy misroutes until the lease ends. A second observer (the data plane's
  own health checks / passive failure detection) is required to close this.
* **A replica freeze can be costly if served with an increasing version.**
  If a frozen replica keeps returning the same state *stamped with the
  current (increasing) version*, the resolver cannot tell it from a real
  answer, and it will serve that stale address set for up to `found_ttl_s`.
  This is the positive-cache cost; a read-per-object revision (not a
  monotonic per-name counter) would fix it. Detection was *not* observed in
  this implementation because the frozen replica replays an *older*
  version, which is rejected explicitly — but with a monotonic version it
  would be trusted.
* **A source whose versions go backwards fails closed** (`UPSTREAM_UNREACH`)
  until it returns at/above the highest accepted version — chosen over
  resurrecting deleted epochs.
* Versionless sources work but reason about deletions by content (empty
  answers and repeated addresses are suspect during the fence window).

## Tests

`tests/test_resolver.py` (fake clock, deterministic) covers cause separation,
lease bounds (including the hard cap), delete→recreate→outage→replay with
and without versions, all-unhealthy purging the journal, both policy
differences, single-flight under 8 threads, and bounded state.
`tests/test_http_adapter.py` runs a real catalogue subprocess and asserts
404 vs transport-down vs garbage vs all-critical behaviour over a socket.
