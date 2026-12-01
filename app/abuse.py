"""In-process abuse controls: per-key rate limiting and inspection concurrency.

Both are deliberately single-process and in-memory: one VPS, one Uvicorn worker, one
frontend (docs/api-v1.md sections 9 and 10). There is no shared store, no Redis and no
database, so the state below does not survive a restart and is not shared between
processes.
"""

from __future__ import annotations

import math
import time
from collections import OrderedDict
from dataclasses import dataclass

# Clients tracked for rate limiting. A memory bound, not a policy knob: buckets are
# evicted least-recently-used first, so the map cannot grow without limit.
MAX_TRACKED_CLIENTS = 10_000

# Used when the ASGI server reports no peer address for a request.
UNKNOWN_CLIENT = "unknown"

# Suggested delay when the inspection concurrency limit is reached. Slots turn over in
# roughly one inspection, so one second is a reasonable hint rather than a measurement.
CONCURRENCY_RETRY_AFTER_SECONDS = 1


@dataclass(frozen=True)
class RateLimitVerdict:
    """Outcome of one rate-limit check."""

    allowed: bool
    retry_after: int


class TokenBucketLimiter:
    """Per-key token bucket: ``per_minute`` sustained with a ceiling of ``burst``."""

    def __init__(self, per_minute: int, burst: int, max_clients: int = MAX_TRACKED_CLIENTS) -> None:
        self._refill_per_second = per_minute / 60.0
        self._burst = float(burst)
        self._max_clients = max_clients
        self._buckets: OrderedDict[str, tuple[float, float]] = OrderedDict()

    def check(self, key: str, now: float | None = None) -> RateLimitVerdict:
        """Consume one token for ``key``, or report how long to wait.

        ``now`` is injectable so tests can advance time without sleeping. Buckets are
        keyed on the caller's identity and re-inserted on every check, which keeps the
        most recently active clients at the end of the ordering for eviction.
        """
        moment = time.monotonic() if now is None else now
        tokens, last_seen = self._buckets.pop(key, (self._burst, moment))
        # max(0.0, ...) so a clock that moves backwards cannot mint tokens.
        tokens = min(self._burst, tokens + max(0.0, moment - last_seen) * self._refill_per_second)

        if tokens >= 1.0:
            self._store(key, tokens - 1.0, moment)
            return RateLimitVerdict(allowed=True, retry_after=0)

        self._store(key, tokens, moment)
        deficit = 1.0 - tokens
        retry_after = max(1, math.ceil(deficit / self._refill_per_second))
        return RateLimitVerdict(allowed=False, retry_after=retry_after)

    def _store(self, key: str, tokens: float, moment: float) -> None:
        self._buckets[key] = (tokens, moment)
        while len(self._buckets) > self._max_clients:
            self._buckets.popitem(last=False)

    @property
    def tracked_clients(self) -> int:
        """Number of buckets currently held. Test helper."""
        return len(self._buckets)


class ConcurrencyGuard:
    """Bounds concurrent inspections **within one event loop in one process**.

    This is a plain integer counter, not a lock. ``try_acquire()`` and ``release()``
    contain no ``await``, so on a single event loop each call runs to completion and the
    check-then-increment is atomic.

    Limits of that guarantee, stated plainly:

    * It coordinates only within one event loop in one process. It is **not** a
      cross-process or cross-event-loop guarantee.
    * Multiple worker processes would each hold an independent counter, so the effective
      limit would multiply by the worker count. This deployment runs one Uvicorn worker.
    * The invariant that makes it correct is the absence of suspension points between
      the check and the increment. If multiple workers are introduced, or anything
      asynchronous is added inside the critical section, this implementation must be
      revisited.

    ``release()`` must be paired with a successful :meth:`try_acquire`. An unpaired
    release raises rather than being absorbed, because letting the counter drift below
    zero would silently admit more inspections than the configured limit.
    """

    def __init__(self, limit: int) -> None:
        self._limit = limit
        self._in_flight = 0

    def try_acquire(self) -> bool:
        """Take a slot without waiting. Returns ``False`` when none is free."""
        if self._in_flight >= self._limit:
            return False
        self._in_flight += 1
        return True

    def release(self) -> None:
        """Give a slot back.

        Raises:
            RuntimeError: if no slot is currently held. Releasing without a matching
                acquire is a programming error; absorbing it would push the counter
                negative and quietly raise the effective limit.
        """
        if self._in_flight <= 0:
            raise RuntimeError("concurrency slot released without a matching acquire")
        self._in_flight -= 1

    @property
    def in_flight(self) -> int:
        """Slots currently held. Test helper."""
        return self._in_flight
