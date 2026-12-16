"""Token-bucket metering at two levels (DECISIONS.md, D12).

MuleSieve cannot stop a bank from checking one payee: that is the service.
What it must stop is someone using lookups to copy the list in bulk (for
example, a corrupt insider testing lakhs of mobile numbers to find out which
of their mules are flagged). So lookups are counted and capped:

1. Each key holder meters each bank (institution level). The allowance is
   sized from the bank's normal new-payee traffic with headroom, so normal
   use never hits it, but enumerating crores of numbers would take months and
   shows up in the holders' usage counts.
2. Each bank meters each of its customers (user level), the way Brazil's
   central bank meters lookups in the Pix directory (DICT): a bucket per user
   that refills slowly. DICT's published individual bucket is 100 tokens,
   refilling 2 per minute (DICT manual, rate-limiting section).

A token bucket (capacity C, refill rate R per second) allows bursts up to C
and a long-run average of R. It is the standard algorithm for this and is
what DICT uses.

3. A lookup that is followed by a real payment gets its token back
   (DECISIONS.md, D18). DICT does the same: "ordem de pagamento enviada:
   adiciona 1" (DICT API 2.13.0, rate-limiting section). Honest traffic is
   mostly lookups that end in a payment, so it barely drains its bucket;
   bulk testing never pays anyone, so it drains at full cost and its
   "followed by a payment" share sits near zero, which is easy to audit.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field


@dataclass
class TokenBucket:
    capacity: float
    refill_per_sec: float
    tokens: float = -1.0
    updated: float = field(default_factory=time.monotonic)

    def __post_init__(self):
        if self.tokens < 0:
            self.tokens = self.capacity

    def _refill(self, now: float) -> None:
        self.tokens = min(self.capacity, self.tokens + (now - self.updated) * self.refill_per_sec)
        self.updated = now

    def take(self, cost: float = 1.0) -> tuple[bool, float]:
        """(allowed, seconds until enough tokens if not allowed)."""
        now = time.monotonic()
        self._refill(now)
        if self.tokens >= cost:
            self.tokens -= cost
            return True, 0.0
        wait = (cost - self.tokens) / self.refill_per_sec if self.refill_per_sec > 0 else float("inf")
        return False, wait

    def give(self, n: float) -> None:
        """Return n tokens (never above capacity)."""
        self._refill(time.monotonic())
        self.tokens = min(self.capacity, self.tokens + n)


class Meter:
    """Thread-safe buckets keyed by client id, with usage counters."""

    def __init__(self, default_capacity: float, default_refill: float):
        self.default = (default_capacity, default_refill)
        self.limits: dict[str, tuple[float, float]] = {}
        self.buckets: dict[str, TokenBucket] = {}
        self.allowed: dict[str, int] = {}
        self.rejected: dict[str, int] = {}
        self.paid: dict[str, int] = {}
        self._lock = threading.Lock()

    def set_limit(self, client: str, capacity: float, refill_per_sec: float) -> None:
        with self._lock:
            self.limits[client] = (capacity, refill_per_sec)
            self.buckets.pop(client, None)

    def take(self, client: str, cost: float = 1.0) -> tuple[bool, float]:
        with self._lock:
            b = self.buckets.get(client)
            if b is None:
                cap, rate = self.limits.get(client, self.default)
                b = self.buckets[client] = TokenBucket(cap, rate)
            ok, wait = b.take(cost)
            d = self.allowed if ok else self.rejected
            d[client] = d.get(client, 0) + int(cost)
            return ok, wait

    def refund(self, client: str, n: float = 1.0) -> None:
        """A lookup was followed by a payment: give its tokens back and count it."""
        with self._lock:
            b = self.buckets.get(client)
            if b is not None:
                b.give(n)
            self.paid[client] = self.paid.get(client, 0) + int(n)

    def snapshot(self) -> dict:
        with self._lock:
            out = {}
            for c in set(self.allowed) | set(self.rejected) | set(self.limits):
                cap, rate = self.limits.get(c, self.default)
                b = self.buckets.get(c)
                out[c] = {"allowed": self.allowed.get(c, 0), "rejected": self.rejected.get(c, 0),
                          "followed_by_payment": self.paid.get(c, 0),
                          "capacity": cap, "refill_per_sec": rate,
                          "tokens_left": round(b.tokens, 1) if b else cap}
            return out
