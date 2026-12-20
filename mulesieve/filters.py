"""Token storage at the bank: exact token sets and Bloom filters, sized by
fraud volume (notebook 04), plus the exception list.

A token is the 64-byte RFC 9497 output for one identifier. We stretch it to
128 bytes with SHA-512 (it is already a PRF output, so every byte range of the
stretched value is uniformly random to anyone without the key) and use
different byte ranges for different structures, so they behave as independent
hash functions:

  bytes   0..8          -> 64-bit exact token (Confirmed tier, exception list)
  bytes   8+16s..24+16s -> Bloom filter in slot s (one slot per tier and source)

Why one Bloom filter per (tier, source) instead of one per tier: RBI's 2027
directions count a warning only if it is "specific, directed and clear". A
filter per source lets the bank say *why* a payee was flagged ("flagged by the
payee's own bank" vs "graded High risk by DoT's FRI"). The cost is small: to
keep the tier's total false-positive rate at f, each of S sub-filters gets f/S,
which adds 1.44*log2(S) bits per identifier (1.44 bits for S = 2, about 5%).

Bit positions: each of the k positions is a separate 64-bit value made by
SplitMix64's mixing function (Steele, Lea and Flood, OOPSLA 2014) from the
token's random bits:  g_i = mix(h1 XOR mix(h2 + (i+1)*0x9E3779B97F4A7C15)) mod m.
The token bits are already secret and uniformly random, so this gives k
positions that behave as independent, which is what the textbook
false-positive formula assumes.

How we got here (measured in tests/test_filters.py and DECISIONS.md, D9b):
we first used double hashing, g_i = h1 + i*h2 (Kirsch and Mitzenmacher, ESA
2006), then triple hashing over a prime m (Dillinger and Manolios, FMCAD
2004). Both are fine for large filters, but our targets are tiny (2.7e-7 per
cooling-off sub-filter) and some per-source filters are small. For a filter
of 31 items, double hashing measured 2.1e-4 and triple hashing about 2e-6,
against an ideal of about 2e-7. The structure in the positions creates
near-collisions between items. Independent positions remove that, and cost
about the same in numpy.
"""
from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass

import numpy as np

_GOLDEN = np.uint64(0x9E3779B97F4A7C15)
_M1 = np.uint64(0xBF58476D1CE4E5B9)
_M2 = np.uint64(0x94D049BB133111EB)


def _mix64(z: np.ndarray) -> np.ndarray:
    """SplitMix64 finaliser (wrapping uint64 arithmetic)."""
    z = (z ^ (z >> np.uint64(30))) * _M1
    z = (z ^ (z >> np.uint64(27))) * _M2
    return z ^ (z >> np.uint64(31))

MAX_SLOTS = 7
EXPANDED_BYTES = 8 + 16 * MAX_SLOTS       # 120


def expand(token: bytes) -> bytes:
    """64-byte RFC 9497 output -> 120 bytes of independent-looking hash material."""
    return (token + hashlib.sha512(b"MuleSieve/expand/v1" + token).digest())[:EXPANDED_BYTES]


def slot_bytes(expanded: bytes, slot: int) -> bytes:
    return expanded[8 + 16 * slot: 24 + 16 * slot]


# --------------------------------------------------------------------------
# Sizing rule (notebook 04): set the false-positive rate from fraud volume
# --------------------------------------------------------------------------

def tier_fpr(false_per_real_case: float, real_cases_per_day: float, screenings_per_day: float) -> float:
    """f_tier = (false alarms accepted per real case) x (real cases/day) / (payments checked/day)."""
    return false_per_real_case * real_cases_per_day / screenings_per_day


def _is_prime(x: int) -> bool:
    if x < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if x % p == 0:
            return x == p
    d, s = x - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):     # deterministic below 3.3e24
        y = pow(a, d, x)
        if y in (1, x - 1):
            continue
        for _ in range(s - 1):
            y = y * y % x
            if y == x - 1:
                break
        else:
            return False
    return True


def next_prime(x: int) -> int:
    while not _is_prime(x):
        x += 1
    return x


def bloom_params(n: int, f: float) -> tuple[int, int]:
    """Bits m (a prime) and hash count k for n items at false-positive rate f."""
    n = max(n, 1)
    m = next_prime(max(67, math.ceil(-n * math.log(f) / (math.log(2) ** 2))))
    k = max(1, round(math.log(2) * m / n))
    return m, k


def bloom_fpr(n: int, m: int, k: int) -> float:
    return (1 - math.exp(-k * n / m)) ** k


# --------------------------------------------------------------------------
# Exact 64-bit token set
# --------------------------------------------------------------------------

def to_u64(b8: np.ndarray) -> np.ndarray:
    """(N, 8) uint8 -> (N,) uint64."""
    return np.ascontiguousarray(b8).view("<u8").ravel()


@dataclass
class ExactSet:
    """Sorted 64-bit tokens with a reason code for each (8 + 1 bytes per entry).

    Why 64 bits: a random 64-bit value hits a set of n tokens with probability
    n / 2^64. For n = 19 lakh confirmed identifiers and 82 crore payments a day
    that is about one wrongful stop in 30 years across all of UPI, so 'Confirmed' can safely
    stop a payment. A Python set of ints would need about 10 times the memory.
    """
    keys: np.ndarray          # uint64, sorted
    reasons: np.ndarray       # uint8, aligned with keys

    @classmethod
    def build(cls, b8: np.ndarray, reasons=None) -> "ExactSet":
        keys = to_u64(b8) if b8.dtype == np.uint8 else np.asarray(b8, "<u8")
        reasons = np.zeros(len(keys), np.uint8) if reasons is None else np.asarray(reasons, np.uint8)
        order = np.argsort(keys, kind="stable")
        return cls(keys[order], reasons[order])

    def lookup(self, expanded: bytes) -> int | None:
        """Reason code if the token is in the set, else None."""
        if len(self.keys) == 0:
            return None
        key = np.frombuffer(expanded[0:8], "<u8")[0]
        i = int(np.searchsorted(self.keys, key))
        if i < len(self.keys) and self.keys[i] == key:
            return int(self.reasons[i])
        return None

    def contains_many(self, b8: np.ndarray) -> np.ndarray:
        if len(self.keys) == 0 or len(b8) == 0:
            return np.zeros(len(b8), bool)
        keys = to_u64(b8)
        idx = np.searchsorted(self.keys, keys).clip(0, len(self.keys) - 1)
        return self.keys[idx] == keys

    @property
    def nbytes(self) -> int:
        return self.keys.nbytes + self.reasons.nbytes


# --------------------------------------------------------------------------
# Bloom filter on one 16-byte slot
# --------------------------------------------------------------------------

@dataclass
class BloomFilter:
    bits: np.ndarray          # uint8 bit array, length ceil(m/8)
    m: int
    k: int
    n: int
    target_fpr: float

    @classmethod
    def build(cls, h16: np.ndarray, f: float, chunk: int = 400_000) -> "BloomFilter":
        """h16: (N, 16) uint8 array of slot bytes for the N members."""
        m, k = bloom_params(len(h16), f)
        bits = np.zeros((m + 7) // 8, dtype=np.uint8)
        bf = cls(bits, m, k, len(h16), f)
        for s in range(0, len(h16), chunk):
            pos = bf._positions(h16[s:s + chunk])
            np.bitwise_or.at(bits, pos >> np.uint64(3),
                             (np.uint8(1) << (pos & np.uint64(7)).astype(np.uint8)))
        return bf

    def with_added(self, h16: np.ndarray) -> "BloomFilter":
        """A copy with a few more members. Used for fast corrections; the
        filter is re-sized at the next key change (DECISIONS.md, D10)."""
        bf = BloomFilter(self.bits.copy(), self.m, self.k, self.n + len(h16), self.target_fpr)
        if len(h16):
            pos = bf._positions(h16)
            np.bitwise_or.at(bf.bits, pos >> np.uint64(3),
                             (np.uint8(1) << (pos & np.uint64(7)).astype(np.uint8)))
        return bf

    def _positions(self, h16: np.ndarray) -> np.ndarray:
        """k independent-looking positions per item from its 16 random bytes."""
        h1 = to_u64(h16[:, 0:8])
        h2 = to_u64(h16[:, 8:16])
        i = np.arange(1, self.k + 1, dtype=np.uint64) * _GOLDEN
        with np.errstate(over="ignore"):
            x = _mix64(h1[:, None] ^ _mix64(h2[:, None] + i[None, :]))
        return (x % np.uint64(self.m)).ravel()

    def contains_many(self, h16: np.ndarray) -> np.ndarray:
        if len(h16) == 0:
            return np.zeros(0, bool)
        pos = self._positions(h16)
        hit = (self.bits[pos >> np.uint64(3)] >> (pos & np.uint64(7)).astype(np.uint8)) & 1
        return hit.reshape(len(h16), self.k).all(axis=1)

    def contains(self, slot16: bytes) -> bool:
        return bool(self.contains_many(np.frombuffer(slot16, np.uint8).reshape(1, 16))[0])

    @property
    def nbytes(self) -> int:
        return self.bits.nbytes

    @property
    def bits_per_item(self) -> float:
        return self.m / max(self.n, 1)
