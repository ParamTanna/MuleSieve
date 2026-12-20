"""The Bloom filters must actually deliver the false-positive rate the sizing
rule asks for, or the 'wrongful warnings per day' numbers are wrong. Tokens
are PRF outputs, so random bytes are an exact stand-in for them here."""
import math

import numpy as np

from mulesieve.filters import BloomFilter, ExactSet, bloom_fpr, bloom_params, tier_fpr
from mulesieve.policy import SCREENINGS_PER_DAY, REAL_CASES_PER_DAY

rng = np.random.default_rng(1)


def rand16(n):
    return rng.integers(0, 256, size=(n, 16), dtype=np.uint8)


def measured_fpr(n, f, queries):
    bf = BloomFilter.build(rand16(n), f)
    hits = sum(int(bf.contains_many(rand16(min(queries, 2_000_000))).sum())
               for _ in range(max(1, queries // 2_000_000)))
    return bf, hits / queries


def test_members_are_always_found():
    members = rand16(5000)
    bf = BloomFilter.build(members, 1e-4)
    assert bf.contains_many(members).all()


def test_fpr_matches_target_at_measurable_rates():
    for n, f in [(1_000, 1e-2), (20_000, 1e-3), (50_000, 1e-4)]:
        bf, fpr = measured_fpr(n, f, 4_000_000)
        # Compare with this filter's actual fill^k. The textbook (1-e^{-kn/m})^k
        # slightly underestimates for small filters (Bose et al., IPL 2008).
        fill = np.unpackbits(bf.bits, bitorder="little")[:bf.m].mean()
        expected = fill ** bf.k
        sd = math.sqrt(expected / 4_000_000)
        assert abs(fpr - expected) < 5 * sd + 1e-7, (n, f, fpr, expected)
        assert bloom_fpr(n, bf.m, bf.k) <= f * 1.05


def test_no_floor_for_small_filters_with_tiny_targets():
    """With structured positions a 31-item filter measured 2.1e-4 (double hashing)
    and ~2e-6 (triple hashing) against a target of 2.7e-7. Independent positions
    must stay near the target at every size."""
    for n in (31, 52, 849):
        _, fpr = measured_fpr(n, 2.67e-7, 8_000_000)
        assert fpr < 1.5e-6, (n, fpr)


def test_sizing_rule_reproduces_notebook_04():
    f_warn = tier_fpr(1 / 10, REAL_CASES_PER_DAY, SCREENINGS_PER_DAY)
    f_cool = tier_fpr(1 / 100, REAL_CASES_PER_DAY, SCREENINGS_PER_DAY)
    assert abs(f_warn - 8.01e-7) < 0.01e-7
    assert abs(f_cool - 8.01e-8) < 0.01e-8
    m, k = bloom_params(4_812_000, f_warn)
    assert abs(m / 4_812_000 - 29.2) < 0.1          # bits per identifier, as in notebook 04


def test_exact_set():
    keys = rng.integers(0, 256, size=(10_000, 8), dtype=np.uint8)
    es = ExactSet.build(keys, np.full(10_000, 7))
    assert es.contains_many(keys).all()
    assert not es.contains_many(rng.integers(0, 256, size=(10_000, 8), dtype=np.uint8)).any()
    assert es.lookup(bytes(keys[123]) + bytes(112)) == 7
