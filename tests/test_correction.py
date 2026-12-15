"""A same-key correction (DECISIONS.md, D10) gives the answers a full rebuild would.

Removed identifiers must come back CLEAR from every tier, added ones must get
their tier's decision, and nothing else may change. The corrected list must
also survive the trip through the file format the banks download.
"""
import os

import numpy as np

from mulesieve.builder import BLOOM_SLOT, apply_correction, build_index
from mulesieve.bundle import TierIndex
from mulesieve.filters import expand

WANT = {1: "STOP", 2: "STOP", 3: "COOLING_OFF", 4: "COOLING_OFF", 5: "WARN", 6: "WARN"}


def rows(tokens, sources):
    out = []
    for t, s in zip(tokens, sources):
        slot = t[8 + 16 * BLOOM_SLOT[s]: 24 + 16 * BLOOM_SLOT[s]] if s in BLOOM_SLOT else bytes(16)
        out.append(t[0:8] + slot)
    return np.frombuffer(b"".join(out), np.uint8).reshape(-1, 24)


def test_correction_matches_rebuild():
    rng = np.random.default_rng(1)
    n = 60_000
    src = rng.choice(np.array([1, 2, 3, 4, 5, 6], np.uint8), n, p=[.15, .05, .25, .05, .45, .05])
    toks = [expand(os.urandom(64)) for _ in range(n)]
    rec = rows(toks, src)
    pop = np.frombuffer(b"".join(expand(os.urandom(64)) for _ in range(5000)), np.uint8).reshape(-1, 120)
    idx, _ = build_index(1, src, rec, pop)

    removed = np.zeros(n, bool)
    removed[::997] = True                                   # every source is hit
    add_t = [expand(os.urandom(64)) for _ in range(40)]
    add_s = np.array([1, 3, 5, 6] * 10, np.uint8)
    new_src = np.concatenate([src[~removed], add_s])
    idx2, stats = apply_correction(idx, new_src, src[removed], rec[removed], add_s, rows(add_t, add_s), pop)

    assert stats["correction"]["removed"] == int(removed.sum())
    for i in np.flatnonzero(removed):
        assert idx2.lookup(toks[i]).decision == "CLEAR"
    for i in range(1, n, 500):
        if not removed[i]:
            assert idx2.lookup(toks[i]).decision == idx.lookup(toks[i]).decision == WANT[src[i]]
    for t, s in zip(add_t, add_s):
        assert idx2.lookup(t).decision == WANT[s]

    idx3 = TierIndex.from_bytes(idx2.to_bytes())
    assert all(idx3.lookup(toks[i]).decision == "CLEAR" for i in np.flatnonzero(removed))
    assert all(idx3.lookup(t).decision == WANT[s] for t, s in zip(add_t, add_s))
