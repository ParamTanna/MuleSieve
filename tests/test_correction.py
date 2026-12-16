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


def test_change_file_rebuilds_the_signed_list_exactly():
    """D10a: a bank holding version v plus the small change file gets the exact
    bytes of version v+1, so it can check them against the signed SHA-256.
    A tampered change file gives different bytes and is caught."""
    import hashlib
    from mulesieve.bundle import apply_delta, make_delta

    rng = np.random.default_rng(2)
    n = 40_000
    src = rng.choice(np.array([1, 2, 3, 4, 5, 6], np.uint8), n, p=[.15, .05, .25, .05, .45, .05])
    toks = [expand(os.urandom(64)) for _ in range(n)]
    rec = rows(toks, src)
    pop = np.frombuffer(b"".join(expand(os.urandom(64)) for _ in range(5000)), np.uint8).reshape(-1, 120)
    v1, _ = build_index(1, src, rec, pop)
    v1.header["version"] = 1
    bank_v1 = TierIndex.from_bytes(v1.to_bytes())         # what a bank holds after downloading v1

    removed = np.zeros(n, bool)
    removed[::1999] = True
    add_t = [expand(os.urandom(64)) for _ in range(6)]
    add_s = np.array([2, 3, 4, 5, 6, 1], np.uint8)
    new_src = np.concatenate([src[~removed], add_s])
    v2, _ = apply_correction(v1, new_src, src[removed], rec[removed], add_s, rows(add_t, add_s), pop)
    v2.header["version"] = 2
    full = v2.to_bytes()

    assert v1.to_bytes() == v1.to_bytes()                  # serialisation is reproducible
    delta = make_delta(v1, v2)
    assert delta is not None and len(delta) < 10_000         # a few KB, whatever the list size
    rebuilt = apply_delta(bank_v1, delta).to_bytes()
    assert hashlib.sha256(rebuilt).digest() == hashlib.sha256(full).digest()

    # Tampering: un-remove a flagged account by dropping it from the change file's removal list
    import io
    z = dict(np.load(io.BytesIO(delta)))
    z["confirmed_removed"] = z["confirmed_removed"][1:]
    from mulesieve.bundle import _npz_deterministic
    bad = apply_delta(bank_v1, _npz_deterministic(z)).to_bytes()
    assert hashlib.sha256(bad).digest() != hashlib.sha256(full).digest()
