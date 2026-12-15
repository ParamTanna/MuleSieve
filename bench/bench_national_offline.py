"""National-scale list costs, measured in one process (no services needed).

    python -m bench.bench_national_offline     # writes results/national_offline.json

Everything here is the real code path the services use (build_index,
signing, verifying, loading, lookups, apply_correction), at the size of the
real list. The one thing replaced is the OPRF pass: tokens are random bytes,
as in notebook 04, because a Bloom filter and an exact set only need tokens
that look random, and real OPRF tokens do. The OPRF pass itself is measured
separately: about 2 s per 2,000-account chunk on our laptop, so about an
hour for the full list (and about 19 CPU-minutes per holder, notebook 02).

Counts follow mulesieve/synth.py: 32.08 lakh accounts x 3 identifiers split
20/30/50 across sources 1/3/5, plus FRI numbers (10% of the account count,
an assumption) split 20/30/50 across sources 2/4/6.
"""
from __future__ import annotations

import json
import os
import platform
import time
from pathlib import Path

import numpy as np

from mulesieve import dkg
from mulesieve.builder import apply_correction, build_index
from mulesieve.bundle import TierIndex, make_manifest, new_signing_key, public_key_hex, verify_manifest_and_bundle
from mulesieve.synth import ACCOUNTS_FULL, FRI_SHARE, TIER_SPLIT

ROOT = Path(__file__).resolve().parent.parent


def main():
    rng = np.random.default_rng(20261216)
    n_acc_ids = ACCOUNTS_FULL * 3
    n_fri = int(ACCOUNTS_FULL * FRI_SHARE)
    src = np.concatenate([
        rng.choice(np.array([1, 3, 5], np.uint8), n_acc_ids, p=TIER_SPLIT),
        rng.choice(np.array([2, 4, 6], np.uint8), n_fri, p=TIER_SPLIT),
    ])
    n = len(src)
    rec = rng.integers(0, 256, (n, 24), dtype=np.uint8)
    pop = rng.integers(0, 256, (100_000, 120), dtype=np.uint8)
    out = {"machine": f"{platform.processor()} | {os.cpu_count()} logical CPUs",
           "note": "real code path, random tokens in place of OPRF output (as notebook 04)",
           "identifiers": int(n), "accounts": ACCOUNTS_FULL, "fri_numbers": n_fri}
    print(f"{n:,} identifiers", flush=True)

    t = time.perf_counter()
    idx, stats = build_index(1, src, rec, pop)
    out["build_index_s"] = round(time.perf_counter() - t, 2)
    out["stats"] = stats
    t = time.perf_counter()
    bundle = idx.to_bytes()
    out["serialise_s"] = round(time.perf_counter() - t, 2)
    out["bundle_mb"] = round(len(bundle) / 1e6, 2)
    print("built", out["build_index_s"], "s;", out["bundle_mb"], "MB", flush=True)

    # Key ceremony commitments, so the manifest check is the real one
    deals = {i: dkg.deal(i) for i in (1, 2, 3)}
    commitments = {i: d.commitments for i, d in deals.items()}
    states = {j: dkg.finish(j, 1, {i: deals[i].shares[j] for i in deals}, commitments) for j in (1, 2, 3)}
    pubs = {j: s.public_share.hex() for j, s in states.items()}
    sk = new_signing_key()
    t = time.perf_counter()
    manifest = make_manifest(sk, 1, bundle, pubs, commitments, 1)
    out["sign_s"] = round(time.perf_counter() - t, 3)
    t = time.perf_counter()
    verify_manifest_and_bundle(manifest, bundle, public_key_hex(sk))
    out["bank_verify_s"] = round(time.perf_counter() - t, 3)
    t = time.perf_counter()
    loaded = TierIndex.from_bytes(bundle)
    out["bank_load_s"] = round(time.perf_counter() - t, 3)

    # Lookups on the loaded list: random payees (almost all clear) and members
    probe = [bytes(rng.integers(0, 256, 120, dtype=np.uint8)) for _ in range(20_000)]
    t = time.perf_counter()
    dec = [loaded.lookup(p).decision for p in probe]
    out["lookup_ms_each"] = round((time.perf_counter() - t) / len(probe) * 1e3, 4)
    out["random_payees_flagged"] = int(sum(d != "CLEAR" for d in dec))

    # Correction: one wrongly flagged account (3 identifiers, mixed tiers) removed, one flag added
    rm = np.zeros(n, bool)
    rm[[int(np.flatnonzero(src == c)[0]) for c in (1, 3, 5)]] = True
    add_src = np.array([3], np.uint8)
    add_rec = rng.integers(0, 256, (1, 24), dtype=np.uint8)
    t = time.perf_counter()
    src2, rec2 = src[~rm], rec[~rm]
    src2, rec2 = np.concatenate([src2, add_src]), np.concatenate([rec2, add_rec])
    idx2, _ = apply_correction(idx, src2, src[rm], rec[rm], add_src, add_rec, pop)
    bundle2 = idx2.to_bytes()
    manifest2 = make_manifest(sk, 1, bundle2, pubs, commitments, 2)
    out["correction_builder_s"] = round(time.perf_counter() - t, 2)
    t = time.perf_counter()
    verify_manifest_and_bundle(manifest2, bundle2, public_key_hex(sk))
    TierIndex.from_bytes(bundle2)
    out["correction_bank_verify_and_load_s"] = round(time.perf_counter() - t, 2)
    out["correction_bundle_mb"] = round(len(bundle2) / 1e6, 2)
    print(json.dumps({k: v for k, v in out.items() if k != "stats"}, indent=1))
    (ROOT / "results" / "national_offline.json").write_text(json.dumps(out, indent=2))
    print("wrote results/national_offline.json")


if __name__ == "__main__":
    main()
