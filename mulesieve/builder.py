"""List builder: turns the flagged list into a signed token bundle for one epoch.

Steps (each timed, because the time from "remove this wrongly flagged
account" to "every bank has stopped matching it" is one of our headline
numbers; RBI's final debit-hold directions give banks 7 days to decide):

  1. key ceremony: the three holders run the DKG for the new epoch;
  2. tokenise every flagged identifier through two holders (blinded, with
     proofs), in parallel worker processes;
  3. build the Confirmed exact set, one Bloom filter per (tier, source)
     sized by fraud volume, and the exception list;
  4. sign the manifest and publish.
"""
from __future__ import annotations

import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import dataclass

import numpy as np

from . import synth
from .bundle import TierIndex
from .client import bulk_tokenise
from .filters import BloomFilter, ExactSet, slot_bytes, tier_fpr, to_u64
from .policy import (FALSE_PER_REAL_CASE, SCREENINGS_PER_DAY, REAL_CASES_PER_DAY, SOURCES,
                     TIER_SOURCES)

BLOOM_SLOT = {code: i for i, code in enumerate(TIER_SOURCES["suspected"] + TIER_SOURCES["reported"])}
PAIRS = ((1, 2), (2, 3), (1, 3))
REC = 24            # bytes kept per flagged identifier: 8 exact + 16 slot bytes


@dataclass
class Scale:
    accounts: int
    fri_share: float = synth.FRI_SHARE
    popular: int = 100_000
    seed: int = 20261201

    @property
    def fri(self) -> int:
        return int(self.accounts * self.fri_share)


# --------------------------------------------------------------------------
# Worker (runs in a separate process)
# --------------------------------------------------------------------------

def _pack(tokens: list[bytes], sources: list[int]) -> bytes:
    out = bytearray()
    for e, s in zip(tokens, sources):
        out += e[0:8]
        out += slot_bytes(e, BLOOM_SLOT[s]) if s in BLOOM_SLOT else bytes(16)
    return bytes(out)


def tokenise_job(job: dict):
    try:
        return _tokenise_job(job)
    except Exception as e:                 # keep errors picklable across processes
        raise RuntimeError(f"{job['kind']} chunk {job['chunk_no']}: {type(e).__name__}: {e}") from None


def _tokenise_job(job: dict):
    kind, chunk_no = job["kind"], job["chunk_no"]
    removed = job["removed"]
    if kind == "accounts":
        recs = synth.account_chunk(job["seed"], chunk_no, job["n"])
    elif kind == "fri":
        recs = synth.fri_chunk(job["seed"], chunk_no, job["n"])
    elif kind == "demo":
        recs = synth.demo_records()
    elif kind == "extra":
        recs = [(x.encode() if isinstance(x, str) else x, s) for x, s in job["records"]]
    elif kind == "popular":
        xs = synth.popular_chunk(job["seed"], chunk_no, job["n"])
        toks = bulk_tokenise(xs, job["epoch"], job["urls"], job["pair"], job["pubs"], job["api_key"])
        return kind, None, b"".join(toks)
    else:
        raise ValueError(kind)
    recs = [(x, s) for x, s in recs if x not in removed]
    xs = [x for x, _ in recs]
    srcs = [s for _, s in recs]
    toks = bulk_tokenise(xs, job["epoch"], job["urls"], job["pair"], job["pubs"], job["api_key"])
    return kind, np.array(srcs, np.uint8), _pack(toks, srcs)


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------

def tokenise_all(scale: Scale, epoch: int, urls: dict[int, str], pubs: dict[int, str], api_key: str,
                 removed: set[bytes], workers: int, progress=None, executor=None,
                 extra: list[tuple[str, int]] | None = None):
    jobs = [{"kind": "demo", "chunk_no": 0}]
    if extra:
        jobs.append({"kind": "extra", "chunk_no": 0, "records": extra})
    jobs += [{"kind": "accounts", "chunk_no": c, "n": scale.accounts} for c in range(synth.n_chunks(scale.accounts))]
    jobs += [{"kind": "fri", "chunk_no": c, "n": scale.fri} for c in range(synth.n_chunks(scale.fri))]
    jobs += [{"kind": "popular", "chunk_no": c, "n": scale.popular} for c in range(synth.n_chunks(scale.popular))]
    for i, j in enumerate(jobs):
        j.update(seed=scale.seed, epoch=epoch, urls=urls, pubs=pubs, api_key=api_key,
                 removed=removed, pair=PAIRS[i % 3])
    flagged_src, flagged_rec, popular = [], [], []
    done = 0
    own = executor is None
    ex = ProcessPoolExecutor(max_workers=workers) if own else executor
    try:
        futs = [ex.submit(tokenise_job, j) for j in jobs]
        for f in as_completed(futs):
            kind, srcs, blob = f.result()
            if kind == "popular":
                popular.append(blob)
            else:
                flagged_src.append(srcs)
                flagged_rec.append(blob)
            done += 1
            if progress:
                progress(done, len(jobs))
    finally:
        if own:
            ex.shutdown()
    src = np.concatenate(flagged_src) if flagged_src else np.zeros(0, np.uint8)
    rec = np.frombuffer(b"".join(flagged_rec), np.uint8).reshape(-1, REC)
    pop = np.frombuffer(b"".join(popular), np.uint8).reshape(-1, 120)
    return src, rec, pop


def apply_correction(prev: TierIndex, src: np.ndarray, removed_src: np.ndarray, removed_rec: np.ndarray,
                     added_src: np.ndarray, added_rec: np.ndarray, pop: np.ndarray) -> tuple[TierIndex, dict]:
    """Same-key correction without rebuilding the Bloom filters (DECISIONS.md, D10).

    - Confirmed tier: the exact set is rebuilt (a sort of ~19 lakh integers).
    - A removed Bloom-tier identifier goes into the exception list, which every
      lookup checks before the Bloom filters. Bloom filters cannot delete, and
      the exception list already means "known not to be flagged".
    - An added Bloom-tier identifier sets its bits in a copy of the filter.
    The next key change rebuilds everything from the corrected rows.
    src is the full corrected source array, for the counts only.
    """
    conf = set(TIER_SOURCES["confirmed"])
    rm64 = to_u64(np.ascontiguousarray(removed_rec[:, 0:8])) if len(removed_rec) else np.zeros(0, np.uint64)
    add64 = to_u64(np.ascontiguousarray(added_rec[:, 0:8])) if len(added_rec) else np.zeros(0, np.uint64)
    # confirmed
    keys, reasons = prev.confirmed.keys, prev.confirmed.reasons
    keep = ~np.isin(keys, rm64)
    a_conf = np.isin(added_src, list(conf))
    confirmed = ExactSet.build(np.concatenate([keys[keep], add64[a_conf]]),
                               np.concatenate([reasons[keep], added_src[a_conf]]))
    # Bloom tiers
    blooms = dict(prev.blooms)
    for code in blooms:
        m = added_src == code
        if m.any():
            blooms[code] = blooms[code].with_added(np.ascontiguousarray(added_rec[m, 8:24]))
    # exceptions: old ones + removed Bloom-tier identifiers - anything just added
    r_bloom = rm64[~np.isin(removed_src, list(conf))] if len(rm64) else rm64
    exc = np.union1d(prev.exceptions.keys, r_bloom)
    exc = exc[~np.isin(exc, add64)]
    # popular genuine payees that the grown filters now match by chance
    hits = np.zeros(len(pop), bool)
    for code in set(int(c) for c in added_src) & set(blooms):
        s_ = prev.slots[code]
        hits |= blooms[code].contains_many(np.ascontiguousarray(pop[:, 8 + 16 * s_: 24 + 16 * s_]))
    if hits.any():
        hits &= ~confirmed.contains_many(np.ascontiguousarray(pop[:, 0:8]))
        exc = np.union1d(exc, to_u64(np.ascontiguousarray(pop[hits, 0:8])))
    exceptions = ExactSet.build(exc)
    idx = TierIndex(prev.epoch, confirmed, blooms, dict(prev.slots), exceptions)
    stats = dict(prev.header.get("stats", {}))
    stats.update({
        "identifiers": int(len(src)),
        "by_source": {SOURCES[c].key: int((src == c).sum()) for c in SOURCES},
        "confirmed_entries": int(len(confirmed.keys)),
        "exception_entries": int(len(exceptions.keys)),
        "mb_confirmed": round(confirmed.nbytes / 1e6, 3),
        "mb_total": round(idx.nbytes / 1e6, 3),
        "correction": {"removed": int(len(rm64)), "added": int(len(add64)),
                       "removed_via_exception_list": int(len(r_bloom))},
    })
    idx.header.update({k: v for k, v in prev.header.items() if k != "stats"})
    idx.header["stats"] = stats
    return idx, stats


def build_index(epoch: int, src: np.ndarray, rec: np.ndarray, pop: np.ndarray,
                screenings_per_day: float = SCREENINGS_PER_DAY,
                cases_per_day: float = REAL_CASES_PER_DAY) -> tuple[TierIndex, dict]:
    stats: dict = {"identifiers": int(len(src)), "by_source": {}}
    # Confirmed: exact 64-bit tokens with reason codes
    conf_mask = np.isin(src, TIER_SOURCES["confirmed"])
    confirmed = ExactSet.build(rec[conf_mask, 0:8], src[conf_mask])
    blooms, slots = {}, {}
    for tier in ("suspected", "reported"):
        f_tier = tier_fpr(FALSE_PER_REAL_CASE[tier], cases_per_day, screenings_per_day)
        codes = TIER_SOURCES[tier]
        f_sub = f_tier / len(codes)          # keep the tier's total rate at f_tier
        for code in codes:
            m = src == code
            blooms[code] = BloomFilter.build(np.ascontiguousarray(rec[m, 8:24]), f_sub)
            slots[code] = BLOOM_SLOT[code]
    for code in SOURCES:
        stats["by_source"][SOURCES[code].key] = int((src == code).sum())
    # Exception list: popular genuine payees that a Bloom filter matches by chance
    exc_hits = np.zeros(len(pop), bool)
    for code, bf in blooms.items():
        s = slots[code]
        exc_hits |= bf.contains_many(np.ascontiguousarray(pop[:, 8 + 16 * s: 24 + 16 * s]))
    exc_hits &= ~confirmed.contains_many(np.ascontiguousarray(pop[:, 0:8]))
    exceptions = ExactSet.build(np.ascontiguousarray(pop[exc_hits, 0:8]))
    idx = TierIndex(epoch, confirmed, blooms, slots, exceptions)
    stats.update({
        "confirmed_entries": int(len(confirmed.keys)),
        "exception_entries": int(len(exceptions.keys)),
        "popular_checked": int(len(pop)),
        "bloom": {SOURCES[c].key: {"n": bf.n, "m_bits": bf.m, "k": bf.k, "target_fpr": bf.target_fpr,
                                   "bits_per_id": round(bf.bits_per_item, 2),
                                   "mb": round(bf.nbytes / 1e6, 3)} for c, bf in blooms.items()},
        "mb_confirmed": round(confirmed.nbytes / 1e6, 3),
        "mb_total": round(idx.nbytes / 1e6, 3),
    })
    idx.header.update({"stats": stats, "screenings_per_day": screenings_per_day,
                       "real_cases_per_day": cases_per_day})
    return idx, stats
