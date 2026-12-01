"""
01_hash_reversal.py

Question: if a list of flagged mobile numbers is shared as SHA-256 hashes,
how long does it take to get the numbers back?

Method: make a "leaked" hashed list of 32.08 lakh random mobile numbers
(the size of the I4C Suspect Registry's Layer-1 list, 30 Jun 2026), then
hash every valid Indian mobile number (10 digits, starting 6-9, so 4 x 10^9
candidates) and match against the list.

Run this on a laptop, not on Colab: Colab's FAQ disallows password cracking
on its runtimes, and this is the same kind of workload.

Usage:
    python 01_hash_reversal.py           # full run, all 4 x 10^9 numbers
    python 01_hash_reversal.py --quick   # only 10^8 numbers, to test
"""
import hashlib
import json
import multiprocessing as mp
import os
import platform
import sys
import time

import numpy as np

LIST_SIZE = 3_208_000                        # 32.08 lakh, I4C Layer-1 mule accounts
LO, HI = 6_000_000_000, 10_000_000_000       # all 10-digit numbers starting 6, 7, 8 or 9
CHUNK = 20_000_000                           # numbers per task
BATCH = 1_000_000                            # numbers hashed before each lookup
T4_HASHCAT_SHA256 = 3_336e6                  # hashes/s, hashcat mode 1400 on a Tesla T4
                                             # (published benchmark, hashcat 6.2.3)

_targets = None


def _init(targets):
    global _targets
    _targets = targets


def _work(span):
    """Hash every number in [a, b) and return the ones whose hash is in the list."""
    a, b = span
    sha = hashlib.sha256
    found = []
    for lo in range(a, b, BATCH):
        hi = min(lo + BATCH, b)
        # first 8 bytes of each hash, enough to find candidates; full hash checked later
        buf = b"".join([sha(b"%d" % n).digest()[:8] for n in range(lo, hi)])
        arr = np.frombuffer(buf, dtype="<u8")
        idx = np.searchsorted(_targets, arr)
        idx[idx == len(_targets)] = 0
        hit = np.nonzero(_targets[idx] == arr)[0]
        if hit.size:
            found.extend((lo + hit).tolist())
    return b - a, found


def main():
    quick = "--quick" in sys.argv
    lo, hi = (9_000_000_000, 9_100_000_000) if quick else (LO, HI)

    # 1. The flagged numbers and the "shared" hashed list
    rng = np.random.default_rng(2026)
    flagged = np.unique(rng.integers(LO, HI, size=LIST_SIZE, dtype=np.int64))
    leaked = {hashlib.sha256(b"%d" % int(n)).digest() for n in flagged}
    targets = np.sort(np.frombuffer(b"".join(h[:8] for h in leaked), dtype="<u8"))
    print(f"hashed list: {len(leaked):,} SHA-256 hashes of mobile numbers")

    # 2. The attack: hash every candidate number on all CPU cores
    spans = [(a, min(a + CHUNK, hi)) for a in range(lo, hi, CHUNK)]
    cores = os.cpu_count()
    print(f"trying {hi - lo:,} numbers on {cores} logical cores ...")
    t0 = time.perf_counter()
    done, candidates = 0, []
    with mp.Pool(cores, initializer=_init, initargs=(targets,)) as pool:
        for n_done, found in pool.imap_unordered(_work, spans):
            done += n_done
            candidates.extend(found)
            el = time.perf_counter() - t0
            print(f"  {done / (hi - lo):6.1%}  {el:7.1f} s  {done / el / 1e6:6.1f} M hashes/s", end="\r")
    elapsed = time.perf_counter() - t0
    print()

    # 3. Confirm with the full hash (rules out 8-byte prefix collisions)
    recovered = [n for n in candidates if hashlib.sha256(b"%d" % n).digest() in leaked]
    in_range = int(((flagged >= lo) & (flagged < hi)).sum())
    rate = (hi - lo) / elapsed

    res = {
        "list_size": len(leaked),
        "numbers_tried": hi - lo,
        "flagged_in_range": in_range,
        "recovered": len(recovered),
        "seconds": round(elapsed, 1),
        "hashes_per_second": round(rate),
        "logical_cores": cores,
        "cpu": platform.processor(),
        "python": platform.python_version(),
        "full_space_seconds_this_machine": round((HI - LO) / rate, 1),
        "full_space_seconds_T4_published_rate": round((HI - LO) / T4_HASHCAT_SHA256, 2),
        "quick_mode": quick,
    }
    print(json.dumps(res, indent=2))
    os.makedirs("results", exist_ok=True)
    with open("results/hash_reversal.json", "w") as f:
        json.dump(res, f, indent=2)
    print(f"\nRecovered {len(recovered):,} of {in_range:,} flagged numbers in {elapsed / 60:.1f} min.")
    print("A global salt changes nothing: every bank needs it to look numbers up, so it leaks with the list.")


if __name__ == "__main__":
    main()
