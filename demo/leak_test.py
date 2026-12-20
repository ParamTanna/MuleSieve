"""Leak test: what can someone do with a stolen copy of a bank's list?

An attacker (say, a corrupt insider at one bank) copies the list the bank
holds and tries to find out which mobile numbers are flagged, by testing
candidate numbers offline. We measure four cases on the same candidates:

  A. Today's approach with hashing: the bank holds SHA-256 hashes of flagged
     identifiers. The attacker hashes each candidate and compares.
  B. MuleSieve, stolen bundle only: the attacker has every token but no key
     share, so the best they can do is guess how tokens are made.
  C. MuleSieve, stolen bundle plus ONE key holder's share (say that holder
     was also hacked).
  D. MuleSieve, stolen bundle plus TWO key holders' shares. This is the
     honest limit: two of the three holders together can make tokens. That
     is why the three holders must be separate institutions.

Candidates: all flagged mobile numbers from the first chunks of the list,
mixed with random valid numbers that are not on the list. (About 35 lakh of the
4 x 10^9 valid numbers are flagged, so a few random numbers land on the list by
chance; those are removed from the random sample so that every match among
them is a real false positive.) In reality the attacker would try all ~4 x
10^9 valid numbers; the outcome per number is the same.

Run on its own:  python -m demo.leak_test
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

import numpy as np

from mulesieve import synth
from mulesieve.bundle import TierIndex
from mulesieve.filters import expand
from mulesieve.oprf import finalize, hash_to_group, lagrange_at_zero, s_add, s_mul, smul


def _flagged_mobiles(seed: int, n_accounts: int, want: int) -> list[bytes]:
    out, c = [], 0
    while len(out) < want and c < synth.n_chunks(n_accounts):
        out += [x for x, _ in synth.account_chunk(seed, c, n_accounts) if x.startswith(b"mob:")]
        c += 1
    return out[:want]


def _all_flagged_mobiles(seed: int, n_accounts: int) -> set[bytes]:
    from mulesieve.builder import Scale
    n_fri = Scale(accounts=n_accounts, seed=seed).fri
    out = set()
    for c in range(synth.n_chunks(n_accounts)):
        out.update(x for x, _ in synth.account_chunk(seed, c, n_accounts) if x.startswith(b"mob:"))
    for c in range(synth.n_chunks(n_fri)):
        out.update(x for x, _ in synth.fri_chunk(seed, c, n_fri))
    return out


def _score(idx: TierIndex, tokens: list[bytes], truth: int) -> dict:
    """The first `truth` candidates are the flagged numbers. 'found' counts flagged
    numbers the attacker correctly picks out. 'wrong_guesses' counts unflagged numbers
    that matched anyway: without the key the attacker's tokens are random, and a random
    token trips a warning-tier Bloom filter about once in 10 lakh tries (the rate those
    filters are sized for). Such a match points at no one, so it is not a find."""
    hit = [idx.lookup(t).decision != "CLEAR" for t in tokens]
    return {"found": sum(hit[:truth]), "wrong_guesses": sum(hit[truth:])}


def run_leak_test(cfg: dict, bundle: bytes, manifest: dict, n_candidates: int = 20_000) -> dict:
    idx = TierIndex.from_bytes(bundle)
    epoch = manifest["epoch"]
    seed, n_acc = cfg["scale"]["seed"], cfg["scale"]["accounts"]
    n_flagged = n_candidates // 4
    flagged = _flagged_mobiles(seed, n_acc, n_flagged)
    on_list = _all_flagged_mobiles(seed, n_acc)
    rng = np.random.default_rng(7)
    n_rand = n_candidates - len(flagged)
    randoms = [f"mob:{a}{b:09d}".encode() for a, b in
               zip(rng.integers(6, 10, 2 * n_rand), rng.integers(0, 10**9, 2 * n_rand))]
    randoms = [x for x in randoms if x not in on_list][:n_rand]      # truly unflagged
    candidates = flagged + randoms
    truth = len(flagged)
    res = {"candidates": len(candidates), "flagged_among_candidates": truth, "epoch": epoch}

    # A. hashed list
    t = time.perf_counter()
    hashed_list = {hashlib.sha256(x).digest() for x in flagged}
    a_hits = sum(hashlib.sha256(x).digest() in hashed_list for x in candidates)
    res["A_hashed_list"] = {"found": a_hits, "of": truth, "seconds": round(time.perf_counter() - t, 3),
                            "what_it_means": "every flagged number recovered"}

    # B. bundle only: best guess at the token function without a key
    t = time.perf_counter()
    guesses = [expand(finalize(x, hash_to_group(x))) for x in candidates]           # 'key = 1'
    guesses2 = [expand(hashlib.sha512(x).digest()) for x in candidates]             # plain hash
    b1, b2 = _score(idx, guesses, truth), _score(idx, guesses2, truth)
    res["B_bundle_only"] = {"found": max(b1["found"], b2["found"]), "of": truth,
                            "wrong_guesses": b1["wrong_guesses"] + b2["wrong_guesses"],
                            "seconds": round(time.perf_counter() - t, 3)}

    # C/D. bundle plus stolen key shares (read from the holders' state files)
    shares = {}
    for h in (1, 2, 3):
        f = Path(cfg["state_dir"]) / f"holder{h}" / f"epoch_{epoch}.json"
        if f.exists():
            shares[h] = bytes.fromhex(json.loads(f.read_text())["share"])
    if 1 in shares:
        t = time.perf_counter()
        toks = [expand(finalize(x, smul(shares[1], hash_to_group(x)))) for x in candidates]
        res["C_bundle_plus_one_share"] = {**_score(idx, toks, truth), "of": truth,
                                          "seconds": round(time.perf_counter() - t, 3)}
    if 1 in shares and 2 in shares:
        t = time.perf_counter()
        k = s_add(s_mul(lagrange_at_zero(1, (1, 2)), shares[1]), s_mul(lagrange_at_zero(2, (1, 2)), shares[2]))
        toks = [expand(finalize(x, smul(k, hash_to_group(x)))) for x in candidates]
        res["D_bundle_plus_two_shares"] = {**_score(idx, toks, truth), "of": truth,
                                           "seconds": round(time.perf_counter() - t, 3),
                                           "what_it_means": "two holders together can rebuild the key; "
                                                            "this is why they must be separate institutions"}
    # E. an OLD bundle after the key change: the old shares are deleted
    res["note_old_epochs"] = ("Holders delete a share once every bank has moved to the next epoch, so a "
                              "bundle stolen earlier cannot be attacked with shares stolen later.")
    return res


if __name__ == "__main__":
    import sys
    from mulesieve import config as cfgmod
    cfg = cfgmod.load(sys.argv[1] if len(sys.argv) > 1 else None)
    sdir = Path(cfg["state_dir"]) / "builder"
    m = json.loads(max(sdir.glob("manifest_*.json"), key=lambda p: int(p.stem.split("_")[1])).read_text())
    b = (sdir / f"bundle_{m['epoch']}.npz").read_bytes()
    print(json.dumps(run_leak_test(cfg, b, m), indent=2))
