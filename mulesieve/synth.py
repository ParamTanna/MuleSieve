"""Synthetic flagged list and payee directory.

We do not have, and should not have, the real Suspect Registry. Everything
here is generated, at the real size: 32.08 lakh flagged accounts (I4C, Rajya
Sabha reply of 22 July 2026), each with 3 identifiers (UPI ID, mobile,
account+IFSC), split 20/30/50 across the Confirmed / Suspected / Reported
tiers (the same assumption as notebooks 03 and 04).

DoT's FRI grades mobile numbers, and the number of graded numbers is not
public. We add FRI-graded mobile numbers equal to 10% of the account count,
split 20/30/50 as Very High / High / Medium. This 10% is an illustrative
assumption, not a published figure.

Generation is deterministic per chunk (seed, chunk number), so every list
build sees exactly the same records and the full list never has to sit in
memory at once: each worker process generates only its own chunk.

All UPI handles use made-up suffixes (@okdemo, @paydemo, ...) and IFSCs start
with 'DEMO', so nothing here can be confused with a real account.
"""
from __future__ import annotations

import numpy as np

from .identifiers import encode

ACCOUNTS_FULL = 3_208_000
FRI_SHARE = 0.10
TIER_SPLIT = (0.2, 0.3, 0.5)                    # confirmed, suspected, reported
ACCOUNT_SOURCES = (1, 3, 5)                     # ncrp_complaint, bank_suspected, registry_reported
FRI_SOURCES = (2, 4, 6)                         # fri_very_high, fri_high, fri_medium
HANDLES = ("okdemo", "paydemo", "ybldemo", "demobank", "upidemo", "axdemo")
CHUNK = 2_000
ALNUM = np.array(list("abcdefghijklmnopqrstuvwxyz0123456789"))
UPPER = np.array(list("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"))

# --------------------------------------------------------------------------
# Hand-made payees for the demo app. Names are fictional.
# --------------------------------------------------------------------------
DEMO_PAYEES = [
    # vpa, mobile, name, source code (None = not flagged), note
    ("kirana.sharma@okdemo", "9812345670", "Sharma Kirana Store", None, "everyday shop, very popular payee"),
    ("rohit.verma@okdemo", "9823456701", "Rohit Verma", None, "friend"),
    ("priya.n@paydemo", "9834567012", "Priya Nair", None, "sister"),
    ("wealthdesk.official@paydemo", "9845670123", "Wealth Desk Official", 1,
     "fake investment scheme; linked to NCRP complaints"),
    ("cbi.verification@ybldemo", "9856701234", "Verification Cell", 1,
     "'digital arrest' scam account"),
    ("quickloans.help@ybldemo", "9867012345", "Quick Loans Help", 3,
     "flagged by its own bank as a suspected mule"),
    ("parcel.refund@demobank", "9878123456", "Parcel Refund Desk", 5,
     "reported, not yet linked to a complaint"),
    ("anil.traders@okdemo", "9889234567", "Anil Traders", 1,
     "a shopkeeper wrongly flagged (the correction demo)"),
    (None, "9123456780", "Unknown (mobile number)", 2, "mobile graded FRI Very High"),
    (None, "9988776655", "Unknown (mobile number)", 6, "mobile graded FRI Medium"),
]
DEMO_ACCOUNTS = {  # IFSC:account for some demo payees, so IMPS-style checks work too
    "wealthdesk.official@paydemo": "DEMO0PAY001:50100012345678",
    "anil.traders@okdemo": "DEMO0OKD002:30200098765432",
}


def demo_records() -> list[tuple[bytes, int]]:
    out = []
    for vpa, mob, _name, src, _note in DEMO_PAYEES:
        if src is None:
            continue
        if src in FRI_SOURCES:
            out.append((encode("mob", mob), src))
            continue
        out.append((encode("vpa", vpa), src))
        out.append((encode("mob", mob), src))
        if vpa in DEMO_ACCOUNTS:
            out.append((encode("acc", DEMO_ACCOUNTS[vpa]), src))
    return out


def directory() -> dict[str, dict]:
    """Validate Address stand-in: what the payer's app learns about a payee."""
    d = {}
    for vpa, mob, name, _src, note in DEMO_PAYEES:
        entry = {"name": name, "vpa": vpa, "mobile": mob, "note": note}
        if vpa:
            d[vpa] = entry
        d[mob] = entry
        if vpa in DEMO_ACCOUNTS:
            d[DEMO_ACCOUNTS[vpa]] = entry
    return d


# --------------------------------------------------------------------------
# Bulk synthetic records
# --------------------------------------------------------------------------

def _rand_str(rng, n, length, alphabet=ALNUM):
    return ["".join(row) for row in alphabet[rng.integers(0, len(alphabet), size=(n, length))]]


def _rand_mobiles(rng, n):
    first = rng.integers(6, 10, size=n)
    rest = rng.integers(0, 10**9, size=n)
    return [f"{a}{b:09d}" for a, b in zip(first, rest)]


def _tier_index(u: np.ndarray) -> np.ndarray:
    c = np.cumsum(TIER_SPLIT)
    return np.searchsorted(c, u, side="right").clip(0, 2)


def n_chunks(n_accounts: int) -> int:
    return -(-n_accounts // CHUNK)


def account_chunk(seed: int, chunk_no: int, n_accounts: int) -> list[tuple[bytes, int]]:
    """Records (identifier bytes, source code) for accounts in this chunk."""
    a0 = chunk_no * CHUNK
    n = min(CHUNK, n_accounts - a0)
    if n <= 0:
        return []
    rng = np.random.default_rng([seed, 1, chunk_no])
    tiers = _tier_index(rng.random(n))
    handles = rng.integers(0, len(HANDLES), size=n)
    names = _rand_str(rng, n, 10)
    mobs = _rand_mobiles(rng, n)
    banks = _rand_str(rng, n, 6, UPPER)
    accts = rng.integers(10**10, 10**15, size=n)
    out = []
    for i in range(n):
        src = ACCOUNT_SOURCES[tiers[i]]
        out.append((f"vpa:{names[i]}.{a0 + i}@{HANDLES[handles[i]]}".encode(), src))
        out.append((f"mob:{mobs[i]}".encode(), src))
        out.append((f"acc:DEMO0{banks[i]}:{accts[i]}".encode(), src))
    return out


def fri_chunk(seed: int, chunk_no: int, n_fri: int) -> list[tuple[bytes, int]]:
    a0 = chunk_no * CHUNK
    n = min(CHUNK, n_fri - a0)
    if n <= 0:
        return []
    rng = np.random.default_rng([seed, 2, chunk_no])
    tiers = _tier_index(rng.random(n))
    return [(f"mob:{m}".encode(), FRI_SOURCES[t]) for m, t in zip(_rand_mobiles(rng, n), tiers)]


def popular_chunk(seed: int, chunk_no: int, n_popular: int) -> list[bytes]:
    """The most-paid genuine payees (merchants), used to build the exception list."""
    a0 = chunk_no * CHUNK
    n = min(CHUNK, n_popular - a0)
    if n <= 0:
        return []
    rng = np.random.default_rng([seed, 3, chunk_no])
    names = _rand_str(rng, n, 8)
    out = [f"vpa:merchant.{names[i]}.{a0 + i}@{HANDLES[i % len(HANDLES)]}".encode() for i in range(n)]
    if chunk_no == 0:
        out[0] = encode("vpa", "kirana.sharma@okdemo")
    return out
