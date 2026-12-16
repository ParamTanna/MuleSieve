"""The list bundle: everything a bank downloads for one key period ("epoch").

Contents: the Confirmed tier as exact 64-bit tokens with reason codes, one
Bloom filter per (tier, source), the exception list, and the key holders'
public key shares and DKG commitments for this epoch. No identifier appears
in readable or hashed form.

Integrity (DECISIONS.md, D11): the list builder signs a manifest (epoch,
SHA-256 of the bundle, size, time) with Ed25519 (RFC 8032). A bank pins the
builder's public key and refuses any bundle whose signature or digest does not
check out. Without this, anyone who could tamper with the download could
silently unflag mule accounts or flag innocent people.
"""
from __future__ import annotations

import hashlib
import io
import json
import time
import zipfile
from dataclasses import dataclass, field

import numpy as np
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization

from . import dkg
from .filters import BloomFilter, ExactSet, expand, slot_bytes
from .policy import CLEAR, SOURCES, TIER_ACTION, TIER_SOURCES

FORMAT = "mulesieve-bundle/1"


@dataclass
class Lookup:
    decision: str
    tier: str | None
    source_code: int | None
    via: str                      # which structure answered (for the trace)


@dataclass
class TierIndex:
    epoch: int
    confirmed: ExactSet
    blooms: dict[int, BloomFilter]          # source code -> filter
    slots: dict[int, int]                   # source code -> slot in the expanded token
    exceptions: ExactSet
    header: dict = field(default_factory=dict)

    # ------------------------------------------------------------------ lookup
    def lookup(self, token: bytes) -> Lookup:
        e = expand(token)
        reason = self.confirmed.lookup(e)
        if reason is not None:
            return Lookup(TIER_ACTION["confirmed"], "confirmed", reason, "exact 64-bit token set")
        if self.exceptions.lookup(e) is not None:
            return Lookup(CLEAR, None, None, "exception list (known not to be flagged)")
        for tier in ("suspected", "reported"):
            for code in TIER_SOURCES[tier]:
                bf = self.blooms.get(code)
                if bf is not None and bf.contains(slot_bytes(e, self.slots[code])):
                    return Lookup(TIER_ACTION[tier], tier, code, f"Bloom filter ({SOURCES[code].key})")
        return Lookup(CLEAR, None, None, "no match")

    # ----------------------------------------------------------- serialisation
    def to_bytes(self) -> bytes:
        arrays = {
            "confirmed_keys": self.confirmed.keys,
            "confirmed_reasons": self.confirmed.reasons,
            "exception_keys": self.exceptions.keys,
        }
        for code, bf in self.blooms.items():
            arrays[f"bloom_{code}"] = bf.bits
        arrays["header"] = np.frombuffer(json.dumps(self.full_header(), sort_keys=True).encode(), np.uint8)
        return _npz_deterministic(arrays)

    def full_header(self) -> dict:
        header = dict(self.header)
        header["format"] = FORMAT
        header["epoch"] = self.epoch
        header["blooms"] = {str(c): {"m": bf.m, "k": bf.k, "n": bf.n, "target_fpr": bf.target_fpr,
                                     "slot": self.slots[c]} for c, bf in self.blooms.items()}
        return header

    @classmethod
    def from_bytes(cls, data: bytes) -> "TierIndex":
        z = np.load(io.BytesIO(data), allow_pickle=False)
        header = json.loads(bytes(z["header"]).decode())
        if header.get("format") != FORMAT:
            raise ValueError("unknown bundle format")
        blooms, slots = {}, {}
        for c, p in header["blooms"].items():
            code = int(c)
            blooms[code] = BloomFilter(z[f"bloom_{code}"], p["m"], p["k"], p["n"], p["target_fpr"])
            slots[code] = p["slot"]
        return cls(header["epoch"], ExactSet(z["confirmed_keys"], z["confirmed_reasons"]),
                   blooms, slots, ExactSet(z["exception_keys"], np.zeros(len(z["exception_keys"]), np.uint8)),
                   header)

    @property
    def nbytes(self) -> int:
        return (self.confirmed.nbytes + self.exceptions.nbytes
                + sum(bf.nbytes for bf in self.blooms.values()))


def _npz_deterministic(arrays: dict) -> bytes:
    """Same layout np.load reads, but byte-for-byte reproducible: fixed zip
    timestamps and sorted member order. np.savez stamps the current time into
    every member, so two banks serialising the same list would get different
    bytes. Reproducible bytes let a bank rebuild a corrected list from a small
    change file and check it against the builder's signed SHA-256 (D10a)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED, allowZip64=True) as zf:
        for name in sorted(arrays):
            info = zipfile.ZipInfo(name + ".npy", date_time=(1980, 1, 1, 0, 0, 0))
            with zf.open(info, "w", force_zip64=True) as f:
                np.lib.format.write_array(f, np.ascontiguousarray(arrays[name]), allow_pickle=False)
    return buf.getvalue()


# --------------------------------------------------------------------------
# Change files for corrections (DECISIONS.md, D10a)
# --------------------------------------------------------------------------
# A correction changes a handful of entries in a 46 MB list. Instead of every
# bank downloading the whole list again, the builder publishes the exact
# difference between version v and v+1. The bank applies it to its own copy,
# serialises the result and checks it against the SHA-256 in the newly SIGNED
# manifest. The change file itself is not trusted: if anything is wrong with
# it, the hash does not match and the bank downloads the full list instead.

def _in_sorted(x: np.ndarray, sorted_keys: np.ndarray) -> np.ndarray:
    """Membership by binary search. ExactSet keys are sorted, and np.isin on
    20 lakh uint64 keys took 6.8 s against 0.2 s for this."""
    if len(sorted_keys) == 0:
        return np.zeros(len(x), dtype=bool)
    i = np.searchsorted(sorted_keys, x)
    i[i == len(sorted_keys)] = 0
    return sorted_keys[i] == x


def _exact_diff(old: ExactSet, new: ExactSet):
    gone = old.keys[~_in_sorted(old.keys, new.keys)]
    fresh = ~_in_sorted(new.keys, old.keys)
    return gone, new.keys[fresh], new.reasons[fresh]


def make_delta(prev: TierIndex, new: TierIndex) -> bytes | None:
    """Change file from prev to new, or None if the change is structural
    (a different key period or a different set of Bloom filters)."""
    if prev.epoch != new.epoch or set(prev.blooms) != set(new.blooms):
        return None
    arrays = {}
    for name, a, b in (("confirmed", prev.confirmed, new.confirmed), ("exceptions", prev.exceptions, new.exceptions)):
        gone, keys, reasons = _exact_diff(a, b)
        arrays[f"{name}_removed"], arrays[f"{name}_added"], arrays[f"{name}_reasons"] = gone, keys, reasons
    for code in sorted(new.blooms):
        bo, bn = prev.blooms[code], new.blooms[code]
        if bo.m != bn.m or bo.k != bn.k or len(bo.bits) != len(bn.bits):
            return None
        where = np.nonzero(bo.bits != bn.bits)[0].astype(np.uint64)
        arrays[f"bloom_{code}_at"], arrays[f"bloom_{code}_val"] = where, bn.bits[where.astype(np.int64)]
    arrays["header"] = np.frombuffer(json.dumps(new.full_header(), sort_keys=True).encode(), np.uint8)
    return _npz_deterministic(arrays)


def apply_delta(prev: TierIndex, delta: bytes) -> TierIndex:
    """Rebuild the next version from the current one and a change file. The
    caller must still check the result against the signed manifest."""
    z = np.load(io.BytesIO(delta), allow_pickle=False)
    header = json.loads(bytes(z["header"]).decode())

    def patch(old: ExactSet, name: str) -> ExactSet:
        keep = ~_in_sorted(old.keys, np.sort(z[f"{name}_removed"]))
        return ExactSet.build(np.concatenate([old.keys[keep], z[f"{name}_added"]]),
                              np.concatenate([old.reasons[keep], z[f"{name}_reasons"]]))

    blooms = {}
    for code, bf in prev.blooms.items():
        p = header["blooms"][str(code)]
        bits = bf.bits.copy()
        at = z[f"bloom_{code}_at"].astype(np.int64)
        bits[at] = z[f"bloom_{code}_val"]
        blooms[code] = BloomFilter(bits, p["m"], p["k"], p["n"], p["target_fpr"])
    rest = {k: v for k, v in header.items() if k not in ("format", "epoch", "blooms")}
    return TierIndex(prev.epoch, patch(prev.confirmed, "confirmed"), blooms, dict(prev.slots),
                     patch(prev.exceptions, "exceptions"), rest)


# --------------------------------------------------------------------------
# Signing
# --------------------------------------------------------------------------

def new_signing_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def public_key_hex(sk: Ed25519PrivateKey) -> str:
    return sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def private_key_bytes(sk: Ed25519PrivateKey) -> bytes:
    return sk.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                            serialization.NoEncryption())


def load_private_key(raw: bytes) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(raw)


def _manifest_body(m: dict) -> bytes:
    body = {k: m[k] for k in ("format", "epoch", "version", "sha256", "size", "created_at",
                              "public_shares", "commitments")}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def make_manifest(sk: Ed25519PrivateKey, epoch: int, bundle: bytes,
                  public_shares: dict[int, str], commitments: dict[int, tuple[str, str]],
                  version: int = 1) -> dict:
    """`version` counts republications within one epoch (fast corrections)."""
    m = {
        "format": FORMAT,
        "epoch": epoch,
        "version": version,
        "sha256": hashlib.sha256(bundle).hexdigest(),
        "size": len(bundle),
        "created_at": time.time(),
        "public_shares": {str(k): v for k, v in public_shares.items()},
        "commitments": {str(k): list(v) for k, v in commitments.items()},
    }
    m["signature"] = sk.sign(_manifest_body(m)).hex()
    m["builder_public_key"] = public_key_hex(sk)
    return m


class BundleRejected(Exception):
    pass


def verify_manifest(manifest: dict, pinned_builder_key_hex: str) -> None:
    """Signature and DKG checks only, for a partner that does not hold the list (D19)."""
    try:
        pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pinned_builder_key_hex))
        pk.verify(bytes.fromhex(manifest["signature"]), _manifest_body(manifest))
    except Exception as e:
        raise BundleRejected(f"bad signature: {e}") from e
    commitments = {int(k): tuple(v) for k, v in manifest["commitments"].items()}
    for j, Yj in manifest["public_shares"].items():
        if dkg.expected_public_share(int(j), commitments).hex() != Yj:
            raise BundleRejected(f"public share of holder {j} does not match the DKG commitments")


def verify_manifest_and_bundle(manifest: dict, bundle: bytes, pinned_builder_key_hex: str) -> None:
    """Raises BundleRejected unless the manifest is signed by the pinned builder
    key, the bundle matches its digest, and the public key shares are the ones
    the holders' DKG commitments imply."""
    try:
        pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pinned_builder_key_hex))
        pk.verify(bytes.fromhex(manifest["signature"]), _manifest_body(manifest))
    except Exception as e:
        raise BundleRejected(f"bad signature: {e}") from e
    if hashlib.sha256(bundle).hexdigest() != manifest["sha256"] or len(bundle) != manifest["size"]:
        raise BundleRejected("bundle does not match the signed digest")
    commitments = {int(k): tuple(v) for k, v in manifest["commitments"].items()}
    for j, Yj in manifest["public_shares"].items():
        if dkg.expected_public_share(int(j), commitments).hex() != Yj:
            raise BundleRejected(f"public share of holder {j} does not match the DKG commitments")
