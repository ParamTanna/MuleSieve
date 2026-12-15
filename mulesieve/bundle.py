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
        header = dict(self.header)
        header["format"] = FORMAT
        header["epoch"] = self.epoch
        header["blooms"] = {str(c): {"m": bf.m, "k": bf.k, "n": bf.n, "target_fpr": bf.target_fpr,
                                     "slot": self.slots[c]} for c, bf in self.blooms.items()}
        arrays["header"] = np.frombuffer(json.dumps(header, sort_keys=True).encode(), np.uint8)
        buf = io.BytesIO()
        np.savez(buf, **arrays)
        return buf.getvalue()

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
