"""Verifiable OPRF of RFC 9497 (VOPRF mode, ristretto255-SHA512), plus the
2-of-3 threshold form used by MuleSieve.

Why the verifiable mode and not the plain OPRF of notebook 02:
a key holder that is hacked or careless could return a wrong value. The bank
would then compute a token that matches nothing, and every payee would look
clean, so mule payments would go through without anyone noticing. In VOPRF
mode each holder attaches a short proof (a DLEQ proof, RFC 9497 section 2.2)
that it used the key share it committed to. The bank checks the proof before
using the answer.

Everything here is checked against the RFC 9497 Appendix A.1 test vectors in
tests/test_oprf.py.
"""
from __future__ import annotations

import hashlib
from functools import lru_cache
from typing import Iterable, Sequence

from rbcl import (
    crypto_core_ristretto255_add as _padd,
    crypto_core_ristretto255_from_hash as _from_hash,
    crypto_core_ristretto255_is_valid_point as _is_valid_point,
    crypto_core_ristretto255_scalar_add as s_add,
    crypto_core_ristretto255_scalar_invert as s_inv,
    crypto_core_ristretto255_scalar_mul as s_mul,
    crypto_core_ristretto255_scalar_random as s_random,
    crypto_core_ristretto255_scalar_reduce as s_reduce,
    crypto_core_ristretto255_scalar_sub as s_sub,
    crypto_scalarmult_ristretto255 as _smul,
    crypto_scalarmult_ristretto255_base as _smul_base,
)

MODE_OPRF = 0x00
MODE_VOPRF = 0x01
SUITE = b"ristretto255-SHA512"


def context_string(mode: int) -> bytes:
    return b"OPRFV1-" + bytes([mode]) + b"-" + SUITE


CTX_OPRF = context_string(MODE_OPRF)
CTX_VOPRF = context_string(MODE_VOPRF)

GENERATOR = _smul_base(s_reduce((1).to_bytes(64, "little")))


# --------------------------------------------------------------------------
# Group helpers
# --------------------------------------------------------------------------

def scalar(i: int) -> bytes:
    """Integer -> scalar mod the group order (little-endian, 32 bytes)."""
    return s_reduce((i % (1 << 512)).to_bytes(64, "little"))


def smul(k: bytes, P: bytes) -> bytes:
    return _smul(k, P)


def smul_base(k: bytes) -> bytes:
    return _smul_base(k)


def padd(P: bytes, Q: bytes) -> bytes:
    return _padd(P, Q)


IDENTITY = bytes(32)


def is_valid_point(P: bytes) -> bool:
    """A canonical ristretto255 encoding that is not the identity element.
    RFC 9497 (section 2.1, DeserializeElement) requires rejecting the identity:
    k * identity is the identity for every key, so it carries no information
    and a holder should refuse it instead of failing deeper down."""
    return len(P) == 32 and P != IDENTITY and bool(_is_valid_point(P))


def s_neg(a: bytes) -> bytes:
    return s_sub(scalar(0), a)


def i2osp2(n: int) -> bytes:
    return n.to_bytes(2, "big")


def expand_message_xmd(msg: bytes, dst: bytes, n: int) -> bytes:
    """RFC 9380 expand_message_xmd with SHA-512 (b_in_bytes=64, r_in_bytes=128)."""
    H = hashlib.sha512
    ell = -(-n // 64)
    dst_prime = dst + bytes([len(dst)])
    b0 = H(bytes(128) + msg + n.to_bytes(2, "big") + b"\x00" + dst_prime).digest()
    bi = H(b0 + b"\x01" + dst_prime).digest()
    out = bi
    for i in range(2, ell + 1):
        bi = H(bytes(x ^ y for x, y in zip(b0, bi)) + bytes([i]) + dst_prime).digest()
        out += bi
    return out[:n]


def hash_to_group(x: bytes, ctx: bytes = CTX_VOPRF) -> bytes:
    return _from_hash(expand_message_xmd(x, b"HashToGroup-" + ctx, 64))


def hash_to_scalar(x: bytes, ctx: bytes = CTX_VOPRF) -> bytes:
    return s_reduce(expand_message_xmd(x, b"HashToScalar-" + ctx, 64))


def finalize(x: bytes, unblinded: bytes) -> bytes:
    """RFC 9497 Finalize: the 64-byte PRF output (the 'token' source)."""
    return hashlib.sha512(i2osp2(len(x)) + x + i2osp2(len(unblinded)) + unblinded
                          + b"Finalize").digest()


# --------------------------------------------------------------------------
# Client side
# --------------------------------------------------------------------------

def blind(x: bytes, r: bytes | None = None, ctx: bytes = CTX_VOPRF) -> tuple[bytes, bytes]:
    """Returns (blind scalar r, blinded element r*H(x))."""
    r = r or s_random()
    return r, smul(r, hash_to_group(x, ctx))


# --------------------------------------------------------------------------
# DLEQ proofs (RFC 9497 section 2.2), batched
# --------------------------------------------------------------------------

def _composites(B: bytes, C: Sequence[bytes], D: Sequence[bytes] | None,
                k: bytes | None, ctx: bytes) -> tuple[bytes, bytes]:
    seed_dst = b"Seed-" + ctx
    seed = hashlib.sha512(i2osp2(len(B)) + B + i2osp2(len(seed_dst)) + seed_dst).digest()
    M = Z = None
    for i, Ci in enumerate(C):
        Di = D[i]
        t = (i2osp2(len(seed)) + seed + i2osp2(i) + i2osp2(len(Ci)) + Ci
             + i2osp2(len(Di)) + Di + b"Composite")
        di = hash_to_scalar(t, ctx)
        m_term = smul(di, Ci)
        M = m_term if M is None else padd(m_term, M)
        if k is None:
            z_term = smul(di, Di)
            Z = z_term if Z is None else padd(z_term, Z)
    if k is not None:
        Z = smul(k, M)
    return M, Z


def _challenge(B: bytes, M: bytes, Z: bytes, t2: bytes, t3: bytes, ctx: bytes) -> bytes:
    t = b"".join(i2osp2(len(e)) + e for e in (B, M, Z, t2, t3)) + b"Challenge"
    return hash_to_scalar(t, ctx)


def generate_proof(k: bytes, A: bytes, B: bytes, C: Sequence[bytes], D: Sequence[bytes],
                   r: bytes | None = None, ctx: bytes = CTX_VOPRF) -> bytes:
    """Proof that k*A == B and k*C[i] == D[i] for all i. Returns c || s (64 bytes)."""
    M, Z = _composites(B, C, D, k, ctx)
    r = r or s_random()
    t2 = smul(r, A)
    t3 = smul(r, M)
    c = _challenge(B, M, Z, t2, t3, ctx)
    s = s_sub(r, s_mul(c, k))
    return c + s


def verify_proof(A: bytes, B: bytes, C: Sequence[bytes], D: Sequence[bytes], proof: bytes,
                 ctx: bytes = CTX_VOPRF) -> bool:
    if len(proof) != 64:
        return False
    c, s = proof[:32], proof[32:]
    try:
        M, Z = _composites(B, C, D, None, ctx)
        t2 = padd(smul(s, A), smul(c, B))
        t3 = padd(smul(s, M), smul(c, Z))
    except Exception:          # invalid encodings or identity results
        return False
    return _challenge(B, M, Z, t2, t3, ctx) == c


# --------------------------------------------------------------------------
# Server side (one key holder, holding one share k_i with public share Y_i)
# --------------------------------------------------------------------------

def blind_evaluate_batch(k: bytes, Y: bytes, blinded: Sequence[bytes],
                         with_proof: bool = True) -> tuple[list[bytes], bytes | None]:
    """Evaluate a batch and attach ONE batched DLEQ proof for the whole batch."""
    for Bi in blinded:
        if not is_valid_point(Bi):
            raise ValueError("invalid blinded element")
    evaluated = [smul(k, Bi) for Bi in blinded]
    proof = generate_proof(k, GENERATOR, Y, blinded, evaluated) if with_proof else None
    return evaluated, proof


# --------------------------------------------------------------------------
# Threshold combination (2-of-3 Shamir shares, Jarecki et al. ACNS 2017)
# --------------------------------------------------------------------------

@lru_cache(maxsize=None)
def lagrange_at_zero(i: int, S: tuple[int, ...]) -> bytes:
    num, den = scalar(1), scalar(1)
    for j in S:
        if j != i:
            num = s_mul(num, scalar(j))
            den = s_mul(den, s_sub(scalar(j), scalar(i)))
    return s_mul(num, s_inv(den))


def combine_and_finalize(x: bytes, r: bytes, partials: dict[int, bytes]) -> bytes:
    """Token for input x from the partial evaluations of any 2 holders.

    The blind's inverse is folded into the Lagrange coefficients, so this is
    one scalar multiplication per holder instead of one per holder plus one.
    """
    S = tuple(sorted(partials))
    r_inv = s_inv(r)
    acc = None
    for i in S:
        term = smul(s_mul(lagrange_at_zero(i, S), r_inv), partials[i])
        acc = term if acc is None else padd(acc, term)
    return finalize(x, acc)


def combine_public_shares(Y: dict[int, bytes]) -> bytes:
    """Group public key from any 2 public shares (for consistency checks)."""
    S = tuple(sorted(Y))
    acc = None
    for i in S:
        term = smul(lagrange_at_zero(i, S), Y[i])
        acc = term if acc is None else padd(acc, term)
    return acc


def evaluate_direct(k: bytes, x: bytes, ctx: bytes = CTX_VOPRF) -> bytes:
    """Unblinded PRF with the whole key. Only used in tests: in MuleSieve the
    whole key never exists in one place."""
    return finalize(x, smul(k, hash_to_group(x, ctx)))


__all__ = [
    "blind", "blind_evaluate_batch", "combine_and_finalize", "combine_public_shares",
    "evaluate_direct", "finalize", "generate_proof", "verify_proof", "hash_to_group",
    "hash_to_scalar", "lagrange_at_zero", "scalar", "smul", "smul_base", "padd",
    "s_add", "s_sub", "s_mul", "s_inv", "s_random", "s_neg", "GENERATOR", "CTX_OPRF",
    "CTX_VOPRF", "is_valid_point",
]
