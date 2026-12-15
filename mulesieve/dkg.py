"""Distributed key generation (DKG) for the 2-of-3 key, so that the whole key
never exists anywhere, not even at the start.

Notebook 02 used a dealer: one party made the key k and split it. That party
could keep a copy of k. Here each of the three key holders acts as a dealer of
a random contribution, and the final key is the sum of the contributions:

  holder i picks f_i(z) = a_i0 + a_i1*z           (degree 1, so threshold 2)
  holder i publishes commitments C_i0 = a_i0*G, C_i1 = a_i1*G   (Feldman VSS)
  holder i sends f_i(j) privately to holder j
  holder j checks f_i(j)*G == C_i0 + j*C_i1     (rejects a cheating dealer)
  holder j's share is s_j = sum_i f_i(j)
  the key is k = sum_i a_i0, which nobody ever computes.

This is the "Joint-Feldman" DKG (Pedersen, EUROCRYPT 1991). Gennaro, Jarecki,
Krawczyk and Rabin (EUROCRYPT 1999; J. Cryptology 2007) showed that a
cheating holder can bias the distribution of the public key in this scheme.
That matters for signatures and encryption keys whose public key is used
directly; for MuleSieve it would at most let one holder nudge which random
key gets used, which does not reveal any token. A production deployment
would still use their fixed protocol (Pedersen-VSS commitments in a first
round); we note this as future work rather than claim it.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .oprf import padd, s_add, s_mul, s_random, scalar, smul, smul_base

HOLDERS = (1, 2, 3)


@dataclass
class Dealing:
    """What dealer i produces in one key ceremony."""
    dealer: int
    commitments: tuple[str, str]            # hex of C_i0, C_i1 (public)
    shares: dict[int, str]                  # recipient j -> hex f_i(j) (private, sent to j only)


def deal(dealer: int, holders=HOLDERS) -> Dealing:
    a0, a1 = s_random(), s_random()
    C0, C1 = smul_base(a0), smul_base(a1)
    shares = {j: s_add(a0, s_mul(a1, scalar(j))).hex() for j in holders}
    return Dealing(dealer, (C0.hex(), C1.hex()), shares)


def verify_received_share(j: int, share_hex: str, commitments: tuple[str, str]) -> bool:
    C0, C1 = (bytes.fromhex(c) for c in commitments)
    lhs = smul_base(bytes.fromhex(share_hex))
    rhs = padd(C0, smul(scalar(j), C1))
    return lhs == rhs


@dataclass
class HolderKeyState:
    """What holder j keeps after a ceremony."""
    holder: int
    epoch: int
    share: bytes                     # s_j, secret
    public_share: bytes              # Y_j = s_j*G, published
    group_public_key: bytes          # Y = sum C_i0, published
    all_commitments: dict[int, tuple[str, str]] = field(default_factory=dict)


def finish(j: int, epoch: int, received: dict[int, str],
           commitments: dict[int, tuple[str, str]]) -> HolderKeyState:
    """Holder j combines the shares it received from every dealer (itself included)."""
    if set(received) != set(commitments):
        raise ValueError("missing dealings")
    s = scalar(0)
    for i, sh in received.items():
        if not verify_received_share(j, sh, commitments[i]):
            raise ValueError(f"dealer {i} sent holder {j} a share that does not match its commitment")
        s = s_add(s, bytes.fromhex(sh))
    Y = None
    for i in sorted(commitments):
        C0 = bytes.fromhex(commitments[i][0])
        Y = C0 if Y is None else padd(Y, C0)
    return HolderKeyState(j, epoch, s, smul_base(s), Y, dict(commitments))


def expected_public_share(j: int, commitments: dict[int, tuple[str, str]]) -> bytes:
    """Anyone can compute Y_j from the public commitments alone. Banks use this
    to check that the public shares in a list bundle are the real ones."""
    acc = None
    for i in sorted(commitments):
        C0, C1 = (bytes.fromhex(c) for c in commitments[i])
        term = padd(C0, smul(scalar(j), C1))
        acc = term if acc is None else padd(acc, term)
    return acc
