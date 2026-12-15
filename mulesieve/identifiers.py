"""Turning a payee identifier into the exact bytes that get tokenised.

Two rules, both needed for screening to work at all:

1. Normalise. "Ramesh@OkDemo " and "ramesh@okdemo" are the same UPI ID, and
   "+91 98765 43210" and "9876543210" are the same mobile number. If the list
   builder and the bank normalised differently, a flagged payee would get a
   different token at the bank and slip through.
2. Separate the kinds. The bytes are prefixed with the kind ("vpa:", "mob:",
   "acc:"), so a mobile number can never collide with an account number that
   happens to have the same digits.

Which identifiers are checked where (see DECISIONS.md, D3): in UPI the payer's
side learns the payee's VPA and, for numeric UPI IDs, the number, at the
Validate Address step, but not the account number. So UPI screening uses VPA
and mobile; account+IFSC is for IMPS and NEFT, where the payer types them.
"""
from __future__ import annotations

import re

KINDS = ("vpa", "mob", "acc")

_VPA_RE = re.compile(r"^[a-z0-9.\-_]{2,256}@[a-z0-9.\-]{2,64}$")
_IFSC_RE = re.compile(r"^[A-Z]{4}0[A-Z0-9]{6}$")


def normalise_vpa(v: str) -> str:
    v = v.strip().lower()
    if not _VPA_RE.match(v):
        raise ValueError(f"not a valid UPI ID: {v!r}")
    return v


def normalise_mobile(m: str) -> str:
    digits = re.sub(r"\D", "", m)
    if len(digits) == 12 and digits.startswith("91"):
        digits = digits[2:]
    elif len(digits) == 11 and digits.startswith("0"):
        digits = digits[1:]
    if len(digits) != 10 or digits[0] not in "6789":
        raise ValueError(f"not a valid Indian mobile number: {m!r}")
    return digits


def normalise_account(ifsc: str, account: str) -> str:
    ifsc = ifsc.strip().upper()
    if not _IFSC_RE.match(ifsc):
        raise ValueError(f"not a valid IFSC: {ifsc!r}")
    acct = re.sub(r"\s", "", account)
    if not acct.isdigit() or not 6 <= len(acct) <= 20:
        raise ValueError("account number must be 6 to 20 digits")
    return f"{ifsc}:{acct}"


def encode(kind: str, value: str) -> bytes:
    """Canonical bytes for one identifier. `value` for 'acc' is 'IFSC:ACCOUNT'."""
    if kind == "vpa":
        v = normalise_vpa(value)
    elif kind == "mob":
        v = normalise_mobile(value)
    elif kind == "acc":
        ifsc, _, acct = value.partition(":")
        v = normalise_account(ifsc, acct)
    else:
        raise ValueError(f"unknown identifier kind {kind!r}")
    return f"{kind}:{v}".encode()


def mobile_from_vpa(vpa: str) -> str | None:
    """A numeric UPI ID like 9876543210@okdemo also identifies the mobile number."""
    local = vpa.split("@", 1)[0]
    try:
        return normalise_mobile(local)
    except ValueError:
        return None
