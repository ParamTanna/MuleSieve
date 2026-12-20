"""Attacks on MuleSieve, one test each, all in one place.

SECURITY.md has a table from each threat to the test that covers it. These
tests are fast (no services started as separate processes): the key holder
runs in-process through FastAPI's test client, and the list is a small one
built in memory. The slower end-to-end versions of some of these attacks are
in tests/test_system.py.

Run:  python -m pytest -q tests/test_adversarial.py
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import zipfile

import numpy as np
import pytest
from fastapi.testclient import TestClient

from mulesieve import dkg
from mulesieve.builder import BLOOM_SLOT, build_index
from mulesieve.bundle import (BundleRejected, TierIndex, make_manifest, new_signing_key, public_key_hex,
                              verify_manifest, verify_manifest_and_bundle)
from mulesieve.filters import expand
from mulesieve.identifiers import encode
from mulesieve.oprf import (GENERATOR, IDENTITY, blind, blind_evaluate_batch, combine_and_finalize,
                            finalize, hash_to_group, s_random, smul, smul_base,
                            verify_proof)


# --------------------------------------------------------------------------
# Shared set-up: one key ceremony and one small signed list
# --------------------------------------------------------------------------

def ceremony(epoch=1):
    dealings = {i: dkg.deal(i) for i in dkg.HOLDERS}
    commitments = {i: d.commitments for i, d in dealings.items()}
    states = {j: dkg.finish(j, epoch, {i: dealings[i].shares[j] for i in dkg.HOLDERS}, commitments)
              for j in dkg.HOLDERS}
    return dealings, commitments, states


@pytest.fixture(scope="module")
def key():
    _, commitments, states = ceremony()
    pubs = {j: st.public_share.hex() for j, st in states.items()}
    return {"commitments": commitments, "states": states, "pubs": pubs}


@pytest.fixture(scope="module")
def signed_list(key):
    rng = np.random.default_rng(3)
    n = 3000
    src = rng.choice(np.array([1, 2, 3, 4, 5, 6], np.uint8), n)
    toks = [expand(os.urandom(64)) for _ in range(n)]
    rows = []
    for t, s in zip(toks, src):
        slot = t[8 + 16 * BLOOM_SLOT[s]: 24 + 16 * BLOOM_SLOT[s]] if s in BLOOM_SLOT else bytes(16)
        rows.append(t[0:8] + slot)
    rec = np.frombuffer(b"".join(rows), np.uint8).reshape(-1, 24)
    pop = np.frombuffer(b"".join(expand(os.urandom(64)) for _ in range(500)), np.uint8).reshape(-1, 120)
    idx, _ = build_index(1, src, rec, pop)
    bundle = idx.to_bytes()
    sk = new_signing_key()
    manifest = make_manifest(sk, 1, bundle, key["pubs"], key["commitments"], version=1)
    return {"bundle": bundle, "manifest": manifest, "pinned": public_key_hex(sk), "sk": sk}


# --------------------------------------------------------------------------
# A key holder that lies or is careless (D4)
# --------------------------------------------------------------------------

def test_holder_cannot_pass_off_another_holders_answer(key):
    """Holder 3 answers correctly with its own share, but claims to be holder 2.
    The proof is checked against holder 2's public share, so it fails."""
    st = key["states"]
    _, B = blind(b"vpa:victim@okdemo")
    Z3, proof3 = blind_evaluate_batch(st[3].share, st[3].public_share, [B])
    assert verify_proof(GENERATOR, st[3].public_share, [B], Z3, proof3)
    assert not verify_proof(GENERATOR, st[2].public_share, [B], Z3, proof3)


def test_holder_cannot_swap_answers_inside_a_batch(key):
    """One batched proof covers every point. Swapping two correct answers (so the
    bank finishes the wrong payee's token) breaks the proof."""
    st = key["states"][1]
    B = [blind(x)[1] for x in (b"vpa:a@okdemo", b"vpa:b@okdemo", b"vpa:c@okdemo")]
    Z, proof = blind_evaluate_batch(st.share, st.public_share, B)
    assert verify_proof(GENERATOR, st.public_share, B, Z, proof)
    assert not verify_proof(GENERATOR, st.public_share, B, [Z[1], Z[0], Z[2]], proof)
    assert not verify_proof(GENERATOR, st.public_share, B, Z[:2], proof)


def test_garbage_proofs_and_points_are_refused(key):
    st = key["states"][1]
    _, B = blind(b"mob:9876543210")
    Z, proof = blind_evaluate_batch(st.share, st.public_share, [B])
    for bad in (b"", proof[:63], proof + b"\x00", os.urandom(64), bytes(64)):
        assert not verify_proof(GENERATOR, st.public_share, [B], Z, bad)
    for bad_Z in (IDENTITY, b"\xff" * 32, B):
        assert not verify_proof(GENERATOR, st.public_share, [B], [bad_Z], proof)


def test_holder_refuses_the_identity_and_bad_encodings(key):
    """A client that sends the identity element would get the identity back for
    every key (RFC 9497 requires refusing it). Bad encodings are refused too."""
    st = key["states"][1]
    for bad in (IDENTITY, b"\xff" * 32, os.urandom(31), b"\x01" + bytes(31)):
        with pytest.raises(ValueError):
            blind_evaluate_batch(st.share, st.public_share, [bad])


# --------------------------------------------------------------------------
# What one key share is worth on its own (D2, D14)
# --------------------------------------------------------------------------

def test_one_share_does_not_make_tokens(key):
    """An attacker with one holder's share and the list tries to make tokens.
    Every way of using one share gives values unrelated to the real tokens."""
    st = key["states"]
    x = b"mob:9856701234"
    r, B = blind(x)
    real = combine_and_finalize(x, r, {1: smul(st[1].share, B), 2: smul(st[2].share, B)})
    for j in dkg.HOLDERS:
        one = finalize(x, smul(st[j].share, hash_to_group(x)))
        assert one != real
    # Two shares, combined properly, do give the real token: the honest limit (D14).
    r2, B2 = blind(x)
    assert combine_and_finalize(x, r2, {2: smul(st[2].share, B2), 3: smul(st[3].share, B2)}) == real


def test_blinded_points_do_not_repeat(key):
    """The same payee blinded twice gives unrelated points, so a holder cannot
    tell that two lookups were for the same payee (RFC 9497 section 7.1)."""
    x = b"vpa:same.payee@okdemo"
    points = {blind(x)[1] for _ in range(50)}
    assert len(points) == 50
    assert hash_to_group(x) not in points


def test_old_key_period_tokens_are_useless(key):
    """After a key change, tokens from a stolen old list match nothing new."""
    _, _, new = ceremony(epoch=2)
    x = b"mob:9856701234"
    st = key["states"]
    r, B = blind(x)
    old_tok = combine_and_finalize(x, r, {1: smul(st[1].share, B), 2: smul(st[2].share, B)})
    new_tok = combine_and_finalize(x, r, {1: smul(new[1].share, B), 2: smul(new[2].share, B)})
    assert old_tok != new_tok


# --------------------------------------------------------------------------
# Key ceremony (D2)
# --------------------------------------------------------------------------

def test_ceremony_needs_every_dealer():
    dealings = {i: dkg.deal(i) for i in dkg.HOLDERS}
    commitments = {i: d.commitments for i, d in dealings.items()}
    with pytest.raises(ValueError, match="missing"):
        dkg.finish(1, 1, {i: dealings[i].shares[1] for i in (1, 2)}, commitments)


def test_ceremony_catches_a_dealer_who_lies_about_its_commitment():
    """Dealer 2 sends holder 1 a share made from one polynomial but publishes the
    commitment of another. Holder 1 refuses to finish."""
    dealings = {i: dkg.deal(i) for i in dkg.HOLDERS}
    commitments = {i: d.commitments for i, d in dealings.items()}
    commitments[2] = dkg.deal(2).commitments
    with pytest.raises(ValueError, match="dealer 2"):
        dkg.finish(1, 1, {i: dealings[i].shares[1] for i in dkg.HOLDERS}, commitments)


# --------------------------------------------------------------------------
# The list a bank downloads (D11, D10a)
# --------------------------------------------------------------------------

def test_signed_list_loads(signed_list):
    verify_manifest_and_bundle(signed_list["manifest"], signed_list["bundle"], signed_list["pinned"])


def test_list_signed_by_someone_else_is_refused(signed_list, key):
    other = new_signing_key()
    m = make_manifest(other, 1, signed_list["bundle"], key["pubs"], key["commitments"])
    with pytest.raises(BundleRejected, match="signature"):
        verify_manifest_and_bundle(m, signed_list["bundle"], signed_list["pinned"])


def test_changed_manifest_field_breaks_the_signature(signed_list):
    for field, value in (("version", 99), ("epoch", 7), ("sha256", "00" * 32), ("size", 1)):
        m = dict(signed_list["manifest"], **{field: value})
        with pytest.raises(BundleRejected, match="signature"):
            verify_manifest_and_bundle(m, signed_list["bundle"], signed_list["pinned"])


def test_one_changed_byte_in_the_list_is_refused(signed_list):
    b = bytearray(signed_list["bundle"])
    b[len(b) // 2] ^= 1
    with pytest.raises(BundleRejected, match="digest"):
        verify_manifest_and_bundle(signed_list["manifest"], bytes(b), signed_list["pinned"])


def test_fake_holder_key_in_a_signed_list_is_refused(signed_list, key):
    """Even a validly signed list cannot name a public share that the holders'
    DKG commitments do not imply. Otherwise whoever signs lists could point banks
    at a fake holder whose answers would pass the proof check."""
    pubs = dict(key["pubs"])
    pubs[2] = smul_base(s_random()).hex()
    m = make_manifest(signed_list["sk"], 1, signed_list["bundle"], pubs, key["commitments"])
    with pytest.raises(BundleRejected, match="holder 2"):
        verify_manifest_and_bundle(m, signed_list["bundle"], signed_list["pinned"])
    with pytest.raises(BundleRejected, match="holder 2"):
        verify_manifest(m, signed_list["pinned"])          # the overseas firm's check (D19)


def test_list_file_cannot_carry_pickled_code():
    """The list format is NumPy arrays in a zip. Loading never unpickles, so a
    list file cannot run code on the bank's machine (checked before the signature
    would even matter)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        with zf.open("header.npy", "w") as f:
            np.lib.format.write_array(f, np.array([{"x": 1}], dtype=object), allow_pickle=True)
    with pytest.raises(ValueError):
        TierIndex.from_bytes(buf.getvalue())


# --------------------------------------------------------------------------
# Evasion by spelling (D3)
# --------------------------------------------------------------------------

def test_respelling_a_payee_does_not_dodge_screening():
    """A scammer who writes the same payee differently gets the same bytes, so
    the same token. Different kinds of identifier never collide."""
    assert encode("vpa", " Mule.Account@OkDemo ") == encode("vpa", "mule.account@okdemo")
    for m in ("+91 98567 01234", "098567-01234", "919856701234", "9856701234"):
        assert encode("mob", m) == b"mob:9856701234"
    assert encode("acc", "hdfc0001234:0012 3456 789") == encode("acc", "HDFC0001234:00123456789")
    assert encode("mob", "9856701234") != encode("acc", "HDFC0001234:9856701234")
    for kind, bad in (("vpa", "no-at-sign"), ("mob", "12345"), ("acc", "BAD:123"), ("pan", "ABCDE1234F")):
        with pytest.raises(ValueError):
            encode(kind, bad)


# --------------------------------------------------------------------------
# The key holder service (D4, D12, D18)
# --------------------------------------------------------------------------

KEYS = {"bank": "k-bank", "small": "k-small", "switch": "k-switch", "builder": "k-builder"}


@pytest.fixture()
def holder(tmp_path, monkeypatch, key):
    from services.keyholder import build_app
    monkeypatch.delenv("MULESIEVE_STATE", raising=False)
    st = key["states"][1]
    d = tmp_path / "holder1"
    d.mkdir()
    (d / "epoch_1.json").write_text(json.dumps({
        "holder": 1, "epoch": 1, "share": st.share.hex(), "public_share": st.public_share.hex(),
        "group_public_key": st.group_public_key.hex(),
        "commitments": {str(k): list(v) for k, v in st.all_commitments.items()}}))
    cfg = {
        "state_dir": str(tmp_path), "admin_secret": "admin", "holder_peer_secret": "peer",
        "holders": {str(j): {"name": f"holder {j}", "url": f"http://127.0.0.1:{19000 + j}"} for j in (1, 2, 3)},
        "clients": {
            KEYS["bank"]: {"id": "BANK", "role": "bank", "capacity": 1000, "refill_per_sec": 0},
            KEYS["small"]: {"id": "SMALL", "role": "bank", "capacity": 5, "refill_per_sec": 0},
            KEYS["switch"]: {"id": "SWITCH", "role": "switch", "capacity": 0, "refill_per_sec": 0},
            KEYS["builder"]: {"id": "BUILDER", "role": "builder", "capacity": 10_000, "refill_per_sec": 0},
        },
    }
    with TestClient(build_app(cfg, 1)) as c:
        c.public_share = st.public_share
        c.state_dir = d
        yield c


def evaluate(c, who, points, epoch=1, refs=None):
    body = {"epoch": epoch, "elements": [p.hex() for p in points]}
    if refs is not None:
        body["refs"] = refs
    return c.post("/v1/evaluate", headers={"authorization": f"Bearer {KEYS.get(who, who)}"}, json=body)


def allowed(c, client="BANK"):
    return c.get("/metrics").json()["metering"][client]


def test_holder_answers_with_a_proof_that_checks(holder):
    B = [blind(b"vpa:someone@okdemo")[1]]
    r = evaluate(holder, "bank", B)
    assert r.status_code == 200
    d = r.json()
    assert verify_proof(GENERATOR, holder.public_share, B,
                        [bytes.fromhex(z) for z in d["evaluated"]], bytes.fromhex(d["proof"]))


def test_unknown_callers_and_wrong_roles_are_refused(holder):
    B = [blind(b"vpa:someone@okdemo")[1]]
    assert evaluate(holder, "not-a-client", B).status_code == 401
    assert evaluate(holder, "switch", B).status_code == 403            # the switch may not evaluate
    r = holder.post("/v1/payment-sent", headers={"authorization": f"Bearer {KEYS['bank']}"},
                    json={"refs": ["00" * 16]})
    assert r.status_code == 403                                          # a bank may not report payments
    for path, body in (("/admin/retire", {"epoch": 1}), ("/admin/down", {"down": True}),
                       ("/dkg/deal", {"epoch": 9}), ("/dkg/finish", {"epoch": 9, "commitments": {}}),
                       ("/dkg/receive", {"epoch": 9, "dealer": 2, "share": "00", "commitments": []})):
        for who in ("", "Bearer " + KEYS["bank"], "Bearer " + KEYS["builder"]):
            assert holder.post(path, headers={"authorization": who}, json=body).status_code == 401, (path, who)


def test_bad_points_get_a_clean_refusal(holder):
    for bad in (IDENTITY, b"\xff" * 32):
        assert evaluate(holder, "bank", [bad]).status_code == 400
    assert evaluate(holder, "bank", []).status_code == 400
    assert evaluate(holder, "bank", [blind(b"mob:9876543210")[1]] * 5001).status_code == 400


def test_retired_key_period_is_gone(holder):
    B = [blind(b"vpa:someone@okdemo")[1]]
    assert evaluate(holder, "bank", B).status_code == 200
    r = holder.post("/admin/retire", headers={"authorization": "Bearer admin"}, json={"epoch": 1})
    assert r.status_code == 200
    assert evaluate(holder, "bank", B).status_code == 410
    assert not (holder.state_dir / "epoch_1.json").exists()          # the share is deleted from disk


def test_bulk_lookups_hit_the_bank_allowance(holder):
    """An insider at a small bank tries many payees; the holder stops at its allowance."""
    B = [blind(b"mob:9876543210")[1]]
    codes = [evaluate(holder, "small", B).status_code for _ in range(8)]
    assert codes.count(200) == 5 and codes.count(429) == 3
    m = allowed(holder, "SMALL")
    assert m["allowed"] == 5 and m["rejected"] == 3


def test_refund_cannot_exceed_what_was_spent(holder):
    """D18 abuse: a bank tags a one-point lookup as covering 1,000 points, then
    makes one real payment. The holder refunds only the one point it evaluated."""
    B = [blind(b"vpa:someone@okdemo")[1]]
    ref = os.urandom(16).hex()
    assert evaluate(holder, "bank", B, refs=[{"ref": ref, "n": 1000}]).status_code == 200
    r = holder.post("/v1/payment-sent", headers={"authorization": f"Bearer {KEYS['switch']}"},
                    json={"refs": [ref]})
    assert r.json()["refunded"] == 1
    # Several references in one request share its points; they cannot add up to more.
    refs = [{"ref": os.urandom(16).hex(), "n": 2} for _ in range(5)]
    assert evaluate(holder, "bank", B * 3, refs=refs).status_code == 200
    r = holder.post("/v1/payment-sent", headers={"authorization": f"Bearer {KEYS['switch']}"},
                    json={"refs": [x["ref"] for x in refs]})
    assert r.json()["refunded"] == 3
    # A bulk request of 500 points tagged with ONE reference: one real payment
    # refunds at most one payee's worth of points (2), not the whole bulk request.
    ref = os.urandom(16).hex()
    assert evaluate(holder, "bank", B * 500, refs=[{"ref": ref, "n": 500}]).status_code == 200
    r = holder.post("/v1/payment-sent", headers={"authorization": f"Bearer {KEYS['switch']}"},
                    json={"refs": [ref]})
    assert r.json()["refunded"] == 2


def test_a_payment_refunds_its_lookup_once(holder):
    B = [blind(b"vpa:someone@okdemo")[1]]
    ref = os.urandom(16).hex()
    evaluate(holder, "bank", B, refs=[{"ref": ref, "n": 1}])
    sw = {"authorization": f"Bearer {KEYS['switch']}"}
    assert holder.post("/v1/payment-sent", headers=sw, json={"refs": [ref]}).json()["refunded"] == 1
    assert holder.post("/v1/payment-sent", headers=sw, json={"refs": [ref]}).json()["refunded"] == 0
    assert holder.post("/v1/payment-sent", headers=sw,
                       json={"refs": [os.urandom(16).hex()]}).json()["refunded"] == 0


def test_holder_never_receives_the_identifier_or_its_hash(holder):
    """What actually reaches the holder is r*H(x) for a fresh r. It contains
    neither the identifier, nor a plain hash of it, nor H(x) itself."""
    x = b"mob:9856701234"
    r, B = blind(x)
    assert evaluate(holder, "bank", [B]).status_code == 200
    seen = bytes.fromhex(holder.get("/metrics").json()["what_i_saw_last"][-1]["element"])
    assert seen == B
    for leak in (x, b"9856701234", hashlib.sha256(x).digest()[:16], hash_to_group(x)):
        assert leak not in seen
