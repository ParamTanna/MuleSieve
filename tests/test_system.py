"""End-to-end test of the running system: 3 key holders, list builder, 2 banks.

Starts every service as a real process on a free block of ports from 9100 up (so it
does not clash with a demo on 8100.., or with another test run), builds a small synthetic list, and checks:

  - every demo payee gets the right decision, by UPI ID and by mobile number;
  - the key holders never receive the identifier or the token;
  - a correction clears a wrongly flagged payee at every bank, without a key change,
    and the banks apply it from a small change file (D10a);
  - a new flag reaches every bank;
  - screening keeps working with one holder down and fails open with two down;
  - a key change re-draws every token and the holders delete the old shares;
  - a bank refuses a tampered list and an older (replayed) signed list;
  - a lookup followed by a payment is refunded at the key holders, and only
    the payment switch can report payments (D18);
  - the cross-border firm screens through its Indian sponsor bank and holds no list (D19).

Takes about three minutes.  Run:  python -m pytest tests/test_system.py -v
"""
from __future__ import annotations

import json
import shutil
import tempfile
import threading
import time
from pathlib import Path

import httpx
import pytest
import uvicorn
from fastapi import FastAPI, Response

from demo.run_local import make_config, rebuild, start, stop, wait_ok
from mulesieve.identifiers import encode

def _free_port_base() -> int:
    """First base port whose whole block (builder, holders, banks, fake builder) is free,
    so a demo or a second test run on the usual ports does not make this test fail."""
    import socket
    for base in range(9100, 20000, 400):
        offsets = (0, 1, 2, 3, 50, 101, 201)
        try:
            for off in offsets:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.bind(("127.0.0.1", base + off))
            return base
        except OSError:
            continue
    raise RuntimeError("no free block of local ports for the system test")


PORT = _free_port_base()
EXPECTED = {
    # (kind, value): decision
    ("vpa", "kirana.sharma@okdemo"): "CLEAR",
    ("mob", "9812345670"): "CLEAR",
    ("vpa", "rohit.verma@okdemo"): "CLEAR",
    ("vpa", "someone.new@paydemo"): "CLEAR",
    ("vpa", "wealthdesk.official@paydemo"): "STOP",
    ("mob", "9845670123"): "STOP",
    ("acc", "DEMO0PAY001:50100012345678"): "STOP",
    ("vpa", "cbi.verification@ybldemo"): "STOP",
    ("vpa", "anil.traders@okdemo"): "STOP",
    ("mob", "9123456780"): "STOP",
    ("vpa", "quickloans.help@ybldemo"): "COOLING_OFF",
    ("vpa", "parcel.refund@demobank"): "WARN",
    ("mob", "9988776655"): "WARN",
}
ANIL = [{"kind": "vpa", "value": "anil.traders@okdemo"}, {"kind": "mob", "value": "9889234567"},
        {"kind": "acc", "value": "DEMO0OKD002:30200098765432"}]


@pytest.fixture(scope="module")
def system():
    state = Path(tempfile.mkdtemp(prefix="mulesieve_test_"))
    cfg = make_config(state, accounts=500, popular=2000, port_base=PORT)
    cfg["builder_workers"] = 4
    (state / "config.json").write_text(json.dumps(cfg))
    procs = start(state / "config.json", state / "logs")
    try:
        for url in [h["url"] for h in cfg["holders"].values()] + [cfg["builder_url"]] + \
                   [b["url"] for b in cfg["banks"].values()]:
            wait_ok(url + "/health")
        j = rebuild(cfg, note="test build")
        assert j["status"] == "done", j
        yield cfg
    finally:
        stop(procs)
        shutil.rmtree(state, ignore_errors=True)


def admin(cfg):
    return {"authorization": f"Bearer {cfg['admin_secret']}"}


def screen(cfg, kind, value, bank="DEMO-BANK-A", trace=False):
    r = httpx.post(cfg["banks"][bank]["url"] + "/v1/screen",
                   json={"identifiers": [{"kind": kind, "value": value}], "trace": trace}, timeout=10)
    r.raise_for_status()
    return r.json()


def wait_version(cfg, epoch, version, timeout=30):
    t = time.time()
    while time.time() - t < timeout:
        hs = [httpx.get(b["url"] + "/health").json() for b in cfg["banks"].values()]
        if all((h["epoch"], h["version"]) == (epoch, version) for h in hs):
            return
        time.sleep(0.2)
    raise AssertionError("banks did not switch")


def job(cfg, path, body):
    jid = httpx.post(cfg["builder_url"] + path, headers=admin(cfg), json=body).json()["job"]
    while True:
        j = httpx.get(f"{cfg['builder_url']}/admin/job/{jid}").json()
        if j["status"] != "running":
            assert j["status"] == "done", j
            return j
        time.sleep(0.2)


def test_demo_payees(system):
    for bank in system["banks"]:
        for (kind, value), want in EXPECTED.items():
            assert screen(system, kind, value, bank)["decision"] == want, (bank, kind, value)


def test_holders_never_see_identifier_or_token(system):
    # A payee nothing else in these tests screens, so the cache cannot answer
    r = screen(system, "mob", "9856701234", trace=True)
    assert r["decision"] == "STOP"
    ident = encode("mob", "9856701234")
    token = bytes.fromhex(r["results"][0]["token_hex"])
    sent = [bytes.fromhex(b) for b in r["trace"]["blinded"]]
    seen = httpx.get(system["holders"]["1"]["url"] + "/metrics").json()["what_i_saw_last"]
    for s in sent + [bytes.fromhex(x["element"]) for x in seen]:
        assert ident not in s and token[:16] not in s
    # The same payee checked at two banks gives unrelated blinded points, so the
    # holders cannot link the two lookups
    other = httpx.post(system["banks"]["DEMO-PSP-SG"]["url"] + "/v1/screen", json={
        "identifiers": [{"kind": "mob", "value": "9856701234"}], "trace": True}).json()
    assert other["results"][0]["token_hex"] == r["results"][0]["token_hex"]
    assert other["trace"]["blinded"][0] != r["trace"]["blinded"][0]
    # A repeat check at the same bank comes from its cache and reaches no holder
    again = screen(system, "mob", "9856701234", trace=True)
    assert again["trace"]["from_cache"] and "blinded" not in again["trace"]


def test_cross_border_firm_holds_no_list(system):
    """D19: the Singapore firm screens through its Indian sponsor bank and never
    downloads the list (RBI's 2018 data-storage rule keeps payment-system data in India)."""
    cfg = system
    sg = httpx.get(cfg["banks"]["DEMO-PSP-SG"]["url"] + "/v1/state").json()
    assert sg["bundle"] is None and sg["downloaded"]["full_bytes"] == 0
    for (kind, value), want in EXPECTED.items():
        assert screen(cfg, kind, value, "DEMO-PSP-SG")["decision"] == want, (kind, value)
    a = httpx.get(cfg["banks"]["DEMO-BANK-A"]["url"] + "/v1/state").json()
    assert a["partner_lookups_answered"]["DEMO-PSP-SG"] >= len(EXPECTED)
    r = httpx.post(cfg["banks"]["DEMO-BANK-A"]["url"] + "/v1/partner-lookup",
                   headers={"authorization": "Bearer not-a-partner"}, json={"epoch": 1, "tokens": []})
    assert r.status_code == 401


def paid_count(cfg, holder="1", client="DEMO-BANK-A"):
    m = httpx.get(cfg["holders"][holder]["url"] + "/metrics").json()["metering"]
    return m.get(client, {}).get("followed_by_payment", 0)


def test_paid_lookup_is_refunded(system):
    """D18: a screening followed by a real payment gets its lookup back, as in Pix."""
    cfg = system
    bank = cfg["banks"]["DEMO-BANK-A"]["url"]
    before = paid_count(cfg)
    r = httpx.post(bank + "/v1/resolve", json={"payee": "first.time.payee@paydemo", "payer": "test-payer"},
                   timeout=10).json()
    assert r["decision"] == "CLEAR" and r["lookup_ref"]
    p = httpx.post(bank + "/v1/pay", json={"screen_id": r["screen_id"], "amount": 500}, timeout=10).json()
    assert p["status"] == "SENT"
    t = time.time()
    while paid_count(cfg) == before and time.time() - t < 10:
        time.sleep(0.1)
    assert paid_count(cfg) == before + 1            # one identifier (the VPA) was looked up and paid
    # A lookup with no payment after it stays charged
    r2 = httpx.post(bank + "/v1/resolve", json={"payee": "looked.up.only@paydemo", "payer": "test-payer"},
                    timeout=10).json()
    assert r2["decision"] == "CLEAR"
    time.sleep(0.5)
    assert paid_count(cfg) == before + 1


def test_only_the_switch_reports_payments(system):
    cfg = system
    h1 = cfg["holders"]["1"]["url"]
    bank_key = cfg["banks"]["DEMO-BANK-A"]["api_key"]
    r = httpx.post(h1 + "/v1/payment-sent", headers={"authorization": f"Bearer {bank_key}"},
                   json={"refs": ["00" * 16]})
    assert r.status_code == 403                     # a bank cannot invent its own payments
    r = httpx.post(h1 + "/v1/evaluate", headers={"authorization": f"Bearer {cfg['switch_key']}"},
                   json={"epoch": 1, "elements": ["00" * 32]})
    assert r.status_code == 403                     # and the switch cannot look anything up
    r = httpx.post(h1 + "/v1/payment-sent", headers={"authorization": f"Bearer {cfg['switch_key']}"},
                   json={"refs": ["ff" * 16]})
    assert r.status_code == 200 and r.json()["refunded"] == 0     # unknown reference: nothing refunded


def test_correction_and_new_flag(system):
    h = httpx.get(system["builder_url"] + "/health").json()
    j = job(system, "/admin/correct", {"remove": ANIL,
                                       "add": [{"kind": "vpa", "value": "new.mule.found@paydemo", "source": 3}],
                                       "note": "test"})
    assert j["rows_removed"] == 3
    wait_version(system, h["epoch"], h["version"] + 1)
    for bank in system["banks"]:
        assert screen(system, "vpa", "anil.traders@okdemo", bank)["decision"] == "CLEAR"
        assert screen(system, "mob", "9889234567", bank)["decision"] == "CLEAR"
        assert screen(system, "vpa", "new.mule.found@paydemo", bank)["decision"] == "COOLING_OFF"
        assert screen(system, "vpa", "wealthdesk.official@paydemo", bank)["decision"] == "STOP"
    # D10a: the banks switched with a small change file, checked against the signed list
    assert 0 < j["change_file_bytes"] < 20_000
    for b in system["banks"].values():
        st = httpx.get(b["url"] + "/v1/state").json()
        if st["bundle"] is None:                  # the cross-border firm holds no list (D19)
            continue
        assert st["downloaded"]["change_files"] >= 1
        assert "change file" in st["switch_log"][-1]["event"]


def test_one_holder_down_then_two(system):
    h2, h3 = system["holders"]["2"]["url"], system["holders"]["3"]["url"]
    try:
        httpx.post(h2 + "/admin/down", headers=admin(system), json={"down": True})
        r = screen(system, "vpa", "fresh.payee.1@okdemo")
        assert r["decision"] == "CLEAR" and r["trace"]["hedged"] and r["trace"]["used_holders"] == [1, 3]
        # The list builder also falls back to holder 3 (it normally uses 1 and 2)
        job(system, "/admin/correct", {"add": [{"kind": "vpa", "value": "while.down@paydemo", "source": 5}]})
        assert screen(system, "vpa", "while.down@paydemo")["decision"] == "WARN"
        httpx.post(h3 + "/admin/down", headers=admin(system), json={"down": True})
        assert screen(system, "vpa", "fresh.payee.2@okdemo")["decision"] == "UNSCREENED"
    finally:
        httpx.post(h2 + "/admin/down", headers=admin(system), json={"down": False})
        httpx.post(h3 + "/admin/down", headers=admin(system), json={"down": False})


def test_key_change(system):
    before = screen(system, "vpa", "wealthdesk.official@paydemo")["results"][0]["token_hex"]
    old_epoch = httpx.get(system["builder_url"] + "/health").json()["epoch"]
    job(system, "/admin/rekey", {"note": "test"})
    new_epoch = httpx.get(system["builder_url"] + "/health").json()["epoch"]
    assert new_epoch == old_epoch + 1
    r = screen(system, "vpa", "wealthdesk.official@paydemo")
    assert r["decision"] == "STOP" and r["results"][0]["token_hex"] != before
    # corrections and additions survive the key change
    assert screen(system, "vpa", "anil.traders@okdemo")["decision"] == "CLEAR"
    assert screen(system, "vpa", "new.mule.found@paydemo")["decision"] == "COOLING_OFF"
    for h in system["holders"].values():
        assert httpx.get(h["url"] + "/metrics").json()["epochs"] == [new_epoch]


def test_bank_refuses_tampered_and_replayed_lists(system):
    """A bank pointed at a hostile list server keeps its current list."""
    good_m = httpx.get(system["builder_url"] + "/v1/manifest").json()
    good_b = httpx.get(f"{system['builder_url']}/v1/bundle/{good_m['epoch']}").content
    tampered = good_b[:-1] + bytes([good_b[-1] ^ 1])
    served = {"m": good_m, "b": tampered}        # hostile from the very first fetch
    fake = FastAPI()

    @fake.get("/v1/manifest")
    def manifest():
        return served["m"]

    @fake.get("/v1/bundle/{epoch}")
    def bundle(epoch: int):
        return Response(served["b"], media_type="application/octet-stream")

    server = uvicorn.Server(uvicorn.Config(fake, host="127.0.0.1", port=PORT + 50, log_level="warning"))
    threading.Thread(target=server.run, daemon=True).start()

    from services.bank import build_app
    from fastapi.testclient import TestClient
    cfg = dict(system, builder_url=f"http://127.0.0.1:{PORT + 50}", poll_s=0.2)
    try:
        with TestClient(build_app(cfg, "DEMO-BANK-A")) as bank:
            def state():
                return bank.get("/v1/state").json()

            def wait(pred):
                t = time.time()
                while time.time() - t < 15:
                    s = state()
                    if pred(s):
                        return s
                    time.sleep(0.2)
                raise AssertionError(state()["switch_log"])

            # 1. tampered list: one byte changed, manifest untouched
            s = wait(lambda s: any("does not match the signed digest" in e["event"] for e in s["switch_log"]))
            assert s["bundle"] is None
            # 2. the real list loads
            served["b"] = good_b
            wait(lambda s: (s["epoch"], s["version"]) == (good_m["epoch"], good_m["version"]))
            # 3. a validly signed but older list (replay of key period 1) is refused
            served["m"], served["b"] = old_bundle(system)
            s = wait(lambda s: any("older" in e["event"] for e in s["switch_log"]))
            assert (s["epoch"], s["version"]) == (good_m["epoch"], good_m["version"])
    finally:
        server.should_exit = True


def old_bundle(cfg):
    """The signed list from key period 1, as the builder wrote it to disk."""
    d = Path(cfg["state_dir"]) / "builder"
    m = json.loads((d / "manifest_1.json").read_text())
    return m, (d / "bundle_1.npz").read_bytes()


def test_leak(system):
    """A stolen copy of a bank's list: hashed list gives up everything, MuleSieve's
    gives up only chance matches, two stolen key shares give up everything."""
    r = httpx.post(system["builder_url"] + "/admin/leak-test", headers=admin(system), timeout=600).json()
    print("\nleak test:", {k: (v["found"], v["of"]) for k, v in r.items() if isinstance(v, dict) and "found" in v})
    truth = r["flagged_among_candidates"]
    assert truth > 0
    assert r["A_hashed_list"]["found"] == truth
    assert r["B_bundle_only"]["found"] <= 2                 # expected about 0.2 at the soft tiers' rates
    assert r["C_bundle_plus_one_share"]["found"] <= 2
    assert r["D_bundle_plus_two_shares"]["found"] >= truth


def test_account_and_ifsc_payee_is_screened(system):
    """A bank transfer typed as IFSC:account is screened like a UPI ID or a mobile number."""
    bank = system["banks"]["DEMO-BANK-A"]["url"]
    r = httpx.post(bank + "/v1/resolve", json={"payee": "DEMO0PAY001 : 5010 0012 3456 78", "payer": "acc-test"},
                   timeout=10).json()
    assert r["decision"] == "STOP"
    assert r["trace"]["identifiers"] == ["acc:DEMO0PAY001:50100012345678"]
    r = httpx.post(bank + "/v1/resolve", json={"payee": "DEMO0PAY001:11112222333", "payer": "acc-test"},
                   timeout=10).json()
    assert r["decision"] == "CLEAR"
