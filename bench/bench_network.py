"""Screening latency with MODELLED network delay between regions.

    python -m bench.bench_network      # writes results/network_model.json

This is not a measurement across real data centres (we had one laptop). Each
key holder adds a round-trip delay for each calling institution, using
Microsoft's published median round-trip times between Azure regions
(learn.microsoft.com/azure/networking/azure-network-latency):

    Central India (Pune)  <-> West India (Mumbai)     about  5 ms
    Central India         <-> South India (Chennai)   about 22 ms
    Southeast Asia (Sing.) <-> South India             about 37 ms
    Southeast Asia         <-> West India              about 50 ms

Placement we model (our assumption):
    Bank A in Central India. Holder 1 in the same region (1 ms),
    holder 2 in West India (5 ms), holder 3 in South India (22 ms).
    The Singapore payment firm asks holders 2 and 3 (50 ms and 37 ms),
    and holder 1 in Central India would be 56 ms away.
    The Singapore firm holds no list (D19): after the holders it asks its
    sponsor bank, Bank A in Central India, for the answer (56 ms).
On top of each delay we add an exponential tail with mean 10% of it
(our assumption; real networks have a tail).

The real two-region measurement needs a key holder on a cloud machine in
another region; see DEPLOY_TWO_REGIONS.md.
"""
from __future__ import annotations

import asyncio
import json
import secrets
import statistics
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent
CFG = json.loads((ROOT / "demo_state" / "config.json").read_text())
HDR = {"authorization": f"Bearer {CFG['admin_secret']}"}
H = {int(k): v["url"] for k, v in CFG["holders"].items()}
SPONSOR_RTT = {"DEMO-PSP-SG": 56}  # Singapore firm -> its sponsor bank in Central India (D19)
RTT = {  # holder -> {client: ms}
    1: {"DEMO-BANK-A": 1, "DEMO-PSP-SG": 56},
    2: {"DEMO-BANK-A": 5, "DEMO-PSP-SG": 50},
    3: {"DEMO-BANK-A": 22, "DEMO-PSP-SG": 37},
}


def pct(xs, p):
    xs = sorted(xs)
    return round(xs[min(len(xs) - 1, int(p / 100 * len(xs)))], 1)


async def run(bank: str, n: int):
    url = CFG["banks"][bank]["url"]
    lat, used, hedged = [], {}, 0
    async with httpx.AsyncClient(timeout=10) as http:
        for _ in range(10):
            await http.post(f"{url}/v1/screen", json={"identifiers": [{"kind": "vpa", "value": "warm@okdemo"}]})
        for _ in range(n):
            t = time.perf_counter()
            r = (await http.post(f"{url}/v1/screen", json={"identifiers": [
                {"kind": "vpa", "value": f"net.{secrets.token_hex(6)}@okdemo"}]})).json()
            lat.append((time.perf_counter() - t) * 1e3)
            k = ",".join(map(str, r["trace"].get("used_holders") or []))
            used[k] = used.get(k, 0) + 1
            hedged += bool(r["trace"].get("hedged"))
    return {"bank": bank, "n": n, "p50_ms": pct(lat, 50), "p95_ms": pct(lat, 95), "p99_ms": pct(lat, 99),
            "mean_ms": round(statistics.mean(lat), 1), "holders_used": used, "hedged": hedged}


def set_delays(jitter=0.1, scale=1.0):
    for h, m in RTT.items():
        httpx.post(H[h] + "/admin/net-delay", headers=HDR,
                   json={"rtt_ms": {k: v * scale for k, v in m.items()}, "jitter": jitter}).raise_for_status()
    httpx.post(CFG["banks"]["DEMO-BANK-A"]["url"] + "/admin/net-delay", headers=HDR,
               json={"rtt_ms": {k: v * scale for k, v in SPONSOR_RTT.items()}, "jitter": jitter}).raise_for_status()


async def main():
    out = {"what": "MODELLED network delay, not a cross-region measurement", "rtt_ms": RTT,
           "sponsor_rtt_ms": SPONSOR_RTT, "jitter": "exponential, mean 10% of the RTT",
           "source": "Microsoft, Azure network round-trip latency statistics (monthly P50)", "runs": []}
    try:
        set_delays()
        for bank in ("DEMO-BANK-A", "DEMO-PSP-SG"):
            r = await run(bank, 300)
            r["case"] = "all holders up"
            print(r, flush=True)
            out["runs"].append(r)
        # Bank A's nearest holder fails: it must use holder 3 in South India
        httpx.post(H[1] + "/admin/down", headers=HDR, json={"down": True})
        r = await run("DEMO-BANK-A", 200)
        r["case"] = "holder 1 (same region) down"
        print(r, flush=True)
        out["runs"].append(r)
        httpx.post(H[1] + "/admin/down", headers=HDR, json={"down": False})
        # Holder 2 slow: every answer 300 ms late (overloaded or a bad route)
        httpx.post(H[2] + "/admin/net-delay", headers=HDR, json={"rtt_ms": {"DEMO-BANK-A": 300}, "jitter": 0.1})
        r = await run("DEMO-BANK-A", 200)
        r["case"] = "holder 2 answering 300 ms late (hedge to holder 3 after 150 ms)"
        print(r, flush=True)
        out["runs"].append(r)
    finally:
        httpx.post(H[1] + "/admin/down", headers=HDR, json={"down": False})
        for h in H:
            httpx.post(H[h] + "/admin/net-delay", headers=HDR, json={})
        httpx.post(CFG["banks"]["DEMO-BANK-A"]["url"] + "/admin/net-delay", headers=HDR, json={})
    (ROOT / "results" / "network_model.json").write_text(json.dumps(out, indent=2))
    print("wrote results/network_model.json")


if __name__ == "__main__":
    asyncio.run(main())
