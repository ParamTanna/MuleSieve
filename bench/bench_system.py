"""Benchmarks of the running system (start it first with demo.run_local).

    python -m bench.bench_system            # writes results/system_benchmark.json
    python -m bench.bench_system --out two_region_measured.json --no-load --where "laptop in X, holder 3 in Azure Central India"
        # the real two-region measurement (DEPLOY_TWO_REGIONS.md)

What is measured, all through the bank's real HTTP API with real key holders,
real DLEQ proofs and the real token list (nothing is mocked):

  1. latency of one screening request for a payee never seen before (so the
     bank's cache cannot help), measured one at a time;
  2. the same with key holder 2 taken offline (hedging to holder 3);
  3. throughput: requests are fired at a fixed rate (open loop, so slow
     answers do not slow the sender down, which would hide queueing) and we
     record the achieved rate and latency percentiles at each rate.

Everything (2 banks, 3 holders, list builder, and this load generator) runs on
ONE laptop, so the throughput numbers are a floor, not a ceiling: in a real
deployment each party has its own servers. Network time between data centres
is not included here; see DESIGN.md for that.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import secrets
import statistics
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent
CFG = json.loads((ROOT / "demo_state" / "config.json").read_text())
BANK = CFG["banks"]["DEMO-BANK-A"]["url"]
ADMIN = {"authorization": f"Bearer {CFG['admin_secret']}"}


def new_payee() -> dict:
    return {"kind": "vpa", "value": f"bench.{secrets.token_hex(6)}@okdemo"}


def pct(xs, p):
    xs = sorted(xs)
    return round(xs[min(len(xs) - 1, int(p / 100 * len(xs)))], 2)


def summary(lat):
    return {"n": len(lat), "p50_ms": pct(lat, 50), "p95_ms": pct(lat, 95), "p99_ms": pct(lat, 99),
            "mean_ms": round(statistics.mean(lat), 2)}


async def sequential(n: int):
    lat, parts = [], {"ms_blind": [], "ms_finalize": [], "ms_lookup": []}
    async with httpx.AsyncClient(timeout=10) as http:
        for _ in range(20):                                                   # warm-up
            await http.post(f"{BANK}/v1/screen", json={"identifiers": [new_payee()]})
        for _ in range(n):
            t = time.perf_counter()
            r = (await http.post(f"{BANK}/v1/screen", json={"identifiers": [new_payee()], "trace": True})).json()
            lat.append((time.perf_counter() - t) * 1e3)
            for k in parts:
                if r["trace"].get(k) is not None:
                    parts[k].append(r["trace"][k])
            assert r["decision"] in ("CLEAR", "WARN", "COOLING_OFF", "STOP"), r["decision"]
    out = summary(lat)
    out["bank_compute_ms_median"] = {k: round(statistics.median(v), 3) for k, v in parts.items() if v}
    return out


async def open_loop(rate: float, seconds: float):
    lat, codes, decisions = [], {}, {}
    sem = asyncio.Semaphore(2000)
    async with httpx.AsyncClient(timeout=10, limits=httpx.Limits(max_connections=400)) as http:
        async def one():
            async with sem:
                t = time.perf_counter()
                try:
                    r = await http.post(f"{BANK}/v1/screen", json={"identifiers": [new_payee()]})
                    codes[r.status_code] = codes.get(r.status_code, 0) + 1
                    d = r.json()["decision"]
                    decisions[d] = decisions.get(d, 0) + 1
                    lat.append((time.perf_counter() - t) * 1e3)
                except Exception as e:
                    codes[type(e).__name__] = codes.get(type(e).__name__, 0) + 1
        tasks = []
        start = time.perf_counter()
        i = 0
        while (now := time.perf_counter()) - start < seconds:
            due = start + i / rate
            if now < due:
                await asyncio.sleep(due - now)
            tasks.append(asyncio.create_task(one()))
            i += 1
        await asyncio.gather(*tasks)
        wall = time.perf_counter() - start
    s = summary(lat) if lat else {}
    s.update({"offered_per_s": rate, "achieved_per_s": round(len(lat) / wall, 1), "status": codes,
              "decisions": decisions})
    return s


async def main():
    res = {"machine": f"{platform.processor() or platform.machine()} | {os.cpu_count()} logical CPUs | "
                      f"{platform.platform()}",
           "scale": CFG["scale"]}
    remote = [n for n, h in CFG["holders"].items() if not h["url"].startswith(("http://127.0.0.1", "http://localhost"))]
    res["note"] = (f"key holder(s) {', '.join(remote)} on another machine, everything else on this one; see 'where'"
                   if remote else "all parties and the load generator on one laptop")
    print("1. sequential latency, new payees ...")
    res["sequential"] = await sequential(500)
    print(res["sequential"])

    print("2. with key holder 2 offline ...")
    httpx.post(f"{CFG['holders']['2']['url']}/admin/down", headers=ADMIN, json={"down": True})
    try:
        res["holder2_offline"] = await sequential(200)
    finally:
        httpx.post(f"{CFG['holders']['2']['url']}/admin/down", headers=ADMIN, json={"down": False})
    print(res["holder2_offline"])

    if ARGS.where:
        res["where"] = ARGS.where
        res["measured_at"] = time.strftime("%Y-%m-%d %H:%M %Z")
    print("3. open-loop load ...")
    res["load"] = []
    for rate in (() if ARGS.no_load else (50, 100, 200, 400, 800)):
        r = await open_loop(rate, 10)
        print(r)
        res["load"].append(r)
        if r.get("p95_ms", 1e9) > 1000:
            break
    out = ROOT / "results" / ARGS.out
    out.write_text(json.dumps(res, indent=2))
    print("wrote", out)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="system_benchmark.json")
    ap.add_argument("--no-load", action="store_true", help="skip the load test (across the internet it measures the home connection)")
    ap.add_argument("--where", default="", help="where each machine was, saved with the result")
    ARGS = ap.parse_args()
    asyncio.run(main())
