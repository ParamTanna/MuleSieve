"""Does screening scale by adding bank processes? (start demo.run_local first)

    python -m bench.bench_scale        # writes results/scale_benchmark.json

A bank's screening service keeps no per-request state (the token list and a
cache), so a bank can run several copies behind a load balancer. We start 1,
2 and 4 extra copies of Demo Bank A's screening service on their own ports,
spread requests across them round-robin (a stand-in for the load balancer),
and use 4 load-generator processes so the generator is not the bottleneck.

All of it, including the 3 key holders, shares one 14-core laptop, so the
numbers are a floor for what separate servers would do.
"""
from __future__ import annotations

import asyncio
import json
import multiprocessing as mp
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent
BASE = json.loads((ROOT / "demo_state" / "config.json").read_text())


def generator(urls, rate, seconds, q):
    async def run():
        lat, errs, dec = [], 0, {}
        async with httpx.AsyncClient(timeout=10, limits=httpx.Limits(max_connections=300)) as http:
            async def one(i):
                nonlocal errs
                t = time.perf_counter()
                try:
                    r = await http.post(f"{urls[i % len(urls)]}/v1/screen",
                                        json={"identifiers": [{"kind": "vpa", "value": f"s.{secrets.token_hex(6)}@okdemo"}]})
                    d = r.json()["decision"]
                    dec[d] = dec.get(d, 0) + 1
                    lat.append((time.perf_counter() - t) * 1e3)
                except Exception:
                    errs += 1
            tasks, start, i = [], time.perf_counter(), 0
            while (now := time.perf_counter()) - start < seconds:
                due = start + i / rate
                if now < due:
                    await asyncio.sleep(due - now)
                tasks.append(asyncio.create_task(one(i)))
                i += 1
            await asyncio.gather(*tasks)
            return lat, errs, dec, time.perf_counter() - start
    q.put(asyncio.run(run()))


def measure(urls, rate, seconds=10, gens=4):
    q = mp.Queue()
    ps = [mp.Process(target=generator, args=(urls, rate / gens, seconds, q)) for _ in range(gens)]
    for p in ps:
        p.start()
    res = [q.get() for _ in ps]
    for p in ps:
        p.join()
    lat = sorted(x for r in res for x in r[0])
    wall = max(r[3] for r in res)
    dec = {}
    for r in res:
        for k, v in r[2].items():
            dec[k] = dec.get(k, 0) + v
    pct = lambda p: round(lat[min(len(lat) - 1, int(p / 100 * len(lat)))], 1) if lat else None
    return {"offered_per_s": rate, "achieved_per_s": round(len(lat) / wall, 1), "p50_ms": pct(50),
            "p95_ms": pct(95), "p99_ms": pct(99), "errors": sum(r[1] for r in res), "decisions": dec}


def start_copies(n):
    cfg = json.loads(json.dumps(BASE))
    a = cfg["banks"]["DEMO-BANK-A"]
    for i in range(n):
        cfg["banks"][f"A{i}"] = {**a, "url": f"http://127.0.0.1:{8211 + i}"}
    path = ROOT / "demo_state" / "config_scale.json"
    path.write_text(json.dumps(cfg))
    env = {**os.environ, "MULESIEVE_CONFIG": str(path), "PYTHONPATH": str(ROOT)}
    procs = [subprocess.Popen([sys.executable, "-m", "services.bank", "--bank", f"A{i}"], cwd=ROOT, env=env,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for i in range(n)]
    urls = [f"http://127.0.0.1:{8211 + i}" for i in range(n)]
    t = time.time()
    for u in urls:
        while time.time() - t < 60:
            try:
                if httpx.get(u + "/health", timeout=1).json().get("epoch", 0) >= 1:
                    break
            except Exception:
                pass
            time.sleep(0.3)
    return procs, urls


def main():
    out = {"note": "bank copies, 3 key holders and 4 load generators all on one 14-core laptop", "runs": []}
    for n in (1, 2, 4):
        procs, urls = start_copies(n)
        try:
            for u in urls:                                  # warm up connections
                for _ in range(20):
                    httpx.post(u + "/v1/screen", json={"identifiers": [{"kind": "vpa", "value": "w@okdemo"}]})
            best = None
            for rate in [150 * n, 250 * n, 350 * n, 500 * n]:
                r = measure(urls, rate)
                r["bank_processes"] = n
                print(r, flush=True)
                out["runs"].append(r)
                if r["p95_ms"] is None or r["p95_ms"] > 250 or r["achieved_per_s"] < 0.95 * rate:
                    break
                best = r
            out.setdefault("max_sustained", {})[n] = best
        finally:
            for p in procs:
                p.terminate()
    (ROOT / "results" / "scale_benchmark.json").write_text(json.dumps(out, indent=2))
    print(json.dumps(out["max_sustained"], indent=1))


if __name__ == "__main__":
    main()
