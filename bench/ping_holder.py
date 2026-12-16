"""Plain HTTP round trip to a key holder, for the two-region measurement.

    python -m bench.ping_holder http://VM_IP:8103     # writes results/ping_holder.json

Separates network time from work: the screening time across regions minus
this round trip is roughly what the holders and the bank spend computing.
"""
from __future__ import annotations

import json
import statistics
import sys
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent


def main():
    url = sys.argv[1].rstrip("/") + "/health"
    xs = []
    with httpx.Client(timeout=10) as c:
        c.get(url)                                   # open the connection first
        for _ in range(100):
            t = time.perf_counter()
            c.get(url).raise_for_status()
            xs.append((time.perf_counter() - t) * 1e3)
    xs.sort()
    out = {"url": url, "n": len(xs), "median_ms": round(statistics.median(xs), 1),
           "p95_ms": round(xs[94], 1), "min_ms": round(xs[0], 1),
           "measured_at": time.strftime("%Y-%m-%d %H:%M %Z")}
    print(out)
    (ROOT / "results" / "ping_holder.json").write_text(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
