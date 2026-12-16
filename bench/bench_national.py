"""National-scale measurements (start demo.run_local --accounts 3208000 first).

    python -m bench.bench_national      # writes results/national_scale.json
    python -m bench.bench_national --corrections-only --out national_change_files.json
        # after restarting the services on the same list (run_local --keep):
        # the same two corrections, now sent to banks as change files (D10a)

Uses the system exactly as the dashboard does, through its HTTP API:
  - the first key ceremony and full build (this is what a weekly key change costs);
  - a correction that removes one wrongly flagged synthetic account (3 identifiers);
  - a correction that adds one new suspected flag;
  - the leak test against the national-scale list;
  - the insider (metering) test.
Anil Traders, the demo's wrongly flagged shop, is left alone so the demo can
remove it live.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import time
from pathlib import Path

import httpx

from mulesieve import synth

ROOT = Path(__file__).resolve().parent.parent
CFG = json.loads((ROOT / "demo_state" / "config.json").read_text())
B = CFG["builder_url"]
HDR = {"authorization": f"Bearer {CFG['admin_secret']}"}


def as_api(x: bytes) -> dict:
    kind, value = x.decode().split(":", 1)
    return {"kind": kind, "value": value}


def job(path: str, body: dict) -> dict:
    t0 = time.time()
    jid = httpx.post(B + path, headers=HDR, json=body, timeout=30).json()["job"]
    while True:
        j = httpx.get(f"{B}/admin/job/{jid}", timeout=30).json()
        if j["status"] != "running":
            j["wall_s"] = round(time.time() - t0, 3)
            return j
        time.sleep(0.1)


def banks_after() -> dict:
    """What each bank downloaded to get here, and its last list change."""
    out = {}
    for name, b in CFG["banks"].items():
        s = httpx.get(b["url"] + "/v1/state", timeout=30).json()
        out[name] = {"version": s["version"], "downloaded": s.get("downloaded"),
                     "last_change": s["switch_log"][-1] if s["switch_log"] else None,
                     "list_mb": (s.get("bundle") or {}).get("mb_in_memory")}
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--corrections-only", action="store_true")
    ap.add_argument("--out", default="national_scale.json")
    a = ap.parse_args()
    scale = CFG["scale"]
    first = next((h for h in httpx.get(B + "/v1/history").json()["history"] if h["kind"] == "rekey"), None)
    out = {
        "machine": f"{platform.processor()} | {os.cpu_count()} logical CPUs | {platform.platform()}",
        "note": "all services on one laptop; synthetic identifiers; no network time between data centres",
        "scale": scale,
        "first_build_is_a_key_change": first,
    }
    # One synthetic account from the middle of the list: its 3 identifiers
    recs = synth.account_chunk(scale["seed"], 700, scale["accounts"])
    acct = [as_api(x) for x, _ in recs[:3]]
    v = httpx.get(B + "/health").json()["version"]
    if a.corrections_only:       # a later run on the same list: a fresh account and a fresh new flag each time
        recs = synth.account_chunk(scale["seed"], 900 + v, scale["accounts"])
        acct = [as_api(x) for x, _ in recs[:3]]
    out["correction_remove_one_account"] = job("/admin/correct", {"remove": acct, "note": "benchmark: wrong flag"})
    out["correction_remove_one_account"]["banks_after"] = banks_after()
    out["correction_add_one_flag"] = job("/admin/correct", {
        "add": [{"kind": "vpa", "value": f"bench.new.mule{v if a.corrections_only else ''}@paydemo", "source": 3}],
        "note": "benchmark: new flag"})
    out["correction_add_one_flag"]["banks_after"] = banks_after()
    for k in ("correction_remove_one_account", "correction_add_one_flag"):
        j = out[k]
        print(k, j["status"], j.get("timings_s"), "rows removed", j.get("rows_removed"),
              "change file bytes", j.get("change_file_bytes"))
    if a.corrections_only:
        (ROOT / "results" / a.out).write_text(json.dumps(out, indent=2))
        print("wrote results/" + a.out)
        return
    t = time.time()
    out["leak_test"] = httpx.post(B + "/admin/leak-test", headers=HDR, timeout=3600).json()
    out["leak_test"]["wall_s"] = round(time.time() - t, 1)
    out["insider_test"] = httpx.post(B + "/admin/insider-test", headers=HDR, timeout=600).json()
    print("first build", first.get("timings_s"))
    print("leak", {k: v for k, v in out["leak_test"].items() if isinstance(v, dict)})
    (ROOT / "results" / a.out).write_text(json.dumps(out, indent=2))
    print("wrote results/" + a.out)


if __name__ == "__main__":
    main()
