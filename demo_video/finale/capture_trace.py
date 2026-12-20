"""Capture real traces from the running MuleSieve system for the demo video.
Every value the video shows (blinded points, holder answers, proofs, tokens,
timings, decisions, customer messages, leak-test counts) comes from here."""
import json
import subprocess
import sys
import time
from pathlib import Path

import httpx

REPO = Path(__file__).resolve().parents[2]       # the repository root
OUT = Path(__file__).parent / "trace.json"
BANK = "http://127.0.0.1:8201"

PAYEES = {
    "warmup": "kirana.sharma@okdemo",
    "stop": "wealthdesk.official@paydemo",
    "acc": "DEMO0PAY001:50100012345678",
    "hold": "quickloans.help@ybldemo",
    "warn": "parcel.refund@demobank",
    "clear": "priya.n@paydemo",
    "mob": "9845670123",          # the same payee, typed as a mobile number
}

out = {"captured_at": time.strftime("%Y-%m-%d %H:%M:%S")}
with httpx.Client(timeout=20) as c:
    out["state"] = c.get(BANK + "/v1/state").json()
    for key, payee in PAYEES.items():
        r = c.post(BANK + "/v1/resolve", json={"payee": payee, "payer": f"video-{key}"})
        r.raise_for_status()
        out[key] = r.json()
        d = out[key]
        print(key, d["decision"], d["trace"].get("ms_total"), "ms", d["trace"].get("used_holders"))

leak = subprocess.run([sys.executable, "-m", "demo.leak_test"], cwd=REPO, capture_output=True, text=True)
try:
    out["leak"] = json.loads(leak.stdout[leak.stdout.index("{"):])
except ValueError:
    out["leak"] = {"error": leak.stdout[-2000:] + leak.stderr[-2000:]}
print(json.dumps(out["leak"], indent=1)[:1500])
OUT.write_text(json.dumps(out, indent=1), encoding="utf-8")
(OUT.parent / "trace.js").write_text("window.TRACE=" + json.dumps(out) + ";\n", encoding="utf-8")  # read by stage.html
print("wrote", OUT, "and trace.js")
