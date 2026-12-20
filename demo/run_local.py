"""Start the whole MuleSieve system on one machine.

    python -m demo.run_local                    # demo scale (1 lakh flagged accounts), fresh start
    python -m demo.run_local --accounts 3208000 # national scale (32.08 lakh accounts, ~99 lakh identifiers)
    python -m demo.run_local --keep             # reuse the existing state (keys, bundle)

Starts 6 processes:
  list builder ........ http://127.0.0.1:8100   (operations dashboard at /)
  key holder 1, 2, 3 .. http://127.0.0.1:8101..8103
  Demo Bank A (India) . http://127.0.0.1:8201   (payment app at /)
  Demo PSP Singapore .. http://127.0.0.1:8301   (cross-border payment app at /)

Then runs the first key ceremony and list build (epoch 1) and prints the
timings. Ctrl+C stops everything.

Every secret here is random and local to this run. In a real deployment each
party generates and keeps its own.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import subprocess
import sys
import time
from pathlib import Path

import httpx

from mulesieve.bundle import new_signing_key, private_key_bytes, public_key_hex

ROOT = Path(__file__).resolve().parent.parent


def make_config(state: Path, accounts: int, popular: int, host: str = "127.0.0.1", port_base: int = 8100) -> dict:
    """Ports: builder port_base, holders +1..+3, Bank A +101, PSP SG +201."""
    P = port_base
    state.mkdir(parents=True, exist_ok=True)
    (state / "builder").mkdir(exist_ok=True)
    sk = new_signing_key()
    (state / "builder" / "signing_key.hex").write_text(private_key_bytes(sk).hex())
    keys = {n: secrets.token_hex(16) for n in ("builder", "bank_a", "psp_sg", "bank_b", "switch", "sg_partner")}
    cfg = {
        "state_dir": str(state),
        "admin_secret": secrets.token_hex(16),
        "holder_peer_secret": secrets.token_hex(16),
        "builder_url": f"http://{host}:{P}",
        "builder_api_key": keys["builder"],
        "builder_public_key": public_key_hex(sk),
        "holders": {
            "1": {"name": "Key holder 1 (e.g. RBIH)", "url": f"http://{host}:{P + 1}"},
            "2": {"name": "Key holder 2 (e.g. NPCI)", "url": f"http://{host}:{P + 2}"},
            "3": {"name": "Key holder 3 (e.g. I4C)", "url": f"http://{host}:{P + 3}"},
        },
        "banks": {
            "DEMO-BANK-A": {"display": "Demo Bank A (payer's bank, India)", "url": f"http://{host}:{P + 101}",
                            "api_key": keys["bank_a"], "country": "IN", "preferred_holders": [1, 2],
                            # D19: Bank A is the Singapore firm's sponsor bank in India
                            "partners": {keys["sg_partner"]: {"id": "DEMO-PSP-SG", "capacity": 6_000,
                                                               "refill_per_sec": 50}}},
            "DEMO-PSP-SG": {"display": "Demo PSP Singapore (cross-border)", "url": f"http://{host}:{P + 201}",
                            "api_key": keys["psp_sg"], "country": "SG", "preferred_holders": [2, 3],
                            # D19: holds no list; RBI's 2018 rule keeps payment-system data in India
                            "sponsor": {"bank": "DEMO-BANK-A", "partner_key": keys["sg_partner"]}},
        },
        # Institution-level allowances at the key holders (token buckets).
        # In a real deployment each bank's allowance is set from its own lookup traffic,
        # which the holders count. Demo values: a large bank 2,000/s with a one-minute
        # burst; a small co-operative bank 20/s.
        "clients": {
            keys["builder"]: {"id": "LIST-BUILDER", "role": "builder", "capacity": 5_000_000, "refill_per_sec": 500_000},
            keys["bank_a"]: {"id": "DEMO-BANK-A", "role": "bank", "capacity": 120_000, "refill_per_sec": 2_000},
            keys["psp_sg"]: {"id": "DEMO-PSP-SG", "role": "bank", "capacity": 6_000, "refill_per_sec": 50},
            keys["bank_b"]: {"id": "DEMO-COOP-BANK-B", "role": "bank", "capacity": 3_000, "refill_per_sec": 20},
            # D18: the payment switch (NPCI in UPI) reports which lookups were followed
            # by a payment. It may not request evaluations itself.
            keys["switch"]: {"id": "UPI-SWITCH", "role": "switch", "capacity": 0, "refill_per_sec": 0},
        },
        # Demo shortcut: the bank processes hold this key and send the switch's
        # "payment sent" message themselves (services/bank.py, payment_went_out).
        "switch_key": keys["switch"],
        "demo_insider_key": keys["bank_b"],          # used by the dashboard's insider test only
        "scale": {"accounts": accounts, "popular": popular, "seed": 20261201},
        "builder_workers": max(2, (os.cpu_count() or 4) - 4),
        "hedge_ms": 150, "deadline_ms": 1500, "poll_s": 5,
        "customer_bucket": [100, 2 / 60],
    }
    (state / "config.json").write_text(json.dumps(cfg, indent=2))
    return cfg


def wait_ok(url: str, timeout: float = 60):
    t = time.time()
    while time.time() - t < timeout:
        try:
            if httpx.get(url, timeout=1).status_code == 200:
                return
        except Exception:
            pass
        time.sleep(0.3)
    raise RuntimeError(f"{url} did not come up")


def start(cfg_path: Path, logs: Path, skip_holders=()) -> list[subprocess.Popen]:
    logs.mkdir(exist_ok=True)
    env = {**os.environ, "MULESIEVE_CONFIG": str(cfg_path), "PYTHONPATH": str(ROOT)}
    specs = [("holder1", ["services.keyholder", "--holder", "1"]),
             ("holder2", ["services.keyholder", "--holder", "2"]),
             ("holder3", ["services.keyholder", "--holder", "3"]),
             ("builder", ["services.listbuilder"]),
             ("bank_a", ["services.bank", "--bank", "DEMO-BANK-A"]),
             ("psp_sg", ["services.bank", "--bank", "DEMO-PSP-SG"])]
    specs = [s for s in specs if not (s[0].startswith("holder") and int(s[0][-1]) in skip_holders)]
    procs = []
    for name, args in specs:
        f = open(logs / f"{name}.log", "w")
        procs.append(subprocess.Popen([sys.executable, "-m", *args], cwd=ROOT, env=env, stdout=f, stderr=subprocess.STDOUT))
    return procs


def stop(procs: list[subprocess.Popen]):
    """Stop the services and their worker pools. On Windows, terminating a
    process leaves its multiprocessing workers running, so kill the tree."""
    for p in procs:
        if p.poll() is None:
            if os.name == "nt":
                subprocess.run(["taskkill", "/T", "/F", "/PID", str(p.pid)], capture_output=True)
            else:
                p.terminate()
    for p in procs:
        try:
            p.wait(timeout=5)
        except Exception:
            p.kill()


def rebuild(cfg: dict, remove=None, note="", poll=0.5) -> dict:
    hdr = {"authorization": f"Bearer {cfg['admin_secret']}"}
    r = httpx.post(f"{cfg['builder_url']}/admin/rebuild", headers=hdr,
                   json={"remove": remove or [], "note": note}, timeout=10)
    r.raise_for_status()
    jid = r.json()["job"]
    last = None
    while True:
        j = httpx.get(f"{cfg['builder_url']}/admin/job/{jid}", timeout=10).json()
        msg = f"  {j.get('stage')} {j.get('progress', '')}"
        if msg != last:
            print(msg, flush=True)
            last = msg
        if j["status"] != "running":
            return j
        time.sleep(poll)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--accounts", type=int, default=100_000)
    ap.add_argument("--popular", type=int, default=None)
    ap.add_argument("--state", default=str(ROOT / "demo_state"))
    ap.add_argument("--keep", action="store_true", help="reuse existing keys and bundle")
    ap.add_argument("--exit-after-build", action="store_true")
    ap.add_argument("--remote-holder", action="append", default=[], metavar="N=URL",
                    help="key holder N runs on another machine at URL (see DEPLOY_TWO_REGIONS.md)")
    ap.add_argument("--config-only", action="store_true", help="write the config and exit")
    ap.add_argument("--port-base", type=int, default=8100)
    ap.add_argument("--builder-workers", type=int, default=None,
                    help="processes the list builder uses (fewer = less memory, slower build)")
    a = ap.parse_args()
    state = Path(a.state)
    if not a.keep and state.exists():
        shutil.rmtree(state)
    cfg_path = state / "config.json"
    if not cfg_path.exists():
        popular = a.popular or min(100_000, max(10_000, a.accounts // 10))
        make_config(state, a.accounts, popular, port_base=a.port_base)
    cfg = json.loads(cfg_path.read_text())
    sg, bank_a = cfg["banks"].get("DEMO-PSP-SG"), cfg["banks"].get("DEMO-BANK-A")
    if sg and bank_a and "sponsor" not in sg:     # a config written before D19
        k = secrets.token_hex(16)
        bank_a["partners"] = {k: {"id": "DEMO-PSP-SG", "capacity": 6_000, "refill_per_sec": 50}}
        sg["sponsor"] = {"bank": "DEMO-BANK-A", "partner_key": k}
        cfg_path.write_text(json.dumps(cfg, indent=2))
        print("config: the Singapore firm now screens through its sponsor bank (D19)")
    if a.builder_workers:
        cfg["builder_workers"] = a.builder_workers
        cfg_path.write_text(json.dumps(cfg, indent=2))
    remote = {}
    for item in a.remote_holder:
        n, url = item.split("=", 1)
        remote[int(n)] = url.rstrip("/")
        cfg["holders"][n]["url"] = remote[int(n)]
    if remote:
        cfg_path.write_text(json.dumps(cfg, indent=2))
    if a.config_only:
        print("wrote", cfg_path)
        return
    procs = start(cfg_path, state / "logs", skip_holders=set(remote))
    try:
        for h in cfg["holders"].values():
            wait_ok(h["url"] + "/health")
        wait_ok(cfg["builder_url"] + "/health")
        for b in cfg["banks"].values():
            wait_ok(b["url"] + "/health")
        if httpx.get(cfg["builder_url"] + "/health").json()["epoch"] == 0:
            print(f"First key ceremony and list build ({cfg['scale']['accounts']:,} flagged accounts)...")
            j = rebuild(cfg, note="initial build")
            if j["status"] != "done":
                raise SystemExit(f"build failed: {j.get('error')}")
            print(json.dumps({"timings_s": j["timings_s"], "bundle_mb": j["bundle_mb"],
                              "identifiers": j["stats"]["identifiers"]}, indent=2))
        print("\nRunning:")
        print(f"  Operations dashboard ...... {cfg['builder_url']}/")
        print(f"  Payment app (India) ....... {cfg['banks']['DEMO-BANK-A']['url']}/")
        print(f"  Payment app (Singapore) ... {cfg['banks']['DEMO-PSP-SG']['url']}/")
        if a.exit_after_build:
            return
        print("Ctrl+C to stop.")
        while all(p.poll() is None for p in procs):
            time.sleep(1)
        print("A service stopped; see", state / "logs")
    except KeyboardInterrupt:
        pass
    finally:
        stop(procs)


if __name__ == "__main__":
    main()
