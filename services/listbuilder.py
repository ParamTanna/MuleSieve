"""List builder service (e.g. run by I4C or IDPIC).

The list builder is the only party that holds the readable flagged list. It
turns it into a signed token bundle and publishes it to banks. It does not
hold the key: it tokenises through the key holders, blinded, like any bank,
so it cannot make tokens on its own either.

Two ways the list changes (DECISIONS.md, D10):

  POST /admin/correct   Fast correction under the SAME key. Tokenise only the
                        identifiers being removed (or added), drop or add their
                        rows, rebuild the filters, re-sign, publish. Seconds,
                        even at national scale. Banks replace their bundle, so
                        the payee stops matching everywhere.

  POST /admin/rekey     Scheduled key change (weekly), or after a suspected
                        leak. New key ceremony, every identifier re-tokenised.
                        This re-draws which innocent payees collide in the
                        Bloom filters (notebook 04: 99.9% cleared within a
                        week) and, once every bank has switched, the holders
                        delete the old shares, so any old copy is useless for
                        good.

Every step is timed: the time from "remove this wrongly flagged account" to
"every bank has stopped matching it" is a headline number. RBI's final
debit-hold directions (27 Nov 2026) give a bank 7 days to decide on a hold.

Also serves the operations dashboard at /.

Run:  python -m services.listbuilder
"""
from __future__ import annotations

import argparse
import hmac
import json
import os
import threading
import time
import uuid
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import httpx
import numpy as np
import orjson
import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, ORJSONResponse, Response

from mulesieve import config as cfgmod
from mulesieve import dkg
from mulesieve.builder import BLOOM_SLOT, Scale, apply_correction, build_index, tokenise_all
from mulesieve.bundle import TierIndex, load_private_key, make_delta, make_manifest
from mulesieve.client import bulk_tokenise
from mulesieve.filters import slot_bytes
from mulesieve.identifiers import encode
from mulesieve.policy import SOURCES

WEB = Path(__file__).resolve().parent.parent / "web"


def build_app(cfg: dict) -> FastAPI:
    app = FastAPI(title="MuleSieve list builder", default_response_class=ORJSONResponse)
    app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])
    sdir = cfgmod.state_dir(cfg, "builder")
    admin = cfg["admin_secret"]
    holders = {int(k): v["url"] for k, v in cfg["holders"].items()}
    sk = load_private_key(bytes.fromhex((sdir / "signing_key.hex").read_text().strip()))
    scale = Scale(**cfg["scale"])
    workers = cfg.get("builder_workers", max(2, (os.cpu_count() or 4) - 4))
    pool = {"ex": None}

    corrections_file = sdir / "corrections.json"
    history_file = sdir / "history.json"
    additions_file = sdir / "additions.json"              # flags added by fast correction
    S = {
        "manifest": None, "bundle": None, "epoch": 0, "version": 0, "pubs": None,
        "src": None, "rec": None, "pop": None, "index": None,   # current epoch's tokens (builder only)
        "deltas": {},            # D10a: (epoch, from_version) -> change file to from_version + 1
        "jobs": {}, "busy": False,
        "history": json.loads(history_file.read_text()) if history_file.exists() else [],
        "corrections": json.loads(corrections_file.read_text()) if corrections_file.exists() else [],
        "additions": json.loads(additions_file.read_text()) if additions_file.exists() else [],
    }
    for f in sorted(sdir.glob("manifest_*.json"), key=lambda p: int(p.stem.split("_")[1])):
        m = json.loads(f.read_text())
        S.update(manifest=m, epoch=m["epoch"], version=m.get("version", 1),
                 pubs={int(k): v for k, v in m["public_shares"].items()})
        S["bundle"] = (sdir / f"bundle_{m['epoch']}.npz").read_bytes()
    # The current key period's tokens, saved after each published list, so a
    # restarted builder can still make fast corrections (D10) without a rebuild.
    tok_file = sdir / f"tokens_{S['epoch']}.npz"
    if S["manifest"] is not None and tok_file.exists():
        z = np.load(tok_file)
        if int(z["version"]) == S["version"]:
            S.update(src=z["src"], rec=z["rec"], pop=z["pop"], index=TierIndex.from_bytes(S["bundle"]))
    lock = threading.Lock()

    def save_tokens(epoch: int, version: int, src, rec, pop):
        """Runs in a background thread: does not delay publishing. Old key periods' files are deleted."""
        tmp = sdir / f"tokens_{epoch}.tmp.npz"
        np.savez(tmp, src=src, rec=rec, pop=pop, version=np.int64(version))
        tmp.replace(sdir / f"tokens_{epoch}.npz")
        for f in sdir.glob("tokens_*.npz"):
            if f.name != f"tokens_{epoch}.npz":
                f.unlink(missing_ok=True)
    hdr = {"authorization": f"Bearer {admin}"}

    def require(req: Request):
        if not hmac.compare_digest(req.headers.get("authorization", ""), f"Bearer {admin}"):
            raise HTTPException(401, "unauthorised")

    def executor() -> ProcessPoolExecutor:
        if pool["ex"] is None:
            pool["ex"] = ProcessPoolExecutor(max_workers=workers)
        return pool["ex"]

    # ---------------------------------------------------------------- shared steps
    def ceremony(http: httpx.Client, epoch: int):
        commitments = {}
        for h, url in holders.items():
            r = http.post(f"{url}/dkg/deal", headers=hdr, content=orjson.dumps({"epoch": epoch}))
            r.raise_for_status()
            commitments[h] = tuple(r.json()["commitments"])
        pubs, gpk = {}, set()
        body = orjson.dumps({"epoch": epoch, "commitments": {str(k): list(v) for k, v in commitments.items()}})
        for h, url in holders.items():
            r = http.post(f"{url}/dkg/finish", headers=hdr, content=body)
            r.raise_for_status()
            d = r.json()
            if dkg.expected_public_share(h, commitments).hex() != d["public_share"]:
                raise RuntimeError(f"holder {h} reported a public share that does not match its commitments")
            pubs[h] = d["public_share"]
            gpk.add(d["group_public_key"])
        if len(gpk) != 1:
            raise RuntimeError("holders disagree on the group public key")
        return pubs, commitments

    def publish(http: httpx.Client, job: dict, t: dict, epoch: int, version: int, src, rec, pop, pubs,
                commitments, prebuilt=None):
        if prebuilt is None:
            job["stage"] = "building tiers, Bloom filters and exception list"
            idx, stats = build_index(epoch, src, rec, pop)
        else:
            idx, stats = prebuilt
        idx.header["version"] = version
        bundle = idx.to_bytes()
        t["built"] = time.time()
        # D10a: a correction within the same key period also gets a small change file
        prev = S["index"]
        if prev is not None and prebuilt is not None and S["epoch"] == epoch and S["version"] == version - 1:
            d = make_delta(prev, idx)
            if d is not None:
                S["deltas"][(epoch, version - 1)] = d
                job["change_file_bytes"] = len(d)
        if S["epoch"] != epoch:
            S["deltas"] = {}
        t["change_file_ready"] = time.time()
        manifest = make_manifest(sk, epoch, bundle, pubs, commitments, version)
        (sdir / f"bundle_{epoch}.npz").write_bytes(bundle)
        (sdir / f"manifest_{epoch}.json").write_text(json.dumps(manifest))
        with lock:
            S.update(manifest=manifest, bundle=bundle, epoch=epoch, version=version,
                     pubs={int(k): v for k, v in pubs.items()}, src=src, rec=rec, pop=pop, index=idx)
        t["published"] = time.time()
        threading.Thread(target=save_tokens, args=(epoch, version, src, rec, pop), daemon=True).start()
        job["stage"] = "waiting for every bank to switch"
        for b in cfg["banks"].values():
            try:
                http.post(f"{b['url']}/v1/bundle-available", timeout=2)
            except Exception:
                pass
        pending, switched = set(cfg["banks"]), {}
        deadline = time.time() + cfg.get("switch_timeout_s", 120)
        while pending and time.time() < deadline:
            for bid in list(pending):
                try:
                    h = http.get(f"{cfg['banks'][bid]['url']}/health", timeout=2).json()
                    if h.get("epoch") == epoch and h.get("version") == version:
                        switched[bid] = time.time()
                        pending.discard(bid)
                except Exception:
                    pass
            time.sleep(0.05)
        t["all_banks_switched"] = max(switched.values()) if not pending else None
        job["banks_not_switched"] = sorted(pending)
        return stats, bundle, switched, pending

    def finish_job(job, t, epoch, version, stats, bundle, switched, note, remove, kind):
        r0 = t["requested"]
        job.update({
            "status": "done", "stage": "done", "kind": kind, "epoch": epoch, "version": version,
            "stats": stats, "bundle_mb": round(len(bundle) / 1e6, 3),
            "timings_s": {k: (round(v - r0, 3) if v else None) for k, v in t.items()},
            "bank_switch_s": {b: round(v - r0, 3) for b, v in switched.items()},
        })
        S["history"].append({"kind": kind, "epoch": epoch, "version": version, "note": note,
                             "removed": remove, "timings_s": job["timings_s"],
                             "identifiers": stats["identifiers"], "t": r0})
        history_file.write_text(json.dumps(S["history"], default=str))
        (sdir / f"job_{epoch}_{version}.json").write_text(json.dumps(job, indent=1, default=str))

    def record_corrections(remove, note, epoch):
        with lock:
            for item in remove:
                S["corrections"].append({**item, "t": time.time(), "note": note, "epoch": epoch})
            corrections_file.write_text(json.dumps(S["corrections"], indent=1))

    # ---------------------------------------------------------------- rekey
    def run_rekey(job_id: str, remove: list[dict], note: str):
        job = S["jobs"][job_id]
        t = {"requested": time.time()}
        try:
            with httpx.Client(timeout=60) as http:
                epoch = S["epoch"] + 1
                job["stage"] = "key ceremony (DKG) between the three holders"
                pubs, commitments = ceremony(http, epoch)
                t["ceremony_done"] = time.time()
                record_corrections(remove, note, epoch)
                removed = {encode(c["kind"], c["value"]) for c in S["corrections"]}
                job["stage"] = "tokenising the flagged list through the key holders"

                def prog(done, total):
                    job["progress"] = f"{done}/{total} chunks"
                extra = [(x, s) for x, s in S["additions"] if x.encode() not in removed]
                src, rec, pop = tokenise_all(scale, epoch, holders, pubs, cfg["builder_api_key"], removed,
                                             workers, prog, executor(), extra)
                t["tokenised"] = time.time()
                stats, bundle, switched, pending = publish(http, job, t, epoch, 1, src, rec, pop, pubs,
                                                           commitments)
                if not pending:
                    job["stage"] = "deleting old key shares at the holders"
                    for url in holders.values():
                        for old in range(max(1, epoch - 5), epoch):
                            try:
                                http.post(f"{url}/admin/retire", headers=hdr,
                                          content=orjson.dumps({"epoch": old}))
                            except Exception:
                                pass
                    t["old_keys_deleted"] = time.time()
            finish_job(job, t, epoch, 1, stats, bundle, switched, note, remove, "rekey")
        except Exception as e:
            job.update({"status": "failed", "error": f"{type(e).__name__}: {e}"})
        finally:
            S["busy"] = False

    # ---------------------------------------------------------------- fast correction
    def run_correct(job_id: str, remove: list[dict], add: list[dict], note: str):
        job = S["jobs"][job_id]
        t = {"requested": time.time()}
        try:
            with httpx.Client(timeout=60) as http:
                epoch, version = S["epoch"], S["version"] + 1
                pubs = {int(k): v for k, v in S["pubs"].items()}
                commitments = {int(k): tuple(v) for k, v in S["manifest"]["commitments"].items()}
                job["stage"] = "tokenising the changed identifiers (same key)"
                xs_rm = [encode(c["kind"], c["value"]) for c in remove]
                xs_add = [encode(c["kind"], c["value"]) for c in add]
                toks = bulk_tokenise(xs_rm + xs_add, epoch, holders, (1, 2), pubs, cfg["builder_api_key"])
                t["tokenised"] = time.time()
                src, rec = S["src"], S["rec"]
                job["stage"] = "applying the change to the token list"
                rec64 = np.ascontiguousarray(rec[:, 0:8]).view("<u8").ravel()
                rm64 = np.array([np.frombuffer(e[0:8], "<u8")[0] for e in toks[:len(xs_rm)]], np.uint64)
                hit = np.isin(rec64, rm64)
                found = int(hit.sum())
                removed_src, removed_rec = src[hit], rec[hit]
                src, rec = src[~hit], rec[~hit]
                new_src = np.array([int(c["source"]) for c in add], np.uint8)
                new_rec = np.frombuffer(b"".join(
                    e[0:8] + (slot_bytes(e, BLOOM_SLOT[s]) if s in BLOOM_SLOT else bytes(16))
                    for e, s in zip(toks[len(xs_rm):], new_src)), np.uint8).reshape(-1, 24)
                if xs_add:
                    src, rec = np.concatenate([src, new_src]), np.concatenate([rec, new_rec])
                # Only what changed is rebuilt; Bloom filters are not (D10)
                prebuilt = apply_correction(S["index"], src, removed_src, removed_rec, new_src, new_rec, S["pop"])
                prebuilt[0].header["version"] = version
                job["rows_removed"] = found
                record_corrections(remove, note, epoch)
                if xs_add:
                    with lock:
                        S["additions"] += [[x.decode(), int(c["source"])] for x, c in zip(xs_add, add)]
                        additions_file.write_text(json.dumps(S["additions"]))
                stats, bundle, switched, _ = publish(http, job, t, epoch, version, src, rec, S["pop"], pubs,
                                                     commitments, prebuilt=prebuilt)
            finish_job(job, t, epoch, version, stats, bundle, switched, note, remove + add, "correction")
        except Exception as e:
            job.update({"status": "failed", "error": f"{type(e).__name__}: {e}"})
        finally:
            S["busy"] = False

    # ---------------------------------------------------------------- routes
    def start_job(target, *args):
        if S["busy"]:
            raise HTTPException(409, "a rebuild is already running")
        S["busy"] = True
        job_id = uuid.uuid4().hex[:8]
        S["jobs"][job_id] = {"id": job_id, "status": "running", "stage": "starting"}
        threading.Thread(target=target, args=(job_id, *args), daemon=True).start()
        return {"job": job_id}

    @app.post("/admin/rekey")
    async def rekey(req: Request):
        require(req)
        body = orjson.loads(await req.body() or b"{}")
        remove = body.get("remove", [])
        for c in remove:
            encode(c["kind"], c["value"])
        return start_job(run_rekey, remove, body.get("note", "scheduled key change"))

    app.add_api_route("/admin/rebuild", rekey, methods=["POST"])          # alias

    @app.post("/admin/correct")
    async def correct(req: Request):
        require(req)
        if S["rec"] is None:
            raise HTTPException(409, "no tokens in memory for this epoch (restarted?); run a rekey instead")
        body = orjson.loads(await req.body() or b"{}")
        remove, add = body.get("remove", []), body.get("add", [])
        for c in remove + add:
            encode(c["kind"], c["value"])
        for c in add:
            if int(c.get("source", 0)) not in SOURCES:
                raise HTTPException(400, "each added identifier needs a valid source code")
        return start_job(run_correct, remove, add, body.get("note", "correction"))

    @app.get("/admin/job/{job_id}")
    async def job(job_id: str):
        if job_id not in S["jobs"]:
            raise HTTPException(404)
        return S["jobs"][job_id]

    @app.get("/v1/manifest")
    async def manifest():
        if not S["manifest"]:
            raise HTTPException(404, "no bundle yet")
        return S["manifest"]

    @app.get("/v1/delta/{epoch}/{from_version}")
    async def delta(epoch: int, from_version: int):
        """D10a: change file from version from_version to from_version + 1. Not
        signed on its own: the bank checks its result against the signed manifest."""
        d = S["deltas"].get((epoch, from_version))
        if d is None:
            raise HTTPException(404, "no change file; download the full list")
        return Response(d, media_type="application/octet-stream")

    @app.get("/v1/bundle/{epoch}")
    async def bundle(epoch: int):
        if not S["manifest"] or epoch != S["epoch"]:
            raise HTTPException(404)
        return Response(S["bundle"], media_type="application/octet-stream")

    @app.get("/health")
    async def health():
        return {"epoch": S["epoch"], "version": S["version"], "busy": S["busy"],
                "bundle_mb": round(len(S["bundle"]) / 1e6, 3) if S["bundle"] else None,
                "identifiers": int(len(S["src"])) if S["src"] is not None else None}

    @app.get("/v1/history")
    async def history():
        return {"history": S["history"][-20:][::-1], "corrections": S["corrections"][-20:][::-1],
                "jobs": list(S["jobs"].values())[-5:][::-1]}

    @app.get("/v1/topology")
    async def topology():
        """For the dashboard: where everything runs (no secrets)."""
        return {"holders": {k: {"name": v["name"], "url": v["url"]} for k, v in cfg["holders"].items()},
                "banks": {k: {"display": v["display"], "url": v["url"], "country": v.get("country", "IN")}
                          for k, v in cfg["banks"].items()},
                "builder": cfg["builder_url"], "scale": cfg["scale"]}

    @app.post("/admin/leak-test")
    async def leak_test(req: Request):
        """What can someone do with a stolen copy of a bank's list? See demo/leak_test.py."""
        require(req)
        from demo.leak_test import run_leak_test
        import asyncio
        return await asyncio.to_thread(run_leak_test, cfg, S["bundle"], S["manifest"], 20_000)

    @app.post("/admin/insider-test")
    async def insider_test(req: Request):
        """Demo of metering: an insider at a small co-operative bank uses the bank's
        API credentials to send bulk lookups (as if testing lakhs of mobile
        numbers). The key holder's token bucket for that bank runs dry."""
        require(req)
        from mulesieve.oprf import s_random, smul_base
        key = cfg["demo_insider_key"]
        client = next(c for k, c in cfg["clients"].items() if k == key)
        epoch = S["epoch"]
        sent = allowed = 0
        first_block = None
        retry_after = None
        async with httpx.AsyncClient(timeout=30) as http:
            for i in range(40):
                elems = [smul_base(s_random()).hex() for _ in range(250)]
                r = await http.post(f"{holders[1]}/v1/evaluate", content=orjson.dumps({"epoch": epoch, "elements": elems}),
                                    headers={"authorization": f"Bearer {key}", "content-type": "application/json"})
                sent += len(elems)
                if r.status_code == 200:
                    allowed += len(elems)
                elif r.status_code == 429:
                    first_block = first_block or sent
                    retry_after = r.json().get("retry_after_s")
                    break
        valid_mobiles = 4_000_000_000
        rate = client["refill_per_sec"]
        big = next(c for c in cfg["clients"].values() if c["id"] == "DEMO-BANK-A")["refill_per_sec"]
        return {
            "client": client["id"], "allowance_per_sec": rate, "burst": client["capacity"],
            "lookups_sent": sent, "lookups_answered": allowed, "blocked_after": first_block,
            "retry_after_s": retry_after,
            "days_to_test_all_mobiles_at_this_allowance": round(valid_mobiles / rate / 86400),
            "days_for_largest_bank_allowance": round(valid_mobiles / big / 86400, 1),
            "note": ("Metering does not make bulk testing impossible for a large bank; it makes it slow "
                     "and visible. A bank whose lookups far exceed its new-payee payments for weeks "
                     "stands out in the holders' counts (NPCI, as a holder, knows each bank's payment volume)."),
        }

    @app.get("/")
    async def dashboard():
        return FileResponse(WEB / "ops.html")

    @app.get("/demo-admin-secret")
    async def demo_secret():
        """Demo only, so the dashboard buttons work on one laptop. Never in production."""
        return {"admin": admin, "insider_key": cfg.get("demo_insider_key")}

    return app


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default=None)
    a = ap.parse_args()
    cfgmod.precise_timers()
    cfg = cfgmod.load(a.config)
    host, port = cfg["builder_url"].split("//")[1].split(":")
    uvicorn.run(build_app(cfg), host=cfg.get("bind", host), port=int(port), log_level="warning",
                access_log=False)


if __name__ == "__main__":
    main()
