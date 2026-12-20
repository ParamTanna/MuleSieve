"""A bank's (or payment app's) screening service, plus the demo payment app.

Where it sits (DECISIONS.md, D3): when a customer enters a payee, the payer's
side resolves the payee (NPCI's Validate Address step; NPCI's limit for it is
10 seconds). MuleSieve screening runs alongside that step, on the identifiers
the payer's side actually has there: the UPI ID and, for a numeric UPI ID or
a typed mobile number, the mobile number.

What this service holds: the signed token bundle for the current epoch (about
41 MB at national scale), nothing readable. What it sends out: blinded points
only. What it decides: CLEAR, WARN, COOLING_OFF or STOP, with the reason.

If the key holders cannot be reached in time (fewer than two good answers in
1.5 s), the result is UNSCREENED and the payment proceeds with a notice
("fail open"). A fraud check that is down must not stop UPI; this mirrors how
FRI and DPIP are described: advisory, with the final decision at the bank
(D6). It is a setting, so a bank can choose otherwise.

Run:  python -m services.bank --bank DEMO-BANK-A
"""
from __future__ import annotations

import argparse
import asyncio
import hmac
import random
import secrets
import time
import uuid
from contextlib import asynccontextmanager
from collections import OrderedDict, deque
from pathlib import Path

import httpx
import orjson
import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, ORJSONResponse

from mulesieve import config as cfgmod
from mulesieve import synth
from mulesieve.bundle import BundleRejected, TierIndex, apply_delta, verify_manifest, verify_manifest_and_bundle
from mulesieve.client import ScreeningClient
from mulesieve.identifiers import encode, mobile_from_vpa, normalise_account, normalise_mobile, normalise_vpa
from mulesieve.metering import Meter
from mulesieve.policy import (CLEAR, COOLING_OFF, COOLING_OFF_MINUTES, SEVERITY, STOP, UNSCREENED, WARN,
                              SOURCES, customer_message)

WEB = Path(__file__).resolve().parent.parent / "web"


def build_app(cfg: dict, bank_id: str) -> FastAPI:
    me = cfg["banks"][bank_id]

    @asynccontextmanager
    async def lifespan(_app):
        client_holder["c"] = ScreeningClient(holders, me["api_key"], hedge_ms=cfg.get("hedge_ms", 150),
                                             deadline_ms=cfg.get("deadline_ms", 1500),
                                             preferred=tuple(me.get("preferred_holders", (1, 2))))
        task = asyncio.create_task(sync_loop())
        yield
        task.cancel()
        await client_holder["c"].aclose()

    app = FastAPI(title=f"MuleSieve screening: {me['display']}", default_response_class=ORJSONResponse,
                  lifespan=lifespan)
    app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])
    holders = {int(k): v["url"] for k, v in cfg["holders"].items()}
    pinned_builder_key = cfg["builder_public_key"]
    directory = synth.directory()

    S = {
        "index": None, "manifest": None, "pubs": None, "epoch": 0, "version": 0, "switched_at": None,
        "switch_log": deque(maxlen=20), "rejected_bundles": 0,
        "downloaded": {"full_lists": 0, "full_bytes": 0, "change_files": 0, "change_bytes": 0},
        "cache": OrderedDict(),                       # (epoch, identifier) -> expanded token
        "screens": OrderedDict(), "payments": OrderedDict(),
        "recent": deque(maxlen=30), "counts": {d: 0 for d in SEVERITY},
    }
    customer_meter = Meter(*cfg.get("customer_bucket", (100, 2 / 60)))      # DICT's individual bucket
    # D19: a foreign payment firm does not hold the list. It asks its Indian
    # sponsor bank for one answer per payment, sending only the finished token.
    sponsor = me.get("sponsor")                       # e.g. {"bank": "DEMO-BANK-A", "partner_key": "..."}
    partners = me.get("partners", {})                 # sponsor side: partner_key -> {"id", "capacity", "refill_per_sec"}
    partner_meter = Meter(default_capacity=0, default_refill=0)
    for pk_, pc in partners.items():
        partner_meter.set_limit(pc["id"], pc["capacity"], pc["refill_per_sec"])
    S_partner = {"answered": {}, "net_delay": {"rtt_ms": {}, "jitter": 0.0}}
    client_holder = {"c": None}
    refresh_now = asyncio.Event()

    # ------------------------------------------------------------ bundle sync
    async def try_change_files(http: httpx.AsyncClient, m: dict):
        """D10a: rebuild the new version from the current one plus change files.
        Returns (index, bytes downloaded) if the result matches the signed
        manifest, else None, and the caller downloads the full list."""
        if S["index"] is None or m["epoch"] != S["epoch"] or m.get("version", 1) <= S["version"]:
            return None
        files = []
        for v in range(S["version"], m["version"]):
            r = await http.get(f"{cfg['builder_url']}/v1/delta/{m['epoch']}/{v}")
            if r.status_code != 200:
                return None
            files.append(r.content)

        def rebuild():
            idx = S["index"]
            for d in files:
                idx = apply_delta(idx, d)
            verify_manifest_and_bundle(m, idx.to_bytes(), pinned_builder_key)   # signature, SHA-256, DKG
            return idx
        try:
            return await asyncio.to_thread(rebuild), sum(len(d) for d in files)
        except Exception:
            return None

    async def sync_once(http: httpx.AsyncClient):
        m = (await http.get(f"{cfg['builder_url']}/v1/manifest")).json()
        if (m["epoch"], m.get("version", 1)) == (S["epoch"], S["version"]):
            return
        if sponsor:                                   # D19: manifest only, the list stays in India
            if (m["epoch"], m.get("version", 1)) < (S["epoch"], S["version"]):
                return
            try:
                verify_manifest(m, pinned_builder_key)
            except BundleRejected as e:
                S["rejected_bundles"] += 1
                S["switch_log"].append({"t": time.time(), "event": f"REJECTED manifest {m['epoch']}: {e}"})
                return
            new_key = m["epoch"] != S["epoch"]
            S["manifest"], S["pubs"] = m, {int(k): bytes.fromhex(v) for k, v in m["public_shares"].items()}
            S["epoch"], S["version"] = m["epoch"], m.get("version", 1)
            if new_key:
                S["cache"].clear()
            S["switched_at"] = time.time()
            S["switch_log"].append({"t": S["switched_at"], "event":
                                    f"signed manifest {m['epoch']}.{S['version']} checked; list stays with the sponsor bank in India"})
            return
        if (m["epoch"], m.get("version", 1)) > (S["epoch"], S["version"]):
            got = await try_change_files(http, m)
            if got is not None:
                idx, nbytes = got
                S["downloaded"]["change_files"] += 1
                S["downloaded"]["change_bytes"] += nbytes
                S["index"], S["manifest"] = idx, m
                S["version"] = m.get("version", 1)
                S["switched_at"] = time.time()
                S["switch_log"].append({"t": S["switched_at"], "event":
                                        f"correction: epoch {m['epoch']} version {S['version']} "
                                        f"(change file, {nbytes:,} bytes; checked against the signed list)",
                                        "bundle_mb": round(m["size"] / 1e6, 3), "change_bytes": nbytes})
                return
        data = (await http.get(f"{cfg['builder_url']}/v1/bundle/{m['epoch']}")).content
        S["downloaded"]["full_lists"] += 1
        S["downloaded"]["full_bytes"] += len(data)
        try:
            verify_manifest_and_bundle(m, data, pinned_builder_key)
        except BundleRejected as e:
            S["rejected_bundles"] += 1
            S["switch_log"].append({"t": time.time(), "event": f"REJECTED epoch {m['epoch']}: {e}"})
            return
        if (m["epoch"], m.get("version", 1)) < (S["epoch"], S["version"]):
            # A validly signed but older list: someone is replaying it to undo a
            # correction or bring back an old key period (D11).
            S["rejected_bundles"] += 1
            S["switch_log"].append({"t": time.time(), "event":
                                    f"REJECTED older list {m['epoch']}.{m.get('version', 1)}"})
            return
        idx = await asyncio.to_thread(TierIndex.from_bytes, data)
        pubs = {int(k): bytes.fromhex(v) for k, v in m["public_shares"].items()}
        # Swap everything at once, so lookups never mix epochs
        new_key = m["epoch"] != S["epoch"]
        S["index"], S["manifest"], S["pubs"] = idx, m, pubs
        S["epoch"], S["version"] = m["epoch"], m.get("version", 1)
        if new_key:
            S["cache"].clear()               # tokens under the old key are now meaningless
        S["switched_at"] = time.time()
        S["switch_log"].append({"t": S["switched_at"],
                                "event": (f"new key: epoch {m['epoch']}" if new_key else
                                          f"correction: epoch {m['epoch']} version {S['version']}"),
                                "bundle_mb": round(len(data) / 1e6, 3)})

    async def sync_loop():
        last_err = None
        async with httpx.AsyncClient(timeout=30) as http:
            while True:
                try:
                    await sync_once(http)
                    last_err = None
                except Exception as e:      # builder unreachable or a bad download: keep the current list, retry
                    err = f"sync failed: {type(e).__name__}: {e}"
                    if err != last_err:     # log each new failure once, so retries do not flood the log
                        S["switch_log"].append({"t": time.time(), "event": err})
                    last_err = err
                try:
                    await asyncio.wait_for(refresh_now.wait(), timeout=cfg.get("poll_s", 5))
                except asyncio.TimeoutError:
                    pass
                refresh_now.clear()

    @app.post("/v1/bundle-available")
    async def bundle_available():
        """The builder pings this after publishing. We still verify everything."""
        refresh_now.set()
        return {"ok": True}

    # ------------------------------------------------------------ screening
    async def screen_identifiers(ids: list[tuple[str, str]], ref: str | None = None) -> dict:
        """ids: [(kind, value)]. Screens all of them in ONE round trip.
        ref: random lookup reference (D18); the holders refund the lookup if a payment follows."""
        t0 = time.perf_counter()
        if S["index"] is None and not (sponsor and S["pubs"]):
            return {"decision": UNSCREENED, "reason": "no list loaded yet", "trace": {}}
        epoch, idx, pubs = S["epoch"], S["index"], S["pubs"]
        xs = [encode(k, v) for k, v in ids]
        cached = {x: S["cache"].get((epoch, x)) for x in xs}
        todo = [x for x in xs if cached[x] is None]
        trace = {"epoch": epoch, "identifiers": [x.decode() for x in xs],
                 "from_cache": [x.decode() for x in xs if cached[x] is not None]}
        if todo:
            toks, tr = await client_holder["c"].tokenise_batched(todo, epoch, pubs, ref=ref)
            if ref:
                trace["lookup_ref"] = ref
            trace.update(tr)
            if toks is None:
                S["counts"][UNSCREENED] += 1
                trace["ms_total"] = round((time.perf_counter() - t0) * 1e3, 2)
                return {"decision": UNSCREENED, "trace": trace, "epoch": epoch}
            for x, tok in zip(todo, toks):
                cached[x] = tok
                S["cache"][(epoch, x)] = tok
                if len(S["cache"]) > 100_000:
                    S["cache"].popitem(last=False)
        t_l = time.perf_counter()
        results = []
        if sponsor:                                   # D19: one answer per payment from the sponsor bank in India
            try:
                r = await client_holder["c"].http.post(
                    f"{cfg['banks'][sponsor['bank']]['url']}/v1/partner-lookup",
                    headers={"authorization": f"Bearer {sponsor['partner_key']}", "content-type": "application/json"},
                    content=orjson.dumps({"epoch": epoch, "tokens": [cached[x].hex() for x in xs]}))
                r.raise_for_status()
                answers = r.json()["results"]
            except Exception as e:
                S["counts"][UNSCREENED] += 1
                trace["sponsor_error"] = type(e).__name__
                trace["ms_total"] = round((time.perf_counter() - t0) * 1e3, 2)
                return {"decision": UNSCREENED, "trace": trace, "epoch": epoch}
            trace["ms_sponsor"] = round((time.perf_counter() - t_l) * 1e3, 2)
            for x, a in zip(xs, answers):
                results.append({"identifier": x.decode(), **a, "token_hex": cached[x][:32].hex()})
            worst = max(results, key=lambda r: SEVERITY[r["decision"]])
            trace["ms_total"] = round((time.perf_counter() - t0) * 1e3, 2)
            S["counts"][worst["decision"]] += 1
            return {"decision": worst["decision"], "source_code": worst["source_code"], "results": results,
                    "trace": trace, "epoch": epoch}
        for x in xs:
            lk = idx.lookup(cached[x])
            results.append({"identifier": x.decode(), "decision": lk.decision, "tier": lk.tier,
                            "source": SOURCES[lk.source_code].key if lk.source_code else None,
                            "source_code": lk.source_code, "via": lk.via,
                            "token_hex": cached[x][:32].hex()})
        worst = max(results, key=lambda r: SEVERITY[r["decision"]])
        trace["ms_lookup"] = round((time.perf_counter() - t_l) * 1e3, 3)
        trace["ms_total"] = round((time.perf_counter() - t0) * 1e3, 2)
        S["counts"][worst["decision"]] += 1
        return {"decision": worst["decision"], "source_code": worst["source_code"], "results": results,
                "trace": trace, "epoch": epoch}

    def payee_identifiers(raw: str) -> tuple[list[tuple[str, str]], dict]:
        raw = raw.strip()
        if ":" in raw:                              # bank transfer: IFSC:account (IMPS/NEFT style)
            ifsc, _, acct = raw.partition(":")
            acc = normalise_account(ifsc, acct)
            entry = directory.get(acc, {"name": None, "vpa": None, "mobile": None})
            return [("acc", acc)], {**entry, "vpa": None, "mobile": None}
        if "@" in raw:
            vpa = normalise_vpa(raw)
            entry = directory.get(vpa, {"name": None, "vpa": vpa, "mobile": None})
            ids = [("vpa", vpa)]
            mob = mobile_from_vpa(vpa)
            if mob:
                ids.append(("mob", mob))
            return ids, entry
        mob = normalise_mobile(raw)
        entry = directory.get(mob, {"name": None, "vpa": None, "mobile": mob})
        ids = [("mob", mob)]
        if entry.get("vpa"):
            ids.append(("vpa", entry["vpa"]))       # the UPI number resolves to this VPA
        return ids, entry

    @app.post("/v1/resolve")
    async def resolve(req: Request):
        """Payer typed a payee. Validate Address and screening, together."""
        body = orjson.loads(await req.body())
        payer = body.get("payer", "demo-customer")
        ok, wait = customer_meter.take(payer)
        if not ok:
            raise HTTPException(429, f"Too many new payees checked. Try again in {int(min(wait, 86_400))} s.")
        try:
            ids, entry = payee_identifiers(body["payee"])
        except ValueError as e:
            raise HTTPException(400, str(e))
        # D18: a random reference for this one screening. It goes to the key holders
        # with the blinded points and, in a real deployment, inside the UPI payment
        # message, so the switch can tell the holders "this lookup led to a payment".
        ref = secrets.token_hex(16)
        res = await screen_identifiers(ids, ref)
        res["lookup_ref"], res["payer"] = ref, payer
        display = entry.get("name") or body["payee"]
        res["payee"] = {"display": display, "vpa": entry.get("vpa"), "mobile_masked":
                        ("XXXXXX" + entry["mobile"][-4:]) if entry.get("mobile") else None}
        res["message"] = customer_message(res["decision"], res.get("source_code"), display)
        sid = uuid.uuid4().hex[:10]
        res["screen_id"] = sid
        S["screens"][sid] = res
        if len(S["screens"]) > 2000:
            S["screens"].popitem(last=False)
        S["recent"].append({"t": time.time(), "payee": display, "decision": res["decision"],
                            "ms": res["trace"].get("ms_total"), "epoch": res.get("epoch"),
                            "hedged": res["trace"].get("hedged"),
                            "used_holders": res["trace"].get("used_holders")})
        return res

    @app.post("/v1/screen")
    async def screen(req: Request):
        """API form (used by benchmarks): {"identifiers": [{"kind":..,"value":..}]}"""
        body = orjson.loads(await req.body())
        ids = [(i["kind"], i["value"]) for i in body["identifiers"]]
        res = await screen_identifiers(ids)
        if not body.get("trace", False):
            res["trace"] = {k: res["trace"].get(k) for k in ("ms_total", "hedged", "used_holders", "epoch")}
        return res

    # ------------------------------------------------------------ payments
    def payment_went_out(p: dict):
        """D18. In a real deployment NPCI's switch sees the payment carry the lookup
        reference and tells the key holders. In this demo the bank process sends that
        message with the switch's credential, standing in for the switch. A stopped or
        cancelled payment sends nothing, so its lookup stays charged."""
        ref, key = p.get("lookup_ref"), cfg.get("switch_key")
        if p.get("payer"):
            customer_meter.refund(p["payer"], 1)
        if not ref or not key:
            return

        async def tell_holders():
            async with httpx.AsyncClient(timeout=5) as http:
                for url in holders.values():
                    try:
                        await http.post(f"{url}/v1/payment-sent", headers={"authorization": f"Bearer {key}"},
                                        content=orjson.dumps({"refs": [ref]}))
                    except Exception:
                        pass
        asyncio.create_task(tell_holders())

    @app.post("/v1/pay")
    async def pay(req: Request):
        body = orjson.loads(await req.body())
        scr = S["screens"].get(body["screen_id"])
        if scr is None:
            raise HTTPException(404, "screen the payee first")
        amount = float(body["amount"])
        d = scr["decision"]
        pid = uuid.uuid4().hex[:10]
        p = {"id": pid, "payee": scr["payee"]["display"], "amount": amount, "decision": d,
             "created": time.time(), "epoch": scr.get("epoch")}
        if d == STOP:
            p.update(status="DECLINED", message=scr["message"])
        elif d == WARN and not body.get("confirm_warning"):
            return {"status": "NEEDS_CONFIRMATION", "message": scr["message"]}
        elif d == COOLING_OFF:
            p.update(status="HELD", release_at=time.time() + COOLING_OFF_MINUTES * 60,
                     message=scr["message"])
        else:
            p.update(status="SENT", warned=(d == WARN), unscreened=(d == UNSCREENED))
        p["lookup_ref"], p["payer"] = scr.get("lookup_ref"), scr.get("payer")
        S["payments"][pid] = p
        if p["status"] == "SENT":
            payment_went_out(p)
        return p

    @app.post("/v1/payments/{pid}/cancel")
    async def cancel(pid: str):
        p = S["payments"].get(pid)
        if not p or p["status"] != "HELD":
            raise HTTPException(400, "only a held payment can be cancelled")
        p.update(status="CANCELLED", cancelled_at=time.time())
        return p

    @app.post("/v1/payments/{pid}/fast-forward")
    async def fast_forward(pid: str):
        """Demo only: pretend the cooling-off period has passed."""
        p = S["payments"].get(pid)
        if not p or p["status"] != "HELD":
            raise HTTPException(400, "not held")
        p.update(status="SENT", sent_after_cooling_off=True)
        payment_went_out(p)
        return p

    @app.get("/v1/payments")
    async def payments():
        now = time.time()
        for p in S["payments"].values():
            if p["status"] == "HELD" and now >= p["release_at"]:
                p.update(status="SENT", sent_after_cooling_off=True)
                payment_went_out(p)
        return list(S["payments"].values())[-20:][::-1]

    # ------------------------------------------------------------ visibility
    @app.post("/v1/partner-lookup")
    async def partner_lookup(req: Request):
        """D19. Sponsor-bank side: a foreign partner sends finished tokens (never
        identifiers) and gets one answer per token. The list never leaves India;
        only the answer for this payment does (the foreign leg of one transaction)."""
        key = (req.headers.get("authorization") or "").removeprefix("Bearer ")
        partner = partners.get(key)
        if partner is None:
            raise HTTPException(401, "unknown partner")
        rtt = S_partner["net_delay"]["rtt_ms"].get(partner["id"], 0.0)
        if rtt:
            j = S_partner["net_delay"]["jitter"]
            await asyncio.sleep((rtt + (random.expovariate(1 / (j * rtt)) if j else 0.0)) / 1e3)
        body = orjson.loads(await req.body())
        tokens = [bytes.fromhex(t) for t in body["tokens"]][:16]
        if int(body["epoch"]) != S["epoch"] or S["index"] is None:
            raise HTTPException(409, f"sponsor is on key period {S['epoch']}")
        ok, wait = partner_meter.take(partner["id"], len(tokens))
        if not ok:
            return ORJSONResponse({"error": "rate limit", "retry_after_s": round(wait, 2)}, status_code=429)
        S_partner["answered"][partner["id"]] = S_partner["answered"].get(partner["id"], 0) + len(tokens)
        out = []
        for t in tokens:
            lk = S["index"].lookup(t)
            out.append({"decision": lk.decision, "tier": lk.tier, "via": "sponsor bank in India: " + lk.via,
                        "source": SOURCES[lk.source_code].key if lk.source_code else None,
                        "source_code": lk.source_code})
        return {"results": out, "epoch": S["epoch"]}

    @app.post("/admin/net-delay")
    async def bank_net_delay(req: Request):
        """Bench only: modelled round trip for a partner's lookups (bench/bench_network.py)."""
        if not hmac.compare_digest(req.headers.get("authorization", ""), f"Bearer {cfg['admin_secret']}"):
            raise HTTPException(401, "unauthorised")
        body = orjson.loads(await req.body() or b"{}")
        S_partner["net_delay"] = {"rtt_ms": {k: float(v) for k, v in body.get("rtt_ms", {}).items()},
                                  "jitter": float(body.get("jitter", 0.0))}
        return S_partner["net_delay"]

    @app.get("/health")
    async def health():
        return {"bank": bank_id, "display": me["display"], "epoch": S["epoch"], "version": S["version"],
                "switched_at": S["switched_at"]}

    @app.get("/v1/state")
    async def state():
        idx = S["index"]
        return {
            "bank": bank_id, "display": me["display"], "country": me.get("country", "IN"),
            "epoch": S["epoch"], "version": S["version"], "switched_at": S["switched_at"],
            "bundle": None if idx is None else {
                "mb_in_memory": round(idx.nbytes / 1e6, 3),
                "confirmed_tokens": int(len(idx.confirmed.keys)),
                "exception_tokens": int(len(idx.exceptions.keys)),
                "blooms": {SOURCES[c].key: {"n": bf.n, "k": bf.k, "bits_per_id": round(bf.bits_per_item, 2),
                                            "target_fpr": bf.target_fpr} for c, bf in idx.blooms.items()},
                "readable_identifiers_held": 0,
            },
            "switch_log": list(S["switch_log"]), "rejected_bundles": S["rejected_bundles"],
            "counts": S["counts"], "recent": list(S["recent"])[::-1],
            "customer_metering": customer_meter.snapshot(),
            "downloaded": S["downloaded"],
            "list_location": (f"kept in India by {sponsor['bank']} (sponsor bank); this firm holds no list"
                              if sponsor else "held here as tokens"),
            "partner_lookups_answered": S_partner["answered"],
            "cooling_off_minutes": COOLING_OFF_MINUTES,
        }

    @app.get("/v1/demo-payees")
    async def demo_payees():
        return [{"vpa": v, "mobile": m, "name": n, "note": note}
                for v, m, n, _s, note in synth.DEMO_PAYEES]

    @app.get("/")
    async def app_page():
        return FileResponse(WEB / "app.html")

    return app


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bank", required=True)
    ap.add_argument("--config", default=None)
    a = ap.parse_args()
    cfgmod.precise_timers()
    cfg = cfgmod.load(a.config)
    host, port = cfg["banks"][a.bank]["url"].split("//")[1].split(":")
    uvicorn.run(build_app(cfg, a.bank), host=cfg.get("bind", host), port=int(port), log_level="warning",
                access_log=False)


if __name__ == "__main__":
    main()
