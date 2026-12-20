"""Key holder service. Three of these run, e.g. at RBIH, NPCI and I4C.

What a key holder does:
  - takes part in the key ceremony (DKG) for each new epoch and keeps only
    its own share s_j;
  - answers blinded evaluation requests from banks and the list builder,
    with a DLEQ proof that it used its committed share (RFC 9497 VOPRF);
  - meters every client (token bucket per bank), and gives a lookup's
    tokens back when the payment switch reports that a payment followed it
    (DECISIONS.md, D18, as Brazil's Pix directory does);
  - deletes the shares of retired epochs, so old token lists become useless
    for good, even if this holder is later hacked.

What a key holder never sees: any payee identifier. Each request carries
random-looking points r*H(x) with a fresh r each time, so two lookups of the
same payee look unrelated (RFC 9497 section 7.1, "obliviousness").

What it logs: per-client counts and timings. It keeps the last 5 blinded points in memory for
the dashboard (/metrics); they are random group elements and say nothing about the payee.

Run:  python -m services.keyholder --holder 1
"""
from __future__ import annotations

import argparse
import asyncio
import hmac
import json
import os
import random
import threading
import time
from collections import OrderedDict, deque
from concurrent.futures import ThreadPoolExecutor

import httpx
import orjson
import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import ORJSONResponse

from mulesieve import config as cfgmod
from mulesieve import dkg
from mulesieve.metering import Meter
from mulesieve.oprf import blind_evaluate_batch

POOL = ThreadPoolExecutor(max_workers=max(4, (os.cpu_count() or 4)))


def build_app(cfg: dict, holder: int) -> FastAPI:
    app = FastAPI(title=f"MuleSieve key holder {holder}", default_response_class=ORJSONResponse)
    # Demo only: lets the operations dashboard (another port) read /metrics.
    app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])
    me = cfg["holders"][str(holder)]
    sdir = cfgmod.state_dir(cfg, f"holder{holder}")
    peer_secret = cfg["holder_peer_secret"]
    admin_secret = cfg["admin_secret"]

    clients = cfg["clients"]                      # api_key -> {id, role, capacity, refill_per_sec}
    meter = Meter(default_capacity=0, default_refill=0)
    for c in clients.values():
        meter.set_limit(c["id"], c["capacity"], c["refill_per_sec"])

    S = {
        "epochs": {},            # epoch -> HolderKeyState
        "pending": {},           # epoch -> {"received": {dealer: share_hex}, "commitments": {dealer: (C0,C1)}}
        "down": False,
        "net_delay": {"rtt_ms": {}, "jitter": 0.0},   # modelled network delay per client (bench only)
        "audit": deque(maxlen=300),
        "last_seen": deque(maxlen=5),          # demo only: shows what a holder actually receives
        "eval_ms": deque(maxlen=5000),
        # D18: lookup reference -> (client id, time, elements). The reference is a
        # random nonce made by the bank for one screening; it says nothing about
        # the payee. Kept 2 hours (longer than the 60-minute cooling-off hold).
        "refs": OrderedDict(),
    }
    REF_TTL_S, REF_MAX = 2 * 3600, 500_000
    MAX_POINTS_PER_PAYEE = 2   # a VPA plus the mobile behind it, or a mobile plus its VPA
    lock = threading.Lock()

    # ---------------------------------------------------------- persistence
    def save_epoch(st: dkg.HolderKeyState):
        (sdir / f"epoch_{st.epoch}.json").write_text(json.dumps({
            "holder": st.holder, "epoch": st.epoch, "share": st.share.hex(),
            "public_share": st.public_share.hex(), "group_public_key": st.group_public_key.hex(),
            "commitments": {str(k): list(v) for k, v in st.all_commitments.items()}}))

    for f in sorted(sdir.glob("epoch_*.json")):
        d = json.loads(f.read_text())
        S["epochs"][d["epoch"]] = dkg.HolderKeyState(
            d["holder"], d["epoch"], bytes.fromhex(d["share"]), bytes.fromhex(d["public_share"]),
            bytes.fromhex(d["group_public_key"]),
            {int(k): tuple(v) for k, v in d["commitments"].items()})

    def audit(event: str, **kw):
        S["audit"].append({"t": round(time.time(), 3), "event": event, **kw})

    def require(req: Request, secret: str):
        if not hmac.compare_digest(req.headers.get("authorization", ""), f"Bearer {secret}"):
            raise HTTPException(401, "unauthorised")

    # ------------------------------------------------------------ key ceremony
    @app.post("/dkg/deal")
    async def dkg_deal(req: Request):
        """Start of a ceremony: deal my contribution to every holder."""
        require(req, admin_secret)
        body = orjson.loads(await req.body())
        epoch = int(body["epoch"])
        if epoch in S["epochs"]:
            raise HTTPException(409, "epoch already exists")
        d = dkg.deal(holder)
        with lock:
            p = S["pending"].setdefault(epoch, {"received": {}, "commitments": {}})
            p["received"][holder] = d.shares[holder]
            p["commitments"][holder] = d.commitments
        async with httpx.AsyncClient(timeout=10) as client:
            for j, peer in cfg["holders"].items():
                if int(j) == holder:
                    continue
                # Production: mutually authenticated TLS between holders, and the
                # share encrypted to holder j's long-term key. Here: a shared secret.
                r = await client.post(f"{peer['url']}/dkg/receive",
                                      headers={"authorization": f"Bearer {peer_secret}"},
                                      content=orjson.dumps({"epoch": epoch, "dealer": holder,
                                                            "share": d.shares[int(j)],
                                                            "commitments": d.commitments}))
                r.raise_for_status()
        audit("dkg_deal", epoch=epoch)
        return {"holder": holder, "epoch": epoch, "commitments": d.commitments}

    @app.post("/dkg/receive")
    async def dkg_receive(req: Request):
        require(req, peer_secret)
        body = orjson.loads(await req.body())
        epoch, dealer = int(body["epoch"]), int(body["dealer"])
        with lock:
            p = S["pending"].setdefault(epoch, {"received": {}, "commitments": {}})
            p["received"][dealer] = body["share"]
            p["commitments"][dealer] = tuple(body["commitments"])
        return {"ok": True}

    @app.post("/dkg/finish")
    async def dkg_finish(req: Request):
        """Combine. The broadcast commitments must equal the ones each dealer sent
        me privately; otherwise a dealer told different holders different things."""
        require(req, admin_secret)
        body = orjson.loads(await req.body())
        epoch = int(body["epoch"])
        broadcast = {int(k): tuple(v) for k, v in body["commitments"].items()}
        with lock:
            p = S["pending"].get(epoch)
            if not p:
                raise HTTPException(404, "no ceremony in progress for this epoch")
            if {k: tuple(v) for k, v in p["commitments"].items()} != broadcast:
                raise HTTPException(400, "commitments differ from what dealers sent me")
            st = dkg.finish(holder, epoch, p["received"], broadcast)
            S["epochs"][epoch] = st
            del S["pending"][epoch]
        save_epoch(st)
        audit("dkg_finish", epoch=epoch)
        return {"holder": holder, "epoch": epoch, "public_share": st.public_share.hex(),
                "group_public_key": st.group_public_key.hex()}

    @app.post("/admin/retire")
    async def retire(req: Request):
        """Delete the share of an old epoch. After this, nobody can make tokens for
        that epoch again: a leaked old list is permanently useless."""
        require(req, admin_secret)
        epoch = int(orjson.loads(await req.body())["epoch"])
        with lock:
            S["epochs"].pop(epoch, None)
        f = sdir / f"epoch_{epoch}.json"
        if f.exists():
            f.unlink()
        audit("retire", epoch=epoch)
        return {"retired": epoch, "active": sorted(S["epochs"])}

    @app.post("/admin/down")
    async def set_down(req: Request):
        """Demo: simulate an outage of this holder."""
        require(req, admin_secret)
        S["down"] = bool(orjson.loads(await req.body()).get("down", True))
        audit("outage" if S["down"] else "restored")
        return {"down": S["down"]}

    @app.post("/admin/net-delay")
    async def set_net_delay(req: Request):
        """Benchmark only: add a round-trip delay per calling institution, to model
        a holder in another region. {"rtt_ms": {"DEMO-BANK-A": 22}, "jitter": 0.1}
        adds 22 ms plus an exponential tail with mean 10% of it."""
        require(req, admin_secret)
        body = orjson.loads(await req.body() or b"{}")
        S["net_delay"] = {"rtt_ms": {k: float(v) for k, v in body.get("rtt_ms", {}).items()},
                          "jitter": float(body.get("jitter", 0.0))}
        return S["net_delay"]

    # ------------------------------------------------------------ evaluation
    @app.post("/v1/evaluate")
    async def evaluate(req: Request):
        if S["down"]:
            raise HTTPException(503, "holder unavailable (simulated outage)")
        key = (req.headers.get("authorization") or "").removeprefix("Bearer ")
        client = clients.get(key)
        if client is None:
            raise HTTPException(401, "unknown client")
        if client["role"] not in ("bank", "builder"):
            raise HTTPException(403, "this client may not request evaluations")
        rtt = S["net_delay"]["rtt_ms"].get(client["id"], 0.0)
        if rtt:
            j = S["net_delay"]["jitter"]
            await asyncio.sleep((rtt + (random.expovariate(1 / (j * rtt)) if j else 0.0)) / 1e3)
        body = orjson.loads(await req.body())
        epoch = int(body["epoch"])
        elements = [bytes.fromhex(e) for e in body["elements"]]
        if not 1 <= len(elements) <= 5000:
            raise HTTPException(400, "1 to 5000 elements per request")
        st = S["epochs"].get(epoch)
        if st is None:
            raise HTTPException(410, f"epoch {epoch} is not active here (active: {sorted(S['epochs'])})")
        ok, wait = meter.take(client["id"], len(elements))
        if not ok:
            wait = min(wait, 86_400.0)               # an allowance with no refill never frees up
            audit("rate_limited", client=client["id"], n=len(elements))
            return ORJSONResponse({"error": "rate limit", "retry_after_s": round(wait, 2)}, status_code=429,
                                  headers={"retry-after": str(max(1, int(wait + 0.999)))})
        if client["role"] == "bank":
            S["last_seen"].append({"t": time.time(), "client": client["id"], "element": elements[0].hex()})
        t0 = time.perf_counter()
        try:
            evaluated, proof = await asyncio.get_running_loop().run_in_executor(
                POOL, blind_evaluate_batch, st.share, st.public_share, elements, True)
        except ValueError as e:
            raise HTTPException(400, str(e))
        ms = (time.perf_counter() - t0) * 1e3
        now = time.time()
        # D18: remember which lookups may later be paid. The bank says how many points
        # each reference covers. One reference is one payee, and a payee has at most
        # MAX_POINTS_PER_PAYEE identifiers (services/bank.py, payee_identifiers), so never
        # credit more than that per reference, nor more than this request spent in all.
        # Otherwise one real payment could refund a whole bulk request.
        budget = len(elements)
        for item in body.get("refs") or []:
            n = max(0, min(int(item.get("n", 0)), MAX_POINTS_PER_PAYEE, budget))
            if n:
                budget -= n
                S["refs"][str(item["ref"])[:64]] = (client["id"], now, n)
        while S["refs"] and (len(S["refs"]) > REF_MAX or next(iter(S["refs"].values()))[1] < now - REF_TTL_S):
            S["refs"].popitem(last=False)
        S["eval_ms"].append(ms / len(elements))
        audit("evaluate", client=client["id"], n=len(elements), epoch=epoch, ms=round(ms, 3))
        return {"holder": holder, "epoch": epoch, "evaluated": [z.hex() for z in evaluated],
                "proof": proof.hex(), "server_ms": round(ms, 3)}

    @app.post("/v1/payment-sent")
    async def payment_sent(req: Request):
        """D18. The payment switch reports payments that went out, by lookup reference.
        Each reference refunds its lookup once. Only the switch may call this: a bank
        reporting its own payments could invent them."""
        key = (req.headers.get("authorization") or "").removeprefix("Bearer ")
        client = clients.get(key)
        if client is None or client["role"] != "switch":
            raise HTTPException(403, "only the payment switch reports payments")
        body = orjson.loads(await req.body())
        refunded = 0
        for ref in body.get("refs", [])[:1000]:
            hit = S["refs"].pop(str(ref)[:64], None)
            if hit:
                meter.refund(hit[0], hit[2])
                refunded += hit[2]
        return {"refunded": refunded}

    # ------------------------------------------------------------ visibility
    @app.get("/v1/public")
    async def public():
        return {"holder": holder, "name": me["name"],
                "epochs": {e: {"public_share": st.public_share.hex(),
                               "group_public_key": st.group_public_key.hex()}
                           for e, st in S["epochs"].items()}}

    @app.get("/health")
    async def health():
        return {"holder": holder, "name": me["name"], "down": S["down"], "epochs": sorted(S["epochs"])}

    @app.get("/metrics")
    async def metrics():
        em = list(S["eval_ms"])
        em.sort()
        return {"holder": holder, "name": me["name"], "down": S["down"], "epochs": sorted(S["epochs"]),
                "metering": meter.snapshot(),
                "eval_ms_per_element_p50": em[len(em) // 2] if em else None,
                "recent": list(S["audit"])[-40:],
                "what_i_saw_last": list(S["last_seen"])}

    return app


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--holder", type=int, required=True)
    ap.add_argument("--config", default=None)
    a = ap.parse_args()
    cfgmod.precise_timers()
    cfg = cfgmod.load(a.config)
    url = cfg["holders"][str(a.holder)]["url"]
    host, port = url.split("//")[1].split(":")
    host = os.environ.get("MULESIEVE_BIND") or cfg.get("bind", host)     # 0.0.0.0 on a cloud machine
    uvicorn.run(build_app(cfg, a.holder), host=host, port=int(port), log_level="warning",
                access_log=False)


if __name__ == "__main__":
    main()
