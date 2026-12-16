"""Talking to the key holders: used by banks (one payee at a time, fast) and by
the list builder (lakhs of identifiers, in bulk).

Availability (DECISIONS.md, D5): the key is 2-of-3, so any two holders are
enough. The bank asks two holders at once. If one has not answered within a
short "hedge" delay, or fails, the bank also asks the third and uses the first
two good answers. This is the hedged-request pattern of Dean and Barroso,
"The Tail at Scale" (CACM 2013): it removes most slow-tail latency and means
one holder being down does not stop screening.

Every answer is checked with the holder's DLEQ proof against its public share
before it is used (D4). A wrong answer from a holder is treated like no answer.
"""
from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field

import httpx
import orjson

from .filters import expand
from .oprf import GENERATOR, blind, combine_and_finalize, verify_proof


@dataclass
class HolderAnswer:
    holder: int
    ok: bool
    ms: float
    evaluated: list[bytes] = field(default_factory=list)
    error: str | None = None
    server_ms: float | None = None
    proof_ok: bool | None = None


class ScreeningClient:
    """Async client used by a bank's screening service."""

    def __init__(self, holders: dict[int, str], api_key: str, hedge_ms: float = 150.0,
                 deadline_ms: float = 1500.0, preferred: tuple[int, int] = (1, 2)):
        self.holders = holders
        self.api_key = api_key
        self.hedge_s = hedge_ms / 1e3
        self.deadline_s = deadline_ms / 1e3
        self.preferred = preferred
        self.http = httpx.AsyncClient(timeout=httpx.Timeout(self.deadline_s),
                                      limits=httpx.Limits(max_connections=200, max_keepalive_connections=100))

    async def aclose(self):
        await self.http.aclose()

    # ------------------------------------------------------------------
    # Adaptive batching (DECISIONS.md, D13)
    # ------------------------------------------------------------------
    # When no batch is in flight, a request goes out at once (no added delay
    # at low load). Requests that arrive while batches are in flight queue up
    # and leave together: one HTTP call and one batched DLEQ proof per holder
    # for the whole group (RFC 9497 section 2.2 allows a single proof for many
    # elements). Same idea as group commit in databases.
    MAX_INFLIGHT = 3
    MAX_BATCH = 512

    async def tokenise_batched(self, xs: list[bytes], epoch: int, public_shares: dict[int, bytes],
                               ref: str | None = None):
        """ref: the screening's random lookup reference (D18), so the holders can
        refund this lookup if the payment switch later reports a payment for it."""
        if not hasattr(self, "_q"):
            self._q, self._inflight = [], 0
        fut = asyncio.get_running_loop().create_future()
        self._q.append((xs, epoch, public_shares, fut, ref))
        if self._inflight < self.MAX_INFLIGHT:
            self._inflight += 1
            asyncio.create_task(self._flush())
        return await fut

    async def _flush(self):
        try:
            while self._q:
                epoch = self._q[0][1]
                take, n = [], 0
                while self._q and self._q[0][1] == epoch and n + len(self._q[0][0]) <= self.MAX_BATCH:
                    item = self._q.pop(0)
                    take.append(item)
                    n += len(item[0])
                if not take:                         # a single request larger than MAX_BATCH
                    take.append(self._q.pop(0))
                all_xs = [x for item in take for x in item[0]]
                refs = [{"ref": item[4], "n": len(item[0])} for item in take if item[4]]
                try:
                    toks, trace = await self.tokenise(all_xs, epoch, take[0][2], refs=refs)
                except Exception as e:                # never leave callers hanging
                    toks, trace = None, {"error": f"{type(e).__name__}: {e}"}
                trace["batched_with_requests"] = len(take)
                trace["batch_elements"] = len(all_xs)
                i = 0
                for xs, _, _, fut, _ in take:
                    part = None if toks is None else toks[i:i + len(xs)]
                    t = dict(trace)
                    if "blinded" in t:            # each caller sees only its own points
                        t["blinded"] = trace["blinded"][i:i + len(xs)]
                    if "holders" in t:
                        t["holders"] = [{**h, "returned": (h["returned"][i] if h.get("returned") else None)}
                                        for h in trace["holders"]]
                    i += len(xs)
                    if not fut.done():
                        fut.set_result((part, t))
        finally:
            self._inflight -= 1

    async def _ask(self, h: int, epoch: int, blinded: list[bytes], public_share: bytes,
                   refs: list | None = None) -> HolderAnswer:
        t0 = time.perf_counter()
        body = {"epoch": epoch, "elements": [b.hex() for b in blinded]}
        if refs:
            body["refs"] = refs
        try:
            r = await self.http.post(f"{self.holders[h]}/v1/evaluate",
                                     headers={"authorization": f"Bearer {self.api_key}",
                                              "content-type": "application/json"},
                                     content=orjson.dumps(body))
            ms = (time.perf_counter() - t0) * 1e3
            if r.status_code != 200:
                return HolderAnswer(h, False, ms, error=f"HTTP {r.status_code}: {r.text[:120]}")
            d = orjson.loads(r.content)
            Z = [bytes.fromhex(z) for z in d["evaluated"]]
            proof = bytes.fromhex(d["proof"])
            pok = await asyncio.to_thread(verify_proof, GENERATOR, public_share, blinded, Z, proof)
            ms = (time.perf_counter() - t0) * 1e3
            if not pok:
                return HolderAnswer(h, False, ms, error="proof did not verify", proof_ok=False)
            return HolderAnswer(h, True, ms, Z, server_ms=d.get("server_ms"), proof_ok=True)
        except Exception as e:                                       # timeouts, refused connections
            return HolderAnswer(h, False, (time.perf_counter() - t0) * 1e3, error=type(e).__name__)

    async def tokenise(self, xs: list[bytes], epoch: int, public_shares: dict[int, bytes],
                       refs: list | None = None):
        """Tokens (expanded, 120 bytes each) for identifiers xs, plus a trace."""
        t_start = time.perf_counter()
        blinds = [blind(x) for x in xs] if len(xs) <= 4 else await asyncio.to_thread(lambda: [blind(x) for x in xs])
        rs = [b[0] for b in blinds]
        B = [b[1] for b in blinds]
        t_blind = (time.perf_counter() - t_start) * 1e3

        first, second = self.preferred
        third = next(h for h in self.holders if h not in self.preferred)
        tasks = {asyncio.create_task(self._ask(h, epoch, B, public_shares[h], refs)): h for h in (first, second)}
        good: dict[int, HolderAnswer] = {}
        answers: list[HolderAnswer] = []
        hedged = False
        deadline = t_start + self.deadline_s
        while len(good) < 2 and tasks:
            timeout = deadline - time.perf_counter()
            if not hedged:
                timeout = min(timeout, max(0.0, t_start + self.hedge_s - time.perf_counter()))
            done, _ = await asyncio.wait(tasks, timeout=max(0.0, timeout),
                                         return_when=asyncio.FIRST_COMPLETED)
            for t in done:
                h = tasks.pop(t)
                a = t.result()
                answers.append(a)
                if a.ok:
                    good[h] = a
                elif not hedged:
                    hedged = True
                    tasks[asyncio.create_task(self._ask(third, epoch, B, public_shares[third], refs))] = third
            if not done and not hedged and len(good) < 2:
                hedged = True                       # slow answer: also ask the third holder
                tasks[asyncio.create_task(self._ask(third, epoch, B, public_shares[third], refs))] = third
            if time.perf_counter() >= deadline:
                break
        for t in tasks:
            t.cancel()

        trace = {
            "blinded": [b.hex() for b in B],
            "holders": [{"holder": a.holder, "ok": a.ok, "ms": round(a.ms, 2), "server_ms": a.server_ms,
                         "proof_ok": a.proof_ok, "error": a.error,
                         "returned": [z.hex() for z in a.evaluated] if a.evaluated else None}
                        for a in answers],
            "hedged": hedged,
            "ms_blind": round(t_blind, 3),
        }
        if len(good) < 2:
            trace["ms_total"] = round((time.perf_counter() - t_start) * 1e3, 2)
            return None, trace
        used = dict(sorted(good.items())[:2])
        t_fin = time.perf_counter()
        def fin():
            return [expand(combine_and_finalize(x, r, {h: a.evaluated[i] for h, a in used.items()}))
                    for i, (x, r) in enumerate(zip(xs, rs))]
        tokens = fin() if len(xs) <= 4 else await asyncio.to_thread(fin)
        trace["used_holders"] = sorted(used)
        trace["ms_finalize"] = round((time.perf_counter() - t_fin) * 1e3, 3)
        trace["ms_total"] = round((time.perf_counter() - t_start) * 1e3, 2)
        return tokens, trace


# --------------------------------------------------------------------------
# Bulk tokenisation for the list builder (runs in worker processes)
# --------------------------------------------------------------------------

BULK_BATCH = 3000           # elements per request; one batched proof per request


def bulk_tokenise(xs: list[bytes], epoch: int, urls: dict[int, str], pair: tuple[int, int],
                  pubs: dict[int, str], api_key: str) -> list[bytes]:
    """Expanded 120-byte token for each x, via holders `pair`. Proofs are verified.
    The list builder uses the same blinded protocol as banks, so the key holders
    never see the flagged identifiers either."""
    if not xs:
        return []
    if len(xs) > BULK_BATCH:
        out = []
        for i in range(0, len(xs), BULK_BATCH):
            out += bulk_tokenise(xs[i:i + BULK_BATCH], epoch, urls, pair, pubs, api_key)
        return out
    blinds = [blind(x) for x in xs]
    B = [b[1] for b in blinds]
    body = orjson.dumps({"epoch": epoch, "elements": [b.hex() for b in B]})
    # Any two of the three holders will do (D5). Start with `pair`; if one fails
    # (down, error, bad proof), use the third, and keep retrying for a while so
    # a holder restart does not kill a long build.
    order = list(pair) + [h for h in sorted(urls) if h not in pair]
    partial, errors = {}, {}
    with httpx.Client(timeout=120) as http:
        for round_no in range(15):
            for h in order:
                if h in partial or len(partial) == 2:
                    continue
                try:
                    for _ in range(20):
                        r = http.post(f"{urls[h]}/v1/evaluate", content=body,
                                      headers={"authorization": f"Bearer {api_key}",
                                               "content-type": "application/json"})
                        if r.status_code != 429:
                            break
                        time.sleep(float(r.headers.get("retry-after", "1")))
                    r.raise_for_status()
                    d = orjson.loads(r.content)
                    Z = [bytes.fromhex(z) for z in d["evaluated"]]
                    if not verify_proof(GENERATOR, bytes.fromhex(pubs[h]), B, Z, bytes.fromhex(d["proof"])):
                        raise RuntimeError(f"holder {h} returned a value that fails its proof")
                    partial[h] = Z
                except Exception as e:
                    errors[h] = f"{type(e).__name__}: {e}"
            if len(partial) == 2:
                break
            time.sleep(min(2 * (round_no + 1), 10))
    if len(partial) < 2:
        raise RuntimeError(f"fewer than two key holders answered: {errors}")
    pair = tuple(sorted(partial))
    return [expand(combine_and_finalize(x, blinds[i][0], {h: partial[h][i] for h in pair}))
            for i, x in enumerate(xs)]
