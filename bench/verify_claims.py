"""Check the README's headline numbers against the results files, and re-derive the
ones that follow from a formula.

    python -m bench.verify_claims

Three kinds of check:
  derive  the number is recomputed from its inputs (world_params.json, the timing of
          one operation, the sizing formula) and must match the results file;
  sum     a total must equal the sum of its parts in the same file;
  text    the README, SECURITY.md or DECISIONS.md must print the number, formatted
          from the results file (or, for metering, from the demo's allowances).

It reads only results/*.json, the docs and demo/run_local.py's allowances, runs in about a second, and exits with an
error if any check fails. It runs in CI on every push. It does not re-run the
measurements themselves: those need the laptop and hours (README section 6).
"""
from __future__ import annotations

import json
import math
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RES = ROOT / "results"
DOCS = {name: (ROOT / name).read_text(encoding="utf-8") for name in ("README.md", "SECURITY.md", "DECISIONS.md", "DESIGN.md")}
README = DOCS["README.md"]


def load(name: str) -> dict:
    return json.loads((RES / f"{name}.json").read_text(encoding="utf-8"))


def fmt_in(x: float) -> str:
    """Indian digit grouping, as the README uses: 7,51,121 and 1,28,013."""
    s = str(int(round(x)))
    if len(s) <= 3:
        return s
    head, tail = s[:-3], s[-3:]
    parts = []
    while len(head) > 2:
        parts.insert(0, head[-2:])
        head = head[:-2]
    if head:
        parts.insert(0, head)
    return ",".join(parts + [tail])


rows: list[tuple[str, str, str, bool]] = []


def check(kind: str, what: str, got, want, rel: float = 0.0, doc: str = "README.md"):
    if isinstance(want, str):
        ok = want in DOCS[doc]
        rows.append((kind, what, f'{doc} has "{want}"', ok))
        return
    ok = math.isclose(got, want, rel_tol=rel, abs_tol=0 if rel else 1e-12)
    rows.append((kind, what, f"{got:.6g} vs {want:.6g}" + (f" (tolerance {rel:.1%})" if rel else ""), ok))


world = load("world_params")
plan = load("recommended_plan")
ww = load("wrongful_warnings")
hr = load("hash_reversal")
oprf = load("oprf_benchmark")
sysb = load("system_benchmark")
nat = load("national_scale")
off = load("national_offline")
chg = load("national_change_files")
net = load("network_model")
two = load("two_region_measured")
scale = load("scale_benchmark")
safe = load("bloom_safeguards")

checks_day = world["checks_per_day"]
fraud_day = world["fraud_complaints_per_day"]
n_ids = world["flagged_accounts"] * world["ids_per_account"]          # 96 lakh in the notebook

# ---------------------------------------------------------------- 4.3 tier sizing (D9c)
f_warn = 0.1 * fraud_day / checks_day      # 1 false warning per 10 real cases
f_cool = 0.01 * fraud_day / checks_day     # 1 false cooling-off per 100
check("derive", "warning tier rate = 0.1 x complaints/day / payments/day", f_warn, plan["plan"]["warn"]["fpr"], 1e-9)
check("derive", "cooling-off tier rate = 0.01 x complaints/day / payments/day", f_cool, plan["plan"]["cool"]["fpr"], 1e-9)
check("text", "warning tier rate printed", None, "8.0 x 10^-7")
check("text", "cooling-off tier rate printed", None, "8.0 x 10^-8")
check("derive", "expected wrongful warnings a day = rate x payments/day", f_warn * checks_day,
      plan["plan"]["warn"]["expected_wrongful_per_day"], 1e-9)
check("text", "658 wrongful warnings a day printed", None, "| 658 |")
for tier, f in (("warn", f_warn), ("cool", f_cool)):
    bits_opt = -math.log(f) / math.log(2) ** 2                 # optimal Bloom filter bits per item
    check("derive", f"{tier} tier bits per identifier ~ -ln(f)/ln(2)^2", bits_opt, plan["plan"][tier]["bits_per_id"], 0.01)
for tier in ("hold", "cool", "warn"):
    mb = n_ids * world["tier_share"][tier] * plan["plan"][tier]["bits_per_id"] / 8e6
    check("derive", f"{tier} tier MB = identifiers x share x bits / 8e6", mb, plan["plan"][tier]["mb_per_bank"], 1e-3)
check("sum", "list size = sum of the three tiers", sum(plan["plan"][t]["mb_per_bank"] for t in plan["plan"]),
      plan["total_mb"], 1e-9)
check("derive", "all tiers exact = identifiers x 64 bits", n_ids * 64 / 8e6, plan["all_exact_mb"], 1e-9)
check("text", "45.2 MB printed", None, f"**{plan['total_mb']:.1f}**")
check("text", "77 MB printed", None, f"{plan['all_exact_mb']:.0f} MB")

# ---------------------------------------------------------------- 4.2 wrongful warnings at 0.1%
at_01 = next(r for r in ww if r["fpr"] == 0.001)
check("derive", "114 wrongful warnings per real fraud at 0.1%", at_01["wrongful_per_day_mean"] / fraud_day,
      at_01["false_per_fraud_case"], 1e-9)
check("text", "the 0.1% row of the table in 4.2 (MB, mean, worst key, busiest payee, per real fraud)", None,
      f"| Bloom filter, 0.1% | {at_01['mb_per_bank']} | {fmt_in(at_01['wrongful_per_day_mean'])} | "
      f"{fmt_in(at_01['wrongful_per_day_worst_key'])} | {fmt_in(at_01['busiest_wrongly_flagged_payee_per_day'])} | "
      f"{at_01['false_per_fraud_case']:.0f} |")
check("derive", "0.1% simulated vs closed form (rate x payments), within 15%", at_01["wrongful_per_day_mean"],
      0.001 * checks_day, 0.15)

# ---------------------------------------------------------------- 2. hash reversal
check("derive", "hashes a second = 4 x 10^9 / seconds", hr["numbers_tried"] / hr["seconds"], hr["hashes_per_second"], 0.001)
check("sum", "every flagged number recovered", hr["recovered"], hr["list_size"])
check("text", "24.7 minutes printed", None, f"{hr['seconds'] / 60:.1f} minutes")
check("text", "32,06,670 numbers printed", None, fmt_in(hr["list_size"]))

# ---------------------------------------------------------------- 4.1 OPRF cost
ev_ms = oprf["ms_holder_evaluate"]
check("sum", "compute per lookup = blind + evaluate + finish",
      oprf["ms_bank_blind"] + ev_ms + oprf["ms_bank_finish"], oprf["ms_lookup_compute"], 0.001)
check("derive", "holder cores at peak = 24,000/s x evaluate time", oprf["peak_lookups_per_sec_upper_bound"] * ev_ms / 1000,
      oprf["holder_cores_needed_at_peak"], 0.01)
check("derive", "holder CPU-hours a day = payments/day x evaluate time", checks_day * ev_ms / 1000 / 3600,
      oprf["holder_cpu_hours_per_day"], 0.01)
check("derive", "key change, holder CPU-minutes = identifiers x evaluate time", n_ids * ev_ms / 1000 / 60,
      oprf["key_change_rebuild_holder_cpu_minutes"], 0.01)
check("text", "0.70 ms printed", None, f"**{oprf['ms_lookup_compute']:.2f} ms**")
check("text", "2.8 CPU cores printed", None, f"{oprf['holder_cores_needed_at_peak']:.1f} CPU cores")

# ---------------------------------------------------------------- 5.1 the running system
seq, h2 = sysb["sequential"], sysb["holder2_offline"]
check("text", "median 4.8 ms printed", None, f"median {seq['p50_ms']:.1f} ms")
check("text", "99th percentile 6.9 ms printed", None, f"99th percentile {seq['p99_ms']:.1f} ms")
check("text", "holder offline median 5.7 ms printed", None, f"median {h2['p50_ms']:.1f} ms")

tl = nat["first_build_is_a_key_change"]
rate = tl["identifiers"] / tl["timings_s"]["tokenised"]
mins = round(tl["timings_s"]["tokenised"] / 60)
check("text", "national tokenising time printed, from its seconds", None, f"{mins // 60} hour {mins % 60} minutes")
check("text", "average tokenising rate printed", None, f"about {fmt_in(round(rate, -1))} a second on average")
check("text", "99,44,814 identifiers printed", None, fmt_in(tl["identifiers"]))

s = off["stats"]
check("sum", "national list MB = confirmed + every Bloom filter", s["mb_confirmed"] + sum(b["mb"] for b in s["bloom"].values()),
      s["mb_total"], 0.001)
check("text", "50.2 MB printed", None, f"{s['mb_total']:.1f} MB")
for src, tier_f in (("bank_suspected", f_cool), ("registry_reported", f_warn)):
    check("derive", f"{src}: each source gets half its tier's rate (D9a)", s["bloom"][src]["target_fpr"], tier_f / 2, 0.01)

cf = chg["correction_remove_one_account"]
check("text", "change file 5.3 KB printed", None, f"{cf['change_file_bytes'] / 1000:.1f} KB")
from decimal import ROUND_HALF_UP, Decimal
half_up = Decimal(str(cf["timings_s"]["all_banks_switched"])).quantize(Decimal("0.1"), ROUND_HALF_UP)   # 3.55 -> 3.6
check("text", "correction reaches every bank in 3.6 s printed", None, f"{half_up} s")

check("text", "modelled Bank A median 11.2 ms printed", None, f"median {net['runs'][0]['p50_ms']:.1f} ms")
check("text", "modelled Singapore median 125 ms printed", None, f"median {net['runs'][1]['p50_ms']:.0f} ms")
check("text", "modelled slow holder median 183 ms printed", None, f"median {net['runs'][3]['p50_ms']:.0f} ms")
check("text", "measured cross-region median 42.9 ms printed", None, f"median {two['holder2_offline']['p50_ms']:.1f} ms")

one = {r["offered_per_s"]: r for r in scale["runs"] if r["bank_processes"] == 1}
check("text", "350 a second with 95% under 55 ms printed", None, f"350 lookups a second with 95% under {one[350]['p95_ms']:.0f} ms")
check("text", "500 a second with 95% under 139 ms printed", None, f"500 a second with 95% under {one[500]['p95_ms']:.0f} ms")

leak = nat["leak_test"]
check("text", "leak test: hashed list gives up all 5,000", None, "Hashed list: 5,000 found")
check("sum", "leak test: token list alone finds 0", leak["B_bundle_only"]["found"], 0)
check("sum", "leak test: token list + one share finds 0", leak["C_bundle_plus_one_share"]["found"], 0)

# ---------------------------------------------------------------- 4.4 safeguards
A, B, C = (safe[k] for k in ("A. fixed key", "B. fixed key + exception list", "C. weekly key + exception list"))
check("text", "set-up A wrongful a day printed", None, fmt_in(A["wrongful_per_day"]))
check("text", "set-up B wrongful a day printed", None, fmt_in(B["wrongful_per_day"]))
check("text", "busiest wrongly flagged payee with exception list printed", None,
      f"| {fmt_in(B['busiest_wrongly_flagged_payee_per_day (worst)'])} |")
check("text", "set-up C innocent payees ever flagged printed", None, fmt_in(C["innocent_payees_ever_flagged"]))
check("text", "set-up C cleared within a week printed", None, f"{C['share_cleared_within_a_week']:.1%}")

# ---------------------------------------------------------------- metering (D12, SECURITY.md P2)
import re
cfg_src = (ROOT / "demo" / "run_local.py").read_text(encoding="utf-8")
m = re.search(r'"DEMO-COOP-BANK-B", "role": "bank", "capacity": ([\d_]+), "refill_per_sec": ([\d_]+)', cfg_src)
burst, refill = int(m[1].replace("_", "")), int(m[2].replace("_", ""))
one_holder_days = 4e9 / refill / 86400
three_pairs_days = 4e9 / (1.5 * refill) / 86400
check("derive", "small bank: 4 x 10^9 numbers at one holder's refill, in days", one_holder_days, 2315, 0.001)
check("derive", "small bank: spread over three pairs of holders (1.5 x), in days", three_pairs_days, 1543, 0.001)
check("text", "1.5 x burst printed in README", None, f"{fmt_in(1.5 * burst)} up front")
check("text", "1,543 days printed in README", None, f"about {fmt_in(three_pairs_days)} days")
check("text", "1,543 days printed in SECURITY.md", None, f"about {fmt_in(three_pairs_days)} days", doc="SECURITY.md")
check("text", "2,315 days printed in SECURITY.md", None, f"about {fmt_in(one_holder_days)} days", doc="SECURITY.md")
check("text", "6.3 years printed in DECISIONS.md", None, f"about {one_holder_days / 365:.1f} years", doc="DECISIONS.md")
check("text", "1,543 days printed in DECISIONS.md", None, f"({fmt_in(three_pairs_days)} days)", doc="DECISIONS.md")

# ---------------------------------------------------------------- leak test, in SECURITY.md and DECISIONS.md
check("text", "leak test 5,000 flagged among 20,000 in DECISIONS.md", None,
      f"{leak['B_bundle_only']['of']:,} of which are flagged", doc="DECISIONS.md")
check("text", "two shares find every flagged number, in SECURITY.md", None,
      f"with two shares all {leak['D_bundle_plus_two_shares']['of']:,}", doc="SECURITY.md")
extra = leak["D_bundle_plus_two_shares"]["found"] - leak["D_bundle_plus_two_shares"]["of"]
check("text", "the extra two-share finds, in SECURITY.md", None, f"plus {extra} of the 15,000", doc="SECURITY.md")
check("text", "the extra two-share finds, in README", None, f"plus {extra} of the 15,000")

# ---------------------------------------------------------------- tier rates in DESIGN.md and SECURITY.md
check("text", "Hold and Warn rates in SECURITY.md", None, f"`{f_cool:.0e}` for Hold, `{f_warn:.0e}` for Warn".replace("e-0", "e-"),
      doc="SECURITY.md")

# ---------------------------------------------------------------- report
w = max(len(r[1]) for r in rows)
for kind, what, detail, ok in rows:
    print(f"{'ok  ' if ok else 'FAIL'}  {kind:6}  {what:<{w}}  {detail}")
bad = [r for r in rows if not r[3]]
print(f"\n{len(rows) - len(bad)} of {len(rows)} checks pass")
sys.exit(1 if bad else 0)
