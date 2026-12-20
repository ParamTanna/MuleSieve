"""How much the headline numbers move when our assumptions are wrong.

    python -m bench.sensitivity          # writes results/sensitivity.json, prints a table

All data in this project is synthetic, and four inputs are assumptions with no public
data behind them (README section 7). This varies each one on its own, keeps the rest
at the values in results/world_params.json, and reports:

  - the list size per bank, sized with the library's own Bloom filter sizing
    (mulesieve.filters.tier_fpr and bloom_params, exact 64-bit tokens for Stop);
  - wrongful warnings and holds a day across all UPI payments;
  - wrongful warnings per real fraud case;
  - for payee popularity: the payments a day to the busiest payee that the exception
    list (top 1 lakh payees) does not cover, which is the worst case if one innocent
    payee is matched by chance.

The fraud-volume rows also answer "what if the complaint count we sized from is off":
the filters stay sized from 6,581 complaints a day, and the true number moves.
Closed form only, runs in about a second.
"""
from __future__ import annotations

import json
from pathlib import Path

import numpy as np

from mulesieve.filters import bloom_params, tier_fpr

ROOT = Path(__file__).resolve().parents[1]
W = json.loads((ROOT / "results" / "world_params.json").read_text())

BASE = dict(
    payments=W["checks_per_day"],                  # 82.2 crore UPI payments a day
    complaints=W["fraud_complaints_per_day"],      # 6,581 fraud complaints a day
    accounts=W["flagged_accounts"],                # 32.08 lakh flagged accounts
    ids=W["ids_per_account"],                      # 3 identifiers each
    split=(W["tier_share"]["hold"], W["tier_share"]["cool"], W["tier_share"]["warn"]),
    zipf=W["zipf_s"], payees=W["n_payees"],
)


def size(p: dict, complaints_sized_for: float | None = None) -> dict:
    sized = complaints_sized_for or p["complaints"]
    f_warn = tier_fpr(0.1, sized, p["payments"])
    f_cool = tier_fpr(0.01, sized, p["payments"])
    n = p["accounts"] * p["ids"]
    n_stop, n_cool, n_warn = (int(n * s) for s in p["split"])
    m_cool, _ = bloom_params(n_cool, f_cool)
    m_warn, _ = bloom_params(n_warn, f_warn)
    mb = (n_stop * 64 + m_cool + m_warn) / 8e6
    warn_day, hold_day = f_warn * p["payments"], f_cool * p["payments"]
    return dict(list_mb=round(mb, 1), wrongful_warnings_per_day=round(warn_day),
                wrongful_holds_per_day=round(hold_day, 1),
                wrongful_warnings_per_real_case=round(warn_day / p["complaints"], 3))


def busiest_uncovered(s: float, payees: int, payments: float, covered: int = 100_000) -> int:
    ranks = np.arange(1, payees + 1, dtype=np.float64)
    w = ranks ** -s
    return round(payments * w[covered] / w.sum())


rows = []


def row(group, label, p, **kw):
    r = dict(group=group, setting=label, **size(p, **kw))
    r["busiest_payee_not_on_exception_list_per_day"] = busiest_uncovered(p["zipf"], p["payees"], p["payments"])
    rows.append(r)


row("baseline", "as in the README", BASE)
for s in (0.7, 1.0):
    row("payee popularity (Zipf s)", f"s = {s}", {**BASE, "zipf": s})
for k in (2, 4):
    row("identifiers per flagged account", f"{k}", {**BASE, "ids": k})
for split in ((0.1, 0.3, 0.6), (0.4, 0.3, 0.3)):
    row("tier split Stop / Hold / Warn", " / ".join(f"{x:.0%}" for x in split), {**BASE, "split": split})
for x in (0.5, 1.5):
    row("real fraud cases a day (filters still sized for 6,581)", f"x {x}",
        {**BASE, "complaints": BASE["complaints"] * x}, complaints_sized_for=BASE["complaints"])
for x in (0.5, 1.5):
    row("UPI payments a day (filters re-sized)", f"x {x}", {**BASE, "payments": BASE["payments"] * x})
row("flagged accounts", "x 2 (64 lakh)", {**BASE, "accounts": BASE["accounts"] * 2})

out = ROOT / "results" / "sensitivity.json"
out.write_text(json.dumps({"base": {k: v for k, v in BASE.items()}, "rows": rows}, indent=1))

hdr = ("Assumption", "Setting", "List MB", "Wrongful warnings a day", "per real case",
       "Wrongful holds a day", "Busiest uncovered payee a day")
print("| " + " | ".join(hdr) + " |")
print("|" + "---|" * 2 + "---:|" * 5)
for r in rows:
    print(f"| {r['group']} | {r['setting']} | {r['list_mb']} | {r['wrongful_warnings_per_day']:,} | "
          f"{r['wrongful_warnings_per_real_case']} | {r['wrongful_holds_per_day']} | "
          f"{r['busiest_payee_not_on_exception_list_per_day']:,} |")
print(f"\nwrote {out.relative_to(ROOT)}")
