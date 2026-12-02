# MuleSieve

**Checking a payee against India's flagged mule accounts at the moment of payment, without handing the list to every bank and without any central party seeing who is being paid.**

Team **Hash Me If You Can**: Param Tanna and Heet Panchal, IIT Gandhinagar. Built for the GIFT FutureLab Grand Challenge 2026-27.
It grows out of our earlier work on learned Bloom filters: [ParamTanna/Learned_Bloom_Filters](https://github.com/ParamTanna/Learned_Bloom_Filters).
The full design note is in [DESIGN.md](DESIGN.md).

---

## Contents

1. [The problem](#1-the-problem)
2. [Why a hashed list does not work](#2-why-a-hashed-list-does-not-work)
3. [How MuleSieve works](#3-how-mulesieve-works)
4. [Results](#4-results)
5. [Reproducing the results](#5-reproducing-the-results)
6. [Assumptions and limits](#6-assumptions-and-limits)
7. [What is borrowed and what is ours](#7-what-is-borrowed-and-what-is-ours)
8. [References](#8-references)

---

## 1. The problem

In an authorised push payment scam, the victim sends money themselves, usually over UPI, to an account the fraudster controls. That account is a **mule**: often a real person's account, rented or taken over. India lost Rs 22,495 crore to cyber fraud in 2025 (NCRP data).

India already pools information on mule accounts:

| Source | What it holds | How it reaches banks |
|---|---|---|
| I4C Suspect Registry | 32.08 lakh Layer-1 mule accounts shared with banks (30 Jun 2026) | Raw identifiers, by API or batch file |
| DoT Financial Fraud Risk Indicator | Mobile numbers graded medium / high / very high risk | A per-number lookup, so DoT sees every number checked |
| RBI DPIP | Shared fraud intelligence platform | In pilot with 8 banks (Sep 2026); data flows not public |

So the paying bank can screen a payee in two ways today. Either it holds a raw copy of a list that names lakhs of people, or it asks a central party about every payee. From 1 January 2027, RBI's amended customer-protection directions put the burden of proof on the bank. A customer who ignores a "specific, directed and clear" warning from the bank is treated as negligent. Banks therefore have a reason to screen payees, and a reason to keep their warnings precise.

## 2. Why a hashed list does not work

The usual answer is to share hashes instead of identifiers. But most UPI identifiers are phone numbers, and there are only about 4 x 10^9 valid Indian mobile numbers (10 digits, starting 6 to 9). [`01_hash_reversal.py`](01_hash_reversal.py) tests this directly:

| | |
|---|---|
| List | 32,06,670 random mobile numbers, SHA-256 hashed |
| Attack | Hash every valid mobile number, match against the list |
| Machine | Laptop, Intel Core Ultra 5 125H, 18 threads, plain Python |
| Result | **All 32,06,670 numbers recovered in 24.7 minutes** (2.7 million hashes a second) |
| Same job on one NVIDIA T4 | About 1.2 seconds, from a published hashcat benchmark (3,336 MH/s). We did not run this, because Colab disallows password cracking. |

A fixed salt changes nothing, because every bank needs the salt to do lookups.

The other idea we started with was a learned Bloom filter. Our earlier repository rules it out. The learned oracle reached AUC 0.97 on real URLs but fell to AUC 0.54 on random strings, and the partitioned learned filter did 2 to 6% worse than a plain Bloom filter. Keyed tokens look exactly like random strings.

## 3. How MuleSieve works

**Tokens, not identifiers.** Every flagged identifier (UPI ID, UPI number, account+IFSC) is turned into a token `T = F_k(id)` with a keyed pseudorandom function. Banks receive tokens, grouped into three tiers:

| Tier | Where the flag comes from | Action when a payee matches |
|---|---|---|
| Confirmed | Linked to an NCRP fraud complaint | Stop the payment and show the reason, with a way to ask for review |
| Suspected | Flagged by the account's own bank (new account, money in and straight out) | Cooling-off delay |
| Registry-only | Weaker signal | A specific warning that says why |

**A key nobody holds.** The key `k` is split between three holders (for example RBIH, NPCI and I4C). Any two can evaluate `F`. One alone cannot, and the key is never put back together. The function is the oblivious PRF of [RFC 9497](https://www.rfc-editor.org/rfc/rfc9497) (ristretto255, SHA-512), so the holders never see which payee is being checked.

**One lookup, during a payment.** The check runs when the payer's UPI app resolves the payee (NPCI's Validate Address step). At that point the app knows the payee's UPI ID and UPI number, but not the account number.

```mermaid
sequenceDiagram
    participant Bank as Payer's bank / UPI app
    participant H1 as Key holder 1
    participant H2 as Key holder 2
    Note over Bank: P = hash_to_curve(payee id)<br/>pick random r, X = r·P
    Bank->>H1: X (looks random)
    Bank->>H2: X (looks random)
    H1-->>Bank: k1·X
    H2-->>Bank: k2·X
    Note over Bank: λ1·k1·X + λ2·k2·X = k·X<br/>unblind with r⁻¹ to get k·P<br/>token T = H(id, k·P)
    Note over Bank: look T up in the local tiers:<br/>pass / warn / cooling-off / stop
```

**Storage, sized by fraud volume.** Confirmed flags are stored as exact 64-bit tokens, so a payment is never stopped by chance. The warning and cooling-off tiers are Bloom filters. Each filter's false-positive rate is set from how many false alarms we accept per real fraud case:

```
f_tier = (false alarms accepted per real case) x (real cases per day) / (lookups per day)
```

We accept 1 false warning per 10 real cases and 1 false cooling-off per 100.

**Two safeguards for innocent payees.**
- **Exception list.** The list builder looks up the 1 lakh most-paid genuine payees and keeps the few that collide in a small exact "not flagged" list.
- **Weekly key change.** A new key changes which innocent payees collide. The same step removes a wrongly flagged account from every bank's copy at once.

## 4. Results

All numbers come from the notebooks in this repository. The JSON and CSV files are in [`results/`](results).

### 4.1 The private lookup (`02_threshold_oprf.ipynb`)

| Check | Result |
|---|---|
| RFC 9497 Appendix A test vectors (OPRF, ristretto255-SHA512) | All outputs match byte for byte |
| 2-of-3 split key | Every pair of holders gives the full-key token; one holder alone does not |
| Same payee looked up twice | Different blinded values, so the holders cannot link the lookups |
| Bank: blind | 0.150 ms |
| Key holder: evaluate | 0.116 ms (8,642 a second per core) |
| Bank: combine, unblind, finalise | 0.431 ms |
| **Compute per lookup** | **0.70 ms**, against NPCI's 10,000 ms limit for Validate Address |
| Key-holder load for all UPI new-payee lookups at peak (3,600 a second, assumed) | **About 0.4 CPU core per holder** (4 CPU-hours a day) |
| Key change: re-tokenise 96 lakh identifiers | About 19 CPU-minutes per holder |

Measured on the laptop above with `rbcl` (libsodium). The network round trip to the holders is not included yet.

### 4.2 Wrongful warnings vs memory (`04_false_alarms.ipynb`)

Warning tier: 48 lakh identifiers. Traffic: 12.3 crore first-time-payee lookups a day over 1 crore modelled payees. Each row is the mean over 8 random keys. For scale, there were about 6,600 financial-fraud complaints a day in 2025.

| Storage | MB per bank | Wrongful warnings a day | Worst key | Busiest wrongly flagged payee, per day | False warnings per real case |
|---|---:|---:|---:|---:|---:|
| Bloom filter, 1% | 5.8 | 13,55,364 | 29,35,019 | 17,93,895 | 206 |
| Bloom filter, 0.1% | 8.6 | 1,12,668 | 1,85,167 | 77,991 | 17 |
| Bloom filter, 0.01% | 11.5 | 11,445 | 18,929 | 5,452 | 1.7 |
| Bloom filter, 0.001% | 14.4 | 1,151 | 2,095 | 1,244 | 0.17 |
| Bloom filter, 0.0001% | 17.3 | 136 | 666 | 608 | 0.02 |
| Exact 64-bit tokens | 38.5 | 0 | 0 | 0 | 0 |

![Wrongful warnings and memory per bank](figures/wrongful_warnings_vs_memory.png)

At the rates usually chosen for Bloom filters, wrongful warnings would swamp real ones, and a warning that is usually wrong gets ignored. That is why the false-positive rate is set from fraud volume.

### 4.3 Recommended setting

| Tier | Storage | False-positive rate | Bits per identifier | MB per bank | Wrongful alarms a day, all UPI |
|---|---|---:|---:|---:|---:|
| Confirmed (stop) | Exact 64-bit tokens | ~10^-13 | 64 | 15.4 | ~0 |
| Suspected (cooling-off) | Bloom filter | 5.3 x 10^-7 | 30.0 | 10.8 | 66 |
| Registry-only (warning) | Bloom filter | 5.3 x 10^-6 | 25.2 | 15.2 | 658 |
| **Total, 96 lakh identifiers** | | | | **41.4** | |

Storing every tier as exact tokens would take 77 MB.

### 4.4 Exception list and weekly key change (`04_false_alarms.ipynb`)

Run at 0.1% so the effect is easy to see: 13 weeks of traffic, the same keys for all three set-ups, repeated with 3 sets of keys.

| Set-up | Wrongful warnings a day | Busiest wrongly flagged payee, per day | Innocent payees ever flagged | Longest time flagged | Cleared within a week |
|---|---:|---:|---:|---:|---:|
| A. Fixed key | 7,12,740 | 17,93,895 | 10,073 | 91 days | 0% |
| B. Fixed key + exception list (~106 entries) | 67,254 | 101 | 9,967 | 91 days | 0% |
| C. Weekly key change + exception list | 67,057 | 101 | 1,28,013 | 21 days | 99.9% |

In one run of A, the single busiest payee happened to collide, which is where the 17.9 lakh comes from. The exception list prevents exactly that. The weekly key change does not reduce the total; it spreads it thin. A wrongly matched payee is cleared within about a week instead of staying flagged for good.

### 4.5 Does pooling help? (`05_pooling_amlworld.ipynb`)

We used IBM's AMLworld synthetic transactions (HI-Small, 5,177 laundering payments across many banks). A receiving account counts as reported once the sending bank has reported it, some hours after a laundering payment into it. Each later laundering payment is then checked against two lists: only the sender's own bank's reports, or everyone's reports pooled.

| Reporting delay | Own bank's reports only | Pooled list | Lift |
|---|---:|---:|---:|
| 1 hour | 5.6% | 22.9% | 4.1x |
| 6 hours | 5.4% | 21.6% | 4.0x |
| 24 hours | 4.7% | 17.5% | 3.7x |
| 72 hours | 3.2% | 7.8% | 2.4x |

![Pooled vs own-bank list](figures/pooling_amlworld.png)

Pooling flags several times more payments. Slow reporting loses most of that gain, so speed matters as much as sharing. This is synthetic laundering data, not Indian fraud data: it shows the mechanism, not an Indian estimate.

### 4.6 How concentrated is payee traffic? (`03_payment_data.ipynb`)

With Zipf popularity (s = 0.85) over 1 crore payees:

- the busiest payee gets about 17.9 lakh lookups a day;
- the top 1,000 payees get 18.5% of all lookups;
- the top 1 lakh get 45.7%.

That is why one false positive in the wrong place matters so much, and why the exception list covers the top 1 lakh.

![Payee concentration](figures/payee_concentration.png)

## 5. Reproducing the results

```
01_hash_reversal.py          laptop:  python 01_hash_reversal.py          (or --quick for a 1-minute test)
02_threshold_oprf.ipynb      Colab or local, CPU, under a minute
03_payment_data.ipynb        Colab or local, CPU, under a minute
04_false_alarms.ipynb        Colab, CPU, about 10 to 15 minutes (free runtime is enough)
05_pooling_amlworld.ipynb    Colab; add a Kaggle API token as the Colab secret KAGGLE_API_TOKEN
```

- Colab already has numpy, pandas and matplotlib. Notebooks 02 and 05 install their one extra package (`rbcl`, `kagglehub`) in the first cell. Every notebook writes numbers to `results/` and charts to `figures/`, and notebooks 04 and 05 download them as a zip at the end.
- Random seeds are fixed, so the simulations repeat exactly. The timings depend on the machine.
- For notebook 04, a fast keyed 64-bit hash stands in for the OPRF output, because it needs tokens for about 2 crore identifiers many times over. A Bloom filter only needs its tokens to look random. The notebook checks that the measured false-positive rates match theory.

```
MuleSieve/
├── 01_hash_reversal.py         recover phone numbers from a hashed list
├── 02_threshold_oprf.ipynb     RFC 9497 OPRF with a 2-of-3 split key, timings
├── 03_payment_data.ipynb       payment model and its assumptions
├── 04_false_alarms.ipynb       Bloom vs exact tokens, tier sizing, safeguards
├── 05_pooling_amlworld.ipynb   pooled vs own-bank lists on AMLworld
├── DESIGN.md                   design note, threat model, open questions
├── results/                    JSON and CSV outputs of every run
└── figures/                    charts used here and in our submission
```

## 6. Assumptions and limits

**Assumptions** (no public data exists for these; each is marked in the code):
- 15% of UPI payments go to a first-time payee. This is the UK ratio of Confirmation of Payee checks to Faster Payments.
- Payee popularity follows Zipf with s = 0.85 (Bitcoin in-degree, Kondor et al. 2014). Notebook 03 sweeps 0.7 to 1.0.
- Each flagged account has 3 identifiers, and the tiers split 20 / 30 / 50%.
- Fraud complaints per day stand in for real warnings per day.

**Not built yet:**
- network latency between key holders in different data centres;
- per-bank metering of lookups;
- the legal set-up for who holds the key shares.

**What it does not stop.** A bank, or a fraudster, can still learn whether one account is flagged by trying to pay it. MuleSieve stops bulk copying of the list, not single checks, which is why lookups have to be counted and capped per bank. Brazil's Pix directory does the same with a token bucket.

**What it does not fix.** If the registry itself is wrong, the flag is wrong. MuleSieve delivers the list; it does not judge it. The key change at least means a correction reaches every bank at once.

## 7. What is borrowed and what is ours

**Borrowed:**
- the OPRF (RFC 9497) and its threshold form (Jarecki et al. 2017);
- OPRF plus a local filter (Kales et al. 2019);
- the rule for spreading false-positive rate across filters (Dayan et al. 2017; Vaidya et al. 2021; Mersy et al. 2024);
- exception lists (Chazelle et al. 2004).

The closest work is Scarlet Pets (Asif et al. 2024, first in the US track of the US-UK PETs Prize, financial crime). There, banks share one PRF key and put keyed flagged accounts into Bloom filters that the payment network uses as model inputs.

**Ours:**
- no bank and no single agency can read the list;
- the check runs on the payer's side at UPI's payee-lookup step, and is measured against NPCI's time limits;
- tier false-positive rates are set from fraud volume and RBI's warning rule, not from memory;
- the exception list and weekly key change act as guarantees for innocent payees;
- a wrong flag is removed by changing the key.

## 8. References

1. A. Davidson, A. Faz-Hernandez, N. Sullivan, C. A. Wood. *Oblivious Pseudorandom Functions (OPRFs) Using Prime-Order Groups.* RFC 9497, 2023. doi:10.17487/RFC9497
2. S. Jarecki, A. Kiayias, H. Krawczyk, J. Xu. *TOPPSS: Cost-minimal password-protected secret sharing based on threshold OPRF.* ACNS 2017. doi:10.1007/978-3-319-61204-1_3
3. D. Kales, C. Rechberger, T. Schneider, M. Senker, C. Weinert. *Mobile private contact discovery at scale.* USENIX Security 2019.
4. C. Hagen, C. Weinert, C. Sendner, A. Dmitrienko, T. Schneider. *All the numbers are US.* NDSS 2021. doi:10.14722/ndss.2021.23159
5. H. Asif, S. Min, X. Wang, J. Vaidya. *U.S.-U.K. PETs Prize Challenge: Anomaly detection via privacy-enhanced federated learning.* IEEE Transactions on Privacy, 2024. doi:10.1109/TP.2024.3392721
6. N. Dayan, M. Athanassoulis, S. Idreos. *Monkey: Optimal navigable key-value store.* SIGMOD 2017. doi:10.1145/3035918.3064054
7. K. Vaidya, E. Knorr, T. Kraska, M. Mitzenmacher. *Partitioned learned Bloom filters.* ICLR 2021.
8. Mersy, Wang, Sintos, Krishnan. *Optimizing collections of Bloom filters within a space budget.* PVLDB 17(11), 2024. doi:10.14778/3681954.3682020
9. B. Chazelle, J. Kilian, R. Rubinfeld, A. Tal. *The Bloomier filter.* SODA 2004.
10. E. Altman et al. *Realistic synthetic financial transactions for anti-money laundering models.* NeurIPS 2023 Datasets and Benchmarks. arXiv:2306.16424
11. CPMI (BIS). *Addressing fraud in cross-border payments.* February 2026.
12. Reserve Bank of India. Amended customer-protection directions for fraudulent electronic banking transactions (24 June 2026, effective 1 January 2027), and draft directions on temporary debit holds (11 September 2026).
