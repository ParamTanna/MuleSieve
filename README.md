# MuleSieve

[![tests](https://github.com/ParamTanna/MuleSieve/actions/workflows/tests.yml/badge.svg)](https://github.com/ParamTanna/MuleSieve/actions/workflows/tests.yml) MIT licence

**Checking a payee against India's flagged mule accounts at the moment of payment, without handing the list to every bank and without any central party seeing who is being paid.**

Team **Hash Me If You Can**: Param Tanna and Heet Panchal, IIT Gandhinagar. Built for the GIFT FutureLab Grand Challenge 2026-27.
It grows out of our earlier work on learned Bloom filters: [ParamTanna/Learned_Bloom_Filters](https://github.com/ParamTanna/Learned_Bloom_Filters).
The full design note is in [DESIGN.md](DESIGN.md), and every design choice, with the alternatives and sources, is in [DECISIONS.md](DECISIONS.md). What each party can see, the privacy properties with proof sketches, and what breaks when, are in [SECURITY.md](SECURITY.md).

**December 2026: MuleSieve now runs as a working system.** Three key-holder services, a list builder and two bank screening services talk to each other over HTTP, with a payment app and an operations dashboard on top. The services run end to end with a synthetic list of 1 lakh accounts, and a list the size of the real one (32.08 lakh accounts, 99.4 lakh identifiers) has been built, signed, loaded and corrected with the same code. See [section 5](#5-the-working-system).

**Watch:** [the finale demo](demo_video/finale/MuleSieve_finale_demo.mp4) (1 minute, an animation of one real run, every number read from the system's trace: [how](demo_video/finale/README.md)) and [a screen recording of the live system](demo_video/MuleSieve_demo.mp4).

**Run it** (Python 3.13):

```
pip install -r requirements.txt
python -m pytest tests          # 55 tests, 2 to 4 minutes; includes an end-to-end run of all six services
python -m bench.verify_claims   # checks this README's numbers against results/ (about a second)
python -m demo.run_local        # then open http://127.0.0.1:8201/ (payment app) and http://127.0.0.1:8100/ (dashboard)
```

**Measured vs modelled.** Every number below names the notebook or results file it comes from. Network delay between data centres is modelled from published figures, except one real cross-region measurement; wrongful-warning counts are modelled from public UPI volumes; all data is synthetic. Section 7 lists the assumptions and limits.

---

## Contents

1. [The problem](#1-the-problem)
2. [Why a hashed list does not work](#2-why-a-hashed-list-does-not-work)
3. [How MuleSieve works](#3-how-mulesieve-works)
4. [Results](#4-results)
5. [The working system](#5-the-working-system)
6. [Reproducing the results](#6-reproducing-the-results)
7. [Assumptions and limits](#7-assumptions-and-limits)
8. [What is borrowed and what is ours](#8-what-is-borrowed-and-what-is-ours)
9. [References](#9-references)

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
| Key-holder load if every UPI payment needed a lookup, at peak (24,000 a second; repeat payees are cached, so the real load is lower) | **About 2.8 CPU cores per holder** (26 CPU-hours a day) |
| Key change: re-tokenise 96 lakh identifiers | About 19 CPU-minutes per holder |

Measured on the laptop above with `rbcl` (libsodium). This is compute only; the whole lookup through the running services, network included, is in section 5.1 (median 4.8 ms on one machine).

### 4.2 Wrongful warnings vs memory (`04_false_alarms.ipynb`)

Warning tier: 48 lakh identifiers. Traffic: all 82.2 crore UPI payments a day over 1 crore modelled payees, because every payment is checked against the list, including payments to cached payees. Each row is the mean over 8 random keys. For scale, there were about 6,600 financial-fraud complaints a day in 2025.

| Storage | MB per bank | Wrongful warnings a day | Worst key | Busiest wrongly flagged payee, per day | False warnings per real case |
|---|---:|---:|---:|---:|---:|
| Bloom filter, 1% | 5.8 | 90,35,763 | 1,95,66,793 | 1,19,59,300 | 1,373 |
| Bloom filter, 0.1% | 8.6 | 7,51,121 | 12,34,448 | 5,19,942 | 114 |
| Bloom filter, 0.01% | 11.5 | 76,302 | 1,26,192 | 36,349 | 11.6 |
| Bloom filter, 0.001% | 14.4 | 7,672 | 13,968 | 8,296 | 1.2 |
| Bloom filter, 0.0001% | 17.3 | 907 | 4,439 | 4,054 | 0.14 |
| Exact 64-bit tokens | 38.5 | 0 | 0 | 0 | 0 |

![Wrongful warnings and memory per bank](figures/wrongful_warnings_vs_memory.png)

At the rates usually chosen for Bloom filters, wrongful warnings would swamp real ones, and a warning that is usually wrong gets ignored. That is why the false-positive rate is set from fraud volume.

### 4.3 Recommended setting

| Tier | Storage | False-positive rate | Bits per identifier | MB per bank | Wrongful alarms a day, all UPI |
|---|---|---:|---:|---:|---:|
| Confirmed (stop) | Exact 64-bit tokens | ~10^-13 | 64 | 15.4 | ~0 |
| Suspected (cooling-off) | Bloom filter | 8.0 x 10^-8 | 33.9 | 12.3 | 66 |
| Registry-only (warning) | Bloom filter | 8.0 x 10^-7 | 29.2 | 17.5 | 658 |
| **Total, 96 lakh identifiers** | | | | **45.2** | |

Storing every tier as exact tokens would take 77 MB.

The running system stores each tier as one filter per source and splits the tier's rate between them, so the tier as a whole keeps its target rate (D9a). That costs about 1.4 more bits per identifier: the full national list built with the services' code (99.4 lakh identifiers) is **50.2 MB** (`results/national_offline.json`). We quote about 50 MB elsewhere.

### 4.4 Exception list and weekly key change (`04_false_alarms.ipynb`)

Run at 0.1% so the effect is easy to see: 13 weeks of traffic, the same keys for all three set-ups, repeated with 3 sets of keys.

| Set-up | Wrongful warnings a day | Busiest wrongly flagged payee, per day | Innocent payees ever flagged | Longest time flagged | Cleared within a week |
|---|---:|---:|---:|---:|---:|
| A. Fixed key | 47,51,597 (see note) | 1,19,59,300 | 10,073 | 91 days | 0% |
| B. Fixed key + exception list (~106 entries) | 4,48,362 | 672 | 9,967 | 91 days | 0% |
| C. Weekly key change + exception list | 4,47,046 | 672 | 1,28,013 | 21 days | 99.9% |

Note: this is higher than the 7.5 lakh a day at 0.1% in section 4.2, because in one of the 3 runs of A the single busiest payee happened to collide, which is also where the 1.2 crore comes from. The exception list prevents exactly that. The weekly key change does not reduce the total; it spreads it thin. A wrongly matched payee is cleared within about a week instead of staying flagged for good.

### 4.5 Does pooling help? (`05_pooling_amlworld.ipynb`)

We used IBM's AMLworld synthetic transactions (HI-Small, 5,177 laundering payments across many banks). A receiving account counts as reported once the sending bank has reported it, some hours after a laundering payment into it. Each later laundering payment is then checked against two lists: only the sender's own bank's reports, or everyone's reports pooled.

| Reporting delay | Own bank's reports only | Pooled list | Lift |
|---|---:|---:|---:|
| 1 hour | 5.6% | 22.9% | 4.1x |
| 6 hours | 5.4% | 21.6% | 4.0x |
| 24 hours | 4.7% | 17.5% | 3.7x |
| 72 hours | 3.2% | 7.8% | 2.4x |

![Pooled vs own-bank list](figures/pooling_amlworld.png)

Pooling flags several times more payments. Slow reporting loses most of that gain, so speed matters as much as sharing. This is synthetic laundering data, not Indian fraud data: it shows the mechanism, not an Indian estimate. File: `results/pooling_amlworld.csv`. The notebook is saved without outputs because it downloads the AMLworld files with a Kaggle token; it runs on Colab (section 6), and the Medium-file runs below were done by Heet Panchal.

**On the larger files.** The same notebook (set `SIZE`) on the two Medium files, about 3.2 crore transactions each. HI has a higher share of laundering, LI a lower one. A re-run of HI-Small reproduced the table above exactly.

| Reporting delay | HI-Medium (35,230 laundering payments): own / pooled / lift | LI-Medium (16,041): own / pooled / lift |
|---|---:|---:|
| 1 hour | 6.4% / 24.2% / 3.8x | 2.4% / 8.6% / 3.6x |
| 6 hours | 6.3% / 23.5% / 3.7x | 2.3% / 8.3% / 3.5x |
| 24 hours | 5.9% / 20.8% / 3.5x | 2.2% / 7.1% / 3.3x |
| 72 hours | 4.8% / 13.7% / 2.8x | 1.7% / 4.1% / 2.5x |

The lift holds on a file six times larger, and on the lower-laundering file the rates are lower but the lift is about the same, so it is not an artefact of a high laundering share. Files: `results/pooling_amlworld_hi_medium.csv`, `results/pooling_amlworld_li_medium.csv` and the matching figures.

A bug found on the way: pandas 3 stores timestamps in microseconds, and the notebook's old `astype("int64") // 10**9` assumed nanoseconds, so every reporting delay became about 1,000 times too long and nothing was ever caught. The notebook now converts with `dt.total_seconds()`, which gives the same results on any pandas.

### 4.6 How concentrated is payee traffic? (`03_payment_data.ipynb`)

With Zipf popularity (s = 0.85) over 1 crore payees:

- the busiest payee gets about 1.2 crore payments a day;
- the top 1,000 payees get 18.5% of all payments;
- the top 1 lakh get 45.7%.

That is why one false positive in the wrong place matters so much, and why the exception list covers the top 1 lakh.

![Payee concentration](figures/payee_concentration.png)

### 4.7 How much do the assumptions matter? (`bench/sensitivity.py`)

Four inputs have no public data behind them (section 7), so we varied each on its own, with the library's own sizing code. Closed form; `results/sensitivity.json`.

| Assumption | Setting | List MB | Wrongful warnings a day | per real case | Wrongful holds a day | Busiest uncovered payee a day |
|---|---|---:|---:|---:|---:|---:|
| baseline | as in the README | 45.2 | 658 | 0.1 | 65.8 | 673 |
| payee popularity (Zipf s) | s = 0.7 | 45.2 | 658 | 0.1 | 65.8 | 623 |
| payee popularity (Zipf s) | s = 1.0 | 45.2 | 658 | 0.1 | 65.8 | 492 |
| identifiers per flagged account | 2 | 30.2 | 658 | 0.1 | 65.8 | 673 |
| identifiers per flagged account | 4 | 60.3 | 658 | 0.1 | 65.8 | 673 |
| tier split Stop / Hold / Warn | 10% / 30% / 60% | 41.1 | 658 | 0.1 | 65.8 | 673 |
| tier split Stop / Hold / Warn | 40% / 30% / 30% | 53.6 | 658 | 0.1 | 65.8 | 673 |
| real fraud cases a day (filters still sized for 6,581) | x 0.5 | 45.2 | 658 | 0.2 | 65.8 | 673 |
| real fraud cases a day (filters still sized for 6,581) | x 1.5 | 45.2 | 658 | 0.067 | 65.8 | 673 |
| UPI payments a day (filters re-sized) | x 0.5 | 43.9 | 658 | 0.1 | 65.8 | 336 |
| UPI payments a day (filters re-sized) | x 1.5 | 46.1 | 658 | 0.1 | 65.8 | 1,009 |
| flagged accounts | x 2 (64 lakh) | 90.5 | 658 | 0.1 | 65.8 | 673 |

- **The expected number of wrongful warnings is fixed by design**, not by the assumptions: each tier's rate is set from fraud volume and payment volume, so the average stays at 658 a day, one per 10 real cases. How those warnings fall is not fixed. With a fixed key, one chance match on a popular payee repeats on every payment to them (section 4.2), which is what the exception list and the weekly key change are for (section 4.4). If the real number of fraud cases is half what we sized for, that becomes one per 5; if it is 50% higher, one per 15.
- **What moves is the list size**: 30 to 90 MB across these cases, still small enough for any bank to hold in memory.
- **Payee popularity** changes how much traffic the busiest payee outside the exception list gets (about 500 to 1,000 payments a day). That is the worst case if one innocent payee is matched by chance, and the weekly key change clears it within a week (section 4.4).

## 5. The working system

In December 2026 we turned the notebooks into a running system. Six programs talk to each other over HTTP, the way separate institutions would:

**Watch it run:** [demo_video/MuleSieve_demo.mp4](demo_video/MuleSieve_demo.mp4) (about 1 minute, a screen recording of the live system): a payment stopped with its reason, a 60-minute hold, a wrongly flagged shop removed from every bank in about a second, and the leak test.

The six programs:

| Program | Plays the part of | What it does |
|---|---|---|
| `services/keyholder.py` (x3) | For example RBIH, NPCI and I4C | Holds one share of the key. Answers blinded lookups with a DLEQ proof. Meters lookups per institution, and refunds a lookup when the payment switch reports that a payment followed it (as Brazil's Pix directory does). |
| `services/listbuilder.py` | The body that compiles the list | Runs the key ceremony (DKG) with the holders, tokenises the list, signs it, publishes it, handles corrections. Serves the operations dashboard. |
| `services/bank.py` (x2) | A payer's bank in India; a payment firm in Singapore | Bank A verifies and loads the signed list, screens payees, runs the payment flow and serves the payment app. A correction reaches it as a small change file, which it checks against the signed list's hash. The Singapore firm holds no list: RBI's 2018 rule keeps payment-system data in India, so it sends the finished token to Bank A, its sponsor bank, and gets back one answer per payment. |

```mermaid
flowchart LR
    subgraph Holders["Key holders (2 of 3 needed)"]
        H1[Holder 1]
        H2[Holder 2]
        H3[Holder 3]
    end
    LB[List builder] -- "key ceremony, bulk tokenising" --> Holders
    LB -- "signed token list (Ed25519), then change files" --> BA[Bank A, India]
    LB -. "signed manifest only" .-> BS[PSP, Singapore]
    BS -- "token, one answer back" --> BA
    BA -- "blinded point + proof check" --> H1
    BA -- "blinded point" --> H2
    BS -- "blinded point" --> H2
    BS -- "blinded point" --> H3
    App[Payment app] --> BA
```

**Run it:**

```
pip install -r requirements.txt
python -m demo.run_local                    # 1 lakh synthetic accounts, about 2 minutes to build
python -m demo.run_local --accounts 3208000 # the size of the real registry: about 1 to 2 hours on a laptop, on mains power, with about 5 GB free
```

Then open the payment app at http://127.0.0.1:8201/ and the operations dashboard at http://127.0.0.1:8100/. The Singapore payment firm's app is at http://127.0.0.1:8301/.

**What the payment app shows.** A customer enters a payee. The bank blinds the identifier, two key holders answer with proofs, the bank builds the token and checks its signed list. The screen shows the decision (stop, 60-minute cooling-off, warning or clear) with the reason and who flagged the payee, and next to it what each party saw: the holders see only random-looking points.

**What the dashboard shows.** The holders and their lookup counts, the banks and their list versions, a button to remove a wrongly flagged payee from every bank, a button to change the key, a leak test, and a bulk-lookup attempt by an insider at a small bank that runs into its allowance. Next to each bank it shows the share of its lookups that were followed by a real payment: in one demo session it showed 91% for the payment app's bank (30 of 33; the rest were a stopped payment, a cancelled hold and a check with no payment) and 0% for the insider's 3,000 lookups. This was read off the dashboard and is not saved in `results/`; `tests/test_system.py` checks the refund itself.

**Tests** (`python -m pytest tests`): the RFC 9497 test vectors, Bloom filter rates against 8 million random lookups, corrections against a full rebuild, and an end-to-end test that starts every service and checks each demo payee, that holders never see the payee or the token, corrections, one and two holders down, a key change, that a bank refuses a tampered or replayed older list, that a correction reaches each bank as a small change file checked against the signed list, that a paid lookup is refunded while only the payment switch may report payments, and that the Singapore firm screens correctly while holding no list. `tests/test_adversarial.py` adds 24 tests of a dishonest holder, bank or outsider (bad proofs and points, fake or replayed lists, forged refunds, stolen shares); [SECURITY.md](SECURITY.md) maps each threat to its test. 55 tests pass, on Windows and on Linux in GitHub Actions.

### 5.1 Measured

All on one laptop (Intel Core Ultra 5 125H, 14 cores, 16 GB, on mains power). The services ran the full national-size list: 32,08,000 flagged synthetic accounts, 99,44,814 identifiers, built through the running key holders. Network time between data centres is modelled from published figures, and measured once on one real path with a key holder on a cloud machine (the two rows after the correction). On battery this laptop caps its CPU at about half speed, so every timing below was taken on mains power.

| What | Result | File |
|---|---|---|
| First key ceremony and full build through the running services (this is what a weekly key change costs) | Key ceremony 1.0 s. Turning 99,44,814 identifiers into tokens through the holders, every proof checked: 1 hour 40 minutes (about 1,650 a second on average; the laptop ran throttled for the first 40 minutes, so the full-speed rate is higher). Building and signing the list: 49 s. Every bank switched 0.8 s after it was published, and the old key shares were deleted 0.05 s later | `results/national_scale.json` |
| Signed list per bank | 46.3 MB in this run. The filters are now sized for every UPI payment (D9c), which makes the list 50.2 MB (full-size build with the same code) | same, `results/national_offline.json` |
| Screening a new payee, end to end, both proofs verified | median 4.8 ms, 99th percentile 6.9 ms (bank's own work: 0.12 ms blinding, 0.23 ms finishing the token, 0.20 ms list lookup) | `results/system_benchmark.json` |
| The same with key holder 2 offline | median 5.7 ms | same |
| Repeat payee (bank's cache) | about 0.15 ms, no holder contacted | same |
| One bank process under open-loop load | 350 lookups a second with 95% under 55 ms; 500 a second with 95% under 139 ms. A second bank process did not raise this, because the three holders, both banks and the load generators all share the same laptop | `results/scale_benchmark.json` |
| Correction (remove one account's 3 identifiers), national scale | Before change files: 4.1 s from request to every bank switched, with the whole 46 MB list sent to each bank. With change files (D10a): 3.6 s, and each bank downloads 5.3 KB instead of 46 MB, rebuilds the list and checks it against the signed hash. Making the change file takes the builder 0.26 s; applying it takes the bank 0.09 s | `results/national_scale.json`, `results/national_change_files.json` |
| With modelled delay between regions (Azure published median round trips; not a measurement) | Bank A (holders 1, 5 and 22 ms away): median 11.2 ms, 99th percentile 13.9 ms. With its nearest holder down: median 31.6 ms. One holder answering 300 ms late: median 183 ms, because the third holder is asked after 150 ms. Singapore payment firm (holders 50 and 37 ms away, then its sponsor bank in India 56 ms away, D19): median 125 ms, 99th percentile 151 ms | `results/network_model.json` |
| Measured once across regions: laptop in Surat on home Wi-Fi, key holder 3 on an Azure VM in Central India (Pune), 17 Dec 2026, 20,000-account list | With holder 2 offline, so every lookup needs the Pune holder: median 42.9 ms, 95th percentile 50.4 ms, 99th 155 ms (200 lookups). The plain round trip to the VM was 32.9 ms, so about 10 ms is everything else. Local baseline on the same laptop: 6.5 ms. This path includes a home Wi-Fi connection; a bank's data centre would sit much closer to the holders. One path, one time of day | `results/two_region_measured.json`, `results/ping_holder.json` |
| Leak test, national-size list | 20,000 mobile numbers, of which 5,000 flagged. Hashed list: 5,000 found in 0.05 s. Token list alone: 0. Token list and one key share: 0. Two key shares: all 5,000, plus 22 of the 15,000 "random" numbers, which turned out to be on the list too (about 35 lakh of the 4 x 10^9 valid numbers are flagged, so about 13 were expected); the test now draws its random numbers from outside the list. Same pattern on the demo list and the end-to-end test's small list | `results/national_scale.json` |
| Insider bulk lookups at a small bank | Cut off by the holder after 3,000 lookups (its burst). Each holder meters on its own, so spreading lookups over all three pairs of holders gives at most 1.5 times that: 4,500 up front, then about 1,543 days to test every mobile number at the allowance (SECURITY.md) | same |

**A measurement error we found and fixed.** On Windows, asyncio timers tick every 15.6 ms unless a process asks for finer timing, so a modelled 1 ms delay really slept 15.6 ms and a 22 ms delay 31.5 ms. Our earlier network figures happened to be taken while another program had raised the timer. The services now ask Windows for 1 ms timers at start-up (`mulesieve/config.py::precise_timers`), which also makes the 150 ms hedge fire on time.

### 5.2 What building it taught us

- **Double hashing failed for small Bloom filters.** Per-source filters can be small, and the usual `h1 + i*h2` trick has only about m² position patterns, which puts a floor under the false-positive rate. The leak test exposed it. We now derive independent positions with SplitMix64, and test small filters with 8 million lookups.
- **Corrections should not rebuild everything.** A removed soft-tier identifier now goes on the exception list, which every lookup already checks first.
- **Signatures are not enough.** A bank must also refuse an older signed list, or a replay can undo a correction.
- **Batching under load.** Lookups that arrive while others are in flight now share one request and one proof per holder.

Each of these, with the alternatives we considered and the sources, is in [DECISIONS.md](DECISIONS.md).

## 6. Reproducing the results

```
01_hash_reversal.py          laptop:  python 01_hash_reversal.py          (or --quick for a 1-minute test)
02_threshold_oprf.ipynb      Colab or local, CPU, under a minute
03_payment_data.ipynb        Colab or local, CPU, under a minute
04_false_alarms.ipynb        Colab, CPU, about 10 to 15 minutes (free runtime is enough)
05_pooling_amlworld.ipynb    Colab; add a Kaggle API token as the Colab secret KAGGLE_API_TOKEN
running system               python -m demo.run_local, then python -m bench.bench_system,
                             python -m bench.bench_scale and python -m bench.bench_national
tests                        python -m pytest tests   (55 tests, 2 to 4 minutes)
check the numbers            python -m bench.verify_claims   (re-derives the headline numbers, checks the README against results/; about a second, runs in CI)
sensitivity                  python -m bench.sensitivity     (section 4.7)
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
├── DECISIONS.md                every design choice of the running system, with sources
├── LICENSE                     MIT
├── SECURITY.md                 who sees what, the privacy properties with proof sketches, what breaks, threat-to-test map
├── mulesieve/                  library: OPRF with proofs, DKG, filters, signed lists, tiers, metering
├── services/                   key holder, list builder, bank
├── web/                        payment app, operations dashboard
├── demo/                       one-command launcher, leak test, demo video recorder
├── demo_video/                 screen recording; finale/ has the finale video and the trace it was animated from
├── tests/                      unit tests and the end-to-end test of all services
├── bench/                      latency, load and national-scale measurements; verify_claims.py, sensitivity.py
├── results/                    JSON and CSV outputs of every run
└── figures/                    charts used here and in our submission
```

## 7. Assumptions and limits

**Assumptions** (no public data exists for these; each is marked in the code):
- Payee popularity follows Zipf with s = 0.85 (Bitcoin in-degree, Kondor et al. 2014). Notebook 03 sweeps 0.7 to 1.0.
- Each flagged account has 3 identifiers, and the tiers split 20 / 30 / 50%.
- Fraud complaints per day stand in for real warnings per day.

**Not built yet:**
- a measurement between two data centres. We measured one real path (home Wi-Fi to a key holder in Pune, 42.9 ms) and model the rest from Azure's published round trips;
- the lookup number inside the UPI payment message, so that NPCI's switch can report paid lookups (D18; in the demo the bank sends that message on the switch's behalf);
- the legal set-up for who holds the key shares. Our reading of the law, with sources, is in `DESIGN.md`.

**If the key holders cannot be reached.** If fewer than two holders answer within 1.5 s, the result is `UNSCREENED` and the payment goes ahead; the bank logs it (D6). We chose to fail open so that an outage at the holders never stops UPI payments. This is a setting.

**What it does not stop.** A bank, or a fraudster, can still learn whether one account is flagged by trying to pay it. MuleSieve stops bulk copying of the list, not single checks, which is why lookups have to be counted and capped per bank. Brazil's Pix directory does the same with a token bucket.

**What it does not fix.** If the registry itself is wrong, the flag is wrong. MuleSieve delivers the list; it does not judge it. That is why only confirmed flags stop a payment, and why a correction reaches every bank in seconds (D10a).

## 8. What is borrowed and what is ours

**Borrowed:**
- the OPRF (RFC 9497) and its threshold form (Jarecki et al. 2017);
- OPRF plus a local filter (Kales et al. 2019);
- the rule for spreading false-positive rate across filters (Dayan et al. 2017; Vaidya et al. 2021; Mersy et al. 2024);
- keeping the exceptions to a filter in a small exact table, as in the Bloomier filter (Chazelle et al. 2004).

The closest work is Scarlet Pets (Asif et al. 2024, first in the US track of the US-UK PETs Prize, financial crime). There, banks share one PRF key and put keyed flagged accounts into Bloom filters that the payment network uses as model inputs.

**What we add.** Each piece above is published work. What we add is putting them together for India's payment system and measuring the result:
- a threshold OPRF (Jarecki et al.) applied to mule lists, so that no bank and no single agency can read the list, built as six separate services with proof checks, signed lists, metering and refunds;
- the check placed on the payer's side at UPI's payee-lookup step, and measured against NPCI's time limits at national size;
- the measurement that the usual 0.1% false-positive setting gives 114 wrongful warnings per real fraud at UPI's volume, and tier rates set from fraud volume and RBI's warning rule instead;
- the exception list and weekly key change used as safeguards for innocent payees (they reduce harm; they do not guarantee anything);
- corrections that reach every bank in seconds as a small change file checked against the signed list, with the weekly key change retiring any old copy.

## 9. References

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
11. Payments Interoperability and Extension (PIE) task force, under the CPMI (Committee on Payments and Market Infrastructures) cross-border payments programme. *Enhancing Cross-border Payments: Addressing Fraud.* February 2026. An industry report hosted by the BIS; its views are not the CPMI's. https://www.bis.org/pages/cpmi-cross-border-payments-programme/pietf-fraud-report-2026.pdf
12. Reserve Bank of India. Amended customer-protection directions for fraudulent electronic banking transactions (24 June 2026, effective 1 January 2027), and draft directions on temporary debit holds (11 September 2026).
13. Reserve Bank of India. *Exploring safeguards in digital payments to curb frauds*, discussion paper, 9 April 2026; and final KYC (Second Amendment) Directions on debit holds, 27 November 2026.
14. T. P. Pedersen. *A threshold cryptosystem without a trusted party.* EUROCRYPT 1991.
15. R. Gennaro, S. Jarecki, H. Krawczyk, T. Rabin. *Secure distributed key generation for discrete-log based cryptosystems.* Journal of Cryptology 20, 2007.
16. S. Josefsson, I. Liusvaara. *Edwards-Curve Digital Signature Algorithm (EdDSA).* RFC 8032, 2017.
17. J. Dean, L. A. Barroso. *The tail at scale.* Communications of the ACM 56(2), 2013.
18. A. Kirsch, M. Mitzenmacher. *Less hashing, same performance: building a better Bloom filter.* ESA 2006.
19. G. L. Steele Jr., D. Lea, C. H. Flood. *Fast splittable pseudorandom number generators.* OOPSLA 2014.
20. Banco Central do Brasil. *DICT API manual*, version 8.5, and *DICT API* 2.13.0, rate-limiting section: payee lookups metered by token bucket; "ordem de pagamento enviada: adiciona 1" (a payment order gives the lookup back). https://www.bcb.gov.br/content/estabilidadefinanceira/pix/API-DICT.html
