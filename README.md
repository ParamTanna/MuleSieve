# MuleSieve

Checking a payee against India's flagged mule accounts at payment time, without handing the list to every bank and without a central party seeing who is being paid.

Team **Hash Me If You Can** (Param Tanna, Heet Panchal), IIT Gandhinagar. GIFT FutureLab Grand Challenge 2026-27.

The design is in [DESIGN.md](DESIGN.md). This builds on our earlier learned Bloom filter work: [Learned_Bloom_Filters](https://github.com/ParamTanna/Learned_Bloom_Filters).

## What is here

| File | Where to run | What it shows |
|---|---|---|
| `01_hash_reversal.py` | Laptop: `python 01_hash_reversal.py` (Colab disallows password cracking) | A SHA-256 hashed list of 32 lakh mobile numbers is fully reversed in 24.7 minutes |
| `02_threshold_oprf.ipynb` | Colab or local, CPU | RFC 9497 OPRF matches the test vectors; 2-of-3 split key; 0.70 ms per lookup |
| `03_payment_data.ipynb` | Colab or local, CPU | The payment model: lookups per day, payee popularity, list sizes |
| `04_false_alarms.ipynb` | Colab, CPU, about 10 to 15 min | Wrongful warnings a day vs memory per bank; exception list; weekly key change |
| `05_pooling_amlworld.ipynb` | Colab, needs a Kaggle API token | How many laundering payments go to accounts another bank already reported |

Each notebook writes numbers to `results/` and charts to `figures/`.

## Main results

| | |
|---|---|
| Hashed list of 32 lakh mobile numbers | All recovered in 24.7 min on a laptop (plain Python) |
| Compute per private lookup | 0.70 ms; about 0.4 CPU core per key holder for all UPI new-payee lookups at peak |
| Wrongful warnings a day, Bloom filter at 0.1% | About 1.1 lakh, 17 per real fraud complaint |
| Recommended setting (rates set from fraud volume, exact tokens for holds) | About 41 MB per bank, about 660 wrongful warnings a day across UPI |
| Pooled list vs each bank's own list (AMLworld) | 3.7x more laundering payments flagged |

![Wrongful warnings vs memory](figures/wrongful_warnings_vs_memory.png)

## Assumptions

- 15% of UPI payments go to a first-time payee.
- Payee popularity follows a Zipf law with s = 0.85.
- Each flagged account has 3 identifiers.
- Tiers are split 20/30/50.

None of these has public data behind it. They are listed in `03_payment_data.ipynb`, and the main results are reported alongside them.
