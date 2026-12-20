# MuleSieve: design note

*Param Tanna and Heet Panchal, IIT Gandhinagar. First written November 2026, updated 2 December 2026 after the first round of measurements, 16 December 2026 after building the working system, and 21 December 2026 (see README section 5 and DECISIONS.md).*

MuleSieve lets a bank check a payee against India's flagged mule accounts at the moment of payment, without the bank holding a readable copy of the list and without any central party seeing who is being paid.

## The problem

India already pools mule-account intelligence:

- the I4C Suspect Registry had shared 32.08 lakh Layer-1 mule accounts with banks by 30 June 2026;
- DoT's Financial Fraud Risk Indicator grades mobile numbers as medium, high or very high risk;
- RBI's DPIP is in pilot with 8 banks.

The public material we found shows these lists reaching banks as raw identifiers (by API or batch file), or as a per-number lookup that shows the central party every number checked.

From 1 January 2027, RBI's amended customer-protection directions put the burden of proof on banks. They also treat a customer who ignores a "specific, directed and clear" bank warning as negligent. So banks have a reason to check payees, and a reason to keep warnings precise.

## Why the obvious approaches don't work

**Sharing a hashed list.** Most UPI identifiers are phone numbers, and there are only about 4 x 10^9 valid Indian mobile numbers. In `01_hash_reversal.py` a laptop recovered all 32,06,670 numbers in a SHA-256 hashed list in 24.7 minutes, in plain Python. A published hashcat benchmark for one T4 GPU puts the same job at about 1.2 seconds. A fixed salt does not help, because every bank needs it to do lookups.

**A learned Bloom filter over identifiers.** This was our first idea, and the results in [Learned_Bloom_Filters](https://github.com/ParamTanna/Learned_Bloom_Filters) rule it out. The learned oracle reached AUC 0.97 on real URLs but fell to AUC 0.54 on random strings, and the partitioned filter became 2 to 6 per cent worse than a plain Bloom filter. Keyed tokens are random strings, so there is nothing left for a model to learn.

**A central lookup for every payment.** This works, but the central party sees every payee being checked, across every bank.

## Design

1. **Tokens and tiers.** Each flagged identifier (UPI ID, UPI number, account+IFSC) becomes a token `T = F_k(id)` under a secret key. Tokens are grouped by tier:

   | Tier | Source | Action |
   |---|---|---|
   | Confirmed | Linked to an NCRP complaint | Stop the payment, show the reason |
   | Suspected | Flagged by the account's own bank | Cooling-off delay |
   | Registry-only | | Specific warning |

   Banks get tokens only.
2. **Split key.** `F` is the oblivious PRF of RFC 9497 (ristretto255, SHA-512). The key is Shamir-shared between three holders, for example RBIH, NPCI and I4C. Any two can evaluate it, one cannot, and the key is never reassembled. The bank blinds the identifier, two holders evaluate, and the bank combines and unblinds. The holders see a random-looking point. (`02_threshold_oprf.ipynb`)
3. **Where the check runs.** In UPI, the payer's side sees the payee's UPI ID, UPI number, name and IFSC when it resolves the payee (Validate Address), but not the account number. So the check runs in parallel with that step and uses the UPI ID and UPI number. Account+IFSC is checked for IMPS and NEFT. The list builder expands each flagged account into all of its identifiers.
4. **Storage, sized by fraud volume, not memory.** Our application sized the tiers by memory, at the usual Bloom filter rates. Modelling UPI traffic showed that at 0.1% the warning tier would raise about 7.5 lakh wrongful warnings a day, 114 for every real fraud complaint. A warning that is wrong that often gets ignored. So each tier's false-positive rate is now set from fraud volume:

   `f_tier = (false alarms accepted per real case) x (real cases per day) / (lookups per day)`

   With 1 false warning per 10 real cases, 1 false cooling-off per 100, and exact 64-bit tokens for confirmed flags, the whole list needs about 50 MB per bank: 45.2 MB in the notebook's sizing for 96 lakh identifiers, and 50.2 MB as the running system builds it for 99.4 lakh, with one filter per source (`04_false_alarms.ipynb`, `results/national_offline.json`, DECISIONS D9a).
5. **Exception list.** Lookups are very skewed, and a false positive is the same payee every time. The list builder looks up the 1 lakh most-paid genuine payees through the OPRF and keeps the few that collide in a small exact "not flagged" list. This is the standard exception-list technique (Chazelle et al., SODA 2004).
6. **Weekly key change.** A new key changes which innocent payees collide, so a wrongly matched payee is cleared within about a week instead of staying flagged. A wrongly flagged account is removed at once by a signed correction under the same key (DECISIONS.md, D10), and the next key change makes old copies stop matching it. Re-tokenising 96 lakh identifiers costs about 19 CPU-minutes per key holder.
7. **Actions.** Only confirmed flags stop a payment, and the customer sees the reason and a way to ask for review. PhonePe already declines payments to DoT's very-high-risk numbers, so this is existing practice. We follow the principles of RBI's final debit-hold directions (27 Nov 2026, effective 1 Jul 2027): no mechanical holds, notice with reasons, time limits. We also follow recent High Court rulings that a "mule" label alone does not justify freezing an account.
8. **Metering.** A bank can still test one account by paying it. MuleSieve stops bulk copying of the list, not single checks. Lookups are therefore counted and capped per bank, as Brazil's Pix directory does with a token bucket. As in Pix, a lookup that is followed by a real payment gets its token back: the payment switch quotes the lookup's random reference number to the key holders (DECISIONS.md, D18). Honest lookups almost always end in a payment; bulk testing never does, so it is charged in full and stands out in the counts.

## Threat model

| Threat | Raw or hashed list at banks | MuleSieve |
|---|---|---|
| Copy leaked from one institution | Whole list (hashes reversed in minutes) | Tokens are useless without the key |
| Insider bulk-checks accounts | Unlimited offline checks | Each check is an online, metered lookup |
| Central party learns who pays whom | Sees every payee checked | Holders see blinded points only |
| One key holder turns bad | n/a | Needs a second holder to evaluate anything |
| Wrongly flagged account must be cleared | Copies cannot be recalled | Signed correction reaches every bank in seconds; the next key change retires old copies |
| Someone serves a bank a forged, altered or older list | n/a | Ed25519 signature, SHA-256 digest and version checks; the bank keeps its current list |
| A key holder returns a wrong answer | n/a | DLEQ proof fails; the bank asks the third holder |
| A correction's change file is altered in transit | n/a | The bank applies it, then checks the result against the signed list's SHA-256. On a mismatch it downloads the full signed list instead (D10a) |
| A copy of the list held abroad is seized or leaked | Whole list abroad | No list abroad: the foreign payment firm asks its Indian sponsor bank for one answer per payment (D19) |
| A bank colludes with a scam group and checks a few chosen accounts | Free and invisible | Possible: a bank allowed to screen can screen. But each lookup is counted per bank at three holders, and lookups not followed by a payment are charged in full and visible (D18) |
| A scammer sends a small test payment to see if an account is flagged | Possible | Possible, and by design: a stop is meant to be visible to the payer. No list design can hide this |
| A gang keeps opening new mule accounts in rented identities | Each bank learns about each account separately | Every bank learns at once, so each account is used for fewer frauds. MuleSieve shares flags; it does not find mules |

## Notebook results (1 to 2 December 2026)

The running system's measurements (national-size build, end-to-end lookups, corrections, leak test) are in README section 5.1.

| Measurement | Result | Where |
|---|---|---|
| Reversing a SHA-256 list of 32 lakh mobile numbers | All recovered in 24.7 min on a laptop; ~1.2 s on a T4 (published rate) | `01_hash_reversal.py` |
| RFC 9497 test vectors | All match | `02` |
| Compute per lookup | 0.70 ms (bank 0.58, holder 0.12) | `02` |
| Holder load if every UPI payment needed a lookup, at peak (24,000/s) | ~2.8 CPU cores per holder | `02` |
| Wrongful warnings a day at 0.1% / 0.001% / exact tokens | 7,51,121 / 7,672 / 0 | `04` |
| Memory per bank, recommended setting | ~45 MB in the notebook (all exact: 77 MB); 50.2 MB as built by the system | `04`, `results/national_offline.json` |
| Exception list, busiest wrongly flagged payee | 1.2 crore wrongful warnings a day down to ~700 | `04` |
| Weekly key change | 99.9% of wrongly matched payees cleared within a week | `04` |
| Pooled vs own-bank list (AMLworld, 24 h reporting delay) | 17.5% vs 4.7% of laundering payments flagged (3.7x) | `05` |

Zipf payee popularity, 3 identifiers per account and the 20/30/50 tier split are assumptions (see `03_payment_data.ipynb`).

## Limits we accept

- **One-at-a-time checks.** Anyone entitled to screen a payee can screen a chosen account, and a stopped payment is visible to the scammer by design. The aim is to stop bulk copying and to make misuse traceable, not to hide the list from someone allowed to ask.
- **MuleSieve shares flags; it does not detect mules.** Detection is done by banks, RBIH's MuleHunter.AI, I4C (Indian Cybercrime Coordination Centre) and DoT (Department of Telecommunications). MuleSieve makes each flag reach every bank quickly and privately, which cuts how many frauds each mule account can be used for.
- **A wrong registry entry.** MuleSieve delivers flags; it does not judge them. That is why only confirmed flags stop a payment, why the message names the source, and why a correction reaches every bank in seconds.
- **Next steps that would raise the cost for gangs**, not built: tokens for identity-level data (PAN, device) checked at account opening, which raises DPDP Act questions we have not resolved; and flagging the accounts a flagged account sends money on to, which is detection work for the registry, not for MuleSieve.

## Legal footing (our reading, not legal advice)

Our reading of the law, with the main sources named inline:

- **The tokens are personal data.** The DPDP Act 2023 (Digital Personal Data Protection Act) defines personal data as data about an individual "identifiable by or in relation to such data" and has no pseudonymisation exemption. Two key holders together can re-derive a known number's token, so we do not claim the tokens are anonymous.
- **Ground for processing without consent:** section 17(1)(c), processing "in the interest of prevention, detection, investigation or prosecution of any offence". It still leaves section 8(5) (reasonable security safeguards) and, from 13 May 2027, the Rule 7 breach reports (to the Board within 72 hours). Until then IT Act section 43A and the 2011 SPDI Rules (Sensitive Personal Data or Information) apply to the company key holders and banks, and CERT-In's (Indian Computer Emergency Response Team) 2022 directions require incidents to be reported within 6 hours.
- **Roles we propose:** the body that sets the rules and publishes the signed list is the data fiduciary; key holders that only evaluate the OPRF under contract are data processors; each bank is a fiduciary for its own customers.
- **NPCI as a key holder** is bound by PSS Act (Payment and Settlement Systems Act) section 22, which forbids disclosing participants' information except under the Act, with consent or on an order. Participation agreements or an RBI direction would cover this.
- **Data stays in India.** RBI's 6 April 2018 direction keeps payment system data in India, allowing a copy abroad only for the foreign leg of a transaction. Hence D19.
- **No freezes.** High Courts in 2026 have held that a mule label alone does not justify freezing an account (for example Punjab and Haryana High Court, *Mohd Anees v State of Haryana*, 6 Oct 2026, where the flag came from a bank's own AI/ML model; Calcutta High Court, *Sanjiv Kumar Dalmia v SBI*, 2026). RBI's 27 Nov 2026 amendment directions on suspected mule accounts (Commercial Banks, para 68(2)) say "mechanical application of hold at account level shall be avoided". MuleSieve never touches the payee's account: it acts only on the payer's own outgoing payment, and only a confirmed flag stops it.
- **What "confirmed" must mean.** After *SBI v Rajesh Agarwal* (Supreme Court, 2023), a fraud label needs notice, a chance to reply and a reasoned order. So the confirmed tier should hold only identifiers whose status was reached through such a process or a law-enforcement or court direction. That is a rule for the registry, which MuleSieve enforces by tier, not by judgment.
- **The weakest point today is not ours.** We found no statute that specifically authorises the Suspect Registry's sharing with banks; it appears to rest on executive arrangements. MuleSieve shrinks that exposure, because banks no longer receive the raw list.

## What is borrowed and what is ours

**Borrowed:**
- the OPRF (RFC 9497) and its threshold form (Jarecki et al., ACNS 2017);
- OPRF plus a local filter (Kales et al., USENIX Security 2019);
- the rule for spreading false-positive rate across filters (Dayan et al. 2017; Vaidya et al. 2021; Mersy et al. 2024);
- keeping the exceptions to a filter in a small exact table, as in the Bloomier filter (Chazelle et al. 2004).

The closest work is Scarlet Pets (Asif et al., IEEE Transactions on Privacy 2024). There, banks share one PRF key and put keyed flagged accounts into Bloom filters that the payment network uses as model inputs.

**What we add.** Each piece above is published work. What we add is putting them together for India's payment system and measuring the result:
- a threshold OPRF (Jarecki et al.) applied to mule lists, so that no bank and no single agency can read the list, built as six separate services with proof checks, signed lists, metering and refunds;
- the check placed on the payer's side at UPI's payee-lookup step, and measured against NPCI's time limits at national size;
- the measurement that the usual 0.1% false-positive setting gives 114 wrongful warnings per real fraud at UPI's volume, and tier rates set from fraud volume and RBI's warning rule instead;
- the exception list and weekly key change used as safeguards for innocent payees (they reduce harm; they do not guarantee anything);
- corrections that reach every bank in seconds as a small change file checked against the signed list, with the weekly key change retiring any old copy.

## Open questions

- Who holds the key shares, and under what legal basis.
- Network latency between data centres. Modelled from Azure's published figures, and measured once on one real path: a laptop on home Wi-Fi to a key holder in Pune, median 42.9 ms. A measurement between two data centres is still to do.
- Carrying the lookup reference inside the UPI payment message, so NPCI's switch can report paid lookups (D18). This needs a change to NPCI's message format.
- How a cross-border version would work for UPI-PayNow or Project Nexus, with each country keeping its own key shares. Today a foreign firm asks an Indian sponsor bank per payment (D19).
- Graded, ageing signals, as Brazil's Pix directory returns (counts over 90 days, 12 months and 60 months, with marks dropped after 60 months), instead of a fixed tier.
