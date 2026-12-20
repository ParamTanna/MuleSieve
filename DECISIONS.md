# MuleSieve: design decisions

*Param Tanna and Heet Panchal, IIT Gandhinagar. Written 16 December 2026, while building the working system.*

Every choice in the running system (`mulesieve/`, `services/`, `web/`) is listed here. Each entry gives what we chose, what else we considered, why we chose it, and the source we relied on. The code refers to these entries by number, for example `D5`. Where a choice is our own judgement and not backed by a rule or a paper, it says so.

Numbers marked *measured* come from `tests/`, `bench/` and `results/` in this repository. Numbers marked *assumed* are inputs we could not get public data for.

---

## D1. A keyed oblivious PRF, not hashing and not a central lookup

**Chosen.** Each flagged identifier becomes a token `F_k(id)`, where `F` is the oblivious pseudorandom function (OPRF) of RFC 9497, in its verifiable mode (VOPRF, mode 0x01) over ristretto255 with SHA-512.

**Considered.**
- *Sharing hashed identifiers.* Rejected. There are only about 4 x 10^9 valid Indian mobile numbers, and `01_hash_reversal.py` recovered all 32 lakh numbers in a SHA-256 list in 24.7 minutes on a laptop (*measured*).
- *A central lookup service that sees each identifier.* Rejected. The service would see every payee checked by every bank. That is the gap we are trying to close for DoT's (Department of Telecommunications) FRI (Financial Fraud Risk Indicator) per-number lookup.
- *Private set intersection per payment.* Rejected. Each payment would cost a protocol run against the whole list. With an OPRF the bank holds the list as tokens, and a payment costs one small round trip.

**Why ristretto255-SHA512.** RFC 9497 defines five suites. ristretto255 gives a prime-order group with no cofactor pitfalls, and libsodium implements it in constant time. We use it through `rbcl` (Python bindings to libsodium).

**Source.** RFC 9497 (IETF, December 2023). `tests/test_oprf.py` checks our code byte for byte against the RFC's Appendix A test vectors, including the batched proof (*measured*: all pass).

## D2. The key is split 2-of-3 and is created by the holders themselves

**Chosen.** The key `k` is Shamir-shared between three key holders. Any two can evaluate `F`; one cannot. The shares come from a distributed key generation (DKG): each holder deals a random secret to the others with Feldman commitments, and each holder's share is the sum of what it received. No one ever holds `k`, not even during set-up (`mulesieve/dkg.py`).

**Considered.**
- *One key holder.* Rejected. That holder alone could build every token and test any identifier.
- *A trusted dealer creates `k` and hands out shares.* Rejected. The dealer would have known the full key.
- *3-of-3.* Rejected. A single outage would stop all screening.
- *2-of-3 with a Pedersen-style joint-Feldman DKG.* Chosen as the simplest DKG that never builds `k`.

**Combining.** The bank multiplies each holder's answer by its Lagrange coefficient at zero, and folds the blind's inverse into the same coefficients. This is the threshold OPRF of TOPPSS.

**Known limit.** Gennaro, Jarecki, Krawczyk and Rabin showed that in joint-Feldman a cheating dealer can bias the distribution of the public key. For a PRF key used only to make tokens, a small bias does not let anyone compute tokens, but a production system should use their fixed DKG (New-DKG) or a later one. This is listed as future work.

**Which three holders.** We use RBIH (Reserve Bank Innovation Hub), NPCI (National Payments Corporation of India) and I4C (Indian Cyber Crime Coordination Centre) as examples only. The legal basis for holding a share is an open question.

**Sources.** Shamir, *How to share a secret* (CACM 1979). Pedersen, *A threshold cryptosystem without a trusted party* (EUROCRYPT 1991). Gennaro, Jarecki, Krawczyk, Rabin, *Secure distributed key generation for discrete-log based cryptosystems* (Journal of Cryptology, 2007). Jarecki, Kiayias, Krawczyk, Xu, *TOPPSS* (ACNS 2017). `tests/test_oprf.py` checks that every pair of holders gives the same token as the full key, and that a dealer who sends a share not matching its commitment is caught (*measured*).

## D3. Which identifiers are checked, and at which step

**Chosen.** The bank checks the payee when the customer enters it, in parallel with UPI's payee lookup (Validate Address). It checks the UPI ID, and the mobile number when the UPI ID is a mobile number or the directory gives one. Account+IFSC is checked for IMPS and NEFT, where the payer enters it. The list builder expands each flagged account into all of its identifiers, so a payee is caught whichever one the payer used.

**Why this step.** At Validate Address the payer's side knows who the payee is but no money has moved. NPCI's time limit for that step is 10 seconds, so there is room. Checking at the pay step instead would mean a decline after the customer has already decided.

**Phone numbers and OC-234.** NPCI's circular OC-234 (June 2026, comply by 4 September 2026) moves UPI to masked mobile numbers and a non-mobile UPI ID by default. That makes the UPI ID the main identifier, which MuleSieve already checks. Whether the payer's side still sees the full mobile number in every flow is our reading and is not confirmed, so the system works with the UPI ID alone and uses the mobile number when it is there.

**Sources.** NPCI, response-time circular effective 16 June 2025 (Validate Address 10 s, ReqPay 15 s). NPCI/UPI/OC-234/2026-27. Identifier rules are in `mulesieve/identifiers.py`.

## D4. Every holder proves its answer

**Chosen.** Each holder attaches a DLEQ (discrete-log equality) proof showing it used the share that matches its public share. The bank verifies the proof before using the answer. A batch of answers carries one proof (RFC 9497, section 2.2). A wrong answer is treated like no answer, so the bank asks the third holder.

**Considered.** *Plain OPRF without proofs.* Rejected. A faulty or dishonest holder could return a wrong point. The bank would get a wrong token and silently clear a flagged payee. A proof turns that into a visible failure.

**Cost.** Verifying proofs costs the bank about 0.3 ms per element (*measured* on a batch of 3,000). The whole single lookup, proofs included, had a median of 4.8 ms on the national-size list (`results/system_benchmark.json`). For bulk work one proof covers up to 3,000 elements.

**Public shares.** The holders' public shares are checked against the DKG commitments and are carried inside the signed manifest (D11), so a bank cannot be fed a fake public share.

**Source.** RFC 9497 sections 2.2 and 3.3.2. Test vectors for batch sizes 1 and 2 pass (*measured*).

## D5. Ask two holders, add the third if one is slow

**Chosen.** A bank asks its two preferred holders. If either has not answered within 150 ms, or fails, or its proof fails, the bank also asks the third. The first two valid answers win. The whole lookup has a deadline of 1.5 seconds.

**Considered.**
- *Ask all three every time.* Rejected. It is 50% more load on the holders for no gain when all are healthy.
- *Ask two and wait for the timeout before trying the third.* Rejected. One slow holder would add the full timeout to every payment.

**Why 150 ms and 1.5 s.** Our own judgement, set well above a healthy lookup (median 4.8 ms for the whole lookup on one machine, *measured*) and well inside NPCI's 10 s limit for Validate Address. A real deployment would set the hedge from the observed 95th percentile, as the paper below suggests.

**Measured.** With holder 2 offline, the median lookup went from 4.8 ms to 5.7 ms (`results/system_benchmark.json`). With modelled delay between regions, a holder answering 300 ms late gave a median of 183 ms, because the third holder is asked after 150 ms (`results/network_model.json`).

**The list builder follows the same rule.** It tokenises the list in bulk through a pair of holders. If one fails, it uses the third, and keeps retrying for a while. The first version did not, and a single holder restart stopped a national-scale build an hour in. `tests/test_system.py` now runs a correction with a holder down.

**Across regions (modelled).** `bench/bench_network.py` adds round-trip delays at the holders from Microsoft's published medians between Azure regions in India and Singapore; results are in `results/network_model.json`, labelled as modelled.

**Across regions (measured once).** Following `DEPLOY_TWO_REGIONS.md`, holder 3 ran on an Azure VM in Central India (Pune) and everything else on a laptop in Surat on home Wi-Fi (17 Dec 2026). With holder 2 offline, so every lookup needed the Pune holder, the median was 42.9 ms (95th percentile 50.4 ms); the plain round trip was 32.9 ms (`results/two_region_measured.json`). The home connection is part of that path; between data centres it would be shorter.

**Source.** Dean and Barroso, *The Tail at Scale* (CACM, 2013): hedged requests sent after a short delay cut tail latency at a small cost in extra load.

## D6. If screening cannot answer, the payment goes ahead

**Chosen.** If fewer than two holders answer before the deadline, the result is `UNSCREENED` and the payment is not blocked. The bank logs it. This is a setting.

**Why.** MuleSieve is an extra check on top of what banks already do. If an outage at the key holders could stop UPI payments, it would become a single point of failure for the payment system, which no regulator would accept. The bank's own fraud checks still run.

**Our judgement.** This is not set by any rule. A bank could choose to hold high-value payments when screening is down.

## D7. Confirmed flags are stored exactly

**Chosen.** The confirmed tier (NCRP-linked complaints, FRI Very High) is kept as a sorted array of exact 64-bit tokens. The chance that a random payee matches is about n / 2^64, around 10^-13 for 6 lakh entries, so an innocent payee is never stopped by chance.

**Considered.** *A Bloom filter for every tier.* Rejected for the stop tier. A Bloom filter's false positives are the same payees every time (the same token always lands on the same bits), so the same innocent shop would be stopped day after day.

**Source.** `04_false_alarms.ipynb` (exact tokens: 0 wrongful stops a day, *measured* in simulation).

## D8. Suspected flags get a 60-minute cooling-off, not a stop

**Chosen.** A payee flagged as suspected (by the account's own bank, or FRI High) triggers a 60-minute hold. The payer can cancel during that time. The screen says who flagged the account and why.

**Why 60 minutes.** RBI's discussion paper *Exploring safeguards in digital payments to curb frauds* (9 April 2026), Option 1, proposes a 1-hour lag at the payer's bank, with the payer able to cancel and the bank sharing "the nature of the suspicion". The paper also asks (Q4) whether such a lag should be risk-based. We apply it only where there is a specific flag on the payee, which is the risk-based version. The paper's Rs 10,000 threshold is a policy setting a bank can add; we did not apply it in the demo so that the effect is visible.

**Status of the source.** Comments closed on 8 May 2026. As of 1 December 2026 RBI had not issued final rules on the lag (Business Today). We present this as following the discussion paper, not a rule.

## D9. Reported flags get a warning that names the source

**Chosen.** Weaker flags (registry reported, FRI Medium) show a warning that says who flagged the payee, what that usually means, and what scam patterns to look for. The customer must tick a box to go ahead.

**Why.** RBI's amended customer-protection directions (24 June 2026, effective 1 January 2027) treat a customer who ignores a "specific, directed and clear" warning as negligent. A generic "be careful" banner does not meet that standard, and a warning that is usually wrong teaches people to ignore it. So warnings must be precise (D9a) and rare when wrong (D9b).

**Source.** RBI press release, 24 June 2026. Messages are in `mulesieve/policy.py`.

### D9a. One filter per source, so the warning can name who flagged it

**Chosen.** Each soft tier has one Bloom filter per source (bank-suspected and FRI High; registry-reported and FRI Medium). The tier's false-positive budget is split evenly between them.

**Cost.** Splitting a filter of n items at rate f into S filters at rate f/S costs 1.44 x log2(S) extra bits per item. With S = 2, that is 1.44 bits, about 6% (*measured*: 30.7 bits per identifier for the warning tier against 29.2 in notebook 04).

**Why it is worth it.** RBI's final debit-hold directions (27 November 2026) require notice with reasons. A warning that says "flagged by the bank that holds this account" is something a customer can act on and contest. "Flagged by someone" is not.

### D9b. How the Bloom filters pick their bits

**Chosen.** Each Bloom filter position comes from a SplitMix64 mix of two 64-bit halves of the token and the position number, reduced modulo a prime filter size. Each position behaves as an independent hash.

**How we got here (measured).** The leak test (D14) matched 11 of 20,000 random guesses against filters with target rates near 10^-7, which is far too many.
- *Double hashing* (`h1 + i*h2 mod m`, Kirsch and Mitzenmacher) has only about m^2 distinct patterns of positions. For a small filter, two different items share a whole pattern often enough to put a floor under the false-positive rate. Measured: 2.1 x 10^-4 for a 31-item filter whose target was 2.7 x 10^-7.
- *Triple hashing with a prime size* lowered the floor but did not remove it (about 5 x 10^-6).
- *Independent positions from SplitMix64*: measured rates matched the target for 31, 849 and 20,000 items.

Double hashing is fine at national scale (0 false hits in our test at 2 lakh items). The floor matters for small sub-filters, such as a source with only a few dozen flags, which is exactly the situation D9a creates. `tests/test_filters.py` now checks small filters against 8 million random queries.

**Sources.** Kirsch and Mitzenmacher, *Less hashing, same performance: building a better Bloom filter* (ESA 2006); their result is asymptotic in the filter size. Steele, Lea and Flood, *Fast splittable pseudorandom number generators* (OOPSLA 2014), for SplitMix64. Bose et al., *On the false-positive rate of Bloom filters* (Information Processing Letters, 2008), for why the test compares against the actual fill and not the textbook formula.

### D9c. Tier false-positive rates are set from fraud volume

**Chosen.** `f_tier = (false alarms accepted per real case) x (real cases per day) / (payments checked per day)`, with 1 false warning per 10 real cases and 1 false cooling-off per 100. This gives 8.0 x 10^-7 and 8.0 x 10^-8.

**Source.** Notebook 04 and our application. Inputs: about 6,581 financial-fraud complaints a day (NCRP 2025, 24.02 lakh) and 82.2 crore UPI payments a day (NPCI, October 2026). Every payment counts, not only payments to new payees: a bank checks each payment against the current list, including payments to payees whose token it has cached, so a wrongly matched payee would be warned on every payment. Counting every payment also needs no assumption about how many payees are new. `tests/test_filters.py` reproduces both rates.

**Measured.** At these rates the national list (99.4 lakh identifiers) is 50.2 MB, built with the same code as the services (`results/national_offline.json`). The services' national run on 16 Dec used the earlier, slightly higher rates and a 46.3 MB list; its timings are kept, since a few MB more does not change them materially.

## D10. Two ways to change the list: correction and key change

**Chosen.**
- *Correction* (seconds). The list builder tokenises only the changed identifiers under the same key, changes only what they touch, signs the list with a new version number, and every bank switches. At national size (99.4 lakh identifiers), through the running services, removing one account took 3.6 s from request to every bank switched (`results/national_change_files.json`).
  - A removed confirmed identifier is taken out of the exact set, which is then re-sorted.
  - A removed soft-tier identifier is put on the exception list. A Bloom filter cannot delete an item, and every lookup already checks the exception list ("known not to be flagged") before the Bloom filters.
  - An added identifier goes into the exact set, or sets its bits in a copy of its Bloom filter.
  - `tests/test_correction.py` checks that the result answers exactly as a full rebuild would.
- *Key change* (scheduled, weekly). The holders run a new DKG, the list builder re-tokenises everything, every bank switches, and the holders delete the old shares. After that, an old copy of the list matches nothing.

**Why both.** A wrongly flagged shopkeeper should not wait a week. RBI's final debit-hold directions give a bank 7 days to decide on a customer's explanation, and the correction path takes seconds once that decision is made. The key change is what makes deleted entries unrecoverable from old copies, and it also moves the Bloom filters' innocent collisions to different payees (notebook 04: 99.9% cleared within a week).

**Considered.** *Rebuilding all filters on every correction.* That is what we did first. At national scale it means rebuilding filters over about 80 lakh identifiers for a one-line change. *Counting Bloom filters*, which can delete, cost about 4 times the memory. The exception list gives deletion for free because it already exists.

**Caveats said plainly.**
- After a correction, an old copy of the list kept by someone still contains the removed token until the next key change. The weekly key change bounds that.
- Each correction used to ship the whole signed list to every bank (about 46 to 50 MB at national scale). D10a replaces that with a small change file.

### D10a. A correction travels as a change file, and the bank checks the result against the signed list

**Chosen.** When the list builder publishes a correction (same key period, version + 1), it also writes a change file: the confirmed tokens removed and added, the exception tokens removed and added, and for each Bloom filter only the 64-bit words that changed. A bank that holds the previous version fetches the change file (`GET /v1/delta/{epoch}/{from_version}`), applies it to a copy of its list, serialises the result and checks its SHA-256 against the signed manifest, exactly as it checks a full download (D11). Only then does it switch. If anything fails (no change file, a gap of more than one version, a hash mismatch) it downloads the full list as before.

**Why.** A correction that clears one shopkeeper should not move about 50 MB to every bank. The change file carries only what changed. The bank still ends up holding a list whose hash is the one the builder signed, so a change file needs no signature of its own: a tampered or wrong change file just produces a list that fails the hash check.

**What it took.** The serialised list had to be byte-for-byte reproducible, or the bank's rebuilt list would never match the signed hash. Python's zip writer stamps the current time into each member; we now write fixed timestamps and sorted member names (`mulesieve/bundle.py::_npz_deterministic`).

**Measured.** National size: 5,347 bytes instead of the 46.3 MB list for removing one account; the builder makes it in 0.26 s and a bank applies it in 0.09 s (`results/national_change_files.json`). Demo size: 5,794 bytes against a 189,693-byte list, and a dropped removal in the change file gives a different hash (`tests/test_correction.py`). Every bank in `tests/test_system.py::test_correction_and_new_flag` switches through the change file.

**A slow step we fixed.** The first national change file took 6.6 s to make, because `np.isin` on 20 lakh 64-bit keys is slow. The keys are already sorted, so a binary search does the same in 0.2 s.

**Considered.** *Signing each change file.* Not needed: the bank verifies the result, which is stronger. *Sending changed identifiers' tokens and letting the bank rebuild.* The bank would have to repeat the builder's Bloom-filter logic exactly; shipping the changed words is simpler and cannot drift. *Binary diff of the two files* (bsdiff-style). Works, but treats the list as opaque bytes and makes the bank run a general-purpose patcher on data from the network.

**The builder also keeps its tokens on disk now.** After each publish it saves the tokens behind the current list, so a restarted builder can still make corrections without re-tokenising the national list (which took 1 hour 40 minutes on this laptop).

## D11. The list is signed, and banks check it before loading it

**Chosen.** The list builder signs a manifest with Ed25519. The manifest names the key period, version, size, SHA-256 of the token list, the creation time, the holders' public shares and the DKG commitments. Each bank pins the builder's public key, checks the signature, the hash, and that each public share matches the commitments, and only then swaps the list in. A list with a lower version than the one in use is refused.

**Considered.** *TLS alone.* Rejected. TLS protects the download, not the file. A list sitting on a mirror or a disk could be swapped.

**Source.** RFC 8032 (Ed25519). Code in `mulesieve/bundle.py`.

## D12. Lookups are metered twice

**Chosen.** A token bucket at each holder, per institution, and a second one at each bank, per customer.

- *Holder to bank.* Each institution gets an allowance sized to its traffic. An insider who wants to test every mobile number in bulk runs into it. Measured in the demo: the small co-operative bank's insider was refused by the holder after its burst of 3,000, and at 20 lookups a second, testing 4 x 10^9 numbers would take about 6.3 years. Each holder meters on its own, so an insider who spreads lookups over all three pairs of holders gets at most 1.5 times the allowance: 4,500 up front, then about 4.2 years (1,543 days). See SECURITY.md.
- *Bank to customer.* 100 lookups, refilled at 2 a minute, as Brazil's Pix directory does for payee lookups by end users.

**What it does not stop.** A large bank's allowance must cover its real traffic, so an insider there could test many more numbers. Two things limit this: every lookup is counted per institution at three separate holders, and a bank's lookups should be close to its new-payee payments. A gap between the two is an audit signal. Metering slows bulk testing and makes it visible; it does not make it impossible.

**Source.** Banco Central do Brasil, DICT API manual (version 8.5), rate limiting by token bucket. The refund for lookups followed by a payment is D18.

## D13. Bulk lookups are batched automatically

**Chosen.** When no lookup is in flight, a bank sends a new one immediately. Lookups that arrive while others are in flight wait and are sent together, with one HTTP call and one proof per holder for the group.

**Why.** At low load this adds no delay. Under load it cuts the per-lookup cost of the proof and the HTTP call. Before this change one bank process kept up with 100 lookups a second but fell over at 200 on our laptop; after it, one process kept up with 350 a second at a 95th percentile of 66 ms (*measured*, `results/scale_benchmark.json`). The same idea is called group commit in databases.

## D14. We test our own privacy claim

**Chosen.** `demo/leak_test.py` plays an insider who copies a bank's list and tries 20,000 mobile numbers, 5,000 of which are flagged:

| What the insider has | What they should find |
|---|---|
| A SHA-256 hashed list | Every flagged number |
| The MuleSieve token list only | Only chance matches, at the soft tiers' rates |
| The token list and one key share | Same as above |
| The token list and two key shares | Every flagged number |

The last row is the honest limit: two holders together can rebuild the key. That is why the three holders must be independent institutions, and why old shares are deleted after each key change.

## D15. A bank-side cache keyed by key period

**Chosen.** A bank caches the token of each identifier it has looked up, keyed by (key period, identifier). The decision is always taken fresh from the current list, so a correction takes effect at once even for cached payees. The cache is cleared when the key changes, because the tokens change.

**Why.** Customers pay the same payees again and again. A cached repeat check takes about 0.15 ms and costs the holders nothing (*measured*).

## D16. Synthetic data at official scale

**Chosen.** The demo builds a list of synthetic identifiers at the size of the real lists: 32.08 lakh mule accounts (Rajya Sabha reply, 22 July 2026), 3 identifiers each, plus a share of FRI-graded mobile numbers. The 10% FRI share and the 20/30/50 tier split are *assumed*. Demo payees with names are fictional and use made-up bank handles (`@okdemo`, `@paydemo` and so on).

**Why.** No bank or agency will give a student team the real lists, and they should not. The system's costs depend on how many identifiers there are, not on whose they are, so official counts are what matter.

## D17. The stack

**Chosen.** Python 3.13 with FastAPI, uvicorn, httpx, numpy, orjson, `cryptography` (Ed25519) and `rbcl` (libsodium's ristretto255).

**Why.** Our notebooks are Python, so the same code is tested in both. libsodium does the elliptic-curve work in constant time and releases Python's global lock, so one holder process uses several cores (*measured*: 8 threads gave about 61,000 scalar multiplications a second against 12,600 on one).

**What a bank would change.** A production holder would be written in a compiled language and run on its own servers, likely with an HSM (hardware security module) holding the share. The protocol and the file formats would stay the same.

## D18. A lookup that ends in a payment gets its token back

**Chosen.** Every screening carries a random 16-byte lookup number, made fresh by the bank. It goes to the key holders with the blinded points. When the payment actually goes out, the payment switch (NPCI in UPI) tells the holders "this lookup number was paid", and each holder gives that lookup's tokens back to the bank's bucket. The bank also gives the customer's token back. A stopped payment, a cancelled hold or a lookup with no payment stays charged.

**Why.** D12 caps bulk testing, but a cap alone treats an honest bank and an insider the same: both spend tokens. The difference between them is that honest lookups end in payments. Bulk testing, by its nature, pays no one. With the refund:

- an honest bank barely drains its bucket, so its cap can be set much tighter than its peak traffic;
- an insider's lookups are charged in full, and the holders' counts show a "followed by a payment" share near zero for that bank. *Seen* in one demo session, on the dashboard (not saved to `results/`): the payment app's bank had 30 of 33 lookups followed by a payment (91%; the 3 unpaid were a stopped payment, a cancelled hold and a check with no payment), while the insider's 3,000 lookups had 0%.

This makes the audit signal in D12 concrete and cheap: three numbers per bank per day, already counted.

**Source.** This is how Brazil's Pix directory works today. The DICT API (version 2.13.0, rate-limiting section) charges a lookup 1 token, charges 20 for a lookup of a key that is not registered, and has the rule "ordem de pagamento enviada: adiciona 1" (payment order sent: add 1) for individual users, and the same add-back for the participant's bucket. The Central Bank of Brazil runs both the directory and the payment system, so it can see which lookups were paid. In UPI, NPCI is in the same position: it switches every payment.

**What the holders learn.** Only that a lookup by bank B was later followed by a payment. The lookup number is random and is never linked to the payee on the holders' side. Every first-time payment is screened, so "a lookup led to a payment" says nothing new.

**Considered.** *The bank reports its own payments.* Rejected: an insider at the bank could report fake payments. Only the switch may call `/v1/payment-sent`, and the switch may not request evaluations (tested). *Putting the UPI transaction ID itself in the lookup.* Rejected: a random number does the same job and gives the holders nothing they could join with other data. *No penalty for unpaid lookups at all.* Pix also charges extra for lookups of unregistered keys; we cannot copy that, because the holders must not learn whether a payee is flagged.

**Limits.** In the demo the bank process sends the switch's message itself, holding the switch's key, because there is no NPCI switch to run. A real deployment needs the lookup number to travel inside the UPI payment message, which is a change to NPCI's message format.

**Measured.** `tests/test_system.py::test_paid_lookup_is_refunded` and `test_only_the_switch_reports_payments`; `tests/test_metering.py`.

## D19. A payment firm outside India never holds the list

**Chosen.** The cross-border payment firm (the Singapore PSP in the demo) does not download the list. It does the oblivious part itself (blinds the payee, gets the holders' answers, checks their proofs, finishes the token), then sends only that token to its Indian sponsor bank (`POST /v1/partner-lookup`). The sponsor bank checks it against its own copy of the list and sends back only the tier for that payment. The partner's lookups are metered at the sponsor bank as well as at the holders. The firm still downloads and checks the signed manifest, so it uses the right key period and public shares.

**Why.** RBI's 2018 direction on storage of payment system data says "the entire data relating to payment systems operated by them are stored in a system only in India", and for cross-border transactions allows that "the data can also be stored in the foreign country, if required" only for the foreign leg of a transaction (RBI/2017-18/153; RBI FAQ on storage of payment system data). A national mule list is fraud intelligence, not a payment message, so the direction arguably does not cover it; but no ruling says so, and shipping a bulk copy abroad is the part a regulator would question. One answer per payment is the foreign leg of that payment. So we do not need the argument.

**What it costs.** One extra round trip from the firm to India per new payee. Modelled with Azure's published round trips (Singapore to the holders 50 and 37 ms, to the sponsor bank in Central India 56 ms), the firm's whole check had a median of 125 ms (`results/network_model.json`), far inside NPCI's 10 s limit for the payee lookup. The firm's cache (D15) still saves the oblivious step for repeat payees, but not the sponsor call, because the firm keeps no list.

**What the sponsor bank learns.** The payee's token for this key period and the answer, with the partner's name. It does not learn the payee's identifier, though it can confirm a guess by screening that identifier itself (one metered lookup). A sponsor bank could try to link tokens across payments within a week; it learns no more than it would from screening its own customers' payments.

**Considered.** *Ship the list to Singapore anyway.* Rejected for the reason above. *Let the holders answer the tier.* Rejected: then the holders would learn which payees are flagged, which D1 exists to prevent. *Private information retrieval from India.* Would hide the token from the sponsor too, at tens of kilobytes per lookup and a server scan per payment; not worth it here. The token cannot be turned back into the payee without two holders' keys, but the sponsor bank is itself allowed to screen, so it can confirm a guess about the firm's payee with one metered lookup of its own.

**Measured.** `tests/test_system.py::test_cross_border_firm_holds_no_list`: the firm holds no list, has downloaded nothing, and screens every demo payee correctly; the sponsor bank counts its answers; an unknown partner key is refused.
