# MuleSieve: security

This file says who MuleSieve trusts, what each party can see, which properties we claim and why they hold, and where they stop. Every statement points to the code that does it or to a decision in [DECISIONS.md](DECISIONS.md). Where we rely on a published proof we say so; we have not written a full proof of our own composition, and nothing here has been audited.

It is a prototype. The last section lists the shortcuts the demo takes that a real deployment must not.

## 1. Parties and what we trust them with

| Party | Example | Holds | Trusted for | Not trusted for |
|---|---|---|---|---|
| List builder | Run for the registry (I4C, RBIH, DoT feeds) | The flagged identifiers in readable form; the Ed25519 signing key | The content of the list, and the DKG commitments it signs into each manifest | Nothing about payees: it never sees a bank's lookups |
| Key holder 1, 2, 3 | RBIH, NPCI, I4C (examples only, D2) | One share `s_j` of the key `k` per key period | Answering honestly *or* being caught (D4); keeping its share secret; deleting retired shares | Privacy of payees (they get none to keep) |
| Bank or payment app | Any regulated payer-side institution | The signed token list; its own cache of `(key period, identifier) -> token` for payees it has screened (D15) | Screening its own customers' payments | Bulk use: an insider may try to test many numbers (D12) |
| Payment switch | NPCI in UPI | A credential that may only report payments (D18) | Not inventing payments | Nothing else; it may not request evaluations |
| Overseas payment firm and its Indian sponsor bank | The Singapore PSP in the demo (D19) | The firm: the signed manifest only. The sponsor: the list | The sponsor: answering one token per payment | |

**The main assumption.** At most one of the three key holders is corrupt at any time, where corrupt means it is hacked, or it runs bad code, or it shares what it has with someone else. Two holders acting together can rebuild `k` and make every token. That is a limit of any 2-of-3 design. It is why the holders must be separate institutions, and why `demo/leak_test.py` tests that case openly (D14).

**Other assumptions.** Production traffic runs over TLS, and holders talk to each other over authenticated channels (the demo does neither; see section 6). The bank pins the builder's public key out of band (`builder_public_key` in its configuration).

## 2. What each party sees

"Sees" means what reaches it in the code as written. "Can compute" means what it could work out from that.

| Party | Sees | Can compute | Never sees |
|---|---|---|---|
| Key holder `j` | Per request: the calling institution, the time, the key period, the number of points, the points `r*H(x)`, and random lookup references (`services/keyholder.py`, `evaluate`) | Per-bank counts and timings; which lookup references were later paid (D18) | The identifier `x`, `H(x)`, the token, the decision. Each point uses a fresh random `r` (`mulesieve/oprf.py`, `blind`), so two lookups of the same payee look unrelated |
| Two key holders together | As above | `k`, so every token. With a copy of a bank's list, every flagged identifier (leak test, row D) | Still not the payees banks look up: the points are hidden from them as well (property P1 below) |
| A bank | Its customers' payees in readable form (it needs them to pay); the holders' answers and proofs; the token list | The token of any payee it screens, one online lookup each, metered (D12) | The tokens of payees it has not looked up; which payees other banks look up |
| Someone with a stolen copy of a bank's list | The token list | Nothing about who is on it without online lookups. Measured: 0 of 5,000 flagged numbers found (leak test, row B) | |
| The same, plus one key share | The token list and `s_j` | Same as above. Measured: 0 found (leak test, row C) | |
| Payment switch | The payments it switches (as today), and the lookup reference inside each one | That a given lookup was followed by a payment | Anything about lookups that were not paid |
| Overseas firm | Its own payees; holder answers; the signed manifest | Tokens of its own payees | The list (it never downloads it, D19) |
| Sponsor bank | The firm's finished tokens, one payment at a time | Whether a token matches a guess: the sponsor can screen a guessed identifier itself (metered) or check its own cache. So it can confirm guesses about the firm's payees, at the cost of one lookup each | The firm's payee identifier directly |

**What leaks to the holders even so.** The number of points in a request is visible. When a request is not batched with others, it shows whether the payer typed a payee with one identifier (a plain UPI ID) or two (a numeric UPI ID, or a mobile number with a UPI ID behind it). See `payee_identifiers` in `services/bank.py`. Timing and the calling institution are visible too. None of this identifies a payee.

## 3. The properties we claim

Notation, following RFC 9497: `H1` is `hash_to_group` (RFC 9380 hash-to-curve onto ristretto255), `H2` is the SHA-512 `Finalize` step, and the token for identifier `x` in one key period is `F_k(x) = H2(x, k*H1(x))`, expanded to 120 bytes (`mulesieve/filters.py`, `expand`). The key `k` is Shamir-shared, with `k = l_i*s_i + l_j*s_j` for any two holders `i, j` and their Lagrange coefficients `l` (`mulesieve/oprf.py`, `lagrange_at_zero`).

### P1. Key holders learn nothing about the payee being screened

**Claim.** For any set of holders, even all three together, what they receive in a lookup has the same distribution whatever the payee is.

**Why.** A bank sends `B = r*H1(x)` with `r` a uniformly random scalar (`blind`, using libsodium's `crypto_core_ristretto255_scalar_random`). ristretto255 is a group of prime order, so for any non-identity `H1(x)`, `B` is a uniformly random group element, independent of `x`. This needs no hardness assumption; it is the "obliviousness" of RFC 9497, section 7.1. The lookup reference is 16 random bytes made per screening (`resolve` in `services/bank.py`), so it carries nothing either.

**Limits.** P1 is about message content. The metadata in section 2 still leaks. P1 says nothing about a holder that colludes with the bank itself, which already knows the payee.

### P2. A copy of the list is useless without two key holders

**Claim.** Someone who has the full token list, at most one key share, and `q` answers from honest holders can tell whether an identifier is on the list only for about `q` identifiers of their choice, plus chance matches at the list's false-positive rates.

**Proof sketch.** This is the standard argument for this OPRF, with one step added for the threshold.

1. *Centralised OPRF.* With `H1` and `H2` modelled as random oracles, `F_k` is the 2HashDH OPRF of Jarecki, Kiayias and Krawczyk (2014), the construction RFC 9497 standardises. Its security rests on the one-more gap Diffie-Hellman assumption in the group (RFC 9497, section 7.2): given `k*G` and an oracle for `k*(.)` used `q` times, no efficient adversary can output `q + 1` pairs `(P, k*P)` for fresh random `P`. In the random-oracle model, an adversary who outputs `F_k(x)` for an `x` it never had evaluated must have asked `H2` about `(x, k*H1(x))`. A reduction programs `H1` to return the challenge points and reads `k*P` off that query. The adversary chooses the points it has evaluated, not identifiers, so the statement is: after `q` evaluations it knows `F_k` on at most `q` identifiers, and for every other identifier `F_k(x)` looks like a random 64-byte string to it.
2. *Threshold, one corrupt holder.* Say the adversary holds `s_c`. Shamir sharing with degree 1 makes `s_c` on its own uniform and independent of `k` (Shamir 1979). Each answer an honest holder `i` gives, `s_i*B`, can be computed from one full evaluation `k*B` and the known `s_c*B`, as `s_i*B = (k*B - l_c*s_c*B) / l_i`. So the adversary's view is simulated with one full evaluation per honest answer. That makes `q` honest answers worth at most `q` evaluations of `F_k`, and step 1 applies. This is the threshold OPRF of Jarecki, Kiayias, Krawczyk and Xu (TOPPSS, ACNS 2017), with `t = 1` of `n = 3`. Step 2 assumes `k` was shared by an honest dealer, so it is uniform. Our key comes from a joint-Feldman ceremony (`mulesieve/dkg.py`), which lets a dishonest participant bias the distribution of the public key (Gennaro, Jarecki, Krawczyk and Rabin, 2007). The sketch therefore does not cover the ceremony itself; replacing it with their bias-resistant DKG would close that gap (section 6).
3. *The list itself.* Tokens are 64-bit keys in an exact set for the Stop tier, and Bloom filter bits for the Hold and Warn tiers (`mulesieve/bundle.py`, `TierIndex.lookup`). By step 1, a guessed token for an unqueried identifier is random, so it matches the Stop tier with probability about `|Stop| / 2^64` and a Bloom tier at that tier's false-positive rate (`8e-8` for Hold, `8e-7` for Warn, D9c). That is what the leak test measures: 0 of 5,000 flagged numbers found from the list alone or with one share, and with two shares all 5,000, plus 22 of the 15,000 "random" candidates that are themselves on the list (21 flagged accounts' mobile numbers and one FRI number; `results/national_scale.json`). At the Bloom rates that national run used (2.7e-7 and 2.7e-6 per source, an earlier sizing; the current plan's rates above are lower), expected chance matches among 15,000 unflagged numbers add up to about 0.1, so none were expected.

**How large `q` can be.** `q` is set by metering (D12). Each holder meters each institution separately (`mulesieve/metering.py`; `services/keyholder.py`, `evaluate`). An honest bank asks two holders per lookup and pays one unit at each. With an allowance of `A` units per holder:

- an insider using the bank's credentials, with no holder on their side, can spread lookups over the three pairs and get up to `1.5 * A` complete evaluations;
- an insider who also has one holder's share needs only one honest answer per evaluation, so up to `2 * A`.

With the demo's small co-operative bank (3,000 units of burst and 20 per second at each holder), that is 4,500 or 6,000 lookups up front, then 30 or 40 per second. At 30 per second, testing all 4 x 10^9 valid mobile numbers would take about 1,543 days, against about 2,315 days (6.3 years) for one holder's allowance alone, the figure measured in D12. The order of magnitude is the same; the factor matters when allowances are set. Lookups that are never followed by a payment stay charged and show up in each holder's "followed by payment" count (D18).

### P3. A bank's decision is the one the signed list gives, or UNSCREENED

**Claim.** If a bank returns CLEAR, WARN, COOLING_OFF or STOP for `x`, that is the result of looking up `F_k(x)` in a list signed by the pinned builder key, at a version no older than the one it already had. Otherwise it returns UNSCREENED.

**Why.**
- *Wrong answers from a holder.* Each answer carries a batched DLEQ proof (Chaum and Pedersen 1992, made non-interactive with Fiat-Shamir) that the holder used the share behind its public share `Y_j = s_j*G` (RFC 9497, section 2.2; `generate_proof`, `verify_proof`). A false answer passes only with negligible probability in the random-oracle model. The bank checks every proof before using an answer, and treats a failed proof like no answer (`mulesieve/client.py`, `_ask`). One batched proof covers every point in a request, so reordering or dropping answers also fails.
- *Fake holders.* The public shares `Y_j` come from the signed manifest, and the bank also checks that each one equals what the holders' DKG commitments imply (`bundle.verify_manifest_and_bundle`, `dkg.expected_public_share`). Nobody can point the bank at a key the ceremony did not produce without also forging the builder's signature.
- *Altered or replayed lists.* Ed25519 signature (RFC 8032) over the epoch, version, SHA-256 digest, size, public shares and commitments; then the digest and size of the bytes; then a version check that refuses anything older than the list in use (D11; `services/bank.py`, `sync_once`). A correction's change file is not trusted at all: the bank rebuilds the list and checks it against the newly signed digest, falling back to a full download (D10a).
- *Hostile file contents.* Lists are read with `numpy.load(..., allow_pickle=False)`, so a list file cannot run code when it is read (`TierIndex.from_bytes`).
- *Assumptions.* Ed25519 unforgeability, SHA-256 collision resistance, DLEQ soundness, and an honest builder (it chooses the list and signs the commitments).

### P4. Old lists stay dead after a key change

When a key period is retired, each holder deletes its share from memory and disk (`services/keyholder.py`, `retire`). Tokens of the next period are unrelated (`test_new_epoch_changes_every_token`). So a list copied in an old period cannot be attacked with shares stolen later. This needs at least two holders to have actually deleted the old share. Shares stolen *before* deletion are not covered.

### P5. One holder down or lying does not stop screening

The bank asks two holders and adds the third after 150 ms, or at once if one fails or its proof does not check (D5; `ScreeningClient.tokenise`). With two holders unavailable, screening fails open: the payment goes ahead marked UNSCREENED (D6). Fail-open is a setting and a policy choice, not a security property: someone who can take two holders down can switch screening off for that time.

## 4. What breaks, and when

| If this happens | What is lost | What still holds |
|---|---|---|
| Two key holders collude or are both hacked | P2: they can make every token, and with a copy of any bank's list learn the whole list (leak test, row D) | P1: they still cannot tell which payees banks look up. P3 for banks |
| One key holder is hacked | Nothing on its own | P1, P2 (at the `2 * A` rate above), P3, P5 |
| The builder's signing key is stolen | P3: an attacker can serve any list, including fake public shares | P1. Banks keep their current list until a validly signed newer one arrives |
| A bank insider turns bad | They can screen chosen payees, one metered lookup each, as any authorised user can (DESIGN.md, "Limits we accept") | Bulk copying is slow and visible (P2) |
| The list builder's key-holder credential is stolen | The builder must tokenise the whole list in each key period, so its allowance at the holders is effectively unlimited (5,000,000 burst and 5 lakh a second in `demo/run_local.py`). With it, an attacker can test every mobile number in hours at holder speed, so `q` in P2 has no useful bound | P1, P3. A deployment should accept this credential only during a key change or correction window, from the builder's own network, and alert on any use outside it |
| The payment switch is hacked | It can report false payments and so refund lookups, raising a bank's effective allowance | P1, P2 (up to the raised `q`), P3 |
| An attacker blocks a bank's list downloads | The bank keeps using its current list and does not get new flags or corrections. There is no maximum age after which it stops trusting a list | P3 for the list it has |
| Two key holders are down or cut off | Screening, while it lasts (fail-open, D6) | Payments go ahead |
| The sponsor bank of an overseas firm turns curious | It can confirm guesses about the firm's payees, one metered lookup per guess (section 2) | It never learns a payee it did not guess |

## 5. Tests that exercise each threat

`tests/test_adversarial.py` runs in about 2 seconds and is part of the GitHub Actions run. `tests/test_system.py` starts every service as a real process and takes a few minutes.

| Threat | Test |
|---|---|
| Holder answers with a wrong value | `test_oprf.py::test_proof_rejects_a_wrong_answer` |
| Holder passes off its answer as another holder's | `test_adversarial.py::test_holder_cannot_pass_off_another_holders_answer` |
| Holder swaps or drops answers inside a batch | `test_adversarial.py::test_holder_cannot_swap_answers_inside_a_batch` |
| Garbage proofs, the identity element, bad encodings | `test_adversarial.py::test_garbage_proofs_and_points_are_refused`, `test_holder_refuses_the_identity_and_bad_encodings`, `test_bad_points_get_a_clean_refusal` |
| One stolen share used to make tokens | `test_adversarial.py::test_one_share_does_not_make_tokens`; `test_system.py::test_leak` (row C) |
| Two stolen shares (the honest limit) | `test_adversarial.py::test_one_share_does_not_make_tokens` (last step); `test_system.py::test_leak` (row D) |
| Stolen list alone | `test_system.py::test_leak` (row B) |
| Holder links two lookups of the same payee | `test_adversarial.py::test_blinded_points_do_not_repeat`; `test_system.py::test_holders_never_see_identifier_or_token` |
| Identifier or its hash reaches a holder | `test_adversarial.py::test_holder_never_receives_the_identifier_or_its_hash`; `test_system.py::test_holders_never_see_identifier_or_token` |
| Old list attacked after a key change | `test_adversarial.py::test_old_key_period_tokens_are_useless`, `test_retired_key_period_is_gone`; `test_oprf.py::test_new_epoch_changes_every_token`; `test_system.py::test_key_change` |
| Dealer cheats in the key ceremony | `test_oprf.py::test_dkg_rejects_a_bad_share`; `test_adversarial.py::test_ceremony_catches_a_dealer_who_lies_about_its_commitment`, `test_ceremony_needs_every_dealer` |
| List signed by the wrong key | `test_adversarial.py::test_list_signed_by_someone_else_is_refused` |
| Manifest field changed after signing | `test_adversarial.py::test_changed_manifest_field_breaks_the_signature` |
| One byte of the list changed | `test_adversarial.py::test_one_changed_byte_in_the_list_is_refused`; `test_system.py::test_bank_refuses_tampered_and_replayed_lists` |
| Older signed list replayed | `test_system.py::test_bank_refuses_tampered_and_replayed_lists` |
| Signed list names a fake holder key | `test_adversarial.py::test_fake_holder_key_in_a_signed_list_is_refused` |
| Altered change file for a correction | `test_correction.py::test_change_file_rebuilds_the_signed_list_exactly` |
| List file carrying pickled code | `test_adversarial.py::test_list_file_cannot_carry_pickled_code` |
| Payee respelled to dodge screening | `test_adversarial.py::test_respelling_a_payee_does_not_dodge_screening` |
| Unknown caller, wrong role, admin calls without the admin secret | `test_adversarial.py::test_unknown_callers_and_wrong_roles_are_refused` |
| Insider bulk lookups | `test_adversarial.py::test_bulk_lookups_hit_the_bank_allowance`; `test_metering.py` |
| Bank reports its own payments | `test_adversarial.py::test_unknown_callers_and_wrong_roles_are_refused`; `test_system.py::test_only_the_switch_reports_payments` |
| Refund larger than the lookup | `test_adversarial.py::test_refund_cannot_exceed_what_was_spent` |
| One payment refunded twice | `test_adversarial.py::test_a_payment_refunds_its_lookup_once` |
| One or two holders down | `test_system.py::test_one_holder_down_then_two` |
| Overseas firm holds no list; unknown partner refused | `test_system.py::test_cross_border_firm_holds_no_list` |

## 6. Demo shortcuts that a deployment must not keep

- **One configuration file holds every secret** (`demo/run_local.py`, `make_config`), so all services can run on one laptop.
- **The list builder hands out the admin secret** at `GET /demo-admin-secret`, so the dashboard buttons work. Remove it.
- **The bank process holds the payment switch's key** and sends "payment sent" itself, because there is no NPCI switch to run (D18, Limits).
- **Plain HTTP with bearer keys.** No TLS, no mutual authentication, no key rotation for API keys. The demo runs on one machine.
- **Key ceremony channels** use one shared secret between holders, sent in the clear. A real ceremony needs authenticated, encrypted channels between holders. It also needs the bias-resistant DKG of Gennaro, Jarecki, Krawczyk and Rabin (2007) in place of joint-Feldman (D2, Known limit).
- **The list builder's credential is always open.** In a deployment it should work only during a key change or correction, and from the builder's own network (section 4).
- **Open dashboards.** `/metrics` on holders and `/v1/state` on banks need no credential, and CORS allows any origin.
- **Holders keep the last five points they received** in memory, so the dashboard can show what a holder actually sees. By P1 these reveal nothing, but a deployment should not keep them.
- **The customer allowance at the bank** is keyed by the `payer` field the app sends. A real bank would key it by the authenticated customer.

## 7. Not done

- No full proof of the whole system. Section 3 reduces each part to a published result; the composition is argued, not proved.
- No external review, no fuzzing, no side-channel analysis. Group and scalar arithmetic is libsodium's (through `rbcl`); everything else is Python and makes no constant-time promise.
- No maximum list age at the bank, so a blocked download is not noticed by the bank itself (section 4).
- Metadata (who, when, how many points) is not hidden from holders (section 2).
- The legal basis for each holder to hold a share is an open question (DESIGN.md, "Open questions").

## 8. Found while writing this

Writing the tests in section 5 turned up three problems in the code. All three are fixed, and each has a test.

1. A holder accepted the identity element as a point and then failed with a server error deep in libsodium, where RFC 9497 says to refuse it on input. `is_valid_point` now refuses it (`mulesieve/oprf.py`), and the holder answers 400.
2. The number of points a lookup reference covers came from the bank and was not checked. A bank could tag a one-point lookup as 1,000 points, make one real payment, and get 1,000 units back. The holder now caps each request's references at the number of points it actually evaluated (`services/keyholder.py`, `evaluate`).
3. A client whose allowance has no refill got a server error instead of 429 once it ran out, because the "retry after" time was infinite. It is now capped at one day (`services/keyholder.py`; the same cap in the bank's customer allowance, `services/bank.py`).

A second outside review then found three more, also fixed:

4. The refund cap in item 2 still allowed one reference to cover a whole bulk request of up to 5,000 points. Each reference is one payee, so it is now capped at the 2 identifiers a payee can have (`MAX_POINTS_PER_PAYEE`).
5. The leak test drew its "unflagged" random numbers without checking them against the list. 22 of the 15,000 were on it, and earlier versions of this repo called them chance Bloom matches. They were real finds. The test now draws random numbers from outside the list (`demo/leak_test.py`).
6. The list builder's credential at the holders had no row in section 4, though it is effectively unmetered. It now has one.

## Reporting a problem

Please open an issue on the GitHub repository. For something that should not be public until it is fixed, open an issue asking for a private contact and leave the details out.
