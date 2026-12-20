# Finale demo video

`MuleSieve_finale_demo.mp4` (1 minute, with voice-over) follows one payment through the running system: the bank blinds the payee, two key holders answer with proofs, the token is checked against the bank's list, and the payment is stopped. It then shows the same payee typed as a mobile number and as account number with IFSC, what a customer sees on the hold and warning tiers, and the stolen-list test.

It is an animation of a real run, not a mock-up. Every byte, timing, decision and count on screen is read from `trace.json`, which `capture_trace.py` recorded from the six services on 21 Dec 2026 (one laptop, synthetic data, the 1 lakh-account demo list):

| On screen | From `trace.json` |
|---|---|
| The 32 blinded bytes and the key holders' answers | `stop.trace.blinded`, `stop.trace.holders[].returned` |
| 3.76 ms for the stopped payment, 3.17 and 3.09 ms per holder | `stop.trace.ms_total`, `stop.trace.holders[].ms` |
| "DLEQ proof verified" | `stop.trace.holders[].proof_ok` |
| Stop for the UPI ID, the mobile number and the account | `stop`, `mob`, `acc` decisions |
| Hold, warning and clear, with their timings | `hold`, `warn`, `clear` |
| Hashed list 5,000 found; MuleSieve list 0; with one key share 0 | `leak` (output of `python -m demo.leak_test`) |

The 3.76 ms is one payment on the demo list. The national-size median, 4.8 ms, is in the main README (section 5.1).

To make it again:

```
python -m demo.run_local                  # start the services (from the repository root)
python demo_video/finale/capture_trace.py # writes trace.json and trace.js
cd demo_video/finale
npm install gsap                          # the animation library stage.html uses
pip install playwright && playwright install chromium
python render.py                          # renders stage.html frame by frame to silent.mp4
```

The sound effects and voice were added afterwards with ffmpeg. The typing sound is from Mixkit's free sound library and is not included here.
