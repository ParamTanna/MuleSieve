"""Tiers, sources, actions and the exact words the customer sees.

Every choice here is tied to a source in DECISIONS.md. In short:

- STOP only for 'Confirmed' (linked to an NCRP complaint, or DoT FRI 'Very
  High'). PhonePe already declines payments to FRI 'Very High' numbers, so
  declining is existing practice. Confirmed flags are exact 64-bit tokens, so
  an innocent payee is never stopped by chance (D7).
- COOLING-OFF of 60 minutes for 'Suspected'. This is the lag proposed in RBI's
  discussion paper "Exploring safeguards in digital payments to curb frauds"
  (9 April 2026, Option 1): a one-hour lag at the payer's bank, the payer can
  cancel at any time, and the bank tells the payer the nature of the
  suspicion (D8).
- WARNING for 'Reported'. The text is written to meet the RBI 2027 directions'
  test of a "specific, directed and clear" warning that "a prospective
  transaction is likely a scam": it names this payee, says who flagged it and
  why, says what scam it matches and what to do, and asks for an explicit
  choice (D9).
- Every outcome shows a reason and a way to ask for review: the final RBI
  debit-hold directions (27 Nov 2026) require reasons and a removal process
  for holds, and courts have held that a 'mule' label alone is not enough.
"""
from __future__ import annotations

from dataclasses import dataclass

# Decisions, most severe first
STOP = "STOP"
COOLING_OFF = "COOLING_OFF"
WARN = "WARN"
CLEAR = "CLEAR"
UNSCREENED = "UNSCREENED"           # key holders unreachable within the time budget
SEVERITY = {STOP: 4, COOLING_OFF: 3, WARN: 2, UNSCREENED: 1, CLEAR: 0}

COOLING_OFF_MINUTES = 60

# How many wrongful alarms we accept per real fraud case, per tier (notebook 04)
FALSE_PER_REAL_CASE = {"suspected": 1 / 100, "reported": 1 / 10}

# National traffic. Every payment is checked against the list, including payments
# to cached payees (the cache saves the key-holder round trip, not the list check),
# so the filters are sized for every UPI payment. No assumption about repeat payees.
SCREENINGS_PER_DAY = 821_612_903        # 25.47 bn UPI payments in Oct 2026 (NPCI) / 31 days
REAL_CASES_PER_DAY = 6_580.8            # 24.02 lakh NCRP financial-fraud complaints in 2025 / 365


@dataclass(frozen=True)
class Source:
    code: int
    key: str
    tier: str                 # confirmed | suspected | reported
    who: str                  # who flagged it, in plain words
    customer_reason: str      # shown to the payer
    review_route: str
    short: str = ""           # one line for the first screen; the full reason is one tap away
    who_short: str = ""


REVIEW_BANK = ("If you think this is wrong, ask your bank to review it from the Help section of "
               "this app. The payee can ask their own bank or the authority that flagged them to "
               "correct it.")
REPORT = "If you have already been cheated, call 1930 or report at cybercrime.gov.in at once."

SOURCES: dict[int, Source] = {s.code: s for s in [
    Source(1, "ncrp_complaint", "confirmed",
           "the Indian Cyber Crime Coordination Centre (I4C)",
           "This UPI ID / account is linked to a cybercrime complaint registered on the National "
           "Cybercrime Reporting Portal and is listed in I4C's Suspect Registry as an account that "
           "received money from fraud victims.",
           REVIEW_BANK, 'Linked to a registered cybercrime complaint', 'I4C'),
    Source(2, "fri_very_high", "confirmed",
           "the Department of Telecommunications (DoT)",
           "This mobile number is graded 'Very High' risk of financial fraud by DoT's Financial "
           "Fraud Risk Indicator.",
           REVIEW_BANK, "Mobile number graded 'Very High' fraud risk", 'DoT'),
    Source(3, "bank_suspected", "suspected",
           "the payee's own bank",
           "The bank that holds this account has flagged it as a suspected mule account: an account "
           "that receives money from many people and quickly moves it out.",
           REVIEW_BANK, 'Suspected mule account, flagged by its own bank', "the payee's bank"),
    Source(4, "fri_high", "suspected",
           "the Department of Telecommunications (DoT)",
           "This mobile number is graded 'High' risk of financial fraud by DoT's Financial Fraud "
           "Risk Indicator.",
           REVIEW_BANK, "Mobile number graded 'High' fraud risk", 'DoT'),
    Source(5, "registry_reported", "reported",
           "a fraud report shared with banks",
           "This UPI ID has been reported in connection with suspected fraud. The report has not yet "
           "been linked to a registered complaint.",
           REVIEW_BANK, 'Reported for fraud, not yet confirmed', 'a shared fraud report'),
    Source(6, "fri_medium", "reported",
           "the Department of Telecommunications (DoT)",
           "This mobile number is graded 'Medium' risk of financial fraud by DoT's Financial Fraud "
           "Risk Indicator.",
           REVIEW_BANK, "Mobile number graded 'Medium' fraud risk", 'DoT'),
]}

TIER_SOURCES = {t: [s.code for s in SOURCES.values() if s.tier == t]
                for t in ("confirmed", "suspected", "reported")}
TIER_ACTION = {"confirmed": STOP, "suspected": COOLING_OFF, "reported": WARN}

SCAM_PATTERNS = (
    "Fraudsters often ask you to pay a 'safe account', a 'verification fee', a task or "
    "investment deposit, or a fine to avoid 'digital arrest'. Police, CBI, RBI and courts never "
    "ask for money over UPI."
)


def customer_message(decision: str, source_code: int | None, payee_display: str) -> dict:
    """The exact text the payer sees. Kept in one place so it can be reviewed."""
    if decision == CLEAR:
        return {"title": "Payee verified", "body": f"{payee_display} is not on any fraud list we check."}
    if decision == UNSCREENED:
        return {"title": "Fraud check unavailable",
                "body": "We could not complete the fraud check just now. The payment can go ahead; "
                        "be careful if someone is rushing you to pay."}
    src = SOURCES[source_code]
    extra = {"short": src.short, "who_short": src.who_short}
    if decision == STOP:
        return {
            "title": "Payment stopped: payee linked to fraud",
            "body": f"We have not sent this payment. {src.customer_reason} "
                    f"Flagged by: {src.who}. {SCAM_PATTERNS}",
            "next": f"{REPORT} {src.review_route}",
            **extra,
        }
    if decision == COOLING_OFF:
        return {
            "title": f"Payment held for {COOLING_OFF_MINUTES} minutes",
            "body": f"{src.customer_reason} Flagged by: {src.who}. We will send this payment in "
                    f"{COOLING_OFF_MINUTES} minutes unless you cancel it. Use this time to check, "
                    f"with someone you trust, that you know who {payee_display} really is. "
                    f"{SCAM_PATTERNS}",
            "next": f"You can cancel at any time before it is sent. {REPORT}",
            **extra,
        }
    if decision == WARN:
        return {
            "title": "Warning: this payee may be a scam",
            "body": f"{src.customer_reason} Flagged by: {src.who}. If you were contacted by a "
                    f"stranger, promised returns, or told to pay urgently, this is likely a scam. "
                    f"{SCAM_PATTERNS}",
            "next": "Pay only if you know this person or business and you started this payment "
                    "yourself.",
            "confirm": "I have read this warning and still want to pay",
            **extra,
        }
    raise ValueError(decision)
