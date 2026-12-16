"""Token buckets, and the refund for lookups followed by a payment (DECISIONS.md, D12 and D18)."""
from mulesieve.metering import Meter


def test_bucket_caps_bulk_lookups():
    m = Meter(default_capacity=0, default_refill=0)
    m.set_limit("BANK", capacity=10, refill_per_sec=0.0)
    results = [m.take("BANK")[0] for _ in range(15)]
    assert results.count(True) == 10 and results.count(False) == 5
    snap = m.snapshot()["BANK"]
    assert snap["allowed"] == 10 and snap["rejected"] == 5


def test_paid_lookups_are_refunded():
    """Honest pattern: look up, then pay. The bucket never runs dry."""
    m = Meter(default_capacity=0, default_refill=0)
    m.set_limit("BANK", capacity=10, refill_per_sec=0.0)
    for _ in range(100):
        ok, _ = m.take("BANK")
        assert ok
        m.refund("BANK", 1)
    snap = m.snapshot()["BANK"]
    assert snap["allowed"] == 100 and snap["followed_by_payment"] == 100
    assert snap["tokens_left"] == 10


def test_refund_never_exceeds_capacity():
    m = Meter(default_capacity=0, default_refill=0)
    m.set_limit("BANK", capacity=5, refill_per_sec=0.0)
    m.take("BANK")
    m.refund("BANK", 50)
    assert m.snapshot()["BANK"]["tokens_left"] == 5


def test_unpaid_lookups_stay_charged():
    """Bulk testing: lookups with no payment after them use up the bucket."""
    m = Meter(default_capacity=0, default_refill=0)
    m.set_limit("INSIDER", capacity=20, refill_per_sec=0.0)
    allowed = sum(m.take("INSIDER")[0] for _ in range(100))
    snap = m.snapshot()["INSIDER"]
    assert allowed == 20 and snap["followed_by_payment"] == 0
