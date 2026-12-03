import io, contextlib
from datetime import datetime, timedelta, timezone
from agents.risk_analyzer import RiskAnalyzer
from main import _risk_fields


def score(analyzer, tx):
    with contextlib.redirect_stdout(io.StringIO()):
        return analyzer.calculate_risk_score(tx)


def make(name="A", amount=50, country="Malaysia", minutes=0):
    ts = (datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(minutes=minutes)).isoformat()
    return {"timestamp": ts, "amount": amount,
            "cardholder_details": {"name": name},
            "merchant_details": {"name": "Shop", "country": country}}


def test_ordinary_transaction_scores_zero():
    assert score(RiskAnalyzer(), make()) == 0


def test_listed_country_is_flagged():
    assert score(RiskAnalyzer(), make(country="US")) == 5


def test_high_value_and_burst_rules_with_string_timestamps():
    r = RiskAnalyzer()
    assert score(r, make(amount=5000)) == 3
    score(r, make(minutes=1))
    assert score(r, make(minutes=2)) == 4  # third tx within 5 minutes


def test_risk_fields_taken_from_raw_transaction():
    raw = {"transaction_amount": 1200.5, "cardholder_name": "Jane Roe",
           "merchant_details": "Acme", "timestamp": "2026-03-01T10:00:00",
           "location_data": {"country": "Malaysia"}}
    f = _risk_fields(raw)
    assert f["amount"] == 1200.5
    assert f["cardholder_details"]["name"] == "Jane Roe"
    assert f["merchant_details"]["country"] == "Malaysia"
