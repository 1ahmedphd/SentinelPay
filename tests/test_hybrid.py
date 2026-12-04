import io, json, contextlib
from agents.data_sanitizer import DataSanitizer


class FakeClient:
    def detect_violations(self, log):
        return [{"violation_type": "CVV in log", "confidence_score": 1.0}] if "cvv" in log else []


def test_hybrid_masks_and_logs_violations(tmp_path):
    log_file = tmp_path / "violations.log"
    s = DataSanitizer(mode="hybrid", ollama_client=FakeClient(), violation_log_file=str(log_file))
    tx = {"transaction_id": "t1", "pan": "4111111111111111", "cvv": "123"}
    with contextlib.redirect_stdout(io.StringIO()):
        out = s.sanitize_transaction(tx)
    assert "4111111111111111" not in out and "411111******1111" in out
    v = json.loads(log_file.read_text().splitlines()[0])
    assert v["violation_type"] == "CVV in log" and v["transaction_id"] == "t1" and "timestamp" in v
