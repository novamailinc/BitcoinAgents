import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import capture_app

calls = []

def fake_opener(method, url, headers, body):
    calls.append((method, url, headers, body))
    if url.endswith("/v1/oauth2/token"):
        return 200, {"access_token": "sandbox_token_value_never_stored"}
    if method == "GET" and url.endswith("/v2/checkout/orders/" + capture_app.ORDER_ID):
        return 200, {"id": capture_app.ORDER_ID, "status": "APPROVED", "purchase_units": []}
    if method == "POST" and url.endswith("/capture"):
        assert headers["PayPal-Request-Id"]
        return 201, {
            "id": capture_app.ORDER_ID,
            "status": "COMPLETED",
            "purchase_units": [{"payments": {"captures": [{
                "id": "CAPTURE123",
                "status": "COMPLETED",
                "amount": {"currency_code": "USD", "value": "10.00"},
                "final_capture": True,
            }]}}],
        }
    raise AssertionError(url)

with tempfile.TemporaryDirectory() as tmp:
    capture_app.PROOF_FILE = os.path.join(tmp, "capture_proof.json")
    os.environ["PAYPAL_SANDBOX_CLIENT_ID"] = "client"
    os.environ["PAYPAL_SANDBOX_CLIENT_SECRET"] = "secret"
    proof = capture_app.run_once(opener=fake_opener)
    assert proof["ok"] is True
    assert proof["order_status_before"] == "APPROVED"
    assert proof["order_status"] == "COMPLETED"
    assert proof["captures"][0]["capture_id"] == "CAPTURE123"
    assert "sandbox_token_value_never_stored" not in json.dumps(proof)
    assert "secret" not in json.dumps(proof)
    call_count = len(calls)
    again = capture_app.run_once(opener=fake_opener)
    assert again["order_status"] == "COMPLETED"
    assert len(calls) == call_count

try:
    capture_app.request_json("GET", "https://api-m.paypal.com/v2/checkout/orders/x", {}, b"")
    raise AssertionError("live host was not refused")
except ValueError:
    pass

print("mock capture tests passed: approved check, one capture, proof redaction, no duplicate capture, live host refusal")
