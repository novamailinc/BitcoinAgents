import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import app

calls = []

def fake_opener(method, url, headers, body):
    calls.append((method, url, headers, body))
    if url.endswith("/v1/oauth2/token"):
        assert headers["Authorization"].startswith("Basic ")
        assert body == "grant_type=client_credentials"
        return 200, {"access_token": "sandbox_token_value_never_stored"}
    if url.endswith("/v2/checkout/orders"):
        payload = json.loads(body)
        assert payload["intent"] == "CAPTURE"
        assert payload["purchase_units"][0]["amount"] == {"currency_code": "USD", "value": "10.00"}
        assert payload["application_context"]["shipping_preference"] == "NO_SHIPPING"
        assert payload["application_context"]["user_action"] == "PAY_NOW"
        assert headers["PayPal-Request-Id"]
        return 201, {
            "id": "ORDER123",
            "status": "CREATED",
            "links": [{"rel": "approve", "href": "https://www.sandbox.paypal.com/checkoutnow?token=ORDER123"}],
        }
    raise AssertionError(url)

with tempfile.TemporaryDirectory() as tmp:
    app.STATE_FILE = os.path.join(tmp, "state.json")
    app.PROOF_FILE = os.path.join(tmp, "proof.json")
    os.environ.pop("PAYPAL_SANDBOX_CLIENT_ID", None)
    os.environ.pop("PAYPAL_SANDBOX_CLIENT_SECRET", None)
    assert app.run_once(opener=fake_opener) is None
    assert calls == []
    os.environ["PAYPAL_SANDBOX_CLIENT_ID"] = "client"
    os.environ["PAYPAL_SANDBOX_CLIENT_SECRET"] = "secret"
    proof = app.run_once(opener=fake_opener)
    assert proof["ok"] is True
    assert proof["order_id"] == "ORDER123"
    assert proof["capture_run"] is False
    assert "sandbox_token_value_never_stored" not in json.dumps(proof)
    assert "secret" not in json.dumps(proof)
    call_count = len(calls)
    again = app.run_once(opener=fake_opener)
    assert again["order_id"] == "ORDER123"
    assert len(calls) == call_count

try:
    app.request_json("GET", "https://api-m.paypal.com/v2/checkout/orders", {}, "")
    raise AssertionError("live host was not refused")
except ValueError:
    pass

print("mock tests passed: waiting state, token, one order, proof redaction, no duplicate order, live host refusal")
