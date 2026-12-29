#!/usr/bin/env python3
"""PayPal sandbox proof worker for AGT on the owner phone.

Sandbox host is fixed in code. Live PayPal is refused. Credentials arrive
only from the AGT vault as environment variables. The worker creates one
10.00 USD sandbox order, writes a redacted proof file, then stays in the
foreground without creating another order. Capture never runs here.
"""

import base64
import hashlib
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone

SANDBOX_HOST = "api-m.sandbox.paypal.com"
ALLOWED_HOSTS = {SANDBOX_HOST}
TOTAL = "10.00"
CURRENCY = "USD"
STATE_FILE = os.environ.get("PAYPAL_SANDBOX_STATE_FILE", "paypal_sandbox_state.json")
PROOF_FILE = os.environ.get("PAYPAL_SANDBOX_PROOF_FILE", "paypal_sandbox_proof.json")


def log(event, **fields):
    print(json.dumps({"event": event, **fields}, sort_keys=True), flush=True)


def request_json(method, url, headers, body):
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("refused host, sandbox only")
    data = body.encode("utf-8") if isinstance(body, str) else body
    req = urllib.request.Request(url, data=data, method=method)
    for key, value in headers.items():
        req.add_header(key, value)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        payload = err.read().decode("utf-8", "replace")
        try:
            parsed_body = json.loads(payload)
        except json.JSONDecodeError:
            parsed_body = {"raw": payload[:500]}
        return err.code, parsed_body


def fetch_token(client_id, client_secret, opener=request_json):
    basic = base64.b64encode((client_id + ":" + client_secret).encode("utf-8")).decode("ascii")
    status, body = opener(
        "POST",
        "https://" + SANDBOX_HOST + "/v1/oauth2/token",
        {"Authorization": "Basic " + basic, "Content-Type": "application/x-www-form-urlencoded"},
        "grant_type=client_credentials",
    )
    if status != 200 or not body.get("access_token"):
        raise RuntimeError("sandbox token fetch failed with status " + str(status))
    return body["access_token"]


def create_order(token, request_id, opener=request_json):
    payload = {
        "intent": "CAPTURE",
        "purchase_units": [{
            "reference_id": "bitcoin_agents_acp_sandbox",
            "description": "Bitcoin Agents ACP sandbox proof, test money only",
            "amount": {"currency_code": CURRENCY, "value": TOTAL},
        }],
        "application_context": {
            "brand_name": "Bitcoin Agents",
            "landing_page": "LOGIN",
            "user_action": "PAY_NOW",
            "shipping_preference": "NO_SHIPPING",
            "return_url": "https://domains.vodrond.space/manage",
            "cancel_url": "https://domains.vodrond.space/manage",
        },
    }
    status, body = opener(
        "POST",
        "https://" + SANDBOX_HOST + "/v2/checkout/orders",
        {
            "Authorization": "Bearer " + token,
            "Content-Type": "application/json",
            "PayPal-Request-Id": request_id,
        },
        json.dumps(payload),
    )
    if status not in (200, 201) or not body.get("id"):
        raise RuntimeError("sandbox order create failed with status " + str(status))
    return body


def proof_from_order(order, request_id):
    approve = ""
    for link in order.get("links", []):
        if link.get("rel") in ("approve", "payer-action"):
            approve = link.get("href", "")
    return {
        "ok": True,
        "mode": "sandbox",
        "host": SANDBOX_HOST,
        "order_id": order.get("id", ""),
        "order_status": order.get("status", ""),
        "total": TOTAL,
        "currency": CURRENCY,
        "approve_link": approve,
        "request_id_hash": hashlib.sha256(request_id.encode("utf-8")).hexdigest(),
        "capture_run": False,
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "next_step": "Owner approves in his own browser, capture stays separate",
    }


def read_json(path):
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except (FileNotFoundError, json.JSONDecodeError):
        return None


def write_json(path, value):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(value, handle, indent=2)
        handle.write("\n")
    os.replace(tmp, path)


def run_once(opener=request_json):
    proof = read_json(PROOF_FILE)
    if proof and proof.get("ok"):
        log("paypal_sandbox_proof_exists", order_id=proof.get("order_id", ""), order_status=proof.get("order_status", ""))
        return proof
    client_id = os.environ.get("PAYPAL_SANDBOX_CLIENT_ID", "").strip()
    client_secret = os.environ.get("PAYPAL_SANDBOX_CLIENT_SECRET", "").strip()
    if not client_id or not client_secret:
        log("paypal_sandbox_waiting_for_vault", missing=[
            name for name, value in (
                ("PAYPAL_SANDBOX_CLIENT_ID", client_id),
                ("PAYPAL_SANDBOX_CLIENT_SECRET", client_secret),
            ) if not value
        ])
        return None
    state = read_json(STATE_FILE) or {}
    request_id = state.get("request_id") or str(uuid.uuid4())
    if state.get("request_id") != request_id:
        write_json(STATE_FILE, {"request_id": request_id, "created_at_utc": datetime.now(timezone.utc).isoformat()})
    token = fetch_token(client_id, client_secret, opener=opener)
    order = create_order(token, request_id, opener=opener)
    proof = proof_from_order(order, request_id)
    write_json(PROOF_FILE, proof)
    log("paypal_sandbox_proof_created", order_id=proof["order_id"], order_status=proof["order_status"], total=TOTAL, currency=CURRENCY, capture_run=False)
    print(json.dumps(proof, indent=2), flush=True)
    return proof


def main():
    log("paypal_sandbox_worker_started", mode="sandbox", host=SANDBOX_HOST, total=TOTAL, currency=CURRENCY)
    while True:
        try:
            proof = run_once()
        except Exception as exc:
            log("paypal_sandbox_attempt_failed", error=str(exc), retry_seconds=300)
            time.sleep(300)
            continue
        time.sleep(3600 if proof else 60)


if __name__ == "__main__":
    main()
