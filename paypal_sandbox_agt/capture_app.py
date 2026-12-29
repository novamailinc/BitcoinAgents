#!/usr/bin/env python3
"""Capture one approved PayPal sandbox order through AGT.

Sandbox host is fixed in code. Live PayPal is refused. Credentials arrive
only from the AGT vault. Capture runs once for the named sandbox order and
the worker then stays in the foreground without capturing again.
"""

import base64
import hashlib
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

SANDBOX_HOST = "api-m.sandbox.paypal.com"
ALLOWED_HOSTS = {SANDBOX_HOST}
ORDER_ID = os.environ.get("PAYPAL_SANDBOX_ORDER_ID", "9PM99866PJ946683A").strip()
PROOF_FILE = os.environ.get("PAYPAL_SANDBOX_CAPTURE_PROOF_FILE", "paypal_sandbox_capture_proof.json")


def log(event, **fields):
    print(json.dumps({"event": event, **fields}, sort_keys=True), flush=True)


def request_json(method, url, headers, body=b""):
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("refused host, sandbox only")
    data = body.encode("utf-8") if isinstance(body, str) else body
    req = urllib.request.Request(url, data=data if method != "GET" else None, method=method)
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


def get_order(token, opener=request_json):
    status, body = opener(
        "GET",
        "https://" + SANDBOX_HOST + "/v2/checkout/orders/" + urllib.parse.quote(ORDER_ID),
        {"Authorization": "Bearer " + token, "Content-Type": "application/json"},
        b"",
    )
    if status != 200 or body.get("id") != ORDER_ID:
        raise RuntimeError("sandbox order read failed with status " + str(status))
    return body


def capture_order(token, opener=request_json):
    request_id = hashlib.sha256(("capture:" + ORDER_ID).encode("utf-8")).hexdigest()
    status, body = opener(
        "POST",
        "https://" + SANDBOX_HOST + "/v2/checkout/orders/" + urllib.parse.quote(ORDER_ID) + "/capture",
        {
            "Authorization": "Bearer " + token,
            "Content-Type": "application/json",
            "PayPal-Request-Id": request_id,
        },
        b"{}",
    )
    if status not in (200, 201) or body.get("id") != ORDER_ID:
        raise RuntimeError("sandbox capture failed with status " + str(status))
    return body


def capture_details(order):
    captures = []
    for unit in order.get("purchase_units", []):
        for capture in unit.get("payments", {}).get("captures", []):
            captures.append({
                "capture_id": capture.get("id", ""),
                "capture_status": capture.get("status", ""),
                "amount": capture.get("amount", {}),
                "final_capture": capture.get("final_capture"),
            })
    return captures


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
        log("paypal_sandbox_capture_proof_exists", order_id=ORDER_ID, order_status=proof.get("order_status", ""))
        return proof
    client_id = os.environ.get("PAYPAL_SANDBOX_CLIENT_ID", "").strip()
    client_secret = os.environ.get("PAYPAL_SANDBOX_CLIENT_SECRET", "").strip()
    if not client_id or not client_secret:
        log("paypal_sandbox_capture_waiting_for_vault")
        return None
    token = fetch_token(client_id, client_secret, opener=opener)
    before = get_order(token, opener=opener)
    log("paypal_sandbox_order_before_capture", order_id=ORDER_ID, order_status=before.get("status", ""))
    if before.get("status") == "COMPLETED":
        after = before
        capture_run = False
    elif before.get("status") == "APPROVED":
        after = capture_order(token, opener=opener)
        capture_run = True
    else:
        raise RuntimeError("sandbox order is not approved, status " + str(before.get("status", "")))
    proof = {
        "ok": after.get("status") == "COMPLETED",
        "mode": "sandbox",
        "host": SANDBOX_HOST,
        "order_id": ORDER_ID,
        "order_status_before": before.get("status", ""),
        "order_status": after.get("status", ""),
        "captures": capture_details(after),
        "capture_run": capture_run,
        "captured_at_utc": datetime.now(timezone.utc).isoformat(),
    }
    write_json(PROOF_FILE, proof)
    log("paypal_sandbox_capture_proof_created", order_id=ORDER_ID, order_status=proof["order_status"], captures=proof["captures"], capture_run=capture_run)
    print(json.dumps(proof, indent=2), flush=True)
    return proof


def main():
    log("paypal_sandbox_capture_worker_started", mode="sandbox", host=SANDBOX_HOST, order_id=ORDER_ID)
    while True:
        try:
            proof = run_once()
        except Exception as exc:
            log("paypal_sandbox_capture_attempt_failed", error=str(exc), retry_seconds=300)
            time.sleep(300)
            continue
        time.sleep(3600 if proof else 60)


if __name__ == "__main__":
    main()
