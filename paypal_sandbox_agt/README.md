PayPal sandbox proof worker for AGT.

The worker runs on the owner phone through AGT. It waits until both sandbox credentials arrive from the AGT vault, creates one 10.00 USD sandbox order, writes a redacted proof file, and then stays in the foreground without creating another order.

Sandbox host is fixed in code. Live PayPal is refused. Capture never runs in this worker.

Vault secret names are paypal sandbox client id and paypal sandbox client secret in AGT form, with words joined by the separator AGT requires. AGT injects them as PAYPAL_SANDBOX_CLIENT_ID and PAYPAL_SANDBOX_CLIENT_SECRET.

Start command from the repository root is python3 paypal_sandbox_agt/app.py with port 0.
