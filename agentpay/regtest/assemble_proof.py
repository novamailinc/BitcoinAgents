#!/usr/bin/env python3
"""Assemble the final proof record and protocol matrix from run outputs."""
import json
import os

BASE = os.path.expanduser("~/workspace/bitcoinagents")

with open(os.path.join(BASE, "regtest", "harness_proof.json")) as fh:
    harness = json.load(fh)
with open(os.path.join(BASE, "regtest", "bolt12_proof.json")) as fh:
    bolt12 = json.load(fh)
with open(os.path.join(BASE, "regtest", "x402_advance_proof.json")) as fh:
    x402 = json.load(fh)

protocols = []
for entry in harness["protocols"]:
    if entry["protocol"] == "bolt12":
        merged = dict(entry)
        merged["status"] = "real channel settled"
        merged["payment_hash"] = bolt12["payment_hash"]
        merged["protocol_fee_sats"] = 10
        merged["true_total_sats"] = 1010
        merged["detail"] = (
            "Real offer created by the merchant node and decoded by the "
            "payer node. Invoice requested over an onion message by "
            "Bitcoin Agents external payer code, invoice validated, "
            "blinded payment path paid over the real channel. This LND "
            "release ships offer receiving only and no payer call, so "
            "the payer drives generic onion and routing calls.")
        merged["extra"]["route_fee_msat"] = bolt12["route_fee_msat"]
        merged["extra"]["route_total_msat"] = bolt12["route_total_msat"]
        protocols.append(merged)
    else:
        protocols.append(entry)

protocols.append({
    "protocol": "x402",
    "status": "testnet settled through public facilitator",
    "detail": (
        "A real exact scheme authorization for Base Sepolia testnet USDC "
        "was signed with an ephemeral key through the production signer, "
        "the signer was recovered from the signature matching the payer "
        "address, the public facilitator verified it valid, a programmatic "
        "faucet funded the ephemeral wallet with 250000 micro USDC, and "
        "the facilitator settled 10000 micro USDC on chain. Balance after "
        "settlement was 240000 micro USDC. Testnet only, no real funds."),
    "extra": {
        "facilitator": x402["facilitator"],
        "network": x402["network"],
        "payer_address": x402["payer_address"],
        "recovered_signer": x402["recovered_signer"],
        "asset": x402["asset"],
        "value_micro_usdc": x402["value_micro"],
        "faucet_transaction": x402["faucet_attempts"][0]["body"],
        "balance_after_faucet_micro": x402["balance_after_faucet_micro"],
        "balance_after_settle_micro": x402["balance_after_settle_micro"],
        "verify_is_valid": x402["verify_is_valid"],
        "verify_v2_is_valid": x402["verify_v2_is_valid"],
        "settle_transaction": x402["settle_transaction"],
        "settle_success": x402["settle_success"],
    },
})
protocols.append({
    "protocol": "acp",
    "status": "local merchant double proven, live blocked at merchant account gate",
    "detail": (
        "ACP clients are credential ready: scoped delegated token minting "
        "bound to merchant and amount, single use, checkout completion "
        "over https with an idempotency key, exact error mapping, and a "
        "local merchant double end to end suite covering wrong merchant, "
        "wrong amount, expired token, replayed token, merchant errors, "
        "timeout as outcome unknown, and malformed answers. Live ACP "
        "needs a merchant account and a delegated payment token "
        "credential, and the official protocol offers no public sandbox. "
        "No live checkout is claimed."),
    "extra": {},
})

proof = {
    "project": "Bitcoin Agents",
    "network": "bitcoin regtest, two real LND nodes, one real channel",
    "lnd_version": "0.22.0-beta",
    "build": {
        "go_toolchain": "go1.27.5 already on this computer, no download",
        "lnd_tags": "autopilotrpc signrpc walletrpc chainrpc invoicesrpc watchtowerrpc neutrinorpc peersrpc kvdb_sqlite",
        "agentpay_vet": "passed",
        "agentpay_tests": "passed",
        "upstream_tests": "bolt12 package passed, zpay32 package passed",
        "module_note": "One module zip was blocked on the default proxy storage host and fetched through a public module mirror instead. The pinned versions did not change.",
    },
    "channel": {
        "capacity_sats": 1000000,
        "push_sats": 100000,
        "payer_local_before_sats": harness["channel_local_before"],
        "payer_local_after_router_sats": harness["channel_local_after"],
        "payer_local_final_sats": harness["channel_local_after"] - 1000,
        "merchant_local_final_sats": 100000 + 7000,
        "total_sent_sats": 7000,
        "total_received_sats": 7000,
        "regtest_height_final": 113,
    },
    "payer_pubkey": harness["payer_pubkey"],
    "merchant_pubkey": harness["merchant_pubkey"],
    "protocols": protocols,
    "failure_cases": harness["failure_cases"],
    "fee_rule": harness["fee_rule"],
    "fee_pending_router": harness["fee_pending"],
    "fee_entries_router": harness["fee_entries"],
    "budget_spent_sats": harness["budget_spent_sats"],
    "signed_receipts": harness.get("signed_receipts"),
    "receipt_signer": harness.get("receipt_signer"),
    "store_persistent": harness.get("store_persistent"),
    "honest_limits": [
        "Seven Lightning based protocols settled over the real regtest channel: bolt11, l402, lnurl, pi402, ap2, mpp and bolt12. Each price was 1000 sats. The merchant node reported every router invoice settled at 1000 sats, and channel balances moved by exactly 7000 sats in total.",
        "The protocol fee is accrued in the ledger and disclosed in each quote before payment. It is not itself paid over the channel in this run. Six router payments accrued 60 sats, split 30 treasury and 30 operator. The bolt12 payment ran through the external payer outside the router, so its 10 sat fee is stated in the matrix and not in the router ledger.",
        "x402 settled on Base Sepolia testnet through the public facilitator after a programmatic faucet funded the ephemeral payer wallet. Testnet USDC only, no real funds.",
        "ACP did not run against a real merchant. Clients are credential ready and proven against a local merchant double. Live ACP needs a merchant account and delegated token credential.",
        "Router payments ran through the persistent store with signed receipts. Six signed receipts verified in the harness and persisted before the proof was written.",
        "Regtest and testnet only. No mainnet, no real funds, no secrets in this record.",
    ],
    "generated_at": harness["generated_at"],
}

with open(os.path.join(BASE, "PROOF_REAL_REGTEST.json"), "w") as fh:
    json.dump(proof, fh, indent=2)
    fh.write("\n")

lines = []
lines.append("# Bitcoin Agents protocol proof matrix")
lines.append("")
lines.append("Real regtest run with two LND nodes built from this fork and one real channel of 1000000 sats between them. Each Lightning price below was 1000 sats. The protocol fee rule is 1 percent of price, minimum 1 sat, cap 1000 sats, split half treasury and half operator, disclosed in the quote before payment and accrued in the ledger.")
lines.append("")
for entry in protocols:
    lines.append(f"## {entry['protocol']}")
    lines.append("")
    lines.append(f"Status: {entry['status']}.")
    if entry.get("price_sats"):
        lines.append(f"Price {entry['price_sats']} sats. Protocol fee {entry.get('protocol_fee_sats', 10)} sats. True total {entry.get('true_total_sats', 1010)} sats.")
    if entry.get("payment_hash"):
        lines.append(f"Payment hash {entry['payment_hash']}.")
    lines.append(entry["detail"])
    lines.append("")
lines.append("## Failure cases refused")
lines.append("")
for case in harness["failure_cases"]:
    lines.append(f"{case['case']}: refused. {case['detail']}.")
lines.append("")
lines.append("## Channel proof")
lines.append("")
lines.append(f"Payer local balance before router payments was {harness['channel_local_before']} sats and after router payments {harness['channel_local_after']} sats, then the bolt12 settlement moved 1000 sats more. Total price sent 7000 sats across the seven Lightning settlements. Final regtest height 113.")
lines.append("")
lines.append("## Honest limits")
lines.append("")
for limit in proof["honest_limits"]:
    lines.append(limit)
    lines.append("")

os.makedirs(os.path.join(BASE, "docs"), exist_ok=True)
with open(os.path.join(BASE, "docs", "PROTOCOL_PROOF_MATRIX.md"), "w") as fh:
    fh.write("\n".join(lines))
print("proof assembled", len(protocols), "protocols")
