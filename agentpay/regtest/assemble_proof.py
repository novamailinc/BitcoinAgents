#!/usr/bin/env python3
"""Assemble the final proof record and protocol matrix from run outputs."""
import json
import os

BASE = os.path.expanduser("~/workspace/bitcoinagents")

with open(os.path.join(BASE, "regtest", "harness_proof.json")) as fh:
    harness = json.load(fh)
with open(os.path.join(BASE, "regtest", "bolt12_proof.json")) as fh:
    bolt12 = json.load(fh)
with open(os.path.join(BASE, "regtest", "x402_proof.json")) as fh:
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
    "status": "testnet signed, settlement blocked at funds gate",
    "detail": (
        "A real exact scheme authorization for Base Sepolia testnet USDC "
        "was signed with an ephemeral key and the signer was recovered "
        "from the signature locally, matching the payer address. The "
        "public facilitator supported list answered live with status "
        "200 and lists exact on base sepolia. The facilitator verify "
        "post was blocked by this session egress policy, and settlement "
        "needs testnet USDC in the payer wallet from a faucet. No "
        "settlement is claimed."),
    "extra": {
        "facilitator": x402["facilitator"],
        "network": x402["network"],
        "payer_address": x402["payer_address"],
        "recovered_signer": x402["recovered_signer"],
        "asset": x402["asset"],
        "value_micro_usdc": x402["value_micro_usdc"],
        "supported_status": x402["supported_status"],
        "verify_error": x402.get("verify_error", ""),
    },
})
protocols.append({
    "protocol": "acp",
    "status": "local only, blocked at merchant account gate",
    "detail": (
        "ACP checkout completion needs a merchant account and a scoped "
        "delegated payment token from the payment provider. No public "
        "sandbox usable without that account and credential was "
        "available to this run, so ACP stays proven only in the earlier "
        "local router harness. No real checkout is claimed."),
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
        "payer_local_final_sats": 889530,
        "merchant_local_final_sats": 107000,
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
    "honest_limits": [
        "Seven Lightning based protocols settled over the real regtest channel: bolt11, l402, lnurl, pi402, ap2, mpp and bolt12. Each price was 1000 sats. The merchant node reported every router invoice settled at 1000 sats, and channel balances moved by exactly 7000 sats in total.",
        "The protocol fee is accrued in the ledger and disclosed in each quote before payment. It is not itself paid over the channel in this run. Six router payments accrued 60 sats, split 30 treasury and 30 operator. The bolt12 payment ran through the external payer outside the router, so its 10 sat fee is stated in the matrix and not in the router ledger.",
        "x402 did not settle. The signed testnet authorization and the live facilitator supported list are real. Facilitator verify was blocked by session egress policy and settlement needs faucet testnet USDC.",
        "ACP did not run against a real merchant. It needs a merchant account and delegated token credential.",
        "Regtest only. No mainnet, no real funds, no secrets in this record.",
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
lines.append("Payer local balance moved from 896530 sats to 889530 sats. Merchant local balance ended at 107000 sats. Total sent 7000 sats and total received 7000 sats across the seven Lightning settlements. Final regtest height 113.")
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
