# Bitcoin Agents protocol proof matrix

Real regtest run with two LND nodes built from this fork and one real channel of 1000000 sats between them. Each Lightning price below was 1000 sats. The protocol fee rule is 1 percent of price, minimum 1 sat, cap 1000 sats, split half treasury and half operator, disclosed in the quote before payment and accrued in the ledger.

## bolt11

Status: real channel settled.
Price 1000 sats. Protocol fee 10 sats. True total 1010 sats.
Payment hash 705030bbe5efdba628377ddfffdd4399a86caf68f551c3bca937d6df045cde18.
Merchant node invoice paid by payer node over the real channel through the bolt adapter.

## l402

Status: real channel settled.
Price 1000 sats. Protocol fee 10 sats. True total 1010 sats.
Payment hash db2a860ba3b520bdee1838dd0d9d4f541bcab48463431a413f6fd514d660af99.
402 challenge invoice paid over the real channel, preimage verified by adapter and by merchant on retry, resource delivered.

## lnurl

Status: real channel settled.
Price 1000 sats. Protocol fee 10 sats. True total 1010 sats.
Payment hash 9337527cc3c013fbadf54946571f80a61d04eb0289aa8cd5f972e4f9d09108fb.
payRequest resolved, callback invoice amount verified against quote, paid over the real channel.

## pi402

Status: real channel settled.
Price 1000 sats. Protocol fee 10 sats. True total 1010 sats.
Payment hash 62330d1ecca0f211b5ed0c48712ffe600b27d3b56df44ba838d69dec48b13809.
Token bundle bought over real L402 settlement on the channel, allowance recorded.

## ap2

Status: real channel settled.
Price 1000 sats. Protocol fee 10 sats. True total 1010 sats.
Payment hash 84cc5ba44fbc128e33c9c4ad5cfbffdde654df795c930fcc64d09ddc488c10f8.
Signed mandate verified, ceiling checked against true total, payment delegated to L402 and settled over the real channel.

## mpp

Status: real channel settled.
Price 1000 sats. Protocol fee 10 sats. True total 1010 sats.
Payment hash 05af3e61009a39a2c0e68ede1b8fcfa1cdcb5623f9a3ea42ca49d088e4d69a5a.
MPP charge challenge fulfilled by paying a merchant invoice over the real channel, merchant verified the preimage credential.

## bolt12

Status: real channel settled.
Price 1000 sats. Protocol fee 10 sats. True total 1010 sats.
Payment hash 69ad77d3ffeb696f608c02e5c493b1a251b8a066875b5110590739bc31bd5566.
Real offer created by the merchant node and decoded by the payer node. Invoice requested over an onion message by Bitcoin Agents external payer code, invoice validated, blinded payment path paid over the real channel. This LND release ships offer receiving only and no payer call, so the payer drives generic onion and routing calls.

## x402

Status: testnet signed, settlement blocked at funds gate.
A real exact scheme authorization for Base Sepolia testnet USDC was signed with an ephemeral key and the signer was recovered from the signature locally, matching the payer address. The public facilitator supported list answered live with status 200 and lists exact on base sepolia. The facilitator verify post was blocked by this session egress policy, and settlement needs testnet USDC in the payer wallet from a faucet. No settlement is claimed.

## acp

Status: local only, blocked at merchant account gate.
ACP checkout completion needs a merchant account and a scoped delegated payment token from the payment provider. No public sandbox usable without that account and credential was available to this run, so ACP stays proven only in the earlier local router harness. No real checkout is claimed.

## Failure cases refused

wrong amount invoice above approved maximum: refused. invoice amount 2000 above max payable 1000, refused before payment.
expired bolt11 invoice: refused. no payable quote: bolt11 invoice expired.
swapped lnurl callback amount: refused. lnurl invoice amount 999 swapped from quote 1000.
budget ceiling below true total: refused. budget exceeded for scope global.
pi402 bundle price mismatch with invoice: refused. pi402 bundle price 1000 sats but invoice 500 sats.
ap2 mandate ceiling below true total: refused. ap2 mandate ceiling 500 below true total 1001.

## Channel proof

Payer local balance moved from 896530 sats to 889530 sats. Merchant local balance ended at 107000 sats. Total sent 7000 sats and total received 7000 sats across the seven Lightning settlements. Final regtest height 113.

## Honest limits

Seven Lightning based protocols settled over the real regtest channel: bolt11, l402, lnurl, pi402, ap2, mpp and bolt12. Each price was 1000 sats. The merchant node reported every router invoice settled at 1000 sats, and channel balances moved by exactly 7000 sats in total.

The protocol fee is accrued in the ledger and disclosed in each quote before payment. It is not itself paid over the channel in this run. Six router payments accrued 60 sats, split 30 treasury and 30 operator. The bolt12 payment ran through the external payer outside the router, so its 10 sat fee is stated in the matrix and not in the router ledger.

x402 did not settle. The signed testnet authorization and the live facilitator supported list are real. Facilitator verify was blocked by session egress policy and settlement needs faucet testnet USDC.

ACP did not run against a real merchant. It needs a merchant account and delegated token credential.

Regtest only. No mainnet, no real funds, no secrets in this record.
