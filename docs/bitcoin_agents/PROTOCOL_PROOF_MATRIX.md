# Bitcoin Agents protocol proof matrix

Real regtest run with two LND nodes built from this fork and one real channel of 1000000 sats between them. Each Lightning price below was 1000 sats. The protocol fee rule is 1 percent of price, minimum 1 sat, cap 1000 sats, split half treasury and half operator, disclosed in the quote before payment and accrued in the ledger.

## bolt11

Status: real channel settled.
Price 1000 sats. Protocol fee 10 sats. True total 1010 sats.
Payment hash 4b13ca10f34477d798a6a311a42032d77552ce74105acc523c7b7206a2026b53.
Merchant node invoice paid by payer node over the real channel through the bolt adapter.

## l402

Status: real channel settled.
Price 1000 sats. Protocol fee 10 sats. True total 1010 sats.
Payment hash 2d4d6a2135808fb42fe310cc989d5185b0b4efb82bcef588b21e5320734ddee0.
402 challenge invoice paid over the real channel, preimage verified by adapter and by merchant on retry, resource delivered.

## lnurl

Status: real channel settled.
Price 1000 sats. Protocol fee 10 sats. True total 1010 sats.
Payment hash b6accaa607761090a6926e74698c046f4b3f00a97561a5ec1bcc9173742e4e4d.
payRequest resolved, callback invoice amount verified against quote, paid over the real channel.

## pi402

Status: real channel settled.
Price 1000 sats. Protocol fee 10 sats. True total 1010 sats.
Payment hash 1302b854432e15ee517f61ebe1c9f06024456668b9c34db9a52844b9f45b6eb4.
Token bundle bought over real L402 settlement on the channel, allowance recorded.

## ap2

Status: real channel settled.
Price 1000 sats. Protocol fee 10 sats. True total 1010 sats.
Payment hash 723ee0ee97c2396475b70a39aef4af97d3ab9f1e76c3b0534a4a087d8caee890.
Signed mandate verified, ceiling checked against true total, payment delegated to L402 and settled over the real channel.

## mpp

Status: real channel settled.
Price 1000 sats. Protocol fee 10 sats. True total 1010 sats.
Payment hash 9a5ce9580ff706382246801278d957e8a5c24ba814c3a742af6201f88291cf42.
MPP charge challenge fulfilled by paying a merchant invoice over the real channel, merchant verified the preimage credential.

## bolt12

Status: real channel settled.
Price 1000 sats. Protocol fee 10 sats. True total 1010 sats.
Payment hash 557c92bc3232a0fdd6f2c8f22007e9649d94d46216ac4edb093c9eb599da5451.
Real offer created by the merchant node and decoded by the payer node. Invoice requested over an onion message by Bitcoin Agents external payer code, invoice validated, blinded payment path paid over the real channel. This LND release ships offer receiving only and no payer call, so the payer drives generic onion and routing calls.

## x402

Status: testnet settled through public facilitator.
A real exact scheme authorization for Base Sepolia testnet USDC was signed with an ephemeral key through the production signer, the signer was recovered from the signature matching the payer address, the public facilitator verified it valid, a programmatic faucet funded the ephemeral wallet with 250000 micro USDC, and the facilitator settled 10000 micro USDC on chain. Balance after settlement was 240000 micro USDC. Testnet only, no real funds.

## acp

Status: local merchant double proven, live blocked at merchant account gate.
ACP clients are credential ready: scoped delegated token minting bound to merchant and amount, single use, checkout completion over https with an idempotency key, exact error mapping, and a local merchant double end to end suite covering wrong merchant, wrong amount, expired token, replayed token, merchant errors, timeout as outcome unknown, and malformed answers. Live ACP needs a merchant account and a delegated payment token credential, and the official protocol offers no public sandbox. No live checkout is claimed.

## Failure cases refused

wrong amount invoice above approved maximum: refused. invoice amount 2000 above max payable 1000, refused before payment.
expired bolt11 invoice: refused. no payable quote: bolt11 invoice expired.
swapped lnurl callback amount: refused. lnurl invoice amount 999 swapped from quote 1000.
budget ceiling below true total: refused. budget exceeded for scope global.
pi402 bundle price mismatch with invoice: refused. pi402 bundle price 1000 sats but invoice 500 sats.
ap2 mandate ceiling below true total: refused. ap2 mandate ceiling 500 below true total 1001.

## Channel proof

Payer local balance before router payments was 896530 sats and after router payments 890530 sats, then the bolt12 settlement moved 1000 sats more. Total price sent 7000 sats across the seven Lightning settlements. Final regtest height 113.

## Honest limits

Seven Lightning based protocols settled over the real regtest channel: bolt11, l402, lnurl, pi402, ap2, mpp and bolt12. Each price was 1000 sats. The merchant node reported every router invoice settled at 1000 sats, and channel balances moved by exactly 7000 sats in total.

The protocol fee is accrued in the ledger and disclosed in each quote before payment. It is not itself paid over the channel in this run. Six router payments accrued 60 sats, split 30 treasury and 30 operator. The bolt12 payment ran through the external payer outside the router, so its 10 sat fee is stated in the matrix and not in the router ledger.

x402 settled on Base Sepolia testnet through the public facilitator after a programmatic faucet funded the ephemeral payer wallet. Testnet USDC only, no real funds.

ACP did not run against a real merchant. Clients are credential ready and proven against a local merchant double. Live ACP needs a merchant account and delegated token credential.

Router payments ran through the persistent store with signed receipts. Six signed receipts verified in the harness and persisted before the proof was written.

Regtest and testnet only. No mainnet, no real funds, no secrets in this record.
