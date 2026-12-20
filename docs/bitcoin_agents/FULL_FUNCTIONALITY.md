# Bitcoin Agents Full Functionality

Bitcoin Agents is a fork of Lightning LND with one agent payment router.
Nine protocols ride the router: x402, L402, Pi402, MPP, AP2, ACP,
BOLT11, BOLT12 and LNURL. Every challenge normalizes into one shared
quote. The quote discloses price, routing or facilitator cost, and the
Bitcoin Agents protocol fee before any money moves. The fee is
1 percent of price, minimum 1 sat, capped at 1000 sats per payment,
split half to the protocol treasury and half to the agent operator,
accrued in a ledger bound to receipts. Rails compare by true total.

## Safety rules

Budget reserves before payment and settles at the true total. One quote
pays once: a replay returns the original receipt and a concurrent
duplicate refuses. Parsed challenge material lives in a bounded store
per adapter, expires, and is consumed on execute. The kill switch stops
new payments at once and persists across restart. Open reservations at
restart need reconciliation and never resume payment on their own.
Receipts are signed and tamper evident. Delivery must verify after
payment; a paid but undelivered receipt says so plainly and still
accrues the disclosed fee. Money paid above the approved total settles
the full reservation and marks the receipt for reconciliation.

## Service surface

The HTTP service exposes health, quote, pay, receipts and kill routes
behind one bearer token compared in constant time. Delivery retries
the resource with the payment credential, refuses plain http outside
loopback, refuses credential bearing URLs, and refuses cross host
redirects.

## Proof status

Seven Lightning protocols settled over one real regtest channel:
BOLT11, L402, LNURL, Pi402, AP2, MPP and BOLT12, with refusal cases
for wrong amount, expired invoice, swapped LNURL callback, budget
ceiling, Pi402 bundle mismatch and AP2 mandate ceiling.

x402 settled on Base Sepolia testnet through the public facilitator.
A programmatic faucet funded the ephemeral payer wallet with 250000
micro USDC, the facilitator verified the signed authorization valid,
and settlement moved 10000 micro USDC on chain, leaving 240000 micro
USDC. Testnet only, no real funds.

ACP clients are built for real merchant credentials: scoped delegated
token minting bound to merchant and amount, single use, and checkout
completion over https with an idempotency key. Live ACP waits on a
merchant account and delegated token credential. No live ACP claim is
made until that proof exists.

Regtest and testnet only so far. No real funds have moved. Mainnet
needs a separate explicit order with amount cap and stop conditions.
ANT stays separate as AETHER with no shared wallet, seed, macaroon,
database, channel, peer identity or release line.
