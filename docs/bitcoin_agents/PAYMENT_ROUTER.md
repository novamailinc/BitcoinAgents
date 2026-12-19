# Bitcoin Agents Payment Router Merge Plan

Date: Dec 19 2026
Status: Design merged into the fork. No rail pays yet. No funds moved.

## Goal

One router reads every 402 challenge an agent meets, turns each challenge into one shared quote, compares true total cost across rails, reserves budget before payment, executes the chosen rail through an adapter, verifies delivery, and writes one receipt format for every rail.

Rails in scope, in build order:

1. L402. Lightning invoice plus macaroon credential, paid through this node.
2. x402. Signed stablecoin payment per request, settled through a facilitator.
3. Direct Lightning. Plain BOLT11 invoice or BOLT12 offer when a merchant offers no 402 flow.
4. Later 402 schemes. Each joins as a new adapter. The router core never changes for a new rail.

## Package layout inside the fork

New work lives in new packages. Upstream packages change only where a hook is unavoidable, and every such change enters the fork ledger with a reason and a test.

1. `agentpay/quote` holds the shared quote model and quote hashing.
2. `agentpay/policy` holds budget scopes, reservation flow, authority ladder, delegation, and the kill switch.
3. `agentpay/router` holds challenge intake, rail scoring, execution, delivery verification, and receipt issue.
4. `agentpay/adapter` holds the adapter interface and the registry.
5. `agentpay/adapter/l402` pays L402 challenges through the node and stores credentials in the vault.
6. `agentpay/adapter/x402` signs x402 payloads and stores settlement evidence.
7. `agentpay/adapter/bolt` pays direct BOLT11 invoices and BOLT12 offers.
8. `agentpay/ledger` holds the durable event store for quotes, reservations, payments, credentials, delivery proof, refunds, disputes, and receipts.
9. `agentpay/vault` holds encrypted credentials and signing material. Raw secrets never enter receipts or logs.
10. `agentsrpc` is a new subserver exposing agent identity, budget, policy, quote, payment, credential, and receipt operations through gRPC and REST with narrow macaroons.
11. `agentgateway` is a separate HTTP gateway process. In front of an API it sells access. Beside an agent it buys access. Keeping it separate from the node limits blast radius.

## Adapter interface

Every adapter implements the same contract. An adapter must declare its maximum payable amount before signing or paying. A rail with unbounded cost, unclear recipient, unclear expiry, or no verifiable proof stays disabled by policy.

```go
type Adapter interface {
    Rail() string
    ParseChallenge(header string, resource Resource) ([]Quote, error)
    MaxPayable(q Quote) (Amount, error)
    Execute(ctx context.Context, q Quote, idempotencyKey string) (Proof, error)
    VerifyProof(q Quote, p Proof) error
    ReceiptEvidence(p Proof) (Evidence, error)
}
```

## Shared quote model

Every challenge becomes one shared quote before any money moves.

1. Resource identity: merchant, URL, method, resource hash, and description.
2. Price identity: quoted amount, asset, network, scheme, and expiry.
3. True total: quoted amount plus routing fee estimate plus facilitator fee plus conversion spread plus a safety margin. The agent compares true totals, never headline prices.
4. Reference value: a sats value and a fiat reference value with rate source and rate time. A stale rate widens the margin or blocks payment, by policy.
5. Terms: refund rule, delivery deadline, retry rule, credential lifetime, call allowance, and dispute window.
6. Quote hash: one hash over the full quote. Budget approval, payment, and receipt all bind to this hash, so a merchant cannot swap terms after approval.

## Budget before payment

1. Scopes: global, per agent, per parent agent, per task, per merchant, per rail, per asset, and per time window.
2. Reservation flow: quote, reserve budget, pay, settle the reservation at the true total, release the unused part.
3. Authority ladder: small payments inside budget proceed alone. Larger payments need a parent agent approval or a human tap, by amount and by merchant trust.
4. Delegation: a parent agent grants a child agent a smaller budget with narrower merchant, rail, and time limits. Authority only shrinks as it delegates, matching macaroon caveat logic.
5. Kill switch: one control stops all new payments at once while receipt reads and reconciliation continue. No automatic restart may resume payments after a kill switch stop.
6. Idempotency: every payment intent carries a unique key bound to the quote hash. Retries reuse the key, so a network failure can never double pay the same quote.

## Receipts

One receipt format covers every rail: receipt id, quote hash, agent identity, merchant identity, resource, rail, scheme, amount, fees, true total, budget scope charged, payment proof reference, settlement reference, request hash, response hash, delivery status, and timestamps.

Payment alone is not success. The router verifies the retried request returned the promised resource, records the response hash, and marks the receipt delivered, failed, refunded, or disputed. Bearer secrets live only in the vault. Receipts store hashes and references, never raw secrets, request bodies, or response bodies.

## Upstream merge discipline

1. The fork tracks upstream lightningnetwork/lnd. Upstream release tags merge into the Bitcoin Agents branch on a schedule.
2. Internal Lightning names stay where compatibility needs them. Renaming thousands of files would break upstream merges and buy nothing.
3. Core patches stay tiny. Every change inside upstream packages carries a reason, a test, and a fork ledger entry.
4. After every upstream merge, the full test suite runs before any release claim.
5. Release artifacts publish only after regtest proof, signet proof, and signed out download verification.

## Build phases and proof gates

1. Phase 1. Fork and prove the base. Pin the upstream tag, build clean, run upstream tests, start on regtest, open a channel between two local nodes, pay an invoice, record proof.
2. Phase 2. Shared quote and budget core with unit tests and crash recovery tests. No rail pays yet.
3. Phase 3. L402 buying on regtest against a local paid API, including expired invoice, wrong amount, reused credential, and failed delivery cases.
4. Phase 4. L402 selling through the gateway. One agent buys from another agent on regtest.
5. Phase 5. x402 buying and selling, exact scheme first, true total comparison against L402 for the same resource. Upto only after exact is proven, with a hard authorized ceiling. Batch settlement only after upto is proven.
6. Phase 6. Agent delegation and swarm budgets. A child agent cannot exceed, widen, or outlive its grant.
7. Phase 7. Signet and hardening. Public signet channels, failure drills, upstream merge drill, backup and restore drill, watchtower check, load test, security review of every place money can move.
8. Phase 8. Mainnet gate. Separate explicit order from Zenas, named amount cap, named channel funding, named stop conditions, and a first purchase small enough to lose.

## Refusals

1. No touch on ANT, AETHER, BOAT, ANT wallets, or ANT releases.
2. No mainnet funds, channel funding, or real purchases without a separate explicit order.
3. No unbounded payment schemes, unclear recipients, or payments without verifiable proof.
4. No admin macaroons for agents, no raw secrets in receipts, no budget checks after payment.
5. No compatibility, speed, or savings claim that regtest and signet proof have not shown.
