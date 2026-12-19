# Bitcoin Agents Plan

Date: Dec 19 2026
Status: Fork created Dec 19 2026 as novamailinc/BitcoinAgents from lightningnetwork/lnd. Base pin v0.22.0-beta. No funds moved.
Project name: Bitcoin Agents only.
Separation rule: ANT stays separate. ANT is AETHER. Bitcoin Agents is public Lightning. No shared code path, wallet, seed, macaroon, database, channel, peer identity, or release line between them unless Zenas orders a bridge later in plain words.

## 1. Product idea

Bitcoin Agents is a fork of the Lightning LND repository with an agent payment router built into the node and beside the node. An agent can discover a paid API, read every 402 challenge it understands, compare the true total price across rails, check budget and policy, pay only inside its authority, retry the request, verify delivery, and store a receipt that another agent or a human can audit later.

The same system also lets an agent sell work. It can price a resource once, publish that price through many 402 rails, accept payment through L402 or x402 or a later 402 scheme, verify settlement, release the resource, and issue one shared receipt format.

## 2. Fork strategy

1. Fork lightningnetwork/lnd into a new repository named BitcoinAgents. Keep the upstream remote named upstream. Keep license notices intact. LND is MIT licensed, and the fork must preserve attribution.
2. Do not rename the whole Lightning codebase at the start. Renaming thousands of files would break upstream merges and buy nothing. Bitcoin Agents is the product and repository name. Internal Lightning names stay where compatibility needs them.
3. Keep core patches tiny. Every change inside upstream packages must have a reason, a test, and a note in a fork patch ledger. New work lives in new packages wherever possible.
4. Track upstream on a clean branch. Merge upstream release tags into the Bitcoin Agents branch on a schedule. Run the full test suite after every merge before any release claim.
5. Pin the first base to a named upstream release tag, record the commit hash, build from clean source, and prove the unmodified fork starts on regtest before adding features.
6. Publish signed release artifacts only after regtest proof, signet proof, and signed out download verification. Mainnet use needs a separate explicit order from Zenas with amount limits and stop conditions.

## 3. Architecture

The design has five layers.

1. Node layer. The forked LND node owns channels, invoices, routing, mission control, watchtower duties, and chain access. It stays a real Lightning node with full public network compatibility.
2. Agent subserver layer. A new agentsrpc subserver inside the fork exposes agent identity, budget, policy, quote, payment, credential, and receipt operations through gRPC and REST. It uses narrow macaroons so an agent never receives admin power by default.
3. Payment router layer. A router package reads 402 challenges, normalizes them into one shared quote model, scores each rail by total cost, speed, reliability, privacy, and policy fit, then executes the chosen rail through an adapter.
4. Gateway layer. A separate HTTP gateway process can sit in front of any API for selling access, and can sit beside any agent for buying access. Keeping the gateway separate from the node limits blast radius and lets many agents share one node safely.
5. Ledger layer. A durable store records quotes, budget reservations, payments, credentials, delivery proof, refunds, disputes, and receipts. Every state change is an event. Current state is derived from events, so recovery after a crash is replay and reconcile, never guesswork.

## 4. Many 402 rails through adapters

Each rail is an adapter behind one interface. The router never hardcodes rail logic in its core.

1. L402 adapter. Reads the challenge with macaroon and BOLT11 invoice, verifies amount and expiry, pays through the node, stores the credential in an encrypted vault, retries with macaroon and preimage, and reuses the credential while its caveats and budget allow. Legacy LSAT naming is accepted on read and never emitted by default.
2. x402 adapter. Reads payment requirements, selects a scheme and network the agent can pay, signs the payload, retries with the payment signature, and stores the settlement response as receipt evidence. Exact, upto, and batch settlement schemes are separate adapter capabilities with separate risk rules.
3. Direct Lightning adapter. Pays a plain BOLT11 invoice or a BOLT12 offer when a merchant offers no 402 flow. This keeps the router useful outside HTTP.
4. Future 402 adapters. New schemes join by implementing challenge parsing, quote building, payment execution, proof verification, refund handling, and receipt evidence. A scheme that cannot prove payment or bound its maximum cost stays disabled.

Adapter rule: an adapter must declare its maximum payable amount before signing or paying. Any rail with unbounded cost, unclear recipient, unclear expiry, or no verifiable proof is refused by policy.

## 5. Shared price model

Every challenge becomes one shared quote before any money moves.

1. Resource identity: merchant, URL, method, resource hash, and description.
2. Price identity: quoted amount, asset, network, scheme, and expiry.
3. True total: quoted amount plus routing fee estimate plus facilitator fee plus conversion spread plus a safety margin. The agent compares true totals, never headline prices.
4. Reference value: the quote stores a sats value and a fiat reference value with the rate source and rate time. A stale rate widens the safety margin or blocks payment, by policy.
5. Terms: refund rule, delivery deadline, retry rule, credential lifetime, call allowance, and dispute window.
6. Quote hash: one hash over the full quote. Budget approval, payment, and receipt all bind to this hash, so a merchant cannot swap terms after approval.

## 6. Budget and policy

Budget is enforced before payment, not reported after payment.

1. Scopes: global, per agent, per parent agent, per task, per merchant, per rail, per asset, and per time window.
2. Reservation flow: quote, reserve budget, pay, settle reservation at the true total, release the unused part. A crash between reserve and pay leaves a visible reservation that reconciliation resolves from payment proof.
3. Authority ladder: small payments inside budget proceed alone. Larger payments need a parent agent approval or a human tap, by amount and by merchant trust. New merchants start with low limits.
4. Delegation: a parent agent grants a child agent a smaller budget with narrower merchant, rail, and time limits. Authority only shrinks as it delegates, matching macaroon caveat logic.
5. Kill switch: one control stops all new payments at once while still allowing receipt reads and reconciliation. No automatic restart may resume payments after a kill switch stop.
6. Idempotency: every payment intent carries a unique key bound to the quote hash. Retries reuse the key, so a network failure can never double pay the same quote.

## 7. Receipts and proof

One receipt format covers every rail.

1. Receipt fields: receipt id, quote hash, agent identity, merchant identity, resource, rail, scheme, amount, fees, true total, budget scope charged, payment proof reference, settlement reference, request hash, response hash, delivery status, and timestamps.
2. Proof handling: an L402 preimage and credential are bearer secrets, so they live only in the encrypted vault. The receipt stores hashes and references, never raw secrets. An x402 receipt stores the settlement transaction reference and facilitator response hash.
3. Delivery check: payment alone is not success. The router verifies the retried request returned the promised resource, records the response hash, and marks the receipt delivered, failed, refunded, or disputed.
4. Audit export: receipts export as signed JSON bundles that verify offline. A human can check what an agent bought, why policy allowed it, what it cost in total, and what arrived.
5. Privacy: receipts avoid request bodies and response bodies by default. Hashes prove delivery without leaking the content an agent purchased.

## 8. Agent identity and security

1. Each agent gets its own identity key and its own narrow macaroon. Admin macaroons never leave the operator boundary.
2. Caveats bind authority to budget scope, merchant set, rail set, amount ceiling, and expiry. The node enforces caveats on every call, not only at grant time.
3. Secrets stay in secure storage. Seeds, macaroons, credentials, and signing keys never enter chat, logs, receipts, or the repository.
4. Merchant trust is earned from delivered receipts. Failed delivery, term swapping, and refund abuse lower limits automatically. Trust never raises a limit past the human set ceiling.
5. The gateway treats every 402 challenge as hostile input. Strict parsing, amount ceilings, expiry checks, recipient checks, and replay protection run before any signature or payment.
6. Rate limits and circuit breakers stop a looping agent from draining budget through many tiny payments.

## 9. Build phases

Phase 1. Fork and prove the base. Create the repository, pin the upstream tag, build clean, run upstream tests, start on regtest, open a channel between two local nodes, pay an invoice, and record proof.

Phase 2. Shared quote and budget core. Build the quote model, policy engine, budget reservation ledger, idempotency, and kill switch with unit tests and crash recovery tests. No rail pays yet in this phase.

Phase 3. L402 buying. Add the L402 adapter, credential vault, retry flow, delivery check, and receipt. Prove it on regtest against a local paid API, including expired invoice, wrong amount, reused credential, and failed delivery cases.

Phase 4. L402 selling. Add the gateway seller flow with shared pricing, macaroon minting with caveats, stateless verification, call allowance counting, and receipt issue. Prove one agent buying from another agent on regtest.

Phase 5. x402 buying and selling. Add the x402 adapter with exact scheme first, facilitator verification, settlement receipt, and true total comparison against L402 for the same resource. Add upto only after exact is proven, with a hard authorized ceiling. Add batch settlement only after upto is proven.

Phase 6. Agent delegation and swarm budgets. Parent and child budgets, attenuated authority, per task spend reports, and merchant trust limits. Prove a child agent cannot exceed, widen, or outlive its grant.

Phase 7. Signet and hardening. Public signet channels, failure drills, upstream merge drill, backup and restore drill, watchtower check, load test, and a security review of every place money can move.

Phase 8. Mainnet gate. Separate explicit order from Zenas, named amount cap, named channel funding, named stop conditions, and a first purchase small enough to lose. No mainnet step hides inside a routine release.

## 10. Testing rule

Every phase follows the standing testing rule. Run the real build, test normal cases and failure cases, read logs, fix, and test again. Proof means observed behavior with logs and receipts, never a claim from code reading. Each phase ends with a short proof report naming what passed, what failed, what was fixed, and what remains unproven.

## 11. Decisions for Zenas

1. Repository owner and visibility. Public from the start, or private until Phase 3 proof.
2. First paid resource to buy and sell in the regtest proof. A local model API is the strongest first demo because price, delivery, and receipt are all easy to verify.
3. x402 asset and network for Phase 5. One stablecoin on one network first, chosen by liquidity and facilitator reliability at build time.
4. Human approval ceiling. The amount above which an agent must wait for a human tap, even inside budget.

## 12. What this plan refuses to do

1. It refuses to touch ANT, AETHER, BOAT, ANT wallets, or ANT releases.
2. It refuses mainnet funds, channel funding, or real purchases without a separate explicit order.
3. It refuses unbounded payment schemes, unclear recipients, and payments without verifiable proof.
4. It refuses admin macaroons for agents, raw secrets in receipts, and budget checks after payment.
5. It refuses to claim compatibility, speed, or savings that regtest and signet proof have not shown.
