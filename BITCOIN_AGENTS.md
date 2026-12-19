# Bitcoin Agents

Bitcoin Agents is a fork of the Lightning LND repository with an agent payment router built into the node and beside the node. An agent can discover a paid API, read every 402 challenge it understands, compare the true total price across rails, check budget and policy, pay only inside its authority, retry the request, verify delivery, and store a receipt that another agent or a human can audit later.

The same system also lets an agent sell work. It can price a resource once, publish that price through many 402 rails, accept payment through L402 or x402 or a later 402 scheme, verify settlement, release the resource, and issue one shared receipt format.

## Separation rule

ANT stays separate. ANT is AETHER. Bitcoin Agents is public Lightning. No shared wallet, seed, macaroon, database, channel, peer identity, or release line between them unless Zenas orders a bridge later in plain words.

## Read next

1. Full plan: `docs/bitcoin_agents/PLAN.md`
2. Payment router merge plan: `docs/bitcoin_agents/PAYMENT_ROUTER.md`
3. Fork ledger and upstream pin: `docs/bitcoin_agents/FORK_LEDGER.md`

## Status

Fork created Dec 19 2026 from lightningnetwork/lnd. Base pin is upstream release v0.22.0-beta. No funds moved. Mainnet needs a separate explicit order with amount limits and stop conditions.
