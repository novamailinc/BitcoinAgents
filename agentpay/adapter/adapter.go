// Package adapter defines the contract every 402 rail implements.
// The router core never changes for a new rail.
package adapter

import (
	"context"

	"github.com/novamailinc/bitcoinagents/agentpay/quote"
)

// Proof is rail evidence that payment executed. Secrets stay in the vault;
// proof carries hashes and references only.
type Proof struct {
	Rail            string `json:"rail"`
	PaymentRef      string `json:"payment_ref"` // payment hash or settlement tx
	ProofHash       string `json:"proof_hash"`
	PaidSats        int64  `json:"paid_sats"`
	RoutingFeeSats  int64  `json:"routing_fee_sats"`
	FacilitatorSats int64  `json:"facilitator_fee_sats"`
	AuthHeader      string `json:"-"` // credential for the retry, never receipted raw
}

// Adapter is one payment rail.
type Adapter interface {
	Rail() string
	// ParseChallenge turns a raw 402 challenge into quotes without the
	// protocol fee. The router adds the fee so every rail prices alike.
	ParseChallenge(raw string, resource quote.Resource) ([]quote.Quote, error)
	// Execute pays one approved quote. Idempotency key binds to quote hash.
	Execute(ctx context.Context, q quote.Quote, idempotencyKey string) (Proof, error)
	VerifyProof(q quote.Quote, p Proof) error
}
