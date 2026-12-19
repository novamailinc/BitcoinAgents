// Package router is the agent payment router: challenge in, cheapest true
// total chosen, budget reserved, rail executed, delivery verified, protocol
// fee accrued, one receipt out.
package router

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/novamailinc/bitcoinagents/agentpay/adapter"
	"github.com/novamailinc/bitcoinagents/agentpay/fee"
	"github.com/novamailinc/bitcoinagents/agentpay/policy"
	"github.com/novamailinc/bitcoinagents/agentpay/quote"
)

// Receipt is the one format every rail produces.
type Receipt struct {
	ID              string    `json:"receipt_id"`
	QuoteHash       string    `json:"quote_hash"`
	AgentID         string    `json:"agent_id"`
	Merchant        string    `json:"merchant"`
	ResourceURL     string    `json:"resource_url"`
	Rail            string    `json:"rail"`
	Scheme          string    `json:"scheme"`
	Network         string    `json:"network"`
	PriceSats       int64     `json:"price_sats"`
	RoutingFeeSats  int64     `json:"routing_fee_sats"`
	FacilitatorSats int64     `json:"facilitator_fee_sats"`
	ProtocolFeeSats int64     `json:"protocol_fee_sats"`
	TreasurySats    int64     `json:"treasury_sats"`
	OperatorSats    int64     `json:"operator_sats"`
	TrueTotalSats   int64     `json:"true_total_sats"`
	PaymentRef      string    `json:"payment_ref"`
	ProofHash       string    `json:"proof_hash"`
	ResponseHash    string    `json:"response_hash,omitempty"`
	DeliveryStatus  string    `json:"delivery_status"` // delivered, failed
	CreatedAt       time.Time `json:"created_at"`
}

// Deliver retries the paid request with the credential and returns the
// response body. Payment alone is not success; delivery must verify.
type Deliver func(ctx context.Context, authHeader string) (body []byte, err error)

type Router struct {
	Adapters []adapter.Adapter
	Policy   *policy.Engine
	Fees     fee.Schedule
	Ledger   *fee.Ledger
	AgentID  string
	Scopes   []string // budget scopes charged, for example global and agent id
	Now      func() time.Time
	seq      int
}

func (r *Router) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// QuoteAll parses one challenge through every adapter that understands it
// and adds the disclosed protocol fee to each quote.
func (r *Router) QuoteAll(raw string, resource quote.Resource) ([]quote.Quote, error) {
	var all []quote.Quote
	var lastErr error
	for _, a := range r.Adapters {
		quotes, err := a.ParseChallenge(raw, resource)
		if err != nil {
			lastErr = err
			continue
		}
		for _, q := range quotes {
			protocolFee, err := r.Fees.Quote(q.PriceSats)
			if err != nil {
				return nil, err
			}
			q.ProtocolFeeSats = protocolFee
			if err := q.Validate(r.now()); err != nil {
				lastErr = err
				continue
			}
			all = append(all, q)
		}
	}
	if len(all) == 0 {
		if lastErr != nil {
			return nil, fmt.Errorf("no payable quote: %w", lastErr)
		}
		return nil, errors.New("no payable quote")
	}
	sort.Slice(all, func(i, j int) bool {
		return all[i].TrueTotalSats() < all[j].TrueTotalSats()
	})
	return all, nil
}

// Pay executes the cheapest true total quote end to end.
func (r *Router) Pay(ctx context.Context, raw string, resource quote.Resource, deliver Deliver) (Receipt, error) {
	quotes, err := r.QuoteAll(raw, resource)
	if err != nil {
		return Receipt{}, err
	}
	return r.PayQuote(ctx, quotes[0], deliver)
}

// PayQuote executes one chosen quote: reserve, pay, verify delivery,
// settle budget at true total, accrue the protocol fee, issue receipt.
func (r *Router) PayQuote(ctx context.Context, q quote.Quote, deliver Deliver) (Receipt, error) {
	if r.Policy == nil || r.Ledger == nil {
		return Receipt{}, errors.New("router needs policy engine and fee ledger")
	}
	var rail adapter.Adapter
	for _, a := range r.Adapters {
		if a.Rail() == q.Rail {
			rail = a
			break
		}
	}
	if rail == nil {
		return Receipt{}, fmt.Errorf("no adapter for rail %s", q.Rail)
	}
	quoteHash := q.Hash()
	reservation, err := r.Policy.Reserve(r.Scopes, quoteHash, q.TrueTotalSats())
	if err != nil {
		return Receipt{}, err
	}
	proof, err := rail.Execute(ctx, q, quoteHash)
	if err != nil {
		_ = r.Policy.Release(reservation.ID)
		return Receipt{}, err
	}
	if err := rail.VerifyProof(q, proof); err != nil {
		_ = r.Policy.Release(reservation.ID)
		return Receipt{}, err
	}
	receipt := Receipt{
		QuoteHash:       quoteHash,
		AgentID:         r.AgentID,
		Merchant:        q.Resource.Merchant,
		ResourceURL:     q.Resource.URL,
		Rail:            q.Rail,
		Scheme:          q.Scheme,
		Network:         q.Network,
		PriceSats:       q.PriceSats,
		RoutingFeeSats:  proof.RoutingFeeSats,
		FacilitatorSats: proof.FacilitatorSats,
		ProtocolFeeSats: q.ProtocolFeeSats,
		PaymentRef:      proof.PaymentRef,
		ProofHash:       proof.ProofHash,
		CreatedAt:       r.now(),
	}
	receipt.TrueTotalSats = receipt.PriceSats + receipt.RoutingFeeSats +
		receipt.FacilitatorSats + receipt.ProtocolFeeSats
	if receipt.TrueTotalSats > q.TrueTotalSats() {
		// Real fees beat the estimate past the approved total. Refuse to
		// settle above approval; reconciliation handles the paid rail.
		_ = r.Policy.Release(reservation.ID)
		return receipt, fmt.Errorf("true total %d above approved %d", receipt.TrueTotalSats, q.TrueTotalSats())
	}
	if deliver != nil {
		body, err := deliver(ctx, proof.AuthHeader)
		if err != nil {
			receipt.DeliveryStatus = "failed"
			_ = r.Policy.Settle(reservation.ID, receipt.TrueTotalSats)
			r.issue(&receipt)
			return receipt, fmt.Errorf("delivery failed after payment: %w", err)
		}
		sum := sha256.Sum256(body)
		receipt.ResponseHash = hex.EncodeToString(sum[:])
	}
	receipt.DeliveryStatus = "delivered"
	if err := r.Policy.Settle(reservation.ID, receipt.TrueTotalSats); err != nil {
		return receipt, err
	}
	r.issue(&receipt)
	treasury, operator := r.Fees.Split(q.ProtocolFeeSats)
	receipt.TreasurySats = treasury
	receipt.OperatorSats = operator
	if err := r.Ledger.Accrue(fee.Entry{
		ReceiptID:    receipt.ID,
		QuoteHash:    quoteHash,
		Rail:         q.Rail,
		PriceSats:    q.PriceSats,
		FeeSats:      q.ProtocolFeeSats,
		TreasurySats: treasury,
		OperatorSats: operator,
		CreatedAt:    r.now(),
	}); err != nil {
		return receipt, err
	}
	return receipt, nil
}

func (r *Router) issue(receipt *Receipt) {
	r.seq++
	receipt.ID = fmt.Sprintf("rcpt-%d-%s", r.seq, receipt.QuoteHash[:12])
}
