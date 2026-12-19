// Package acp pays Agentic Commerce Protocol checkouts: the agent builds a
// checkout with the merchant and pays with a scoped delegated credential
// (Shared Payment Token), limited to one merchant and one amount, single
// use. Card details never reach the agent.
package acp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/novamailinc/bitcoinagents/agentpay/adapter"
	"github.com/novamailinc/bitcoinagents/agentpay/quote"
)

// Checkout is an ACP checkout session total.
type Checkout struct {
	ID         string `json:"id"`
	Merchant   string `json:"merchant"`
	TotalMinor int64  `json:"total_minor"` // smallest unit of Currency
	Currency   string `json:"currency"`
	Status     string `json:"status"` // ready_for_payment, completed, canceled
	ExpiresAt  string `json:"expires_at,omitempty"`
}

// TokenProvider mints a scoped delegated payment token for one checkout.
type TokenProvider interface {
	MintToken(ctx context.Context, checkout Checkout) (token string, err error)
}

// Completer submits the token to the merchant checkout endpoint.
type Completer interface {
	Complete(ctx context.Context, checkout Checkout, token string) (orderRef string, feeSats int64, err error)
}

type Adapter struct {
	Tokens      TokenProvider
	Complete    Completer
	SatsPerUnit int64 // sats per whole currency unit at quote time
	Decimals    int
	FeeEstSats  int64
	Now         func() time.Time
}

func (a *Adapter) Rail() string { return "acp" }

var pendingStore = map[string]Checkout{}

// ParseChallenge reads an ACP checkout JSON ready for payment.
func (a *Adapter) ParseChallenge(raw string, resource quote.Resource) ([]quote.Quote, error) {
	var co Checkout
	if err := json.Unmarshal([]byte(raw), &co); err != nil {
		return nil, fmt.Errorf("not an acp checkout: %w", err)
	}
	if co.ID == "" || co.Merchant == "" || co.TotalMinor <= 0 || co.Currency == "" {
		return nil, errors.New("acp checkout missing id, merchant, total, or currency")
	}
	if co.Status != "" && co.Status != "ready_for_payment" {
		return nil, fmt.Errorf("acp checkout status %s not payable", co.Status)
	}
	priceSats := a.toSats(co.TotalMinor)
	if priceSats <= 0 {
		return nil, errors.New("acp total converts to zero sats")
	}
	now := time.Now
	if a.Now != nil {
		now = a.Now
	}
	expires := now().Add(15 * time.Minute)
	if co.ExpiresAt != "" {
		if t, err := time.Parse(time.RFC3339, co.ExpiresAt); err == nil {
			expires = t
		}
	}
	if now().After(expires) {
		return nil, errors.New("acp checkout expired")
	}
	q := quote.Quote{
		Rail: "acp", Scheme: "checkout", Network: "delegated-token",
		Resource:  resource,
		Price:     quote.Amount{Value: co.TotalMinor, Asset: co.Currency},
		PriceSats: priceSats, FacilitatorSats: a.FeeEstSats,
		PayTo: co.Merchant, ExpiresAt: expires,
		ChallengeRef:   quote.ChallengeHash(raw),
		MaxPayableSats: priceSats + a.FeeEstSats + priceSats/10 + 1000,
	}
	pendingStore[q.ChallengeRef] = co
	return []quote.Quote{q}, nil
}

func (a *Adapter) toSats(smallest int64) int64 {
	if a.SatsPerUnit <= 0 {
		return 0
	}
	div := int64(1)
	for i := 0; i < a.Decimals; i++ {
		div *= 10
	}
	sats := smallest * a.SatsPerUnit / div
	if sats == 0 && smallest > 0 {
		sats = 1
	}
	return sats
}

// Execute mints the scoped token and completes the checkout. The token is
// single use and bound to this merchant and amount by the provider.
func (a *Adapter) Execute(ctx context.Context, q quote.Quote, idempotencyKey string) (adapter.Proof, error) {
	co, ok := pendingStore[q.ChallengeRef]
	if !ok {
		return adapter.Proof{}, errors.New("acp checkout not found, parse first")
	}
	if a.Tokens == nil || a.Complete == nil {
		return adapter.Proof{}, errors.New("acp adapter needs token provider and completer")
	}
	token, err := a.Tokens.MintToken(ctx, co)
	if err != nil {
		return adapter.Proof{}, fmt.Errorf("acp mint token: %w", err)
	}
	orderRef, feeSats, err := a.Complete.Complete(ctx, co, token)
	if err != nil {
		return adapter.Proof{}, fmt.Errorf("acp complete checkout: %w", err)
	}
	if orderRef == "" {
		return adapter.Proof{}, errors.New("acp merchant returned no order reference")
	}
	return adapter.Proof{
		Rail: "acp", PaymentRef: orderRef,
		ProofHash:       quote.ChallengeHash(token),
		PaidSats:        q.PriceSats,
		FacilitatorSats: feeSats,
		AuthHeader:      orderRef,
	}, nil
}

func (a *Adapter) VerifyProof(q quote.Quote, p adapter.Proof) error {
	if p.Rail != "acp" || p.PaymentRef == "" || p.PaidSats != q.PriceSats {
		return errors.New("acp proof does not match quote")
	}
	return nil
}
