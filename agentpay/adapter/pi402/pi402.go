// Package pi402 pays pi402 inference bundles: Lightning Labs pi402 sells
// model inference by the token over L402. One payment buys a token bundle
// with a metered price. This adapter quotes the bundle in sats, checks the
// per request ceiling, pays through the L402 rail, and tracks the bundle
// allowance so the agent never pays twice for tokens it still holds.
package pi402

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/novamailinc/bitcoinagents/agentpay/adapter"
	"github.com/novamailinc/bitcoinagents/agentpay/adapter/l402"
	"github.com/novamailinc/bitcoinagents/agentpay/quote"
)

// Offer is a pi402 bundle offer from a seller gateway.
type Offer struct {
	Model         string `json:"model"`
	BundleTokens  int64  `json:"bundle_tokens"`
	PriceMsat     int64  `json:"price_msat"`
	ValidDays     int    `json:"valid_days"`
	L402Challenge string `json:"l402_challenge"` // WWW-Authenticate value
	Seller        string `json:"seller"`
}

type pending struct {
	offer Offer
	inner quote.Quote
}

type Adapter struct {
	pending          *adapter.PendingStore[pending]
	L402             *l402.Adapter
	PerRequestCapSat int64 // pi402 default ceiling is 1000 sats
	Now              func() time.Time

	mu         sync.Mutex
	remaining  map[string]int64 // model to tokens left in paid bundle
	credential map[string]string
}

func (a *Adapter) Rail() string { return "pi402" }

func (a *Adapter) store() *adapter.PendingStore[pending] {
	if a.pending == nil {
		a.pending = adapter.NewPendingStore[pending](0, 0, a.Now)
	}
	return a.pending
}

// ParseChallenge reads a pi402 bundle offer JSON and quotes it in sats.
// The underlying payment is L402; the bundle terms ride on the quote.
func (a *Adapter) ParseChallenge(raw string, resource quote.Resource) ([]quote.Quote, error) {
	var offer Offer
	if err := json.Unmarshal([]byte(raw), &offer); err != nil {
		return nil, fmt.Errorf("not a pi402 offer: %w", err)
	}
	if offer.Model == "" || offer.BundleTokens <= 0 || offer.PriceMsat <= 0 || offer.L402Challenge == "" {
		return nil, errors.New("pi402 offer missing model, tokens, price, or l402 challenge")
	}
	priceSats := offer.PriceMsat / 1000
	if priceSats == 0 {
		priceSats = 1
	}
	capSat := a.PerRequestCapSat
	if capSat <= 0 {
		capSat = 1000
	}
	if priceSats > capSat {
		return nil, fmt.Errorf("pi402 bundle %d sats above per request ceiling %d", priceSats, capSat)
	}
	if a.L402 == nil {
		return nil, errors.New("pi402 adapter needs the l402 rail")
	}
	// Verify the embedded L402 invoice matches the bundle price.
	inner, err := a.L402.ParseChallenge(offer.L402Challenge, resource)
	if err != nil {
		return nil, fmt.Errorf("pi402 embedded l402: %w", err)
	}
	if inner[0].PriceSats != priceSats {
		return nil, fmt.Errorf("pi402 bundle price %d sats but invoice %d sats",
			priceSats, inner[0].PriceSats)
	}
	now := time.Now
	if a.Now != nil {
		now = a.Now
	}
	validDays := offer.ValidDays
	if validDays <= 0 {
		validDays = 30
	}
	q := quote.Quote{
		Rail: "pi402", Scheme: "token-bundle", Network: inner[0].Network,
		Resource:  resource,
		Price:     quote.Amount{Value: priceSats, Asset: "BTC"},
		PriceSats: priceSats, RoutingFeeSats: inner[0].RoutingFeeSats,
		PayTo: offer.Seller, ExpiresAt: now().Add(time.Duration(validDays) * 24 * time.Hour),
		CallAllowance:  int(offer.BundleTokens),
		ChallengeRef:   quote.ChallengeHash(raw),
		MaxPayableSats: inner[0].MaxPayableSats,
	}
	if err := a.store().Put(q.ChallengeRef, pending{offer: offer, inner: inner[0]}); err != nil {
		return nil, err
	}
	return []quote.Quote{q}, nil
}

// Execute pays the bundle through L402 and records the token allowance.
func (a *Adapter) Execute(ctx context.Context, q quote.Quote, idempotencyKey string) (adapter.Proof, error) {
	entry, ok := a.store().Take(q.ChallengeRef)
	if !ok {
		return adapter.Proof{}, errors.New("pi402 offer not found, parse first")
	}
	offer, inner := entry.offer, entry.inner
	proof, err := a.L402.Execute(ctx, inner, idempotencyKey)
	if err != nil {
		return adapter.Proof{}, fmt.Errorf("pi402 pay bundle: %w", err)
	}
	a.mu.Lock()
	if a.remaining == nil {
		a.remaining = map[string]int64{}
		a.credential = map[string]string{}
	}
	a.remaining[offer.Model] += offer.BundleTokens
	a.credential[offer.Model] = proof.AuthHeader
	a.mu.Unlock()
	proof.Rail = "pi402"
	return proof, nil
}

func (a *Adapter) VerifyProof(q quote.Quote, p adapter.Proof) error {
	if p.Rail != "pi402" || p.PaymentRef == "" || p.PaidSats != q.PriceSats {
		return errors.New("pi402 proof does not match quote")
	}
	return nil
}

// SpendTokens draws down a paid bundle. It fails when the bundle is empty,
// which is the signal to buy the next bundle.
func (a *Adapter) SpendTokens(model string, tokens int64) (remaining int64, err error) {
	if tokens <= 0 {
		return 0, errors.New("pi402 spend needs positive tokens")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.remaining[model] < tokens {
		return a.remaining[model], fmt.Errorf("pi402 bundle for %s exhausted", model)
	}
	a.remaining[model] -= tokens
	return a.remaining[model], nil
}
