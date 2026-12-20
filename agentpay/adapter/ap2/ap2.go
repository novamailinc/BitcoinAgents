// Package ap2 is the Agent Payments Protocol authorization layer: signed
// mandates prove what the user authorized. AP2 does not move money. This
// adapter verifies a mandate covers the exact quote, then delegates the
// payment to an underlying rail adapter and binds mandate hash to receipt.
package ap2

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/novamailinc/bitcoinagents/agentpay/adapter"
	"github.com/novamailinc/bitcoinagents/agentpay/quote"
)

// Mandate is a signed authorization: who may pay whom, how much, until when.
type Mandate struct {
	ID           string    `json:"id"`
	Issuer       string    `json:"issuer"` // user or parent agent identity
	AgentID      string    `json:"agent_id"`
	Merchant     string    `json:"merchant"` // empty means any merchant in scope
	Rails        []string  `json:"rails,omitempty"`
	MaxTotalSats int64     `json:"max_total_sats"`
	ExpiresAt    time.Time `json:"expires_at"`
	SignatureHex string    `json:"signature"` // ed25519 over Canonical bytes
}

// Canonical is the exact byte string the issuer signs.
func (m Mandate) Canonical() []byte {
	cp := m
	cp.SignatureHex = ""
	raw, _ := json.Marshal(cp)
	return raw
}

// Challenge wraps an underlying rail challenge with its mandate.
type Challenge struct {
	Mandate Mandate `json:"mandate"`
	RailRaw string  `json:"rail_challenge"`
}

type pending struct {
	mandate Mandate
	inner   quote.Quote
}

type Adapter struct {
	pending    *adapter.PendingStore[pending]
	Underlying adapter.Adapter
	IssuerKey  ed25519.PublicKey // trusted mandate issuer
	AgentID    string
	// AllowUnsignedMandates exists for local development only. Production
	// adapters must set IssuerKey; unsigned mandates refuse by default.
	AllowUnsignedMandates bool
	Now                   func() time.Time

	mu    sync.Mutex
	spent map[string]int64 // mandate id to cumulative sats settled
}

func (a *Adapter) store() *adapter.PendingStore[pending] {
	if a.pending == nil {
		a.pending = adapter.NewPendingStore[pending](0, 0, a.Now)
	}
	return a.pending
}

func (a *Adapter) Rail() string { return "ap2" }

// ParseChallenge verifies the mandate signature and scope, quotes through
// the underlying rail, and refuses any quote the mandate does not cover.
func (a *Adapter) ParseChallenge(raw string, resource quote.Resource) ([]quote.Quote, error) {
	var ch Challenge
	if err := json.Unmarshal([]byte(raw), &ch); err != nil {
		return nil, fmt.Errorf("not an ap2 challenge: %w", err)
	}
	if a.Underlying == nil {
		return nil, errors.New("ap2 adapter needs an underlying rail")
	}
	if err := a.verifyMandate(ch.Mandate); err != nil {
		return nil, err
	}
	inner, err := a.Underlying.ParseChallenge(ch.RailRaw, resource)
	if err != nil {
		return nil, fmt.Errorf("ap2 underlying rail: %w", err)
	}
	var quotes []quote.Quote
	for _, q := range inner {
		if err := mandateCovers(ch.Mandate, q, resource); err != nil {
			return nil, err
		}
		outer := q
		outer.Rail = "ap2"
		outer.Scheme = "mandate+" + q.Rail
		outer.ChallengeRef = quote.ChallengeHash(raw)
		if err := a.store().Put(outer.ChallengeRef, pending{mandate: ch.Mandate, inner: q}); err != nil {
			return nil, err
		}
		quotes = append(quotes, outer)
	}
	return quotes, nil
}

func (a *Adapter) verifyMandate(m Mandate) error {
	now := time.Now
	if a.Now != nil {
		now = a.Now
	}
	if m.ID == "" || m.MaxTotalSats <= 0 {
		return errors.New("ap2 mandate missing id or ceiling")
	}
	if a.AgentID != "" && m.AgentID != a.AgentID {
		return fmt.Errorf("ap2 mandate issued to %s, not this agent", m.AgentID)
	}
	if m.ExpiresAt.IsZero() {
		return errors.New("ap2 mandate needs an expiry")
	}
	if now().After(m.ExpiresAt) {
		return errors.New("ap2 mandate expired")
	}
	if len(a.IssuerKey) != ed25519.PublicKeySize && !a.AllowUnsignedMandates {
		return errors.New("ap2 adapter needs a trusted issuer key")
	}
	if len(a.IssuerKey) == ed25519.PublicKeySize {
		sig, err := hex.DecodeString(m.SignatureHex)
		if err != nil || !ed25519.Verify(a.IssuerKey, m.Canonical(), sig) {
			return errors.New("ap2 mandate signature invalid")
		}
	}
	return nil
}

func mandateCovers(m Mandate, q quote.Quote, resource quote.Resource) error {
	if m.Merchant != "" && m.Merchant != resource.Merchant {
		return fmt.Errorf("ap2 mandate merchant %s does not cover %s", m.Merchant, resource.Merchant)
	}
	if len(m.Rails) > 0 {
		ok := false
		for _, r := range m.Rails {
			if r == q.Rail {
				ok = true
			}
		}
		if !ok {
			return fmt.Errorf("ap2 mandate does not cover rail %s", q.Rail)
		}
	}
	if q.TrueTotalSats() > m.MaxTotalSats {
		return fmt.Errorf("ap2 mandate ceiling %d below true total %d",
			m.MaxTotalSats, q.TrueTotalSats())
	}
	return nil
}

// Execute rechecks the mandate against the final quote including protocol
// fee, then pays through the underlying rail.
func (a *Adapter) Execute(ctx context.Context, q quote.Quote, idempotencyKey string) (adapter.Proof, error) {
	p, ok := a.store().Take(q.ChallengeRef)
	if !ok {
		return adapter.Proof{}, errors.New("ap2 challenge not found, parse first")
	}
	if err := a.verifyMandate(p.mandate); err != nil {
		return adapter.Proof{}, err
	}
	a.mu.Lock()
	if a.spent == nil {
		a.spent = map[string]int64{}
	}
	if a.spent[p.mandate.ID]+q.TrueTotalSats() > p.mandate.MaxTotalSats {
		a.mu.Unlock()
		return adapter.Proof{}, fmt.Errorf("ap2 mandate ceiling %d below cumulative true total %d",
			p.mandate.MaxTotalSats, a.spent[p.mandate.ID]+q.TrueTotalSats())
	}
	a.spent[p.mandate.ID] += q.TrueTotalSats()
	a.mu.Unlock()
	proof, err := a.Underlying.Execute(ctx, p.inner, idempotencyKey)
	if err != nil {
		a.mu.Lock()
		a.spent[p.mandate.ID] -= q.TrueTotalSats()
		a.mu.Unlock()
		return adapter.Proof{}, fmt.Errorf("ap2 underlying pay: %w", err)
	}
	proof.Rail = "ap2"
	proof.ProofHash = quote.ChallengeHash(proof.ProofHash + p.mandate.ID)
	return proof, nil
}

func (a *Adapter) VerifyProof(q quote.Quote, p adapter.Proof) error {
	if p.Rail != "ap2" || p.PaymentRef == "" || p.PaidSats != q.PriceSats {
		return errors.New("ap2 proof does not match quote")
	}
	return nil
}
