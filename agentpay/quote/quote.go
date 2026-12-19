// Package quote holds the shared quote model every 402 rail normalizes into.
package quote

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Amount is an integer count of the smallest unit of Asset (sats for BTC,
// micro units for a 6 decimal stablecoin). Money never floats.
type Amount struct {
	Value int64  `json:"value"`
	Asset string `json:"asset"`
}

func (a Amount) Valid() bool { return a.Value > 0 && a.Asset != "" }

// Resource identifies what the agent is buying.
type Resource struct {
	Merchant    string `json:"merchant"`
	URL         string `json:"url"`
	Method      string `json:"method"`
	Description string `json:"description,omitempty"`
}

// Quote is one rail offer for one resource, with the true total the agent
// compares. ProtocolFeeSats is the Bitcoin Agents own protocol fee, disclosed
// in the quote before any money moves, never hidden inside the price.
type Quote struct {
	Rail            string    `json:"rail"`   // l402, x402, bolt
	Scheme          string    `json:"scheme"` // exact, upto, invoice
	Network         string    `json:"network"`
	Resource        Resource  `json:"resource"`
	Price           Amount    `json:"price"`
	RoutingFeeSats  int64     `json:"routing_fee_sats"`
	FacilitatorSats int64     `json:"facilitator_fee_sats"`
	ProtocolFeeSats int64     `json:"protocol_fee_sats"`
	PriceSats       int64     `json:"price_sats"` // price converted to sats at quote time
	RateSource      string    `json:"rate_source,omitempty"`
	RateTime        time.Time `json:"rate_time,omitempty"`
	PayTo           string    `json:"pay_to"`
	ExpiresAt       time.Time `json:"expires_at"`
	CredentialTTL   int64     `json:"credential_ttl_seconds,omitempty"`
	CallAllowance   int       `json:"call_allowance,omitempty"`
	RefundRule      string    `json:"refund_rule,omitempty"`
	ChallengeRef    string    `json:"challenge_ref"` // hash of the raw challenge
	MaxPayableSats  int64     `json:"max_payable_sats"`
}

// TrueTotalSats is the only number rails are compared by.
func (q Quote) TrueTotalSats() int64 {
	return q.PriceSats + q.RoutingFeeSats + q.FacilitatorSats + q.ProtocolFeeSats
}

// Validate refuses unbounded, unclear, or expired offers before payment.
func (q Quote) Validate(now time.Time) error {
	if q.Rail == "" || q.Scheme == "" || q.Network == "" {
		return errors.New("quote missing rail, scheme, or network")
	}
	if !q.Price.Valid() || q.PriceSats <= 0 {
		return errors.New("quote price must be positive")
	}
	if q.PayTo == "" {
		return errors.New("quote recipient unclear")
	}
	if q.MaxPayableSats <= 0 || q.TrueTotalSats() > q.MaxPayableSats {
		return fmt.Errorf("quote true total %d exceeds max payable %d", q.TrueTotalSats(), q.MaxPayableSats)
	}
	if q.RoutingFeeSats < 0 || q.FacilitatorSats < 0 || q.ProtocolFeeSats < 0 {
		return errors.New("quote fees must not be negative")
	}
	if !q.ExpiresAt.IsZero() && now.After(q.ExpiresAt) {
		return errors.New("quote expired")
	}
	return nil
}

// Hash binds budget approval, payment, and receipt to these exact terms.
func (q Quote) Hash() string {
	raw, _ := json.Marshal(q)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// ChallengeHash fingerprints a raw 402 challenge header or body.
func ChallengeHash(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}
