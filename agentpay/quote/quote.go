// Package quote holds the shared quote model every 402 rail normalizes into.
package quote

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

// Amount is an integer count of the smallest unit of Asset (sats for BTC,
// micro units for a 6 decimal stablecoin). Money never floats.
type Amount struct {
	Value int64  `json:"value"`
	Asset string `json:"asset"`
}

func (a Amount) Valid() bool {
	return a.Value > 0 && strings.TrimSpace(a.Asset) != ""
}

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
	Rail            string    `json:"rail"`
	Scheme          string    `json:"scheme"`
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

// CheckedTrueTotalSats returns the true total and refuses on overflow or on
// any negative component. This is the number payment paths should use.
func (q Quote) CheckedTrueTotalSats() (int64, error) {
	parts := []struct {
		name  string
		value int64
	}{
		{"price", q.PriceSats},
		{"routing fee", q.RoutingFeeSats},
		{"facilitator fee", q.FacilitatorSats},
		{"protocol fee", q.ProtocolFeeSats},
	}
	var total int64
	for _, part := range parts {
		if part.value < 0 {
			return 0, fmt.Errorf("quote %s must not be negative", part.name)
		}
		if part.value > math.MaxInt64-total {
			return 0, errors.New("quote true total overflows int64")
		}
		total += part.value
	}
	return total, nil
}

// TrueTotalSats is the only number rails are compared by. It saturates at
// the int64 ceiling on overflow or negative components, so a broken quote
// sorts last and exceeds every payable cap instead of wrapping to a small
// or negative total that could slip past a budget check. Callers that move
// money should use CheckedTrueTotalSats and refuse on error.
func (q Quote) TrueTotalSats() int64 {
	total, err := q.CheckedTrueTotalSats()
	if err != nil {
		return math.MaxInt64
	}
	return total
}

func blank(s string) bool { return strings.TrimSpace(s) == "" }

func validChallengeRef(ref string) bool {
	if len(ref) != 64 {
		return false
	}
	raw, err := hex.DecodeString(ref)
	return err == nil && len(raw) == 32 && ref == strings.ToLower(ref)
}

// Validate refuses unbounded, unclear, or expired offers before payment.
func (q Quote) Validate(now time.Time) error {
	if blank(q.Rail) || blank(q.Scheme) || blank(q.Network) {
		return errors.New("quote missing rail, scheme, or network")
	}
	if !q.Price.Valid() || q.PriceSats <= 0 {
		return errors.New("quote price must be positive")
	}
	if blank(q.Resource.Merchant) && blank(q.Resource.URL) {
		return errors.New("quote resource unclear, merchant or url required")
	}
	if blank(q.PayTo) {
		return errors.New("quote recipient unclear")
	}
	if !validChallengeRef(q.ChallengeRef) {
		return errors.New("quote challenge reference must be a sha256 hex hash")
	}
	if q.CredentialTTL < 0 {
		return errors.New("quote credential ttl must not be negative")
	}
	if q.CallAllowance < 0 {
		return errors.New("quote call allowance must not be negative")
	}
	if blank(q.RateSource) != q.RateTime.IsZero() {
		return errors.New("quote rate source and rate time must appear together")
	}
	total, err := q.CheckedTrueTotalSats()
	if err != nil {
		return err
	}
	if q.MaxPayableSats <= 0 || total > q.MaxPayableSats {
		return fmt.Errorf("quote true total %d exceeds max payable %d", total, q.MaxPayableSats)
	}
	// A zero expiry means the rail gave no expiry, as LNURL pay requests do.
	// Any stated expiry is a hard wall: at the expiry instant the quote is
	// already refused.
	if !q.ExpiresAt.IsZero() && !now.Before(q.ExpiresAt) {
		return errors.New("quote expired")
	}
	return nil
}

// Hash binds budget approval, payment, and receipt to these exact terms.
// Times are normalized to UTC so the same terms hash alike regardless of
// the location attached to the time values.
func (q Quote) Hash() string {
	normalized := q
	normalized.ExpiresAt = q.ExpiresAt.UTC()
	normalized.RateTime = q.RateTime.UTC()
	raw, _ := json.Marshal(normalized)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// ChallengeHash fingerprints a raw 402 challenge header or body.
func ChallengeHash(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}
