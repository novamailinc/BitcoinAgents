package quote_test

import (
	"math"
	"testing"
	"time"

	"github.com/novamailinc/bitcoinagents/agentpay/quote"
)

func validQuote() quote.Quote {
	return quote.Quote{
		Rail: "l402", Scheme: "invoice", Network: "regtest",
		Resource:        quote.Resource{Merchant: "m", URL: "https://example.com/paid", Method: "GET"},
		Price:           quote.Amount{Value: 1000, Asset: "BTC"},
		PriceSats:       1000,
		RoutingFeeSats:  2,
		ProtocolFeeSats: 10,
		PayTo:           "merchant",
		ExpiresAt:       time.Now().Add(time.Hour),
		ChallengeRef:    quote.ChallengeHash("challenge"),
		MaxPayableSats:  2000,
	}
}

func TestValidQuotePassesAndTotals(t *testing.T) {
	q := validQuote()
	if err := q.Validate(time.Now()); err != nil {
		t.Fatal(err)
	}
	if q.TrueTotalSats() != 1012 {
		t.Fatalf("true total %d, want 1012", q.TrueTotalSats())
	}
	checked, err := q.CheckedTrueTotalSats()
	if err != nil || checked != 1012 {
		t.Fatalf("checked total %d err %v", checked, err)
	}
}

func TestValidateRefusals(t *testing.T) {
	now := time.Now()
	cases := map[string]func(*quote.Quote){
		"blank rail":           func(q *quote.Quote) { q.Rail = "  " },
		"blank scheme":         func(q *quote.Quote) { q.Scheme = "" },
		"blank network":        func(q *quote.Quote) { q.Network = "" },
		"zero price":           func(q *quote.Quote) { q.PriceSats = 0 },
		"blank asset":          func(q *quote.Quote) { q.Price.Asset = " " },
		"no resource":          func(q *quote.Quote) { q.Resource = quote.Resource{} },
		"blank payee":          func(q *quote.Quote) { q.PayTo = " " },
		"missing challenge":    func(q *quote.Quote) { q.ChallengeRef = "" },
		"short challenge":      func(q *quote.Quote) { q.ChallengeRef = "abcd" },
		"non hex challenge":    func(q *quote.Quote) { q.ChallengeRef = string(make([]byte, 64)) },
		"negative routing":     func(q *quote.Quote) { q.RoutingFeeSats = -1 },
		"negative facilitator": func(q *quote.Quote) { q.FacilitatorSats = -5 },
		"negative protocol":    func(q *quote.Quote) { q.ProtocolFeeSats = -1 },
		"negative ttl":         func(q *quote.Quote) { q.CredentialTTL = -1 },
		"negative allowance":   func(q *quote.Quote) { q.CallAllowance = -1 },
		"rate source alone":    func(q *quote.Quote) { q.RateSource = "feed" },
		"rate time alone":      func(q *quote.Quote) { q.RateTime = now },
		"zero max payable":     func(q *quote.Quote) { q.MaxPayableSats = 0 },
		"total above cap":      func(q *quote.Quote) { q.MaxPayableSats = 1011 },
		"expired":              func(q *quote.Quote) { q.ExpiresAt = now.Add(-time.Second) },
		"expiry instant":       func(q *quote.Quote) { q.ExpiresAt = now },
	}
	for name, mutate := range cases {
		q := validQuote()
		mutate(&q)
		if err := q.Validate(now); err == nil {
			t.Fatalf("%s: expected refusal", name)
		}
	}
}

func TestZeroExpiryAllowedForRailsWithoutExpiry(t *testing.T) {
	q := validQuote()
	q.ExpiresAt = time.Time{}
	if err := q.Validate(time.Now()); err != nil {
		t.Fatal(err)
	}
}

func TestTrueTotalOverflowSaturatesAndValidateRefuses(t *testing.T) {
	q := validQuote()
	q.PriceSats = math.MaxInt64
	q.RoutingFeeSats = 1
	q.MaxPayableSats = math.MaxInt64
	if q.TrueTotalSats() != math.MaxInt64 {
		t.Fatalf("overflow total %d, want saturated ceiling", q.TrueTotalSats())
	}
	if _, err := q.CheckedTrueTotalSats(); err == nil {
		t.Fatal("expected overflow refusal")
	}
	if err := q.Validate(time.Now()); err == nil {
		t.Fatal("expected validate refusal on overflow")
	}
}

func TestTrueTotalNegativeComponentSaturates(t *testing.T) {
	q := validQuote()
	q.ProtocolFeeSats = -100000
	if q.TrueTotalSats() != math.MaxInt64 {
		t.Fatalf("negative component total %d, want saturated ceiling", q.TrueTotalSats())
	}
}

func TestHashBindsTermsAndNormalizesTimeZone(t *testing.T) {
	q := validQuote()
	zone := time.FixedZone("test", 3600)
	other := q
	other.ExpiresAt = q.ExpiresAt.In(zone)
	if q.Hash() != other.Hash() {
		t.Fatal("same instant in another zone must hash alike")
	}
	changed := q
	changed.ProtocolFeeSats++
	if q.Hash() == changed.Hash() {
		t.Fatal("changed fee must change the hash")
	}
	changed = q
	changed.PayTo = "someone else"
	if q.Hash() == changed.Hash() {
		t.Fatal("changed recipient must change the hash")
	}
}
