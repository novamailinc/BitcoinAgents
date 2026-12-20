// Package x402 pays x402 challenges: a signed payment payload attached
// to one request, settled through a facilitator. Exact scheme first.
// Upto is refused unless a hard authorized ceiling is configured.
package x402

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strings"
	"sync"
	"time"

	"github.com/novamailinc/bitcoinagents/agentpay/adapter"
	"github.com/novamailinc/bitcoinagents/agentpay/quote"
)

// Requirement is one entry of the x402 accepts array. Version 1 carries
// the amount in MaxAmountRequired, version 2 carries it in Amount.
// Extra values are kept raw so facilitator fields survive a round trip
// byte for byte.
type Requirement struct {
	Scheme            string                     `json:"scheme"`
	Network           string                     `json:"network"`
	MaxAmountRequired string                     `json:"maxAmountRequired,omitempty"`
	Amount            string                     `json:"amount,omitempty"`
	Resource          string                     `json:"resource,omitempty"`
	Description       string                     `json:"description,omitempty"`
	MimeType          string                     `json:"mimeType,omitempty"`
	PayTo             string                     `json:"payTo"`
	Asset             string                     `json:"asset"`
	MaxTimeoutSeconds int                        `json:"maxTimeoutSeconds,omitempty"`
	Extra             map[string]json.RawMessage `json:"extra,omitempty"`
}

// AmountString returns the required amount in token base units from
// whichever field the challenge version used.
func (r Requirement) AmountString() string {
	if r.MaxAmountRequired != "" {
		return r.MaxAmountRequired
	}
	return r.Amount
}

// TokenNameVersion reads the EIP 712 domain name and version the
// challenge declares in its extra field, when present.
func (r Requirement) TokenNameVersion() (name, version string) {
	read := func(key string) string {
		raw, ok := r.Extra[key]
		if !ok {
			return ""
		}
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return ""
		}
		return s
	}
	return read("name"), read("version")
}

// Challenge is the x402 payment required response body.
type Challenge struct {
	X402Version int           `json:"x402Version"`
	Accepts     []Requirement `json:"accepts"`
	Error       string        `json:"error,omitempty"`
}

// Signer signs a payment payload for one requirement and returns the
// payment header value. Signing keys never leave the vault.
type Signer interface {
	SignPayload(ctx context.Context, req Requirement) (header string, err error)
}

// Facilitator verifies and settles signed payloads.
type Facilitator interface {
	Settle(ctx context.Context, header string, req Requirement) (settlementRef string, facilitatorFeeSats int64, err error)
}

// HeaderVerifier is the optional read only check a facilitator may
// offer. When present the adapter verifies before settling, so a
// payment the facilitator would refuse is never submitted.
type HeaderVerifier interface {
	VerifyHeader(ctx context.Context, header string, req Requirement) (VerifyResponse, error)
}

type pendingEntry struct {
	req       Requirement
	expiresAt time.Time
}

// Adapter pays x402 challenges. Pending challenges live on the adapter
// instance, bounded in count and lifetime, and each one can be executed
// at most once. The zero value works once Sign and Facilitate are set.
// An Adapter must not be copied after first use.
type Adapter struct {
	Sign               Signer
	Facilitate         Facilitator
	Networks           map[string]bool // networks this agent can pay
	Asset              string          // asset symbol, for example USDC
	SatsPerUnit        int64           // sats per whole asset unit at quote time
	AssetDecimals      int             // decimals of the asset smallest unit
	RateSource         string
	UptoCeilingSat     int64 // 0 refuses upto scheme
	FacilitatorEstSats int64 // facilitator fee estimate included in quote
	PendingCapacity    int   // 0 means the default bound
	PendingTTL         time.Duration
	Now                func() time.Time

	mu           sync.Mutex
	pending      map[string]pendingEntry
	pendingOrder []string
}

func (a *Adapter) Rail() string { return "x402" }

func (a *Adapter) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *Adapter) pendingCapacity() int {
	if a.PendingCapacity > 0 {
		return a.PendingCapacity
	}
	return 256
}

// evictExpiredLocked drops every pending challenge past its expiry.
// Callers hold a.mu.
func (a *Adapter) evictExpiredLocked(now time.Time) {
	kept := a.pendingOrder[:0]
	for _, ref := range a.pendingOrder {
		entry, ok := a.pending[ref]
		if !ok {
			continue
		}
		if !now.Before(entry.expiresAt) {
			delete(a.pending, ref)
			continue
		}
		kept = append(kept, ref)
	}
	a.pendingOrder = kept
}

func (a *Adapter) storePending(ref string, req Requirement, expiresAt time.Time) {
	now := a.now()
	if a.PendingTTL > 0 {
		if capAt := now.Add(a.PendingTTL); capAt.Before(expiresAt) {
			expiresAt = capAt
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pending == nil {
		a.pending = map[string]pendingEntry{}
	}
	a.evictExpiredLocked(now)
	if _, exists := a.pending[ref]; exists {
		for i, existing := range a.pendingOrder {
			if existing == ref {
				a.pendingOrder = append(a.pendingOrder[:i], a.pendingOrder[i+1:]...)
				break
			}
		}
	}
	a.pending[ref] = pendingEntry{req: req, expiresAt: expiresAt}
	a.pendingOrder = append(a.pendingOrder, ref)
	for len(a.pendingOrder) > a.pendingCapacity() {
		oldest := a.pendingOrder[0]
		a.pendingOrder = a.pendingOrder[1:]
		delete(a.pending, oldest)
	}
}

// consumePending removes one pending challenge and returns it. Removal
// happens before any signing or settlement, so concurrent or repeated
// Execute calls for one quote can pay at most once, even when the first
// attempt ends with an unknown settlement outcome.
func (a *Adapter) consumePending(ref string) (Requirement, error) {
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	entry, ok := a.pending[ref]
	if !ok {
		return Requirement{}, errors.New("x402 challenge not found or already consumed, parse first")
	}
	delete(a.pending, ref)
	for i, existing := range a.pendingOrder {
		if existing == ref {
			a.pendingOrder = append(a.pendingOrder[:i], a.pendingOrder[i+1:]...)
			break
		}
	}
	if !now.Before(entry.expiresAt) {
		return Requirement{}, errors.New("x402 challenge expired, parse a fresh challenge")
	}
	return entry.req, nil
}

// PendingCount reports how many unexpired challenges this adapter holds.
func (a *Adapter) PendingCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.evictExpiredLocked(a.now())
	return len(a.pending)
}

// ParseChallenge reads the x402 JSON body into quotes.
func (a *Adapter) ParseChallenge(raw string, resource quote.Resource) ([]quote.Quote, error) {
	var ch Challenge
	if err := json.Unmarshal([]byte(raw), &ch); err != nil {
		return nil, fmt.Errorf("not an x402 challenge: %w", err)
	}
	if len(ch.Accepts) == 0 {
		return nil, errors.New("x402 challenge has no accepts")
	}
	now := a.now()
	var quotes []quote.Quote
	for _, req := range ch.Accepts {
		if len(a.Networks) > 0 && !a.Networks[req.Network] {
			continue
		}
		amountBig, ok := new(big.Int).SetString(strings.TrimSpace(req.AmountString()), 10)
		if !ok || amountBig.Sign() <= 0 || !amountBig.IsInt64() {
			continue
		}
		amount := amountBig.Int64()
		priceSats := a.toSats(amount)
		if priceSats <= 0 {
			continue
		}
		maxPayable := priceSats + priceSats/10 + 1000
		if maxPayable < priceSats {
			maxPayable = math.MaxInt64
		}
		switch req.Scheme {
		case "exact":
		case "upto":
			if a.UptoCeilingSat <= 0 {
				continue // unbounded schemes stay disabled
			}
			maxPayable = a.UptoCeilingSat
			if priceSats > maxPayable {
				continue
			}
		default:
			continue
		}
		expires := now.Add(5 * time.Minute)
		if req.MaxTimeoutSeconds > 0 {
			expires = now.Add(time.Duration(req.MaxTimeoutSeconds) * time.Second)
		}
		q := quote.Quote{
			Rail:            "x402",
			Scheme:          req.Scheme,
			Network:         req.Network,
			Resource:        resource,
			Price:           quote.Amount{Value: amount, Asset: a.Asset},
			PriceSats:       priceSats,
			FacilitatorSats: a.FacilitatorEstSats,
			RateSource:      a.RateSource,
			RateTime:        now,
			PayTo:           req.PayTo,
			ExpiresAt:       expires,
			ChallengeRef: quote.ChallengeHash(strings.Join([]string{
				raw, req.Network, req.Scheme, req.PayTo, req.Asset, req.AmountString(),
			}, "|")),
			MaxPayableSats: maxPayable,
		}
		a.storePending(q.ChallengeRef, req, expires)
		quotes = append(quotes, q)
	}
	if len(quotes) == 0 {
		return nil, errors.New("no x402 requirement this agent can pay")
	}
	return quotes, nil
}

// toSats converts token base units to sats with exact integer math. A
// result that cannot fit in int64 returns 0, which the caller treats as
// unpayable rather than quoting a wrapped price.
func (a *Adapter) toSats(smallest int64) int64 {
	if a.SatsPerUnit <= 0 || smallest <= 0 {
		return 0
	}
	if a.AssetDecimals < 0 || a.AssetDecimals > 36 {
		return 0
	}
	div := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(a.AssetDecimals)), nil)
	sats := new(big.Int).Mul(big.NewInt(smallest), big.NewInt(a.SatsPerUnit))
	sats.Quo(sats, div)
	if !sats.IsInt64() {
		return 0
	}
	out := sats.Int64()
	if out == 0 {
		out = 1 // never quote a real price as free
	}
	return out
}

// Execute signs the payload, verifies when the facilitator offers a
// read only check, then settles. The pending challenge is consumed
// first and is never restored, so one quote pays at most once.
func (a *Adapter) Execute(ctx context.Context, q quote.Quote, idempotencyKey string) (adapter.Proof, error) {
	if a.Sign == nil || a.Facilitate == nil {
		return adapter.Proof{}, errors.New("x402 adapter needs signer and facilitator")
	}
	req, err := a.consumePending(q.ChallengeRef)
	if err != nil {
		return adapter.Proof{}, err
	}
	header, err := a.Sign.SignPayload(ctx, req)
	if err != nil {
		return adapter.Proof{}, fmt.Errorf("sign payload: %w", err)
	}
	if verifier, ok := a.Facilitate.(HeaderVerifier); ok {
		verdict, err := verifier.VerifyHeader(ctx, header, req)
		if err != nil {
			return adapter.Proof{}, fmt.Errorf("facilitator verify: %w", err)
		}
		if !verdict.IsValid {
			reason := verdict.InvalidReason
			if reason == "" {
				reason = "no reason given"
			}
			if verdict.InvalidMessage != "" {
				reason = reason + ": " + verdict.InvalidMessage
			}
			return adapter.Proof{}, fmt.Errorf("facilitator refused payment before settlement: %s", reason)
		}
	}
	ref, facilitatorFee, err := a.Facilitate.Settle(ctx, header, req)
	if err != nil {
		return adapter.Proof{}, fmt.Errorf("facilitator settle: %w", err)
	}
	if ref == "" {
		return adapter.Proof{}, errors.New("facilitator returned no settlement reference")
	}
	return adapter.Proof{
		Rail:            "x402",
		PaymentRef:      ref,
		ProofHash:       quote.ChallengeHash(header),
		PaidSats:        q.PriceSats,
		FacilitatorSats: facilitatorFee,
		AuthHeader:      header,
	}, nil
}

func (a *Adapter) VerifyProof(q quote.Quote, p adapter.Proof) error {
	if p.Rail != "x402" || p.PaymentRef == "" || p.PaidSats != q.PriceSats {
		return errors.New("x402 proof does not match quote")
	}
	return nil
}
