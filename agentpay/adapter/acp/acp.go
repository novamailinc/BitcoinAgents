// Package acp pays Agentic Commerce Protocol checkouts. The agent builds a
// checkout with the merchant and pays with a scoped delegated credential,
// limited to one merchant and one amount, single use. Card details never
// reach the agent.
//
// The adapter is ready for real credentials through HTTPCompleter and
// HTTPTokenProvider in this package. No merchant account or delegated token
// credential exists in this workspace yet, and the official protocol offers
// no public sandbox, so nothing here claims a live settlement. The exact
// gate is a merchant account with checkout completion access plus a
// delegated payment token credential from the payment provider, both
// supplied by the caller at runtime. Credentials are never hardcoded, never
// logged, and never written to disk by this package.
package acp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/novamailinc/bitcoinagents/agentpay/adapter"
	"github.com/novamailinc/bitcoinagents/agentpay/quote"
)

// Checkout statuses this adapter understands. Only StatusReadyForPayment is
// payable. A completed or canceled checkout must never be paid again.
const (
	StatusReadyForPayment = "ready_for_payment"
	StatusCompleted       = "completed"
	StatusCanceled        = "canceled"
	StatusCancelled       = "cancelled"
	StatusExpired         = "expired"
)

// Defaults applied when the matching Adapter field is left at its zero value.
const (
	DefaultMaxPending     = 1024
	DefaultMaxTotalMinor  = 1000000000000
	DefaultMaxCheckoutTTL = 24 * time.Hour
	DefaultQuoteTTL       = 15 * time.Minute
	DefaultTokenMaxTTL    = time.Hour
	maxCheckoutRawBytes   = 64 * 1024
	maxIdentifierBytes    = 256
	maxTokenBytes         = 8192
	maxOrderRefBytes      = 512
	maxDecimals           = 18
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
// The legacy shape returns only the token value, so the adapter cannot
// verify the binding itself. Prefer ScopedTokenProvider when the provider
// can echo the binding, which HTTPTokenProvider does.
type TokenProvider interface {
	MintToken(ctx context.Context, checkout Checkout) (token string, err error)
}

// DelegatedToken is a scoped single use token plus the binding the provider
// asserts for it. Value is a secret. It must never be logged or receipted
// raw. Only a hash of it may appear in a proof.
type DelegatedToken struct {
	Value      string
	Merchant   string
	TotalMinor int64
	Currency   string
	ExpiresAt  time.Time
}

// ScopedTokenProvider mints a token and reports its binding so the adapter
// can refuse a token bound to the wrong merchant, amount, or currency, or
// one that is already expired, before anything reaches the merchant.
type ScopedTokenProvider interface {
	MintScopedToken(ctx context.Context, checkout Checkout) (DelegatedToken, error)
}

// Completer submits the token to the merchant checkout endpoint.
type Completer interface {
	Complete(ctx context.Context, checkout Checkout, token string) (orderRef string, feeSats int64, err error)
}

// IdempotentCompleter is a Completer that also forwards the router
// idempotency key to the merchant, so a retry after an unknown outcome
// cannot create a second order. HTTPCompleter implements it and Execute
// prefers it whenever the completer offers it.
type IdempotentCompleter interface {
	CompleteIdempotent(ctx context.Context, checkout Checkout, token string, idempotencyKey string) (orderRef string, feeSats int64, err error)
}

// Adapter pays ACP checkouts. Build one Adapter per merchant configuration
// and reuse it. The pending checkout store lives on the instance, is safe
// for concurrent use, is bounded, evicts expired entries, and consumes each
// checkout exactly once at Execute time.
type Adapter struct {
	Tokens      TokenProvider
	Complete    Completer
	SatsPerUnit int64 // sats per whole currency unit at quote time
	Decimals    int   // decimal places between TotalMinor and a whole unit
	FeeEstSats  int64
	Now         func() time.Time

	// AllowedCurrencies, when nonempty, is the currency allowlist. Entries
	// are compared in uppercase. Empty means any well formed currency.
	AllowedCurrencies []string
	// MinTotalMinor and MaxTotalMinor bound the payable total in minor
	// units. Zero MaxTotalMinor uses DefaultMaxTotalMinor.
	MinTotalMinor int64
	MaxTotalMinor int64
	// MaxPending bounds stored checkouts awaiting Execute. Zero uses
	// DefaultMaxPending. When full, expired entries go first, then the
	// oldest entry.
	MaxPending int
	// QuoteTTL caps how long a quote stays payable when the checkout has
	// no expiry of its own, and caps a longer checkout expiry. Zero uses
	// DefaultQuoteTTL.
	QuoteTTL time.Duration
	// MaxCheckoutTTL refuses a checkout whose stated expiry is further
	// out than this, since a far future expiry signals bad merchant data.
	// Zero uses DefaultMaxCheckoutTTL.
	MaxCheckoutTTL time.Duration
	// TokenMaxTTL refuses a scoped token that lives longer than this.
	// Zero uses DefaultTokenMaxTTL.
	TokenMaxTTL time.Duration

	mu      sync.Mutex
	pending *pendingStore
}

func (a *Adapter) Rail() string { return "acp" }

func (a *Adapter) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *Adapter) maxPending() int {
	if a.MaxPending > 0 {
		return a.MaxPending
	}
	return DefaultMaxPending
}

func (a *Adapter) store() *pendingStore {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pending == nil {
		a.pending = newPendingStore(a.maxPending())
	}
	return a.pending
}

// pendingStore holds parsed checkouts awaiting Execute, keyed by challenge
// reference. Every entry is consumed at most once.
type pendingStore struct {
	mu      sync.Mutex
	max     int
	seq     uint64
	entries map[string]pendingEntry
}

type pendingEntry struct {
	checkout  Checkout
	expiresAt time.Time
	seq       uint64
}

func newPendingStore(max int) *pendingStore {
	if max <= 0 {
		max = DefaultMaxPending
	}
	return &pendingStore{max: max, entries: make(map[string]pendingEntry)}
}

func (s *pendingStore) put(ref string, co Checkout, expiresAt time.Time, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.evictExpiredLocked(now)
	if _, exists := s.entries[ref]; !exists {
		for len(s.entries) >= s.max {
			s.evictOldestLocked()
		}
	}
	s.seq++
	s.entries[ref] = pendingEntry{checkout: co, expiresAt: expiresAt, seq: s.seq}
}

// take removes and returns the entry for ref. A second take for the same
// ref always misses, which is what makes Execute single use even under
// concurrent calls with the same quote.
func (s *pendingStore) take(ref string) (pendingEntry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.entries[ref]
	if ok {
		delete(s.entries, ref)
	}
	return entry, ok
}

func (s *pendingStore) len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries)
}

func (s *pendingStore) evictExpiredLocked(now time.Time) {
	for ref, entry := range s.entries {
		if !now.Before(entry.expiresAt) {
			delete(s.entries, ref)
		}
	}
}

func (s *pendingStore) evictOldestLocked() {
	var oldestRef string
	var oldestSeq uint64
	for ref, entry := range s.entries {
		if oldestRef == "" || entry.seq < oldestSeq {
			oldestRef = ref
			oldestSeq = entry.seq
		}
	}
	if oldestRef != "" {
		delete(s.entries, oldestRef)
	}
}

// ParseChallenge reads an ACP checkout JSON ready for payment. Unknown JSON
// fields are tolerated for forward compatibility, but the payload must be a
// single JSON object within size bounds and every money field is validated.
func (a *Adapter) ParseChallenge(raw string, resource quote.Resource) ([]quote.Quote, error) {
	if len(raw) == 0 || len(raw) > maxCheckoutRawBytes {
		return nil, errors.New("acp checkout payload size out of bounds")
	}
	var co Checkout
	dec := json.NewDecoder(strings.NewReader(raw))
	if err := dec.Decode(&co); err != nil {
		return nil, fmt.Errorf("not an acp checkout: %w", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, errors.New("acp checkout payload has trailing data")
	}
	if err := a.validateCheckout(&co); err != nil {
		return nil, err
	}
	priceSats, err := a.toSats(co.TotalMinor)
	if err != nil {
		return nil, err
	}
	if priceSats <= 0 {
		return nil, errors.New("acp total converts to zero sats")
	}
	if a.FeeEstSats < 0 {
		return nil, errors.New("acp fee estimate must not be negative")
	}
	now := a.now()
	quoteTTL := a.QuoteTTL
	if quoteTTL <= 0 {
		quoteTTL = DefaultQuoteTTL
	}
	expires := now.Add(quoteTTL)
	if co.ExpiresAt != "" {
		t, err := time.Parse(time.RFC3339, co.ExpiresAt)
		if err != nil {
			return nil, errors.New("acp checkout expiry is not a valid timestamp")
		}
		maxTTL := a.MaxCheckoutTTL
		if maxTTL <= 0 {
			maxTTL = DefaultMaxCheckoutTTL
		}
		if t.After(now.Add(maxTTL)) {
			return nil, errors.New("acp checkout expiry is implausibly far in the future")
		}
		if t.Before(expires) {
			expires = t
		}
	}
	if !now.Before(expires) {
		return nil, errors.New("acp checkout expired")
	}
	maxPayable, err := maxPayableSats(priceSats, a.FeeEstSats)
	if err != nil {
		return nil, err
	}
	q := quote.Quote{
		Rail: "acp", Scheme: "checkout", Network: "delegated-token",
		Resource:  resource,
		Price:     quote.Amount{Value: co.TotalMinor, Asset: co.Currency},
		PriceSats: priceSats, FacilitatorSats: a.FeeEstSats,
		PayTo: co.Merchant, ExpiresAt: expires,
		ChallengeRef:   quote.ChallengeHash(raw),
		MaxPayableSats: maxPayable,
	}
	a.store().put(q.ChallengeRef, co, expires, now)
	return []quote.Quote{q}, nil
}

// validateCheckout checks identity, money bounds, currency, and status. It
// normalizes Currency to uppercase in place.
func (a *Adapter) validateCheckout(co *Checkout) error {
	if err := checkIdentifier("checkout id", co.ID); err != nil {
		return err
	}
	if err := checkIdentifier("merchant", co.Merchant); err != nil {
		return err
	}
	if co.TotalMinor <= 0 {
		return errors.New("acp checkout total must be positive")
	}
	minTotal := a.MinTotalMinor
	if minTotal < 0 {
		return errors.New("acp minimum total bound must not be negative")
	}
	if co.TotalMinor < minTotal {
		return fmt.Errorf("acp checkout total %d below minimum bound %d", co.TotalMinor, minTotal)
	}
	maxTotal := a.MaxTotalMinor
	if maxTotal <= 0 {
		maxTotal = DefaultMaxTotalMinor
	}
	if co.TotalMinor > maxTotal {
		return fmt.Errorf("acp checkout total %d above maximum bound %d", co.TotalMinor, maxTotal)
	}
	currency := strings.ToUpper(strings.TrimSpace(co.Currency))
	if len(currency) != 3 || !isUpperLetters(currency) {
		return errors.New("acp checkout currency must be a three letter code")
	}
	if len(a.AllowedCurrencies) > 0 {
		allowed := false
		for _, c := range a.AllowedCurrencies {
			if strings.ToUpper(strings.TrimSpace(c)) == currency {
				allowed = true
				break
			}
		}
		if !allowed {
			return fmt.Errorf("acp checkout currency %s is not on the allowlist", currency)
		}
	}
	co.Currency = currency
	switch co.Status {
	case "", StatusReadyForPayment:
		co.Status = StatusReadyForPayment
	default:
		return fmt.Errorf("acp checkout status %s not payable", co.Status)
	}
	return nil
}

func checkIdentifier(what, value string) error {
	if value == "" {
		return fmt.Errorf("acp %s is missing", what)
	}
	if len(value) > maxIdentifierBytes {
		return fmt.Errorf("acp %s exceeds size bound", what)
	}
	if value != strings.TrimSpace(value) {
		return fmt.Errorf("acp %s has surrounding whitespace", what)
	}
	for _, r := range value {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return fmt.Errorf("acp %s contains whitespace or control characters", what)
		}
	}
	return nil
}

func isUpperLetters(s string) bool {
	for _, r := range s {
		if r < 'A' || r > 'Z' {
			return false
		}
	}
	return true
}

// toSats converts minor units to sats with exact integer math, rounding up
// so the quoted price never understates the merchant total. It refuses any
// result that cannot fit in an int64 instead of overflowing silently.
func (a *Adapter) toSats(smallest int64) (int64, error) {
	if a.SatsPerUnit <= 0 {
		return 0, errors.New("acp sats per unit rate is not configured")
	}
	if a.Decimals < 0 || a.Decimals > maxDecimals {
		return 0, errors.New("acp decimals out of supported range")
	}
	if smallest <= 0 {
		return 0, errors.New("acp total must be positive")
	}
	num := new(big.Int).Mul(big.NewInt(smallest), big.NewInt(a.SatsPerUnit))
	div := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(a.Decimals)), nil)
	quo, rem := new(big.Int).QuoRem(num, div, new(big.Int))
	if rem.Sign() > 0 {
		quo.Add(quo, big.NewInt(1))
	}
	if !quo.IsInt64() {
		return 0, errors.New("acp total converts beyond the supported sats range")
	}
	return quo.Int64(), nil
}

// maxPayableSats is price plus fee estimate plus ten percent headroom plus
// a small fixed buffer, computed without overflow.
func maxPayableSats(priceSats, feeEstSats int64) (int64, error) {
	total := new(big.Int).SetInt64(priceSats)
	total.Add(total, big.NewInt(feeEstSats))
	total.Add(total, big.NewInt(priceSats/10))
	total.Add(total, big.NewInt(1000))
	if !total.IsInt64() || total.Int64() <= 0 {
		return 0, errors.New("acp max payable beyond the supported sats range")
	}
	return total.Int64(), nil
}

// Execute mints the scoped token and completes the checkout. The stored
// checkout is consumed before any money step, so the same quote can never
// execute twice, even concurrently and even after a failure. To retry after
// a failure, parse the checkout again and reuse the same idempotency key,
// which the merchant side deduplicates. The token value never appears in
// errors or in the proof. Only its hash is receipted.
func (a *Adapter) Execute(ctx context.Context, q quote.Quote, idempotencyKey string) (adapter.Proof, error) {
	if a.Tokens == nil || a.Complete == nil {
		return adapter.Proof{}, errors.New("acp adapter needs token provider and completer")
	}
	if q.Rail != "acp" {
		return adapter.Proof{}, errors.New("acp quote rail mismatch")
	}
	entry, ok := a.store().take(q.ChallengeRef)
	if !ok {
		return adapter.Proof{}, errors.New("acp checkout not found or already consumed, parse first")
	}
	co := entry.checkout
	now := a.now()
	if !now.Before(entry.expiresAt) {
		return adapter.Proof{}, errors.New("acp checkout expired before execution")
	}
	if co.Status != StatusReadyForPayment {
		return adapter.Proof{}, fmt.Errorf("acp checkout status %s not payable", co.Status)
	}
	if q.PayTo != co.Merchant || q.Price.Value != co.TotalMinor || q.Price.Asset != co.Currency {
		return adapter.Proof{}, errors.New("acp quote does not match the stored checkout")
	}
	priceSats, err := a.toSats(co.TotalMinor)
	if err != nil {
		return adapter.Proof{}, err
	}
	if q.PriceSats != priceSats {
		return adapter.Proof{}, errors.New("acp quote price does not match the stored checkout")
	}

	token, err := a.mint(ctx, co, now)
	if err != nil {
		return adapter.Proof{}, err
	}

	var orderRef string
	var feeSats int64
	if ic, ok := a.Complete.(IdempotentCompleter); ok {
		orderRef, feeSats, err = ic.CompleteIdempotent(ctx, co, token, idempotencyKey)
	} else {
		orderRef, feeSats, err = a.Complete.Complete(ctx, co, token)
	}
	if err != nil {
		return adapter.Proof{}, fmt.Errorf("acp complete checkout: %w", err)
	}
	if orderRef == "" || len(orderRef) > maxOrderRefBytes || strings.ContainsFunc(orderRef, unicode.IsControl) {
		return adapter.Proof{}, errors.New("acp merchant returned an unusable order reference")
	}
	if feeSats < 0 {
		return adapter.Proof{}, errors.New("acp merchant returned a negative fee")
	}
	if q.MaxPayableSats > 0 && feeSats > math.MaxInt64-q.PriceSats {
		return adapter.Proof{}, errors.New("acp merchant fee beyond the supported sats range")
	}
	if q.MaxPayableSats > 0 && q.PriceSats+feeSats > q.MaxPayableSats {
		return adapter.Proof{}, errors.New("acp merchant fee pushes the total beyond max payable")
	}
	return adapter.Proof{
		Rail: "acp", PaymentRef: orderRef,
		ProofHash:       quote.ChallengeHash(token),
		PaidSats:        q.PriceSats,
		FacilitatorSats: feeSats,
		AuthHeader:      orderRef,
	}, nil
}

// mint obtains a token and, for scoped providers, verifies the binding and
// expiry against this exact checkout before the token is used anywhere.
func (a *Adapter) mint(ctx context.Context, co Checkout, now time.Time) (string, error) {
	if scoped, ok := a.Tokens.(ScopedTokenProvider); ok {
		tok, err := scoped.MintScopedToken(ctx, co)
		if err != nil {
			return "", fmt.Errorf("acp mint token: %w", err)
		}
		if err := checkTokenValue(tok.Value); err != nil {
			return "", err
		}
		if tok.Merchant != co.Merchant {
			return "", errors.New("acp token is bound to a different merchant, refused")
		}
		if tok.TotalMinor != co.TotalMinor || strings.ToUpper(tok.Currency) != co.Currency {
			return "", errors.New("acp token is bound to a different amount, refused")
		}
		if tok.ExpiresAt.IsZero() || !now.Before(tok.ExpiresAt) {
			return "", errors.New("acp token is expired, refused")
		}
		maxTTL := a.TokenMaxTTL
		if maxTTL <= 0 {
			maxTTL = DefaultTokenMaxTTL
		}
		if tok.ExpiresAt.After(now.Add(maxTTL)) {
			return "", errors.New("acp token lifetime exceeds the configured bound, refused")
		}
		return tok.Value, nil
	}
	token, err := a.Tokens.MintToken(ctx, co)
	if err != nil {
		return "", fmt.Errorf("acp mint token: %w", err)
	}
	if err := checkTokenValue(token); err != nil {
		return "", err
	}
	return token, nil
}

func checkTokenValue(token string) error {
	if token == "" {
		return errors.New("acp token provider returned an empty token")
	}
	if len(token) > maxTokenBytes {
		return errors.New("acp token exceeds size bound")
	}
	if strings.ContainsFunc(token, func(r rune) bool {
		return unicode.IsControl(r) || unicode.IsSpace(r)
	}) {
		return errors.New("acp token contains whitespace or control characters")
	}
	return nil
}

func (a *Adapter) VerifyProof(q quote.Quote, p adapter.Proof) error {
	if p.Rail != "acp" || p.PaymentRef == "" || len(p.PaymentRef) > maxOrderRefBytes {
		return errors.New("acp proof does not match quote")
	}
	if p.PaidSats != q.PriceSats || p.FacilitatorSats < 0 || p.ProofHash == "" {
		return errors.New("acp proof does not match quote")
	}
	return nil
}

// decodeBoundedJSON decodes one JSON value from a bounded body and refuses
// trailing data. Used by the HTTP clients in this package.
func decodeBoundedJSON(body []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(out); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after JSON value")
	}
	return nil
}
