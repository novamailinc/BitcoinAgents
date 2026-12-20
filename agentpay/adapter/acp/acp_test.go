package acp

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/novamailinc/bitcoinagents/agentpay/quote"
)

var testNow = time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

func fixedNow() time.Time { return testNow }

type fakeTokens struct {
	token string
	err   error
	calls atomic.Int64
}

func (f *fakeTokens) MintToken(ctx context.Context, co Checkout) (string, error) {
	f.calls.Add(1)
	if f.err != nil {
		return "", f.err
	}
	return f.token, nil
}

type fakeScopedTokens struct {
	tok   DelegatedToken
	err   error
	calls atomic.Int64
}

func (f *fakeScopedTokens) MintToken(ctx context.Context, co Checkout) (string, error) {
	tok, err := f.MintScopedToken(ctx, co)
	return tok.Value, err
}

func (f *fakeScopedTokens) MintScopedToken(ctx context.Context, co Checkout) (DelegatedToken, error) {
	f.calls.Add(1)
	if f.err != nil {
		return DelegatedToken{}, f.err
	}
	return f.tok, nil
}

type fakeCompleter struct {
	orderRef string
	feeSats  int64
	err      error
	calls    atomic.Int64
	lastKey  atomic.Value
}

func (f *fakeCompleter) Complete(ctx context.Context, co Checkout, token string) (string, int64, error) {
	f.calls.Add(1)
	return f.orderRef, f.feeSats, f.err
}

func (f *fakeCompleter) CompleteIdempotent(ctx context.Context, co Checkout, token string, key string) (string, int64, error) {
	f.lastKey.Store(key)
	return f.Complete(ctx, co, token)
}

func newTestAdapter(tokens TokenProvider, completer Completer) *Adapter {
	return &Adapter{
		Tokens: tokens, Complete: completer,
		SatsPerUnit: 2000, Decimals: 2, FeeEstSats: 3, Now: fixedNow,
	}
}

func checkoutJSON(id string, totalMinor int64) string {
	return fmt.Sprintf(`{"id":%q,"merchant":"merchant_one","total_minor":%d,"currency":"USD","status":"ready_for_payment"}`, id, totalMinor)
}

func mustParse(t *testing.T, a *Adapter, raw string) quote.Quote {
	t.Helper()
	quotes, err := a.ParseChallenge(raw, quote.Resource{Merchant: "merchant_one", URL: "https://example.invalid/item", Method: "GET"})
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if len(quotes) != 1 {
		t.Fatalf("want one quote, got %d", len(quotes))
	}
	return quotes[0]
}

func TestParseAndExecuteHappyPath(t *testing.T) {
	completer := &fakeCompleter{orderRef: "order_1", feeSats: 3}
	a := newTestAdapter(&fakeTokens{token: "spt_test_1"}, completer)
	q := mustParse(t, a, checkoutJSON("co_1", 500))
	if q.PriceSats != 10000 {
		t.Fatalf("price sats want 10000 got %d", q.PriceSats)
	}
	proof, err := a.Execute(context.Background(), q, "router_key_1")
	if err != nil {
		t.Fatalf("execute failed: %v", err)
	}
	if proof.PaymentRef != "order_1" || proof.PaidSats != 10000 || proof.FacilitatorSats != 3 {
		t.Fatalf("unexpected proof %+v", proof)
	}
	if proof.ProofHash == "" || strings.Contains(proof.ProofHash, "spt_test_1") {
		t.Fatalf("proof must carry only a token hash, got %q", proof.ProofHash)
	}
	if got := completer.lastKey.Load(); got != "router_key_1" {
		t.Fatalf("idempotency key not forwarded, got %v", got)
	}
	if err := a.VerifyProof(q, proof); err != nil {
		t.Fatalf("verify proof failed: %v", err)
	}
}

func TestExecuteSingleUse(t *testing.T) {
	completer := &fakeCompleter{orderRef: "order_1"}
	a := newTestAdapter(&fakeTokens{token: "spt_test_1"}, completer)
	q := mustParse(t, a, checkoutJSON("co_1", 500))
	if _, err := a.Execute(context.Background(), q, "key_1"); err != nil {
		t.Fatalf("first execute failed: %v", err)
	}
	if _, err := a.Execute(context.Background(), q, "key_1"); err == nil {
		t.Fatal("second execute of the same quote must be refused")
	}
	if completer.calls.Load() != 1 {
		t.Fatalf("completer called %d times, want 1", completer.calls.Load())
	}
}

func TestExecuteConcurrentSingleWinner(t *testing.T) {
	completer := &fakeCompleter{orderRef: "order_1"}
	a := newTestAdapter(&fakeTokens{token: "spt_test_1"}, completer)
	q := mustParse(t, a, checkoutJSON("co_1", 500))
	var wg sync.WaitGroup
	var successes atomic.Int64
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := a.Execute(context.Background(), q, "key_1"); err == nil {
				successes.Add(1)
			}
		}()
	}
	wg.Wait()
	if successes.Load() != 1 {
		t.Fatalf("concurrent executes succeeded %d times, want exactly 1", successes.Load())
	}
}

func TestPendingStorePerInstance(t *testing.T) {
	a := newTestAdapter(&fakeTokens{token: "spt_test_1"}, &fakeCompleter{orderRef: "order_1"})
	b := newTestAdapter(&fakeTokens{token: "spt_test_1"}, &fakeCompleter{orderRef: "order_1"})
	q := mustParse(t, a, checkoutJSON("co_1", 500))
	if _, err := b.Execute(context.Background(), q, "key_1"); err == nil {
		t.Fatal("a checkout parsed on one adapter must not execute on another")
	}
	if _, err := a.Execute(context.Background(), q, "key_1"); err != nil {
		t.Fatalf("owning adapter execute failed: %v", err)
	}
}

func TestPendingStoreBoundedAndEvictsOldest(t *testing.T) {
	a := newTestAdapter(&fakeTokens{token: "spt_test_1"}, &fakeCompleter{orderRef: "order_1"})
	a.MaxPending = 3
	quotes := make([]quote.Quote, 0, 5)
	for i := 0; i < 5; i++ {
		quotes = append(quotes, mustParse(t, a, checkoutJSON(fmt.Sprintf("co_%d", i), 500)))
	}
	if got := a.store().len(); got != 3 {
		t.Fatalf("pending store holds %d entries, want bound 3", got)
	}
	if _, err := a.Execute(context.Background(), quotes[0], "key_1"); err == nil {
		t.Fatal("oldest checkout should have been evicted")
	}
	if _, err := a.Execute(context.Background(), quotes[4], "key_1"); err != nil {
		t.Fatalf("newest checkout should still execute: %v", err)
	}
}

func TestPendingStoreEvictsExpired(t *testing.T) {
	now := testNow
	a := newTestAdapter(&fakeTokens{token: "spt_test_1"}, &fakeCompleter{orderRef: "order_1"})
	a.Now = func() time.Time { return now }
	a.MaxPending = 2
	stale := mustParse(t, a, checkoutJSON("co_stale", 500))
	now = now.Add(16 * time.Minute)
	mustParse(t, a, checkoutJSON("co_fresh_1", 500))
	mustParse(t, a, checkoutJSON("co_fresh_2", 500))
	if got := a.store().len(); got != 2 {
		t.Fatalf("pending store holds %d entries, want 2 after expiry eviction", got)
	}
	if _, err := a.Execute(context.Background(), stale, "key_1"); err == nil {
		t.Fatal("expired checkout must not execute")
	}
}

func TestParseRefusals(t *testing.T) {
	cases := []struct {
		name   string
		raw    string
		mutate func(*Adapter)
	}{
		{"completed status", `{"id":"co_1","merchant":"merchant_one","total_minor":500,"currency":"USD","status":"completed"}`, nil},
		{"canceled status", `{"id":"co_1","merchant":"merchant_one","total_minor":500,"currency":"USD","status":"canceled"}`, nil},
		{"expired status", `{"id":"co_1","merchant":"merchant_one","total_minor":500,"currency":"USD","status":"expired"}`, nil},
		{"unknown status", `{"id":"co_1","merchant":"merchant_one","total_minor":500,"currency":"USD","status":"requires_action"}`, nil},
		{"zero total", checkoutJSON("co_1", 0), nil},
		{"negative total", checkoutJSON("co_1", -5), nil},
		{"below minimum bound", checkoutJSON("co_1", 50), func(a *Adapter) { a.MinTotalMinor = 100 }},
		{"above maximum bound", checkoutJSON("co_1", 500), func(a *Adapter) { a.MaxTotalMinor = 100 }},
		{"currency not allowlisted", checkoutJSON("co_1", 500), func(a *Adapter) { a.AllowedCurrencies = []string{"EUR"} }},
		{"currency malformed", `{"id":"co_1","merchant":"merchant_one","total_minor":500,"currency":"US","status":"ready_for_payment"}`, nil},
		{"missing merchant", `{"id":"co_1","total_minor":500,"currency":"USD","status":"ready_for_payment"}`, nil},
		{"merchant whitespace", `{"id":"co_1","merchant":" merchant_one","total_minor":500,"currency":"USD","status":"ready_for_payment"}`, nil},
		{"trailing data", checkoutJSON("co_1", 500) + `{"extra":true}`, nil},
		{"not json", `hello`, nil},
		{"bad expiry", `{"id":"co_1","merchant":"merchant_one","total_minor":500,"currency":"USD","status":"ready_for_payment","expires_at":"soon"}`, nil},
		{"past expiry", `{"id":"co_1","merchant":"merchant_one","total_minor":500,"currency":"USD","status":"ready_for_payment","expires_at":"2026-12-19T11:00:00Z"}`, nil},
		{"far future expiry", `{"id":"co_1","merchant":"merchant_one","total_minor":500,"currency":"USD","status":"ready_for_payment","expires_at":"2027-12-19T12:00:00Z"}`, nil},
		{"negative fee estimate", checkoutJSON("co_1", 500), func(a *Adapter) { a.FeeEstSats = -1 }},
		{"rate missing", checkoutJSON("co_1", 500), func(a *Adapter) { a.SatsPerUnit = 0 }},
		{"decimals out of range", checkoutJSON("co_1", 500), func(a *Adapter) { a.Decimals = 99 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := newTestAdapter(&fakeTokens{token: "spt_test_1"}, &fakeCompleter{orderRef: "order_1"})
			if tc.mutate != nil {
				tc.mutate(a)
			}
			if _, err := a.ParseChallenge(tc.raw, quote.Resource{}); err == nil {
				t.Fatalf("parse of %s must be refused", tc.name)
			}
		})
	}
}

func TestParseNormalizesCurrencyAndAllowlist(t *testing.T) {
	a := newTestAdapter(&fakeTokens{token: "spt_test_1"}, &fakeCompleter{orderRef: "order_1"})
	a.AllowedCurrencies = []string{"usd"}
	q := mustParse(t, a, `{"id":"co_1","merchant":"merchant_one","total_minor":500,"currency":"usd","status":"ready_for_payment"}`)
	if q.Price.Asset != "USD" {
		t.Fatalf("currency want USD got %q", q.Price.Asset)
	}
}

func TestToSatsRoundingAndOverflow(t *testing.T) {
	a := &Adapter{SatsPerUnit: 2000, Decimals: 2}
	got, err := a.toSats(1)
	if err != nil || got != 20 {
		t.Fatalf("toSats(1) want 20 got %d err %v", got, err)
	}
	a = &Adapter{SatsPerUnit: 3, Decimals: 2}
	got, err = a.toSats(1)
	if err != nil || got != 1 {
		t.Fatalf("toSats must round up to 1, got %d err %v", got, err)
	}
	a = &Adapter{SatsPerUnit: math.MaxInt64, Decimals: 0}
	if _, err := a.toSats(2); err == nil {
		t.Fatal("overflowing conversion must be refused")
	}
	a = &Adapter{SatsPerUnit: math.MaxInt64, Decimals: 18}
	got, err = a.toSats(1000000000000)
	if err != nil || got <= 0 {
		t.Fatalf("large but valid conversion failed: %d err %v", got, err)
	}
}

func TestExecuteQuoteTamperRefused(t *testing.T) {
	completer := &fakeCompleter{orderRef: "order_1"}
	a := newTestAdapter(&fakeTokens{token: "spt_test_1"}, completer)
	q := mustParse(t, a, checkoutJSON("co_1", 500))
	q.PriceSats = 1
	if _, err := a.Execute(context.Background(), q, "key_1"); err == nil {
		t.Fatal("tampered quote price must be refused")
	}
	if completer.calls.Load() != 0 {
		t.Fatal("completer must not run for a tampered quote")
	}
}

func TestScopedTokenBindingChecks(t *testing.T) {
	base := DelegatedToken{
		Value: "spt_test_1", Merchant: "merchant_one", TotalMinor: 500,
		Currency: "USD", ExpiresAt: testNow.Add(10 * time.Minute),
	}
	cases := []struct {
		name   string
		mutate func(*DelegatedToken)
	}{
		{"wrong merchant", func(tok *DelegatedToken) { tok.Merchant = "merchant_two" }},
		{"wrong amount", func(tok *DelegatedToken) { tok.TotalMinor = 501 }},
		{"wrong currency", func(tok *DelegatedToken) { tok.Currency = "EUR" }},
		{"expired", func(tok *DelegatedToken) { tok.ExpiresAt = testNow.Add(-time.Minute) }},
		{"no expiry", func(tok *DelegatedToken) { tok.ExpiresAt = time.Time{} }},
		{"lifetime too long", func(tok *DelegatedToken) { tok.ExpiresAt = testNow.Add(2 * time.Hour) }},
		{"empty value", func(tok *DelegatedToken) { tok.Value = "" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tok := base
			tc.mutate(&tok)
			completer := &fakeCompleter{orderRef: "order_1"}
			a := newTestAdapter(&fakeScopedTokens{tok: tok}, completer)
			q := mustParse(t, a, checkoutJSON("co_1", 500))
			_, err := a.Execute(context.Background(), q, "key_1")
			if err == nil {
				t.Fatalf("token with %s must be refused", tc.name)
			}
			if strings.Contains(err.Error(), "spt_test_1") {
				t.Fatalf("error must never contain the token value: %v", err)
			}
			if completer.calls.Load() != 0 {
				t.Fatal("completer must not run when the token binding fails")
			}
		})
	}
}

func TestExecuteFeeBeyondMaxPayableRefused(t *testing.T) {
	a := newTestAdapter(&fakeTokens{token: "spt_test_1"}, &fakeCompleter{orderRef: "order_1", feeSats: 100000000})
	q := mustParse(t, a, checkoutJSON("co_1", 500))
	if _, err := a.Execute(context.Background(), q, "key_1"); err == nil {
		t.Fatal("fee beyond max payable must be refused")
	}
}

func TestExecuteMissingWiringKeepsCheckout(t *testing.T) {
	a := &Adapter{SatsPerUnit: 2000, Decimals: 2, Now: fixedNow}
	q := mustParse(t, a, checkoutJSON("co_1", 500))
	if _, err := a.Execute(context.Background(), q, "key_1"); err == nil {
		t.Fatal("execute without wiring must fail")
	}
	a.Tokens = &fakeTokens{token: "spt_test_1"}
	a.Complete = &fakeCompleter{orderRef: "order_1"}
	if _, err := a.Execute(context.Background(), q, "key_1"); err != nil {
		t.Fatalf("checkout should survive a wiring error: %v", err)
	}
}

func TestVerifyProofRefusals(t *testing.T) {
	a := newTestAdapter(&fakeTokens{token: "spt_test_1"}, &fakeCompleter{orderRef: "order_1"})
	q := mustParse(t, a, checkoutJSON("co_1", 500))
	proof, err := a.Execute(context.Background(), q, "key_1")
	if err != nil {
		t.Fatalf("execute failed: %v", err)
	}
	bad := proof
	bad.PaidSats++
	if err := a.VerifyProof(q, bad); err == nil {
		t.Fatal("proof with wrong paid sats must be refused")
	}
	bad = proof
	bad.ProofHash = ""
	if err := a.VerifyProof(q, bad); err == nil {
		t.Fatal("proof without a hash must be refused")
	}
	if !errors.Is(ErrMissingCredential, ErrMissingCredential) {
		t.Fatal("sentinel sanity")
	}
}
