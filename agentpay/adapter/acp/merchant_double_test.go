package acp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/novamailinc/bitcoinagents/agentpay/quote"
)

// merchantDouble is a local stand in for both real endpoints: the delegated
// token provider that mints scoped single use tokens, and the merchant that
// completes a checkout only when the token binding matches its session.
// It is a test double, not a claim about any live merchant.
type merchantDouble struct {
	mu       sync.Mutex
	now      time.Time
	sessions map[string]Checkout
	tokens   map[string]*doubleToken
	orders   map[string]string // idempotency key to order reference
	seq      int

	mintCalls     int
	completeCalls int
	lastMintAuth  string
	lastCompAuth  string
	lastCompIdem  string

	// Knobs for failure injection.
	mintStatus          int
	mintMerchantEcho    string
	mintTotalEcho       *int64
	mintExpiryOverride  string
	mintOmitBindingEcho bool
	completeStatus      int
	completeRawBody     string
	completeDelay       time.Duration
}

type doubleToken struct {
	merchant   string
	totalMinor int64
	currency   string
	expiresAt  time.Time
	used       bool
}

func newMerchantDouble() *merchantDouble {
	return &merchantDouble{
		now:      testNow,
		sessions: make(map[string]Checkout),
		tokens:   make(map[string]*doubleToken),
		orders:   make(map[string]string),
	}
}

func (d *merchantDouble) addSession(co Checkout) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.sessions[co.ID] = co
}

func (d *merchantDouble) advance(delta time.Duration) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.now = d.now.Add(delta)
}

func (d *merchantDouble) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/delegated_payment_tokens", d.handleMint)
	mux.HandleFunc("/checkout_sessions/", d.handleComplete)
	return mux
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func (d *merchantDouble) handleMint(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var req struct {
		CheckoutID string `json:"checkout_id"`
		Merchant   string `json:"merchant"`
		TotalMinor int64  `json:"total_minor"`
		Currency   string `json:"currency"`
		SingleUse  bool   `json:"single_use"`
		ExpiresAt  string `json:"expires_at"`
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.mintCalls++
	d.lastMintAuth = r.Header.Get("Authorization")
	if d.mintStatus != 0 {
		writeJSON(w, d.mintStatus, map[string]any{"error": map[string]any{"code": "mint_refused"}})
		return
	}
	if err := json.Unmarshal(body, &req); err != nil || !req.SingleUse {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": map[string]any{"code": "bad_mint_request"}})
		return
	}
	expiry, err := time.Parse(time.RFC3339, req.ExpiresAt)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": map[string]any{"code": "bad_expiry"}})
		return
	}
	d.seq++
	value := fmt.Sprintf("spt_double_%d", d.seq)
	d.tokens[value] = &doubleToken{
		merchant: req.Merchant, totalMinor: req.TotalMinor,
		currency: req.Currency, expiresAt: expiry,
	}
	merchantEcho := req.Merchant
	if d.mintMerchantEcho != "" {
		merchantEcho = d.mintMerchantEcho
	}
	totalEcho := req.TotalMinor
	if d.mintTotalEcho != nil {
		totalEcho = *d.mintTotalEcho
	}
	expiryEcho := req.ExpiresAt
	if d.mintExpiryOverride != "" {
		expiryEcho = d.mintExpiryOverride
	}
	resp := map[string]any{"token": value, "expires_at": expiryEcho}
	if !d.mintOmitBindingEcho {
		resp["merchant"] = merchantEcho
		resp["total_minor"] = totalEcho
		resp["currency"] = req.Currency
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (d *merchantDouble) handleComplete(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) != 3 || parts[2] != "complete" {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": map[string]any{"code": "not_found"}})
		return
	}
	checkoutID := parts[1]
	body, _ := io.ReadAll(r.Body)
	var req struct {
		PaymentData struct {
			Token string `json:"token"`
		} `json:"payment_data"`
	}
	_ = json.Unmarshal(body, &req)

	d.mu.Lock()
	delay := d.completeDelay
	d.completeCalls++
	d.lastCompAuth = r.Header.Get("Authorization")
	d.lastCompIdem = r.Header.Get("Idempotency-Key")
	if d.completeStatus != 0 {
		status := d.completeStatus
		d.mu.Unlock()
		writeJSON(w, status, map[string]any{"error": map[string]any{"code": "payment_declined"}})
		return
	}
	if d.completeRawBody != "" {
		raw := d.completeRawBody
		d.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, raw)
		return
	}
	if delay > 0 {
		d.mu.Unlock()
		time.Sleep(delay)
		d.mu.Lock()
	}
	defer d.mu.Unlock()
	if orderRef, seen := d.orders[d.lastCompIdem]; seen && d.lastCompIdem != "" {
		writeJSON(w, http.StatusOK, map[string]any{"order_id": orderRef, "status": "completed", "fee_sats": 3})
		return
	}
	session, ok := d.sessions[checkoutID]
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": map[string]any{"code": "checkout_not_found"}})
		return
	}
	tok, ok := d.tokens[req.PaymentData.Token]
	if !ok {
		writeJSON(w, http.StatusPaymentRequired, map[string]any{"error": map[string]any{"code": "token_unknown"}})
		return
	}
	if tok.used {
		writeJSON(w, http.StatusPaymentRequired, map[string]any{"error": map[string]any{"code": "token_replayed"}})
		return
	}
	if !d.now.Before(tok.expiresAt) {
		writeJSON(w, http.StatusPaymentRequired, map[string]any{"error": map[string]any{"code": "token_expired"}})
		return
	}
	if tok.merchant != session.Merchant {
		writeJSON(w, http.StatusPaymentRequired, map[string]any{"error": map[string]any{"code": "token_wrong_merchant"}})
		return
	}
	if tok.totalMinor != session.TotalMinor || tok.currency != session.Currency {
		writeJSON(w, http.StatusPaymentRequired, map[string]any{"error": map[string]any{"code": "token_wrong_amount"}})
		return
	}
	tok.used = true
	d.seq++
	orderRef := fmt.Sprintf("order_double_%d", d.seq)
	if d.lastCompIdem != "" {
		d.orders[d.lastCompIdem] = orderRef
	}
	writeJSON(w, http.StatusOK, map[string]any{"order_id": orderRef, "status": "completed", "fee_sats": 3})
}

// wiredAdapter builds an adapter whose token provider and completer are the
// real HTTP clients pointed at the local double, with caller supplied
// credentials, exactly as a real deployment would wire them.
func wiredAdapter(t *testing.T, double *merchantDouble) (*Adapter, string) {
	t.Helper()
	server := httptest.NewServer(double.handler())
	t.Cleanup(server.Close)
	credential := func(ctx context.Context) (string, error) { return "caller_secret_value", nil }
	tokens, err := NewHTTPTokenProvider(server.URL, credential)
	if err != nil {
		t.Fatalf("token provider wiring failed: %v", err)
	}
	tokens.Now = fixedNow
	completer, err := NewHTTPCompleter(server.URL, credential)
	if err != nil {
		t.Fatalf("completer wiring failed: %v", err)
	}
	a := newTestAdapter(tokens, completer)
	return a, server.URL
}

func sessionCheckout(id string, totalMinor int64) Checkout {
	return Checkout{ID: id, Merchant: "merchant_one", TotalMinor: totalMinor, Currency: "USD", Status: StatusReadyForPayment}
}

func TestDoubleHappyPathEndToEnd(t *testing.T) {
	double := newMerchantDouble()
	double.addSession(sessionCheckout("co_1", 500))
	a, _ := wiredAdapter(t, double)
	q := mustParse(t, a, checkoutJSON("co_1", 500))
	proof, err := a.Execute(context.Background(), q, "router_key_1")
	if err != nil {
		t.Fatalf("execute failed: %v", err)
	}
	if !strings.HasPrefix(proof.PaymentRef, "order_double_") {
		t.Fatalf("unexpected order reference %q", proof.PaymentRef)
	}
	if proof.FacilitatorSats != 3 || proof.PaidSats != 10000 {
		t.Fatalf("unexpected proof %+v", proof)
	}
	double.mu.Lock()
	defer double.mu.Unlock()
	if double.mintCalls != 1 || double.completeCalls != 1 {
		t.Fatalf("mint calls %d complete calls %d, want 1 each", double.mintCalls, double.completeCalls)
	}
	if double.lastMintAuth != "Bearer caller_secret_value" || double.lastCompAuth != "Bearer caller_secret_value" {
		t.Fatal("caller credential must reach both endpoints as the auth header")
	}
	if double.lastCompIdem != "router_key_1" {
		t.Fatalf("idempotency key header want router_key_1 got %q", double.lastCompIdem)
	}
}

func TestDoubleWrongMerchantEchoRefused(t *testing.T) {
	double := newMerchantDouble()
	double.addSession(sessionCheckout("co_1", 500))
	double.mintMerchantEcho = "merchant_two"
	a, _ := wiredAdapter(t, double)
	q := mustParse(t, a, checkoutJSON("co_1", 500))
	_, err := a.Execute(context.Background(), q, "router_key_1")
	if err == nil || !strings.Contains(err.Error(), "different merchant") {
		t.Fatalf("want wrong merchant refusal, got %v", err)
	}
	double.mu.Lock()
	defer double.mu.Unlock()
	if double.completeCalls != 0 {
		t.Fatal("a token bound to the wrong merchant must never reach the merchant")
	}
}

func TestDoubleWrongAmountEchoRefused(t *testing.T) {
	double := newMerchantDouble()
	double.addSession(sessionCheckout("co_1", 500))
	wrong := int64(999)
	double.mintTotalEcho = &wrong
	a, _ := wiredAdapter(t, double)
	q := mustParse(t, a, checkoutJSON("co_1", 500))
	_, err := a.Execute(context.Background(), q, "router_key_1")
	if err == nil || !strings.Contains(err.Error(), "different amount") {
		t.Fatalf("want wrong amount refusal, got %v", err)
	}
	double.mu.Lock()
	defer double.mu.Unlock()
	if double.completeCalls != 0 {
		t.Fatal("a token bound to the wrong amount must never reach the merchant")
	}
}

func TestDoubleMissingBindingEchoRefused(t *testing.T) {
	double := newMerchantDouble()
	double.addSession(sessionCheckout("co_1", 500))
	double.mintOmitBindingEcho = true
	a, _ := wiredAdapter(t, double)
	q := mustParse(t, a, checkoutJSON("co_1", 500))
	if _, err := a.Execute(context.Background(), q, "router_key_1"); err == nil {
		t.Fatal("a token answer without a binding echo must be refused by default")
	}
}

func TestDoubleExpiredTokenRefused(t *testing.T) {
	double := newMerchantDouble()
	double.addSession(sessionCheckout("co_1", 500))
	double.mintExpiryOverride = testNow.Add(-time.Minute).Format(time.RFC3339)
	a, _ := wiredAdapter(t, double)
	q := mustParse(t, a, checkoutJSON("co_1", 500))
	_, err := a.Execute(context.Background(), q, "router_key_1")
	if err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("want expired token refusal, got %v", err)
	}
	double.mu.Lock()
	defer double.mu.Unlock()
	if double.completeCalls != 0 {
		t.Fatal("an expired token must never reach the merchant")
	}
}

// The next tests drive the completer directly to prove the merchant side
// of the double also refuses bad tokens, which is the second line of
// defense behind the client side binding checks.

func mintViaDouble(t *testing.T, baseURL string, co Checkout) string {
	t.Helper()
	credential := func(ctx context.Context) (string, error) { return "caller_secret_value", nil }
	provider, err := NewHTTPTokenProvider(baseURL, credential)
	if err != nil {
		t.Fatalf("provider wiring failed: %v", err)
	}
	provider.Now = fixedNow
	tok, err := provider.MintScopedToken(context.Background(), co)
	if err != nil {
		t.Fatalf("mint failed: %v", err)
	}
	return tok.Value
}

func completerFor(t *testing.T, baseURL string) *HTTPCompleter {
	t.Helper()
	credential := func(ctx context.Context) (string, error) { return "caller_secret_value", nil }
	completer, err := NewHTTPCompleter(baseURL, credential)
	if err != nil {
		t.Fatalf("completer wiring failed: %v", err)
	}
	return completer
}

func TestDoubleMerchantRefusesWrongMerchantToken(t *testing.T) {
	double := newMerchantDouble()
	other := sessionCheckout("co_other", 500)
	other.Merchant = "merchant_two"
	double.addSession(other)
	a, baseURL := wiredAdapter(t, double)
	_ = a
	token := mintViaDouble(t, baseURL, sessionCheckout("co_1", 500))
	_, _, err := completerFor(t, baseURL).CompleteIdempotent(context.Background(), other, token, "key_wrong_merchant")
	assertHTTPError(t, err, http.StatusPaymentRequired, "token_wrong_merchant", false)
}

func TestDoubleMerchantRefusesWrongAmountToken(t *testing.T) {
	double := newMerchantDouble()
	double.addSession(sessionCheckout("co_1", 900))
	_, baseURL := wiredAdapter(t, double)
	token := mintViaDouble(t, baseURL, sessionCheckout("co_1", 500))
	_, _, err := completerFor(t, baseURL).CompleteIdempotent(context.Background(), sessionCheckout("co_1", 900), token, "key_wrong_amount")
	assertHTTPError(t, err, http.StatusPaymentRequired, "token_wrong_amount", false)
}

func TestDoubleMerchantRefusesExpiredToken(t *testing.T) {
	double := newMerchantDouble()
	double.addSession(sessionCheckout("co_1", 500))
	_, baseURL := wiredAdapter(t, double)
	token := mintViaDouble(t, baseURL, sessionCheckout("co_1", 500))
	double.advance(20 * time.Minute)
	_, _, err := completerFor(t, baseURL).CompleteIdempotent(context.Background(), sessionCheckout("co_1", 500), token, "key_expired")
	assertHTTPError(t, err, http.StatusPaymentRequired, "token_expired", false)
}

func TestDoubleReplayedTokenRefusedAndIdempotentRetryDeduplicated(t *testing.T) {
	double := newMerchantDouble()
	double.addSession(sessionCheckout("co_1", 500))
	_, baseURL := wiredAdapter(t, double)
	token := mintViaDouble(t, baseURL, sessionCheckout("co_1", 500))
	completer := completerFor(t, baseURL)
	orderRef, _, err := completer.CompleteIdempotent(context.Background(), sessionCheckout("co_1", 500), token, "key_first")
	if err != nil {
		t.Fatalf("first completion failed: %v", err)
	}
	again, _, err := completer.CompleteIdempotent(context.Background(), sessionCheckout("co_1", 500), token, "key_first")
	if err != nil || again != orderRef {
		t.Fatalf("same idempotency key must return the same order, got %q err %v", again, err)
	}
	_, _, err = completer.CompleteIdempotent(context.Background(), sessionCheckout("co_1", 500), token, "key_replay")
	assertHTTPError(t, err, http.StatusPaymentRequired, "token_replayed", false)
}

func assertHTTPError(t *testing.T, err error, status int, code string, retryable bool) {
	t.Helper()
	if err == nil {
		t.Fatalf("want HTTP error status %d, got nil", status)
	}
	var httpErr *HTTPError
	if !errors.As(err, &httpErr) {
		t.Fatalf("want typed HTTP error, got %T %v", err, err)
	}
	if httpErr.StatusCode != status || httpErr.Code != code || httpErr.Retryable != retryable {
		t.Fatalf("want status %d code %s retryable %v, got %+v", status, code, retryable, httpErr)
	}
	if strings.Contains(err.Error(), "caller_secret_value") || strings.Contains(err.Error(), "spt_double") {
		t.Fatalf("error must never contain a credential or token: %v", err)
	}
}

func TestDoubleMerchantClientErrorMapping(t *testing.T) {
	double := newMerchantDouble()
	double.addSession(sessionCheckout("co_1", 500))
	double.completeStatus = http.StatusPaymentRequired
	a, _ := wiredAdapter(t, double)
	q := mustParse(t, a, checkoutJSON("co_1", 500))
	_, err := a.Execute(context.Background(), q, "router_key_1")
	assertHTTPError(t, err, http.StatusPaymentRequired, "payment_declined", false)
	if IsRetryable(err) {
		t.Fatal("a merchant client error must not be retryable")
	}
}

func TestDoubleMerchantServerErrorMapping(t *testing.T) {
	double := newMerchantDouble()
	double.addSession(sessionCheckout("co_1", 500))
	double.completeStatus = http.StatusBadGateway
	a, _ := wiredAdapter(t, double)
	q := mustParse(t, a, checkoutJSON("co_1", 500))
	_, err := a.Execute(context.Background(), q, "router_key_1")
	assertHTTPError(t, err, http.StatusBadGateway, "payment_declined", true)
	if !IsRetryable(err) {
		t.Fatal("a merchant server error must be retryable with the same key")
	}
}

func TestDoubleMintErrorMapping(t *testing.T) {
	double := newMerchantDouble()
	double.addSession(sessionCheckout("co_1", 500))
	double.mintStatus = http.StatusTooManyRequests
	a, _ := wiredAdapter(t, double)
	q := mustParse(t, a, checkoutJSON("co_1", 500))
	_, err := a.Execute(context.Background(), q, "router_key_1")
	assertHTTPError(t, err, http.StatusTooManyRequests, "mint_refused", true)
}

func TestDoubleTimeoutOutcomeUnknown(t *testing.T) {
	double := newMerchantDouble()
	double.addSession(sessionCheckout("co_1", 500))
	double.completeDelay = 400 * time.Millisecond
	a, _ := wiredAdapter(t, double)
	a.Complete.(*HTTPCompleter).Timeout = 50 * time.Millisecond
	q := mustParse(t, a, checkoutJSON("co_1", 500))
	_, err := a.Execute(context.Background(), q, "router_key_1")
	if !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatalf("want outcome unknown on timeout, got %v", err)
	}
	if !IsRetryable(err) {
		t.Fatal("a timeout must be retryable only with the same idempotency key")
	}
}

func TestDoubleMalformedResponses(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"invalid json", `this is not json`},
		{"missing order reference", `{"status":"completed"}`},
		{"canceled status on success", `{"order_id":"order_1","status":"canceled"}`},
		{"negative fee", `{"order_id":"order_1","status":"completed","fee_sats":-5}`},
		{"trailing data", `{"order_id":"order_1","status":"completed"}{"extra":true}`},
		{"oversized body", `{"order_id":"` + strings.Repeat("x", 200000) + `","status":"completed"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			double := newMerchantDouble()
			double.addSession(sessionCheckout("co_1", 500))
			double.completeRawBody = tc.body
			a, _ := wiredAdapter(t, double)
			q := mustParse(t, a, checkoutJSON("co_1", 500))
			_, err := a.Execute(context.Background(), q, "router_key_1")
			if err == nil {
				t.Fatalf("malformed answer %s must be refused", tc.name)
			}
			if !errors.Is(err, ErrMalformedResponse) && !strings.Contains(err.Error(), "not completed") {
				t.Fatalf("want malformed response error for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestEndpointAndCredentialGates(t *testing.T) {
	credential := func(ctx context.Context) (string, error) { return "caller_secret_value", nil }
	if _, err := NewHTTPCompleter("http://merchant.example.com", credential); !errors.Is(err, ErrInsecureEndpoint) {
		t.Fatalf("plain http outside loopback must be refused, got %v", err)
	}
	if _, err := NewHTTPTokenProvider("http://203.0.113.10", credential); !errors.Is(err, ErrInsecureEndpoint) {
		t.Fatalf("plain http to a public address must be refused, got %v", err)
	}
	if _, err := NewHTTPCompleter("https://merchant.example.com", credential); err != nil {
		t.Fatalf("https endpoint must be accepted: %v", err)
	}
	if _, err := NewHTTPCompleter("http://127.0.0.1:8080", credential); err != nil {
		t.Fatalf("loopback test server must be accepted: %v", err)
	}
	if _, err := NewHTTPCompleter("https://user:pass@merchant.example.com", credential); err == nil {
		t.Fatal("a base URL carrying user info must be refused")
	}

	double := newMerchantDouble()
	double.addSession(sessionCheckout("co_1", 500))
	server := httptest.NewServer(double.handler())
	defer server.Close()
	noCredential, err := NewHTTPCompleter(server.URL, nil)
	if err != nil {
		t.Fatalf("wiring failed: %v", err)
	}
	if _, _, err := noCredential.Complete(context.Background(), sessionCheckout("co_1", 500), "spt_double_1"); !errors.Is(err, ErrMissingCredential) {
		t.Fatalf("missing credential must refuse before sending, got %v", err)
	}
	emptyCredential, err := NewHTTPTokenProvider(server.URL, func(ctx context.Context) (string, error) { return "", nil })
	if err != nil {
		t.Fatalf("wiring failed: %v", err)
	}
	if _, err := emptyCredential.MintScopedToken(context.Background(), sessionCheckout("co_1", 500)); !errors.Is(err, ErrMissingCredential) {
		t.Fatalf("empty credential must refuse before sending, got %v", err)
	}
	double.mu.Lock()
	defer double.mu.Unlock()
	if double.mintCalls != 0 || double.completeCalls != 0 {
		t.Fatal("no request may be sent without a caller credential")
	}
}

func TestRedirectNeverFollowed(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://elsewhere.example.com/steal", http.StatusFound)
	}))
	defer server.Close()
	completer := completerFor(t, server.URL)
	_, _, err := completer.Complete(context.Background(), sessionCheckout("co_1", 500), "spt_double_1")
	assertHTTPError(t, err, http.StatusFound, "", false)
}

func TestDoubleConcurrentExecutes(t *testing.T) {
	double := newMerchantDouble()
	a, _ := wiredAdapter(t, double)
	const n = 24
	quotes := make([]quote.Quote, n)
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("co_%d", i)
		double.addSession(sessionCheckout(id, 500))
		quotes[i] = mustParse(t, a, checkoutJSON(id, 500))
	}
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = a.Execute(context.Background(), quotes[i], fmt.Sprintf("router_key_%d", i))
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent execute %d failed: %v", i, err)
		}
	}
}
