package server_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/novamailinc/bitcoinagents/agentpay/adapter"
	"github.com/novamailinc/bitcoinagents/agentpay/fee"
	"github.com/novamailinc/bitcoinagents/agentpay/policy"
	"github.com/novamailinc/bitcoinagents/agentpay/quote"
	"github.com/novamailinc/bitcoinagents/agentpay/router"
	"github.com/novamailinc/bitcoinagents/agentpay/server"
)

type fakeAdapter struct{ calls int }

func (f *fakeAdapter) Rail() string { return "fake" }
func (f *fakeAdapter) ParseChallenge(raw string, resource quote.Resource) ([]quote.Quote, error) {
	if raw != "challenge" {
		return nil, errors.New("unknown challenge")
	}
	return []quote.Quote{{
		Rail: "fake", Scheme: "exact", Network: "regtest", Resource: resource,
		Price: quote.Amount{Value: 1000, Asset: "BTC"}, PriceSats: 1000,
		PayTo: "merchant", ExpiresAt: time.Now().Add(time.Hour),
		ChallengeRef: quote.ChallengeHash(raw), MaxPayableSats: 2000,
	}}, nil
}
func (f *fakeAdapter) Execute(ctx context.Context, q quote.Quote, key string) (adapter.Proof, error) {
	f.calls++
	return adapter.Proof{Rail: "fake", PaymentRef: "ref", ProofHash: "hash",
		PaidSats: q.PriceSats, AuthHeader: "credential"}, nil
}
func (f *fakeAdapter) VerifyProof(q quote.Quote, p adapter.Proof) error { return nil }

func newService(t *testing.T) (*httptest.Server, *policy.Engine, *fakeAdapter) {
	t.Helper()
	engine := policy.NewEngine([]policy.Budget{{Scope: "global", LimitSats: 100000}})
	fake := &fakeAdapter{}
	r := &router.Router{
		Adapters: []adapter.Adapter{fake}, Policy: engine,
		Fees: fee.DefaultSchedule(), Ledger: fee.NewLedger(),
		AgentID: "agent-1", Scopes: []string{"global"},
	}
	svc := &server.Service{Router: r, Token: "test-token", Kill: engine.Kill}
	return httptest.NewServer(svc.Handler()), engine, fake
}

func call(t *testing.T, srv *httptest.Server, method, path, token, body string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestServiceQuotePayReceiptKill(t *testing.T) {
	srv, _, fake := newService(t)
	defer srv.Close()

	if status, _ := call(t, srv, "GET", "/healthz", "", ""); status != 200 {
		t.Fatalf("health status %d", status)
	}
	if status, _ := call(t, srv, "POST", "/v1/quote", "wrong", `{}`); status != 401 {
		t.Fatalf("unauthorized status %d", status)
	}
	body := `{"challenge":"challenge","resource":{"merchant":"m","url":"https://example.com/paid","method":"GET"},"deliver":false}`
	status, out := call(t, srv, "POST", "/v1/quote", "test-token", body)
	if status != 200 {
		t.Fatalf("quote status %d body %v", status, out)
	}
	status, out = call(t, srv, "POST", "/v1/pay", "test-token", body)
	if status != 200 {
		t.Fatalf("pay status %d body %v", status, out)
	}
	receipt := out["receipt"].(map[string]any)
	if receipt["true_total_sats"].(float64) != 1010 || receipt["protocol_fee_sats"].(float64) != 10 {
		t.Fatalf("receipt totals %v", receipt)
	}
	// Replay of the same challenge returns the same receipt, no second pay.
	status, out = call(t, srv, "POST", "/v1/pay", "test-token", body)
	if status != 200 || fake.calls != 1 {
		t.Fatalf("replay status %d calls %d", status, fake.calls)
	}
	id := receipt["receipt_id"].(string)
	if status, _ := call(t, srv, "GET", "/v1/receipts/"+id, "test-token", ""); status != 200 {
		t.Fatalf("receipt read status %d", status)
	}
	if status, _ := call(t, srv, "POST", "/v1/kill", "test-token", `{}`); status != 200 {
		t.Fatalf("kill status %d", status)
	}
	other := `{"challenge":"challenge","resource":{"merchant":"other","url":"https://example.com/other","method":"GET"},"deliver":false}`
	if status, _ := call(t, srv, "POST", "/v1/pay", "test-token", other); status == 200 {
		t.Fatal("pay after kill succeeded")
	}
}

func TestDeliverURLGuard(t *testing.T) {
	for _, raw := range []string{"http://example.com/paid", "https://user:pass@example.com/paid", "not a url"} {
		if err := server.CheckDeliverURL(raw); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	for _, raw := range []string{"https://example.com/paid", "http://127.0.0.1:8080/paid"} {
		if err := server.CheckDeliverURL(raw); err != nil {
			t.Fatalf("refused %s: %v", raw, err)
		}
	}
}
