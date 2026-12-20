package router_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/novamailinc/bitcoinagents/agentpay/adapter"
	"github.com/novamailinc/bitcoinagents/agentpay/fee"
	"github.com/novamailinc/bitcoinagents/agentpay/policy"
	"github.com/novamailinc/bitcoinagents/agentpay/quote"
	"github.com/novamailinc/bitcoinagents/agentpay/router"
)

type fakeAdapter struct{ price int64 }

func (f fakeAdapter) Rail() string { return "fake" }
func (f fakeAdapter) ParseChallenge(raw string, resource quote.Resource) ([]quote.Quote, error) {
	if raw != "challenge" {
		return nil, errors.New("unknown challenge")
	}
	return []quote.Quote{{
		Rail: "fake", Scheme: "exact", Network: "regtest", Resource: resource,
		Price: quote.Amount{Value: f.price, Asset: "BTC"}, PriceSats: f.price,
		PayTo: "merchant", ExpiresAt: time.Now().Add(time.Hour),
		ChallengeRef: quote.ChallengeHash(raw), MaxPayableSats: f.price * 2,
	}}, nil
}
func (f fakeAdapter) Execute(ctx context.Context, q quote.Quote, key string) (adapter.Proof, error) {
	return adapter.Proof{Rail: "fake", PaymentRef: "ref", ProofHash: "hash",
		PaidSats: q.PriceSats, AuthHeader: "credential"}, nil
}
func (f fakeAdapter) VerifyProof(q quote.Quote, p adapter.Proof) error { return nil }

func newRouter(limit int64) (*router.Router, *policy.Engine, *fee.Ledger) {
	engine := policy.NewEngine([]policy.Budget{{Scope: "global", LimitSats: limit}})
	ledger := fee.NewLedger()
	return &router.Router{
		Adapters: []adapter.Adapter{fakeAdapter{price: 1000}},
		Policy:   engine, Fees: fee.DefaultSchedule(), Ledger: ledger,
		AgentID: "agent-1", Scopes: []string{"global"},
	}, engine, ledger
}

func TestPayAddsProtocolFeeAndAccrues(t *testing.T) {
	r, engine, ledger := newRouter(100000)
	receipt, err := r.Pay(context.Background(), "challenge",
		quote.Resource{Merchant: "m", URL: "https://example.com/paid"},
		func(ctx context.Context, auth string) ([]byte, error) { return []byte("ok"), nil })
	if err != nil {
		t.Fatal(err)
	}
	if receipt.ProtocolFeeSats != 10 { // 1 percent of 1000
		t.Fatalf("protocol fee = %d, want 10", receipt.ProtocolFeeSats)
	}
	if receipt.TrueTotalSats != 1010 || engine.Spent("global") != 1010 {
		t.Fatalf("true total %d spent %d", receipt.TrueTotalSats, engine.Spent("global"))
	}
	treasury, operator, count := ledger.Pending()
	if count != 1 || treasury != 5 || operator != 5 {
		t.Fatalf("fee split treasury %d operator %d count %d", treasury, operator, count)
	}
}

func TestBudgetRefusesBeforePayment(t *testing.T) {
	r, _, _ := newRouter(500)
	_, err := r.Pay(context.Background(), "challenge",
		quote.Resource{Merchant: "m", URL: "https://example.com/paid"}, nil)
	if err == nil {
		t.Fatal("expected budget refusal")
	}
}

func TestKillSwitchStopsPayments(t *testing.T) {
	r, engine, _ := newRouter(100000)
	engine.Kill()
	_, err := r.Pay(context.Background(), "challenge",
		quote.Resource{Merchant: "m", URL: "https://example.com/paid"}, nil)
	if err == nil {
		t.Fatal("expected kill switch refusal")
	}
}

func TestFeeScheduleCapAndSplit(t *testing.T) {
	s := fee.DefaultSchedule()
	got, err := s.Quote(1000000)
	if err != nil || got != 1000 {
		t.Fatalf("capped fee = %d err %v, want 1000", got, err)
	}
	treasury, operator := s.Split(1)
	if treasury+operator != 1 {
		t.Fatalf("split lost sats: %d %d", treasury, operator)
	}
}

type countingAdapter struct {
	fakeAdapter
	calls   int
	routing int64
}

func (c *countingAdapter) Execute(ctx context.Context, q quote.Quote, key string) (adapter.Proof, error) {
	c.calls++
	return adapter.Proof{Rail: "fake", PaymentRef: "ref", ProofHash: "hash",
		PaidSats: q.PriceSats, RoutingFeeSats: c.routing, AuthHeader: "credential"}, nil
}

func TestReplayQuotePaysOnce(t *testing.T) {
	r, engine, _ := newRouter(100000)
	counter := &countingAdapter{fakeAdapter: fakeAdapter{price: 1000}}
	r.Adapters = []adapter.Adapter{counter}
	resource := quote.Resource{Merchant: "m", URL: "https://example.com/paid"}
	quotes, err := r.QuoteAll("challenge", resource)
	if err != nil {
		t.Fatal(err)
	}
	first, err := r.PayQuote(context.Background(), quotes[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	second, err := r.PayQuote(context.Background(), quotes[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	if counter.calls != 1 || first.ID != second.ID || engine.Spent("global") != 1010 {
		t.Fatalf("calls %d ids %s %s spent %d", counter.calls, first.ID, second.ID, engine.Spent("global"))
	}
}

func TestFeeMismatchRefused(t *testing.T) {
	r, _, _ := newRouter(100000)
	quotes, err := r.QuoteAll("challenge", quote.Resource{Merchant: "m", URL: "https://example.com/paid"})
	if err != nil {
		t.Fatal(err)
	}
	quotes[0].ProtocolFeeSats = 0
	if _, err := r.PayQuote(context.Background(), quotes[0], nil); err == nil {
		t.Fatal("expected fee mismatch refusal")
	}
}

func TestDeliveryFailureStillAccruesAndSettles(t *testing.T) {
	r, engine, ledger := newRouter(100000)
	receipt, err := r.Pay(context.Background(), "challenge",
		quote.Resource{Merchant: "m", URL: "https://example.com/paid"},
		func(ctx context.Context, auth string) ([]byte, error) { return nil, errors.New("merchant down") })
	if err == nil {
		t.Fatal("expected delivery error")
	}
	if receipt.DeliveryStatus != "failed" || receipt.TreasurySats != 5 || engine.Spent("global") != 1010 {
		t.Fatalf("receipt %+v spent %d", receipt, engine.Spent("global"))
	}
	if _, _, count := ledger.Pending(); count != 1 {
		t.Fatalf("fee entries %d, want 1", count)
	}
}

func TestAboveApprovalSettlesReservationForReconciliation(t *testing.T) {
	r, engine, _ := newRouter(100000)
	counter := &countingAdapter{fakeAdapter: fakeAdapter{price: 1000}, routing: 500}
	r.Adapters = []adapter.Adapter{counter}
	receipt, err := r.Pay(context.Background(), "challenge",
		quote.Resource{Merchant: "m", URL: "https://example.com/paid"}, nil)
	if err == nil {
		t.Fatal("expected above approval error")
	}
	if receipt.DeliveryStatus != "reconciliation_required" || engine.Spent("global") != 1010 {
		t.Fatalf("status %s spent %d", receipt.DeliveryStatus, engine.Spent("global"))
	}
}
