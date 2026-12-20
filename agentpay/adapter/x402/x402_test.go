package x402

import (
	"context"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/novamailinc/bitcoinagents/agentpay/quote"
)

type stubSigner struct{ calls atomic.Int32 }

func (s *stubSigner) SignPayload(ctx context.Context, req Requirement) (string, error) {
	s.calls.Add(1)
	return "signed_header", nil
}

type stubFacilitator struct{ calls atomic.Int32 }

func (f *stubFacilitator) Settle(ctx context.Context, header string, req Requirement) (string, int64, error) {
	f.calls.Add(1)
	return "settlement_ref", 2, nil
}

func challengeBody(payTo string) string {
	return fmt.Sprintf(`{"x402Version":1,"accepts":[{"scheme":"exact","network":"base-sepolia",`+
		`"maxAmountRequired":"50000","resource":"https://example.com/paid","payTo":%q,`+
		`"asset":"0x036CbD53842c5426634e7929541eC2318f3dCF7e","maxTimeoutSeconds":300,`+
		`"extra":{"name":"USDC","version":"2"}}]}`, payTo)
}

func newTestAdapter() (*Adapter, *stubSigner, *stubFacilitator) {
	signer := &stubSigner{}
	facilitator := &stubFacilitator{}
	return &Adapter{
		Sign:          signer,
		Facilitate:    facilitator,
		Networks:      map[string]bool{"base-sepolia": true},
		Asset:         "USDC",
		SatsPerUnit:   2000,
		AssetDecimals: 6,
		RateSource:    "test",
	}, signer, facilitator
}

func parseOne(t *testing.T, a *Adapter, payTo string) quote.Quote {
	t.Helper()
	quotes, err := a.ParseChallenge(challengeBody(payTo), quote.Resource{Merchant: "m", URL: "https://example.com/paid"})
	if err != nil {
		t.Fatal(err)
	}
	if len(quotes) != 1 {
		t.Fatalf("expected one quote, got %d", len(quotes))
	}
	return quotes[0]
}

func TestParseAndExecuteOnce(t *testing.T) {
	a, signer, facilitator := newTestAdapter()
	q := parseOne(t, a, "merchant")
	if q.PriceSats != 100 {
		t.Fatalf("price sats %d, want 100", q.PriceSats)
	}
	proof, err := a.Execute(context.Background(), q, "key")
	if err != nil {
		t.Fatal(err)
	}
	if proof.PaymentRef != "settlement_ref" || proof.PaidSats != 100 {
		t.Fatalf("unexpected proof %+v", proof)
	}
	if _, err := a.Execute(context.Background(), q, "key"); err == nil {
		t.Fatal("second execute of one quote accepted")
	}
	if signer.calls.Load() != 1 || facilitator.calls.Load() != 1 {
		t.Fatalf("signer %d facilitator %d calls, want one each", signer.calls.Load(), facilitator.calls.Load())
	}
	if a.PendingCount() != 0 {
		t.Fatalf("pending left behind: %d", a.PendingCount())
	}
}

func TestPendingIsPerAdapterInstance(t *testing.T) {
	a, _, _ := newTestAdapter()
	other, _, _ := newTestAdapter()
	q := parseOne(t, a, "merchant")
	if _, err := other.Execute(context.Background(), q, "key"); err == nil {
		t.Fatal("quote executed on an adapter that never parsed it")
	}
	if _, err := a.Execute(context.Background(), q, "key"); err != nil {
		t.Fatal(err)
	}
}

func TestPendingExpiryEviction(t *testing.T) {
	a, _, _ := newTestAdapter()
	now := time.Unix(1700000000, 0)
	a.Now = func() time.Time { return now }
	q := parseOne(t, a, "merchant")
	if a.PendingCount() != 1 {
		t.Fatalf("pending %d, want 1", a.PendingCount())
	}
	now = now.Add(301 * time.Second)
	if a.PendingCount() != 0 {
		t.Fatalf("expired pending kept: %d", a.PendingCount())
	}
	if _, err := a.Execute(context.Background(), q, "key"); err == nil {
		t.Fatal("expired challenge executed")
	}
}

func TestPendingTTLcapsLifetime(t *testing.T) {
	a, _, _ := newTestAdapter()
	now := time.Unix(1700000000, 0)
	a.Now = func() time.Time { return now }
	a.PendingTTL = time.Minute
	parseOne(t, a, "merchant")
	now = now.Add(61 * time.Second)
	if a.PendingCount() != 0 {
		t.Fatalf("pending outlived its ttl: %d", a.PendingCount())
	}
}

func TestPendingBoundedEvictsOldest(t *testing.T) {
	a, _, _ := newTestAdapter()
	a.PendingCapacity = 3
	var quotes []quote.Quote
	for i := 0; i < 5; i++ {
		quotes = append(quotes, parseOne(t, a, fmt.Sprintf("merchant%d", i)))
	}
	if a.PendingCount() != 3 {
		t.Fatalf("pending %d, want bound 3", a.PendingCount())
	}
	if _, err := a.Execute(context.Background(), quotes[0], "key"); err == nil {
		t.Fatal("evicted oldest challenge executed")
	}
	if _, err := a.Execute(context.Background(), quotes[4], "key"); err != nil {
		t.Fatalf("newest challenge refused: %v", err)
	}
}

func TestConcurrentExecutePaysOnce(t *testing.T) {
	a, signer, facilitator := newTestAdapter()
	q := parseOne(t, a, "merchant")
	var wg sync.WaitGroup
	var successes atomic.Int32
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := a.Execute(context.Background(), q, "key"); err == nil {
				successes.Add(1)
			}
		}()
	}
	wg.Wait()
	if successes.Load() != 1 {
		t.Fatalf("concurrent execute succeeded %d times", successes.Load())
	}
	if signer.calls.Load() != 1 || facilitator.calls.Load() != 1 {
		t.Fatalf("signer %d facilitator %d calls", signer.calls.Load(), facilitator.calls.Load())
	}
}

func TestConcurrentParseAndExecute(t *testing.T) {
	a, _, _ := newTestAdapter()
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			quotes, err := a.ParseChallenge(challengeBody(fmt.Sprintf("merchant%d", i)),
				quote.Resource{Merchant: "m", URL: "https://example.com/paid"})
			if err != nil {
				t.Error(err)
				return
			}
			if _, err := a.Execute(context.Background(), quotes[0], "key"); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	if a.PendingCount() != 0 {
		t.Fatalf("pending left behind: %d", a.PendingCount())
	}
}

func TestToSatsOverflowSafe(t *testing.T) {
	a := &Adapter{SatsPerUnit: math.MaxInt64, AssetDecimals: 0}
	if got := a.toSats(2); got != 0 {
		t.Fatalf("overflowing conversion returned %d, want 0", got)
	}
	a = &Adapter{SatsPerUnit: 2000, AssetDecimals: 6}
	if got := a.toSats(50000); got != 100 {
		t.Fatalf("conversion %d, want 100", got)
	}
	if got := a.toSats(1); got != 1 {
		t.Fatalf("dust conversion %d, want floor of 1", got)
	}
	if got := a.toSats(0); got != 0 {
		t.Fatalf("zero conversion %d", got)
	}
	if got := a.toSats(-5); got != 0 {
		t.Fatalf("negative conversion %d", got)
	}
	a = &Adapter{SatsPerUnit: 2000, AssetDecimals: 100}
	if got := a.toSats(50000); got != 0 {
		t.Fatalf("absurd decimals conversion %d, want 0", got)
	}
	a = &Adapter{SatsPerUnit: 1, AssetDecimals: 0}
	if got := a.toSats(math.MaxInt64); got != math.MaxInt64 {
		t.Fatalf("max conversion %d", got)
	}
}

func TestParseRejectsHugeAmount(t *testing.T) {
	a, _, _ := newTestAdapter()
	body := `{"x402Version":1,"accepts":[{"scheme":"exact","network":"base-sepolia",` +
		`"maxAmountRequired":"99999999999999999999999999999","payTo":"merchant","asset":"USDC"}]}`
	if _, err := a.ParseChallenge(body, quote.Resource{Merchant: "m"}); err == nil {
		t.Fatal("amount beyond int64 quoted")
	}
}

func TestParseVersion2AmountField(t *testing.T) {
	a, _, _ := newTestAdapter()
	a.Networks = map[string]bool{"eip155:84532": true}
	body := `{"x402Version":2,"accepts":[{"scheme":"exact","network":"eip155:84532",` +
		`"amount":"50000","payTo":"merchant","asset":"0x036CbD53842c5426634e7929541eC2318f3dCF7e"}]}`
	quotes, err := a.ParseChallenge(body, quote.Resource{Merchant: "m"})
	if err != nil {
		t.Fatal(err)
	}
	if quotes[0].Price.Value != 50000 || quotes[0].PriceSats != 100 {
		t.Fatalf("unexpected version 2 quote %+v", quotes[0])
	}
}

func TestUptoRefusedWithoutCeiling(t *testing.T) {
	a, _, _ := newTestAdapter()
	body := `{"x402Version":1,"accepts":[{"scheme":"upto","network":"base-sepolia",` +
		`"maxAmountRequired":"50000","payTo":"merchant","asset":"USDC"}]}`
	if _, err := a.ParseChallenge(body, quote.Resource{Merchant: "m"}); err == nil {
		t.Fatal("upto quoted without a ceiling")
	}
	a.UptoCeilingSat = 1000
	quotes, err := a.ParseChallenge(body, quote.Resource{Merchant: "m"})
	if err != nil {
		t.Fatal(err)
	}
	if quotes[0].MaxPayableSats != 1000 {
		t.Fatalf("upto ceiling not applied: %d", quotes[0].MaxPayableSats)
	}
}

type verifyingFacilitator struct {
	stubFacilitator
	verdict VerifyResponse
}

func (f *verifyingFacilitator) VerifyHeader(ctx context.Context, header string, req Requirement) (VerifyResponse, error) {
	return f.verdict, nil
}

func TestExecuteVerifiesBeforeSettle(t *testing.T) {
	a, _, _ := newTestAdapter()
	refusing := &verifyingFacilitator{verdict: VerifyResponse{
		IsValid: false, InvalidReason: "invalid_exact_evm_insufficient_balance",
	}}
	a.Facilitate = refusing
	q := parseOne(t, a, "merchant")
	_, err := a.Execute(context.Background(), q, "key")
	if err == nil {
		t.Fatal("refused payment settled anyway")
	}
	if refusing.calls.Load() != 0 {
		t.Fatal("settle called after verify refusal")
	}
	// The challenge stays consumed, so the same quote cannot be replayed.
	if _, err := a.Execute(context.Background(), q, "key"); err == nil {
		t.Fatal("consumed quote replayed after verify refusal")
	}
}
