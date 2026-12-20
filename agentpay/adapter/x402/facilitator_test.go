package x402

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// facilitatorDouble is a local stand in for a real facilitator. Each
// test scripts the answers it gives per endpoint.
type facilitatorDouble struct {
	server       *httptest.Server
	verifyCalls  atomic.Int32
	settleCalls  atomic.Int32
	supportCalls atomic.Int32
	lastVerify   atomic.Value
	lastSettle   atomic.Value
}

func newDouble(t *testing.T, handler func(op string, call int32, w http.ResponseWriter, r *http.Request)) *facilitatorDouble {
	t.Helper()
	d := &facilitatorDouble{}
	d.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		op := strings.TrimPrefix(r.URL.Path, "/facilitator/")
		var call int32
		switch op {
		case "verify":
			call = d.verifyCalls.Add(1)
			d.lastVerify.Store(string(body))
		case "settle":
			call = d.settleCalls.Add(1)
			d.lastSettle.Store(string(body))
		case "supported":
			call = d.supportCalls.Add(1)
		}
		handler(op, call, w, r)
	}))
	t.Cleanup(d.server.Close)
	return d
}

func (d *facilitatorDouble) client() *HTTPFacilitator {
	f, err := NewHTTPFacilitator(d.server.URL + "/facilitator")
	if err != nil {
		panic(err)
	}
	f.RetryBackoff = time.Millisecond
	return f
}

func signedPayload(t *testing.T) (PaymentPayload, Requirement) {
	t.Helper()
	signer, err := NewEVMSigner(testKey())
	if err != nil {
		t.Fatal(err)
	}
	req := testRequirement()
	payload, err := signer.SignRequirement(req)
	if err != nil {
		t.Fatal(err)
	}
	return payload, req
}

func TestFacilitatorSupported(t *testing.T) {
	d := newDouble(t, func(op string, call int32, w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"kinds":[{"x402Version":1,"scheme":"exact","network":"base-sepolia"}],"extensions":[],"signers":{"eip155:*":["0xabc"]}}`))
	})
	out, err := d.client().Supported(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Kinds) != 1 || out.Kinds[0].Network != "base-sepolia" {
		t.Fatalf("unexpected supported answer: %+v", out)
	}
}

func TestFacilitatorVerifyOK(t *testing.T) {
	d := newDouble(t, func(op string, call int32, w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"isValid":true,"payer":"0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"}`))
	})
	payload, req := signedPayload(t)
	out, err := d.client().Verify(context.Background(), payload, req)
	if err != nil {
		t.Fatal(err)
	}
	if !out.IsValid || out.Payer == "" {
		t.Fatalf("unexpected verify answer: %+v", out)
	}
	var sent map[string]any
	if err := json.Unmarshal([]byte(d.lastVerify.Load().(string)), &sent); err != nil {
		t.Fatal(err)
	}
	if sent["x402Version"].(float64) != 1 || sent["paymentPayload"] == nil || sent["paymentRequirements"] == nil {
		t.Fatalf("verify request shape wrong: %v", sent)
	}
	requirements := sent["paymentRequirements"].(map[string]any)
	if requirements["maxAmountRequired"] != "10000" {
		t.Fatalf("requirements amount wrong: %v", requirements)
	}
}

func TestFacilitatorVerifyReject(t *testing.T) {
	d := newDouble(t, func(op string, call int32, w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"isValid":false,"invalidReason":"invalid_exact_evm_insufficient_balance","payer":"0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"}`))
	})
	payload, req := signedPayload(t)
	out, err := d.client().Verify(context.Background(), payload, req)
	if err != nil {
		t.Fatal(err)
	}
	if out.IsValid || out.InvalidReason != "invalid_exact_evm_insufficient_balance" {
		t.Fatalf("unexpected verify refusal: %+v", out)
	}
	if d.verifyCalls.Load() != 1 {
		t.Fatalf("definitive refusal was retried: %d calls", d.verifyCalls.Load())
	}
}

func TestFacilitatorVerifyRetriesTransportFailure(t *testing.T) {
	d := newDouble(t, func(op string, call int32, w http.ResponseWriter, r *http.Request) {
		if call < 3 {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`upstream unavailable`))
			return
		}
		_, _ = w.Write([]byte(`{"isValid":true}`))
	})
	payload, req := signedPayload(t)
	out, err := d.client().Verify(context.Background(), payload, req)
	if err != nil {
		t.Fatal(err)
	}
	if !out.IsValid {
		t.Fatalf("verify never recovered: %+v", out)
	}
	if d.verifyCalls.Load() != 3 {
		t.Fatalf("expected 3 verify calls, got %d", d.verifyCalls.Load())
	}
}

func TestFacilitatorVerifyRetryBounded(t *testing.T) {
	d := newDouble(t, func(op string, call int32, w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`boom`))
	})
	payload, req := signedPayload(t)
	client := d.client()
	client.VerifyRetries = 2
	_, err := client.Verify(context.Background(), payload, req)
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("expected surfaced failure, got %v", err)
	}
	if d.verifyCalls.Load() != 3 {
		t.Fatalf("expected 3 bounded attempts, got %d", d.verifyCalls.Load())
	}
}

func TestFacilitatorSettleOK(t *testing.T) {
	d := newDouble(t, func(op string, call int32, w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"success":true,"transaction":"0xdeadbeef","network":"base-sepolia","payer":"0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"}`))
	})
	payload, req := signedPayload(t)
	out, err := d.client().SettlePayload(context.Background(), payload, req)
	if err != nil {
		t.Fatal(err)
	}
	if !out.Success || out.Transaction != "0xdeadbeef" {
		t.Fatalf("unexpected settle answer: %+v", out)
	}
	if d.settleCalls.Load() != 1 {
		t.Fatalf("settle sent %d times", d.settleCalls.Load())
	}
}

func TestFacilitatorSettleRejected(t *testing.T) {
	d := newDouble(t, func(op string, call int32, w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"success":false,"errorReason":"invalid_exact_evm_insufficient_balance","network":"base-sepolia"}`))
	})
	payload, req := signedPayload(t)
	_, err := d.client().SettlePayload(context.Background(), payload, req)
	if !errors.Is(err, ErrSettleRejected) {
		t.Fatalf("expected rejected sentinel, got %v", err)
	}
	if !strings.Contains(err.Error(), "invalid_exact_evm_insufficient_balance") {
		t.Fatalf("reason not surfaced: %v", err)
	}
	if d.settleCalls.Load() != 1 {
		t.Fatalf("settle sent %d times", d.settleCalls.Load())
	}
}

func TestFacilitatorSettleServerErrorIsAmbiguousAndSentOnce(t *testing.T) {
	d := newDouble(t, func(op string, call int32, w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`relayer exploded`))
	})
	payload, req := signedPayload(t)
	_, err := d.client().SettlePayload(context.Background(), payload, req)
	if !errors.Is(err, ErrSettleAmbiguous) {
		t.Fatalf("expected ambiguous sentinel, got %v", err)
	}
	if !strings.Contains(err.Error(), "relayer exploded") {
		t.Fatalf("body not surfaced: %v", err)
	}
	if d.settleCalls.Load() != 1 {
		t.Fatalf("settle retried after server error: %d calls", d.settleCalls.Load())
	}
}

func TestFacilitatorSettleTimeoutIsAmbiguous(t *testing.T) {
	d := newDouble(t, func(op string, call int32, w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		_, _ = w.Write([]byte(`{"success":true,"transaction":"0xlate"}`))
	})
	payload, req := signedPayload(t)
	client := d.client()
	client.SettleTimeout = 50 * time.Millisecond
	_, err := client.SettlePayload(context.Background(), payload, req)
	if !errors.Is(err, ErrSettleAmbiguous) {
		t.Fatalf("expected ambiguous sentinel on timeout, got %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for d.settleCalls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if d.settleCalls.Load() != 1 {
		t.Fatalf("settle calls after timeout: %d, want exactly 1", d.settleCalls.Load())
	}
}

func TestFacilitatorVerifyTimeout(t *testing.T) {
	d := newDouble(t, func(op string, call int32, w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		_, _ = w.Write([]byte(`{"isValid":true}`))
	})
	payload, req := signedPayload(t)
	client := d.client()
	client.Timeout = 50 * time.Millisecond
	client.VerifyRetries = 1
	start := time.Now()
	_, err := client.Verify(context.Background(), payload, req)
	if err == nil {
		t.Fatal("slow verify accepted")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("verify timeout not enforced, took %s", time.Since(start))
	}
}

func TestFacilitatorMalformedAnswers(t *testing.T) {
	d := newDouble(t, func(op string, call int32, w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`this is not json`))
	})
	payload, req := signedPayload(t)
	if _, err := d.client().Verify(context.Background(), payload, req); err == nil ||
		!strings.Contains(err.Error(), "malformed") {
		t.Fatalf("malformed verify answer not surfaced: %v", err)
	}
	_, err := d.client().SettlePayload(context.Background(), payload, req)
	if !errors.Is(err, ErrSettleAmbiguous) {
		t.Fatalf("malformed settle answer must be ambiguous, got %v", err)
	}
	if _, err := d.client().Supported(context.Background()); err == nil {
		t.Fatal("malformed supported answer accepted")
	}
}

func TestFacilitatorBoundedResponseRead(t *testing.T) {
	d := newDouble(t, func(op string, call int32, w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", 100000)))
	})
	payload, req := signedPayload(t)
	client := d.client()
	client.MaxResponseBytes = 1024
	client.VerifyRetries = 1
	_, err := client.Verify(context.Background(), payload, req)
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized response not refused: %v", err)
	}
}

func TestFacilitatorRejectsPlainHTTPOffLoopback(t *testing.T) {
	if _, err := NewHTTPFacilitator("http://facilitator.example.com"); err == nil {
		t.Fatal("plain http facilitator accepted")
	}
	if _, err := NewHTTPFacilitator("https://x402.org/facilitator"); err != nil {
		t.Fatal(err)
	}
	if _, err := NewHTTPFacilitator("https://user:pass@x402.org/facilitator"); err == nil {
		t.Fatal("credential bearing facilitator address accepted")
	}
}

func TestFacilitatorSettleInterface(t *testing.T) {
	d := newDouble(t, func(op string, call int32, w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"success":true,"transaction":"0xabc","network":"base-sepolia"}`))
	})
	signer, err := NewEVMSigner(testKey())
	if err != nil {
		t.Fatal(err)
	}
	req := testRequirement()
	header, err := signer.SignPayload(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	client := d.client()
	client.FeeSats = 7
	ref, fee, err := client.Settle(context.Background(), header, req)
	if err != nil {
		t.Fatal(err)
	}
	if ref != "0xabc" || fee != 7 {
		t.Fatalf("settle interface returned %q %d", ref, fee)
	}
}
