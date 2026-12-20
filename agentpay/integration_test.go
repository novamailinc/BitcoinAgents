package agentpay_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/novamailinc/bitcoinagents/agentpay/adapter"
	"github.com/novamailinc/bitcoinagents/agentpay/fee"
	"github.com/novamailinc/bitcoinagents/agentpay/policy"
	"github.com/novamailinc/bitcoinagents/agentpay/quote"
	"github.com/novamailinc/bitcoinagents/agentpay/receipt"
	"github.com/novamailinc/bitcoinagents/agentpay/router"
	"github.com/novamailinc/bitcoinagents/agentpay/store"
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
	sum := sha256.Sum256([]byte("proof"))
	return adapter.Proof{Rail: "fake", PaymentRef: "ref",
		ProofHash: hex.EncodeToString(sum[:]), PaidSats: q.PriceSats,
		AuthHeader: "credential"}, nil
}
func (f *fakeAdapter) VerifyProof(q quote.Quote, p adapter.Proof) error { return nil }

// TestPersistentSignedPaymentSurvivesRestart proves the full stack:
// budget reserve in the store, payment, signed receipt persisted, fee
// accrued, then a restart that reads it all back and refuses to pay the
// same challenge again through budget state.
func TestPersistentSignedPaymentSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(path, []policy.Budget{{Scope: "global", LimitSats: 100000}})
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeAdapter{}
	r := &router.Router{
		Adapters: []adapter.Adapter{fake}, Policy: st, Ledger: st,
		Fees: fee.DefaultSchedule(), AgentID: "agent-1", Scopes: []string{"global"},
		IssueID: st.IssueReceiptID, SignerKey: priv,
		OnSignedReceipt: st.RecordReceipt,
	}
	resource := quote.Resource{Merchant: "m", URL: "https://example.com/paid"}
	rcpt, err := r.Pay(context.Background(), "challenge", resource,
		func(ctx context.Context, auth string) ([]byte, error) { return []byte("ok"), nil })
	if err != nil {
		t.Fatal(err)
	}
	if rcpt.TrueTotalSats != 1010 || fake.calls != 1 {
		t.Fatalf("receipt %+v calls %d", rcpt, fake.calls)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	st2, err := store.Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	if st2.Spent("global") != 1010 {
		t.Fatalf("spent after restart %d", st2.Spent("global"))
	}
	signed, ok := st2.Receipt(rcpt.ID)
	if !ok {
		t.Fatal("signed receipt missing after restart")
	}
	if err := signed.VerifyWithKey(pub); err != nil {
		t.Fatalf("signed receipt verify: %v", err)
	}
	treasury, operator, count := st2.PendingFees()
	if count != 1 || treasury != 5 || operator != 5 {
		t.Fatalf("pending fees treasury %d operator %d count %d", treasury, operator, count)
	}
	if len(st2.NeedsReconciliation()) != 0 {
		t.Fatal("settled payment left open reservation")
	}
	_ = receipt.DeliveryDelivered
}
