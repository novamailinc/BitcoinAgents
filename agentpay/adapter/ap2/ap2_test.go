package ap2_test

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/novamailinc/bitcoinagents/agentpay/adapter"
	"github.com/novamailinc/bitcoinagents/agentpay/adapter/ap2"
	"github.com/novamailinc/bitcoinagents/agentpay/quote"
)

type inner struct{ calls int }

func (i *inner) Rail() string { return "l402" }
func (i *inner) ParseChallenge(raw string, resource quote.Resource) ([]quote.Quote, error) {
	return []quote.Quote{{
		Rail: "l402", Scheme: "invoice", Network: "regtest", Resource: resource,
		Price: quote.Amount{Value: 1000, Asset: "BTC"}, PriceSats: 1000,
		PayTo: "node", ExpiresAt: time.Now().Add(time.Hour),
		ChallengeRef: quote.ChallengeHash(raw), MaxPayableSats: 2000,
	}}, nil
}
func (i *inner) Execute(ctx context.Context, q quote.Quote, key string) (adapter.Proof, error) {
	i.calls++
	return adapter.Proof{Rail: "l402", PaymentRef: "ref", ProofHash: "hash", PaidSats: q.PriceSats}, nil
}
func (i *inner) VerifyProof(q quote.Quote, p adapter.Proof) error { return nil }

func signedChallenge(t *testing.T, priv ed25519.PrivateKey, ceiling int64) string {
	t.Helper()
	m := ap2.Mandate{ID: "mandate-1", Issuer: "user", AgentID: "agent-1", Merchant: "m",
		Rails: []string{"l402"}, MaxTotalSats: ceiling, ExpiresAt: time.Now().Add(time.Hour)}
	m.SignatureHex = hex.EncodeToString(ed25519.Sign(priv, m.Canonical()))
	raw, err := json.Marshal(ap2.Challenge{Mandate: m, RailRaw: "challenge"})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestAP2MandateCeilingCumulativeAndUnsignedRefused(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	rail := &inner{}
	a := &ap2.Adapter{Underlying: rail, IssuerKey: pub, AgentID: "agent-1"}
	resource := quote.Resource{Merchant: "m"}
	raw := signedChallenge(t, priv, 1500)
	quotes, err := a.ParseChallenge(raw, resource)
	if err != nil {
		t.Fatal(err)
	}
	quotes[0].ProtocolFeeSats = 10
	if _, err := a.Execute(context.Background(), quotes[0], "key"); err != nil {
		t.Fatal(err)
	}
	// Second payment under same mandate would exceed cumulative ceiling.
	quotes, err = a.ParseChallenge(raw, resource)
	if err != nil {
		t.Fatal(err)
	}
	quotes[0].ProtocolFeeSats = 10
	if _, err := a.Execute(context.Background(), quotes[0], "key"); err == nil {
		t.Fatal("cumulative ceiling breach paid")
	}
	if rail.calls != 1 {
		t.Fatalf("inner calls %d", rail.calls)
	}
	unsigned := &ap2.Adapter{Underlying: rail, AgentID: "agent-1"}
	if _, err := unsigned.ParseChallenge(raw, resource); err == nil {
		t.Fatal("unsigned mandate accepted without issuer key")
	}
	_ = errors.New
}
