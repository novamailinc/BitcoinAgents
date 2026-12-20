package pi402_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/novamailinc/bitcoinagents/agentpay/adapter/l402"
	"github.com/novamailinc/bitcoinagents/agentpay/adapter/pi402"
	"github.com/novamailinc/bitcoinagents/agentpay/quote"
)

type payer struct{ preimage string }

func (p payer) PayInvoice(ctx context.Context, invoice string, maxSats int64) (string, int64, error) {
	return p.preimage, 1, nil
}

func TestPi402BundleAllowanceAndCeiling(t *testing.T) {
	preimage := make([]byte, 32)
	preimage[0] = 5
	sum := sha256.Sum256(preimage)
	inner := &l402.Adapter{
		Decode: func(string) (l402.InvoiceInfo, error) {
			return l402.InvoiceInfo{AmountSats: 1000, PaymentHash: hex.EncodeToString(sum[:]),
				ExpiresAt: time.Now().Add(time.Hour)}, nil
		},
		Pay: payer{preimage: hex.EncodeToString(preimage)}, Network: "regtest",
	}
	a := &pi402.Adapter{L402: inner, PerRequestCapSat: 1000}
	offer := pi402.Offer{Model: "model-a", BundleTokens: 5000, PriceMsat: 1000000,
		ValidDays: 30, Seller: "seller",
		L402Challenge: `L402 macaroon="mac", invoice="lnbcrt1test"`}
	raw, _ := json.Marshal(offer)
	quotes, err := a.ParseChallenge(string(raw), quote.Resource{Merchant: "seller"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Execute(context.Background(), quotes[0], "key"); err != nil {
		t.Fatal(err)
	}
	remaining, err := a.SpendTokens("model-a", 2000)
	if err != nil || remaining != 3000 {
		t.Fatalf("remaining %d err %v", remaining, err)
	}
	if _, err := a.SpendTokens("model-a", -1); err == nil {
		t.Fatal("negative spend accepted")
	}
	if _, err := a.SpendTokens("model-a", 4000); err == nil {
		t.Fatal("overspend accepted")
	}
	offer.PriceMsat = 2000000
	raw, _ = json.Marshal(offer)
	if _, err := a.ParseChallenge(string(raw), quote.Resource{}); err == nil {
		t.Fatal("bundle above ceiling quoted")
	}
}
