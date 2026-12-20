package lnurl_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/novamailinc/bitcoinagents/agentpay/adapter/l402"
	"github.com/novamailinc/bitcoinagents/agentpay/adapter/lnurl"
	"github.com/novamailinc/bitcoinagents/agentpay/quote"
)

type fetcher struct{ body string }

func (f fetcher) Get(ctx context.Context, url string) ([]byte, error) { return []byte(f.body), nil }

type payer struct{ preimage string }

func (p payer) PayInvoice(ctx context.Context, invoice string, maxSats int64) (string, int64, error) {
	return p.preimage, 1, nil
}

func TestLNURLSwapRefusedAndHappyPath(t *testing.T) {
	preimage := make([]byte, 32)
	preimage[0] = 9
	sum := sha256.Sum256(preimage)
	amount := int64(1000)
	a := &lnurl.Adapter{
		Fetch:      fetcher{body: `{"pr":"lnbcrt1invoice","status":"OK"}`},
		AmountSats: 1000, Network: "regtest",
		DecodeInvoice: func(string) (l402.InvoiceInfo, error) {
			return l402.InvoiceInfo{AmountSats: amount, PaymentHash: hex.EncodeToString(sum[:]),
				ExpiresAt: time.Now().Add(time.Hour)}, nil
		},
		PayInvoice: payer{preimage: hex.EncodeToString(preimage)},
	}
	raw := `{"callback":"https://merchant.example/lnurl/callback","minSendable":1000,"maxSendable":2000000,"metadata":"[]","tag":"payRequest"}`
	quotes, err := a.ParseChallenge(raw, quote.Resource{Merchant: "m"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Execute(context.Background(), quotes[0], "key"); err != nil {
		t.Fatal(err)
	}
	// Swapped callback amount refuses.
	amount = 2000
	quotes, err = a.ParseChallenge(raw, quote.Resource{Merchant: "m"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Execute(context.Background(), quotes[0], "key"); err == nil {
		t.Fatal("swapped amount paid")
	}
	// Plain http callback refuses at quote time.
	bad := `{"callback":"http://merchant.example/cb","minSendable":1000,"maxSendable":2000000,"metadata":"[]","tag":"payRequest"}`
	if _, err := a.ParseChallenge(bad, quote.Resource{}); err == nil {
		t.Fatal("http callback quoted")
	}
	_ = errors.New
}
