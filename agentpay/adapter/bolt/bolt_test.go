package bolt_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"github.com/novamailinc/bitcoinagents/agentpay/adapter/bolt"
	"github.com/novamailinc/bitcoinagents/agentpay/adapter/l402"
	"github.com/novamailinc/bitcoinagents/agentpay/quote"
)

type payer struct{ preimage string }

func (p payer) PayInvoice(ctx context.Context, invoice string, maxSats int64) (string, int64, error) {
	return p.preimage, 1, nil
}

func TestBolt11AndAmountlessBolt12(t *testing.T) {
	preimage := make([]byte, 32)
	preimage[0] = 3
	sum := sha256.Sum256(preimage)
	a := &bolt.Adapter{
		DecodeInvoice: func(string) (l402.InvoiceInfo, error) {
			return l402.InvoiceInfo{AmountSats: 500, PaymentHash: hex.EncodeToString(sum[:]),
				ExpiresAt: time.Now().Add(time.Hour)}, nil
		},
		PayInvoice:  payer{preimage: hex.EncodeToString(preimage)},
		DecodeOffer: func(string) (bolt.OfferInfo, error) { return bolt.OfferInfo{AmountSats: 0}, nil },
		Network:     "regtest",
	}
	quotes, err := a.ParseChallenge("lnbcrt1test", quote.Resource{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Execute(context.Background(), quotes[0], "key"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Execute(context.Background(), quotes[0], "key"); err == nil {
		t.Fatal("replay succeeded")
	}
	if _, err := a.ParseChallenge("lno1test", quote.Resource{}); err == nil {
		t.Fatal("amountless offer quoted without ceiling")
	}
}
