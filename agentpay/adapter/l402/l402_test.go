package l402_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/novamailinc/bitcoinagents/agentpay/adapter/l402"
	"github.com/novamailinc/bitcoinagents/agentpay/quote"
)

type payer struct{ preimage string }

func (p payer) PayInvoice(ctx context.Context, invoice string, maxSats int64) (string, int64, error) {
	return p.preimage, 1, nil
}

func TestL402PayVerifyReplay(t *testing.T) {
	preimage := make([]byte, 32)
	preimage[0] = 7
	sum := sha256.Sum256(preimage)
	info := l402.InvoiceInfo{AmountSats: 1000, PaymentHash: hex.EncodeToString(sum[:]),
		Payee: "node", ExpiresAt: time.Now().Add(time.Hour)}
	a := &l402.Adapter{
		Decode:  func(string) (l402.InvoiceInfo, error) { return info, nil },
		Pay:     payer{preimage: hex.EncodeToString(preimage)},
		Network: "regtest",
	}
	raw := `L402 macaroon="mac", invoice="lnbcrt1test"`
	quotes, err := a.ParseChallenge(raw, quote.Resource{Merchant: "m"})
	if err != nil {
		t.Fatal(err)
	}
	proof, err := a.Execute(context.Background(), quotes[0], "key")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.VerifyProof(quotes[0], proof); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Execute(context.Background(), quotes[0], "key"); err == nil {
		t.Fatal("replay execute succeeded")
	}
}

func TestL402RefusesBadPreimageAndExpired(t *testing.T) {
	info := l402.InvoiceInfo{AmountSats: 1000, PaymentHash: hex.EncodeToString(make([]byte, 32)),
		ExpiresAt: time.Now().Add(time.Hour)}
	a := &l402.Adapter{
		Decode: func(string) (l402.InvoiceInfo, error) { return info, nil },
		Pay:    payer{preimage: hex.EncodeToString(make([]byte, 32))},
	}
	quotes, err := a.ParseChallenge(`LSAT macaroon="mac", invoice="lnbcrt1test"`, quote.Resource{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Execute(context.Background(), quotes[0], "key"); err == nil {
		t.Fatal("bad preimage accepted")
	}
	expired := &l402.Adapter{Decode: func(string) (l402.InvoiceInfo, error) {
		info.ExpiresAt = time.Now().Add(-time.Hour)
		return info, nil
	}}
	if _, err := expired.ParseChallenge(`L402 macaroon="mac", invoice="lnbcrt1test"`, quote.Resource{}); err == nil {
		t.Fatal("expired invoice quoted")
	}
	if _, err := a.ParseChallenge("nope", quote.Resource{}); err == nil {
		t.Fatal("garbage challenge quoted")
	}
	_ = errors.New
}
