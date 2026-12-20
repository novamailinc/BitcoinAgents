package mpp_test

import (
	"context"
	"errors"
	"testing"

	"github.com/novamailinc/bitcoinagents/agentpay/adapter/mpp"
	"github.com/novamailinc/bitcoinagents/agentpay/quote"
)

type payer struct{ calls int }

func (p *payer) Fulfill(ctx context.Context, ch mpp.ChallengeParams) (string, string, int64, error) {
	p.calls++
	return "credential", "settlement-ref", 2, nil
}

func TestMPPChargeAndSessionRefusal(t *testing.T) {
	p := &payer{}
	a := &mpp.Adapter{Pay: p, SatsPerUnit: 100000, Decimals: 2, FeeEstSats: 2}
	raw := `Payment id="1", method="lightning", intent="charge", amount="100", currency="USD", recipient="merchant"`
	quotes, err := a.ParseChallenge(raw, quote.Resource{Merchant: "m"})
	if err != nil {
		t.Fatal(err)
	}
	if quotes[0].PriceSats != 100000 {
		t.Fatalf("price sats %d", quotes[0].PriceSats)
	}
	proof, err := a.Execute(context.Background(), quotes[0], "key")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.VerifyProof(quotes[0], proof); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Execute(context.Background(), quotes[0], "key"); err == nil {
		t.Fatal("replay succeeded")
	}
	session := `Payment id="2", method="lightning", intent="session", amount="100", currency="USD", recipient="merchant"`
	if _, err := a.ParseChallenge(session, quote.Resource{}); err == nil {
		t.Fatal("session quoted without cap")
	}
	_ = errors.New
}
