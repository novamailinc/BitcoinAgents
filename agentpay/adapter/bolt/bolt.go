// Package bolt pays direct Lightning offers with no 402 flow:
// BOLT11 invoices and BOLT12 offers.
package bolt

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/novamailinc/bitcoinagents/agentpay/adapter"
	"github.com/novamailinc/bitcoinagents/agentpay/adapter/l402"
	"github.com/novamailinc/bitcoinagents/agentpay/quote"
)

// OfferInfo is what the node decodes from a BOLT12 offer.
type OfferInfo struct {
	AmountSats int64 // 0 means payer chooses, refused without a ceiling
	OfferID    string
	Payee      string
	ExpiresAt  time.Time
}

type OfferDecoder func(offer string) (OfferInfo, error)

// OfferPayer pays a BOLT12 offer and returns the preimage.
type OfferPayer interface {
	PayOffer(ctx context.Context, offer string, amountSats, maxSats int64) (preimage, paymentHash string, routingFeeSats int64, err error)
}

type Adapter struct {
	pending       *adapter.PendingStore[pending]
	DecodeInvoice l402.Decoder
	PayInvoice    l402.Payer
	DecodeOffer   OfferDecoder
	PayOffer      OfferPayer
	Network       string
	RoutingEstBps int64
	// AmountlessCeilingSats bounds amountless BOLT12 offers. 0 refuses them.
	AmountlessCeilingSats int64
	Now                   func() time.Time
}

func (a *Adapter) Rail() string { return "bolt" }

type pending struct {
	kind    string // bolt11 or bolt12
	raw     string
	amount  int64
	payHash string
}

func (a *Adapter) store() *adapter.PendingStore[pending] {
	if a.pending == nil {
		a.pending = adapter.NewPendingStore[pending](0, 0, a.Now)
	}
	return a.pending
}

// ParseChallenge accepts a bare BOLT11 invoice (lnbc, lntb, lnbcrt) or a
// BOLT12 offer (lno1) as the challenge string.
func (a *Adapter) ParseChallenge(raw string, resource quote.Resource) ([]quote.Quote, error) {
	raw = strings.TrimSpace(raw)
	network := a.Network
	if network == "" {
		network = "bitcoin"
	}
	now := time.Now
	if a.Now != nil {
		now = a.Now
	}
	switch {
	case strings.HasPrefix(raw, "lnbc"), strings.HasPrefix(raw, "lntb"):
		if a.DecodeInvoice == nil {
			return nil, errors.New("bolt adapter needs an invoice decoder")
		}
		info, err := a.DecodeInvoice(raw)
		if err != nil {
			return nil, fmt.Errorf("decode bolt11: %w", err)
		}
		if info.AmountSats <= 0 || info.PaymentHash == "" {
			return nil, errors.New("bolt11 amount or payment hash missing")
		}
		if !info.ExpiresAt.IsZero() && now().After(info.ExpiresAt) {
			return nil, errors.New("bolt11 invoice expired")
		}
		routing := info.AmountSats * a.RoutingEstBps / 10000
		q := quote.Quote{
			Rail: "bolt", Scheme: "bolt11", Network: network, Resource: resource,
			Price:     quote.Amount{Value: info.AmountSats, Asset: "BTC"},
			PriceSats: info.AmountSats, RoutingFeeSats: routing,
			PayTo: info.Payee, ExpiresAt: info.ExpiresAt,
			ChallengeRef:   quote.ChallengeHash(raw),
			MaxPayableSats: info.AmountSats + routing + info.AmountSats/10 + 1000,
		}
		if err := a.store().Put(q.ChallengeRef, pending{kind: "bolt11", raw: raw, amount: info.AmountSats, payHash: info.PaymentHash}); err != nil {
			return nil, err
		}
		return []quote.Quote{q}, nil
	case strings.HasPrefix(raw, "lno1"):
		if a.DecodeOffer == nil {
			return nil, errors.New("bolt adapter needs an offer decoder")
		}
		info, err := a.DecodeOffer(raw)
		if err != nil {
			return nil, fmt.Errorf("decode bolt12: %w", err)
		}
		amount := info.AmountSats
		if amount <= 0 {
			if a.AmountlessCeilingSats <= 0 {
				return nil, errors.New("amountless bolt12 offer refused without ceiling")
			}
			amount = a.AmountlessCeilingSats
		}
		if !info.ExpiresAt.IsZero() && now().After(info.ExpiresAt) {
			return nil, errors.New("bolt12 offer expired")
		}
		routing := amount * a.RoutingEstBps / 10000
		q := quote.Quote{
			Rail: "bolt", Scheme: "bolt12", Network: network, Resource: resource,
			Price:     quote.Amount{Value: amount, Asset: "BTC"},
			PriceSats: amount, RoutingFeeSats: routing,
			PayTo: info.Payee, ExpiresAt: info.ExpiresAt,
			ChallengeRef:   quote.ChallengeHash(raw),
			MaxPayableSats: amount + routing + amount/10 + 1000,
		}
		if err := a.store().Put(q.ChallengeRef, pending{kind: "bolt12", raw: raw, amount: amount}); err != nil {
			return nil, err
		}
		return []quote.Quote{q}, nil
	}
	return nil, errors.New("not a bolt11 invoice or bolt12 offer")
}

func (a *Adapter) Execute(ctx context.Context, q quote.Quote, idempotencyKey string) (adapter.Proof, error) {
	p, ok := a.store().Take(q.ChallengeRef)
	if !ok {
		return adapter.Proof{}, errors.New("bolt challenge not found, parse first")
	}
	switch p.kind {
	case "bolt11":
		if a.PayInvoice == nil {
			return adapter.Proof{}, errors.New("bolt adapter needs an invoice payer")
		}
		preimage, routingFee, err := a.PayInvoice.PayInvoice(ctx, p.raw, q.MaxPayableSats)
		if err != nil {
			return adapter.Proof{}, fmt.Errorf("pay bolt11: %w", err)
		}
		if err := l402.CheckPreimage(preimage, p.payHash); err != nil {
			return adapter.Proof{}, err
		}
		return adapter.Proof{
			Rail: "bolt", PaymentRef: p.payHash,
			ProofHash: quote.ChallengeHash(preimage),
			PaidSats:  p.amount, RoutingFeeSats: routingFee,
			AuthHeader: preimage,
		}, nil
	case "bolt12":
		if a.PayOffer == nil {
			return adapter.Proof{}, errors.New("bolt adapter needs an offer payer")
		}
		preimage, paymentHash, routingFee, err := a.PayOffer.PayOffer(ctx, p.raw, p.amount, q.MaxPayableSats)
		if err != nil {
			return adapter.Proof{}, fmt.Errorf("pay bolt12: %w", err)
		}
		if paymentHash == "" {
			return adapter.Proof{}, errors.New("bolt12 payment returned no payment hash")
		}
		if err := l402.CheckPreimage(preimage, paymentHash); err != nil {
			return adapter.Proof{}, err
		}
		return adapter.Proof{
			Rail: "bolt", PaymentRef: paymentHash,
			ProofHash: quote.ChallengeHash(preimage),
			PaidSats:  p.amount, RoutingFeeSats: routingFee,
			AuthHeader: preimage,
		}, nil
	}
	return adapter.Proof{}, errors.New("unknown bolt kind")
}

func (a *Adapter) VerifyProof(q quote.Quote, p adapter.Proof) error {
	if p.Rail != "bolt" || p.PaymentRef == "" || p.PaidSats != q.PriceSats {
		return errors.New("bolt proof does not match quote")
	}
	return nil
}
