// Package l402 pays L402 challenges: Lightning invoice plus macaroon
// credential. Legacy LSAT naming is accepted on read, never emitted.
package l402

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/novamailinc/bitcoinagents/agentpay/adapter"
	"github.com/novamailinc/bitcoinagents/agentpay/quote"
)

// InvoiceInfo is what the node decodes from a BOLT11 invoice.
type InvoiceInfo struct {
	AmountSats  int64
	PaymentHash string
	Payee       string
	ExpiresAt   time.Time
}

// Decoder is supplied by the node layer (real BOLT11 decode in production).
type Decoder func(invoice string) (InvoiceInfo, error)

// Payer pays an invoice through the node and returns the preimage.
type Payer interface {
	PayInvoice(ctx context.Context, invoice string, maxSats int64) (preimage string, routingFeeSats int64, err error)
}

type Adapter struct {
	pending       *adapter.PendingStore[pending]
	Decode        Decoder
	Pay           Payer
	Network       string // bitcoin, signet, regtest
	RoutingEstBps int64  // routing fee estimate in basis points of amount
	Now           func() time.Time
}

func (a *Adapter) Rail() string { return "l402" }

var challengeRe = regexp.MustCompile(`(?i)(?:L402|LSAT)\s+macaroon="([^"]+)",\s*invoice="([^"]+)"`)

// ParseChallenge reads WWW-Authenticate: L402 macaroon="...", invoice="..."
func (a *Adapter) ParseChallenge(raw string, resource quote.Resource) ([]quote.Quote, error) {
	m := challengeRe.FindStringSubmatch(raw)
	if m == nil {
		return nil, errors.New("not an L402 challenge")
	}
	if a.Decode == nil {
		return nil, errors.New("l402 adapter needs an invoice decoder")
	}
	info, err := a.Decode(m[2])
	if err != nil {
		return nil, fmt.Errorf("decode invoice: %w", err)
	}
	if info.AmountSats <= 0 || info.PaymentHash == "" {
		return nil, errors.New("invoice amount or payment hash missing")
	}
	now := time.Now
	if a.Now != nil {
		now = a.Now
	}
	if !info.ExpiresAt.IsZero() && now().After(info.ExpiresAt) {
		return nil, errors.New("invoice expired")
	}
	routing := info.AmountSats * a.RoutingEstBps / 10000
	network := a.Network
	if network == "" {
		network = "bitcoin"
	}
	q := quote.Quote{
		Rail:           "l402",
		Scheme:         "invoice",
		Network:        network,
		Resource:       resource,
		Price:          quote.Amount{Value: info.AmountSats, Asset: "BTC"},
		PriceSats:      info.AmountSats,
		RoutingFeeSats: routing,
		PayTo:          info.Payee,
		ExpiresAt:      info.ExpiresAt,
		ChallengeRef:   quote.ChallengeHash(raw),
		// Cap covers price plus routing estimate plus protocol fee room.
		MaxPayableSats: info.AmountSats + routing + info.AmountSats/10 + 1000,
	}
	// Stash the credential material reference in the challenge hash binding.
	// Raw macaroon and invoice travel through Execute via the vault in
	// production; here the adapter keeps them keyed by challenge hash.
	if err := a.store().Put(q.ChallengeRef, pending{macaroon: m[1], invoice: m[2], info: info}); err != nil {
		return nil, err
	}
	return []quote.Quote{q}, nil
}

type pending struct {
	macaroon string
	invoice  string
	info     InvoiceInfo
}

func (a *Adapter) store() *adapter.PendingStore[pending] {
	if a.pending == nil {
		a.pending = adapter.NewPendingStore[pending](0, 0, a.Now)
	}
	return a.pending
}

// Execute pays the invoice and builds the L402 authorization credential.
func (a *Adapter) Execute(ctx context.Context, q quote.Quote, idempotencyKey string) (adapter.Proof, error) {
	p, ok := a.store().Take(q.ChallengeRef)
	if !ok {
		return adapter.Proof{}, errors.New("l402 challenge not found, parse first")
	}
	if a.Pay == nil {
		return adapter.Proof{}, errors.New("l402 adapter needs a payer")
	}
	preimage, routingFee, err := a.Pay.PayInvoice(ctx, p.invoice, q.MaxPayableSats)
	if err != nil {
		return adapter.Proof{}, fmt.Errorf("pay invoice: %w", err)
	}
	if err := CheckPreimage(preimage, p.info.PaymentHash); err != nil {
		return adapter.Proof{}, err
	}
	return adapter.Proof{
		Rail:           "l402",
		PaymentRef:     p.info.PaymentHash,
		ProofHash:      quote.ChallengeHash(preimage),
		PaidSats:       p.info.AmountSats,
		RoutingFeeSats: routingFee,
		AuthHeader:     "L402 " + p.macaroon + ":" + preimage,
	}, nil
}

func (a *Adapter) VerifyProof(q quote.Quote, p adapter.Proof) error {
	if p.Rail != "l402" || p.PaymentRef == "" || p.PaidSats != q.PriceSats {
		return errors.New("l402 proof does not match quote")
	}
	return nil
}

// CheckPreimage verifies sha256(preimage) equals the payment hash.
// Preimage and hash are hex. This is the Lightning payment proof itself.
func CheckPreimage(preimageHex, paymentHashHex string) error {
	raw, err := hex.DecodeString(strings.TrimSpace(preimageHex))
	if err != nil || len(raw) != 32 {
		return errors.New("preimage is not 32 byte hex")
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != strings.ToLower(paymentHashHex) {
		return errors.New("preimage does not match payment hash")
	}
	return nil
}
