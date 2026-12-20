// Package mpp pays Machine Payments Protocol challenges: the Payment HTTP
// Authentication Scheme (draft-httpauth-payment) from Stripe and Tempo.
// Challenge in WWW-Authenticate: Payment, credential in Authorization:
// Payment, receipt in Payment-Receipt. Intents: charge and session.
package mpp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/novamailinc/bitcoinagents/agentpay/adapter"
	"github.com/novamailinc/bitcoinagents/agentpay/quote"
)

// ChallengeParams are the Payment scheme challenge parameters.
type ChallengeParams struct {
	ID        string `json:"id"`
	Realm     string `json:"realm,omitempty"`
	Method    string `json:"method"` // tempo, stripe, lightning, custom
	Intent    string `json:"intent"` // charge, session, subscription
	Amount    string `json:"amount"` // smallest unit of Currency
	Currency  string `json:"currency"`
	Recipient string `json:"recipient"`
	Expires   string `json:"expires,omitempty"`
}

// Payer fulfills one MPP challenge through a payment method and returns
// the credential payload plus settlement reference.
type Payer interface {
	Fulfill(ctx context.Context, ch ChallengeParams) (credential string, settlementRef string, feeSats int64, err error)
}

type Adapter struct {
	pending       *adapter.PendingStore[ChallengeParams]
	Pay           Payer
	Methods       map[string]bool // methods this agent can pay, empty means all
	SatsPerUnit   int64           // sats per whole currency unit
	Decimals      int
	FeeEstSats    int64
	SessionCapSat int64 // hard cap for session intent, 0 refuses sessions
	Now           func() time.Time
}

func (a *Adapter) Rail() string { return "mpp" }

func (a *Adapter) store() *adapter.PendingStore[ChallengeParams] {
	if a.pending == nil {
		a.pending = adapter.NewPendingStore[ChallengeParams](0, 0, a.Now)
	}
	return a.pending
}

// ParseChallenge reads: Payment id="...", method="...", intent="charge",
// amount="...", currency="...", recipient="..."
// A base64url JSON challenge parameter is also accepted.
func (a *Adapter) ParseChallenge(raw string, resource quote.Resource) ([]quote.Quote, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(strings.ToLower(raw), "payment") {
		return nil, errors.New("not an MPP Payment challenge")
	}
	params := parseAuthParams(strings.TrimSpace(raw[len("Payment"):]))
	ch := ChallengeParams{
		ID: params["id"], Realm: params["realm"], Method: params["method"],
		Intent: params["intent"], Amount: params["amount"],
		Currency: params["currency"], Recipient: params["recipient"],
		Expires: params["expires"],
	}
	if encoded := params["challenge"]; encoded != "" && ch.Amount == "" {
		decoded, err := base64.RawURLEncoding.DecodeString(encoded)
		if err != nil {
			return nil, fmt.Errorf("mpp challenge decode: %w", err)
		}
		if err := json.Unmarshal(decoded, &ch); err != nil {
			return nil, fmt.Errorf("mpp challenge json: %w", err)
		}
	}
	if ch.Method == "" || ch.Amount == "" || ch.Recipient == "" {
		return nil, errors.New("mpp challenge missing method, amount, or recipient")
	}
	if len(a.Methods) > 0 && !a.Methods[ch.Method] {
		return nil, fmt.Errorf("mpp method %s not payable by this agent", ch.Method)
	}
	amount, err := strconv.ParseInt(ch.Amount, 10, 64)
	if err != nil || amount <= 0 {
		return nil, errors.New("mpp amount invalid")
	}
	priceSats := a.toSats(amount)
	if priceSats <= 0 {
		return nil, errors.New("mpp amount converts to zero sats")
	}
	maxPayable := priceSats + a.FeeEstSats + priceSats/10 + 1000
	switch ch.Intent {
	case "charge", "":
		ch.Intent = "charge"
	case "session":
		if a.SessionCapSat <= 0 {
			return nil, errors.New("mpp session refused without a hard cap")
		}
		maxPayable = a.SessionCapSat
		if priceSats > maxPayable {
			return nil, errors.New("mpp session deposit above cap")
		}
	default:
		return nil, fmt.Errorf("mpp intent %s not supported", ch.Intent)
	}
	now := time.Now
	if a.Now != nil {
		now = a.Now
	}
	expires := now().Add(5 * time.Minute)
	if ch.Expires != "" {
		if t, err := time.Parse(time.RFC3339, ch.Expires); err == nil {
			expires = t
		}
	}
	if now().After(expires) {
		return nil, errors.New("mpp challenge expired")
	}
	q := quote.Quote{
		Rail: "mpp", Scheme: ch.Intent, Network: ch.Method, Resource: resource,
		Price:     quote.Amount{Value: amount, Asset: ch.Currency},
		PriceSats: priceSats, FacilitatorSats: a.FeeEstSats,
		PayTo: ch.Recipient, ExpiresAt: expires,
		ChallengeRef:   quote.ChallengeHash(raw),
		MaxPayableSats: maxPayable,
	}
	if err := a.store().Put(q.ChallengeRef, ch); err != nil {
		return nil, err
	}
	return []quote.Quote{q}, nil
}

func (a *Adapter) toSats(smallest int64) int64 {
	if a.SatsPerUnit <= 0 || a.Decimals < 0 || a.Decimals > 18 {
		return 0
	}
	div := int64(1)
	for i := 0; i < a.Decimals; i++ {
		div *= 10
	}
	if smallest > (1<<62)/a.SatsPerUnit {
		return 0
	}
	sats := smallest * a.SatsPerUnit / div
	if sats == 0 && smallest > 0 {
		sats = 1
	}
	return sats
}

func (a *Adapter) Execute(ctx context.Context, q quote.Quote, idempotencyKey string) (adapter.Proof, error) {
	ch, ok := a.store().Take(q.ChallengeRef)
	if !ok {
		return adapter.Proof{}, errors.New("mpp challenge not found, parse first")
	}
	if a.Pay == nil {
		return adapter.Proof{}, errors.New("mpp adapter needs a payer")
	}
	credential, ref, feeSats, err := a.Pay.Fulfill(ctx, ch)
	if err != nil {
		return adapter.Proof{}, fmt.Errorf("mpp fulfill: %w", err)
	}
	if credential == "" || ref == "" {
		return adapter.Proof{}, errors.New("mpp payer returned no credential or reference")
	}
	return adapter.Proof{
		Rail: "mpp", PaymentRef: ref,
		ProofHash:       quote.ChallengeHash(credential),
		PaidSats:        q.PriceSats,
		FacilitatorSats: feeSats,
		AuthHeader:      "Payment " + credential,
	}, nil
}

func (a *Adapter) VerifyProof(q quote.Quote, p adapter.Proof) error {
	if p.Rail != "mpp" || p.PaymentRef == "" || p.PaidSats != q.PriceSats {
		return errors.New("mpp proof does not match quote")
	}
	return nil
}

// parseAuthParams parses key="value" pairs from an auth challenge.
func parseAuthParams(s string) map[string]string {
	out := map[string]string{}
	for len(s) > 0 {
		s = strings.TrimLeft(s, " ,")
		eq := strings.Index(s, "=")
		if eq < 0 {
			break
		}
		key := strings.TrimSpace(s[:eq])
		s = s[eq+1:]
		if strings.HasPrefix(s, `"`) {
			end := strings.Index(s[1:], `"`)
			if end < 0 {
				break
			}
			out[key] = s[1 : 1+end]
			s = s[1+end+1:]
		} else {
			end := strings.Index(s, ",")
			if end < 0 {
				out[key] = strings.TrimSpace(s)
				break
			}
			out[key] = strings.TrimSpace(s[:end])
			s = s[end+1:]
		}
	}
	return out
}
