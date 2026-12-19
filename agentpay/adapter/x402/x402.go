// Package x402 pays x402 challenges: a signed payment payload attached to
// one request, settled through a facilitator. Exact scheme first. Upto is
// refused unless a hard authorized ceiling is configured.
package x402

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/novamailinc/bitcoinagents/agentpay/adapter"
	"github.com/novamailinc/bitcoinagents/agentpay/quote"
)

// Requirement is one entry of the x402 accepts array.
type Requirement struct {
	Scheme            string `json:"scheme"`
	Network           string `json:"network"`
	MaxAmountRequired string `json:"maxAmountRequired"`
	Resource          string `json:"resource"`
	Description       string `json:"description,omitempty"`
	PayTo             string `json:"payTo"`
	Asset             string `json:"asset"`
	MaxTimeoutSeconds int    `json:"maxTimeoutSeconds,omitempty"`
}

// Challenge is the x402 402 response body.
type Challenge struct {
	X402Version int           `json:"x402Version"`
	Accepts     []Requirement `json:"accepts"`
	Error       string        `json:"error,omitempty"`
}

// Signer signs a payment payload for one requirement and returns the
// X-PAYMENT header value. Signing keys never leave the vault.
type Signer interface {
	SignPayload(ctx context.Context, req Requirement) (header string, err error)
}

// Facilitator verifies and settles signed payloads.
type Facilitator interface {
	Settle(ctx context.Context, header string, req Requirement) (settlementRef string, facilitatorFeeSats int64, err error)
}

type Adapter struct {
	Sign               Signer
	Facilitate         Facilitator
	Networks           map[string]bool // networks this agent can pay
	Asset              string          // asset symbol, for example USDC
	SatsPerUnit        int64           // sats per whole asset unit at quote time
	AssetDecimals      int             // decimals of the asset smallest unit
	RateSource         string
	UptoCeilingSat     int64 // 0 refuses upto scheme
	FacilitatorEstSats int64 // facilitator fee estimate included in quote
	Now                func() time.Time
}

func (a *Adapter) Rail() string { return "x402" }

// ParseChallenge reads the x402 JSON body into quotes.
func (a *Adapter) ParseChallenge(raw string, resource quote.Resource) ([]quote.Quote, error) {
	var ch Challenge
	if err := json.Unmarshal([]byte(raw), &ch); err != nil {
		return nil, fmt.Errorf("not an x402 challenge: %w", err)
	}
	if len(ch.Accepts) == 0 {
		return nil, errors.New("x402 challenge has no accepts")
	}
	now := time.Now
	if a.Now != nil {
		now = a.Now
	}
	var quotes []quote.Quote
	for _, req := range ch.Accepts {
		if len(a.Networks) > 0 && !a.Networks[req.Network] {
			continue
		}
		amount, err := strconv.ParseInt(req.MaxAmountRequired, 10, 64)
		if err != nil || amount <= 0 {
			continue
		}
		priceSats := a.toSats(amount)
		if priceSats <= 0 {
			continue
		}
		maxPayable := priceSats + priceSats/10 + 1000
		switch req.Scheme {
		case "exact":
		case "upto":
			if a.UptoCeilingSat <= 0 {
				continue // unbounded schemes stay disabled
			}
			maxPayable = a.UptoCeilingSat
			if priceSats > maxPayable {
				continue
			}
		default:
			continue
		}
		expires := now().Add(5 * time.Minute)
		if req.MaxTimeoutSeconds > 0 {
			expires = now().Add(time.Duration(req.MaxTimeoutSeconds) * time.Second)
		}
		q := quote.Quote{
			Rail:            "x402",
			Scheme:          req.Scheme,
			Network:         req.Network,
			Resource:        resource,
			Price:           quote.Amount{Value: amount, Asset: a.Asset},
			PriceSats:       priceSats,
			FacilitatorSats: a.FacilitatorEstSats,
			RateSource:      a.RateSource,
			RateTime:        now(),
			PayTo:           req.PayTo,
			ExpiresAt:       expires,
			ChallengeRef:    quote.ChallengeHash(raw + req.Network + req.Scheme),
			MaxPayableSats:  maxPayable,
		}
		pendingStore[q.ChallengeRef] = req
		quotes = append(quotes, q)
	}
	if len(quotes) == 0 {
		return nil, errors.New("no x402 requirement this agent can pay")
	}
	return quotes, nil
}

var pendingStore = map[string]Requirement{}

func (a *Adapter) toSats(smallest int64) int64 {
	if a.SatsPerUnit <= 0 {
		return 0
	}
	div := int64(1)
	for i := 0; i < a.AssetDecimals; i++ {
		div *= 10
	}
	sats := smallest * a.SatsPerUnit / div
	if sats == 0 && smallest > 0 {
		sats = 1 // never quote a real price as free
	}
	return sats
}

// Execute signs the payload and settles through the facilitator.
func (a *Adapter) Execute(ctx context.Context, q quote.Quote, idempotencyKey string) (adapter.Proof, error) {
	req, ok := pendingStore[q.ChallengeRef]
	if !ok {
		return adapter.Proof{}, errors.New("x402 challenge not found, parse first")
	}
	if a.Sign == nil || a.Facilitate == nil {
		return adapter.Proof{}, errors.New("x402 adapter needs signer and facilitator")
	}
	header, err := a.Sign.SignPayload(ctx, req)
	if err != nil {
		return adapter.Proof{}, fmt.Errorf("sign payload: %w", err)
	}
	ref, facilitatorFee, err := a.Facilitate.Settle(ctx, header, req)
	if err != nil {
		return adapter.Proof{}, fmt.Errorf("facilitator settle: %w", err)
	}
	if ref == "" {
		return adapter.Proof{}, errors.New("facilitator returned no settlement reference")
	}
	return adapter.Proof{
		Rail:            "x402",
		PaymentRef:      ref,
		ProofHash:       quote.ChallengeHash(header),
		PaidSats:        q.PriceSats,
		FacilitatorSats: facilitatorFee,
		AuthHeader:      header,
	}, nil
}

func (a *Adapter) VerifyProof(q quote.Quote, p adapter.Proof) error {
	if p.Rail != "x402" || p.PaymentRef == "" || p.PaidSats != q.PriceSats {
		return errors.New("x402 proof does not match quote")
	}
	return nil
}
