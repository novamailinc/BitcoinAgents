// Package lnurl pays LNURL-pay (LUD-06) and Lightning addresses:
// resolve the payRequest, request an invoice for the chosen amount,
// verify the invoice amount matches, then pay through the node.
package lnurl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/novamailinc/bitcoinagents/agentpay/adapter"
	"github.com/novamailinc/bitcoinagents/agentpay/adapter/l402"
	"github.com/novamailinc/bitcoinagents/agentpay/quote"
)

// PayRequest is the LUD-06 first response.
type PayRequest struct {
	Callback    string `json:"callback"`
	MinSendable int64  `json:"minSendable"` // millisats
	MaxSendable int64  `json:"maxSendable"` // millisats
	Metadata    string `json:"metadata"`
	Tag         string `json:"tag"`
}

// Fetcher GETs a URL and returns the body. Injected for tests and Tor.
type Fetcher interface {
	Get(ctx context.Context, url string) ([]byte, error)
}

type HTTPFetcher struct{ Client *http.Client }

func (f HTTPFetcher) Get(ctx context.Context, url string) ([]byte, error) {
	client := f.Client
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	if err := CheckFetchURL(url); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("lnurl fetch status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}

type Adapter struct {
	pending       *adapter.PendingStore[pending]
	Fetch         Fetcher
	DecodeInvoice l402.Decoder
	PayInvoice    l402.Payer
	Network       string
	RoutingEstBps int64
	// AmountSats is what the agent chooses to pay inside the merchant range.
	AmountSats int64
	Now        func() time.Time
}

func (a *Adapter) Rail() string { return "lnurl" }

type pending struct {
	callback string
	amount   int64
}

func (a *Adapter) store() *adapter.PendingStore[pending] {
	if a.pending == nil {
		a.pending = adapter.NewPendingStore[pending](0, 0, a.Now)
	}
	return a.pending
}

// CheckFetchURL refuses plain http and credential bearing URLs. Loopback
// http stays allowed for local test merchants only.
func CheckFetchURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return errors.New("lnurl url invalid")
	}
	if u.User != nil {
		return errors.New("lnurl url must not carry credentials")
	}
	host := u.Hostname()
	loopback := host == "localhost" || host == "127.0.0.1" || host == "::1"
	if u.Scheme != "https" && !(loopback && u.Scheme == "http") {
		return errors.New("lnurl url must be https")
	}
	return nil
}

// ParseChallenge accepts a Lightning address (name@domain), an lnurlp://
// URL, or a raw payRequest JSON body.
func (a *Adapter) ParseChallenge(raw string, resource quote.Resource) ([]quote.Quote, error) {
	raw = strings.TrimSpace(raw)
	var pr PayRequest
	switch {
	case strings.HasPrefix(raw, "{"):
		if err := json.Unmarshal([]byte(raw), &pr); err != nil {
			return nil, fmt.Errorf("not an lnurl payRequest: %w", err)
		}
	case strings.Contains(raw, "@"):
		parts := strings.SplitN(raw, "@", 2)
		url := fmt.Sprintf("https://%s/.well-known/lnurlp/%s", parts[1], parts[0])
		body, err := a.fetch(url)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(body, &pr); err != nil {
			return nil, fmt.Errorf("lnurlp response: %w", err)
		}
	case strings.HasPrefix(raw, "lnurlp://"):
		body, err := a.fetch("https://" + strings.TrimPrefix(raw, "lnurlp://"))
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(body, &pr); err != nil {
			return nil, fmt.Errorf("lnurlp response: %w", err)
		}
	default:
		return nil, errors.New("not a lightning address, lnurlp url, or payRequest")
	}
	if pr.Tag != "payRequest" || pr.Callback == "" {
		return nil, errors.New("lnurl response is not a payRequest")
	}
	if err := CheckFetchURL(pr.Callback); err != nil {
		return nil, err
	}
	if pr.MinSendable <= 0 || pr.MaxSendable < pr.MinSendable {
		return nil, errors.New("lnurl sendable range invalid")
	}
	amount := a.AmountSats
	if amount <= 0 {
		amount = pr.MinSendable / 1000
	}
	if amount > (1<<62)/1000 || amount*1000 < pr.MinSendable || amount*1000 > pr.MaxSendable {
		return nil, fmt.Errorf("amount %d sats outside merchant range %d to %d msat",
			amount, pr.MinSendable, pr.MaxSendable)
	}
	network := a.Network
	if network == "" {
		network = "bitcoin"
	}
	routing := amount * a.RoutingEstBps / 10000
	q := quote.Quote{
		Rail: "lnurl", Scheme: "payRequest", Network: network, Resource: resource,
		Price:     quote.Amount{Value: amount, Asset: "BTC"},
		PriceSats: amount, RoutingFeeSats: routing,
		PayTo: pr.Callback, ChallengeRef: quote.ChallengeHash(raw),
		MaxPayableSats: amount + routing + amount/10 + 1000,
	}
	if err := a.store().Put(q.ChallengeRef, pending{callback: pr.Callback, amount: amount}); err != nil {
		return nil, err
	}
	return []quote.Quote{q}, nil
}

func (a *Adapter) fetch(url string) ([]byte, error) {
	if a.Fetch == nil {
		return nil, errors.New("lnurl adapter needs a fetcher")
	}
	return a.Fetch.Get(context.Background(), url)
}

// Execute requests the invoice from the callback, verifies its amount
// equals the quote, then pays it. A swapped amount is refused.
func (a *Adapter) Execute(ctx context.Context, q quote.Quote, idempotencyKey string) (adapter.Proof, error) {
	p, ok := a.store().Take(q.ChallengeRef)
	if !ok {
		return adapter.Proof{}, errors.New("lnurl challenge not found, parse first")
	}
	if a.Fetch == nil || a.DecodeInvoice == nil || a.PayInvoice == nil {
		return adapter.Proof{}, errors.New("lnurl adapter needs fetcher, decoder, payer")
	}
	sep := "?"
	if strings.Contains(p.callback, "?") {
		sep = "&"
	}
	body, err := a.Fetch.Get(ctx, fmt.Sprintf("%s%samount=%d", p.callback, sep, p.amount*1000))
	if err != nil {
		return adapter.Proof{}, fmt.Errorf("lnurl callback: %w", err)
	}
	var cb struct {
		PR     string `json:"pr"`
		Status string `json:"status"`
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(body, &cb); err != nil {
		return adapter.Proof{}, fmt.Errorf("lnurl callback response: %w", err)
	}
	if cb.PR == "" {
		return adapter.Proof{}, fmt.Errorf("lnurl callback refused: %s", cb.Reason)
	}
	info, err := a.DecodeInvoice(cb.PR)
	if err != nil {
		return adapter.Proof{}, fmt.Errorf("decode lnurl invoice: %w", err)
	}
	if info.AmountSats != p.amount {
		return adapter.Proof{}, fmt.Errorf("lnurl invoice amount %d swapped from quote %d",
			info.AmountSats, p.amount)
	}
	preimage, routingFee, err := a.PayInvoice.PayInvoice(ctx, cb.PR, q.MaxPayableSats)
	if err != nil {
		return adapter.Proof{}, fmt.Errorf("pay lnurl invoice: %w", err)
	}
	if err := l402.CheckPreimage(preimage, info.PaymentHash); err != nil {
		return adapter.Proof{}, err
	}
	return adapter.Proof{
		Rail: "lnurl", PaymentRef: info.PaymentHash,
		ProofHash: quote.ChallengeHash(preimage),
		PaidSats:  p.amount, RoutingFeeSats: routingFee,
		AuthHeader: preimage,
	}, nil
}

func (a *Adapter) VerifyProof(q quote.Quote, p adapter.Proof) error {
	if p.Rail != "lnurl" || p.PaymentRef == "" || p.PaidSats != q.PriceSats {
		return errors.New("lnurl proof does not match quote")
	}
	return nil
}
