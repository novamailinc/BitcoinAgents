// Package router is the agent payment router: challenge in, cheapest true
// total chosen, budget reserved, rail executed, delivery verified, protocol
// fee accrued, one receipt out.
package router

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/novamailinc/bitcoinagents/agentpay/adapter"
	"github.com/novamailinc/bitcoinagents/agentpay/fee"
	"github.com/novamailinc/bitcoinagents/agentpay/policy"
	"github.com/novamailinc/bitcoinagents/agentpay/quote"
	"github.com/novamailinc/bitcoinagents/agentpay/receipt"
)

// Receipt is the one format every rail produces.
type Receipt struct {
	ID              string    `json:"receipt_id"`
	QuoteHash       string    `json:"quote_hash"`
	AgentID         string    `json:"agent_id"`
	Merchant        string    `json:"merchant"`
	ResourceURL     string    `json:"resource_url"`
	Rail            string    `json:"rail"`
	Scheme          string    `json:"scheme"`
	Network         string    `json:"network"`
	PriceSats       int64     `json:"price_sats"`
	RoutingFeeSats  int64     `json:"routing_fee_sats"`
	FacilitatorSats int64     `json:"facilitator_fee_sats"`
	ProtocolFeeSats int64     `json:"protocol_fee_sats"`
	TreasurySats    int64     `json:"treasury_sats"`
	OperatorSats    int64     `json:"operator_sats"`
	TrueTotalSats   int64     `json:"true_total_sats"`
	PaymentRef      string    `json:"payment_ref"`
	ProofHash       string    `json:"proof_hash"`
	ResponseHash    string    `json:"response_hash,omitempty"`
	DeliveryStatus  string    `json:"delivery_status"` // delivered, failed
	ChallengeRef    string    `json:"challenge_ref,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
}

// Deliver retries the paid request with the credential and returns the
// response body. Payment alone is not success; delivery must verify.
type Deliver func(ctx context.Context, authHeader string) (body []byte, err error)

// PolicyEngine is the budget surface the router needs. The in memory
// policy engine and the persistent store both satisfy it.
type PolicyEngine interface {
	Reserve(scopes []string, quoteHash string, amountSats int64) (*policy.Reservation, error)
	Settle(id string, trueTotalSats int64) error
	Release(id string) error
}

// FeeLedger is the fee accrual surface. The in memory ledger and the
// persistent store both satisfy it.
type FeeLedger interface {
	Accrue(entry fee.Entry) error
}

type Router struct {
	Adapters []adapter.Adapter
	Policy   PolicyEngine
	Fees     fee.Schedule
	Ledger   FeeLedger
	AgentID  string
	Scopes   []string // budget scopes charged, for example global and agent id
	Now      func() time.Time
	// OnReceipt, when set, persists each issued receipt before PayQuote
	// returns. A persistence failure surfaces as an error with the
	// receipt attached, never a silent loss.
	OnReceipt func(Receipt) error
	// SignerKey, when set, signs every issued receipt. The signed form
	// goes to OnSignedReceipt, which persists it in the store.
	SignerKey       ed25519.PrivateKey
	OnSignedReceipt func(receipt.Signed) error
	// IssueID, when set, mints receipt ids from durable sequence state
	// so ids never repeat across restarts.
	IssueID func(quoteHash string) (string, error)

	mu        sync.Mutex
	seq       int
	completed map[string]Receipt // quote hash to receipt, replay guard
	byChal    map[string]Receipt // challenge ref plus resource, replay guard
	inflight  map[string]bool
}

func (r *Router) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// QuoteAll parses one challenge through every adapter that understands it
// and adds the disclosed protocol fee to each quote.
func (r *Router) QuoteAll(raw string, resource quote.Resource) ([]quote.Quote, error) {
	var all []quote.Quote
	var lastErr error
	for _, a := range r.Adapters {
		quotes, err := a.ParseChallenge(raw, resource)
		if err != nil {
			lastErr = err
			continue
		}
		for _, q := range quotes {
			protocolFee, err := r.Fees.Quote(q.PriceSats)
			if err != nil {
				return nil, err
			}
			q.ProtocolFeeSats = protocolFee
			if err := q.Validate(r.now()); err != nil {
				lastErr = err
				continue
			}
			all = append(all, q)
		}
	}
	if len(all) == 0 {
		if lastErr != nil {
			return nil, fmt.Errorf("no payable quote: %w", lastErr)
		}
		return nil, errors.New("no payable quote")
	}
	sort.Slice(all, func(i, j int) bool {
		return all[i].TrueTotalSats() < all[j].TrueTotalSats()
	})
	return all, nil
}

// Pay executes the cheapest true total quote end to end.
func (r *Router) Pay(ctx context.Context, raw string, resource quote.Resource, deliver Deliver) (Receipt, error) {
	quotes, err := r.QuoteAll(raw, resource)
	if err != nil {
		return Receipt{}, err
	}
	return r.PayQuote(ctx, quotes[0], deliver)
}

// PayQuote executes one chosen quote: reserve, pay, verify delivery,
// settle budget at true total, accrue the protocol fee, issue receipt.
func (r *Router) PayQuote(ctx context.Context, q quote.Quote, deliver Deliver) (Receipt, error) {
	if r.Policy == nil || r.Ledger == nil {
		return Receipt{}, errors.New("router needs policy engine and fee ledger")
	}
	var rail adapter.Adapter
	for _, a := range r.Adapters {
		if a.Rail() == q.Rail {
			rail = a
			break
		}
	}
	if rail == nil {
		return Receipt{}, fmt.Errorf("no adapter for rail %s", q.Rail)
	}
	if err := q.Validate(r.now()); err != nil {
		return Receipt{}, err
	}
	expectedFee, err := r.Fees.Quote(q.PriceSats)
	if err != nil {
		return Receipt{}, err
	}
	if q.ProtocolFeeSats != expectedFee {
		return Receipt{}, fmt.Errorf("quote protocol fee %d does not match schedule %d", q.ProtocolFeeSats, expectedFee)
	}
	quoteHash := q.Hash()
	// One quote pays once. A replay returns the original receipt; a
	// concurrent duplicate refuses instead of racing a second payment.
	challengeKey := q.ChallengeRef + "|" + q.Resource.Merchant + "|" + q.Resource.URL
	r.mu.Lock()
	if r.completed == nil {
		r.completed = map[string]Receipt{}
		r.byChal = map[string]Receipt{}
		r.inflight = map[string]bool{}
	}
	if done, ok := r.completed[quoteHash]; ok {
		r.mu.Unlock()
		return done, nil
	}
	// A requote of the same challenge carries a fresh expiry and hash.
	// The challenge itself is single use, so it still replays to the
	// original receipt instead of paying a second time.
	if q.ChallengeRef != "" {
		if done, ok := r.byChal[challengeKey]; ok {
			r.mu.Unlock()
			return done, nil
		}
	}
	if r.inflight[quoteHash] {
		r.mu.Unlock()
		return Receipt{}, errors.New("payment for this quote already in flight")
	}
	r.inflight[quoteHash] = true
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.inflight, quoteHash)
		r.mu.Unlock()
	}()
	reservation, err := r.Policy.Reserve(r.Scopes, quoteHash, q.TrueTotalSats())
	if err != nil {
		return Receipt{}, err
	}
	proof, err := rail.Execute(ctx, q, quoteHash)
	if err != nil {
		_ = r.Policy.Release(reservation.ID)
		return Receipt{}, err
	}
	if err := rail.VerifyProof(q, proof); err != nil {
		_ = r.Policy.Release(reservation.ID)
		return Receipt{}, err
	}
	if proof.PaidSats != q.PriceSats || proof.RoutingFeeSats < 0 || proof.FacilitatorSats < 0 {
		_ = r.Policy.Release(reservation.ID)
		return Receipt{}, errors.New("proof amounts do not match quote")
	}
	receipt := Receipt{
		QuoteHash:       quoteHash,
		AgentID:         r.AgentID,
		Merchant:        q.Resource.Merchant,
		ResourceURL:     q.Resource.URL,
		Rail:            q.Rail,
		Scheme:          q.Scheme,
		Network:         q.Network,
		PriceSats:       q.PriceSats,
		RoutingFeeSats:  proof.RoutingFeeSats,
		FacilitatorSats: proof.FacilitatorSats,
		ProtocolFeeSats: q.ProtocolFeeSats,
		PaymentRef:      proof.PaymentRef,
		ChallengeRef:    q.ChallengeRef,
		ProofHash:       proof.ProofHash,
		CreatedAt:       r.now(),
	}
	receipt.TrueTotalSats = receipt.PriceSats + receipt.RoutingFeeSats +
		receipt.FacilitatorSats + receipt.ProtocolFeeSats
	treasury, operator := r.Fees.Split(q.ProtocolFeeSats)
	receipt.TreasurySats = treasury
	receipt.OperatorSats = operator
	if receipt.TrueTotalSats > q.TrueTotalSats() {
		// Money already moved past approval. Never release the budget
		// hold as if nothing paid: settle the full reservation, mark
		// the receipt for reconciliation, and surface the breach.
		receipt.DeliveryStatus = "reconciliation_required"
		_ = r.Policy.Settle(reservation.ID, q.TrueTotalSats())
		if err := r.finish(&receipt); err != nil {
			return receipt, err
		}
		return receipt, fmt.Errorf("true total %d above approved %d", receipt.TrueTotalSats, q.TrueTotalSats())
	}
	if deliver != nil {
		body, err := deliver(ctx, proof.AuthHeader)
		if err != nil {
			receipt.DeliveryStatus = "failed"
			_ = r.Policy.Settle(reservation.ID, receipt.TrueTotalSats)
			if err := r.finish(&receipt); err != nil {
				return receipt, err
			}
			_ = r.accrue(receipt, quoteHash)
			return receipt, fmt.Errorf("delivery failed after payment: %w", err)
		}
		sum := sha256.Sum256(body)
		receipt.ResponseHash = hex.EncodeToString(sum[:])
	}
	receipt.DeliveryStatus = "delivered"
	if err := r.Policy.Settle(reservation.ID, receipt.TrueTotalSats); err != nil {
		return receipt, err
	}
	if err := r.finish(&receipt); err != nil {
		return receipt, err
	}
	if err := r.accrue(receipt, quoteHash); err != nil {
		return receipt, err
	}
	if r.OnReceipt != nil {
		if err := r.OnReceipt(receipt); err != nil {
			return receipt, fmt.Errorf("persist receipt: %w", err)
		}
	}
	return receipt, nil
}

func (r *Router) accrue(receipt Receipt, quoteHash string) error {
	return r.Ledger.Accrue(fee.Entry{
		ReceiptID:    receipt.ID,
		QuoteHash:    quoteHash,
		Rail:         receipt.Rail,
		PriceSats:    receipt.PriceSats,
		FeeSats:      receipt.ProtocolFeeSats,
		TreasurySats: receipt.TreasurySats,
		OperatorSats: receipt.OperatorSats,
		CreatedAt:    r.now(),
	})
}

// finish issues the receipt id, signs when a key is configured, hands
// the signed form to persistence, and records the replay guard.
func (r *Router) finish(rcpt *Receipt) error {
	if r.IssueID != nil {
		id, err := r.IssueID(rcpt.QuoteHash)
		if err != nil {
			return fmt.Errorf("issue receipt id: %w", err)
		}
		rcpt.ID = id
	} else {
		r.issue(rcpt)
	}
	if len(r.SignerKey) == ed25519.PrivateKeySize {
		signed, err := receipt.Sign(r.SignerKey, receipt.Receipt{
			ID: rcpt.ID, QuoteHash: rcpt.QuoteHash, AgentID: rcpt.AgentID,
			Merchant: rcpt.Merchant, ResourceURL: rcpt.ResourceURL,
			Rail: rcpt.Rail, Scheme: rcpt.Scheme, Network: rcpt.Network,
			PriceSats: rcpt.PriceSats, RoutingFeeSats: rcpt.RoutingFeeSats,
			FacilitatorSats: rcpt.FacilitatorSats, ProtocolFeeSats: rcpt.ProtocolFeeSats,
			TreasurySats: rcpt.TreasurySats, OperatorSats: rcpt.OperatorSats,
			TrueTotalSats: rcpt.TrueTotalSats, PaymentRef: rcpt.PaymentRef,
			ProofHash: rcpt.ProofHash, ResponseHash: rcpt.ResponseHash,
			DeliveryStatus: rcpt.DeliveryStatus, CreatedAt: rcpt.CreatedAt,
		})
		if err != nil {
			return fmt.Errorf("sign receipt: %w", err)
		}
		if r.OnSignedReceipt != nil {
			if err := r.OnSignedReceipt(signed); err != nil {
				return fmt.Errorf("persist signed receipt: %w", err)
			}
		}
	}
	r.mu.Lock()
	if r.completed == nil {
		r.completed = map[string]Receipt{}
		r.byChal = map[string]Receipt{}
	}
	r.completed[rcpt.QuoteHash] = *rcpt
	if rcpt.ChallengeRef != "" {
		r.byChal[rcpt.ChallengeRef+"|"+rcpt.Merchant+"|"+rcpt.ResourceURL] = *rcpt
	}
	r.mu.Unlock()
	return nil
}

func (r *Router) issue(receipt *Receipt) {
	r.mu.Lock()
	r.seq++
	seq := r.seq
	r.mu.Unlock()
	receipt.ID = fmt.Sprintf("rcpt-%d-%s", seq, receipt.QuoteHash[:12])
}
