// Command regtest proves the router end to end against a local paid API
// on a simulated regtest rail: L402 challenge paid through a mock node
// payer with a real preimage check, x402 challenge signed and settled
// through a local facilitator, cheapest true total chosen, protocol fee
// accrued and split, budget settled, delivery verified.
//
// Honest scope: this is the router proof harness. Real LND channel payment
// on regtest is Phase 1 base proof and is not claimed here.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/novamailinc/bitcoinagents/agentpay/adapter"
	"github.com/novamailinc/bitcoinagents/agentpay/adapter/acp"
	"github.com/novamailinc/bitcoinagents/agentpay/adapter/ap2"
	"github.com/novamailinc/bitcoinagents/agentpay/adapter/bolt"
	"github.com/novamailinc/bitcoinagents/agentpay/adapter/l402"
	"github.com/novamailinc/bitcoinagents/agentpay/adapter/lnurl"
	"github.com/novamailinc/bitcoinagents/agentpay/adapter/mpp"
	"github.com/novamailinc/bitcoinagents/agentpay/adapter/pi402"
	"github.com/novamailinc/bitcoinagents/agentpay/adapter/x402"
	"github.com/novamailinc/bitcoinagents/agentpay/fee"
	"github.com/novamailinc/bitcoinagents/agentpay/policy"
	"github.com/novamailinc/bitcoinagents/agentpay/quote"
	"github.com/novamailinc/bitcoinagents/agentpay/router"
)

// --- simulated regtest node ---

type mockNode struct {
	invoices map[string]mockInvoice // invoice to terms
	paid     map[string]string      // invoice to preimage
}

type mockInvoice struct {
	amountSats  int64
	paymentHash string
	preimage    string
	payee       string
}

func newMockNode() *mockNode {
	return &mockNode{invoices: map[string]mockInvoice{}, paid: map[string]string{}}
}

func (n *mockNode) createInvoice(amountSats int64, payee string) (invoice, macaroon string) {
	pre := make([]byte, 32)
	_, _ = rand.Read(pre)
	sum := sha256.Sum256(pre)
	hash := hex.EncodeToString(sum[:])
	invoice = fmt.Sprintf("lnbcrt:%d:%s:%s", amountSats, hash, payee)
	n.invoices[invoice] = mockInvoice{amountSats, hash, hex.EncodeToString(pre), payee}
	mac := sha256.Sum256([]byte("macaroon" + hash))
	return invoice, hex.EncodeToString(mac[:16])
}

func (n *mockNode) decode(invoice string) (l402.InvoiceInfo, error) {
	inv, ok := n.invoices[invoice]
	if !ok {
		return l402.InvoiceInfo{}, fmt.Errorf("unknown invoice")
	}
	return l402.InvoiceInfo{
		AmountSats:  inv.amountSats,
		PaymentHash: inv.paymentHash,
		Payee:       inv.payee,
		ExpiresAt:   time.Now().Add(time.Hour),
	}, nil
}

func (n *mockNode) PayInvoice(ctx context.Context, invoice string, maxSats int64) (string, int64, error) {
	inv, ok := n.invoices[invoice]
	if !ok {
		return "", 0, fmt.Errorf("unknown invoice")
	}
	if inv.amountSats > maxSats {
		return "", 0, fmt.Errorf("invoice above max payable")
	}
	routingFee := inv.amountSats / 1000 // 0.1 percent simulated routing
	n.paid[invoice] = inv.preimage
	return inv.preimage, routingFee, nil
}

// --- x402 signer and facilitator (local, HMAC stand in for chain signature) ---

var facilitatorKey = []byte("regtest facilitator key")

type signer struct{}

func (signer) SignPayload(ctx context.Context, req x402.Requirement) (string, error) {
	mac := hmac.New(sha256.New, facilitatorKey)
	mac.Write([]byte(req.Network + req.PayTo + req.MaxAmountRequired))
	return "x402sig:" + hex.EncodeToString(mac.Sum(nil)), nil
}

type facilitator struct{ settled int }

func (f *facilitator) Settle(ctx context.Context, header string, req x402.Requirement) (string, int64, error) {
	want, _ := signer{}.SignPayload(ctx, req)
	if header != want {
		return "", 0, fmt.Errorf("bad signature")
	}
	f.settled++
	return fmt.Sprintf("regtest-settlement-%d", f.settled), 2, nil // 2 sats facilitator fee
}

func main() {
	node := newMockNode()
	facil := &facilitator{}

	// Local paid API: one resource, two rails, L402 at 100 sats,
	// x402 at 0.05 USDC. At 2000 sats per USDC the x402 price is 100 sats
	// too, so fees decide the winner.
	mux := http.NewServeMux()
	var l402Header string
	mux.HandleFunc("/paid", func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if strings.HasPrefix(auth, "L402 ") && strings.Contains(auth, ":") {
			parts := strings.SplitN(strings.TrimPrefix(auth, "L402 "), ":", 2)
			if len(parts) == 2 {
				raw, err := hex.DecodeString(parts[1])
				if err == nil {
					sum := sha256.Sum256(raw)
					for _, inv := range node.invoices {
						if inv.paymentHash == hex.EncodeToString(sum[:]) {
							_, _ = w.Write([]byte("paid resource delivered over L402"))
							return
						}
					}
				}
			}
		}
		if r.Header.Get("X-PAYMENT") != "" {
			_, _ = w.Write([]byte("paid resource delivered over x402"))
			return
		}
		invoice, macaroon := node.createInvoice(100, "merchant-node-key")
		l402Header = fmt.Sprintf(`L402 macaroon="%s", invoice="%s"`, macaroon, invoice)
		w.Header().Set("WWW-Authenticate", l402Header)
		w.WriteHeader(http.StatusPaymentRequired)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"x402Version": 1,
			"accepts": []map[string]any{{
				"scheme": "exact", "network": "regtest",
				"maxAmountRequired": "50000", // 0.05 USDC, 6 decimals
				"resource":          "/paid", "payTo": "merchant-wallet",
				"asset": "USDC", "maxTimeoutSeconds": 300,
			}},
		})
	})
	mux.HandleFunc("/lnurl/callback", func(w http.ResponseWriter, r *http.Request) {
		amountMsat, _ := strconv.ParseInt(r.URL.Query().Get("amount"), 10, 64)
		invoice, _ := node.createInvoice(amountMsat/1000, "merchant-node-key")
		_ = json.NewEncoder(w).Encode(map[string]any{"pr": invoice, "routes": []any{}})
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	// Agent hits the paid resource and receives the 402 challenge.
	resp, err := http.Get(server.URL + "/paid")
	must(err)
	if resp.StatusCode != http.StatusPaymentRequired {
		fatal("expected 402, got %d", resp.StatusCode)
	}
	l402Challenge := resp.Header.Get("WWW-Authenticate")
	var x402Body strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(buf)
		x402Body.Write(buf[:n])
		if err != nil {
			break
		}
	}
	_ = resp.Body.Close()

	resource := quote.Resource{Merchant: "local-paid-api", URL: server.URL + "/paid", Method: "GET"}

	l402Adapter := &l402.Adapter{Decode: node.decode, Pay: node, Network: "regtest", RoutingEstBps: 10}
	x402Adapter := &x402.Adapter{
		Sign: signer{}, Facilitate: facil,
		Networks: map[string]bool{"regtest": true},
		Asset:    "USDC", SatsPerUnit: 2000, AssetDecimals: 6, RateSource: "regtest-fixed", FacilitatorEstSats: 2,
	}
	engine := policy.NewEngine([]policy.Budget{
		{Scope: "global", LimitSats: 100000},
		{Scope: "agent-phoenix", LimitSats: 10000},
	})
	ledger := fee.NewLedger()
	r := &router.Router{
		Adapters: []adapter.Adapter{l402Adapter, x402Adapter},
		Policy:   engine,
		Fees:     fee.DefaultSchedule(),
		Ledger:   ledger,
		AgentID:  "agent-phoenix",
		Scopes:   []string{"global", "agent-phoenix"},
	}

	// Quote both rails for the same resource.
	l402Quotes, err := r.QuoteAll(l402Challenge, resource)
	must(err)
	x402Quotes, err := r.QuoteAll(x402Body.String(), resource)
	must(err)
	all := append(l402Quotes, x402Quotes...)

	deliver := func(ctx context.Context, authHeader string) ([]byte, error) {
		if !strings.HasPrefix(authHeader, "L402 ") && !strings.HasPrefix(authHeader, "x402sig:") {
			// Direct rails deliver by payment proof itself: preimage,
			// settlement credential, or order reference.
			if authHeader == "" {
				return nil, fmt.Errorf("empty credential")
			}
			return []byte("delivered by payment proof " + authHeader[:8]), nil
		}
		req, _ := http.NewRequestWithContext(ctx, "GET", server.URL+"/paid", nil)
		if strings.HasPrefix(authHeader, "L402 ") {
			req.Header.Set("Authorization", authHeader)
		} else {
			req.Header.Set("X-PAYMENT", authHeader)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			return nil, err
		}
		defer res.Body.Close()
		body := make([]byte, 4096)
		n, _ := res.Body.Read(body)
		if res.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("delivery status %d", res.StatusCode)
		}
		return body[:n], nil
	}

	// Pay the cheapest true total across both rails.
	cheapest := all[0]
	for _, q := range all[1:] {
		if q.TrueTotalSats() < cheapest.TrueTotalSats() {
			cheapest = q
		}
	}
	receipt, err := r.PayQuote(context.Background(), cheapest, deliver)
	must(err)

	// Also prove the other rail pays and delivers.
	var otherReceipt router.Receipt
	for _, q := range all {
		if q.Rail != cheapest.Rail {
			otherReceipt, err = r.PayQuote(context.Background(), q, deliver)
			must(err)
		}
	}

	// Every other protocol pays and delivers through the same router.
	extraReceipts := map[string]router.Receipt{}
	pay := func(name string, a adapter.Adapter, raw string) {
		r.Adapters = append(r.Adapters, a)
		quotes, err := r.QuoteAll(raw, resource)
		must(err)
		var chosen quote.Quote
		for _, q := range quotes {
			if q.Rail == a.Rail() {
				chosen = q
			}
		}
		if chosen.Rail == "" {
			fatal("no quote for %s", name)
		}
		rcpt, err := r.PayQuote(context.Background(), chosen, deliver)
		must(err)
		assert(rcpt.DeliveryStatus == "delivered", name+" delivered")
		extraReceipts[name] = rcpt
	}

	boltAdapter := &bolt.Adapter{
		DecodeInvoice: node.decode, PayInvoice: node, Network: "regtest", RoutingEstBps: 10,
		DecodeOffer: func(offer string) (bolt.OfferInfo, error) {
			return bolt.OfferInfo{AmountSats: 60, OfferID: "offer-1", Payee: "merchant-node-key",
				ExpiresAt: time.Now().Add(time.Hour)}, nil
		},
		PayOffer: offerPayer{node: node},
	}
	inv50, _ := node.createInvoice(50, "merchant-node-key")
	pay("bolt11", boltAdapter, inv50)
	pay("bolt12", boltAdapter, "lno1regtestoffer")

	lnurlAdapter := &lnurl.Adapter{
		Fetch: lnurl.HTTPFetcher{}, DecodeInvoice: node.decode, PayInvoice: node,
		Network: "regtest", RoutingEstBps: 10, AmountSats: 70,
	}
	pay("lnurl", lnurlAdapter, fmt.Sprintf(
		`{"callback":%q,"minSendable":1000,"maxSendable":1000000,"metadata":"[]","tag":"payRequest"}`,
		server.URL+"/lnurl/callback"))

	mppAdapter := &mpp.Adapter{
		Pay: mppPayer{}, Methods: map[string]bool{"lightning": true},
		SatsPerUnit: 1, Decimals: 0, FeeEstSats: 1,
	}
	pay("mpp", mppAdapter,
		`Payment id="ch-1", method="lightning", intent="charge", amount="80", currency="SAT", recipient="merchant-node-key"`)

	inv100, mac100 := node.createInvoice(100, "inference-seller")
	piAdapter := &pi402.Adapter{L402: l402Adapter, PerRequestCapSat: 1000}
	pay("pi402", piAdapter, fmt.Sprintf(
		`{"model":"regtest-model","bundle_tokens":500000,"price_msat":100000,"valid_days":30,"seller":"inference-seller","l402_challenge":%q}`,
		fmt.Sprintf(`L402 macaroon="%s", invoice="%s"`, mac100, inv100)))
	if _, err := piAdapter.SpendTokens("regtest-model", 1000); err != nil {
		fatal("pi402 spend tokens: %v", err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	must(err)
	inv90, mac90 := node.createInvoice(90, "merchant-node-key")
	mandate := ap2.Mandate{
		ID: "mandate-1", Issuer: "zenas", AgentID: "agent-phoenix",
		Merchant: "local-paid-api", Rails: []string{"l402"},
		MaxTotalSats: 1000, ExpiresAt: time.Now().Add(time.Hour),
	}
	mandate.SignatureHex = hex.EncodeToString(ed25519.Sign(priv, mandate.Canonical()))
	ap2Challenge, _ := json.Marshal(ap2.Challenge{
		Mandate: mandate,
		RailRaw: fmt.Sprintf(`L402 macaroon="%s", invoice="%s"`, mac90, inv90),
	})
	ap2Adapter := &ap2.Adapter{Underlying: l402Adapter, IssuerKey: pub, AgentID: "agent-phoenix"}
	pay("ap2", ap2Adapter, string(ap2Challenge))

	acpAdapter := &acp.Adapter{
		Tokens: acpTokens{}, Complete: acpCompleter{},
		SatsPerUnit: 2000, Decimals: 2, FeeEstSats: 3,
	}
	pay("acp", acpAdapter,
		`{"id":"co-1","merchant":"local-paid-api","total_minor":5,"currency":"USD","status":"ready_for_payment"}`)

	treasury, operator, pending := ledger.Pending()
	proof := map[string]any{
		"network":            "regtest simulated rail, local paid API",
		"quotes":             all,
		"cheapest_rail":      cheapest.Rail,
		"receipt_cheapest":   receipt,
		"receipt_other_rail": otherReceipt,
		"budget_spent_sats":  engine.Spent("agent-phoenix"),
		"fee_pending": map[string]any{
			"treasury_sats": treasury, "operator_sats": operator, "entries": pending,
		},
		"fee_entries":            ledger.Entries(),
		"receipts_all_protocols": extraReceipts,
		"honest_limit": "Router, L402 preimage proof, x402 sign and settle, " +
			"protocol fee accrual and split, budget and delivery proven on a " +
			"simulated regtest rail. Real LND channel payment is Phase 1 base " +
			"proof, not claimed here. No funds moved.",
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	must(enc.Encode(proof))

	// Hard assertions, proof fails loud.
	assert(receipt.DeliveryStatus == "delivered", "cheapest delivered")
	assert(otherReceipt.DeliveryStatus == "delivered", "other rail delivered")
	assert(receipt.ProtocolFeeSats == 1, "protocol fee 1 percent of 100 sats = 1")
	assert(pending == 9, "nine protocol payments accrued fees")
	assert(treasury+operator == 9, "nine payments accrued 9 sats total fee")
	spentWant := receipt.TrueTotalSats + otherReceipt.TrueTotalSats
	for _, rcpt := range extraReceipts {
		spentWant += rcpt.TrueTotalSats
	}
	assert(engine.Spent("agent-phoenix") == spentWant, "budget settled true totals")
	fmt.Fprintln(os.Stderr, "REGTEST PROOF PASSED")
	_ = strconv.Itoa
}

func must(err error) {
	if err != nil {
		fatal("%v", err)
	}
}

func assert(ok bool, what string) {
	if !ok {
		fatal("assertion failed: %s", what)
	}
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "REGTEST PROOF FAILED: "+format+"\n", args...)
	os.Exit(1)
}

type offerPayer struct{ node *mockNode }

func (o offerPayer) PayOffer(ctx context.Context, offer string, amountSats, maxSats int64) (string, string, int64, error) {
	invoice, _ := o.node.createInvoice(amountSats, "merchant-node-key")
	preimage, routingFee, err := o.node.PayInvoice(ctx, invoice, maxSats)
	if err != nil {
		return "", "", 0, err
	}
	info, _ := o.node.decode(invoice)
	return preimage, info.PaymentHash, routingFee, nil
}

type mppPayer struct{}

func (mppPayer) Fulfill(ctx context.Context, ch mpp.ChallengeParams) (string, string, int64, error) {
	return "mpp-credential-" + ch.ID, "mpp-settlement-" + ch.ID, 1, nil
}

type acpTokens struct{}

func (acpTokens) MintToken(ctx context.Context, co acp.Checkout) (string, error) {
	return "spt_scoped_" + co.ID, nil
}

type acpCompleter struct{}

func (acpCompleter) Complete(ctx context.Context, co acp.Checkout, token string) (string, int64, error) {
	if !strings.HasPrefix(token, "spt_scoped_") {
		return "", 0, fmt.Errorf("unscoped token refused")
	}
	return "order-" + co.ID, 3, nil
}
