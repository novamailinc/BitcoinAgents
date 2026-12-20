// Command realregtest proves the Bitcoin Agents router against two real
// LND nodes on Bitcoin regtest with a real funded channel between them.
// The merchant node creates real invoices. The payer node pays them over
// the channel through the router adapters. Nothing here is simulated on
// the Lightning paths: BOLT11, L402, LNURL pay, Pi402 over L402, AP2
// delegating to L402 and MPP charge over Lightning all settle on chain
// state the two nodes agree on. BOLT12 offer creation and decode run on
// the merchant node; paying the offer needs the external payer program
// because this LND release ships no payer RPC, and the orchestrator
// records that result separately.
//
// Inputs come from the environment: REST base URLs and macaroon file
// paths for both nodes. Macaroon bytes are read, used as a header, and
// never printed or written to the proof.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/novamailinc/bitcoinagents/agentpay/adapter"
	"github.com/novamailinc/bitcoinagents/agentpay/adapter/ap2"
	"github.com/novamailinc/bitcoinagents/agentpay/adapter/bolt"
	"github.com/novamailinc/bitcoinagents/agentpay/adapter/l402"
	"github.com/novamailinc/bitcoinagents/agentpay/adapter/lnurl"
	"github.com/novamailinc/bitcoinagents/agentpay/adapter/mpp"
	"github.com/novamailinc/bitcoinagents/agentpay/adapter/pi402"
	"github.com/novamailinc/bitcoinagents/agentpay/fee"
	"github.com/novamailinc/bitcoinagents/agentpay/policy"
	"github.com/novamailinc/bitcoinagents/agentpay/quote"
	"github.com/novamailinc/bitcoinagents/agentpay/receipt"
	"github.com/novamailinc/bitcoinagents/agentpay/router"
	"github.com/novamailinc/bitcoinagents/agentpay/store"
)

// --- LND REST client ---

type lndClient struct {
	base     string
	macaroon string
	http     *http.Client
}

func newLND(base, macaroonPath string) (*lndClient, error) {
	raw, err := os.ReadFile(macaroonPath)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} // local regtest node, self signed cert
	return &lndClient{
		base:     strings.TrimRight(base, "/"),
		macaroon: hex.EncodeToString(raw),
		http:     &http.Client{Transport: tr, Timeout: 120 * time.Second},
	}, nil
}

func (c *lndClient) do(method, path string, body any) (map[string]any, error) {
	var reader io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, c.base+path, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Grpc-Metadata-macaroon", c.macaroon)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("%s %s status %d body %s", method, path, resp.StatusCode, string(raw))
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("%s %s status %d body %s", method, path, resp.StatusCode, string(raw))
	}
	return out, nil
}

func (c *lndClient) getInfo() (map[string]any, error) { return c.do("GET", "/v1/getinfo", nil) }

func (c *lndClient) addInvoice(amountSats int64, memo string, expiry int64) (invoice, paymentHash string, err error) {
	out, err := c.do("POST", "/v1/invoices", map[string]any{
		"value": amountSats, "memo": memo, "expiry": expiry,
	})
	if err != nil {
		return "", "", err
	}
	invoice, _ = out["payment_request"].(string)
	// r_hash is base64 in REST JSON.
	if h, ok := out["r_hash"].(string); ok {
		paymentHash = h
	}
	if invoice == "" {
		return "", "", fmt.Errorf("addinvoice returned no payment_request: %v", out)
	}
	return invoice, paymentHash, nil
}

func (c *lndClient) decodePayReq(invoice string) (l402.InvoiceInfo, error) {
	out, err := c.do("GET", "/v1/payreq/"+invoice, nil)
	if err != nil {
		return l402.InvoiceInfo{}, err
	}
	amount, _ := strconv.ParseInt(fmt.Sprint(out["num_satoshis"]), 10, 64)
	timestamp, _ := strconv.ParseInt(fmt.Sprint(out["timestamp"]), 10, 64)
	expiry, _ := strconv.ParseInt(fmt.Sprint(out["expiry"]), 10, 64)
	info := l402.InvoiceInfo{
		AmountSats:  amount,
		PaymentHash: fmt.Sprint(out["payment_hash"]),
		Payee:       fmt.Sprint(out["destination"]),
	}
	if timestamp > 0 && expiry > 0 {
		info.ExpiresAt = time.Unix(timestamp+expiry, 0)
	}
	return info, nil
}

func (c *lndClient) lookupInvoice(paymentHashHex string) (map[string]any, error) {
	raw, err := hex.DecodeString(paymentHashHex)
	if err != nil {
		return nil, err
	}
	// REST path takes the hash as hex in the URL for lookupinvoice.
	_ = raw
	return c.do("GET", "/v1/invoice/"+paymentHashHex, nil)
}

func (c *lndClient) channelBalances() (local, remote int64, err error) {
	out, err := c.do("GET", "/v1/balance/channels", nil)
	if err != nil {
		return 0, 0, err
	}
	if lb, ok := out["local_balance"].(map[string]any); ok {
		local, _ = strconv.ParseInt(fmt.Sprint(lb["sat"]), 10, 64)
	}
	if rb, ok := out["remote_balance"].(map[string]any); ok {
		remote, _ = strconv.ParseInt(fmt.Sprint(rb["sat"]), 10, 64)
	}
	return local, remote, nil
}

// PayInvoice pays through the real node over the real channel and returns
// the preimage hex plus routing fee in sats.
func (c *lndClient) PayInvoice(ctx context.Context, invoice string, maxSats int64) (string, int64, error) {
	info, err := c.decodePayReq(invoice)
	if err != nil {
		return "", 0, err
	}
	if info.AmountSats > maxSats {
		return "", 0, fmt.Errorf("invoice amount %d above max payable %d, refused before payment", info.AmountSats, maxSats)
	}
	feeLimit := maxSats - info.AmountSats
	if feeLimit < 0 {
		feeLimit = 0
	}
	if feeLimit > 100 {
		feeLimit = 100
	}
	body := map[string]any{
		"payment_request":     invoice,
		"timeout_seconds":     60,
		"fee_limit_sat":       feeLimit,
		"no_inflight_updates": true,
	}
	raw, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, "POST", c.base+"/v2/router/send", bytes.NewReader(raw))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Grpc-Metadata-macaroon", c.macaroon)
	resp, err := c.http.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 1024*1024), 1024*1024)
	var last map[string]any
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var wrap map[string]any
		if err := json.Unmarshal([]byte(line), &wrap); err != nil {
			continue
		}
		if errObj, ok := wrap["error"].(map[string]any); ok {
			return "", 0, fmt.Errorf("sendpayment error: %v", errObj)
		}
		if result, ok := wrap["result"].(map[string]any); ok {
			last = result
		}
	}
	if last == nil {
		return "", 0, fmt.Errorf("sendpayment returned no result, status %d", resp.StatusCode)
	}
	status := fmt.Sprint(last["status"])
	if status != "SUCCEEDED" {
		return "", 0, fmt.Errorf("payment status %s reason %v", status, last["failure_reason"])
	}
	preimage := fmt.Sprint(last["payment_preimage"])
	feeSat, _ := strconv.ParseInt(fmt.Sprint(last["fee_sat"]), 10, 64)
	if preimage == "" || preimage == "<nil>" {
		return "", 0, fmt.Errorf("payment succeeded without preimage")
	}
	return preimage, feeSat, nil
}

func (c *lndClient) createOffer(amountSats int64, description string) (string, error) {
	out, err := c.do("POST", "/v2/invoices/createoffer", map[string]any{
		"description":    description,
		"amount_msat":    amountSats * 1000,
		"public_node_id": true,
	})
	if err != nil {
		return "", err
	}
	offer, _ := out["offer"].(string)
	if offer == "" {
		return "", fmt.Errorf("createoffer returned no offer: %v", out)
	}
	return offer, nil
}

func (c *lndClient) decodeOffer(offer string) (map[string]any, error) {
	return c.do("GET", "/v2/invoices/decodeoffer/"+offer, nil)
}

// --- proof record ---

type protocolResult struct {
	Protocol       string         `json:"protocol"`
	Status         string         `json:"status"` // real channel settled, local only, blocked
	PriceSats      int64          `json:"price_sats,omitempty"`
	ProtocolFee    int64          `json:"protocol_fee_sats,omitempty"`
	TrueTotalSats  int64          `json:"true_total_sats,omitempty"`
	PaymentHash    string         `json:"payment_hash,omitempty"`
	ReceiptID      string         `json:"receipt_id,omitempty"`
	DeliveryStatus string         `json:"delivery_status,omitempty"`
	Detail         string         `json:"detail"`
	Extra          map[string]any `json:"extra,omitempty"`
}

type failureResult struct {
	Case    string `json:"case"`
	Refused bool   `json:"refused"`
	Detail  string `json:"detail"`
}

var failures []failureResult
var results []protocolResult

func recordFailure(name string, err error) {
	failures = append(failures, failureResult{Case: name, Refused: err != nil, Detail: fmt.Sprint(err)})
	if err == nil {
		fatal("failure case %s was not refused", name)
	}
	fmt.Fprintf(os.Stderr, "refused as required: %s: %v\n", name, err)
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "REAL REGTEST FAILED: "+format+"\n", args...)
	os.Exit(1)
}

func must(err error) {
	if err != nil {
		fatal("%v", err)
	}
}

func main() {
	ctx := context.Background()
	alice, err := newLND(os.Getenv("ALICE_REST"), os.Getenv("ALICE_MACAROON"))
	must(err)
	bob, err := newLND(os.Getenv("BOB_REST"), os.Getenv("BOB_MACAROON"))
	must(err)

	aliceInfo, err := alice.getInfo()
	must(err)
	bobInfo, err := bob.getInfo()
	must(err)
	alicePub := fmt.Sprint(aliceInfo["identity_pubkey"])
	bobPub := fmt.Sprint(bobInfo["identity_pubkey"])
	aliceLocalBefore, _, err := alice.channelBalances()
	must(err)
	_, bobRemoteBefore, err := bob.channelBalances()
	must(err)
	fmt.Fprintf(os.Stderr, "alice %s local %d, bob %s\n", alicePub[:16], aliceLocalBefore, bobPub[:16])

	// Merchant HTTP service backed by the real merchant node. It sells one
	// resource over L402 and LNURL pay and MPP, creating a fresh real
	// invoice per challenge and verifying the real preimage on delivery.
	type sale struct {
		macaroon    string
		paymentHash string
		amount      int64
	}
	sales := map[string]*sale{} // macaroon to sale
	mppSales := map[string]*sale{}
	mux := http.NewServeMux()
	mux.HandleFunc("/paid", func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if strings.HasPrefix(auth, "L402 ") && strings.Contains(auth, ":") {
			parts := strings.SplitN(strings.TrimPrefix(auth, "L402 "), ":", 2)
			s, ok := sales[parts[0]]
			if ok {
				raw, err := hex.DecodeString(parts[1])
				if err == nil {
					sum := sha256.Sum256(raw)
					if hex.EncodeToString(sum[:]) == s.paymentHash {
						_, _ = w.Write([]byte("paid resource delivered over real L402"))
						return
					}
				}
			}
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		invoice, _, err := bob.addInvoice(1000, "bitcoin agents l402 sale", 3600)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		info, err := bob.decodePayReq(invoice)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		macBytes := make([]byte, 16)
		_, _ = rand.Read(macBytes)
		mac := hex.EncodeToString(macBytes)
		sales[mac] = &sale{macaroon: mac, paymentHash: info.PaymentHash, amount: 1000}
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`L402 macaroon="%s", invoice="%s"`, mac, invoice))
		w.WriteHeader(http.StatusPaymentRequired)
	})
	mux.HandleFunc("/lnurlp", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"callback":    "http://" + r.Host + "/lnurl/callback",
			"minSendable": 1000, "maxSendable": 10000000,
			"metadata": `[["text/plain","bitcoin agents lnurl sale"]]`,
			"tag":      "payRequest",
		})
	})
	mux.HandleFunc("/lnurl/callback", func(w http.ResponseWriter, r *http.Request) {
		amountMsat, _ := strconv.ParseInt(r.URL.Query().Get("amount"), 10, 64)
		invoice, _, err := bob.addInvoice(amountMsat/1000, "bitcoin agents lnurl sale", 3600)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"pr": invoice, "routes": []any{}})
	})
	mux.HandleFunc("/lnurl/swapped", func(w http.ResponseWriter, r *http.Request) {
		// Hostile callback: returns an invoice for a different amount.
		invoice, _, err := bob.addInvoice(999, "swapped amount", 3600)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"pr": invoice, "routes": []any{}})
	})
	mux.HandleFunc("/mpp/invoice", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		amount, _ := strconv.ParseInt(r.URL.Query().Get("amount"), 10, 64)
		invoice, _, err := bob.addInvoice(amount, "bitcoin agents mpp charge "+id, 3600)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		info, err := bob.decodePayReq(invoice)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		mppSales[id] = &sale{paymentHash: info.PaymentHash, amount: amount}
		_ = json.NewEncoder(w).Encode(map[string]any{"invoice": invoice})
	})
	mux.HandleFunc("/mpp/verify", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		preimage := r.URL.Query().Get("preimage")
		s, ok := mppSales[id]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		raw, err := hex.DecodeString(preimage)
		if err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		sum := sha256.Sum256(raw)
		if hex.EncodeToString(sum[:]) != s.paymentHash {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte("mpp charge settled over lightning"))
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	resource := quote.Resource{Merchant: "regtest-merchant", URL: server.URL + "/paid", Method: "GET"}
	// Persistent store plus signed receipts: the same stack agentpayd
	// runs, exercised here against the real channel.
	storeDir, err := os.MkdirTemp("", "bitcoinagents-regtest-store")
	must(err)
	defer os.RemoveAll(storeDir)
	st, err := store.Open(storeDir+"/state.json", []policy.Budget{
		{Scope: "global", LimitSats: 1000000},
		{Scope: "agent-phoenix", LimitSats: 100000},
	})
	must(err)
	defer st.Close()
	engine := st
	ledger := st
	_, signerKey, err := ed25519.GenerateKey(rand.Reader)
	must(err)
	r := &router.Router{
		Policy: engine, Fees: fee.DefaultSchedule(), Ledger: ledger,
		AgentID: "agent-phoenix", Scopes: []string{"global", "agent-phoenix"},
		IssueID: st.IssueReceiptID, SignerKey: signerKey,
		OnSignedReceipt: st.RecordReceipt,
	}

	decode := alice.decodePayReq
	l402Adapter := &l402.Adapter{Decode: decode, Pay: alice, Network: "regtest", RoutingEstBps: 10}
	boltAdapter := &bolt.Adapter{DecodeInvoice: decode, PayInvoice: alice, Network: "regtest", RoutingEstBps: 10}
	lnurlAdapter := &lnurl.Adapter{
		Fetch: lnurl.HTTPFetcher{}, DecodeInvoice: decode, PayInvoice: alice,
		Network: "regtest", RoutingEstBps: 10, AmountSats: 1000,
	}
	piAdapter := &pi402.Adapter{L402: l402Adapter, PerRequestCapSat: 1000}

	deliver := func(ctx context.Context, authHeader string) ([]byte, error) {
		if strings.HasPrefix(authHeader, "L402 ") {
			req, _ := http.NewRequestWithContext(ctx, "GET", server.URL+"/paid", nil)
			req.Header.Set("Authorization", authHeader)
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				return nil, err
			}
			defer res.Body.Close()
			body, _ := io.ReadAll(res.Body)
			if res.StatusCode != http.StatusOK {
				return nil, fmt.Errorf("delivery status %d", res.StatusCode)
			}
			return body, nil
		}
		if authHeader == "" {
			return nil, fmt.Errorf("empty credential")
		}
		return []byte("delivered by real payment proof"), nil
	}

	pay := func(name string, a adapter.Adapter, raw string, detail string) router.Receipt {
		r.Adapters = []adapter.Adapter{a}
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
		// Fee disclosed in the quote before any payment.
		if chosen.ProtocolFeeSats != 10 {
			fatal("%s quote protocol fee %d, want 10 disclosed before payment", name, chosen.ProtocolFeeSats)
		}
		rcpt, err := r.PayQuote(ctx, chosen, deliver)
		must(err)
		if rcpt.DeliveryStatus != "delivered" {
			fatal("%s not delivered", name)
		}
		// Verify settlement on the merchant node itself.
		var inv map[string]any
		for attempt := 0; attempt < 30; attempt++ {
			inv, err = bob.lookupInvoice(rcpt.PaymentRef)
			must(err)
			if fmt.Sprint(inv["state"]) == "SETTLED" {
				break
			}
			time.Sleep(time.Second)
		}
		state := fmt.Sprint(inv["state"])
		amtPaid, _ := strconv.ParseInt(fmt.Sprint(inv["amt_paid_sat"]), 10, 64)
		if state != "SETTLED" || amtPaid != rcpt.PriceSats {
			fatal("%s merchant invoice state %s amt_paid %d, want SETTLED %d", name, state, amtPaid, rcpt.PriceSats)
		}
		results = append(results, protocolResult{
			Protocol: name, Status: "real channel settled",
			PriceSats: rcpt.PriceSats, ProtocolFee: rcpt.ProtocolFeeSats,
			TrueTotalSats: rcpt.TrueTotalSats, PaymentHash: rcpt.PaymentRef,
			ReceiptID: rcpt.ID, DeliveryStatus: rcpt.DeliveryStatus,
			Detail: detail,
			Extra: map[string]any{
				"merchant_invoice_state": state,
				"merchant_amt_paid_sat":  amtPaid,
				"routing_fee_sats":       rcpt.RoutingFeeSats,
				"treasury_sats":          rcpt.TreasurySats,
				"operator_sats":          rcpt.OperatorSats,
			},
		})
		fmt.Fprintf(os.Stderr, "settled %s price %d fee %d hash %s\n", name, rcpt.PriceSats, rcpt.ProtocolFeeSats, rcpt.PaymentRef[:16])
		return rcpt
	}

	// BOLT11 direct invoice.
	inv, _, err := bob.addInvoice(1000, "bitcoin agents bolt11 sale", 3600)
	must(err)
	pay("bolt11", boltAdapter, inv, "Merchant node invoice paid by payer node over the real channel through the bolt adapter.")

	// L402 challenge from the merchant HTTP service.
	resp, err := http.Get(server.URL + "/paid")
	must(err)
	challenge := resp.Header.Get("WWW-Authenticate")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusPaymentRequired || challenge == "" {
		fatal("merchant did not issue L402 challenge, status %d", resp.StatusCode)
	}
	pay("l402", l402Adapter, challenge, "402 challenge invoice paid over the real channel, preimage verified by adapter and by merchant on retry, resource delivered.")

	// LNURL pay through the merchant payRequest and callback.
	lnurlBody, err := lnurl.HTTPFetcher{}.Get(ctx, server.URL+"/lnurlp")
	must(err)
	pay("lnurl", lnurlAdapter, string(lnurlBody), "payRequest resolved, callback invoice amount verified against quote, paid over the real channel.")

	// Pi402 bundle over L402.
	piInv, _, err := bob.addInvoice(1000, "bitcoin agents pi402 bundle", 3600)
	must(err)
	piMacBytes := make([]byte, 16)
	_, _ = rand.Read(piMacBytes)
	piMac := hex.EncodeToString(piMacBytes)
	piInfo, err := bob.decodePayReq(piInv)
	must(err)
	sales[piMac] = &sale{macaroon: piMac, paymentHash: piInfo.PaymentHash, amount: 1000}
	piOffer, _ := json.Marshal(map[string]any{
		"model": "regtest-model", "bundle_tokens": 500000, "price_msat": 1000000,
		"valid_days": 30, "seller": "regtest-merchant",
		"l402_challenge": fmt.Sprintf(`L402 macaroon="%s", invoice="%s"`, piMac, piInv),
	})
	pay("pi402", piAdapter, string(piOffer), "Token bundle bought over real L402 settlement on the channel, allowance recorded.")
	remaining, err := piAdapter.SpendTokens("regtest-model", 1000)
	must(err)
	results[len(results)-1].Extra["tokens_remaining_after_spend_1000"] = remaining

	// AP2 mandate delegating to L402.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	must(err)
	ap2Inv, _, err := bob.addInvoice(1000, "bitcoin agents ap2 sale", 3600)
	must(err)
	ap2MacBytes := make([]byte, 16)
	_, _ = rand.Read(ap2MacBytes)
	ap2Mac := hex.EncodeToString(ap2MacBytes)
	ap2Info, err := bob.decodePayReq(ap2Inv)
	must(err)
	sales[ap2Mac] = &sale{macaroon: ap2Mac, paymentHash: ap2Info.PaymentHash, amount: 1000}
	mandate := ap2.Mandate{
		ID: "mandate-regtest-1", Issuer: "zenas", AgentID: "agent-phoenix",
		Merchant: "regtest-merchant", Rails: []string{"l402"},
		MaxTotalSats: 2000, ExpiresAt: time.Now().Add(time.Hour),
	}
	mandate.SignatureHex = hex.EncodeToString(ed25519.Sign(priv, mandate.Canonical()))
	ap2Challenge, _ := json.Marshal(ap2.Challenge{
		Mandate: mandate,
		RailRaw: fmt.Sprintf(`L402 macaroon="%s", invoice="%s"`, ap2Mac, ap2Inv),
	})
	ap2Adapter := &ap2.Adapter{Underlying: l402Adapter, IssuerKey: pub, AgentID: "agent-phoenix"}
	pay("ap2", ap2Adapter, string(ap2Challenge), "Signed mandate verified, ceiling checked against true total, payment delegated to L402 and settled over the real channel.")

	// MPP charge settling over Lightning: payer fulfills the challenge by
	// fetching a merchant invoice for the charge and paying it for real,
	// then the merchant verifies the preimage credential.
	mppPayer := mppLightningPayer{alice: alice, merchant: server.URL}
	mppAdapter := &mpp.Adapter{
		Pay: mppPayer, Methods: map[string]bool{"lightning": true},
		SatsPerUnit: 1, Decimals: 0, FeeEstSats: 0,
	}
	mppChallenge := fmt.Sprintf(`Payment id="ch-regtest-1", method="lightning", intent="charge", amount="1000", currency="SAT", recipient="%s"`, bobPub)
	pay("mpp", mppAdapter, mppChallenge, "MPP charge challenge fulfilled by paying a merchant invoice over the real channel, merchant verified the preimage credential.")

	// BOLT12 offer creation and decode on the real merchant node. Paying
	// the offer is recorded by the orchestrator through the external
	// payer program, because this LND release has no payer RPC.
	offer, err := bob.createOffer(1000, "bitcoin agents bolt12 sale")
	if err != nil {
		results = append(results, protocolResult{
			Protocol: "bolt12", Status: "blocked",
			Detail: "Offer creation failed on merchant node: " + err.Error(),
		})
	} else {
		decoded, derr := alice.decodeOffer(offer)
		extra := map[string]any{"offer_prefix": offer[:12], "offer_length": len(offer)}
		if derr == nil {
			extra["decoded_amount_msat"] = fmt.Sprint(decoded["amount"])
			extra["decoded_description"] = fmt.Sprint(decoded["description"])
		}
		// Hand the offer to the orchestrator for the external payer.
		if path := os.Getenv("BOLT12_OFFER_FILE"); path != "" {
			_ = os.WriteFile(path, []byte(offer), 0600)
		}
		results = append(results, protocolResult{
			Protocol: "bolt12", Status: "offer created and decoded, payment pending external payer",
			PriceSats: 1000,
			Detail:    "Real offer created by merchant node with public node id and decoded by payer node. This LND release ships offer receiving only, no payer RPC, so payment runs through external payer code.",
			Extra:     extra,
		})
	}

	// --- failure cases ---
	// Wrong amount: invoice above the approved maximum is refused before
	// any payment attempt, and stays open on the merchant node.
	bigInv, _, err := bob.addInvoice(2000, "wrong amount case", 3600)
	must(err)
	_, _, payErr := alice.PayInvoice(ctx, bigInv, 1000)
	recordFailure("wrong amount invoice above approved maximum", payErr)
	bigInfo, err := bob.decodePayReq(bigInv)
	must(err)
	bigLookup, err := bob.lookupInvoice(bigInfo.PaymentHash)
	must(err)
	if fmt.Sprint(bigLookup["state"]) != "OPEN" {
		fatal("wrong amount invoice state %v, want OPEN", bigLookup["state"])
	}

	// Expired invoice refused at quote time.
	expInv, _, err := bob.addInvoice(1000, "expired case", 1)
	must(err)
	time.Sleep(2 * time.Second)
	r.Adapters = []adapter.Adapter{boltAdapter}
	_, quoteErr := r.QuoteAll(expInv, resource)
	recordFailure("expired bolt11 invoice", quoteErr)

	// Swapped LNURL callback amount refused, invoice stays unpaid.
	swappedAdapter := &lnurl.Adapter{
		Fetch: lnurl.HTTPFetcher{}, DecodeInvoice: decode, PayInvoice: alice,
		Network: "regtest", RoutingEstBps: 10, AmountSats: 1000,
	}
	r.Adapters = []adapter.Adapter{swappedAdapter}
	swappedRaw := fmt.Sprintf(
		`{"callback":%q,"minSendable":1000,"maxSendable":10000000,"metadata":"[]","tag":"payRequest"}`,
		server.URL+"/lnurl/swapped")
	swappedQuotes, err := r.QuoteAll(swappedRaw, resource)
	must(err)
	_, swapErr := r.PayQuote(ctx, swappedQuotes[0], deliver)
	recordFailure("swapped lnurl callback amount", swapErr)

	// Budget ceiling refusal: tiny budget cannot reserve the true total.
	tinyEngine := policy.NewEngine([]policy.Budget{{Scope: "global", LimitSats: 500}})
	tinyRouter := &router.Router{
		Adapters: []adapter.Adapter{boltAdapter}, Policy: tinyEngine,
		Fees: fee.DefaultSchedule(), Ledger: fee.NewLedger(),
		AgentID: "agent-phoenix", Scopes: []string{"global"},
	}
	budgetInv, _, err := bob.addInvoice(1000, "budget case", 3600)
	must(err)
	budgetQuotes, err := tinyRouter.QuoteAll(budgetInv, resource)
	must(err)
	_, budgetErr := tinyRouter.PayQuote(ctx, budgetQuotes[0], deliver)
	recordFailure("budget ceiling below true total", budgetErr)
	budgetInfo, err := bob.decodePayReq(budgetInv)
	must(err)
	budgetLookup, err := bob.lookupInvoice(budgetInfo.PaymentHash)
	must(err)
	if fmt.Sprint(budgetLookup["state"]) != "OPEN" {
		fatal("budget case invoice state %v, want OPEN", budgetLookup["state"])
	}

	// Pi402 bundle price mismatch refused at parse.
	mismatchInv, _, err := bob.addInvoice(500, "pi402 mismatch", 3600)
	must(err)
	mismatchOffer, _ := json.Marshal(map[string]any{
		"model": "regtest-model", "bundle_tokens": 500000, "price_msat": 1000000,
		"valid_days": 30, "seller": "regtest-merchant",
		"l402_challenge": fmt.Sprintf(`L402 macaroon="%s", invoice="%s"`, piMac, mismatchInv),
	})
	_, mismatchErr := piAdapter.ParseChallenge(string(mismatchOffer), resource)
	recordFailure("pi402 bundle price mismatch with invoice", mismatchErr)

	// AP2 mandate ceiling below true total refused.
	lowMandate := mandate
	lowMandate.ID = "mandate-regtest-low"
	lowMandate.MaxTotalSats = 500
	lowMandate.SignatureHex = hex.EncodeToString(ed25519.Sign(priv, lowMandate.Canonical()))
	lowInv, _, err := bob.addInvoice(1000, "ap2 ceiling case", 3600)
	must(err)
	lowChallenge, _ := json.Marshal(ap2.Challenge{
		Mandate: lowMandate,
		RailRaw: fmt.Sprintf(`L402 macaroon="%s", invoice="%s"`, ap2Mac, lowInv),
	})
	_, ap2Err := ap2Adapter.ParseChallenge(string(lowChallenge), resource)
	recordFailure("ap2 mandate ceiling below true total", ap2Err)

	aliceLocalAfter, _, err := alice.channelBalances()
	must(err)
	_, bobRemoteAfter, err := bob.channelBalances()
	must(err)
	treasury, operator, pending := ledger.PendingFees()
	signedReceipts := st.Receipts()
	for _, signed := range signedReceipts {
		must(signed.Verify())
	}

	proof := map[string]any{
		"network":                "bitcoin regtest, two real LND nodes, one real channel",
		"payer_pubkey":           alicePub,
		"merchant_pubkey":        bobPub,
		"channel_local_before":   aliceLocalBefore,
		"channel_local_after":    aliceLocalAfter,
		"merchant_remote_before": bobRemoteBefore,
		"merchant_remote_after":  bobRemoteAfter,
		"protocols":              results,
		"failure_cases":          failures,
		"fee_rule":               "1 percent of price, minimum 1 sat, cap 1000 sats, split half treasury half operator, disclosed in quote before payment, accrued in ledger",
		"fee_pending": map[string]any{
			"treasury_sats": treasury, "operator_sats": operator, "entries": pending,
		},
		"fee_entries":       ledger.FeeEntries(),
		"budget_spent_sats": engine.Spent("agent-phoenix"),
		"signed_receipts":   len(signedReceipts),
		"receipt_signer":    receipt.KeyIDFor(signerKey.Public().(ed25519.PublicKey)),
		"store_persistent":  true,
		"generated_at":      time.Now().UTC().Format(time.RFC3339),
	}
	out := os.Getenv("PROOF_OUT")
	raw, _ := json.MarshalIndent(proof, "", "  ")
	if out != "" {
		must(os.WriteFile(out, raw, 0644))
	} else {
		fmt.Println(string(raw))
	}
	fmt.Fprintln(os.Stderr, "REAL REGTEST HARNESS PASSED")
}

// mppLightningPayer fulfills an MPP charge over Lightning for real.
type mppLightningPayer struct {
	alice    *lndClient
	merchant string
}

func (p mppLightningPayer) Fulfill(ctx context.Context, ch mpp.ChallengeParams) (string, string, int64, error) {
	if ch.Method != "lightning" {
		return "", "", 0, fmt.Errorf("method %s not lightning", ch.Method)
	}
	url := fmt.Sprintf("%s/mpp/invoice?id=%s&amount=%s", p.merchant, ch.ID, ch.Amount)
	body, err := lnurl.HTTPFetcher{}.Get(ctx, url)
	if err != nil {
		return "", "", 0, err
	}
	var resp struct {
		Invoice string `json:"invoice"`
	}
	if err := json.Unmarshal(body, &resp); err != nil || resp.Invoice == "" {
		return "", "", 0, fmt.Errorf("merchant returned no invoice")
	}
	info, err := p.alice.decodePayReq(resp.Invoice)
	if err != nil {
		return "", "", 0, err
	}
	amount, _ := strconv.ParseInt(ch.Amount, 10, 64)
	if info.AmountSats != amount {
		return "", "", 0, fmt.Errorf("mpp invoice amount %d differs from challenge %d", info.AmountSats, amount)
	}
	if info.Payee != ch.Recipient {
		return "", "", 0, fmt.Errorf("mpp invoice payee differs from challenge recipient")
	}
	preimage, routingFee, err := p.alice.PayInvoice(ctx, resp.Invoice, amount+100)
	if err != nil {
		return "", "", 0, err
	}
	verifyURL := fmt.Sprintf("%s/mpp/verify?id=%s&preimage=%s", p.merchant, ch.ID, preimage)
	if _, err := (lnurl.HTTPFetcher{}).Get(ctx, verifyURL); err != nil {
		return "", "", 0, fmt.Errorf("merchant rejected credential: %w", err)
	}
	credential, _ := json.Marshal(map[string]any{
		"challenge_id": ch.ID, "preimage": preimage, "payment_hash": info.PaymentHash,
	})
	return string(credential), info.PaymentHash, routingFee, nil
}
