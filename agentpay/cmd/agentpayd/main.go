// Command agentpayd runs the Bitcoin Agents payment router as one
// authenticated HTTP service over a persistent store.
//
// Configuration comes from the environment so secrets never sit in a
// config file in the repo:
//
//	AGENTPAY_TOKEN          bearer token for the service, required
//	AGENTPAY_STORE          store file path, default ./agentpay-state.json
//	AGENTPAY_BUDGET_SATS    global budget ceiling, required on first run
//	AGENTPAY_AGENT_ID       agent identity on receipts
//	AGENTPAY_LISTEN         listen address, default 127.0.0.1:8402
//	AGENTPAY_LND_REST       LND REST base url, enables Lightning rails
//	AGENTPAY_LND_MACAROON   macaroon file path for that node
//	AGENTPAY_LND_TLS_CERT   node tls.cert path for pinning
//	AGENTPAY_LND_INSECURE   set to 1 only for a local regtest node
//	AGENTPAY_NETWORK        bitcoin, signet, or regtest
//	AGENTPAY_SIGNER_KEY_FILE ed25519 private key file, 32 or 64 raw bytes
//
// Without LND settings the service still quotes and refuses payment
// rails it cannot execute. It never invents a payment path.
package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/novamailinc/bitcoinagents/agentpay/adapter"
	"github.com/novamailinc/bitcoinagents/agentpay/adapter/bolt"
	"github.com/novamailinc/bitcoinagents/agentpay/adapter/l402"
	"github.com/novamailinc/bitcoinagents/agentpay/adapter/lnurl"
	"github.com/novamailinc/bitcoinagents/agentpay/adapter/pi402"
	"github.com/novamailinc/bitcoinagents/agentpay/fee"
	"github.com/novamailinc/bitcoinagents/agentpay/lndrest"
	"github.com/novamailinc/bitcoinagents/agentpay/policy"
	"github.com/novamailinc/bitcoinagents/agentpay/receipt"
	"github.com/novamailinc/bitcoinagents/agentpay/router"
	"github.com/novamailinc/bitcoinagents/agentpay/server"
	"github.com/novamailinc/bitcoinagents/agentpay/store"
)

func env(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func run() error {
	token := os.Getenv("AGENTPAY_TOKEN")
	if token == "" {
		return errors.New("AGENTPAY_TOKEN is required")
	}
	budgetSats, err := strconv.ParseInt(env("AGENTPAY_BUDGET_SATS", "0"), 10, 64)
	if err != nil || budgetSats < 0 {
		return errors.New("AGENTPAY_BUDGET_SATS must be a non negative integer")
	}
	var budgets []policy.Budget
	if budgetSats > 0 {
		budgets = []policy.Budget{{Scope: "global", LimitSats: budgetSats}}
	}
	st, err := store.Open(env("AGENTPAY_STORE", "./agentpay-state.json"), budgets)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer st.Close()
	if open := st.NeedsReconciliation(); len(open) > 0 {
		log.Printf("warning: %d reservations need reconciliation before new spend in their scopes", len(open))
	}
	if st.Killed() {
		log.Printf("warning: kill switch is on from a previous run; payments stay stopped")
	}

	network := env("AGENTPAY_NETWORK", "regtest")
	var adapters []adapter.Adapter
	if rest := os.Getenv("AGENTPAY_LND_REST"); rest != "" {
		client, err := lndrest.New(lndrest.Config{
			BaseURL:      rest,
			MacaroonPath: os.Getenv("AGENTPAY_LND_MACAROON"),
			TLSCertPath:  os.Getenv("AGENTPAY_LND_TLS_CERT"),
			Insecure:     os.Getenv("AGENTPAY_LND_INSECURE") == "1",
		})
		if err != nil {
			return fmt.Errorf("lnd client: %w", err)
		}
		l402Adapter := &l402.Adapter{Decode: client.DecodeInvoice, Pay: client, Network: network, RoutingEstBps: 10}
		adapters = append(adapters,
			l402Adapter,
			&bolt.Adapter{DecodeInvoice: client.DecodeInvoice, PayInvoice: client, Network: network, RoutingEstBps: 10},
			&lnurl.Adapter{Fetch: lnurl.HTTPFetcher{}, DecodeInvoice: client.DecodeInvoice,
				PayInvoice: client, Network: network, RoutingEstBps: 10},
			&pi402.Adapter{L402: l402Adapter, PerRequestCapSat: 1000},
		)
		log.Printf("lightning rails enabled on network %s", network)
	} else {
		log.Printf("no LND configured; lightning rails disabled")
	}

	r := &router.Router{
		Adapters: adapters,
		Policy:   st,
		Fees:     fee.DefaultSchedule(),
		Ledger:   st,
		AgentID:  env("AGENTPAY_AGENT_ID", "agent-phoenix"),
		Scopes:   []string{"global"},
		IssueID:  st.IssueReceiptID,
		OnSignedReceipt: func(signed receipt.Signed) error {
			return st.RecordReceipt(signed)
		},
	}
	if keyPath := os.Getenv("AGENTPAY_SIGNER_KEY_FILE"); keyPath != "" {
		raw, err := os.ReadFile(keyPath)
		if err != nil {
			return fmt.Errorf("read signer key: %w", err)
		}
		switch len(raw) {
		case ed25519.SeedSize:
			r.SignerKey = ed25519.NewKeyFromSeed(raw)
		case ed25519.PrivateKeySize:
			r.SignerKey = ed25519.PrivateKey(raw)
		default:
			return errors.New("signer key file must hold 32 seed bytes or 64 private key bytes")
		}
		log.Printf("receipt signing enabled, key id %s", receipt.KeyIDFor(r.SignerKey.Public().(ed25519.PublicKey)))
	}

	svc := &server.Service{
		Router: r,
		Token:  token,
		Kill: func() {
			if err := st.Kill(); err != nil {
				log.Printf("kill switch persist failed: %v", err)
			}
		},
	}
	httpServer := &http.Server{
		Addr:              env("AGENTPAY_LISTEN", "127.0.0.1:8402"),
		Handler:           svc.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
	}()
	log.Printf("agentpayd listening on %s", httpServer.Addr)
	if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		log.Fatalf("agentpayd: %v", err)
	}
}
