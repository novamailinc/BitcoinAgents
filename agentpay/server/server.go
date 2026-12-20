// Package server exposes the Bitcoin Agents payment router as one
// authenticated HTTP service: quote every rail, pay the cheapest true
// total, read receipts, and trip the kill switch. The caller supplies
// the raw 402 challenge and resource; delivery retries the resource
// with the payment credential and verifies the merchant answer.
package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/novamailinc/bitcoinagents/agentpay/quote"
	"github.com/novamailinc/bitcoinagents/agentpay/router"
)

// Service wires one router to HTTP. Token is the bearer credential the
// operator configures; it is compared in constant time and never logged.
type Service struct {
	Router *router.Router
	Token  string
	// Kill trips the policy kill switch. Required for the kill endpoint.
	Kill func()
	// DeliverClient performs the paid retry. Nil takes a bounded client.
	DeliverClient *http.Client

	mu       sync.Mutex
	receipts []router.Receipt
	byID     map[string]router.Receipt
}

type payRequest struct {
	Challenge string         `json:"challenge"`
	Resource  quote.Resource `json:"resource"`
	// Deliver retries the resource URL with the credential. Default true
	// when a resource URL is present.
	Deliver *bool `json:"deliver,omitempty"`
}

type quoteRequest struct {
	Challenge string         `json:"challenge"`
	Resource  quote.Resource `json:"resource"`
}

// Handler returns the service routes.
func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.health)
	mux.HandleFunc("POST /v1/quote", s.auth(s.handleQuote))
	mux.HandleFunc("POST /v1/pay", s.auth(s.handlePay))
	mux.HandleFunc("GET /v1/receipts", s.auth(s.handleReceipts))
	mux.HandleFunc("GET /v1/receipts/{id}", s.auth(s.handleReceipt))
	mux.HandleFunc("POST /v1/kill", s.auth(s.handleKill))
	return mux
}

func (s *Service) health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "service": "bitcoinagents"})
}

func (s *Service) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.Token == "" {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "service token not configured"})
			return
		}
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(got), []byte(s.Token)) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		next(w, r)
	}
}

func decodeBody(w http.ResponseWriter, r *http.Request, into any) bool {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "read body failed"})
		return false
	}
	if err := json.Unmarshal(body, into); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json body"})
		return false
	}
	return true
}

func (s *Service) handleQuote(w http.ResponseWriter, r *http.Request) {
	var req quoteRequest
	if !decodeBody(w, r, &req) {
		return
	}
	if req.Challenge == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "challenge required"})
		return
	}
	quotes, err := s.Router.QuoteAll(req.Challenge, req.Resource)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": err.Error()})
		return
	}
	type quoteView struct {
		quote.Quote
		TrueTotalSats int64  `json:"true_total_sats"`
		QuoteHash     string `json:"quote_hash"`
	}
	views := make([]quoteView, 0, len(quotes))
	for _, q := range quotes {
		views = append(views, quoteView{Quote: q, TrueTotalSats: q.TrueTotalSats(), QuoteHash: q.Hash()})
	}
	writeJSON(w, http.StatusOK, map[string]any{"quotes": views})
}

func (s *Service) handlePay(w http.ResponseWriter, r *http.Request) {
	var req payRequest
	if !decodeBody(w, r, &req) {
		return
	}
	if req.Challenge == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "challenge required"})
		return
	}
	deliver := req.Resource.URL != ""
	if req.Deliver != nil {
		deliver = *req.Deliver
	}
	var deliverFn router.Deliver
	if deliver {
		if err := CheckDeliverURL(req.Resource.URL); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		deliverFn = func(ctx context.Context, authHeader string) ([]byte, error) {
			return s.deliver(ctx, req.Resource, authHeader)
		}
	}
	receipt, err := s.Router.Pay(r.Context(), req.Challenge, req.Resource, deliverFn)
	if receipt.ID != "" {
		s.record(receipt)
	}
	if err != nil {
		status := http.StatusUnprocessableEntity
		writeJSON(w, status, map[string]any{"error": err.Error(), "receipt": receipt})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"receipt": receipt})
}

func (s *Service) record(receipt router.Receipt) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.byID == nil {
		s.byID = map[string]router.Receipt{}
	}
	if _, exists := s.byID[receipt.ID]; exists {
		return
	}
	s.byID[receipt.ID] = receipt
	s.receipts = append(s.receipts, receipt)
}

func (s *Service) handleReceipts(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	out := append([]router.Receipt(nil), s.receipts...)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"receipts": out})
}

func (s *Service) handleReceipt(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	receipt, ok := s.byID[r.PathValue("id")]
	s.mu.Unlock()
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "receipt not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"receipt": receipt})
}

func (s *Service) handleKill(w http.ResponseWriter, r *http.Request) {
	if s.Kill == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "kill switch not wired"})
		return
	}
	s.Kill()
	writeJSON(w, http.StatusOK, map[string]any{"killed": true})
}

// CheckDeliverURL refuses plain http and credential bearing URLs.
// Loopback http stays allowed for local test merchants only.
func CheckDeliverURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return errors.New("resource url invalid")
	}
	if u.User != nil {
		return errors.New("resource url must not carry credentials")
	}
	host := u.Hostname()
	loopback := host == "localhost" || host == "127.0.0.1" || host == "::1"
	if u.Scheme != "https" && !(loopback && u.Scheme == "http") {
		return errors.New("resource url must be https")
	}
	return nil
}

func (s *Service) deliver(ctx context.Context, resource quote.Resource, authHeader string) ([]byte, error) {
	client := s.DeliverClient
	if client == nil {
		client = &http.Client{
			Timeout: 30 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 3 {
					return errors.New("too many redirects")
				}
				if req.URL.Host != via[0].URL.Host {
					return errors.New("cross host redirect refused")
				}
				return nil
			},
		}
	}
	method := resource.Method
	if method == "" {
		method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(ctx, method, resource.URL, nil)
	if err != nil {
		return nil, err
	}
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("delivery status %d", resp.StatusCode)
	}
	return body, nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
