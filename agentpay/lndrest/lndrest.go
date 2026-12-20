// Package lndrest is the production LND REST client the Lightning
// adapters pay through. Macaroon bytes are read from the operator file,
// sent as a header, and never logged or returned. TLS uses the node
// certificate file when configured; insecure mode exists only for local
// regtest nodes and must be requested explicitly.
package lndrest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/novamailinc/bitcoinagents/agentpay/adapter/l402"
)

// Config wires one node connection.
type Config struct {
	BaseURL      string // https://127.0.0.1:8080
	MacaroonPath string
	TLSCertPath  string // node tls.cert for pinning; empty needs Insecure
	Insecure     bool   // local regtest only
	// MaxRoutingFeeSats caps the routing fee limit sent to the node.
	// Zero takes 100 sats.
	MaxRoutingFeeSats int64
	Timeout           time.Duration
}

// Client pays invoices and decodes them through one LND node.
type Client struct {
	base       string
	macaroon   string
	http       *http.Client
	maxRouting int64
}

// New builds a client. It reads the macaroon file once and keeps only
// the hex form in memory.
func New(cfg Config) (*Client, error) {
	if cfg.BaseURL == "" || cfg.MacaroonPath == "" {
		return nil, errors.New("lndrest needs base url and macaroon path")
	}
	raw, err := os.ReadFile(cfg.MacaroonPath)
	if err != nil {
		return nil, fmt.Errorf("read macaroon: %w", err)
	}
	if len(raw) == 0 {
		return nil, errors.New("macaroon file empty")
	}
	transport := &http.Transport{}
	switch {
	case cfg.TLSCertPath != "":
		certPEM, err := os.ReadFile(cfg.TLSCertPath)
		if err != nil {
			return nil, fmt.Errorf("read tls cert: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(certPEM) {
			return nil, errors.New("tls cert file holds no certificate")
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	case cfg.Insecure:
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12} // local regtest node only, explicit opt in
	default:
		return nil, errors.New("lndrest needs a tls cert path or explicit insecure regtest mode")
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	maxRouting := cfg.MaxRoutingFeeSats
	if maxRouting <= 0 {
		maxRouting = 100
	}
	return &Client{
		base:       strings.TrimRight(cfg.BaseURL, "/"),
		macaroon:   hex.EncodeToString(raw),
		http:       &http.Client{Transport: transport, Timeout: timeout},
		maxRouting: maxRouting,
	}, nil
}

func (c *Client) do(ctx context.Context, method, path string, body any) (map[string]any, error) {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Grpc-Metadata-macaroon", c.macaroon)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("%s %s status %d undecodable body", method, path, resp.StatusCode)
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("%s %s status %d error %v", method, path, resp.StatusCode, out["error"])
	}
	return out, nil
}

// GetInfo returns node identity fields.
func (c *Client) GetInfo(ctx context.Context) (map[string]any, error) {
	return c.do(ctx, http.MethodGet, "/v1/getinfo", nil)
}

// DecodeInvoice decodes a BOLT11 invoice through the node.
func (c *Client) DecodeInvoice(invoice string) (l402.InvoiceInfo, error) {
	return c.DecodeInvoiceCtx(context.Background(), invoice)
}

// DecodeInvoiceCtx is DecodeInvoice with caller context.
func (c *Client) DecodeInvoiceCtx(ctx context.Context, invoice string) (l402.InvoiceInfo, error) {
	out, err := c.do(ctx, http.MethodGet, "/v1/payreq/"+invoice, nil)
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

// PayInvoice pays one invoice with a hard fee limit derived from the
// approved maximum. It refuses before payment when the invoice amount
// alone exceeds the maximum.
func (c *Client) PayInvoice(ctx context.Context, invoice string, maxSats int64) (string, int64, error) {
	info, err := c.DecodeInvoiceCtx(ctx, invoice)
	if err != nil {
		return "", 0, err
	}
	if info.AmountSats <= 0 {
		return "", 0, errors.New("invoice amount missing")
	}
	if info.AmountSats > maxSats {
		return "", 0, fmt.Errorf("invoice amount %d above max payable %d, refused before payment", info.AmountSats, maxSats)
	}
	feeLimit := maxSats - info.AmountSats
	if feeLimit > c.maxRouting {
		feeLimit = c.maxRouting
	}
	body := map[string]any{
		"payment_request":     invoice,
		"timeout_seconds":     60,
		"fee_limit_sat":       feeLimit,
		"no_inflight_updates": true,
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return "", 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/v2/router/send", bytes.NewReader(raw))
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
			return "", 0, fmt.Errorf("sendpayment error: %v", errObj["message"])
		}
		if result, ok := wrap["result"].(map[string]any); ok {
			last = result
		}
	}
	if err := scanner.Err(); err != nil {
		return "", 0, fmt.Errorf("sendpayment stream: %w", err)
	}
	if last == nil {
		return "", 0, fmt.Errorf("sendpayment returned no result, status %d", resp.StatusCode)
	}
	if status := fmt.Sprint(last["status"]); status != "SUCCEEDED" {
		return "", 0, fmt.Errorf("payment status %s reason %v", status, last["failure_reason"])
	}
	preimage := fmt.Sprint(last["payment_preimage"])
	feeSat, _ := strconv.ParseInt(fmt.Sprint(last["fee_sat"]), 10, 64)
	if preimage == "" || preimage == "<nil>" {
		return "", 0, errors.New("payment succeeded without preimage")
	}
	if err := l402.CheckPreimage(preimage, info.PaymentHash); err != nil {
		return "", 0, err
	}
	return preimage, feeSat, nil
}
