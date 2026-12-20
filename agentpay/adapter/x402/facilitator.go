package x402

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// SupportedKind is one scheme and network pair a facilitator can settle.
type SupportedKind struct {
	X402Version int             `json:"x402Version"`
	Scheme      string          `json:"scheme"`
	Network     string          `json:"network"`
	Extra       json.RawMessage `json:"extra,omitempty"`
}

// SupportedResponse is the facilitator discovery answer.
type SupportedResponse struct {
	Kinds      []SupportedKind     `json:"kinds"`
	Extensions []string            `json:"extensions,omitempty"`
	Signers    map[string][]string `json:"signers,omitempty"`
}

// VerifyResponse is the facilitator verdict on one signed payload.
// Verify is read only on the facilitator side, so a refusal here means
// nothing was submitted on chain.
type VerifyResponse struct {
	IsValid        bool   `json:"isValid"`
	InvalidReason  string `json:"invalidReason,omitempty"`
	InvalidMessage string `json:"invalidMessage,omitempty"`
	Payer          string `json:"payer,omitempty"`
}

// SettleResponse is the facilitator settlement answer.
type SettleResponse struct {
	Success      bool   `json:"success"`
	Transaction  string `json:"transaction,omitempty"`
	Network      string `json:"network,omitempty"`
	Payer        string `json:"payer,omitempty"`
	Amount       string `json:"amount,omitempty"`
	ErrorReason  string `json:"errorReason,omitempty"`
	ErrorMessage string `json:"errorMessage,omitempty"`
}

// ErrSettleRejected marks a settlement the facilitator definitively
// refused. Nothing settled, so a corrected payment may be signed afresh.
var ErrSettleRejected = errors.New("facilitator rejected settlement")

// ErrSettleAmbiguous marks a settlement whose outcome is unknown, for
// example a timeout after the request was sent. The payment may have
// settled on chain. Callers must reconcile before any new attempt and
// must never blindly resubmit, because settlement is not idempotent.
var ErrSettleAmbiguous = errors.New("settlement outcome unknown, reconcile before retrying")

// HTTPError surfaces the exact facilitator answer for a failed call.
type HTTPError struct {
	Op     string
	Status int
	Body   string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("facilitator %s answered status %d: %s", e.Op, e.Status, e.Body)
}

// HTTPFacilitator is a real facilitator client over HTTP. Verify may
// retry a bounded number of times because it changes nothing. The
// constructor sets two retries, zero disables them. Settle is
// sent exactly once, always, because a second send could pay twice.
type HTTPFacilitator struct {
	BaseURL          string
	Client           *http.Client
	Timeout          time.Duration
	SettleTimeout    time.Duration
	MaxResponseBytes int64
	VerifyRetries    int
	RetryBackoff     time.Duration
	FeeSats          int64
}

// NewHTTPFacilitator builds a client for one facilitator base address.
// Plain http is refused except on loopback, where local test doubles
// listen.
func NewHTTPFacilitator(baseURL string) (*HTTPFacilitator, error) {
	f := &HTTPFacilitator{BaseURL: baseURL, VerifyRetries: 2}
	if _, err := f.endpoint("supported"); err != nil {
		return nil, err
	}
	return f, nil
}

func (f *HTTPFacilitator) endpoint(op string) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(f.BaseURL))
	if err != nil {
		return "", fmt.Errorf("facilitator address is invalid: %w", err)
	}
	if parsed.Host == "" {
		return "", errors.New("facilitator address has no host")
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", errors.New("facilitator address must not carry credentials, query or fragment")
	}
	switch parsed.Scheme {
	case "https":
	case "http":
		host := parsed.Hostname()
		ip := net.ParseIP(host)
		if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return "", errors.New("facilitator address must use https outside loopback")
		}
	default:
		return "", fmt.Errorf("facilitator address scheme %q is not supported", parsed.Scheme)
	}
	parsed.Path = strings.TrimSuffix(parsed.Path, "/") + "/" + op
	return parsed.String(), nil
}

func (f *HTTPFacilitator) httpClient() *http.Client {
	if f.Client != nil {
		return f.Client
	}
	return &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (f *HTTPFacilitator) maxBytes() int64 {
	if f.MaxResponseBytes > 0 {
		return f.MaxResponseBytes
	}
	return 64 << 10
}

func (f *HTTPFacilitator) timeout(settle bool) time.Duration {
	if settle {
		if f.SettleTimeout > 0 {
			return f.SettleTimeout
		}
		return 90 * time.Second
	}
	if f.Timeout > 0 {
		return f.Timeout
	}
	return 45 * time.Second
}

// doOnce sends one request and reads a bounded response body.
func (f *HTTPFacilitator) doOnce(ctx context.Context, op string, body []byte, settle bool) (int, []byte, error) {
	endpoint, err := f.endpoint(op)
	if err != nil {
		return 0, nil, err
	}
	attemptCtx, cancel := context.WithTimeout(ctx, f.timeout(settle))
	defer cancel()
	var reader io.Reader
	method := http.MethodGet
	if body != nil {
		method = http.MethodPost
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(attemptCtx, method, endpoint, reader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := f.httpClient().Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	limit := f.maxBytes()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return resp.StatusCode, nil, fmt.Errorf("read facilitator %s response: %w", op, err)
	}
	if int64(len(raw)) > limit {
		return resp.StatusCode, nil, fmt.Errorf("facilitator %s response exceeds %d bytes", op, limit)
	}
	return resp.StatusCode, raw, nil
}

func retryableStatus(status int) bool {
	return status == http.StatusTooManyRequests || status >= 500
}

// doRetryable sends a read only call with bounded retries on transport
// failure and retryable statuses. It is used for supported and verify,
// never for settle.
func (f *HTTPFacilitator) doRetryable(ctx context.Context, op string, body []byte) (int, []byte, error) {
	retries := f.VerifyRetries
	if retries < 0 {
		retries = 0
	}
	backoff := f.RetryBackoff
	if backoff <= 0 {
		backoff = 250 * time.Millisecond
	}
	var lastErr error
	for attempt := 0; attempt <= retries; attempt++ {
		if attempt > 0 {
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return 0, nil, ctx.Err()
			case <-timer.C:
			}
			backoff *= 2
		}
		status, raw, err := f.doOnce(ctx, op, body, false)
		if err != nil {
			if ctx.Err() != nil {
				return 0, nil, err
			}
			lastErr = err
			continue
		}
		if retryableStatus(status) && attempt < retries {
			lastErr = &HTTPError{Op: op, Status: status, Body: string(raw)}
			continue
		}
		return status, raw, nil
	}
	return 0, nil, fmt.Errorf("facilitator %s failed after %d attempts: %w", op, retries+1, lastErr)
}

// Supported asks the facilitator which schemes and networks it settles.
func (f *HTTPFacilitator) Supported(ctx context.Context) (SupportedResponse, error) {
	status, raw, err := f.doRetryable(ctx, "supported", nil)
	if err != nil {
		return SupportedResponse{}, err
	}
	if status != http.StatusOK {
		return SupportedResponse{}, &HTTPError{Op: "supported", Status: status, Body: string(raw)}
	}
	var out SupportedResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return SupportedResponse{}, fmt.Errorf("facilitator supported answer is malformed: %w: %s", err, string(raw))
	}
	return out, nil
}

// facilitatorRequest builds the shared verify and settle request body in
// the shape matching the payload version.
func facilitatorRequest(payload PaymentPayload, req Requirement) ([]byte, error) {
	version := payload.X402Version
	if version == 0 {
		version = 1
		payload.X402Version = 1
	}
	wire := req
	switch version {
	case 1:
		if wire.MaxAmountRequired == "" {
			wire.MaxAmountRequired = wire.Amount
		}
		wire.Amount = ""
	case 2:
		if wire.Amount == "" {
			wire.Amount = wire.MaxAmountRequired
		}
		wire.MaxAmountRequired = ""
		wire.Resource = ""
		wire.Description = ""
		wire.MimeType = ""
	default:
		return nil, fmt.Errorf("unsupported x402 version %d", version)
	}
	return json.Marshal(map[string]any{
		"x402Version":         version,
		"paymentPayload":      payload,
		"paymentRequirements": wire,
	})
}

// Verify asks the facilitator to check one signed payload. A refusal is
// returned as a response with IsValid false and no error, because the
// facilitator answered definitively. Transport and protocol failures
// return an error.
func (f *HTTPFacilitator) Verify(ctx context.Context, payload PaymentPayload, req Requirement) (VerifyResponse, error) {
	body, err := facilitatorRequest(payload, req)
	if err != nil {
		return VerifyResponse{}, err
	}
	status, raw, err := f.doRetryable(ctx, "verify", body)
	if err != nil {
		return VerifyResponse{}, err
	}
	if status != http.StatusOK {
		return VerifyResponse{}, &HTTPError{Op: "verify", Status: status, Body: string(raw)}
	}
	var out VerifyResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return VerifyResponse{}, fmt.Errorf("facilitator verify answer is malformed: %w: %s", err, string(raw))
	}
	return out, nil
}

// VerifyHeader verifies a payment header value, matching the optional
// pre settle check the adapter performs when the facilitator offers it.
func (f *HTTPFacilitator) VerifyHeader(ctx context.Context, header string, req Requirement) (VerifyResponse, error) {
	payload, err := DecodePaymentHeader(header)
	if err != nil {
		return VerifyResponse{}, err
	}
	return f.Verify(ctx, payload, req)
}

// SettlePayload submits one signed payload for settlement exactly once.
// A definitive refusal wraps ErrSettleRejected. Any outcome that cannot
// be proven wraps ErrSettleAmbiguous and the caller must reconcile
// before signing anything new.
func (f *HTTPFacilitator) SettlePayload(ctx context.Context, payload PaymentPayload, req Requirement) (SettleResponse, error) {
	body, err := facilitatorRequest(payload, req)
	if err != nil {
		return SettleResponse{}, err
	}
	status, raw, err := f.doOnce(ctx, "settle", body, true)
	if err != nil {
		return SettleResponse{}, fmt.Errorf("%w: %v", ErrSettleAmbiguous, err)
	}
	if status != http.StatusOK {
		httpErr := &HTTPError{Op: "settle", Status: status, Body: string(raw)}
		switch status {
		case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden,
			http.StatusNotFound, http.StatusUnprocessableEntity:
			return SettleResponse{}, fmt.Errorf("%w: %v", ErrSettleRejected, httpErr)
		default:
			return SettleResponse{}, fmt.Errorf("%w: %v", ErrSettleAmbiguous, httpErr)
		}
	}
	var out SettleResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return SettleResponse{}, fmt.Errorf("%w: facilitator settle answer is malformed: %v: %s",
			ErrSettleAmbiguous, err, string(raw))
	}
	if !out.Success {
		reason := out.ErrorReason
		if reason == "" {
			reason = "no reason given"
		}
		if out.ErrorMessage != "" {
			reason = reason + ": " + out.ErrorMessage
		}
		return out, fmt.Errorf("%w: %s", ErrSettleRejected, reason)
	}
	if out.Transaction == "" {
		return out, fmt.Errorf("%w: facilitator reported success with no transaction reference", ErrSettleAmbiguous)
	}
	return out, nil
}

// Settle implements the adapter Facilitator interface.
func (f *HTTPFacilitator) Settle(ctx context.Context, header string, req Requirement) (string, int64, error) {
	payload, err := DecodePaymentHeader(header)
	if err != nil {
		return "", 0, err
	}
	out, err := f.SettlePayload(ctx, payload, req)
	if err != nil {
		return "", 0, err
	}
	return out.Transaction, f.FeeSats, nil
}
