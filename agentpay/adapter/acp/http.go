package acp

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

	"github.com/novamailinc/bitcoinagents/agentpay/quote"
)

// CredentialSource supplies the caller credential for one request. The
// credential comes only from the caller, typically from a secret store at
// call time. This package never hardcodes it, never logs it, and never
// writes it to disk. Returning an empty string refuses the request before
// anything is sent.
type CredentialSource func(ctx context.Context) (string, error)

// Sentinel errors callers can match with errors.Is.
var (
	// ErrMissingCredential means no caller credential was supplied. This is
	// the live gate today: a real merchant account and a delegated token
	// credential must exist before either HTTP client can do real work.
	ErrMissingCredential = errors.New("acp credential not supplied by caller")
	// ErrInsecureEndpoint means the base URL is not https and is not a
	// loopback test server.
	ErrInsecureEndpoint = errors.New("acp endpoint must use https outside loopback")
	// ErrOutcomeUnknown means the request may have reached the other side
	// but no usable answer came back, for example on timeout. For checkout
	// completion the order may exist. Retry only with the same idempotency
	// key so the merchant can deduplicate.
	ErrOutcomeUnknown = errors.New("acp request outcome unknown")
	// ErrMalformedResponse means the other side answered with a body this
	// client cannot trust, for example invalid JSON or an oversized body.
	ErrMalformedResponse = errors.New("acp response malformed")
)

// HTTPError is the exact status mapping for a non success HTTP answer. It
// carries the status code and a sanitized machine code only. Response
// bodies are never copied into errors, so a merchant cannot echo a token or
// credential back into logs through this type.
type HTTPError struct {
	Operation  string
	StatusCode int
	Code       string
	Retryable  bool
}

func (e *HTTPError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("acp %s failed with status %d code %s", e.Operation, e.StatusCode, e.Code)
	}
	return fmt.Sprintf("acp %s failed with status %d", e.Operation, e.StatusCode)
}

// IsRetryable reports whether err is a failure the caller may retry. For
// checkout completion a retry must reuse the same idempotency key.
func IsRetryable(err error) bool {
	var httpErr *HTTPError
	if errors.As(err, &httpErr) {
		return httpErr.Retryable
	}
	return errors.Is(err, ErrOutcomeUnknown)
}

// retryableStatus maps HTTP statuses to retry safety. Client errors are
// final because the request itself was refused. Conflict, timeout, rate
// limiting, and server errors may succeed on a later attempt with the same
// idempotency key.
func retryableStatus(status int) bool {
	switch status {
	case http.StatusRequestTimeout, http.StatusConflict, http.StatusTooEarly, http.StatusTooManyRequests:
		return true
	}
	return status >= 500 && status <= 599
}

const (
	defaultHTTPTimeout      = 30 * time.Second
	defaultMaxResponseBytes = 64 * 1024
	hardMaxResponseBytes    = 1024 * 1024
	defaultTokenTTL         = 15 * time.Minute
	tokenExpirySkew         = 5 * time.Minute
)

// httpClientConfig is the shared transport shape for both HTTP clients.
type httpClientConfig struct {
	BaseURL          string
	Credential       CredentialSource
	AuthHeaderName   string // default Authorization
	AuthScheme       string // default Bearer, ignored when NoAuthScheme is set
	NoAuthScheme     bool
	Client           *http.Client
	Timeout          time.Duration
	MaxResponseBytes int64
	UserAgent        string
}

// validateBaseURL enforces https everywhere except loopback test servers,
// and refuses URLs carrying user info, a query, or a fragment, since those
// are classic places for a credential to leak or a request to be redirected.
func validateBaseURL(raw string) (*url.URL, error) {
	if raw == "" {
		return nil, errors.New("acp base URL is not configured")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("acp base URL is not a valid URL")
	}
	if u.Host == "" {
		return nil, errors.New("acp base URL has no host")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("acp base URL must not carry user info, query, or fragment")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !isLoopbackHost(u.Hostname()) {
			return nil, ErrInsecureEndpoint
		}
	default:
		return nil, ErrInsecureEndpoint
	}
	return u, nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// do sends one JSON request and returns the status and bounded body. The
// credential and any token in the body travel only inside this request.
// Redirects are never followed, so a credential cannot be forwarded to a
// different host by a redirect answer.
func (c httpClientConfig) do(ctx context.Context, operation, path string, payload any, idempotencyKey string) (int, []byte, error) {
	base, err := validateBaseURL(c.BaseURL)
	if err != nil {
		return 0, nil, err
	}
	if c.Credential == nil {
		return 0, nil, ErrMissingCredential
	}
	credential, err := c.Credential(ctx)
	if err != nil {
		return 0, nil, fmt.Errorf("acp credential lookup failed: %w", err)
	}
	if credential == "" {
		return 0, nil, ErrMissingCredential
	}
	if strings.ContainsAny(credential, "\r\n") {
		return 0, nil, errors.New("acp credential contains header breaking characters")
	}
	if !strings.HasPrefix(path, "/") || strings.Contains(path, "://") || strings.ContainsAny(path, "?#") {
		return 0, nil, errors.New("acp request path is not a plain absolute path")
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, nil, fmt.Errorf("acp request encoding failed: %w", err)
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	target := *base
	target.Path = strings.TrimSuffix(base.Path, "/") + path
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, target.String(), bytes.NewReader(body))
	if err != nil {
		return 0, nil, fmt.Errorf("acp request build failed: %w", err)
	}
	headerName := c.AuthHeaderName
	if headerName == "" {
		headerName = "Authorization"
	}
	authValue := credential
	if !c.NoAuthScheme {
		scheme := c.AuthScheme
		if scheme == "" {
			scheme = "Bearer"
		}
		authValue = scheme + " " + credential
	}
	req.Header.Set(headerName, authValue)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if c.UserAgent != "" {
		req.Header.Set("User-Agent", c.UserAgent)
	}
	if idempotencyKey != "" {
		if err := checkIdempotencyKey(idempotencyKey); err != nil {
			return 0, nil, err
		}
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}
	client := http.DefaultClient
	if c.Client != nil {
		clone := *c.Client
		client = &clone
	} else {
		clone := *http.DefaultClient
		client = &clone
	}
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: acp %s transport failed: %w", ErrOutcomeUnknown, operation, err)
	}
	defer resp.Body.Close()
	maxBytes := c.MaxResponseBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxResponseBytes
	}
	if maxBytes > hardMaxResponseBytes {
		maxBytes = hardMaxResponseBytes
	}
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return resp.StatusCode, nil, fmt.Errorf("%w: acp %s response read failed: %w", ErrOutcomeUnknown, operation, err)
	}
	if int64(len(respBody)) > maxBytes {
		return resp.StatusCode, nil, fmt.Errorf("%w: acp %s response exceeds size bound", ErrMalformedResponse, operation)
	}
	return resp.StatusCode, respBody, nil
}

func checkIdempotencyKey(key string) error {
	if len(key) > 255 {
		return errors.New("acp idempotency key exceeds size bound")
	}
	for _, r := range key {
		if r < 33 || r > 126 {
			return errors.New("acp idempotency key must be printable ASCII without spaces")
		}
	}
	return nil
}

// statusError builds the typed error for a non success answer, extracting
// only a sanitized machine code from the body when one is present.
func statusError(operation string, status int, body []byte) error {
	return &HTTPError{
		Operation:  operation,
		StatusCode: status,
		Code:       extractErrorCode(body),
		Retryable:  retryableStatus(status),
	}
}

func extractErrorCode(body []byte) string {
	var shaped struct {
		Code  string `json:"code"`
		Error *struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &shaped); err != nil {
		return ""
	}
	code := shaped.Code
	if code == "" && shaped.Error != nil {
		code = shaped.Error.Code
	}
	if len(code) > 64 {
		return ""
	}
	for _, r := range code {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '_' || r == '.' || r == '-'
		if !ok {
			return ""
		}
	}
	return code
}

func isSuccessStatus(status int) bool {
	return status == http.StatusOK || status == http.StatusCreated
}

// HTTPCompleter completes a checkout at the merchant endpoint over HTTPS.
// It is the real client shape for a merchant account. Without a merchant
// base URL and a caller supplied credential it refuses before sending.
type HTTPCompleter struct {
	httpClientConfig
	// PathTemplate is the completion path. The placeholder {id} is replaced
	// with the escaped checkout id. Empty uses the default ACP style path.
	PathTemplate string
	// PaymentProvider names the delegated token provider in the request
	// body when the merchant expects it, for example the card network
	// token provider. Empty omits the field.
	PaymentProvider string
}

// NewHTTPCompleter validates the base URL up front so a bad endpoint fails
// at wiring time instead of at payment time.
func NewHTTPCompleter(baseURL string, credential CredentialSource) (*HTTPCompleter, error) {
	if _, err := validateBaseURL(baseURL); err != nil {
		return nil, err
	}
	return &HTTPCompleter{httpClientConfig: httpClientConfig{
		BaseURL: baseURL, Credential: credential,
	}}, nil
}

const defaultCompletePathTemplate = "/checkout_sessions/{id}/complete"

// Complete submits the token without a router idempotency key. A stable key
// is derived from the checkout identity so even this path is deduplicated
// merchant side across retries of the same checkout.
func (h *HTTPCompleter) Complete(ctx context.Context, checkout Checkout, token string) (string, int64, error) {
	return h.CompleteIdempotent(ctx, checkout, token, derivedIdempotencyKey("complete", checkout))
}

// CompleteIdempotent submits the token with the given idempotency key in
// the Idempotency-Key header. An empty key falls back to the derived key.
func (h *HTTPCompleter) CompleteIdempotent(ctx context.Context, checkout Checkout, token string, idempotencyKey string) (string, int64, error) {
	if err := checkTokenValue(token); err != nil {
		return "", 0, err
	}
	if err := checkIdentifier("checkout id", checkout.ID); err != nil {
		return "", 0, err
	}
	if idempotencyKey == "" {
		idempotencyKey = derivedIdempotencyKey("complete", checkout)
	}
	template := h.PathTemplate
	if template == "" {
		template = defaultCompletePathTemplate
	}
	path := strings.ReplaceAll(template, "{id}", url.PathEscape(checkout.ID))
	payload := map[string]any{
		"payment_data": map[string]any{
			"token":    token,
			"provider": h.PaymentProvider,
		},
	}
	if h.PaymentProvider == "" {
		payload = map[string]any{
			"payment_data": map[string]any{"token": token},
		}
	}
	status, body, err := h.do(ctx, "complete checkout", path, payload, idempotencyKey)
	if err != nil {
		return "", 0, err
	}
	if !isSuccessStatus(status) {
		return "", 0, statusError("complete checkout", status, body)
	}
	var resp struct {
		ID       string `json:"id"`
		OrderID  string `json:"order_id"`
		OrderRef string `json:"order_ref"`
		Status   string `json:"status"`
		FeeSats  *int64 `json:"fee_sats"`
	}
	if err := decodeBoundedJSON(body, &resp); err != nil {
		return "", 0, fmt.Errorf("%w: acp complete checkout answer is not valid JSON", ErrMalformedResponse)
	}
	switch strings.ToLower(resp.Status) {
	case "", StatusCompleted, "complete", "succeeded", "success", "paid":
	case "processing", "pending", "in_progress":
		return "", 0, fmt.Errorf("%w: acp checkout completion still processing", ErrOutcomeUnknown)
	default:
		return "", 0, fmt.Errorf("acp merchant returned checkout status %s, not completed", sanitizeStatus(resp.Status))
	}
	orderRef := resp.OrderID
	if orderRef == "" {
		orderRef = resp.OrderRef
	}
	if orderRef == "" {
		orderRef = resp.ID
	}
	if orderRef == "" {
		return "", 0, fmt.Errorf("%w: acp merchant returned no order reference", ErrMalformedResponse)
	}
	var feeSats int64
	if resp.FeeSats != nil {
		feeSats = *resp.FeeSats
	}
	if feeSats < 0 {
		return "", 0, fmt.Errorf("%w: acp merchant returned a negative fee", ErrMalformedResponse)
	}
	return orderRef, feeSats, nil
}

func sanitizeStatus(status string) string {
	if len(status) > 64 {
		return "unrecognized"
	}
	for _, r := range status {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '_'
		if !ok {
			return "unrecognized"
		}
	}
	return status
}

// derivedIdempotencyKey binds a retry to the same checkout terms without
// embedding any secret. The token is deliberately not an input, since a
// reminted token for the same checkout must still deduplicate.
func derivedIdempotencyKey(operation string, checkout Checkout) string {
	material := strings.Join([]string{
		operation, checkout.ID, checkout.Merchant,
		fmt.Sprint(checkout.TotalMinor), checkout.Currency,
	}, "|")
	return "acp" + quote.ChallengeHash(material)
}

// HTTPTokenProvider mints scoped single use delegated tokens from the
// payment provider endpoint over HTTPS. The mint request binds merchant,
// amount, currency, and expiry. The answer must echo that binding and carry
// a future expiry, or the token is refused before use. The token value is
// never logged and never placed in an error.
type HTTPTokenProvider struct {
	httpClientConfig
	// Path is the mint endpoint path. Empty uses the default path.
	Path string
	// TokenTTL is the requested token lifetime. Zero uses fifteen minutes.
	TokenTTL time.Duration
	// AllowMissingBindingEcho trusts the provider binding without an echo
	// in the answer. Leave it off unless the real provider contract is
	// known to omit the echo, because the echo is what lets this client
	// catch a token minted for the wrong merchant or amount.
	AllowMissingBindingEcho bool
	Now                     func() time.Time
}

// NewHTTPTokenProvider validates the base URL up front.
func NewHTTPTokenProvider(baseURL string, credential CredentialSource) (*HTTPTokenProvider, error) {
	if _, err := validateBaseURL(baseURL); err != nil {
		return nil, err
	}
	return &HTTPTokenProvider{httpClientConfig: httpClientConfig{
		BaseURL: baseURL, Credential: credential,
	}}, nil
}

const defaultMintPath = "/delegated_payment_tokens"

func (h *HTTPTokenProvider) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

// MintToken satisfies the legacy TokenProvider shape while still running
// every binding and expiry check of MintScopedToken.
func (h *HTTPTokenProvider) MintToken(ctx context.Context, checkout Checkout) (string, error) {
	tok, err := h.MintScopedToken(ctx, checkout)
	if err != nil {
		return "", err
	}
	return tok.Value, nil
}

// MintScopedToken requests one token bound to this checkout and verifies
// the provider answer against the request before returning it.
func (h *HTTPTokenProvider) MintScopedToken(ctx context.Context, checkout Checkout) (DelegatedToken, error) {
	if err := checkIdentifier("checkout id", checkout.ID); err != nil {
		return DelegatedToken{}, err
	}
	if err := checkIdentifier("merchant", checkout.Merchant); err != nil {
		return DelegatedToken{}, err
	}
	if checkout.TotalMinor <= 0 {
		return DelegatedToken{}, errors.New("acp checkout total must be positive")
	}
	currency := strings.ToUpper(strings.TrimSpace(checkout.Currency))
	if len(currency) != 3 || !isUpperLetters(currency) {
		return DelegatedToken{}, errors.New("acp checkout currency must be a three letter code")
	}
	ttl := h.TokenTTL
	if ttl <= 0 {
		ttl = defaultTokenTTL
	}
	now := h.now()
	requestedExpiry := now.Add(ttl)
	path := h.Path
	if path == "" {
		path = defaultMintPath
	}
	payload := map[string]any{
		"checkout_id": checkout.ID,
		"merchant":    checkout.Merchant,
		"total_minor": checkout.TotalMinor,
		"currency":    currency,
		"single_use":  true,
		"expires_at":  requestedExpiry.UTC().Format(time.RFC3339),
	}
	status, body, err := h.do(ctx, "mint token", path, payload, derivedIdempotencyKey("mint", checkout))
	if err != nil {
		return DelegatedToken{}, err
	}
	if !isSuccessStatus(status) {
		return DelegatedToken{}, statusError("mint token", status, body)
	}
	var resp struct {
		Token      string `json:"token"`
		ID         string `json:"id"`
		Merchant   string `json:"merchant"`
		TotalMinor *int64 `json:"total_minor"`
		Currency   string `json:"currency"`
		ExpiresAt  string `json:"expires_at"`
	}
	if err := decodeBoundedJSON(body, &resp); err != nil {
		return DelegatedToken{}, fmt.Errorf("%w: acp mint token answer is not valid JSON", ErrMalformedResponse)
	}
	value := resp.Token
	if value == "" {
		value = resp.ID
	}
	if err := checkTokenValue(value); err != nil {
		return DelegatedToken{}, fmt.Errorf("%w: acp mint token answer carries no usable token", ErrMalformedResponse)
	}
	tok := DelegatedToken{Value: value, Merchant: checkout.Merchant, TotalMinor: checkout.TotalMinor, Currency: currency}
	if resp.Merchant != "" {
		if resp.Merchant != checkout.Merchant {
			return DelegatedToken{}, errors.New("acp token is bound to a different merchant, refused")
		}
	} else if !h.AllowMissingBindingEcho {
		return DelegatedToken{}, errors.New("acp token answer does not echo the merchant binding, refused")
	}
	if resp.TotalMinor != nil {
		if *resp.TotalMinor != checkout.TotalMinor {
			return DelegatedToken{}, errors.New("acp token is bound to a different amount, refused")
		}
	} else if !h.AllowMissingBindingEcho {
		return DelegatedToken{}, errors.New("acp token answer does not echo the amount binding, refused")
	}
	if resp.Currency != "" {
		if strings.ToUpper(resp.Currency) != currency {
			return DelegatedToken{}, errors.New("acp token is bound to a different currency, refused")
		}
	} else if !h.AllowMissingBindingEcho {
		return DelegatedToken{}, errors.New("acp token answer does not echo the currency binding, refused")
	}
	if resp.ExpiresAt == "" {
		return DelegatedToken{}, errors.New("acp token answer carries no expiry, refused")
	}
	expiry, err := time.Parse(time.RFC3339, resp.ExpiresAt)
	if err != nil {
		return DelegatedToken{}, fmt.Errorf("%w: acp token expiry is not a valid timestamp", ErrMalformedResponse)
	}
	if !now.Before(expiry) {
		return DelegatedToken{}, errors.New("acp token is expired, refused")
	}
	if expiry.After(requestedExpiry.Add(tokenExpirySkew)) {
		return DelegatedToken{}, errors.New("acp token lifetime exceeds the requested bound, refused")
	}
	tok.ExpiresAt = expiry
	return tok, nil
}
