// Package receipt defines the one signed receipt format every rail
// produces. A receipt binds the quote hash, the true total with the
// disclosed protocol fee and its treasury operator split, the payment
// reference, and the delivery outcome. Signing uses a caller supplied
// ed25519 key only: this package never generates, reads, or writes private
// keys, so key custody stays entirely with the caller.
package receipt

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"time"
)

// Delivery outcomes a receipt can record.
const (
	DeliveryDelivered = "delivered"
	DeliveryFailed    = "failed"
	// DeliveryReconciliationRequired marks money paid above the approved
	// total. The receipt still accounts for every sat.
	DeliveryReconciliationRequired = "reconciliation_required"
)

// Receipt is the unsigned record. Every sat is accounted: the true total
// equals price plus routing plus facilitator plus protocol fee, and the
// treasury plus operator split equals the protocol fee.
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
	DeliveryStatus  string    `json:"delivery_status"`
	CreatedAt       time.Time `json:"created_at"`
}

func blank(s string) bool { return strings.TrimSpace(s) == "" }

func validHash(s string) bool {
	if len(s) != 64 || s != strings.ToLower(s) {
		return false
	}
	raw, err := hex.DecodeString(s)
	return err == nil && len(raw) == 32
}

func checkedSum(parts ...int64) (int64, error) {
	var total int64
	for _, part := range parts {
		if part < 0 {
			return 0, errors.New("receipt amounts must not be negative")
		}
		if part > math.MaxInt64-total {
			return 0, errors.New("receipt total overflows int64")
		}
		total += part
	}
	return total, nil
}

// Validate refuses receipts that do not account for every sat or that lack
// the references binding them to a quote and a payment.
func (r Receipt) Validate() error {
	if blank(r.ID) {
		return errors.New("receipt needs an id")
	}
	if !validHash(r.QuoteHash) {
		return errors.New("receipt quote hash must be a sha256 hex hash")
	}
	if blank(r.Rail) || blank(r.Scheme) || blank(r.Network) {
		return errors.New("receipt missing rail, scheme, or network")
	}
	if blank(r.PaymentRef) || blank(r.ProofHash) {
		return errors.New("receipt needs a payment reference and a proof hash")
	}
	if r.PriceSats <= 0 {
		return errors.New("receipt price must be positive")
	}
	total, err := checkedSum(r.PriceSats, r.RoutingFeeSats, r.FacilitatorSats, r.ProtocolFeeSats)
	if err != nil {
		return err
	}
	if total != r.TrueTotalSats {
		return fmt.Errorf("receipt true total %d does not equal component sum %d", r.TrueTotalSats, total)
	}
	split, err := checkedSum(r.TreasurySats, r.OperatorSats)
	if err != nil {
		return err
	}
	if split != r.ProtocolFeeSats {
		return fmt.Errorf("receipt fee split %d does not equal protocol fee %d", split, r.ProtocolFeeSats)
	}
	if r.DeliveryStatus != DeliveryDelivered && r.DeliveryStatus != DeliveryFailed && r.DeliveryStatus != DeliveryReconciliationRequired {
		return fmt.Errorf("receipt delivery status %q unknown", r.DeliveryStatus)
	}
	if r.CreatedAt.IsZero() {
		return errors.New("receipt needs a creation time")
	}
	return nil
}

// Signed is a receipt plus its ed25519 signature and the signer public key.
// The key id is the sha256 of the public key, so a verifier can pin the
// expected signer before trusting the embedded key.
type Signed struct {
	Receipt   Receipt `json:"receipt"`
	PublicKey []byte  `json:"public_key"`
	KeyID     string  `json:"key_id"`
	Signature []byte  `json:"signature"`
}

// KeyIDFor derives the stable key id for a public key.
func KeyIDFor(publicKey ed25519.PublicKey) string {
	sum := sha256.Sum256(publicKey)
	return hex.EncodeToString(sum[:])
}

const domain = "bitcoinagents receipt v1\n"

// canonical returns the exact bytes that get signed: a domain separator
// plus the receipt JSON with the creation time normalized to UTC. Struct
// field order makes the encoding deterministic.
func canonical(r Receipt) ([]byte, error) {
	r.CreatedAt = r.CreatedAt.UTC()
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return append([]byte(domain), raw...), nil
}

// Sign validates the receipt and signs it with the caller supplied private
// key. The key is used in memory only and never stored by this package.
func Sign(privateKey ed25519.PrivateKey, r Receipt) (Signed, error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return Signed{}, errors.New("signing needs a valid ed25519 private key")
	}
	if err := r.Validate(); err != nil {
		return Signed{}, err
	}
	r.CreatedAt = r.CreatedAt.UTC()
	payload, err := canonical(r)
	if err != nil {
		return Signed{}, err
	}
	publicKey := privateKey.Public().(ed25519.PublicKey)
	signed := Signed{
		Receipt:   r,
		PublicKey: append([]byte(nil), publicKey...),
		KeyID:     KeyIDFor(publicKey),
		Signature: ed25519.Sign(privateKey, payload),
	}
	// A malformed key whose halves disagree would produce a signature no
	// verifier accepts. Refuse it here instead of issuing a dead receipt.
	if err := signed.Verify(); err != nil {
		return Signed{}, fmt.Errorf("signing key does not verify its own signature: %w", err)
	}
	return signed, nil
}

// Verify checks the receipt accounting, the key id binding, and the
// signature. Any tampering with any receipt field is refused. Note that
// this proves the embedded key signed the receipt; callers that must pin a
// known signer should use VerifyWithKey.
func (s Signed) Verify() error {
	if len(s.PublicKey) != ed25519.PublicKeySize {
		return errors.New("signed receipt holds an invalid public key")
	}
	if len(s.Signature) != ed25519.SignatureSize {
		return errors.New("signed receipt holds an invalid signature")
	}
	if s.KeyID != KeyIDFor(ed25519.PublicKey(s.PublicKey)) {
		return errors.New("signed receipt key id does not match its public key")
	}
	if err := s.Receipt.Validate(); err != nil {
		return err
	}
	payload, err := canonical(s.Receipt)
	if err != nil {
		return err
	}
	if !ed25519.Verify(ed25519.PublicKey(s.PublicKey), payload, s.Signature) {
		return errors.New("receipt signature verification failed")
	}
	return nil
}

// VerifyWithKey additionally requires the signer to be the expected key.
func (s Signed) VerifyWithKey(expected ed25519.PublicKey) error {
	if len(expected) != ed25519.PublicKeySize {
		return errors.New("expected signer key is invalid")
	}
	if !bytes.Equal(s.PublicKey, expected) {
		return errors.New("receipt signer is not the expected key")
	}
	return s.Verify()
}

// Encode renders a signed receipt as JSON for storage or transport.
func (s Signed) Encode() ([]byte, error) {
	if err := s.Verify(); err != nil {
		return nil, err
	}
	return json.Marshal(s)
}

// Decode parses a signed receipt, refusing unknown fields, trailing data,
// oversized input, and anything that fails verification.
func Decode(raw []byte) (Signed, error) {
	if len(raw) > 1<<20 {
		return Signed{}, errors.New("signed receipt encoding too large")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var s Signed
	if err := decoder.Decode(&s); err != nil {
		return Signed{}, fmt.Errorf("decode signed receipt: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return Signed{}, errors.New("signed receipt encoding holds trailing data")
	}
	if err := s.Verify(); err != nil {
		return Signed{}, err
	}
	return s, nil
}
