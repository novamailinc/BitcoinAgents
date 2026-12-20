package receipt_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/novamailinc/bitcoinagents/agentpay/quote"
	"github.com/novamailinc/bitcoinagents/agentpay/receipt"
)

func sampleReceipt() receipt.Receipt {
	return receipt.Receipt{
		ID:              "rcpt-1-abcdef",
		QuoteHash:       quote.ChallengeHash("challenge"),
		AgentID:         "agent1",
		Merchant:        "m",
		ResourceURL:     "https://example.com/paid",
		Rail:            "l402",
		Scheme:          "invoice",
		Network:         "regtest",
		PriceSats:       1000,
		RoutingFeeSats:  2,
		ProtocolFeeSats: 10,
		TreasurySats:    5,
		OperatorSats:    5,
		TrueTotalSats:   1012,
		PaymentRef:      "paymenthash",
		ProofHash:       quote.ChallengeHash("preimage"),
		ResponseHash:    quote.ChallengeHash("body"),
		DeliveryStatus:  receipt.DeliveryDelivered,
		CreatedAt:       time.Now().UTC(),
	}
}

func signSample(t *testing.T) (receipt.Signed, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := receipt.Sign(privateKey, sampleReceipt())
	if err != nil {
		t.Fatal(err)
	}
	return signed, publicKey, privateKey
}

func TestSignAndVerifyRoundTrip(t *testing.T) {
	signed, publicKey, _ := signSample(t)
	if err := signed.Verify(); err != nil {
		t.Fatal(err)
	}
	if err := signed.VerifyWithKey(publicKey); err != nil {
		t.Fatal(err)
	}
	if signed.KeyID != receipt.KeyIDFor(publicKey) {
		t.Fatal("key id must derive from the public key")
	}
	raw, err := signed.Encode()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := receipt.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := decoded.VerifyWithKey(publicKey); err != nil {
		t.Fatal(err)
	}
	if decoded.Receipt != signed.Receipt {
		t.Fatal("decoded receipt differs from signed receipt")
	}
}

func TestTamperRefusalEveryFieldClass(t *testing.T) {
	signed, _, _ := signSample(t)
	cases := map[string]func(*receipt.Signed){
		"id":           func(s *receipt.Signed) { s.Receipt.ID = "rcpt-2" },
		"quote hash":   func(s *receipt.Signed) { s.Receipt.QuoteHash = quote.ChallengeHash("other") },
		"merchant":     func(s *receipt.Signed) { s.Receipt.Merchant = "other" },
		"price":        func(s *receipt.Signed) { s.Receipt.PriceSats++ },
		"protocol fee": func(s *receipt.Signed) { s.Receipt.ProtocolFeeSats++ },
		"treasury":     func(s *receipt.Signed) { s.Receipt.TreasurySats++ },
		"true total":   func(s *receipt.Signed) { s.Receipt.TrueTotalSats++ },
		"payment ref":  func(s *receipt.Signed) { s.Receipt.PaymentRef = "other" },
		"delivery":     func(s *receipt.Signed) { s.Receipt.DeliveryStatus = receipt.DeliveryFailed },
		"created":      func(s *receipt.Signed) { s.Receipt.CreatedAt = s.Receipt.CreatedAt.Add(time.Hour) },
		"key id":       func(s *receipt.Signed) { s.KeyID = strings.Repeat("0", 64) },
		"signature":    func(s *receipt.Signed) { s.Signature[0] ^= 1 },
		"public key":   func(s *receipt.Signed) { s.PublicKey[0] ^= 1 },
		"short sig":    func(s *receipt.Signed) { s.Signature = s.Signature[:10] },
		"short key":    func(s *receipt.Signed) { s.PublicKey = s.PublicKey[:10] },
	}
	for name, mutate := range cases {
		tampered := signed
		tampered.PublicKey = append([]byte(nil), signed.PublicKey...)
		tampered.Signature = append([]byte(nil), signed.Signature...)
		mutate(&tampered)
		if err := tampered.Verify(); err == nil {
			t.Fatalf("%s tamper accepted", name)
		}
	}
}

func TestVerifyWithKeyPinsSigner(t *testing.T) {
	signed, _, _ := signSample(t)
	otherPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := signed.VerifyWithKey(otherPublic); err == nil {
		t.Fatal("wrong pinned key must refuse")
	}
	if err := signed.VerifyWithKey(ed25519.PublicKey{1, 2}); err == nil {
		t.Fatal("invalid pinned key must refuse")
	}
}

func TestSignRefusals(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := receipt.Sign(ed25519.PrivateKey{1, 2, 3}, sampleReceipt()); err == nil {
		t.Fatal("short private key must refuse")
	}
	if _, err := receipt.Sign(nil, sampleReceipt()); err == nil {
		t.Fatal("missing private key must refuse")
	}
	bad := map[string]func(*receipt.Receipt){
		"blank id":       func(r *receipt.Receipt) { r.ID = "" },
		"bad quote hash": func(r *receipt.Receipt) { r.QuoteHash = "nope" },
		"blank rail":     func(r *receipt.Receipt) { r.Rail = "" },
		"blank payment":  func(r *receipt.Receipt) { r.PaymentRef = "" },
		"blank proof":    func(r *receipt.Receipt) { r.ProofHash = "" },
		"zero price":     func(r *receipt.Receipt) { r.PriceSats = 0 },
		"total mismatch": func(r *receipt.Receipt) { r.TrueTotalSats++ },
		"split mismatch": func(r *receipt.Receipt) { r.TreasurySats = 6; r.OperatorSats = 5 },
		"negative fee":   func(r *receipt.Receipt) { r.RoutingFeeSats = -1 },
		"unknown status": func(r *receipt.Receipt) { r.DeliveryStatus = "pending" },
		"zero created":   func(r *receipt.Receipt) { r.CreatedAt = time.Time{} },
	}
	for name, mutate := range bad {
		r := sampleReceipt()
		mutate(&r)
		if _, err := receipt.Sign(privateKey, r); err == nil {
			t.Fatalf("%s accepted for signing", name)
		}
	}
}

func TestDecodeRefusals(t *testing.T) {
	signed, _, _ := signSample(t)
	raw, err := signed.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := receipt.Decode(append(raw, []byte("{}")...)); err == nil {
		t.Fatal("trailing data must refuse")
	}
	if _, err := receipt.Decode([]byte(`{"receipt":{},"surprise":true}`)); err == nil {
		t.Fatal("unknown fields must refuse")
	}
	if _, err := receipt.Decode([]byte("not json")); err == nil {
		t.Fatal("garbage must refuse")
	}
	tampered := strings.Replace(string(raw), `"price_sats":1000`, `"price_sats":999`, 1)
	if tampered == string(raw) {
		t.Fatal("test setup failed to tamper the encoding")
	}
	if _, err := receipt.Decode([]byte(tampered)); err == nil {
		t.Fatal("tampered encoding must refuse")
	}
}
