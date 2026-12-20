package x402

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"
)

func testKey() []byte {
	key := make([]byte, 32)
	key[31] = 1
	return key
}

func testRequirement() Requirement {
	return Requirement{
		Scheme:            "exact",
		Network:           "base-sepolia",
		MaxAmountRequired: "10000",
		Resource:          "https://example.com/paid",
		PayTo:             "0x000000000000000000000000000000000000dEaD",
		Asset:             "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
		MaxTimeoutSeconds: 3600,
	}
}

func TestAddressDerivationKnownVector(t *testing.T) {
	addr, err := AddressFromPrivateKey(testKey())
	if err != nil {
		t.Fatal(err)
	}
	want := "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"
	if addr != want {
		t.Fatalf("address %s, want %s", addr, want)
	}
	signer, err := NewEVMSigner(testKey())
	if err != nil {
		t.Fatal(err)
	}
	if signer.Address() != want {
		t.Fatalf("signer address %s, want %s", signer.Address(), want)
	}
}

func TestNewEVMSignerRejectsBadKeys(t *testing.T) {
	if _, err := NewEVMSigner(make([]byte, 31)); err == nil {
		t.Fatal("short key accepted")
	}
	if _, err := NewEVMSigner(make([]byte, 32)); err == nil {
		t.Fatal("zero key accepted")
	}
	tooBig := make([]byte, 32)
	for i := range tooBig {
		tooBig[i] = 0xff
	}
	if _, err := NewEVMSigner(tooBig); err == nil {
		t.Fatal("key at or above curve order accepted")
	}
}

func TestSignRequirementRecovery(t *testing.T) {
	signer, err := NewEVMSigner(testKey())
	if err != nil {
		t.Fatal(err)
	}
	req := testRequirement()
	payload, err := signer.SignRequirement(req)
	if err != nil {
		t.Fatal(err)
	}
	if payload.X402Version != 1 || payload.Scheme != "exact" || payload.Network != "base-sepolia" {
		t.Fatalf("unexpected payload head: %+v", payload)
	}
	auth := payload.Payload.Authorization
	if auth.From != signer.Address() || auth.To != req.PayTo || auth.Value != "10000" {
		t.Fatalf("unexpected authorization: %+v", auth)
	}
	domain, err := signer.DomainFor(req)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := RecoverAuthorizationSigner(domain, auth, payload.Payload.Signature)
	if err != nil {
		t.Fatal(err)
	}
	if recovered != signer.Address() {
		t.Fatalf("recovered %s, want %s", recovered, signer.Address())
	}
	if err := VerifyAuthorizationSignature(domain, auth, payload.Payload.Signature); err != nil {
		t.Fatal(err)
	}
}

func TestTamperedAuthorizationFailsRecovery(t *testing.T) {
	signer, err := NewEVMSigner(testKey())
	if err != nil {
		t.Fatal(err)
	}
	req := testRequirement()
	payload, err := signer.SignRequirement(req)
	if err != nil {
		t.Fatal(err)
	}
	domain, err := signer.DomainFor(req)
	if err != nil {
		t.Fatal(err)
	}
	tampered := payload.Payload.Authorization
	tampered.Value = "999999"
	if err := VerifyAuthorizationSignature(domain, tampered, payload.Payload.Signature); err == nil {
		t.Fatal("tampered value still verified")
	}
	tampered = payload.Payload.Authorization
	tampered.To = "0x0000000000000000000000000000000000000001"
	if err := VerifyAuthorizationSignature(domain, tampered, payload.Payload.Signature); err == nil {
		t.Fatal("tampered recipient still verified")
	}
}

func TestSignRequirementVersion2Shape(t *testing.T) {
	signer, err := NewEVMSigner(testKey())
	if err != nil {
		t.Fatal(err)
	}
	req := testRequirement()
	req.Network = "eip155:84532"
	req.Amount = req.MaxAmountRequired
	req.MaxAmountRequired = ""
	payload, err := signer.SignRequirement(req)
	if err != nil {
		t.Fatal(err)
	}
	if payload.X402Version != 2 || payload.Accepted == nil || payload.Accepted.Amount != "10000" {
		t.Fatalf("unexpected version 2 payload: %+v", payload)
	}
	domain, err := signer.DomainFor(req)
	if err != nil {
		t.Fatal(err)
	}
	if domain.ChainID.Cmp(big.NewInt(84532)) != 0 {
		t.Fatalf("chain id %s, want 84532", domain.ChainID)
	}
	if err := VerifyAuthorizationSignature(domain, payload.Payload.Authorization, payload.Payload.Signature); err != nil {
		t.Fatal(err)
	}
}

func TestNonceUniqueness(t *testing.T) {
	signer, err := NewEVMSigner(testKey())
	if err != nil {
		t.Fatal(err)
	}
	req := testRequirement()
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		payload, err := signer.SignRequirement(req)
		if err != nil {
			t.Fatal(err)
		}
		nonce := payload.Payload.Authorization.Nonce
		if seen[nonce] {
			t.Fatalf("nonce reused: %s", nonce)
		}
		seen[nonce] = true
	}
}

func TestSuppliedNonceReuseRefused(t *testing.T) {
	signer, err := NewEVMSigner(testKey())
	if err != nil {
		t.Fatal(err)
	}
	req := testRequirement()
	domain, err := signer.DomainFor(req)
	if err != nil {
		t.Fatal(err)
	}
	nonce := "0x" + strings.Repeat("11", 32)
	auth := Authorization{
		To:          req.PayTo,
		Value:       "10000",
		ValidAfter:  "0",
		ValidBefore: "9999999999",
		Nonce:       nonce,
	}
	if _, err := signer.SignAuthorization(domain, auth); err != nil {
		t.Fatal(err)
	}
	if _, err := signer.SignAuthorization(domain, auth); err == nil {
		t.Fatal("second signing with same nonce accepted")
	}
	var raw [32]byte
	decoded, _ := hex.DecodeString(strings.Repeat("22", 32))
	copy(raw[:], decoded)
	if err := signer.ReserveNonce(raw); err != nil {
		t.Fatal(err)
	}
	if err := signer.ReserveNonce(raw); err == nil {
		t.Fatal("second reserve of same nonce accepted")
	}
}

func TestNonceCollisionRedraws(t *testing.T) {
	signer, err := NewEVMSigner(testKey())
	if err != nil {
		t.Fatal(err)
	}
	// The random source first repeats one nonce, then offers a fresh one.
	repeat := bytes.Repeat([]byte{0xaa}, 32)
	fresh := bytes.Repeat([]byte{0xbb}, 32)
	signer.Rand = bytes.NewReader(append(append(append([]byte{}, repeat...), repeat...), fresh...))
	req := testRequirement()
	first, err := signer.SignRequirement(req)
	if err != nil {
		t.Fatal(err)
	}
	second, err := signer.SignRequirement(req)
	if err != nil {
		t.Fatal(err)
	}
	if first.Payload.Authorization.Nonce == second.Payload.Authorization.Nonce {
		t.Fatal("collision produced a repeated nonce")
	}
}

func TestSignPayloadHeaderRoundTrip(t *testing.T) {
	signer, err := NewEVMSigner(testKey())
	if err != nil {
		t.Fatal(err)
	}
	header, err := signer.SignPayload(context.Background(), testRequirement())
	if err != nil {
		t.Fatal(err)
	}
	payload, err := DecodePaymentHeader(header)
	if err != nil {
		t.Fatal(err)
	}
	if payload.Payload.Authorization.From != signer.Address() {
		t.Fatalf("header sender %s", payload.Payload.Authorization.From)
	}
	if _, err := DecodePaymentHeader("not a header"); err == nil {
		t.Fatal("garbage header decoded")
	}
	if _, err := DecodePaymentHeader(""); err == nil {
		t.Fatal("empty header decoded")
	}
}

func TestSignerRefusesWrongSenderAndClosed(t *testing.T) {
	signer, err := NewEVMSigner(testKey())
	if err != nil {
		t.Fatal(err)
	}
	req := testRequirement()
	domain, err := signer.DomainFor(req)
	if err != nil {
		t.Fatal(err)
	}
	auth := Authorization{
		From:        "0x0000000000000000000000000000000000000001",
		To:          req.PayTo,
		Value:       "1",
		ValidAfter:  "0",
		ValidBefore: "9999999999",
	}
	if _, err := signer.SignAuthorization(domain, auth); err == nil {
		t.Fatal("signing for another sender accepted")
	}
	signer.Close()
	if _, err := signer.SignRequirement(req); err == nil {
		t.Fatal("closed signer still signs")
	}
}

func TestSignRequirementValidityWindow(t *testing.T) {
	signer, err := NewEVMSigner(testKey())
	if err != nil {
		t.Fatal(err)
	}
	fixed := time.Unix(1700000000, 0)
	signer.Now = func() time.Time { return fixed }
	signer.Validity = 10 * time.Minute
	payload, err := signer.SignRequirement(testRequirement())
	if err != nil {
		t.Fatal(err)
	}
	auth := payload.Payload.Authorization
	if auth.ValidAfter != "1699999940" || auth.ValidBefore != "1700000600" {
		t.Fatalf("validity window %s to %s", auth.ValidAfter, auth.ValidBefore)
	}
}

func TestDomainForExtraNameVersion(t *testing.T) {
	signer, err := NewEVMSigner(testKey())
	if err != nil {
		t.Fatal(err)
	}
	req := testRequirement()
	req.Extra = map[string]json.RawMessage{"name": json.RawMessage(`"USD Coin"`), "version": json.RawMessage(`"2"`)}
	name, version := req.TokenNameVersion()
	if name != "USD Coin" || version != "2" {
		t.Fatalf("extra read %q %q", name, version)
	}
	domain, err := signer.DomainFor(req)
	if err != nil {
		t.Fatal(err)
	}
	if domain.Name != "USD Coin" {
		t.Fatalf("domain name %q", domain.Name)
	}
	req.Network = "nowhere"
	if _, err := signer.DomainFor(req); err == nil {
		t.Fatal("unknown network accepted")
	}
}
