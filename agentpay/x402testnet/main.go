// Command x402testnet builds a real x402 exact scheme payment payload
// for Base Sepolia testnet USDC: an ephemeral key signs an EIP 3009
// transferWithAuthorization under EIP 712, exactly as a paying agent
// would, then asks the public facilitator to verify it. Settlement needs
// testnet USDC in the ephemeral wallet, which only a faucet can grant,
// so this harness proves everything up to that gate and records the
// facilitator answer verbatim. The ephemeral key is generated in memory,
// used once, and never written anywhere.
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"time"

	"golang.org/x/crypto/sha3"
)

// secp256k1 parameters.
var (
	curveP, _     = new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", 16)
	curveN, _     = new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)
	generatorX, _ = new(big.Int).SetString("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798", 16)
	generatorY, _ = new(big.Int).SetString("483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8", 16)
)

type point struct{ x, y *big.Int }

func addPoints(a, b point) point {
	if a.x == nil {
		return b
	}
	if b.x == nil {
		return a
	}
	var slope *big.Int
	if a.x.Cmp(b.x) == 0 && a.y.Cmp(b.y) == 0 {
		// slope = 3x^2 / 2y
		num := new(big.Int).Mul(a.x, a.x)
		num.Mul(num, big.NewInt(3))
		den := new(big.Int).Mul(a.y, big.NewInt(2))
		slope = new(big.Int).Mul(num, new(big.Int).ModInverse(den, curveP))
	} else {
		num := new(big.Int).Sub(b.y, a.y)
		den := new(big.Int).Sub(b.x, a.x)
		slope = new(big.Int).Mul(num, new(big.Int).ModInverse(den, curveP))
	}
	slope.Mod(slope, curveP)
	x := new(big.Int).Mul(slope, slope)
	x.Sub(x, a.x).Sub(x, b.x).Mod(x, curveP)
	y := new(big.Int).Sub(a.x, x)
	y.Mul(slope, y).Sub(y, a.y).Mod(y, curveP)
	return point{x, y}
}

func scalarMul(k *big.Int, p point) point {
	result := point{nil, nil}
	addend := p
	for i := 0; i < k.BitLen(); i++ {
		if k.Bit(i) == 1 {
			result = addPoints(result, addend)
		}
		addend = addPoints(addend, addend)
	}
	return result
}

func keccak(data ...[]byte) []byte {
	h := sha3.NewLegacyKeccak256()
	for _, d := range data {
		h.Write(d)
	}
	return h.Sum(nil)
}

func addressFromPub(pub point) string {
	raw := append(pad32(pub.x), pad32(pub.y)...)
	sum := keccak(raw)
	return "0x" + hex.EncodeToString(sum[12:])
}

func pad32(v *big.Int) []byte {
	b := v.Bytes()
	out := make([]byte, 32)
	copy(out[32-len(b):], b)
	return out
}

func padAddress(addr string) []byte {
	raw, _ := hex.DecodeString(addr[2:])
	out := make([]byte, 32)
	copy(out[12:], raw)
	return out
}

// signDigest signs a 32 byte digest with RFC 6979 deterministic nonce and
// returns r, s, v with low s normalization.
func signDigest(priv *big.Int, digest []byte) (r, s *big.Int, v int) {
	z := new(big.Int).SetBytes(digest)
	// RFC 6979 with HMAC SHA256.
	bx := append(pad32(priv), pad32(new(big.Int).Mod(z, curveN))...)
	vv := bytes.Repeat([]byte{0x01}, 32)
	kk := bytes.Repeat([]byte{0x00}, 32)
	mac := func(key []byte, parts ...[]byte) []byte {
		m := hmac.New(sha256.New, key)
		for _, p := range parts {
			m.Write(p)
		}
		return m.Sum(nil)
	}
	kk = mac(kk, vv, []byte{0x00}, bx)
	vv = mac(kk, vv)
	kk = mac(kk, vv, []byte{0x01}, bx)
	vv = mac(kk, vv)
	for {
		vv = mac(kk, vv)
		k := new(big.Int).SetBytes(vv)
		if k.Sign() > 0 && k.Cmp(curveN) < 0 {
			rPoint := scalarMul(k, point{generatorX, generatorY})
			r = new(big.Int).Mod(rPoint.x, curveN)
			if r.Sign() != 0 {
				kInv := new(big.Int).ModInverse(k, curveN)
				s = new(big.Int).Mul(r, priv)
				s.Add(s, z).Mul(s, kInv).Mod(s, curveN)
				if s.Sign() != 0 {
					v = int(rPoint.y.Bit(0)) + 27
					halfN := new(big.Int).Div(curveN, big.NewInt(2))
					if s.Cmp(halfN) > 0 {
						s.Sub(curveN, s)
						v ^= 1
					}
					return r, s, v
				}
			}
		}
		kk = mac(kk, vv, []byte{0x00})
		vv = mac(kk, vv)
	}
}

func main() {
	// Ephemeral payer key, memory only.
	privBytes := make([]byte, 32)
	if _, err := rand.Read(privBytes); err != nil {
		panic(err)
	}
	priv := new(big.Int).SetBytes(privBytes)
	priv.Mod(priv, new(big.Int).Sub(curveN, big.NewInt(1))).Add(priv, big.NewInt(1))
	pub := scalarMul(priv, point{generatorX, generatorY})
	from := addressFromPub(pub)
	// Merchant receive address for the test: a fixed burn style address
	// derived from a label, no one controls it, nothing can settle to a
	// real party by accident.
	merchantSum := keccak([]byte("bitcoin agents x402 testnet merchant"))
	to := "0x" + hex.EncodeToString(merchantSum[12:])
	usdc := "0x036CbD53842c5426634e7929541eC2318f3dCF7e" // Base Sepolia USDC
	chainID := big.NewInt(84532)
	value := big.NewInt(10000) // 0.01 USDC, 6 decimals
	now := time.Now().Unix()
	validAfter := big.NewInt(now - 60)
	validBefore := big.NewInt(now + 3600)
	nonceBytes := make([]byte, 32)
	_, _ = rand.Read(nonceBytes)

	// EIP 712 domain for the token. Name and version are the values the
	// facilitator expects in the requirement extra field.
	domainTypeHash := keccak([]byte(
		"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"))
	domainSeparator := keccak(
		domainTypeHash,
		keccak([]byte("USDC")),
		keccak([]byte("2")),
		pad32(chainID),
		padAddress(usdc),
	)
	transferTypeHash := keccak([]byte(
		"TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"))
	structHash := keccak(
		transferTypeHash,
		padAddress(from),
		padAddress(to),
		pad32(value),
		pad32(validAfter),
		pad32(validBefore),
		nonceBytes,
	)
	digest := keccak([]byte{0x19, 0x01}, domainSeparator, structHash)
	r, s, v := signDigest(priv, digest)
	signature := "0x" + hex.EncodeToString(
		append(append(pad32(r), pad32(s)...), byte(v)))

	requirements := map[string]any{
		"scheme":            "exact",
		"network":           "base-sepolia",
		"maxAmountRequired": value.String(),
		"resource":          "https://example.invalid/bitcoin-agents-paid-resource",
		"description":       "Bitcoin Agents x402 testnet proof",
		"mimeType":          "application/json",
		"payTo":             to,
		"maxTimeoutSeconds": 3600,
		"asset":             usdc,
		"extra":             map[string]any{"name": "USDC", "version": "2"},
	}
	payload := map[string]any{
		"x402Version": 1,
		"scheme":      "exact",
		"network":     "base-sepolia",
		"payload": map[string]any{
			"signature": signature,
			"authorization": map[string]any{
				"from":        from,
				"to":          to,
				"value":       value.String(),
				"validAfter":  validAfter.String(),
				"validBefore": validBefore.String(),
				"nonce":       "0x" + hex.EncodeToString(nonceBytes),
			},
		},
	}

	// Recover the signer from the signature and confirm it is the payer.
	recovered := recoverAddress(digest, r, s, v)
	signatureOK := recovered == from
	if !signatureOK {
		panic("signature recovery mismatch: " + recovered + " vs " + from)
	}

	result := map[string]any{
		"protocol":                "x402",
		"network":                 "base-sepolia testnet",
		"facilitator":             "https://x402.org/facilitator",
		"payer_address":           from,
		"pay_to":                  to,
		"asset":                   usdc,
		"value_micro_usdc":        value.String(),
		"signature_valid_locally": signatureOK,
		"recovered_signer":        recovered,
	}

	// Live supported check, read only.
	if resp, err := http.Get("https://x402.org/facilitator/supported"); err == nil {
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		result["supported_status"] = resp.StatusCode
		result["supported_body"] = string(body)
	} else {
		result["supported_error"] = err.Error()
	}

	// Facilitator verify with the real signed payload.
	verifyBody, _ := json.Marshal(map[string]any{
		"x402Version":         1,
		"paymentPayload":      payload,
		"paymentRequirements": requirements,
	})
	resp, err := http.Post("https://x402.org/facilitator/verify",
		"application/json", bytes.NewReader(verifyBody))
	if err != nil {
		result["verify_error"] = err.Error()
	} else {
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		result["verify_status"] = resp.StatusCode
		result["verify_body"] = string(body)
	}
	result["gate"] = "Settlement needs testnet USDC in the payer wallet from a faucet. The signed authorization above is real and complete up to that funds gate."
	raw, _ := json.MarshalIndent(result, "", "  ")
	if out := os.Getenv("X402_PROOF_OUT"); out != "" {
		_ = os.WriteFile(out, raw, 0644)
	}
	fmt.Println(string(raw))
}

// recoverAddress recovers the signer address from an ECDSA signature over
// a digest, the same check the token contract performs on chain.
func recoverAddress(digest []byte, r, s *big.Int, v int) string {
	recID := v - 27
	x := new(big.Int).Set(r)
	if recID >= 2 {
		x.Add(x, curveN)
	}
	// y^2 = x^3 + 7 mod p, p % 4 == 3 so sqrt is a^((p+1)/4).
	alpha := new(big.Int).Mul(x, x)
	alpha.Mul(alpha, x).Add(alpha, big.NewInt(7)).Mod(alpha, curveP)
	exp := new(big.Int).Add(curveP, big.NewInt(1))
	exp.Div(exp, big.NewInt(4))
	y := new(big.Int).Exp(alpha, exp, curveP)
	if int(y.Bit(0)) != recID%2 {
		y.Sub(curveP, y)
	}
	rPoint := point{x, y}
	z := new(big.Int).SetBytes(digest)
	rInv := new(big.Int).ModInverse(r, curveN)
	// Q = r^-1 (sR - zG)
	sR := scalarMul(s, rPoint)
	zG := scalarMul(z, point{generatorX, generatorY})
	negZG := point{zG.x, new(big.Int).Sub(curveP, zG.y)}
	diff := addPoints(sR, negZG)
	q := scalarMul(rInv, diff)
	return addressFromPub(q)
}
