package x402

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/sha3"
)

// Authorization is the EIP 3009 transfer authorization a payer signs.
// Value and the validity bounds are decimal strings in token base units
// and unix seconds, exactly as the x402 exact scheme carries them.
type Authorization struct {
	From        string `json:"from"`
	To          string `json:"to"`
	Value       string `json:"value"`
	ValidAfter  string `json:"validAfter"`
	ValidBefore string `json:"validBefore"`
	Nonce       string `json:"nonce"`
}

// ExactPayload is the signed exact scheme payload body.
type ExactPayload struct {
	Signature     string        `json:"signature"`
	Authorization Authorization `json:"authorization"`
}

// PaymentPayload is the object the client sends to the resource server
// and the server forwards to the facilitator. Version 1 carries scheme
// and network at the top level. Version 2 echoes the accepted
// requirement instead.
type PaymentPayload struct {
	X402Version int          `json:"x402Version"`
	Scheme      string       `json:"scheme,omitempty"`
	Network     string       `json:"network,omitempty"`
	Accepted    *Requirement `json:"accepted,omitempty"`
	Payload     ExactPayload `json:"payload"`
}

// TokenDomain is the EIP 712 domain of the token contract that will
// verify the authorization on chain.
type TokenDomain struct {
	Name              string
	Version           string
	ChainID           *big.Int
	VerifyingContract string
}

// secp256k1 curve parameters.
var (
	curveP, _     = new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", 16)
	curveN, _     = new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)
	generatorX, _ = new(big.Int).SetString("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798", 16)
	generatorY, _ = new(big.Int).SetString("483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8", 16)
)

type curvePoint struct{ x, y *big.Int }

func addPoints(a, b curvePoint) curvePoint {
	if a.x == nil {
		return b
	}
	if b.x == nil {
		return a
	}
	if a.x.Cmp(b.x) == 0 && new(big.Int).Add(a.y, b.y).Mod(new(big.Int).Add(a.y, b.y), curveP).Sign() == 0 {
		return curvePoint{nil, nil}
	}
	var slope *big.Int
	if a.x.Cmp(b.x) == 0 && a.y.Cmp(b.y) == 0 {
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
	return curvePoint{x, y}
}

// Jacobian coordinates keep scalar multiplication free of modular
// inverses until one final conversion, which keeps signing fast.
type jacPoint struct{ x, y, z *big.Int }

func modP(v *big.Int) *big.Int { return v.Mod(v, curveP) }

func jacDouble(p jacPoint) jacPoint {
	if p.z.Sign() == 0 || p.y.Sign() == 0 {
		return jacPoint{big.NewInt(0), big.NewInt(1), big.NewInt(0)}
	}
	y2 := modP(new(big.Int).Mul(p.y, p.y))
	s := modP(new(big.Int).Mul(big.NewInt(4), new(big.Int).Mul(p.x, y2)))
	m := modP(new(big.Int).Mul(big.NewInt(3), new(big.Int).Mul(p.x, p.x)))
	x := modP(new(big.Int).Sub(new(big.Int).Mul(m, m), new(big.Int).Mul(big.NewInt(2), s)))
	y4 := modP(new(big.Int).Mul(y2, y2))
	y := modP(new(big.Int).Sub(
		new(big.Int).Mul(m, new(big.Int).Sub(s, x)),
		new(big.Int).Mul(big.NewInt(8), y4)))
	z := modP(new(big.Int).Mul(big.NewInt(2), new(big.Int).Mul(p.y, p.z)))
	return jacPoint{x, y, z}
}

func jacAdd(a, b jacPoint) jacPoint {
	if a.z.Sign() == 0 {
		return b
	}
	if b.z.Sign() == 0 {
		return a
	}
	z1z1 := modP(new(big.Int).Mul(a.z, a.z))
	z2z2 := modP(new(big.Int).Mul(b.z, b.z))
	u1 := modP(new(big.Int).Mul(a.x, z2z2))
	u2 := modP(new(big.Int).Mul(b.x, z1z1))
	s1 := modP(new(big.Int).Mul(a.y, new(big.Int).Mul(b.z, z2z2)))
	s2 := modP(new(big.Int).Mul(b.y, new(big.Int).Mul(a.z, z1z1)))
	if u1.Cmp(u2) == 0 {
		if s1.Cmp(s2) != 0 {
			return jacPoint{big.NewInt(0), big.NewInt(1), big.NewInt(0)}
		}
		return jacDouble(a)
	}
	h := modP(new(big.Int).Sub(u2, u1))
	r := modP(new(big.Int).Sub(s2, s1))
	h2 := modP(new(big.Int).Mul(h, h))
	h3 := modP(new(big.Int).Mul(h, h2))
	u1h2 := modP(new(big.Int).Mul(u1, h2))
	x := modP(new(big.Int).Sub(
		new(big.Int).Sub(new(big.Int).Mul(r, r), h3),
		new(big.Int).Mul(big.NewInt(2), u1h2)))
	y := modP(new(big.Int).Sub(
		new(big.Int).Mul(r, new(big.Int).Sub(u1h2, x)),
		new(big.Int).Mul(s1, h3)))
	z := modP(new(big.Int).Mul(h, new(big.Int).Mul(a.z, b.z)))
	return jacPoint{x, y, z}
}

func scalarMul(k *big.Int, p curvePoint) curvePoint {
	kk := new(big.Int).Mod(k, curveN)
	result := jacPoint{big.NewInt(0), big.NewInt(1), big.NewInt(0)}
	addend := jacPoint{new(big.Int).Set(p.x), new(big.Int).Set(p.y), big.NewInt(1)}
	for i := 0; i < kk.BitLen(); i++ {
		if kk.Bit(i) == 1 {
			result = jacAdd(result, addend)
		}
		addend = jacDouble(addend)
	}
	if result.z.Sign() == 0 {
		return curvePoint{nil, nil}
	}
	zInv := new(big.Int).ModInverse(result.z, curveP)
	zInv2 := modP(new(big.Int).Mul(zInv, zInv))
	zInv3 := modP(new(big.Int).Mul(zInv2, zInv))
	return curvePoint{
		modP(new(big.Int).Mul(result.x, zInv2)),
		modP(new(big.Int).Mul(result.y, zInv3)),
	}
}

func keccak(data ...[]byte) []byte {
	h := sha3.NewLegacyKeccak256()
	for _, d := range data {
		_, _ = h.Write(d)
	}
	return h.Sum(nil)
}

func pad32(v *big.Int) []byte {
	b := v.Bytes()
	out := make([]byte, 32)
	copy(out[32-len(b):], b)
	return out
}

// ValidAddress reports whether s is a 20 byte hex address.
func ValidAddress(s string) bool {
	if len(s) != 42 || !strings.HasPrefix(s, "0x") {
		return false
	}
	_, err := hex.DecodeString(s[2:])
	return err == nil
}

func padAddress(addr string) ([]byte, error) {
	if !ValidAddress(addr) {
		return nil, fmt.Errorf("invalid address %q", addr)
	}
	raw, err := hex.DecodeString(addr[2:])
	if err != nil {
		return nil, err
	}
	out := make([]byte, 32)
	copy(out[12:], raw)
	return out, nil
}

func addressFromPoint(pub curvePoint) string {
	raw := append(pad32(pub.x), pad32(pub.y)...)
	sum := keccak(raw)
	return "0x" + hex.EncodeToString(sum[12:])
}

// AddressFromPrivateKey derives the payer address from raw key bytes
// without keeping a signer alive.
func AddressFromPrivateKey(key []byte) (string, error) {
	priv, err := parsePrivateKey(key)
	if err != nil {
		return "", err
	}
	defer priv.SetInt64(0)
	pub := scalarMul(priv, curvePoint{generatorX, generatorY})
	return addressFromPoint(pub), nil
}

func parsePrivateKey(key []byte) (*big.Int, error) {
	if len(key) != 32 {
		return nil, errors.New("private key must be 32 bytes")
	}
	priv := new(big.Int).SetBytes(key)
	if priv.Sign() <= 0 || priv.Cmp(curveN) >= 0 {
		return nil, errors.New("private key outside curve range")
	}
	return priv, nil
}

func parseUint256(field, s string) (*big.Int, error) {
	if s == "" {
		return nil, fmt.Errorf("%s is empty", field)
	}
	v, ok := new(big.Int).SetString(s, 10)
	if !ok || v.Sign() < 0 || v.BitLen() > 256 {
		return nil, fmt.Errorf("%s is not a uint256 decimal string: %q", field, s)
	}
	return v, nil
}

func parseNonce(s string) ([32]byte, error) {
	var out [32]byte
	if len(s) != 66 || !strings.HasPrefix(s, "0x") {
		return out, fmt.Errorf("nonce must be 32 bytes hex: %q", s)
	}
	raw, err := hex.DecodeString(s[2:])
	if err != nil {
		return out, fmt.Errorf("nonce must be 32 bytes hex: %q", s)
	}
	copy(out[:], raw)
	return out, nil
}

// AuthorizationDigest computes the EIP 712 digest the token contract
// checks for one transfer authorization.
func AuthorizationDigest(domain TokenDomain, auth Authorization) ([]byte, error) {
	if domain.Name == "" || domain.Version == "" {
		return nil, errors.New("token domain name and version are required")
	}
	if domain.ChainID == nil || domain.ChainID.Sign() <= 0 || domain.ChainID.BitLen() > 256 {
		return nil, errors.New("token domain chain id is invalid")
	}
	contract, err := padAddress(domain.VerifyingContract)
	if err != nil {
		return nil, err
	}
	from, err := padAddress(auth.From)
	if err != nil {
		return nil, err
	}
	to, err := padAddress(auth.To)
	if err != nil {
		return nil, err
	}
	value, err := parseUint256("value", auth.Value)
	if err != nil {
		return nil, err
	}
	validAfter, err := parseUint256("validAfter", auth.ValidAfter)
	if err != nil {
		return nil, err
	}
	validBefore, err := parseUint256("validBefore", auth.ValidBefore)
	if err != nil {
		return nil, err
	}
	nonce, err := parseNonce(auth.Nonce)
	if err != nil {
		return nil, err
	}
	domainTypeHash := keccak([]byte(
		"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"))
	domainSeparator := keccak(
		domainTypeHash,
		keccak([]byte(domain.Name)),
		keccak([]byte(domain.Version)),
		pad32(domain.ChainID),
		contract,
	)
	transferTypeHash := keccak([]byte(
		"TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"))
	structHash := keccak(
		transferTypeHash,
		from,
		to,
		pad32(value),
		pad32(validAfter),
		pad32(validBefore),
		nonce[:],
	)
	return keccak([]byte{0x19, 0x01}, domainSeparator, structHash), nil
}

// signDigest signs a 32 byte digest with an RFC 6979 deterministic nonce
// and returns r, s and v with low s normalization.
func signDigest(priv *big.Int, digest []byte) (r, s *big.Int, v int) {
	z := new(big.Int).SetBytes(digest)
	bx := append(pad32(priv), pad32(new(big.Int).Mod(z, curveN))...)
	vv := make([]byte, 32)
	for i := range vv {
		vv[i] = 0x01
	}
	kk := make([]byte, 32)
	mac := func(key []byte, parts ...[]byte) []byte {
		m := hmac.New(sha256.New, key)
		for _, p := range parts {
			_, _ = m.Write(p)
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
			rPoint := scalarMul(k, curvePoint{generatorX, generatorY})
			r = new(big.Int).Mod(rPoint.x, curveN)
			if r.Sign() != 0 {
				kInv := new(big.Int).ModInverse(k, curveN)
				s = new(big.Int).Mul(r, priv)
				s.Add(s, z).Mul(s, kInv).Mod(s, curveN)
				if s.Sign() != 0 {
					recID := int(rPoint.y.Bit(0))
					halfN := new(big.Int).Div(curveN, big.NewInt(2))
					if s.Cmp(halfN) > 0 {
						s.Sub(curveN, s)
						recID ^= 1
					}
					return r, s, recID + 27
				}
			}
		}
		kk = mac(kk, vv, []byte{0x00})
		vv = mac(kk, vv)
	}
}

func parseSignature(sig string) (r, s *big.Int, v int, err error) {
	if len(sig) != 132 || !strings.HasPrefix(sig, "0x") {
		return nil, nil, 0, errors.New("signature must be 65 bytes hex")
	}
	raw, err := hex.DecodeString(sig[2:])
	if err != nil || len(raw) != 65 {
		return nil, nil, 0, errors.New("signature must be 65 bytes hex")
	}
	r = new(big.Int).SetBytes(raw[:32])
	s = new(big.Int).SetBytes(raw[32:64])
	v = int(raw[64])
	if v == 0 || v == 1 {
		v += 27
	}
	if r.Sign() <= 0 || r.Cmp(curveN) >= 0 || s.Sign() <= 0 || s.Cmp(curveN) >= 0 {
		return nil, nil, 0, errors.New("signature scalars outside curve range")
	}
	halfN := new(big.Int).Div(curveN, big.NewInt(2))
	if s.Cmp(halfN) > 0 {
		return nil, nil, 0, errors.New("signature s value is not normalized")
	}
	if v != 27 && v != 28 {
		return nil, nil, 0, errors.New("signature recovery id is invalid")
	}
	return r, s, v, nil
}

// RecoverAuthorizationSigner recovers the signer address from a signed
// authorization, the same check the token contract performs on chain.
func RecoverAuthorizationSigner(domain TokenDomain, auth Authorization, signature string) (string, error) {
	digest, err := AuthorizationDigest(domain, auth)
	if err != nil {
		return "", err
	}
	r, s, v, err := parseSignature(signature)
	if err != nil {
		return "", err
	}
	recID := v - 27
	x := new(big.Int).Set(r)
	if recID >= 2 {
		x.Add(x, curveN)
	}
	if x.Cmp(curveP) >= 0 {
		return "", errors.New("signature recovery point outside field")
	}
	alpha := new(big.Int).Mul(x, x)
	alpha.Mul(alpha, x).Add(alpha, big.NewInt(7)).Mod(alpha, curveP)
	exp := new(big.Int).Add(curveP, big.NewInt(1))
	exp.Div(exp, big.NewInt(4))
	y := new(big.Int).Exp(alpha, exp, curveP)
	if new(big.Int).Mul(y, y).Mod(new(big.Int).Mul(y, y), curveP).Cmp(alpha) != 0 {
		return "", errors.New("signature recovery point is not on curve")
	}
	if int(y.Bit(0)) != recID%2 {
		y.Sub(curveP, y)
	}
	rPoint := curvePoint{x, y}
	z := new(big.Int).SetBytes(digest)
	rInv := new(big.Int).ModInverse(r, curveN)
	sR := scalarMul(s, rPoint)
	zG := scalarMul(z, curvePoint{generatorX, generatorY})
	negZG := curvePoint{zG.x, new(big.Int).Sub(curveP, zG.y)}
	diff := addPoints(sR, negZG)
	if diff.x == nil {
		return "", errors.New("signature recovery produced no point")
	}
	q := scalarMul(rInv, diff)
	if q.x == nil {
		return "", errors.New("signature recovery produced no point")
	}
	return addressFromPoint(q), nil
}

// VerifyAuthorizationSignature confirms the signature recovers to the
// authorization sender.
func VerifyAuthorizationSignature(domain TokenDomain, auth Authorization, signature string) error {
	recovered, err := RecoverAuthorizationSigner(domain, auth, signature)
	if err != nil {
		return err
	}
	if !strings.EqualFold(recovered, auth.From) {
		return fmt.Errorf("signature recovers to %s, not sender %s", recovered, auth.From)
	}
	return nil
}

// DefaultNetworks maps x402 network names to chain ids for the networks
// this signer knows without configuration. Callers may extend or replace
// the map on the signer.
func DefaultNetworks() map[string]*big.Int {
	return map[string]*big.Int{
		"base":            big.NewInt(8453),
		"eip155:8453":     big.NewInt(8453),
		"base-sepolia":    big.NewInt(84532),
		"eip155:84532":    big.NewInt(84532),
		"ethereum":        big.NewInt(1),
		"eip155:1":        big.NewInt(1),
		"sepolia":         big.NewInt(11155111),
		"eip155:11155111": big.NewInt(11155111),
	}
}

// EVMSigner signs exact scheme authorizations from caller supplied key
// bytes. The key is copied on construction so the caller may zero its
// own buffer. Nonces are tracked so one signer never issues the same
// authorization nonce twice while the nonce stays in the bounded track
// set. The zero value is not usable, construct with NewEVMSigner.
type EVMSigner struct {
	Networks         map[string]*big.Int
	DefaultTokenName string
	DefaultTokenVer  string
	Validity         time.Duration
	Now              func() time.Time
	Rand             io.Reader
	MaxTrackedNonces int

	mu         sync.Mutex
	priv       *big.Int
	address    string
	usedNonces map[[32]byte]struct{}
	nonceOrder [][32]byte
	closed     bool
}

// NewEVMSigner builds a signer from 32 raw private key bytes.
func NewEVMSigner(key []byte) (*EVMSigner, error) {
	priv, err := parsePrivateKey(key)
	if err != nil {
		return nil, err
	}
	pub := scalarMul(priv, curvePoint{generatorX, generatorY})
	return &EVMSigner{
		Networks:         DefaultNetworks(),
		DefaultTokenName: "USDC",
		DefaultTokenVer:  "2",
		Validity:         time.Hour,
		priv:             priv,
		address:          addressFromPoint(pub),
		usedNonces:       map[[32]byte]struct{}{},
	}, nil
}

// Address returns the payer address for this signer.
func (s *EVMSigner) Address() string { return s.address }

// Close zeroes the key material held by the signer. Signing after Close
// fails.
func (s *EVMSigner) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.priv != nil {
		s.priv.SetInt64(0)
	}
	s.closed = true
}

func (s *EVMSigner) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *EVMSigner) reserveNonceLocked(nonce [32]byte) error {
	if _, seen := s.usedNonces[nonce]; seen {
		return errors.New("authorization nonce already used by this signer")
	}
	capacity := s.MaxTrackedNonces
	if capacity <= 0 {
		capacity = 10000
	}
	for len(s.nonceOrder) >= capacity {
		oldest := s.nonceOrder[0]
		s.nonceOrder = s.nonceOrder[1:]
		delete(s.usedNonces, oldest)
	}
	s.usedNonces[nonce] = struct{}{}
	s.nonceOrder = append(s.nonceOrder, nonce)
	return nil
}

// ReserveNonce claims a caller supplied nonce so this signer will refuse
// to sign with it again. It returns an error when the nonce was already
// claimed.
func (s *EVMSigner) ReserveNonce(nonce [32]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("signer is closed")
	}
	return s.reserveNonceLocked(nonce)
}

func (s *EVMSigner) freshNonceLocked() ([32]byte, error) {
	var nonce [32]byte
	source := s.Rand
	if source == nil {
		source = rand.Reader
	}
	for attempt := 0; attempt < 16; attempt++ {
		if _, err := io.ReadFull(source, nonce[:]); err != nil {
			return nonce, fmt.Errorf("read authorization nonce: %w", err)
		}
		if err := s.reserveNonceLocked(nonce); err == nil {
			return nonce, nil
		}
	}
	return nonce, errors.New("could not draw an unused authorization nonce")
}

// SignAuthorization signs one authorization under a token domain. The
// sender may be empty and is filled with the signer address. An empty
// nonce draws a fresh random nonce. A supplied nonce must be unused by
// this signer or signing is refused, so a replayed authorization can
// never be issued twice from one signer.
func (s *EVMSigner) SignAuthorization(domain TokenDomain, auth Authorization) (ExactPayload, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.priv == nil || s.priv.Sign() == 0 {
		return ExactPayload{}, errors.New("signer is closed")
	}
	if auth.From == "" {
		auth.From = s.address
	}
	if !strings.EqualFold(auth.From, s.address) {
		return ExactPayload{}, fmt.Errorf("authorization sender %s is not signer %s", auth.From, s.address)
	}
	if auth.Nonce == "" {
		nonce, err := s.freshNonceLocked()
		if err != nil {
			return ExactPayload{}, err
		}
		auth.Nonce = "0x" + hex.EncodeToString(nonce[:])
	} else {
		nonce, err := parseNonce(auth.Nonce)
		if err != nil {
			return ExactPayload{}, err
		}
		if err := s.reserveNonceLocked(nonce); err != nil {
			return ExactPayload{}, err
		}
	}
	digest, err := AuthorizationDigest(domain, auth)
	if err != nil {
		return ExactPayload{}, err
	}
	r, sigS, v := signDigest(s.priv, digest)
	signature := "0x" + hex.EncodeToString(
		append(append(pad32(r), pad32(sigS)...), byte(v)))
	if err := VerifyAuthorizationSignature(domain, auth, signature); err != nil {
		return ExactPayload{}, fmt.Errorf("self check of new signature failed: %w", err)
	}
	return ExactPayload{Signature: signature, Authorization: auth}, nil
}

// DomainFor builds the token domain for one requirement.
func (s *EVMSigner) DomainFor(req Requirement) (TokenDomain, error) {
	networks := s.Networks
	if networks == nil {
		networks = DefaultNetworks()
	}
	chainID, ok := networks[req.Network]
	if !ok || chainID == nil {
		return TokenDomain{}, fmt.Errorf("no chain id known for network %q", req.Network)
	}
	name, version := req.TokenNameVersion()
	if name == "" {
		name = s.DefaultTokenName
	}
	if version == "" {
		version = s.DefaultTokenVer
	}
	if name == "" || version == "" {
		return TokenDomain{}, errors.New("token domain name and version are required")
	}
	if !ValidAddress(req.Asset) {
		return TokenDomain{}, fmt.Errorf("asset %q is not a token contract address", req.Asset)
	}
	return TokenDomain{
		Name:              name,
		Version:           version,
		ChainID:           new(big.Int).Set(chainID),
		VerifyingContract: req.Asset,
	}, nil
}

// SignRequirement signs the exact scheme payload object for one
// requirement. Networks written in CAIP form produce a version 2
// payload, plain network names produce version 1.
func (s *EVMSigner) SignRequirement(req Requirement) (PaymentPayload, error) {
	if req.Scheme != "exact" {
		return PaymentPayload{}, fmt.Errorf("signer only signs exact scheme, got %q", req.Scheme)
	}
	if !ValidAddress(req.PayTo) {
		return PaymentPayload{}, fmt.Errorf("payTo %q is not an address", req.PayTo)
	}
	amount := req.AmountString()
	if _, err := parseUint256("amount", amount); err != nil {
		return PaymentPayload{}, err
	}
	domain, err := s.DomainFor(req)
	if err != nil {
		return PaymentPayload{}, err
	}
	validity := s.Validity
	if validity <= 0 {
		validity = time.Hour
	}
	if req.MaxTimeoutSeconds > 0 {
		limit := time.Duration(req.MaxTimeoutSeconds) * time.Second
		if limit < validity {
			validity = limit
		}
	}
	now := s.now().Unix()
	auth := Authorization{
		From:        s.address,
		To:          req.PayTo,
		Value:       amount,
		ValidAfter:  fmt.Sprintf("%d", now-60),
		ValidBefore: fmt.Sprintf("%d", now+int64(validity/time.Second)),
	}
	exact, err := s.SignAuthorization(domain, auth)
	if err != nil {
		return PaymentPayload{}, err
	}
	if strings.Contains(req.Network, ":") {
		accepted := req
		if accepted.Amount == "" {
			accepted.Amount = amount
		}
		return PaymentPayload{
			X402Version: 2,
			Accepted:    &accepted,
			Payload:     exact,
		}, nil
	}
	return PaymentPayload{
		X402Version: 1,
		Scheme:      req.Scheme,
		Network:     req.Network,
		Payload:     exact,
	}, nil
}

// SignPayload implements the adapter Signer interface and returns the
// base64 payment header value.
func (s *EVMSigner) SignPayload(ctx context.Context, req Requirement) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	payload, err := s.SignRequirement(req)
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

// DecodePaymentHeader reads a payment header value back into a payload
// object. It accepts base64 JSON and plain JSON.
func DecodePaymentHeader(header string) (PaymentPayload, error) {
	trimmed := strings.TrimSpace(header)
	if trimmed == "" {
		return PaymentPayload{}, errors.New("payment header is empty")
	}
	raw := []byte(trimmed)
	if !strings.HasPrefix(trimmed, "{") {
		decoded, err := base64.StdEncoding.DecodeString(trimmed)
		if err != nil {
			decoded, err = base64.RawStdEncoding.DecodeString(trimmed)
		}
		if err != nil {
			decoded, err = base64.URLEncoding.DecodeString(trimmed)
		}
		if err != nil {
			return PaymentPayload{}, fmt.Errorf("payment header is not base64 JSON: %w", err)
		}
		raw = decoded
	}
	var payload PaymentPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return PaymentPayload{}, fmt.Errorf("payment header is not a payment payload: %w", err)
	}
	if payload.Payload.Signature == "" {
		return PaymentPayload{}, errors.New("payment payload carries no signature")
	}
	return payload, nil
}
