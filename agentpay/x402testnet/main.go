// Command x402testnet runs the live x402 gate on Base Sepolia testnet
// only. An ephemeral key is generated in memory, signs a real EIP 3009
// transfer authorization under EIP 712 through the production signer,
// and the production facilitator client asks the public facilitator to
// verify it. Before that the harness tries a programmatic testnet USDC
// faucet that needs no account, no captcha and no credential. When the
// faucet funds the ephemeral wallet, the harness also settles through
// the facilitator and records the transaction. When no such faucet
// works, the exact gate evidence is recorded instead. The ephemeral key
// is never written anywhere and no signature is recorded, only its hash.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/novamailinc/bitcoinagents/agentpay/adapter/x402"
)

const (
	facilitatorBase = "https://x402.org/facilitator"
	usdcAddress     = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"
	rpcPrimary      = "https://sepolia.base.org"
	rpcFallback     = "https://base-sepolia-rpc.publicnode.com"
	run402Faucet    = "https://api.run402.com/faucet/v1"
	paymentValue    = "10000" // 0.01 testnet USDC, 6 decimals
)

func boundedBody(resp *http.Response, limit int64) string {
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	_ = resp.Body.Close()
	if int64(len(raw)) > limit {
		return string(raw[:limit]) + " [truncated]"
	}
	return string(raw)
}

// usdcBalance reads the testnet USDC balance through the public Base
// Sepolia RPC. It returns nil when the read fails, with the reason.
func usdcBalanceOnce(ctx context.Context, address string) (*big.Int, string) {
	selector := "70a08231" // balanceOf(address)
	padded := strings.Repeat("0", 24) + strings.TrimPrefix(strings.ToLower(address), "0x")
	requestBody, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "eth_call",
		"params": []any{
			map[string]any{"to": usdcAddress, "data": "0x" + selector + padded},
			"latest",
		},
	})
	attemptCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	endpoint := rpcPrimary
	if override, ok := ctx.Value(rpcEndpointKey{}).(string); ok && override != "" {
		endpoint = override
	}
	req, err := http.NewRequestWithContext(attemptCtx, http.MethodPost, endpoint, bytes.NewReader(requestBody))
	if err != nil {
		return nil, err.Error()
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err.Error()
	}
	body := boundedBody(resp, 8192)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Sprintf("rpc status %d: %s", resp.StatusCode, body)
	}
	var decoded struct {
		Result string `json:"result"`
		Error  any    `json:"error"`
	}
	if err := json.Unmarshal([]byte(body), &decoded); err != nil {
		return nil, "rpc answer malformed: " + body
	}
	if decoded.Error != nil || decoded.Result == "" {
		return nil, "rpc answer carried no result: " + body
	}
	balance, ok := new(big.Int).SetString(strings.TrimPrefix(decoded.Result, "0x"), 16)
	if !ok {
		return nil, "rpc balance not hex: " + decoded.Result
	}
	return balance, ""
}

// usdcBalance tries the primary public RPC, then a fallback, each with
// its own bound so a dead endpoint cannot stall the run.
func usdcBalance(ctx context.Context, address string) (*big.Int, string) {
	balance, problem := usdcBalanceOnce(ctx, address)
	if balance != nil {
		return balance, ""
	}
	// Swap the endpoint by retrying through the fallback address.
	fallbackCtx := context.WithValue(ctx, rpcEndpointKey{}, rpcFallback)
	balance, fallbackProblem := usdcBalanceOnce(fallbackCtx, address)
	if balance != nil {
		return balance, ""
	}
	return nil, problem + "; fallback: " + fallbackProblem
}

type rpcEndpointKey struct{}

// tryRun402Faucet asks the one programmatic faucet found that needs no
// account, captcha or credential for canonical Base Sepolia testnet
// USDC. It sends only the public payer address.
func tryRun402Faucet(ctx context.Context, address string) map[string]any {
	attempt := map[string]any{
		"faucet":   "run402",
		"endpoint": run402Faucet,
		"requires": "public address only, no account, no captcha, no credential",
	}
	requestBody, _ := json.Marshal(map[string]any{"address": address})
	attemptCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(attemptCtx, http.MethodPost, run402Faucet, bytes.NewReader(requestBody))
	if err != nil {
		attempt["error"] = err.Error()
		return attempt
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		attempt["error"] = err.Error()
		return attempt
	}
	attempt["status"] = resp.StatusCode
	attempt["body"] = boundedBody(resp, 4096)
	return attempt
}

func main() {
	ctx := context.Background()
	result := map[string]any{
		"protocol":     "x402",
		"network":      "base-sepolia testnet only",
		"chain_id":     84532,
		"facilitator":  facilitatorBase,
		"asset":        usdcAddress,
		"value_micro":  paymentValue,
		"attempted_at": time.Now().UTC().Format(time.RFC3339),
	}

	// Ephemeral payer key, memory only, zeroed before exit.
	keyBytes := make([]byte, 32)
	if _, err := rand.Read(keyBytes); err != nil {
		panic(err)
	}
	signer, err := x402.NewEVMSigner(keyBytes)
	for i := range keyBytes {
		keyBytes[i] = 0
	}
	if err != nil {
		panic(err)
	}
	defer signer.Close()
	from := signer.Address()
	result["payer_address"] = from

	// Merchant receive address for the test: derived from a label, no
	// one controls it, nothing can settle to a real party by accident.
	merchantSum := sha256.Sum256([]byte("bitcoin agents x402 testnet merchant"))
	to := "0x" + hex.EncodeToString(merchantSum[12:])
	result["pay_to"] = to

	facilitator, err := x402.NewHTTPFacilitator(facilitatorBase)
	if err != nil {
		panic(err)
	}
	// Bounded live attempts: one verify try with a generous single
	// timeout, because the facilitator checks balance on chain and the
	// egress path here is slow. No retry loops stall the gate record.
	facilitator.Timeout = 45 * time.Second
	facilitator.VerifyRetries = 0

	// Live supported check through the production client.
	if supported, err := facilitator.Supported(ctx); err != nil {
		result["supported_error"] = err.Error()
	} else {
		kinds := []string{}
		for _, kind := range supported.Kinds {
			kinds = append(kinds, fmt.Sprintf("v%d %s %s", kind.X402Version, kind.Scheme, kind.Network))
		}
		result["supported_kinds"] = kinds
	}

	// Balance before any faucet attempt. A fresh ephemeral wallet holds
	// nothing, and the read proves the RPC path works.
	if balance, problem := usdcBalance(ctx, from); balance != nil {
		result["balance_before_micro"] = balance.String()
	} else {
		result["balance_before_error"] = problem
	}

	// Faucet attempts. Only a programmatic faucet with no account, no
	// captcha and no credential is tried. The others are recorded with
	// the exact reason they cannot be used from here.
	faucetAttempts := []map[string]any{tryRun402Faucet(ctx, from)}
	faucetAttempts = append(faucetAttempts,
		map[string]any{
			"faucet":   "circle",
			"endpoint": "https://faucet.circle.com",
			"requires": "reCAPTCHA in a browser, no account",
			"outcome":  "not attempted, captcha gate cannot be passed programmatically and must not be bypassed",
		},
		map[string]any{
			"faucet":   "coinbase developer platform",
			"endpoint": "https://portal.cdp.coinbase.com",
			"requires": "developer account and API key credential",
			"outcome":  "not attempted, credential gate",
		},
		map[string]any{
			"faucet":   "agent402 testnet fund",
			"endpoint": "https://agent402.tools/api/testnet-fund",
			"requires": "paid x402 call in real USDC",
			"outcome":  "not attempted, payment gate and real funds are out of scope",
		},
		map[string]any{
			"faucet":   "lumina sandbox",
			"endpoint": "https://docs.lumina-org.com/agents/get-test-usdc",
			"requires": "public address only",
			"outcome":  "not usable, it mints a mock token at a different contract, not the canonical testnet USDC the facilitator settles",
		},
	)
	result["faucet_attempts"] = faucetAttempts

	// Poll the balance briefly in case the faucet drip lands after its
	// answer.
	funded := false
	need, _ := new(big.Int).SetString(paymentValue, 10)
	for poll := 0; poll < 12; poll++ {
		balance, problem := usdcBalance(ctx, from)
		if balance != nil {
			result["balance_after_faucet_micro"] = balance.String()
			if balance.Cmp(need) >= 0 {
				funded = true
				break
			}
		} else {
			result["balance_after_faucet_error"] = problem
		}
		if poll == 0 {
			// One immediate read is enough when the faucet answer was
			// already a refusal, keep polling only after a success
			// shaped answer.
			status, _ := faucetAttempts[0]["status"].(int)
			if status < 200 || status >= 300 {
				break
			}
		}
		time.Sleep(5 * time.Second)
	}
	result["funded"] = funded

	requirement := x402.Requirement{
		Scheme:            "exact",
		Network:           "base-sepolia",
		MaxAmountRequired: paymentValue,
		Resource:          "https://example.com/bitcoin-agents-paid-resource",
		Description:       "Bitcoin Agents x402 testnet proof",
		MimeType:          "application/json",
		PayTo:             to,
		MaxTimeoutSeconds: 3600,
		Asset:             usdcAddress,
		Extra: map[string]json.RawMessage{
			"name":    json.RawMessage(`"USDC"`),
			"version": json.RawMessage(`"2"`),
		},
	}

	// Sign through the production signer and confirm local recovery.
	payload, err := signer.SignRequirement(requirement)
	if err != nil {
		panic(err)
	}
	domain, err := signer.DomainFor(requirement)
	if err != nil {
		panic(err)
	}
	recovered, err := x402.RecoverAuthorizationSigner(domain, payload.Payload.Authorization, payload.Payload.Signature)
	if err != nil {
		panic(err)
	}
	signatureSum := sha256.Sum256([]byte(payload.Payload.Signature))
	result["signature_sha256"] = hex.EncodeToString(signatureSum[:])
	result["recovered_signer"] = recovered
	result["signature_valid_locally"] = recovered == from
	if recovered != from {
		panic("signature recovery mismatch")
	}

	// Live facilitator verify through the production client.
	verdict, err := facilitator.Verify(ctx, payload, requirement)
	if err != nil {
		result["verify_error"] = err.Error()
	} else {
		result["verify_is_valid"] = verdict.IsValid
		result["verify_invalid_reason"] = verdict.InvalidReason
		result["verify_invalid_message"] = verdict.InvalidMessage
		result["verify_payer"] = verdict.Payer
	}

	// A version 2 shaped payload against the same facilitator, verify
	// only, proves the CAIP network form parses live as well.
	requirementV2 := requirement
	requirementV2.Network = "eip155:84532"
	requirementV2.Amount = paymentValue
	requirementV2.MaxAmountRequired = ""
	if _, verifyFailed := result["verify_error"]; verifyFailed {
		result["verify_v2_outcome"] = "skipped, version 1 verify already timed out and retries must not stall the gate record"
	} else if payloadV2, err := signer.SignRequirement(requirementV2); err != nil {
		result["verify_v2_sign_error"] = err.Error()
	} else if verdictV2, err := facilitator.Verify(ctx, payloadV2, requirementV2); err != nil {
		result["verify_v2_error"] = err.Error()
	} else {
		result["verify_v2_is_valid"] = verdictV2.IsValid
		result["verify_v2_invalid_reason"] = verdictV2.InvalidReason
		result["verify_v2_invalid_message"] = verdictV2.InvalidMessage
		result["verify_v2_payer"] = verdictV2.Payer
	}

	// Settlement only when funded and verified. The client sends settle
	// exactly once and never retries it.
	settled := false
	if funded && verdict.IsValid {
		settlement, err := facilitator.SettlePayload(ctx, payload, requirement)
		if err != nil {
			result["settle_error"] = err.Error()
		} else {
			settled = true
			result["settle_success"] = settlement.Success
			result["settle_transaction"] = settlement.Transaction
			result["settle_network"] = settlement.Network
			result["settle_payer"] = settlement.Payer
		}
		if balance, problem := usdcBalance(ctx, from); balance != nil {
			result["balance_after_settle_micro"] = balance.String()
		} else {
			result["balance_after_settle_error"] = problem
		}
	}
	result["settled"] = settled

	switch {
	case settled:
		result["gate"] = "closed, testnet settlement completed through the public facilitator"
	case funded && verdict.IsValid:
		result["gate"] = "funded and verified, settlement did not complete, see settle_error"
	case funded:
		result["gate"] = "funded but facilitator verify refused, see verify fields"
	default:
		result["gate"] = "settlement needs canonical testnet USDC in the payer wallet. No programmatic faucet without account, captcha or credential funded it in this run, see faucet_attempts. The signed authorization is real and complete up to that funds gate."
	}

	raw, _ := json.MarshalIndent(result, "", "  ")
	out := os.Getenv("X402_PROOF_OUT")
	if out == "" {
		home, err := os.UserHomeDir()
		if err == nil {
			out = filepath.Join(home, "workspace", "bitcoinagents", "regtest", "x402_advance_proof.json")
		}
	}
	if out != "" {
		if err := os.MkdirAll(filepath.Dir(out), 0o755); err == nil {
			_ = os.WriteFile(out, append(raw, '\n'), 0o644)
		}
	}
	fmt.Println(string(raw))
}
