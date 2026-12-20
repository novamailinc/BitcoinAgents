package store_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/novamailinc/bitcoinagents/agentpay/fee"
	"github.com/novamailinc/bitcoinagents/agentpay/policy"
	"github.com/novamailinc/bitcoinagents/agentpay/quote"
	"github.com/novamailinc/bitcoinagents/agentpay/receipt"
	"github.com/novamailinc/bitcoinagents/agentpay/store"
)

func budgets() []policy.Budget {
	return []policy.Budget{{Scope: "global", LimitSats: 10000}, {Scope: "agent", LimitSats: 5000}}
}

func openStore(t *testing.T, path string) *store.Store {
	t.Helper()
	s, err := store.Open(path, budgets())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func signedReceipt(t *testing.T, id, quoteHash string) (receipt.Signed, fee.Entry) {
	t.Helper()
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := receipt.Sign(privateKey, receipt.Receipt{
		ID: id, QuoteHash: quoteHash, AgentID: "agent1", Merchant: "m",
		ResourceURL: "https://example.com/paid", Rail: "l402", Scheme: "invoice",
		Network: "regtest", PriceSats: 1000, ProtocolFeeSats: 10,
		TreasurySats: 5, OperatorSats: 5, TrueTotalSats: 1010,
		PaymentRef: "paymenthash", ProofHash: quote.ChallengeHash("preimage"),
		DeliveryStatus: receipt.DeliveryDelivered, CreatedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	entry := fee.Entry{
		ReceiptID: id, QuoteHash: quoteHash, Rail: "l402", PriceSats: 1000,
		FeeSats: 10, TreasurySats: 5, OperatorSats: 5, CreatedAt: time.Now().UTC(),
	}
	return signed, entry
}

func TestRestartRecoverySpentReceiptsAndFees(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s := openStore(t, path)
	hash := quote.ChallengeHash("challenge")
	reservation, err := s.Reserve([]string{"global", "agent"}, hash, 1010)
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.IssueReceiptID(hash)
	if err != nil {
		t.Fatal(err)
	}
	signed, entry := signedReceipt(t, id, hash)
	if err := s.SettleAndRecord(reservation.ID, 1010, signed, entry); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	reopened := openStore(t, path)
	defer func() { _ = reopened.Close() }()
	if reopened.Spent("global") != 1010 || reopened.Spent("agent") != 1010 {
		t.Fatal("spent totals must survive restart")
	}
	stored, ok := reopened.Receipt(id)
	if !ok {
		t.Fatal("receipt must survive restart")
	}
	if err := stored.Verify(); err != nil {
		t.Fatal(err)
	}
	treasury, operator, count := reopened.PendingFees()
	if treasury != 5 || operator != 5 || count != 1 {
		t.Fatalf("pending fees %d %d %d", treasury, operator, count)
	}
	nextID, err := reopened.IssueReceiptID(hash)
	if err != nil {
		t.Fatal(err)
	}
	if nextID == id {
		t.Fatal("receipt ids must never repeat across restart")
	}
}

func TestOpenReservationBecomesNeedsReconciliation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s := openStore(t, path)
	hash := quote.ChallengeHash("uncertain")
	reservation, err := s.Reserve([]string{"global"}, hash, 2000)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	reopened := openStore(t, path)
	pending := reopened.NeedsReconciliation()
	if len(pending) != 1 || pending[0].ID != reservation.ID {
		t.Fatalf("needs reconciliation %+v", pending)
	}
	if reopened.Reserved("global") != 2000 {
		t.Fatal("uncertain reservation must keep holding budget")
	}
	if _, err := reopened.Reserve([]string{"global"}, hash, 2000); err == nil {
		t.Fatal("uncertain payment must never resume through replay")
	}
	if err := reopened.Settle(reservation.ID, 2000); err == nil {
		t.Fatal("plain settle must refuse needs reconciliation")
	}
	if err := reopened.Release(reservation.ID); err == nil {
		t.Fatal("plain release must refuse needs reconciliation")
	}
	if err := reopened.ReconcileRelease(reservation.ID); err != nil {
		t.Fatal(err)
	}
	if reopened.Reserved("global") != 0 || len(reopened.NeedsReconciliation()) != 0 {
		t.Fatal("reconcile release must free the hold")
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}

	again := openStore(t, path)
	defer func() { _ = again.Close() }()
	if len(again.NeedsReconciliation()) != 0 {
		t.Fatal("resolved reconciliation must stay resolved after restart")
	}
}

func TestReconcileSettlePersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s := openStore(t, path)
	reservation, err := s.Reserve([]string{"global"}, quote.ChallengeHash("paid"), 1500)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := openStore(t, path)
	if err := reopened.ReconcileSettle(reservation.ID, 1400); err != nil {
		t.Fatal(err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
	again := openStore(t, path)
	defer func() { _ = again.Close() }()
	if again.Spent("global") != 1400 || again.Reserved("global") != 0 {
		t.Fatal("reconcile settle must persist")
	}
}

func TestKillSwitchPersistsAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s := openStore(t, path)
	if err := s.Kill(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Reserve([]string{"global"}, quote.ChallengeHash("x"), 100); err == nil {
		t.Fatal("reserve while killed must refuse")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := openStore(t, path)
	if !reopened.Killed() {
		t.Fatal("kill switch must survive restart")
	}
	if _, err := reopened.Reserve([]string{"global"}, quote.ChallengeHash("y"), 100); err == nil {
		t.Fatal("restart must never resume payments after a kill")
	}
	if err := reopened.ClearKill(); err != nil {
		t.Fatal(err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
	again := openStore(t, path)
	defer func() { _ = again.Close() }()
	if again.Killed() {
		t.Fatal("explicit clear must persist")
	}
}

func TestCorruptAndUnknownVersionFilesRefusedUntouched(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"garbage":  "not json at all",
		"empty":    "",
		"trailing": `{"version":1} extra`,
		"version":  `{"version":99,"policy":{"budgets":[],"spent":{},"reservations":[],"killed":false,"seq":0},"fee_entries":[],"receipts":[],"receipt_seq":0,"updated_at":"2026-01-01T00:00:00Z"}`,
	} {
		path := filepath.Join(dir, name+".json")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Open(path, budgets()); err == nil {
			t.Fatalf("%s store file accepted", name)
		}
		raw, err := os.ReadFile(path)
		if err != nil || string(raw) != content {
			t.Fatalf("%s file must stay untouched after refusal", name)
		}
	}
}

func TestTamperedStoredReceiptRefusedOnOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s := openStore(t, path)
	hash := quote.ChallengeHash("challenge")
	signed, _ := signedReceipt(t, "rcpt-1-abcdef", hash)
	if err := s.RecordReceipt(signed); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(raw), `"price_sats": 1000`, `"price_sats": 999`, 1)
	if tampered == string(raw) {
		t.Fatal("test setup failed to tamper the state file")
	}
	if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Open(path, budgets()); err == nil {
		t.Fatal("tampered stored receipt must refuse open")
	}
}

func TestBudgetMismatchOnRestartRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s := openStore(t, path)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	changed := []policy.Budget{{Scope: "global", LimitSats: 99999}, {Scope: "agent", LimitSats: 5000}}
	if _, err := store.Open(path, changed); err == nil {
		t.Fatal("restart with different budgets must refuse")
	}
	same, err := store.Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := same.SetBudget("global", 20000); err != nil {
		t.Fatal(err)
	}
	if err := same.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := store.Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reopened.Close() }()
	found := false
	for _, budget := range reopened.Budgets() {
		if budget.Scope == "global" && budget.LimitSats == 20000 {
			found = true
		}
	}
	if !found {
		t.Fatal("deliberate budget change must persist")
	}
}

func TestSecondOpenRefusedWhileFirstHoldsStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s := openStore(t, path)
	if _, err := store.Open(path, budgets()); err == nil {
		t.Fatal("second concurrent open must refuse")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := openStore(t, path)
	defer func() { _ = reopened.Close() }()
}

func TestSettleAndRecordMismatchRefusals(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s := openStore(t, path)
	defer func() { _ = s.Close() }()
	hash := quote.ChallengeHash("challenge")
	reservation, err := s.Reserve([]string{"global"}, hash, 1010)
	if err != nil {
		t.Fatal(err)
	}
	signed, entry := signedReceipt(t, "rcpt-1-abcdef", hash)
	badEntry := entry
	badEntry.FeeSats = 11
	badEntry.TreasurySats = 6
	if err := s.SettleAndRecord(reservation.ID, 1010, signed, badEntry); err == nil {
		t.Fatal("fee entry disagreeing with receipt must refuse")
	}
	if err := s.SettleAndRecord(reservation.ID, 1000, signed, entry); err == nil {
		t.Fatal("settle amount disagreeing with receipt must refuse")
	}
	otherSigned, otherEntry := signedReceipt(t, "rcpt-2-abcdef", quote.ChallengeHash("other"))
	if err := s.SettleAndRecord(reservation.ID, 1010, otherSigned, otherEntry); err == nil {
		t.Fatal("receipt for another quote must refuse")
	}
	got, _ := s.Reservation(reservation.ID)
	if got.State != policy.StateOpen || len(s.Receipts()) != 0 || len(s.FeeEntries()) != 0 {
		t.Fatal("refused transaction must leave no partial state")
	}
	if err := s.SettleAndRecord(reservation.ID, 1010, signed, entry); err != nil {
		t.Fatal(err)
	}
	if err := s.SettleAndRecord(reservation.ID, 1010, signed, entry); err != nil {
		t.Fatalf("identical replay must be a safe no op, got %v", err)
	}
	if len(s.Receipts()) != 1 || len(s.FeeEntries()) != 1 || s.Spent("global") != 1010 {
		t.Fatal("replay must not double record or double spend")
	}
}

func TestRecordAndAccrueReplayRules(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s := openStore(t, path)
	defer func() { _ = s.Close() }()
	hash := quote.ChallengeHash("challenge")
	signed, entry := signedReceipt(t, "rcpt-1-abcdef", hash)
	if err := s.RecordReceipt(signed); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordReceipt(signed); err != nil {
		t.Fatalf("identical receipt replay must pass, got %v", err)
	}
	other, _ := signedReceipt(t, "rcpt-1-abcdef", hash)
	if err := s.RecordReceipt(other); err == nil {
		t.Fatal("same receipt id with different content must refuse")
	}
	if err := s.AccrueFee(entry); err != nil {
		t.Fatal(err)
	}
	if err := s.AccrueFee(entry); err != nil {
		t.Fatalf("identical fee replay must pass, got %v", err)
	}
	changed := entry
	changed.FeeSats = 20
	changed.TreasurySats = 10
	changed.OperatorSats = 10
	if err := s.AccrueFee(changed); err == nil {
		t.Fatal("same receipt fee with different terms must refuse")
	}
}

func TestMarkFeesSettledPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s := openStore(t, path)
	_, entry := signedReceipt(t, "rcpt-1-abcdef", quote.ChallengeHash("c"))
	if err := s.AccrueFee(entry); err != nil {
		t.Fatal(err)
	}
	n, err := s.MarkFeesSettled()
	if err != nil || n != 1 {
		t.Fatalf("marked %d err %v", n, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := openStore(t, path)
	defer func() { _ = reopened.Close() }()
	if _, _, count := reopened.PendingFees(); count != 0 {
		t.Fatal("fee settlement must persist")
	}
}

func TestStateFilePermissionsOwnerOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "state.json")
	s := openStore(t, path)
	defer func() { _ = s.Close() }()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("state file mode %o, want 600", info.Mode().Perm())
	}
}

func TestClosedStoreRefusesMutations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s := openStore(t, path)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal("second close must be a no op")
	}
	if _, err := s.Reserve([]string{"global"}, quote.ChallengeHash("x"), 100); err == nil {
		t.Fatal("reserve after close must refuse")
	}
	if err := s.Kill(); err == nil {
		t.Fatal("kill after close must refuse")
	}
	if !s.Killed() {
		t.Fatal("closed store must report killed, failing safe")
	}
}

func TestConcurrentReserveThroughStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, err := store.Open(path, []policy.Budget{{Scope: "global", LimitSats: 1000}})
	if err != nil {
		t.Fatal(err)
	}
	const workers = 32
	var wg sync.WaitGroup
	results := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			_, err := s.Reserve([]string{"global"}, quote.ChallengeHash(fmt.Sprintf("challenge%d", n)), 100)
			results <- err
		}(i)
	}
	wg.Wait()
	close(results)
	succeeded := 0
	for err := range results {
		if err == nil {
			succeeded++
		}
	}
	if succeeded != 10 {
		t.Fatalf("succeeded %d, want exactly 10 within budget", succeeded)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := store.Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reopened.Close() }()
	if len(reopened.NeedsReconciliation()) != 10 || reopened.Reserved("global") != 1000 {
		t.Fatal("every concurrent reservation must persist into reconciliation")
	}
}

func TestPersistFailureRules(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory write permissions")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	s := openStore(t, path)
	first, err := s.Reserve([]string{"global"}, quote.ChallengeHash("first"), 1000)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(dir, 0o700) }()
	if _, err := s.Reserve([]string{"global"}, quote.ChallengeHash("second"), 1000); err == nil {
		t.Fatal("reserve without a durable write must refuse")
	}
	if s.Reserved("global") != 1000 {
		t.Fatal("failed reserve must roll back in memory")
	}
	if err := s.Kill(); err == nil {
		t.Fatal("kill without a durable write must report the failure")
	}
	if !s.Killed() {
		t.Fatal("kill must stay on in memory even when the write fails")
	}
	if err := s.ClearKill(); err == nil {
		t.Fatal("clear kill without a durable write must refuse")
	}
	if !s.Killed() {
		t.Fatal("failed clear kill must roll back to killed")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := openStore(t, path)
	defer func() { _ = reopened.Close() }()
	if !reopened.Killed() {
		t.Fatal("kill saved after the failure must persist")
	}
	pending := reopened.NeedsReconciliation()
	if len(pending) != 1 || pending[0].ID != first.ID {
		t.Fatalf("needs reconciliation %+v", pending)
	}
}
