// Package store is the durable home for agent payment state: budgets,
// spent totals, reservations, signed receipts, fee ledger entries, and the
// kill switch. State lives in one JSON file written atomically (temporary
// file, fsync, rename, directory fsync) with owner only permissions.
//
// Restart rules are strict. A reservation that was open when the process
// stopped comes back as needs reconciliation and keeps holding its budget:
// the payment behind it may or may not have executed, so it never resumes
// automatically and only an explicit operator decision closes it. A
// persisted kill switch comes back on. A corrupt or unknown version file
// is refused untouched, never silently reset, because resetting money
// state would erase spent totals and the kill switch.
//
// One process owns a store file at a time, enforced with a lock file.
// Mutations persist before they return, with one deliberate exception in
// failure handling: when a settle, release, reconcile, or kill cannot be
// written, the new state stays in memory and the error tells the caller to
// retry with Save, because pretending a payment state reversed would be
// the unsafe direction. Reserve, clear kill, budget changes, fee accrual,
// and receipt recording roll back in memory when the write fails, so no
// payment can proceed on state that is not durable.
package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/novamailinc/bitcoinagents/agentpay/fee"
	"github.com/novamailinc/bitcoinagents/agentpay/policy"
	"github.com/novamailinc/bitcoinagents/agentpay/receipt"
)

// CurrentVersion is the only state file version this package reads.
const CurrentVersion = 1

const maxStateBytes = 1 << 28

// State is the persisted document. It is exported so operators and tests
// can inspect exactly what is on disk.
type State struct {
	Version    int              `json:"version"`
	Policy     policy.Snapshot  `json:"policy"`
	FeeEntries []fee.Entry      `json:"fee_entries"`
	Receipts   []receipt.Signed `json:"receipts"`
	ReceiptSeq int              `json:"receipt_seq"`
	UpdatedAt  time.Time        `json:"updated_at"`
}

// Store serializes every mutation through one mutex and one atomic write.
type Store struct {
	mu       sync.Mutex
	path     string
	lock     *fileLock
	engine   *policy.Engine
	ledger   *fee.Ledger
	receipts []receipt.Signed
	seq      int
	closed   bool
}

// Open loads the store at path, creating it with the given budgets when no
// file exists yet. When a file exists, the persisted budgets win: passing
// different budgets is refused so a restart can never quietly change a
// ceiling, and passing none accepts the persisted set. Use SetBudget for
// deliberate changes. Open persists the restart conversion of open
// reservations to needs reconciliation before returning.
func Open(path string, budgets []policy.Budget) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("store needs a file path")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create store directory: %w", err)
	}
	lock, err := acquireLock(path + ".lock")
	if err != nil {
		return nil, err
	}
	s := &Store{path: path, lock: lock}
	if err := s.load(budgets); err != nil {
		_ = lock.release()
		return nil, err
	}
	s.mu.Lock()
	err = s.persistLocked()
	s.mu.Unlock()
	if err != nil {
		_ = lock.release()
		return nil, fmt.Errorf("persist store on open: %w", err)
	}
	return s, nil
}

func (s *Store) load(budgets []policy.Budget) error {
	raw, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		engine, err := policy.NewEngineChecked(budgets)
		if err != nil {
			return err
		}
		s.engine = engine
		s.ledger = fee.NewLedger()
		return nil
	}
	if err != nil {
		return fmt.Errorf("read store file: %w", err)
	}
	if len(raw) == 0 {
		return errors.New("store file is empty, refusing to reset money state")
	}
	if len(raw) > maxStateBytes {
		return errors.New("store file too large")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var state State
	if err := decoder.Decode(&state); err != nil {
		return fmt.Errorf("decode store file, refusing to reset money state: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return errors.New("store file holds trailing data")
	}
	if state.Version != CurrentVersion {
		return fmt.Errorf("store file version %d unsupported", state.Version)
	}
	if state.ReceiptSeq < 0 {
		return errors.New("store receipt sequence is negative")
	}
	engine := policy.NewEngine(nil)
	if err := engine.RestoreForRestart(state.Policy); err != nil {
		return fmt.Errorf("restore policy state: %w", err)
	}
	if len(budgets) > 0 && !sameBudgets(budgets, engine.Budgets()) {
		return errors.New("budgets differ from persisted budgets, use SetBudget for deliberate changes")
	}
	ledger := fee.NewLedger()
	if err := ledger.Restore(state.FeeEntries); err != nil {
		return fmt.Errorf("restore fee ledger: %w", err)
	}
	seen := map[string]bool{}
	byID := map[string]receipt.Signed{}
	seq := state.ReceiptSeq
	for _, signed := range state.Receipts {
		if err := signed.Verify(); err != nil {
			return fmt.Errorf("stored receipt %s fails verification: %w", signed.Receipt.ID, err)
		}
		if seen[signed.Receipt.ID] {
			return fmt.Errorf("store holds duplicate receipt %s", signed.Receipt.ID)
		}
		seen[signed.Receipt.ID] = true
		byID[signed.Receipt.ID] = signed
		if n, ok := parseReceiptSeq(signed.Receipt.ID); ok && n > seq {
			seq = n
		}
	}
	// Fee entries are not signed, so where a signed receipt exists the
	// entry must agree with it exactly.
	for _, entry := range state.FeeEntries {
		signed, ok := byID[entry.ReceiptID]
		if !ok {
			continue
		}
		r := signed.Receipt
		if entry.QuoteHash != r.QuoteHash || entry.PriceSats != r.PriceSats ||
			entry.FeeSats != r.ProtocolFeeSats || entry.TreasurySats != r.TreasurySats ||
			entry.OperatorSats != r.OperatorSats {
			return fmt.Errorf("stored fee entry for receipt %s disagrees with the signed receipt", entry.ReceiptID)
		}
	}
	s.engine = engine
	s.ledger = ledger
	s.receipts = append([]receipt.Signed(nil), state.Receipts...)
	s.seq = seq
	return nil
}

func sameBudgets(a, b []policy.Budget) bool {
	if len(a) != len(b) {
		return false
	}
	limits := map[string]int64{}
	for _, budget := range a {
		if _, dup := limits[budget.Scope]; dup {
			return false
		}
		limits[budget.Scope] = budget.LimitSats
	}
	for _, budget := range b {
		if limits[budget.Scope] != budget.LimitSats {
			return false
		}
	}
	return true
}

func parseReceiptSeq(id string) (int, bool) {
	parts := strings.Split(id, "-")
	if len(parts) != 3 || parts[0] != "rcpt" {
		return 0, false
	}
	n, err := strconv.Atoi(parts[1])
	return n, err == nil && n > 0
}

// Close releases the file lock. Mutations are refused after Close; reads
// still serve the last in memory state.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	if s.lock != nil {
		return s.lock.release()
	}
	return nil
}

func (s *Store) checkOpenLocked() error {
	if s.closed {
		return errors.New("store is closed")
	}
	return nil
}

func (s *Store) stateLocked() State {
	receipts := make([]receipt.Signed, len(s.receipts))
	copy(receipts, s.receipts)
	return State{
		Version:    CurrentVersion,
		Policy:     s.engine.Snapshot(),
		FeeEntries: s.ledger.Entries(),
		Receipts:   receipts,
		ReceiptSeq: s.seq,
		UpdatedAt:  time.Now().UTC(),
	}
}

// persistLocked writes the whole state atomically. The caller holds s.mu.
func (s *Store) persistLocked() error {
	raw, err := json.MarshalIndent(s.stateLocked(), "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	dir := filepath.Dir(s.path)
	tmp, err := os.CreateTemp(dir, ".agentpay-store-*")
	if err != nil {
		return fmt.Errorf("create temporary store file: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write store file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync store file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return fmt.Errorf("replace store file: %w", err)
	}
	dirFile, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open store directory for sync: %w", err)
	}
	defer func() { _ = dirFile.Close() }()
	if err := dirFile.Sync(); err != nil {
		return fmt.Errorf("sync store directory: %w", err)
	}
	return nil
}

// Save retries persisting the current in memory state. It is the recovery
// path after a settle, release, reconcile, or kill reported a write error.
func (s *Store) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return err
	}
	return s.persistLocked()
}

type checkpoint struct {
	policy   policy.Snapshot
	entries  []fee.Entry
	receipts []receipt.Signed
	seq      int
}

func (s *Store) checkpointLocked() checkpoint {
	return checkpoint{
		policy:   s.engine.Snapshot(),
		entries:  s.ledger.Entries(),
		receipts: append([]receipt.Signed(nil), s.receipts...),
		seq:      s.seq,
	}
}

func (s *Store) rollbackLocked(cp checkpoint) {
	// Both restores were validated when the state was built, so they
	// cannot fail on state this process produced.
	_ = s.engine.RestoreExact(cp.policy)
	_ = s.ledger.Restore(cp.entries)
	s.receipts = cp.receipts
	s.seq = cp.seq
}

// Reserve holds budget and persists the reservation before returning, so a
// crash after this point leaves a needs reconciliation record instead of
// an invisible payment. A failed write rolls the reservation back and the
// payment must not proceed.
func (s *Store) Reserve(scopes []string, quoteHash string, amountSats int64) (*policy.Reservation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return nil, err
	}
	cp := s.checkpointLocked()
	reservation, err := s.engine.Reserve(scopes, quoteHash, amountSats)
	if err != nil {
		return nil, err
	}
	if err := s.persistLocked(); err != nil {
		s.rollbackLocked(cp)
		return nil, fmt.Errorf("persist reservation, payment must not proceed: %w", err)
	}
	return reservation, nil
}

// Settle charges the true total. On a write failure the settled state
// stays in memory and the caller retries durability with Save; a crash
// before that leaves the reservation open on disk, which restart turns
// into needs reconciliation rather than a second payment.
func (s *Store) Settle(id string, trueTotalSats int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return err
	}
	if err := s.engine.Settle(id, trueTotalSats); err != nil {
		return err
	}
	if err := s.persistLocked(); err != nil {
		return fmt.Errorf("settled in memory but not durable, retry Save: %w", err)
	}
	return nil
}

// Release frees a reservation whose payment never executed, with the same
// write failure rule as Settle.
func (s *Store) Release(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return err
	}
	if err := s.engine.Release(id); err != nil {
		return err
	}
	if err := s.persistLocked(); err != nil {
		return fmt.Errorf("released in memory but not durable, retry Save: %w", err)
	}
	return nil
}

// ReconcileSettle records an operator decision that a needs reconciliation
// payment did execute at the given true total.
func (s *Store) ReconcileSettle(id string, trueTotalSats int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return err
	}
	if err := s.engine.ReconcileSettle(id, trueTotalSats); err != nil {
		return err
	}
	if err := s.persistLocked(); err != nil {
		return fmt.Errorf("reconciled in memory but not durable, retry Save: %w", err)
	}
	return nil
}

// ReconcileRelease records an operator decision that a needs
// reconciliation payment never executed.
func (s *Store) ReconcileRelease(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return err
	}
	if err := s.engine.ReconcileRelease(id); err != nil {
		return err
	}
	if err := s.persistLocked(); err != nil {
		return fmt.Errorf("reconciled in memory but not durable, retry Save: %w", err)
	}
	return nil
}

// Kill turns the kill switch on and persists it. Even when the write
// fails, this process stays killed; the error says durability is pending.
func (s *Store) Kill() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return err
	}
	s.engine.Kill()
	if err := s.persistLocked(); err != nil {
		return fmt.Errorf("kill switch on in memory but not durable, retry Save: %w", err)
	}
	return nil
}

// ClearKill is the explicit operator action that lifts the kill switch.
// The lift must be durable before payments resume, so a failed write
// rolls back to killed.
func (s *Store) ClearKill() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return err
	}
	cp := s.checkpointLocked()
	s.engine.ClearKill()
	if err := s.persistLocked(); err != nil {
		s.rollbackLocked(cp)
		return fmt.Errorf("persist kill switch lift: %w", err)
	}
	return nil
}

func (s *Store) Killed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return true
	}
	return s.engine.Killed()
}

// SetBudget adds or changes one scope limit durably.
func (s *Store) SetBudget(scope string, limitSats int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return err
	}
	cp := s.checkpointLocked()
	if err := s.engine.SetBudget(scope, limitSats); err != nil {
		return err
	}
	if err := s.persistLocked(); err != nil {
		s.rollbackLocked(cp)
		return fmt.Errorf("persist budget change: %w", err)
	}
	return nil
}

func (s *Store) Budgets() []policy.Budget {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.engine.Budgets()
}

func (s *Store) Spent(scope string) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.engine.Spent(scope)
}

func (s *Store) Reserved(scope string) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.engine.Reserved(scope)
}

func (s *Store) Reservation(id string) (policy.Reservation, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.engine.Reservation(id)
}

// NeedsReconciliation lists reservations awaiting an operator decision.
func (s *Store) NeedsReconciliation() []policy.Reservation {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.engine.NeedsReconciliation()
}

// IssueReceiptID allocates a receipt id that is never reused across
// restarts. The sequence persists before the id is handed out.
func (s *Store) IssueReceiptID(quoteHash string) (string, error) {
	if len(quoteHash) != 64 || quoteHash != strings.ToLower(quoteHash) {
		return "", errors.New("receipt id needs a sha256 hex quote hash")
	}
	for _, c := range quoteHash {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return "", errors.New("receipt id needs a sha256 hex quote hash")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return "", err
	}
	cp := s.checkpointLocked()
	s.seq++
	id := fmt.Sprintf("rcpt-%d-%s", s.seq, quoteHash[:12])
	if err := s.persistLocked(); err != nil {
		s.rollbackLocked(cp)
		return "", fmt.Errorf("persist receipt sequence: %w", err)
	}
	return id, nil
}

func normalizeEntry(entry fee.Entry) fee.Entry {
	entry.CreatedAt = entry.CreatedAt.UTC()
	return entry
}

func (s *Store) findEntryLocked(receiptID string) (fee.Entry, bool) {
	for _, entry := range s.ledger.Entries() {
		if entry.ReceiptID == receiptID {
			return entry, true
		}
	}
	return fee.Entry{}, false
}

func (s *Store) findReceiptLocked(id string) (receipt.Signed, bool) {
	for _, signed := range s.receipts {
		if signed.Receipt.ID == id {
			return signed, true
		}
	}
	return receipt.Signed{}, false
}

// AccrueFee records one protocol fee entry durably. Replaying the exact
// same entry is a no op; the same receipt id with different amounts is
// refused.
func (s *Store) AccrueFee(entry fee.Entry) error {
	entry = normalizeEntry(entry)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return err
	}
	if existing, ok := s.findEntryLocked(entry.ReceiptID); ok {
		if existing == entry {
			return nil
		}
		return fmt.Errorf("fee already accrued for receipt %s with different terms", entry.ReceiptID)
	}
	cp := s.checkpointLocked()
	if err := s.ledger.Accrue(entry); err != nil {
		return err
	}
	if err := s.persistLocked(); err != nil {
		s.rollbackLocked(cp)
		return fmt.Errorf("persist fee entry: %w", err)
	}
	return nil
}

// Accrue matches the fee ledger shape the router already uses.
func (s *Store) Accrue(entry fee.Entry) error { return s.AccrueFee(entry) }

// RecordReceipt verifies and stores a signed receipt durably. Replaying
// the exact same signed receipt is a no op; the same id with different
// content is refused.
func (s *Store) RecordReceipt(signed receipt.Signed) error {
	if err := signed.Verify(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return err
	}
	if existing, ok := s.findReceiptLocked(signed.Receipt.ID); ok {
		if sameSigned(existing, signed) {
			return nil
		}
		return fmt.Errorf("receipt %s already recorded with different content", signed.Receipt.ID)
	}
	cp := s.checkpointLocked()
	s.receipts = append(s.receipts, cloneSigned(signed))
	if err := s.persistLocked(); err != nil {
		s.rollbackLocked(cp)
		return fmt.Errorf("persist receipt: %w", err)
	}
	return nil
}

func cloneSigned(signed receipt.Signed) receipt.Signed {
	out := signed
	out.PublicKey = append([]byte(nil), signed.PublicKey...)
	out.Signature = append([]byte(nil), signed.Signature...)
	return out
}

func sameSigned(a, b receipt.Signed) bool {
	rawA, errA := json.Marshal(a)
	rawB, errB := json.Marshal(b)
	return errA == nil && errB == nil && bytes.Equal(rawA, rawB)
}

// Receipt returns one stored signed receipt by id.
func (s *Store) Receipt(id string) (receipt.Signed, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	signed, ok := s.findReceiptLocked(id)
	if !ok {
		return receipt.Signed{}, false
	}
	return cloneSigned(signed), true
}

// Receipts returns every stored signed receipt in recording order.
func (s *Store) Receipts() []receipt.Signed {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]receipt.Signed, len(s.receipts))
	for i, signed := range s.receipts {
		out[i] = cloneSigned(signed)
	}
	return out
}

func (s *Store) FeeEntries() []fee.Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ledger.Entries()
}

// PendingFees returns unsettled fee totals ready for one settlement.
func (s *Store) PendingFees() (treasury, operator int64, count int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ledger.Pending()
}

// MarkFeesSettled closes every pending fee entry durably after settlement
// proof exists. A failed write rolls back so the entries still read as
// pending, matching what is on disk.
func (s *Store) MarkFeesSettled() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return 0, err
	}
	cp := s.checkpointLocked()
	n := s.ledger.MarkSettled()
	if n == 0 {
		return 0, nil
	}
	if err := s.persistLocked(); err != nil {
		s.rollbackLocked(cp)
		return 0, fmt.Errorf("persist fee settlement: %w", err)
	}
	return n, nil
}

// SettleAndRecord is the single durable transaction the router should use
// after delivery verifies: settle the reservation at the true total, store
// the signed receipt, and accrue the protocol fee, all in one atomic
// write. The three records must agree with each other exactly. Replaying
// the identical transaction after a write error simply retries the write.
func (s *Store) SettleAndRecord(reservationID string, trueTotalSats int64, signed receipt.Signed, entry fee.Entry) error {
	if err := signed.Verify(); err != nil {
		return err
	}
	entry = normalizeEntry(entry)
	r := signed.Receipt
	if r.TrueTotalSats != trueTotalSats {
		return fmt.Errorf("receipt true total %d does not match settle amount %d", r.TrueTotalSats, trueTotalSats)
	}
	if entry.ReceiptID != r.ID || entry.QuoteHash != r.QuoteHash ||
		entry.PriceSats != r.PriceSats || entry.FeeSats != r.ProtocolFeeSats ||
		entry.TreasurySats != r.TreasurySats || entry.OperatorSats != r.OperatorSats {
		return errors.New("fee entry does not match the signed receipt")
	}
	if err := entry.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return err
	}
	reservation, ok := s.engine.Reservation(reservationID)
	if !ok {
		return fmt.Errorf("reservation %s not found", reservationID)
	}
	if reservation.QuoteHash != r.QuoteHash {
		return errors.New("receipt quote hash does not match the reservation")
	}
	existingReceipt, hasReceipt := s.findReceiptLocked(r.ID)
	if hasReceipt && !sameSigned(existingReceipt, signed) {
		return fmt.Errorf("receipt %s already recorded with different content", r.ID)
	}
	existingEntry, hasEntry := s.findEntryLocked(entry.ReceiptID)
	if hasEntry && existingEntry != entry {
		return fmt.Errorf("fee already accrued for receipt %s with different terms", entry.ReceiptID)
	}
	if reservation.State == policy.StateSettled {
		if reservation.SettledAmountSats == trueTotalSats && hasReceipt && hasEntry {
			return s.persistLocked() // replay after a write error retries durability only
		}
		return fmt.Errorf("reservation %s is %s, settle refused", reservationID, reservation.State)
	}
	if err := s.engine.Settle(reservationID, trueTotalSats); err != nil {
		return err
	}
	if !hasReceipt {
		s.receipts = append(s.receipts, cloneSigned(signed))
	}
	if !hasEntry {
		if err := s.ledger.Accrue(entry); err != nil {
			return fmt.Errorf("accrue fee inside settle transaction: %w", err)
		}
	}
	if err := s.persistLocked(); err != nil {
		return fmt.Errorf("settled and recorded in memory but not durable, retry Save or replay: %w", err)
	}
	return nil
}

// SortedReceiptIDs is a small operator helper for audits.
func (s *Store) SortedReceiptIDs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.receipts))
	for _, signed := range s.receipts {
		out = append(out, signed.Receipt.ID)
	}
	sort.Strings(out)
	return out
}
