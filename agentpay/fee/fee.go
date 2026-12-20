// Package fee is the Bitcoin Agents own protocol fee layer.
//
// Every payment the router executes carries a disclosed protocol fee. The
// fee is quoted before payment, capped by policy, split between the agent
// operator and the protocol treasury, and accrued in a ledger that settles
// over Lightning. Merchants see the fee in the quote. Agents compare rails
// by true total including the fee. Nothing is skimmed silently.
package fee

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"
)

// Schedule prices the protocol fee for one payment.
type Schedule struct {
	BasisPoints int64 `json:"basis_points"` // 100 = 1 percent of price sats
	FlatSats    int64 `json:"flat_sats"`
	MinSats     int64 `json:"min_sats"`
	MaxSats     int64 `json:"max_sats"` // hard cap, 0 means no cap configured
	// TreasuryShareBps is the protocol treasury share of the fee.
	// The rest stays with the agent operator who ran the payment.
	TreasuryShareBps int64 `json:"treasury_share_bps"`
}

// DefaultSchedule is the launch schedule: 1 percent, minimum 1 sat,
// capped at 1000 sats per payment, half to the protocol treasury.
func DefaultSchedule() Schedule {
	return Schedule{BasisPoints: 100, FlatSats: 0, MinSats: 1, MaxSats: 1000, TreasuryShareBps: 5000}
}

func (s Schedule) Validate() error {
	if s.BasisPoints < 0 || s.BasisPoints > 10000 {
		return errors.New("fee basis points out of range")
	}
	if s.FlatSats < 0 || s.MinSats < 0 || s.MaxSats < 0 {
		return errors.New("fee amounts must not be negative")
	}
	if s.MaxSats > 0 && s.MinSats > s.MaxSats {
		return errors.New("fee minimum above cap")
	}
	if s.TreasuryShareBps < 0 || s.TreasuryShareBps > 10000 {
		return errors.New("treasury share out of range")
	}
	return nil
}

// percentOf returns floor(amount times bps divided by 10000) without
// overflow for any non negative amount and bps at or below 10000. The
// quotient part can never exceed amount, and the remainder part is bounded
// by 10000 times 10000.
func percentOf(amount, bps int64) int64 {
	return amount/10000*bps + (amount%10000)*bps/10000
}

// Quote returns the protocol fee in sats for a price in sats. Overflow is
// refused, except that a configured cap still applies: a fee that would
// overflow past the cap is simply the cap.
func (s Schedule) Quote(priceSats int64) (int64, error) {
	if err := s.Validate(); err != nil {
		return 0, err
	}
	if priceSats <= 0 {
		return 0, errors.New("fee needs a positive price")
	}
	percent := percentOf(priceSats, s.BasisPoints)
	var fee int64
	if s.MaxSats > 0 && (percent >= s.MaxSats || s.FlatSats >= s.MaxSats ||
		percent > s.MaxSats-s.FlatSats) {
		fee = s.MaxSats
	} else {
		if s.FlatSats > math.MaxInt64-percent {
			return 0, errors.New("protocol fee overflows int64")
		}
		fee = percent + s.FlatSats
	}
	if fee < s.MinSats {
		fee = s.MinSats
	}
	if s.MaxSats > 0 && fee > s.MaxSats {
		fee = s.MaxSats
	}
	return fee, nil
}

// SplitChecked divides a collected fee between treasury and operator and
// refuses a negative fee or an invalid schedule. The treasury share rounds
// up so tiny fees never starve the treasury, and the two parts always sum
// to the fee exactly.
func (s Schedule) SplitChecked(feeSats int64) (treasury, operator int64, err error) {
	if err := s.Validate(); err != nil {
		return 0, 0, err
	}
	if feeSats < 0 {
		return 0, 0, errors.New("cannot split a negative fee")
	}
	// Ceiling of feeSats times share divided by 10000, computed in parts so
	// no intermediate can overflow.
	treasury = feeSats/10000*s.TreasuryShareBps +
		((feeSats%10000)*s.TreasuryShareBps+9999)/10000
	if treasury > feeSats {
		treasury = feeSats
	}
	return treasury, feeSats - treasury, nil
}

// Split divides a collected fee between treasury and operator. On an
// invalid schedule or a negative fee it keeps the whole amount with the
// operator rather than inventing a treasury share. Money paths that can
// handle an error should use SplitChecked.
func (s Schedule) Split(feeSats int64) (treasury, operator int64) {
	treasury, operator, err := s.SplitChecked(feeSats)
	if err != nil {
		return 0, feeSats
	}
	return treasury, operator
}

// Entry is one accrued protocol fee, bound to a receipt.
type Entry struct {
	ReceiptID    string    `json:"receipt_id"`
	QuoteHash    string    `json:"quote_hash"`
	Rail         string    `json:"rail"`
	PriceSats    int64     `json:"price_sats"`
	FeeSats      int64     `json:"fee_sats"`
	TreasurySats int64     `json:"treasury_sats"`
	OperatorSats int64     `json:"operator_sats"`
	CreatedAt    time.Time `json:"created_at"`
	Settled      bool      `json:"settled"`
}

// Validate refuses entries whose split does not account for every sat.
func (e Entry) Validate() error {
	if strings.TrimSpace(e.ReceiptID) == "" {
		return errors.New("fee entry needs a receipt id")
	}
	if strings.TrimSpace(e.QuoteHash) == "" || strings.TrimSpace(e.Rail) == "" {
		return errors.New("fee entry needs a quote hash and a rail")
	}
	if e.PriceSats <= 0 {
		return errors.New("fee entry price must be positive")
	}
	if e.FeeSats < 0 || e.TreasurySats < 0 || e.OperatorSats < 0 {
		return errors.New("fee entry amounts must not be negative")
	}
	if e.TreasurySats > math.MaxInt64-e.OperatorSats ||
		e.TreasurySats+e.OperatorSats != e.FeeSats {
		return fmt.Errorf("fee split %d plus %d does not equal fee %d",
			e.TreasurySats, e.OperatorSats, e.FeeSats)
	}
	return nil
}

// Ledger accrues fees until they settle over Lightning in one payment.
// Accrual first keeps tiny agent payments fast: no second payment per call.
type Ledger struct {
	mu      sync.Mutex
	entries []Entry
	seen    map[string]bool // receipt ids, accrual is idempotent
}

func NewLedger() *Ledger { return &Ledger{seen: map[string]bool{}} }

// Accrue records the fee for a delivered receipt. Replays are refused.
func (l *Ledger) Accrue(e Entry) error {
	if err := e.Validate(); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seen == nil {
		l.seen = map[string]bool{}
	}
	if l.seen[e.ReceiptID] {
		return fmt.Errorf("fee already accrued for receipt %s", e.ReceiptID)
	}
	l.seen[e.ReceiptID] = true
	l.entries = append(l.entries, e)
	return nil
}

// Restore replaces the ledger contents with validated entries. It exists
// for restart recovery and for rolling back a mutation whose durable write
// failed. Duplicate receipt ids and invalid entries are refused and the
// ledger is left untouched.
func (l *Ledger) Restore(entries []Entry) error {
	seen := map[string]bool{}
	for _, e := range entries {
		if err := e.Validate(); err != nil {
			return err
		}
		if seen[e.ReceiptID] {
			return fmt.Errorf("duplicate fee entry for receipt %s", e.ReceiptID)
		}
		seen[e.ReceiptID] = true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries = append([]Entry(nil), entries...)
	l.seen = seen
	return nil
}

func saturatingAdd(a, b int64) int64 {
	if b > 0 && a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

// Pending returns unsettled totals ready for one Lightning settlement.
// Totals saturate at the int64 ceiling rather than wrapping.
func (l *Ledger) Pending() (treasury, operator int64, count int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, e := range l.entries {
		if !e.Settled {
			treasury = saturatingAdd(treasury, e.TreasurySats)
			operator = saturatingAdd(operator, e.OperatorSats)
			count++
		}
	}
	return treasury, operator, count
}

// MarkSettled closes every pending entry after settlement proof exists.
func (l *Ledger) MarkSettled() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for i := range l.entries {
		if !l.entries[i].Settled {
			l.entries[i].Settled = true
			n++
		}
	}
	return n
}

func (l *Ledger) Entries() []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]Entry, len(l.entries))
	copy(out, l.entries)
	return out
}
