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

// Quote returns the protocol fee in sats for a price in sats.
func (s Schedule) Quote(priceSats int64) (int64, error) {
	if err := s.Validate(); err != nil {
		return 0, err
	}
	if priceSats <= 0 {
		return 0, errors.New("fee needs a positive price")
	}
	fee := priceSats*s.BasisPoints/10000 + s.FlatSats
	if fee < s.MinSats {
		fee = s.MinSats
	}
	if s.MaxSats > 0 && fee > s.MaxSats {
		fee = s.MaxSats
	}
	return fee, nil
}

// Split divides a collected fee between treasury and operator.
func (s Schedule) Split(feeSats int64) (treasury, operator int64) {
	treasury = (feeSats*s.TreasuryShareBps + 9999) / 10000 // round up, treasury never starves on tiny fees
	if treasury > feeSats {
		treasury = feeSats
	}
	return treasury, feeSats - treasury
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
	if e.ReceiptID == "" || e.FeeSats < 0 {
		return errors.New("fee entry needs receipt id and non negative fee")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seen[e.ReceiptID] {
		return fmt.Errorf("fee already accrued for receipt %s", e.ReceiptID)
	}
	l.seen[e.ReceiptID] = true
	l.entries = append(l.entries, e)
	return nil
}

// Pending returns unsettled totals ready for one Lightning settlement.
func (l *Ledger) Pending() (treasury, operator int64, count int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, e := range l.entries {
		if !e.Settled {
			treasury += e.TreasurySats
			operator += e.OperatorSats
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
