package fee_test

import (
	"math"
	"sync"
	"testing"
	"time"

	"github.com/novamailinc/bitcoinagents/agentpay/fee"
)

func TestDefaultScheduleLaunchTerms(t *testing.T) {
	s := fee.DefaultSchedule()
	cases := map[int64]int64{1: 1, 50: 1, 100: 1, 1000: 10, 100000: 1000, 1000000: 1000}
	for price, want := range cases {
		got, err := s.Quote(price)
		if err != nil || got != want {
			t.Fatalf("price %d fee %d err %v, want %d", price, got, err, want)
		}
	}
	treasury, operator := s.Split(10)
	if treasury != 5 || operator != 5 {
		t.Fatalf("split 10 = %d %d, want 5 5", treasury, operator)
	}
	treasury, operator = s.Split(1)
	if treasury != 1 || operator != 0 {
		t.Fatalf("split 1 = %d %d, want treasury to round up", treasury, operator)
	}
}

func TestQuoteRefusals(t *testing.T) {
	s := fee.DefaultSchedule()
	if _, err := s.Quote(0); err == nil {
		t.Fatal("zero price must refuse")
	}
	if _, err := s.Quote(-100); err == nil {
		t.Fatal("negative price must refuse")
	}
	bad := []fee.Schedule{
		{BasisPoints: -1},
		{BasisPoints: 10001},
		{FlatSats: -1},
		{MinSats: -1},
		{MaxSats: -1},
		{MinSats: 10, MaxSats: 5},
		{TreasuryShareBps: -1},
		{TreasuryShareBps: 10001},
	}
	for i, schedule := range bad {
		if err := schedule.Validate(); err == nil {
			t.Fatalf("bad schedule %d accepted", i)
		}
		if _, err := schedule.Quote(1000); err == nil {
			t.Fatalf("bad schedule %d quoted", i)
		}
	}
}

func TestQuoteOverflowGuarded(t *testing.T) {
	uncapped := fee.Schedule{BasisPoints: 10000, FlatSats: math.MaxInt64}
	if _, err := uncapped.Quote(math.MaxInt64); err == nil {
		t.Fatal("overflowing uncapped fee must refuse")
	}
	percentOnly := fee.Schedule{BasisPoints: 10000}
	got, err := percentOnly.Quote(math.MaxInt64)
	if err != nil || got != math.MaxInt64 {
		t.Fatalf("full percent of ceiling = %d err %v", got, err)
	}
	capped := fee.Schedule{BasisPoints: 10000, FlatSats: math.MaxInt64, MinSats: 1, MaxSats: 1000}
	got, err = capped.Quote(math.MaxInt64)
	if err != nil || got != 1000 {
		t.Fatalf("capped overflowing fee = %d err %v, want cap 1000", got, err)
	}
	flatOnly := fee.Schedule{FlatSats: 7, MinSats: 1}
	got, err = flatOnly.Quote(math.MaxInt64)
	if err != nil || got != 7 {
		t.Fatalf("flat fee = %d err %v, want 7", got, err)
	}
}

func TestSplitAlwaysSumsAndNeverOverflows(t *testing.T) {
	for _, share := range []int64{0, 1, 3333, 5000, 9999, 10000} {
		s := fee.Schedule{TreasuryShareBps: share}
		for _, amount := range []int64{0, 1, 2, 3, 9999, 10000, 10001, math.MaxInt64} {
			treasury, operator, err := s.SplitChecked(amount)
			if err != nil {
				t.Fatalf("share %d amount %d err %v", share, amount, err)
			}
			if treasury < 0 || operator < 0 || treasury > amount || operator != amount-treasury {
				t.Fatalf("share %d amount %d split %d %d", share, amount, treasury, operator)
			}
		}
	}
	s := fee.DefaultSchedule()
	if _, _, err := s.SplitChecked(-1); err == nil {
		t.Fatal("negative split must refuse")
	}
	treasury, operator := s.Split(-5)
	if treasury != 0 || operator != -5 {
		t.Fatalf("invalid split fallback = %d %d", treasury, operator)
	}
	invalid := fee.Schedule{TreasuryShareBps: 20000}
	treasury, operator = invalid.Split(100)
	if treasury != 0 || operator != 100 {
		t.Fatalf("invalid schedule split = %d %d, want operator keeps all", treasury, operator)
	}
}

func entry(id string, feeSats, treasury, operator int64) fee.Entry {
	return fee.Entry{
		ReceiptID: id, QuoteHash: "hash", Rail: "l402", PriceSats: 1000,
		FeeSats: feeSats, TreasurySats: treasury, OperatorSats: operator,
		CreatedAt: time.Now().UTC(),
	}
}

func TestLedgerAccrueReplayAndPending(t *testing.T) {
	ledger := fee.NewLedger()
	if err := ledger.Accrue(entry("rcpt-1", 10, 5, 5)); err != nil {
		t.Fatal(err)
	}
	if err := ledger.Accrue(entry("rcpt-1", 10, 5, 5)); err == nil {
		t.Fatal("replay accrual must refuse")
	}
	if err := ledger.Accrue(entry("rcpt-2", 1, 1, 0)); err != nil {
		t.Fatal(err)
	}
	treasury, operator, count := ledger.Pending()
	if treasury != 6 || operator != 5 || count != 2 {
		t.Fatalf("pending %d %d %d", treasury, operator, count)
	}
	if n := ledger.MarkSettled(); n != 2 {
		t.Fatalf("marked %d, want 2", n)
	}
	if _, _, count := ledger.Pending(); count != 0 {
		t.Fatalf("pending count after settle %d", count)
	}
	if n := ledger.MarkSettled(); n != 0 {
		t.Fatalf("second mark settled %d, want 0", n)
	}
}

func TestLedgerEntryValidation(t *testing.T) {
	ledger := fee.NewLedger()
	bad := []fee.Entry{
		entry("", 10, 5, 5),
		entry("a", -1, 0, 0),
		entry("b", 10, 6, 5), // split above fee
		entry("c", 10, 4, 5), // split below fee
		entry("d", 10, -1, 11),
		{ReceiptID: "e", QuoteHash: "hash", Rail: "l402", PriceSats: -1},
		{ReceiptID: "f", Rail: "l402", PriceSats: 1000},
		{ReceiptID: "g", QuoteHash: "hash", PriceSats: 1000},
		{ReceiptID: "h", QuoteHash: "hash", Rail: "l402", PriceSats: 0},
	}
	for i, e := range bad {
		if err := ledger.Accrue(e); err == nil {
			t.Fatalf("bad entry %d accepted", i)
		}
	}
	if len(ledger.Entries()) != 0 {
		t.Fatal("bad entries must not land in the ledger")
	}
}

func TestLedgerRestoreValidatesAndReplaces(t *testing.T) {
	ledger := fee.NewLedger()
	if err := ledger.Accrue(entry("old", 10, 5, 5)); err != nil {
		t.Fatal(err)
	}
	if err := ledger.Restore([]fee.Entry{entry("x", 10, 5, 5), entry("x", 10, 5, 5)}); err == nil {
		t.Fatal("duplicate restore must refuse")
	}
	if len(ledger.Entries()) != 1 || ledger.Entries()[0].ReceiptID != "old" {
		t.Fatal("failed restore must leave the ledger untouched")
	}
	restored := []fee.Entry{entry("y", 10, 5, 5), entry("z", 2, 1, 1)}
	restored[1].Settled = true
	if err := ledger.Restore(restored); err != nil {
		t.Fatal(err)
	}
	treasury, operator, count := ledger.Pending()
	if treasury != 5 || operator != 5 || count != 1 {
		t.Fatalf("restored pending %d %d %d", treasury, operator, count)
	}
	if err := ledger.Accrue(entry("y", 10, 5, 5)); err == nil {
		t.Fatal("restored receipt id must still refuse replay")
	}
}

func TestLedgerConcurrentAccrue(t *testing.T) {
	ledger := fee.NewLedger()
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			id := string(rune('a'+n%26)) + string(rune('0'+n/26))
			_ = ledger.Accrue(entry(id, 10, 5, 5))
		}(i)
	}
	wg.Wait()
	if len(ledger.Entries()) != 64 {
		t.Fatalf("entries %d, want 64", len(ledger.Entries()))
	}
}
