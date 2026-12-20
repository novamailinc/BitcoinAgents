package policy_test

import (
	"fmt"
	"math"
	"sync"
	"testing"

	"github.com/novamailinc/bitcoinagents/agentpay/policy"
)

func engine() *policy.Engine {
	return policy.NewEngine([]policy.Budget{
		{Scope: "global", LimitSats: 10000},
		{Scope: "agent", LimitSats: 5000},
	})
}

func TestReserveSettleReleaseFlow(t *testing.T) {
	e := engine()
	r, err := e.Reserve([]string{"global", "agent"}, "hash1", 1010)
	if err != nil {
		t.Fatal(err)
	}
	if r.State != policy.StateOpen || r.Scope != "global" || len(r.Scopes) != 2 {
		t.Fatalf("reservation %+v", r)
	}
	if e.Reserved("global") != 1010 || e.Reserved("agent") != 1010 {
		t.Fatal("reserved totals wrong")
	}
	if err := e.Settle(r.ID, 1000); err != nil {
		t.Fatal(err)
	}
	if e.Spent("global") != 1000 || e.Spent("agent") != 1000 || e.Reserved("global") != 0 {
		t.Fatal("spent or reserved wrong after settle")
	}
	got, ok := e.Reservation(r.ID)
	if !ok || !got.Settled || got.SettledAmountSats != 1000 {
		t.Fatalf("settled reservation %+v ok %v", got, ok)
	}
	r2, err := e.Reserve([]string{"global"}, "hash2", 500)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Release(r2.ID); err != nil {
		t.Fatal(err)
	}
	if e.Reserved("global") != 0 || e.Spent("global") != 1000 {
		t.Fatal("release must free the hold without spending")
	}
}

func TestDuplicateScopesCountOnce(t *testing.T) {
	e := engine()
	r, err := e.Reserve([]string{"global", "global", "agent", "global"}, "hash", 4000)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Scopes) != 2 || e.Reserved("global") != 4000 {
		t.Fatalf("duplicate scopes double counted: %+v reserved %d", r, e.Reserved("global"))
	}
	if err := e.Settle(r.ID, 4000); err != nil {
		t.Fatal(err)
	}
	if e.Spent("global") != 4000 {
		t.Fatalf("spent %d, want 4000 counted once", e.Spent("global"))
	}
}

func TestDuplicateBudgetsKeepSmallerLimit(t *testing.T) {
	e := policy.NewEngine([]policy.Budget{
		{Scope: "global", LimitSats: 10000},
		{Scope: "global", LimitSats: 100},
		{Scope: "", LimitSats: 10000},
		{Scope: "bad", LimitSats: -5},
	})
	if _, err := e.Reserve([]string{"global"}, "hash", 101); err == nil {
		t.Fatal("duplicate scope must keep the smaller limit")
	}
	if _, err := e.Reserve([]string{"bad"}, "hash2", 1); err == nil {
		t.Fatal("negative limit scope must be dropped")
	}
	if _, err := policy.NewEngineChecked([]policy.Budget{
		{Scope: "global", LimitSats: 1}, {Scope: "global", LimitSats: 2},
	}); err == nil {
		t.Fatal("checked engine must refuse duplicates")
	}
	if _, err := policy.NewEngineChecked([]policy.Budget{{Scope: " ", LimitSats: 1}}); err == nil {
		t.Fatal("checked engine must refuse blank scope")
	}
	if _, err := policy.NewEngineChecked([]policy.Budget{{Scope: "g", LimitSats: -1}}); err == nil {
		t.Fatal("checked engine must refuse negative limit")
	}
}

func TestReserveRefusals(t *testing.T) {
	e := engine()
	cases := []struct {
		scopes []string
		hash   string
		amount int64
	}{
		{nil, "hash", 100},
		{[]string{""}, "hash", 100},
		{[]string{"global"}, "", 100},
		{[]string{"global"}, "hash", 0},
		{[]string{"global"}, "hash", -100},
		{[]string{"unknown"}, "hash", 100},
		{[]string{"agent"}, "hash", 5001},
		{[]string{"global", "agent"}, "hash", 6000},
	}
	for i, c := range cases {
		if _, err := e.Reserve(c.scopes, c.hash, c.amount); err == nil {
			t.Fatalf("case %d accepted", i)
		}
	}
	if e.Reserved("global") != 0 {
		t.Fatal("refused reservations must hold nothing")
	}
}

func TestReserveOverflowAmountRefused(t *testing.T) {
	e := policy.NewEngine([]policy.Budget{{Scope: "global", LimitSats: math.MaxInt64}})
	r, err := e.Reserve([]string{"global"}, "hash1", math.MaxInt64)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Reserve([]string{"global"}, "hash2", 1); err == nil {
		t.Fatal("one sat past a full ceiling budget must refuse, not wrap")
	}
	if err := e.Settle(r.ID, math.MaxInt64); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Reserve([]string{"global"}, "hash3", 1); err == nil {
		t.Fatal("spent ceiling must refuse further reserve")
	}
}

func TestReservationReplaySafety(t *testing.T) {
	e := engine()
	r, err := e.Reserve([]string{"global", "agent"}, "hash", 1000)
	if err != nil {
		t.Fatal(err)
	}
	replay, err := e.Reserve([]string{"agent", "global"}, "hash", 1000)
	if err != nil || replay.ID != r.ID {
		t.Fatalf("open replay = %+v err %v, want same reservation", replay, err)
	}
	if e.Reserved("global") != 1000 {
		t.Fatal("replay must not double reserve")
	}
	if _, err := e.Reserve([]string{"global", "agent"}, "hash", 999); err == nil {
		t.Fatal("replay with a different amount must refuse")
	}
	if _, err := e.Reserve([]string{"global"}, "hash", 1000); err == nil {
		t.Fatal("replay with different scopes must refuse")
	}
	if err := e.Settle(r.ID, 1000); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Reserve([]string{"global", "agent"}, "hash", 1000); err == nil {
		t.Fatal("settled quote replay must refuse so it can never pay twice")
	}
	r2, err := e.Reserve([]string{"global"}, "hash2", 100)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Release(r2.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Reserve([]string{"global"}, "hash2", 100); err == nil {
		t.Fatal("released quote replay must refuse")
	}
}

func TestStateMachineRefusals(t *testing.T) {
	e := engine()
	r, err := e.Reserve([]string{"global"}, "hash1", 1000)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Settle(r.ID, 1001); err == nil {
		t.Fatal("settle above reservation must refuse")
	}
	if err := e.Settle(r.ID, -1); err == nil {
		t.Fatal("negative settle must refuse")
	}
	if err := e.ReconcileSettle(r.ID, 1000); err == nil {
		t.Fatal("reconcile settle on open reservation must refuse")
	}
	if err := e.ReconcileRelease(r.ID); err == nil {
		t.Fatal("reconcile release on open reservation must refuse")
	}
	if err := e.Settle(r.ID, 900); err != nil {
		t.Fatal(err)
	}
	if err := e.Settle(r.ID, 900); err == nil {
		t.Fatal("double settle must refuse")
	}
	if err := e.Release(r.ID); err == nil {
		t.Fatal("release after settle must refuse")
	}
	r2, err := e.Reserve([]string{"global"}, "hash2", 100)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Release(r2.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.Release(r2.ID); err == nil {
		t.Fatal("double release must refuse")
	}
	if err := e.Settle(r2.ID, 100); err == nil {
		t.Fatal("settle after release must refuse")
	}
	if err := e.Settle("missing", 1); err == nil {
		t.Fatal("settle of unknown id must refuse")
	}
	if err := e.Release("missing"); err == nil {
		t.Fatal("release of unknown id must refuse")
	}
}

func TestKillSwitchAndExplicitClear(t *testing.T) {
	e := engine()
	e.Kill()
	if !e.Killed() {
		t.Fatal("kill must report on")
	}
	if _, err := e.Reserve([]string{"global"}, "hash", 100); err == nil {
		t.Fatal("reserve while killed must refuse")
	}
	e.ClearKill()
	if e.Killed() {
		t.Fatal("explicit clear must lift the kill")
	}
	if _, err := e.Reserve([]string{"global"}, "hash", 100); err != nil {
		t.Fatal(err)
	}
}

func TestSetBudgetGuards(t *testing.T) {
	e := engine()
	r, err := e.Reserve([]string{"global"}, "hash", 8000)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.SetBudget("global", 7999); err == nil {
		t.Fatal("limit below reserved must refuse")
	}
	if err := e.SetBudget("global", 8000); err != nil {
		t.Fatal(err)
	}
	if err := e.Settle(r.ID, 8000); err != nil {
		t.Fatal(err)
	}
	if err := e.SetBudget("global", 7999); err == nil {
		t.Fatal("limit below spent must refuse")
	}
	if err := e.SetBudget("new", 100); err != nil {
		t.Fatal(err)
	}
	if err := e.SetBudget("", 100); err == nil {
		t.Fatal("blank scope budget must refuse")
	}
	if err := e.SetBudget("new", -1); err == nil {
		t.Fatal("negative budget must refuse")
	}
}

func TestSnapshotRestartTurnsOpenIntoNeedsReconciliation(t *testing.T) {
	e := engine()
	open, err := e.Reserve([]string{"global", "agent"}, "openhash", 1000)
	if err != nil {
		t.Fatal(err)
	}
	done, err := e.Reserve([]string{"global"}, "donehash", 500)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Settle(done.ID, 500); err != nil {
		t.Fatal(err)
	}
	e.Kill()
	snap := e.Snapshot()

	restored := policy.NewEngine(nil)
	if err := restored.RestoreForRestart(snap); err != nil {
		t.Fatal(err)
	}
	if !restored.Killed() {
		t.Fatal("kill switch must survive restart")
	}
	pending := restored.NeedsReconciliation()
	if len(pending) != 1 || pending[0].ID != open.ID || !pending[0].NeedsReconciliation {
		t.Fatalf("needs reconciliation = %+v", pending)
	}
	if restored.Reserved("global") != 1000 || restored.Spent("global") != 500 {
		t.Fatal("restart must keep holds and spent totals")
	}
	if _, err := restored.Reserve([]string{"global", "agent"}, "openhash", 1000); err == nil {
		t.Fatal("uncertain reservation must never resume through replay")
	}
	if err := restored.Settle(open.ID, 1000); err == nil {
		t.Fatal("plain settle must refuse needs reconciliation")
	}
	if err := restored.Release(open.ID); err == nil {
		t.Fatal("plain release must refuse needs reconciliation")
	}
	restored.ClearKill()
	if err := restored.ReconcileSettle(open.ID, 990); err != nil {
		t.Fatal(err)
	}
	if restored.Spent("global") != 1490 || restored.Reserved("global") != 0 {
		t.Fatal("reconcile settle accounting wrong")
	}
	next, err := restored.Reserve([]string{"global"}, "newhash", 100)
	if err != nil {
		t.Fatal(err)
	}
	if next.ID == open.ID || next.ID == done.ID {
		t.Fatal("reservation ids must not repeat after restart")
	}
}

func TestRestoreExactKeepsOpenState(t *testing.T) {
	e := engine()
	r, err := e.Reserve([]string{"global"}, "hash", 100)
	if err != nil {
		t.Fatal(err)
	}
	other := policy.NewEngine(nil)
	if err := other.RestoreExact(e.Snapshot()); err != nil {
		t.Fatal(err)
	}
	got, ok := other.Reservation(r.ID)
	if !ok || got.State != policy.StateOpen {
		t.Fatalf("exact restore state %+v", got)
	}
}

func TestRestoreRefusesInvalidSnapshots(t *testing.T) {
	e := engine()
	if _, err := e.Reserve([]string{"global"}, "hash", 100); err != nil {
		t.Fatal(err)
	}
	base := e.Snapshot()
	cases := map[string]func(*policy.Snapshot){
		"duplicate budget": func(s *policy.Snapshot) {
			s.Budgets = append(s.Budgets, policy.Budget{Scope: "global", LimitSats: 1})
		},
		"negative spent":   func(s *policy.Snapshot) { s.Spent["global"] = -1 },
		"unknown spent":    func(s *policy.Snapshot) { s.Spent["ghost"] = 1 },
		"spent above cap":  func(s *policy.Snapshot) { s.Spent["global"] = 10001 },
		"spent no settle":  func(s *policy.Snapshot) { s.Spent["global"] = 1 },
		"duplicate id":     func(s *policy.Snapshot) { s.Reservations = append(s.Reservations, s.Reservations[0]) },
		"unknown scope":    func(s *policy.Snapshot) { s.Reservations[0].Scopes = []string{"ghost"} },
		"duplicate scopes": func(s *policy.Snapshot) { s.Reservations[0].Scopes = []string{"global", "global"} },
		"unknown state":    func(s *policy.Snapshot) { s.Reservations[0].State = "limbo" },
		"zero amount":      func(s *policy.Snapshot) { s.Reservations[0].AmountSats = 0 },
		"negative seq":     func(s *policy.Snapshot) { s.Seq = -1 },
	}
	for name, mutate := range cases {
		snap := base
		snap.Budgets = append([]policy.Budget(nil), base.Budgets...)
		snap.Spent = map[string]int64{}
		for k, v := range base.Spent {
			snap.Spent[k] = v
		}
		snap.Reservations = append([]policy.Reservation(nil), base.Reservations...)
		mutate(&snap)
		target := policy.NewEngine(nil)
		if err := target.RestoreForRestart(snap); err == nil {
			t.Fatalf("%s: invalid snapshot accepted", name)
		}
	}
}

func TestConcurrentReserveRaceNeverExceedsBudget(t *testing.T) {
	e := policy.NewEngine([]policy.Budget{{Scope: "global", LimitSats: 1000}})
	const workers = 64
	var wg sync.WaitGroup
	results := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			_, err := e.Reserve([]string{"global"}, fmt.Sprintf("hash%d", n), 100)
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
	if e.Reserved("global") != 1000 {
		t.Fatalf("reserved %d, want 1000", e.Reserved("global"))
	}
}

func TestConcurrentSameQuoteReserveIsOneReservation(t *testing.T) {
	e := engine()
	const workers = 32
	var wg sync.WaitGroup
	ids := make(chan string, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := e.Reserve([]string{"global"}, "samehash", 100)
			if err != nil {
				t.Error(err)
				return
			}
			ids <- r.ID
		}()
	}
	wg.Wait()
	close(ids)
	seen := map[string]bool{}
	for id := range ids {
		seen[id] = true
	}
	if len(seen) != 1 {
		t.Fatalf("distinct reservation ids %v, want one", seen)
	}
	if e.Reserved("global") != 100 {
		t.Fatalf("reserved %d, want 100 counted once", e.Reserved("global"))
	}
}
