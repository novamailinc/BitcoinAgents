// Package policy enforces budget before payment, never after.
package policy

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Budget is a spend ceiling in sats for one scope.
type Budget struct {
	Scope     string `json:"scope"` // global, agent id, task id, merchant
	LimitSats int64  `json:"limit_sats"`
}

// Reservation states. A reservation starts open, then settles or releases
// exactly once. After a restart an open reservation becomes needs
// reconciliation: the payment may or may not have executed, so nothing may
// resume it automatically and only an explicit operator decision through
// ReconcileSettle or ReconcileRelease can close it.
const (
	StateOpen                = "open"
	StateSettled             = "settled"
	StateReleased            = "released"
	StateNeedsReconciliation = "needs_reconciliation"
)

// Reservation holds budget between quote approval and settlement.
type Reservation struct {
	ID                  string   `json:"id"`
	Scope               string   `json:"scope"` // first scope, kept for compatibility
	Scopes              []string `json:"scopes"`
	QuoteHash           string   `json:"quote_hash"`
	AmountSats          int64    `json:"amount_sats"`
	SettledAmountSats   int64    `json:"settled_amount_sats,omitempty"`
	State               string   `json:"state"`
	Settled             bool     `json:"settled"`
	Released            bool     `json:"released"`
	NeedsReconciliation bool     `json:"needs_reconciliation,omitempty"`
}

func (r *Reservation) syncFlags() {
	r.Settled = r.State == StateSettled
	r.Released = r.State == StateReleased
	r.NeedsReconciliation = r.State == StateNeedsReconciliation
	if len(r.Scopes) > 0 {
		r.Scope = r.Scopes[0]
	}
}

func (r *Reservation) clone() Reservation {
	out := *r
	out.Scopes = append([]string(nil), r.Scopes...)
	return out
}

// Snapshot is the full durable policy state: budgets, spent totals,
// reservations, the kill switch, and the reservation sequence. The store
// package persists it atomically.
type Snapshot struct {
	Budgets      []Budget         `json:"budgets"`
	Spent        map[string]int64 `json:"spent"`
	Reservations []Reservation    `json:"reservations"`
	Killed       bool             `json:"killed"`
	Seq          int              `json:"seq"`
}

// Engine tracks budgets, reservations, spent totals, and the kill switch.
// All methods are safe for concurrent use.
type Engine struct {
	mu           sync.Mutex
	limits       map[string]int64
	spent        map[string]int64
	reserved     map[string]int64
	reservations map[string]*Reservation
	byQuote      map[string]string // quote hash to reservation id, idempotency
	killed       bool
	seq          int
}

// NewEngine builds an engine from budgets. Invalid entries (blank scope or
// negative limit) are dropped, which fails safe because reserving against a
// missing scope is refused. A duplicated scope keeps the smaller limit, so
// a configuration mistake can only tighten a budget, never loosen it. Use
// NewEngineChecked to refuse such input outright.
func NewEngine(budgets []Budget) *Engine {
	e := &Engine{
		limits:       map[string]int64{},
		spent:        map[string]int64{},
		reserved:     map[string]int64{},
		reservations: map[string]*Reservation{},
		byQuote:      map[string]string{},
	}
	for _, b := range budgets {
		if strings.TrimSpace(b.Scope) == "" || b.LimitSats < 0 {
			continue
		}
		if current, ok := e.limits[b.Scope]; !ok || b.LimitSats < current {
			e.limits[b.Scope] = b.LimitSats
		}
	}
	return e
}

// NewEngineChecked refuses blank scopes, negative limits, and duplicates.
func NewEngineChecked(budgets []Budget) (*Engine, error) {
	seen := map[string]bool{}
	for _, b := range budgets {
		if strings.TrimSpace(b.Scope) == "" {
			return nil, errors.New("budget scope must not be blank")
		}
		if b.LimitSats < 0 {
			return nil, fmt.Errorf("budget limit for scope %s must not be negative", b.Scope)
		}
		if seen[b.Scope] {
			return nil, fmt.Errorf("duplicate budget for scope %s", b.Scope)
		}
		seen[b.Scope] = true
	}
	return NewEngine(budgets), nil
}

// SetBudget adds or changes one scope limit. Lowering a limit below what is
// already spent plus reserved is refused, so existing commitments always
// stay covered.
func (e *Engine) SetBudget(scope string, limitSats int64) error {
	if strings.TrimSpace(scope) == "" || limitSats < 0 {
		return errors.New("budget needs a scope and a non negative limit")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.spent[scope] > limitSats || e.reserved[scope] > limitSats-e.spent[scope] {
		return fmt.Errorf("limit %d below committed spend for scope %s", limitSats, scope)
	}
	e.limits[scope] = limitSats
	return nil
}

// Budgets returns the configured budgets sorted by scope.
func (e *Engine) Budgets() []Budget {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.budgetsLocked()
}

func (e *Engine) budgetsLocked() []Budget {
	out := make([]Budget, 0, len(e.limits))
	for scope, limit := range e.limits {
		out = append(out, Budget{Scope: scope, LimitSats: limit})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Scope < out[j].Scope })
	return out
}

// Kill stops all new payments at once. Receipt reads continue.
// No automatic restart may resume payments after a kill.
func (e *Engine) Kill() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.killed = true
}

// ClearKill is the explicit operator action that lifts the kill switch.
// Nothing in this package or the store calls it automatically.
func (e *Engine) ClearKill() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.killed = false
}

func (e *Engine) Killed() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.killed
}

func dedupeScopes(scopes []string) ([]string, error) {
	seen := map[string]bool{}
	out := make([]string, 0, len(scopes))
	for _, scope := range scopes {
		if strings.TrimSpace(scope) == "" {
			return nil, errors.New("reservation scope must not be blank")
		}
		if seen[scope] {
			continue // one scope counts once, however often it is listed
		}
		seen[scope] = true
		out = append(out, scope)
	}
	if len(out) == 0 {
		return nil, errors.New("reservation needs at least one scope")
	}
	return out, nil
}

func sameScopes(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	set := map[string]bool{}
	for _, s := range a {
		set[s] = true
	}
	for _, s := range b {
		if !set[s] {
			return false
		}
	}
	return true
}

// Reserve holds amountSats against every scope. Replaying the same quote
// hash with the same scopes and amount while the reservation is still open
// returns that reservation, so a retry can never double reserve. A replay
// with different terms, or after the reservation settled, released, or
// entered needs reconciliation, is refused outright: a settled quote must
// never pay twice and an uncertain one must never resume on its own.
func (e *Engine) Reserve(scopes []string, quoteHash string, amountSats int64) (*Reservation, error) {
	if amountSats <= 0 || strings.TrimSpace(quoteHash) == "" {
		return nil, errors.New("reservation needs a quote hash and a positive amount")
	}
	unique, err := dedupeScopes(scopes)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.killed {
		return nil, errors.New("kill switch on, no new payments")
	}
	if id, ok := e.byQuote[quoteHash]; ok {
		existing := e.reservations[id]
		if existing.AmountSats != amountSats || !sameScopes(existing.Scopes, unique) {
			return nil, fmt.Errorf("quote hash %s already reserved with different terms", quoteHash)
		}
		if existing.State != StateOpen {
			return nil, fmt.Errorf("reservation %s is %s, replay refused", id, existing.State)
		}
		out := existing.clone()
		return &out, nil
	}
	for _, scope := range unique {
		limit, ok := e.limits[scope]
		if !ok {
			return nil, fmt.Errorf("no budget for scope %s", scope)
		}
		// Compare against remaining headroom so no sum can overflow.
		if e.spent[scope] > limit || e.reserved[scope] > limit-e.spent[scope] ||
			amountSats > limit-e.spent[scope]-e.reserved[scope] {
			return nil, fmt.Errorf("budget exceeded for scope %s", scope)
		}
	}
	e.seq++
	r := &Reservation{
		ID:         fmt.Sprintf("rsv-%d", e.seq),
		Scopes:     unique,
		QuoteHash:  quoteHash,
		AmountSats: amountSats,
		State:      StateOpen,
	}
	r.syncFlags()
	for _, scope := range unique {
		e.reserved[scope] += amountSats
	}
	e.reservations[r.ID] = r
	e.byQuote[quoteHash] = r.ID
	out := r.clone()
	return &out, nil
}

func (e *Engine) settleLocked(r *Reservation, trueTotalSats int64) error {
	if trueTotalSats < 0 || trueTotalSats > r.AmountSats {
		return fmt.Errorf("settle amount %d outside reservation %d", trueTotalSats, r.AmountSats)
	}
	for _, scope := range r.Scopes {
		e.reserved[scope] -= r.AmountSats
		e.spent[scope] += trueTotalSats
	}
	r.SettledAmountSats = trueTotalSats
	r.State = StateSettled
	r.syncFlags()
	return nil
}

func (e *Engine) releaseLocked(r *Reservation) {
	for _, scope := range r.Scopes {
		e.reserved[scope] -= r.AmountSats
	}
	r.State = StateReleased
	r.syncFlags()
}

// Settle charges the true total and releases the unused part. Only an open
// reservation can settle. Settling twice, settling after release, and
// settling a reservation that needs reconciliation are all refused.
func (e *Engine) Settle(id string, trueTotalSats int64) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	r, ok := e.reservations[id]
	if !ok {
		return fmt.Errorf("reservation %s not found", id)
	}
	if r.State != StateOpen {
		return fmt.Errorf("reservation %s is %s, settle refused", id, r.State)
	}
	return e.settleLocked(r, trueTotalSats)
}

// Release frees a reservation whose payment never executed. Only an open
// reservation can release.
func (e *Engine) Release(id string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	r, ok := e.reservations[id]
	if !ok {
		return fmt.Errorf("reservation %s not found", id)
	}
	if r.State != StateOpen {
		return fmt.Errorf("reservation %s is %s, release refused", id, r.State)
	}
	e.releaseLocked(r)
	return nil
}

// ReconcileSettle closes a needs reconciliation reservation after an
// operator has proven the payment executed at the given true total.
func (e *Engine) ReconcileSettle(id string, trueTotalSats int64) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	r, ok := e.reservations[id]
	if !ok {
		return fmt.Errorf("reservation %s not found", id)
	}
	if r.State != StateNeedsReconciliation {
		return fmt.Errorf("reservation %s is %s, reconcile settle refused", id, r.State)
	}
	return e.settleLocked(r, trueTotalSats)
}

// ReconcileRelease closes a needs reconciliation reservation after an
// operator has proven the payment never executed.
func (e *Engine) ReconcileRelease(id string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	r, ok := e.reservations[id]
	if !ok {
		return fmt.Errorf("reservation %s not found", id)
	}
	if r.State != StateNeedsReconciliation {
		return fmt.Errorf("reservation %s is %s, reconcile release refused", id, r.State)
	}
	e.releaseLocked(r)
	return nil
}

// Reservation returns a copy of one reservation by id.
func (e *Engine) Reservation(id string) (Reservation, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	r, ok := e.reservations[id]
	if !ok {
		return Reservation{}, false
	}
	return r.clone(), true
}

// NeedsReconciliation lists reservations awaiting an operator decision,
// sorted by id.
func (e *Engine) NeedsReconciliation() []Reservation {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []Reservation
	for _, r := range e.reservations {
		if r.State == StateNeedsReconciliation {
			out = append(out, r.clone())
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Spent reports settled spend for one scope.
func (e *Engine) Spent(scope string) int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.spent[scope]
}

// Reserved reports budget currently held by open and needs reconciliation
// reservations for one scope.
func (e *Engine) Reserved(scope string) int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.reserved[scope]
}

// Snapshot captures the full engine state for durable storage.
func (e *Engine) Snapshot() Snapshot {
	e.mu.Lock()
	defer e.mu.Unlock()
	snap := Snapshot{
		Budgets: e.budgetsLocked(),
		Spent:   map[string]int64{},
		Killed:  e.killed,
		Seq:     e.seq,
	}
	for scope, amount := range e.spent {
		snap.Spent[scope] = amount
	}
	for _, r := range e.reservations {
		snap.Reservations = append(snap.Reservations, r.clone())
	}
	sort.Slice(snap.Reservations, func(i, j int) bool {
		return snap.Reservations[i].ID < snap.Reservations[j].ID
	})
	return snap
}

// RestoreForRestart loads a snapshot after a process restart. Every open
// reservation becomes needs reconciliation and keeps holding its budget,
// because the payment behind it may or may not have executed. The kill
// switch restores exactly as persisted. Invalid snapshots are refused and
// the engine is left untouched.
func (e *Engine) RestoreForRestart(snap Snapshot) error {
	return e.restore(snap, true)
}

// RestoreExact loads a snapshot without the restart conversion. It exists
// for rolling back a mutation inside one process when the durable write
// failed. Restart recovery must use RestoreForRestart instead.
func (e *Engine) RestoreExact(snap Snapshot) error {
	return e.restore(snap, false)
}

func (e *Engine) restore(snap Snapshot, restart bool) error {
	limits := map[string]int64{}
	for _, b := range snap.Budgets {
		if strings.TrimSpace(b.Scope) == "" || b.LimitSats < 0 {
			return errors.New("snapshot holds an invalid budget")
		}
		if _, dup := limits[b.Scope]; dup {
			return fmt.Errorf("snapshot holds duplicate budget scope %s", b.Scope)
		}
		limits[b.Scope] = b.LimitSats
	}
	spent := map[string]int64{}
	for scope, amount := range snap.Spent {
		if amount < 0 {
			return fmt.Errorf("snapshot spent for scope %s is negative", scope)
		}
		if _, ok := limits[scope]; !ok {
			return fmt.Errorf("snapshot spent for unknown scope %s", scope)
		}
		spent[scope] = amount
	}
	reserved := map[string]int64{}
	settledSum := map[string]int64{}
	reservations := map[string]*Reservation{}
	byQuote := map[string]string{}
	seq := snap.Seq
	if seq < 0 {
		return errors.New("snapshot sequence is negative")
	}
	for _, record := range snap.Reservations {
		r := record.clone()
		if strings.TrimSpace(r.ID) == "" || strings.TrimSpace(r.QuoteHash) == "" || r.AmountSats <= 0 {
			return errors.New("snapshot holds an invalid reservation")
		}
		if _, dup := reservations[r.ID]; dup {
			return fmt.Errorf("snapshot holds duplicate reservation %s", r.ID)
		}
		if _, dup := byQuote[r.QuoteHash]; dup {
			return fmt.Errorf("snapshot holds duplicate quote hash %s", r.QuoteHash)
		}
		scopes, err := dedupeScopes(r.Scopes)
		if err != nil || len(scopes) != len(r.Scopes) {
			return fmt.Errorf("reservation %s holds invalid scopes", r.ID)
		}
		r.Scopes = scopes
		for _, scope := range scopes {
			if _, ok := limits[scope]; !ok {
				return fmt.Errorf("reservation %s names unknown scope %s", r.ID, scope)
			}
		}
		switch r.State {
		case StateOpen:
			if restart {
				r.State = StateNeedsReconciliation
			}
		case StateNeedsReconciliation:
		case StateSettled:
			if r.SettledAmountSats < 0 || r.SettledAmountSats > r.AmountSats {
				return fmt.Errorf("reservation %s settled amount outside reservation", r.ID)
			}
			for _, scope := range scopes {
				if r.SettledAmountSats > limits[scope]-settledSum[scope] {
					return fmt.Errorf("snapshot settled total exceeds budget for scope %s", scope)
				}
				settledSum[scope] += r.SettledAmountSats
			}
		case StateReleased:
		default:
			return fmt.Errorf("reservation %s holds unknown state %q", r.ID, r.State)
		}
		r.syncFlags()
		if r.State == StateOpen || r.State == StateNeedsReconciliation {
			for _, scope := range scopes {
				if r.AmountSats > limits[scope]-reserved[scope] {
					return fmt.Errorf("snapshot reservations exceed budget for scope %s", scope)
				}
				reserved[scope] += r.AmountSats
			}
		}
		if strings.HasPrefix(r.ID, "rsv-") {
			if n, err := strconv.Atoi(strings.TrimPrefix(r.ID, "rsv-")); err == nil && n > seq {
				seq = n
			}
		}
		reservations[r.ID] = &r
		byQuote[r.QuoteHash] = r.ID
	}
	for scope, limit := range limits {
		if spent[scope] > limit || reserved[scope] > limit-spent[scope] {
			return fmt.Errorf("snapshot committed spend exceeds budget for scope %s", scope)
		}
		// Spent only ever grows through settlement, so the two records
		// must agree exactly. A snapshot where they differ was tampered
		// with or torn, and either way it must not load.
		if spent[scope] != settledSum[scope] {
			return fmt.Errorf("snapshot spent for scope %s does not match settled reservations", scope)
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.limits = limits
	e.spent = spent
	e.reserved = reserved
	e.reservations = reservations
	e.byQuote = byQuote
	e.killed = snap.Killed
	e.seq = seq
	return nil
}
