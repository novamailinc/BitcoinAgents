// Package policy enforces budget before payment, never after.
package policy

import (
	"errors"
	"fmt"
	"sync"
)

// Budget is a spend ceiling in sats for one scope.
type Budget struct {
	Scope     string `json:"scope"` // global, agent id, task id, merchant
	LimitSats int64  `json:"limit_sats"`
}

// Reservation holds budget between quote approval and settlement.
type Reservation struct {
	ID         string `json:"id"`
	Scope      string `json:"scope"`
	QuoteHash  string `json:"quote_hash"`
	AmountSats int64  `json:"amount_sats"`
	Settled    bool   `json:"settled"`
	Released   bool   `json:"released"`
	scopes     []string
}

// Engine tracks budgets, reservations, spent totals, and the kill switch.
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

func NewEngine(budgets []Budget) *Engine {
	e := &Engine{
		limits:       map[string]int64{},
		spent:        map[string]int64{},
		reserved:     map[string]int64{},
		reservations: map[string]*Reservation{},
		byQuote:      map[string]string{},
	}
	for _, b := range budgets {
		e.limits[b.Scope] = b.LimitSats
	}
	return e
}

// Kill stops all new payments at once. Receipt reads continue.
// No automatic restart may resume payments after a kill.
func (e *Engine) Kill() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.killed = true
}

func (e *Engine) Killed() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.killed
}

// Reserve holds amountSats against every scope. The same quote hash always
// returns the same reservation, so a retry can never double reserve or pay.
func (e *Engine) Reserve(scopes []string, quoteHash string, amountSats int64) (*Reservation, error) {
	if amountSats <= 0 || quoteHash == "" || len(scopes) == 0 {
		return nil, errors.New("reservation needs scopes, quote hash, positive amount")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.killed {
		return nil, errors.New("kill switch on, no new payments")
	}
	if id, ok := e.byQuote[quoteHash]; ok {
		return e.reservations[id], nil
	}
	for _, scope := range scopes {
		limit, ok := e.limits[scope]
		if !ok {
			return nil, fmt.Errorf("no budget for scope %s", scope)
		}
		if e.spent[scope]+e.reserved[scope]+amountSats > limit {
			return nil, fmt.Errorf("budget exceeded for scope %s", scope)
		}
	}
	e.seq++
	r := &Reservation{
		ID:         fmt.Sprintf("rsv-%d", e.seq),
		Scope:      scopes[0],
		QuoteHash:  quoteHash,
		AmountSats: amountSats,
	}
	for _, scope := range scopes {
		e.reserved[scope] += amountSats
	}
	e.reservations[r.ID] = r
	e.byQuote[quoteHash] = r.ID
	r.scopes = append([]string(nil), scopes...)
	return r, nil
}

// Settle charges the true total and releases the unused part.
func (e *Engine) Settle(id string, trueTotalSats int64) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	r, ok := e.reservations[id]
	if !ok || r.Settled || r.Released {
		return fmt.Errorf("reservation %s not open", id)
	}
	if trueTotalSats < 0 || trueTotalSats > r.AmountSats {
		return fmt.Errorf("settle amount %d outside reservation %d", trueTotalSats, r.AmountSats)
	}
	for _, scope := range r.scopes {
		e.reserved[scope] -= r.AmountSats
		e.spent[scope] += trueTotalSats
	}
	r.Settled = true
	return nil
}

// Release frees a reservation whose payment never executed.
func (e *Engine) Release(id string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	r, ok := e.reservations[id]
	if !ok || r.Settled || r.Released {
		return fmt.Errorf("reservation %s not open", id)
	}
	for _, scope := range r.scopes {
		e.reserved[scope] -= r.AmountSats
	}
	r.Released = true
	return nil
}

// Spent reports settled spend for one scope.
func (e *Engine) Spent(scope string) int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.spent[scope]
}
