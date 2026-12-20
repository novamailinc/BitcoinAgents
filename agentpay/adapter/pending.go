package adapter

import (
	"errors"
	"sync"
	"time"
)

// PendingStore holds parsed challenge material between quote and execute.
// One store per adapter instance. Entries expire, the store is bounded,
// and Take consumes an entry so one challenge can never pay twice.
type PendingStore[T any] struct {
	mu      sync.Mutex
	entries map[string]pendingEntry[T]
	max     int
	ttl     time.Duration
	now     func() time.Time
}

type pendingEntry[T any] struct {
	value   T
	expires time.Time
}

// NewPendingStore builds a store. Zero max or ttl take safe defaults.
func NewPendingStore[T any](max int, ttl time.Duration, now func() time.Time) *PendingStore[T] {
	if max <= 0 {
		max = 1024
	}
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	if now == nil {
		now = time.Now
	}
	return &PendingStore[T]{entries: map[string]pendingEntry[T]{}, max: max, ttl: ttl, now: now}
}

// Put stores one entry, evicting expired entries first. A full store of
// live entries refuses rather than silently dropping a payable challenge.
func (s *PendingStore[T]) Put(ref string, value T) error {
	if ref == "" {
		return errors.New("pending entry needs a reference")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for key, entry := range s.entries {
		if now.After(entry.expires) {
			delete(s.entries, key)
		}
	}
	if _, exists := s.entries[ref]; !exists && len(s.entries) >= s.max {
		return errors.New("pending challenge store full")
	}
	s.entries[ref] = pendingEntry[T]{value: value, expires: now.Add(s.ttl)}
	return nil
}

// Take returns and consumes one entry. Replay finds nothing.
func (s *PendingStore[T]) Take(ref string) (T, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.entries[ref]
	if !ok {
		var zero T
		return zero, false
	}
	delete(s.entries, ref)
	if s.now().After(entry.expires) {
		var zero T
		return zero, false
	}
	return entry.value, true
}

// Len reports live plus not yet evicted entries, for tests and health.
func (s *PendingStore[T]) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries)
}
