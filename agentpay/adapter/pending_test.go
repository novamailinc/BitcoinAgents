package adapter

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestPendingSingleUseAndExpiry(t *testing.T) {
	now := time.Unix(1000, 0)
	store := NewPendingStore[string](4, time.Minute, func() time.Time { return now })
	if err := store.Put("a", "one"); err != nil {
		t.Fatal(err)
	}
	value, ok := store.Take("a")
	if !ok || value != "one" {
		t.Fatalf("take = %q %v", value, ok)
	}
	if _, ok := store.Take("a"); ok {
		t.Fatal("replay take succeeded")
	}
	if err := store.Put("b", "two"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	if _, ok := store.Take("b"); ok {
		t.Fatal("expired take succeeded")
	}
}

func TestPendingBoundedAndConcurrent(t *testing.T) {
	store := NewPendingStore[int](8, time.Hour, nil)
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_ = store.Put(fmt.Sprintf("ref-%d", i), i)
			_, _ = store.Take(fmt.Sprintf("ref-%d", i))
		}(i)
	}
	wg.Wait()
	if store.Len() > 8 {
		t.Fatalf("store grew past bound: %d", store.Len())
	}
	full := NewPendingStore[int](1, time.Hour, nil)
	if err := full.Put("x", 1); err != nil {
		t.Fatal(err)
	}
	if err := full.Put("y", 2); err == nil {
		t.Fatal("full store accepted second live entry")
	}
}
