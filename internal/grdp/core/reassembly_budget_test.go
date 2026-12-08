package core

import (
	"sync"
	"testing"
)

func TestReassemblyBudgetBoundsAndReleases(t *testing.T) {
	budget := NewReassemblyBudget(10)
	if !budget.TryReserve(10) {
		t.Fatal("exact budget reservation rejected")
	}
	if budget.TryReserve(1) {
		t.Fatal("reservation beyond budget accepted")
	}
	if !budget.Release(10) || budget.Used() != 0 {
		t.Fatalf("release left %d bytes reserved", budget.Used())
	}
	if budget.Release(1) {
		t.Fatal("release beyond outstanding reservations accepted")
	}
}

func TestReassemblyBudgetSerializesConcurrentReservations(t *testing.T) {
	const (
		limit       = 32
		reservation = 1
		attempts    = 128
	)
	budget := NewReassemblyBudget(limit)
	var (
		mu       sync.Mutex
		reserved uint64
		wg       sync.WaitGroup
	)
	for range attempts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !budget.TryReserve(reservation) {
				return
			}
			mu.Lock()
			reserved += reservation
			mu.Unlock()
		}()
	}
	wg.Wait()
	if got := budget.Used(); got != limit || reserved != limit {
		t.Fatalf("reserved=%d budget=%d, want %d", reserved, got, limit)
	}
	if !budget.Release(reserved) || budget.Used() != 0 {
		t.Fatalf("concurrent reservations left %d bytes after release", budget.Used())
	}
}
