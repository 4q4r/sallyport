package core

import "sync"

// ReassemblyBudget accounts for bytes reserved by incomplete virtual-channel
// messages on one RDP connection.
type ReassemblyBudget struct {
	mu    sync.Mutex
	limit uint64
	used  uint64
}

// NewReassemblyBudget creates a connection-scoped byte budget.
func NewReassemblyBudget(limit uint64) *ReassemblyBudget {
	return &ReassemblyBudget{limit: limit}
}

// TryReserve reserves size bytes unless that would exceed the budget.
func (b *ReassemblyBudget) TryReserve(size uint64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.used > b.limit || size > b.limit-b.used {
		return false
	}
	b.used += size
	return true
}

// Release returns a prior reservation. It reports false if size exceeds the
// currently reserved amount, allowing callers to keep accounting failures loud.
func (b *ReassemblyBudget) Release(size uint64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if size > b.used {
		return false
	}
	b.used -= size
	return true
}

// Used reports the current reserved byte count.
func (b *ReassemblyBudget) Used() uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}
