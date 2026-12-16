package mcpserver

// This file pins the internal invariant the preflight eviction relies on and
// therefore can only be compiled against the bounded implementation: the
// recency slice must stay an exact listing of the resident keys.

import (
	"fmt"
	"testing"

	"github.com/4q4r/sallyport/internal/contract"
)

// TestPreflightCacheOrderInvariant churns the window with mixed hits and
// inserts and checks after every step that the recency slice lists exactly the
// resident keys — same length, no duplicates, every entry present in the map —
// and that the window never exceeds its bound.
func TestPreflightCacheOrderInvariant(t *testing.T) {
	server := admissionTestServer(t, 4<<20, testLimits().Output.PageBytesDefault, testLimits().Output.PageBytesMax)
	cache := server.synthetic
	hits := preflightProbes(2)
	for step := 0; step < 100; step++ {
		probe := hits[step%len(hits)]
		if step%3 != 2 {
			probe = preflightProbe{
				ref:    contract.ResultRef(fmt.Sprintf("results/step-%03d", step)),
				cursor: contract.Cursor(fmt.Sprintf("cursor-%03d", step)),
				pageB:  4096 + int64(step),
			}
		}
		if _, err := server.preflightPagePayload(probe.ref, probe.cursor, probe.pageB); err != nil {
			t.Fatalf("step %d: preflightPagePayload: %v", step, err)
		}
		if problem := preflightOrderProblem(cache); problem != "" {
			t.Fatalf("step %d: %s", step, problem)
		}
	}
}

// preflightOrderProblem returns a description of the first recency/map
// inconsistency it finds, or the empty string when the two agree.
func preflightOrderProblem(cache *syntheticPageCache) string {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if len(cache.preflightOrder) != len(cache.preflight) {
		return fmt.Sprintf("order holds %d keys, map holds %d", len(cache.preflightOrder), len(cache.preflight))
	}
	if len(cache.preflightOrder) > syntheticCacheEntries {
		return fmt.Sprintf("order holds %d keys, cap is %d", len(cache.preflightOrder), syntheticCacheEntries)
	}
	seen := make(map[preflightKey]struct{}, len(cache.preflightOrder))
	for i, key := range cache.preflightOrder {
		if _, duplicate := seen[key]; duplicate {
			return fmt.Sprintf("order entry %d repeats a key", i)
		}
		seen[key] = struct{}{}
		if _, resident := cache.preflight[key]; !resident {
			return fmt.Sprintf("order entry %d is not in the map", i)
		}
	}
	return ""
}
