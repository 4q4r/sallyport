package mcpserver

import (
	"testing"

	"github.com/4q4r/sallyport/internal/contract"
)

// BenchmarkPreflightPayload measures a warm preflight lookup, the measurement
// every page request repeats for its own page and for the reserve. The key is
// built the way the server builds it inside the loop, so key construction and
// lookup are both charged, and allocations are reported because a warm lookup
// must not allocate.
func BenchmarkPreflightPayload(b *testing.B) {
	cache := &syntheticPageCache{}
	ref := contract.ResultRef("results/bench")
	cursor := contract.Cursor("cursor-bench")
	const pageBytes = int64(4096)
	const wantPayload = int64(70000)
	key, cacheable := preflightPageKey(ref, cursor, pageBytes)
	if !cacheable {
		b.Fatal("benchmark key is not cacheable")
	}
	cache.recordPreflight(key, wantPayload)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		key, cacheable := preflightPageKey(ref, cursor, pageBytes)
		if !cacheable {
			b.Fatal("benchmark key is not cacheable")
		}
		payload, ok := cache.preflightPayload(key)
		if !ok || payload != wantPayload {
			b.Fatal("benchmark hit missed")
		}
	}
}
