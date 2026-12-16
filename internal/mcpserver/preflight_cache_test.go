package mcpserver

// The preflight cache is a bounded least-recently-used window: sixteen distinct
// (ref, cursor, pageBytes) triples fit, a hit refreshes recency, and the coldest
// entry is the one a seventeenth triple evicts. These tests pin that policy
// through the server and the cache accessors only — never through the key type
// — so the same file compiles and runs against the unbounded BASE
// implementation, where the eviction assertions fail.

import (
	"fmt"
	"strings"
	"testing"

	"github.com/4q4r/sallyport/internal/contract"
)

// preflightProbe is one distinct preflight page a test can request.
type preflightProbe struct {
	ref    contract.ResultRef
	cursor contract.Cursor
	pageB  int64
}

// preflightProbes returns n distinct cacheable probes in a stable order.
func preflightProbes(n int) []preflightProbe {
	probes := make([]preflightProbe, 0, n)
	for i := 0; i < n; i++ {
		probes = append(probes, preflightProbe{
			ref:    contract.ResultRef(fmt.Sprintf("results/%02d", i)),
			cursor: contract.Cursor(fmt.Sprintf("cursor-%02d", i)),
			pageB:  4096 + int64(i),
		})
	}
	return probes
}

// preflightMatchesOracle measures one probe through the server and fails the
// test unless the payload is byte-identical to the from-scratch measurement.
func preflightMatchesOracle(t *testing.T, server *Server, probe preflightProbe) int64 {
	t.Helper()
	payload, err := server.preflightPagePayload(probe.ref, probe.cursor, probe.pageB)
	if err != nil {
		t.Fatalf("preflightPagePayload(%v): %v", probe, err)
	}
	want, err := oraclePreflightPayload(server, probe.ref, probe.cursor, probe.pageB)
	if err != nil {
		t.Fatalf("oracle preflight payload(%v): %v", probe, err)
	}
	if payload != want {
		t.Fatalf("preflight payload(%v) = %d, want oracle %d", probe, payload, want)
	}
	return payload
}

// preflightResident reports whether the cache still holds one probe. A resident
// key is a hit, so this also refreshes its recency.
func preflightResident(t *testing.T, server *Server, probe preflightProbe) bool {
	t.Helper()
	key, cacheable := preflightPageKey(probe.ref, probe.cursor, probe.pageB)
	if !cacheable {
		t.Fatalf("probe %v is unexpectedly uncacheable", probe)
	}
	_, ok := server.synthetic.preflightPayload(key)
	return ok
}

// TestPreflightCacheEvictsColdestTriple fills the window, adds one more triple
// and checks that the coldest entry — not the newest — is the one that makes
// room, that the evicted read still measures exactly the oracle payload, and
// that re-reading it re-caches it at the cost of the new coldest entry.
func TestPreflightCacheEvictsColdestTriple(t *testing.T) {
	server := admissionTestServer(t, 4<<20, testLimits().Output.PageBytesDefault, testLimits().Output.PageBytesMax)
	probes := preflightProbes(syntheticCacheEntries + 1)
	for _, probe := range probes[:syntheticCacheEntries] {
		preflightMatchesOracle(t, server, probe)
	}
	for i, probe := range probes[:syntheticCacheEntries] {
		if !preflightResident(t, server, probe) {
			t.Fatalf("triple %d is missing from a window with free room", i)
		}
	}

	newest := probes[syntheticCacheEntries]
	preflightMatchesOracle(t, server, newest)
	if preflightResident(t, server, probes[0]) {
		t.Fatalf("coldest triple survived a full window")
	}
	for i := 1; i < syntheticCacheEntries; i++ {
		if !preflightResident(t, server, probes[i]) {
			t.Fatalf("triple %d was evicted instead of the coldest", i)
		}
	}
	if !preflightResident(t, server, newest) {
		t.Fatalf("newest triple was not cached")
	}

	// Re-reading the evicted triple is a miss, so it measures the same pure
	// page again and caches it, evicting whatever is coldest now.
	preflightMatchesOracle(t, server, probes[0])
	if !preflightResident(t, server, probes[0]) {
		t.Fatalf("re-read triple was not re-cached")
	}
	if preflightResident(t, server, probes[1]) {
		t.Fatalf("re-cached triple did not evict the new coldest entry")
	}
	if !preflightResident(t, server, newest) {
		t.Fatalf("re-caching evicted the newest triple instead of the new coldest")
	}
}

// TestPreflightCacheHitRefreshesRecency proves the window is least-recently
// used, not first-in-first-out: a hit on the oldest triple must save it and
// push the eviction onto the next-coldest one.
func TestPreflightCacheHitRefreshesRecency(t *testing.T) {
	server := admissionTestServer(t, 4<<20, testLimits().Output.PageBytesDefault, testLimits().Output.PageBytesMax)
	probes := preflightProbes(syntheticCacheEntries + 1)
	for _, probe := range probes[:syntheticCacheEntries] {
		preflightMatchesOracle(t, server, probe)
	}
	preflightMatchesOracle(t, server, probes[0])

	preflightMatchesOracle(t, server, probes[syntheticCacheEntries])
	if !preflightResident(t, server, probes[0]) {
		t.Fatalf("a hit did not refresh the oldest triple's recency")
	}
	if preflightResident(t, server, probes[1]) {
		t.Fatalf("the next-coldest triple was not evicted")
	}
}

// TestPreflightCacheReRecordKeepsPayloadAndWindow re-records resident keys and
// checks that the stored payload is unchanged and that the window neither
// shrinks nor drops entries. The direct re-record at the end exercises the
// resident-key branch of recordPreflight itself, which production reaches only
// through two concurrent misses of the same key.
func TestPreflightCacheReRecordKeepsPayloadAndWindow(t *testing.T) {
	server := admissionTestServer(t, 4<<20, testLimits().Output.PageBytesDefault, testLimits().Output.PageBytesMax)
	probes := preflightProbes(syntheticCacheEntries)
	for _, probe := range probes {
		preflightMatchesOracle(t, server, probe)
	}
	for round := 0; round < 3; round++ {
		preflightMatchesOracle(t, server, probes[5])
	}
	for i, probe := range probes {
		if !preflightResident(t, server, probe) {
			t.Fatalf("triple %d was dropped by a re-record", i)
		}
	}

	// A re-record of a resident key must keep the stored measurement instead of
	// overwriting it. Record a deliberately wrong payload and check that the
	// cache still answers with the oracle value.
	probe := probes[5]
	key, cacheable := preflightPageKey(probe.ref, probe.cursor, probe.pageB)
	if !cacheable {
		t.Fatalf("resident probe %v is unexpectedly uncacheable", probe)
	}
	oracle, err := oraclePreflightPayload(server, probe.ref, probe.cursor, probe.pageB)
	if err != nil {
		t.Fatalf("oracle preflight payload(%v): %v", probe, err)
	}
	server.synthetic.recordPreflight(key, oracle+1)
	stored, ok := server.synthetic.preflightPayload(key)
	if !ok {
		t.Fatalf("re-record dropped the resident key")
	}
	if stored != oracle {
		t.Fatalf("re-record overwrote the stored payload: got %d, want %d", stored, oracle)
	}
	for i, probe := range probes {
		if !preflightResident(t, server, probe) {
			t.Fatalf("triple %d was evicted by a re-record", i)
		}
	}
}

// TestPreflightCacheOversizedKeyDoesNotEvict checks the observable consequences
// of an uncacheable key: preflightPageKey reports it uncacheable, both calls
// still return the oracle payload, and no resident entry is evicted. Whether a
// call was measured or served from the cache is not observable from payload
// equality, so this test asserts what the payloads show, not the code path that
// produced them.
func TestPreflightCacheOversizedKeyDoesNotEvict(t *testing.T) {
	server := admissionTestServer(t, 4<<20, testLimits().Output.PageBytesDefault, testLimits().Output.PageBytesMax)
	probes := preflightProbes(syntheticCacheEntries)
	for _, probe := range probes {
		preflightMatchesOracle(t, server, probe)
	}

	oversized := preflightProbe{
		ref:    contract.ResultRef("results/oversized"),
		cursor: contract.Cursor(strings.Repeat("c", syntheticCacheKeyCap)),
		pageB:  4096,
	}
	if _, cacheable := preflightPageKey(oversized.ref, oversized.cursor, oversized.pageB); cacheable {
		t.Fatalf("an oversized key was reported cacheable")
	}
	preflightMatchesOracle(t, server, oversized)
	preflightMatchesOracle(t, server, oversized)
	for i, probe := range probes {
		if !preflightResident(t, server, probe) {
			t.Fatalf("triple %d was evicted by an oversized key", i)
		}
	}
}
