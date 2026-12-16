package mcpserver

// This file closes the two test gaps the W13 Lease A review proved: a memo hit
// must keep the exact _meta the pre-change code always emitted, and the shared
// synthetic-page cache must survive concurrent use from principal clones.

import (
	"context"
	"encoding/json"
	"reflect"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/4q4r/sallyport/internal/contract"
)

// pageReadRequest builds the gated page read the meta tests drive through
// handle. It mirrors the admitted shape of TestPageRequestWithinTheExactBudget.
func pageReadRequest(t *testing.T) *mcp.CallToolRequest {
	t.Helper()
	requestID, err := jsonrpc.MakeID("p1")
	if err != nil {
		t.Fatalf("make request id: %v", err)
	}
	return &mcp.CallToolRequest{
		ID: requestID,
		Params: &mcp.CallToolParamsRaw{
			Name:      "rdp_output_read",
			Arguments: json.RawMessage(`{"result_ref":"` + testHandle + `","cursor":"c1","page_bytes":4096}`),
		},
	}
}

// TestMemoHitAnnotatesLikeAColdMeasurement pins M-1: a response whose payload
// came from the gate memo must carry the same _meta[mcp.MetaKeyServerInfo] the
// old always-measure path stamped. Without the explicit annotation a memo hit
// returned the result untouched, and the SDK adds serverInfo only for
// 2026-07-28 sessions, so a legacy client lost the member the pre-change code
// always sent.
func TestMemoHitAnnotatesLikeAColdMeasurement(t *testing.T) {
	server := pageServer(t, 60000, 4096, 16384)
	backend := server.deps.Results.(*exactPageResults)
	// The outer memo proves the handler consumed the gate's measurement: the
	// test fails loudly instead of silently exercising the miss path if the
	// gate recorded nothing equal to the returned value.
	ctx := withMeasureMemo(context.Background())
	result, err := server.handle(ctx, pageReadRequest(t))
	if err != nil {
		t.Fatalf("handle page: %v", err)
	}
	if result.IsError {
		t.Fatalf("page inside the budget was rejected: %v", result.Content)
	}
	if backend.reads.Load() != 1 {
		t.Fatalf("page store reads = %d, want 1", backend.reads.Load())
	}
	if _, hit := measureMemoFrom(ctx).payloadFor(result.StructuredContent); !hit {
		t.Fatal("the gate recorded no equal value: the handler re-measured, so this test does not cover the memo-hit branch")
	}
	got := result.GetMeta()
	info, ok := got[mcp.MetaKeyServerInfo]
	if !ok {
		t.Fatalf("memo-hit result carries no %s: %v", mcp.MetaKeyServerInfo, got)
	}
	if !reflect.DeepEqual(info, server.impl) {
		t.Fatalf("memo-hit serverInfo = %#v, want %#v", info, server.impl)
	}
	// A cold measurement of the same structured content is the pre-change
	// reference: measureResult stamps the same member before serializing.
	cold, err := successResult(result.StructuredContent)
	if err != nil {
		t.Fatalf("rebuild cold result: %v", err)
	}
	if _, err := server.measureResult(cold); err != nil {
		t.Fatalf("cold measurement: %v", err)
	}
	if !reflect.DeepEqual(cold.GetMeta(), got) {
		t.Fatalf("memo-hit _meta %#v differs from a cold measurement %#v", got, cold.GetMeta())
	}
}

// TestMemoHitServerInfoReachesLegacyAndModernSessions drives the same gated
// page read through a real in-memory session for both protocol generations.
// The legacy session is the regression case: the SDK never adds serverInfo
// there, so only the handler annotation can keep the member. The modern
// session proves the explicit annotation matches, not duplicates, the SDK's
// own stamp.
func TestMemoHitServerInfoReachesLegacyAndModernSessions(t *testing.T) {
	for _, version := range []string{"2026-07-28", "2025-11-25"} {
		t.Run(version, func(t *testing.T) {
			server := pageServer(t, 60000, 4096, 16384)
			ctx := context.Background()
			serverTransport, clientTransport := mcp.NewInMemoryTransports()
			if _, err := server.mcp.Connect(ctx, serverTransport, nil); err != nil {
				t.Fatalf("connect server: %v", err)
			}
			client := mcp.NewClient(&mcp.Implementation{Name: "meta-test", Version: "1"}, nil)
			session, err := client.Connect(ctx, clientTransport, &mcp.ClientSessionOptions{ProtocolVersion: version})
			if err != nil {
				t.Fatalf("connect %s client: %v", version, err)
			}
			t.Cleanup(func() { _ = session.Close() })
			result, err := session.CallTool(ctx, &mcp.CallToolParams{
				Name: "rdp_output_read",
				Arguments: map[string]any{
					"result_ref": testHandle,
					"cursor":     "c1",
					"page_bytes": int64(4096),
				},
			})
			if err != nil {
				t.Fatalf("call page over %s: %v", version, err)
			}
			if result.IsError {
				t.Fatalf("page inside the budget was rejected over %s: %v", version, result.Content)
			}
			info, ok := result.GetMeta()[mcp.MetaKeyServerInfo]
			if !ok {
				t.Fatalf("%s session lost %s: %#v", version, mcp.MetaKeyServerInfo, result.GetMeta())
			}
			want := map[string]any{"name": server.impl.Name, "version": server.impl.Version}
			if !reflect.DeepEqual(info, want) {
				t.Fatalf("%s session serverInfo = %#v, want %#v", version, info, want)
			}
		})
	}
}

// TestSyntheticCacheSharedAcrossPrincipalClones pins m-2: the pointer field is
// shared by transport.go's principal clones (clone := *s), and both maps are
// exercised concurrently with identical and distinct keys. Equal keys must
// return the oracle payload measured from scratch; the whole test runs under
// -race, so an unguarded map access fails here instead of in production.
func TestSyntheticCacheSharedAcrossPrincipalClones(t *testing.T) {
	server := admissionTestServer(t, testLimits().Output.MaxResponseBytes, 4096, 16384)
	cloneA := *server
	cloneB := *server
	if cloneA.synthetic != cloneB.synthetic {
		t.Fatal("principal clones do not share the synthetic cache")
	}
	sizes := []int64{4096, 65536}
	refs := []contract.ResultRef{testHandle, "fedcba9876543210fedcba9876543210"}
	cursors := []contract.Cursor{"c1", "c2"}
	wantAdmission := make(map[int64]int64, len(sizes))
	for _, size := range sizes {
		payload, err := oracleAdmissionPagePayload(server, size)
		if err != nil {
			t.Fatalf("oracle admission payload for %d: %v", size, err)
		}
		wantAdmission[size] = payload
	}
	type preflightCase struct {
		ref    contract.ResultRef
		cursor contract.Cursor
		size   int64
	}
	var cases []preflightCase
	wantPreflight := make(map[preflightKey]int64)
	for i, size := range sizes {
		ref, cursor := refs[i], cursors[i]
		payload, err := oraclePreflightPayload(server, ref, cursor, size)
		if err != nil {
			t.Fatalf("oracle preflight payload for %s/%s/%d: %v", ref, cursor, size, err)
		}
		cases = append(cases, preflightCase{ref: ref, cursor: cursor, size: size})
		key, cacheable := preflightPageKey(ref, cursor, size)
		if !cacheable {
			t.Fatalf("oracle key for %s/%s/%d is not cacheable", ref, cursor, size)
		}
		wantPreflight[key] = payload
	}
	var wg sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		srv := &cloneA
		if worker%2 == 1 {
			srv = &cloneB
		}
		tc := cases[worker%len(cases)]
		wg.Add(1)
		go func(srv *Server, tc preflightCase) {
			defer wg.Done()
			for i := 0; i < 64; i++ {
				admitted, err := srv.minimumPagePayload(tc.size)
				if err != nil {
					t.Errorf("minimumPagePayload(%d): %v", tc.size, err)
					return
				}
				if admitted != wantAdmission[tc.size] {
					t.Errorf("minimumPagePayload(%d) = %d, want oracle %d", tc.size, admitted, wantAdmission[tc.size])
					return
				}
				preflight, err := srv.preflightPagePayload(tc.ref, tc.cursor, tc.size)
				if err != nil {
					t.Errorf("preflightPagePayload(%s, %s, %d): %v", tc.ref, tc.cursor, tc.size, err)
					return
				}
				key, _ := preflightPageKey(tc.ref, tc.cursor, tc.size)
				if preflight != wantPreflight[key] {
					t.Errorf("preflightPagePayload(%v) = %d, want oracle %d", key, preflight, wantPreflight[key])
					return
				}
			}
		}(srv, tc)
	}
	wg.Wait()
	if t.Failed() {
		return
	}
	// Both maps are warm after the concurrent run, and both clones read the
	// same cached values for the same keys.
	for _, size := range sizes {
		cached, ok := cloneB.synthetic.admissionPayload(size)
		if !ok {
			t.Fatalf("admission cache missed %d after the concurrent run", size)
		}
		if cached != wantAdmission[size] {
			t.Fatalf("cached admission payload for %d = %d, want %d", size, cached, wantAdmission[size])
		}
	}
	for key, want := range wantPreflight {
		cached, ok := cloneB.synthetic.preflightPayload(key)
		if !ok {
			t.Fatalf("preflight cache missed %v after the concurrent run", key)
		}
		if cached != want {
			t.Fatalf("cached preflight payload for %v = %d, want %d", key, cached, want)
		}
	}
}
