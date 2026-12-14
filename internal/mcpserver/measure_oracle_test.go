package mcpserver

// This file pins the W13 response-measurement change to the code it replaced.
// Every oracle* function below is a verbatim replica of the pre-change
// computation: the old minimumSuccessBytes built and measured a synthetic page
// on every call, the old preflightPageSize did the same for the worst-case
// page, and the old handle always re-serialized the final result. The replicas
// stay test-local on purpose; production keeps one computation, not two.
//
// The equality claim under test is byte equality, not similarity: for every
// input in the corpus the cached and memoized paths must produce exactly the
// payload the old marshalWire-based code produced, so budget admission and
// rejection can never differ between the two implementations.

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/4q4r/sallyport/internal/contract"
)

// oracleSuccessWireBytes is the pre-change successWireBytes: it always measures
// the result from scratch.
func oracleSuccessWireBytes(s *Server, id jsonrpc.ID, result *mcp.CallToolResult) (int64, error) {
	payload, err := s.measureResult(result)
	if err != nil {
		return 0, err
	}
	envelope, exact := responseEnvelopeBytes(id)
	if !exact {
		envelope = envelopeReserveBytes
	}
	return payload + envelope, nil
}

// oracleMinimumSuccessBytes is the pre-change minimumSuccessBytes, verbatim.
func oracleMinimumSuccessBytes(s *Server, request *jsonrpc.Request) (int64, error) {
	if request.Method == "tools/list" {
		return s.catalogueWireBytes(request.ID)
	}
	var result *mcp.CallToolResult
	var err error
	if request.Method == "tools/call" {
		pageBytes := s.successfulPageBytes(request)
		page := contract.Page{
			PageBytes:  pageBytes,
			Data:       make([]byte, pageBytes),
			NextCursor: contract.Cursor(strings.Repeat("A", 192)),
			Ack:        contract.PageAck{Cursor: contract.Cursor(strings.Repeat("A", 192))},
		}
		result, err = successResult(page)
	} else {
		result, err = successResult(struct{}{})
	}
	if err != nil {
		return 0, err
	}
	return oracleSuccessWireBytes(s, request.ID, result)
}

// oracleAdmissionPagePayload is the pre-change measurement of the admission
// reserve page for one explicit page size: the verbatim old block, with the
// page size substituted directly instead of through successfulPageBytes.
func oracleAdmissionPagePayload(s *Server, pageBytes int64) (int64, error) {
	page := contract.Page{
		PageBytes:  pageBytes,
		Data:       make([]byte, pageBytes),
		NextCursor: contract.Cursor(strings.Repeat("A", 192)),
		Ack:        contract.PageAck{Cursor: contract.Cursor(strings.Repeat("A", 192))},
	}
	result, err := successResult(page)
	if err != nil {
		return 0, err
	}
	return s.measureResult(result)
}

// oraclePreflightPayload is the pre-change preflightPageSize measurement,
// verbatim: the same worst-case page through receiptResult and measureResult.
func oraclePreflightPayload(s *Server, ref contract.ResultRef, cursor contract.Cursor, pageBytes int64) (int64, error) {
	worst := contract.Page{
		Ref:        ref,
		Cursor:     cursor,
		PageBytes:  pageBytes,
		Data:       make([]byte, pageBytes),
		NextCursor: contract.Cursor(repeatASCII('!', 192)),
		Ack:        contract.PageAck{Cursor: contract.Cursor(repeatASCII('!', 192))},
	}
	result, err := receiptResult("output_page", worst)
	if err != nil {
		return 0, err
	}
	return s.measureResult(result)
}

// oracleGatePayload is the pre-change budgetWithEnvelope measurement, verbatim.
func oracleGatePayload(s *Server, kind contract.ReceiptKind, candidate any) (int64, error) {
	result, err := receiptResult(kind, candidate)
	if err != nil {
		return 0, err
	}
	return s.measureResult(result)
}

// pageSizeCorpus is the page-size corpus the change must reproduce exactly.
func pageSizeCorpus() []int64 {
	return []int64{0, 1, 2, 3, 4, 5, 4095, 4096, 4097, 65535, 65536, 1048576}
}

// pageCorpus is the response-value corpus: every page size, cursors absent and
// full length, Ack absent and present, and HTML/multibyte text in the fields
// marshalWire serializes without HTML escaping.
func pageCorpus() []contract.Page {
	block := contract.BlockSpec{Index: 0, Kind: contract.BlockKind("text"), Stream: "stdout", MIME: "text/plain"}
	var pages []contract.Page
	for _, size := range pageSizeCorpus() {
		pages = append(pages, contract.Page{
			Ref:       testHandle,
			PageBytes: size,
			Data:      bytes.Repeat([]byte{0xa5}, int(size)),
			Block:     block,
			EOF:       true,
			Integrity: contract.Integrity("ok"),
		})
	}
	cursor := contract.Cursor(strings.Repeat("c", 192))
	next := contract.Cursor(strings.Repeat("n", 192))
	pages = append(pages,
		contract.Page{
			Ref:        testHandle,
			Cursor:     cursor,
			PageBytes:  2,
			Data:       []byte("hi"),
			Block:      block,
			NextCursor: next,
			Integrity:  contract.Integrity("ok"),
			Ack:        contract.PageAck{Cursor: next},
		},
		contract.Page{
			Ref:        contract.ResultRef("ref<&>ёж"),
			Cursor:     contract.Cursor("курсор"),
			PageBytes:  3,
			Data:       []byte("<&>"),
			Block:      block,
			NextCursor: contract.Cursor("next<&>"),
			Integrity:  contract.Integrity("ok"),
			Ack:        contract.PageAck{Cursor: contract.Cursor("ack<&>")},
		},
	)
	return pages
}

// TestMinimumSuccessReserveMatchesOracle proves the cached admission reserve is
// byte-identical to the old per-request measurement, cold (first measurement)
// and warm (cache hit), for every page size.
func TestMinimumSuccessReserveMatchesOracle(t *testing.T) {
	server := admissionTestServer(t, 4<<20, testLimits().Output.PageBytesDefault, testLimits().Output.PageBytesMax)
	for _, size := range pageSizeCorpus() {
		want, err := oracleAdmissionPagePayload(server, size)
		if err != nil {
			t.Fatalf("page size %d: oracle measurement: %v", size, err)
		}
		cold, err := server.minimumPagePayload(size)
		if err != nil {
			t.Fatalf("page size %d: cold measurement: %v", size, err)
		}
		warm, err := server.minimumPagePayload(size)
		if err != nil {
			t.Fatalf("page size %d: warm measurement: %v", size, err)
		}
		if cold != want || warm != want {
			t.Fatalf("page size %d: cached payloads cold=%d warm=%d, oracle=%d", size, cold, warm, want)
		}
	}
}

// TestMinimumSuccessBytesMatchesOracle covers the whole admission-reserve entry
// point with real requests: page-reading calls across the size corpus, the
// tools/list catalogue, and the generic success path. Each case is measured
// cold and warm.
func TestMinimumSuccessBytesMatchesOracle(t *testing.T) {
	server := admissionTestServer(t, 4<<20, testLimits().Output.PageBytesDefault, testLimits().Output.PageBytesMax)
	id, err := jsonrpc.MakeID("admit-1")
	if err != nil {
		t.Fatalf("make id: %v", err)
	}
	requests := []*jsonrpc.Request{
		{ID: id, Method: "tools/list"},
		{ID: id, Method: "prompts/get", Params: json.RawMessage(`{"name":"x"}`)},
	}
	for _, size := range pageSizeCorpus() {
		args, err := json.Marshal(map[string]any{"result_ref": testHandle, "cursor": "c1", "page_bytes": size})
		if err != nil {
			t.Fatalf("marshal args: %v", err)
		}
		params, err := json.Marshal(map[string]any{"name": "rdp_output_read", "arguments": json.RawMessage(args)})
		if err != nil {
			t.Fatalf("marshal params: %v", err)
		}
		requests = append(requests, &jsonrpc.Request{ID: id, Method: "tools/call", Params: params})
	}
	for index, request := range requests {
		want, err := oracleMinimumSuccessBytes(server, request)
		if err != nil {
			t.Fatalf("request %d: oracle: %v", index, err)
		}
		cold, err := server.minimumSuccessBytes(request)
		if err != nil {
			t.Fatalf("request %d: cold: %v", index, err)
		}
		warm, err := server.minimumSuccessBytes(request)
		if err != nil {
			t.Fatalf("request %d: warm: %v", index, err)
		}
		if cold != want || warm != want {
			t.Fatalf("request %d: reserves cold=%d warm=%d, oracle=%d", index, cold, warm, want)
		}
	}
}

// TestPagePreflightMatchesOracle proves the cached preflight payload is
// byte-identical to the old per-read measurement for every page shape in the
// corpus, that the cache key cannot collide across adversarial ref/cursor
// splits, and that the accept/reject decision equals the old fitsWire decision
// for every envelope around the boundary.
func TestPagePreflightMatchesOracle(t *testing.T) {
	server := admissionTestServer(t, 4<<20, testLimits().Output.PageBytesDefault, testLimits().Output.PageBytesMax)
	type preflightCase struct {
		ref    contract.ResultRef
		cursor contract.Cursor
		pageB  int64
	}
	cases := []preflightCase{
		{"", "", 0},
		{testHandle, "", 1},
		{testHandle, "c1", 2},
		{testHandle, contract.Cursor(strings.Repeat("c", 192)), 4097},
		{testHandle, contract.Cursor(strings.Repeat("c", 192)), 65536},
		{"ref<&>ёж", "курсор", 4096},
		{"a9:zz", "x", 5},                                      // naive ref+cursor concatenation collides with...
		{"a", "9:zzx", 5},                                      // ...this pair; the length-prefixed key must not.
		{contract.ResultRef(strings.Repeat("r", 5000)), "", 7}, // key above the cache cap.
	}
	for _, testCase := range cases {
		want, err := oraclePreflightPayload(server, testCase.ref, testCase.cursor, testCase.pageB)
		if err != nil {
			t.Fatalf("case %+v: oracle: %v", testCase, err)
		}
		cold, err := server.preflightPagePayload(testCase.ref, testCase.cursor, testCase.pageB)
		if err != nil {
			t.Fatalf("case %+v: cold: %v", testCase, err)
		}
		warm, err := server.preflightPagePayload(testCase.ref, testCase.cursor, testCase.pageB)
		if err != nil {
			t.Fatalf("case %+v: warm: %v", testCase, err)
		}
		if cold != want || warm != want {
			t.Fatalf("case %+v: payloads cold=%d warm=%d, oracle=%d", testCase, cold, warm, want)
		}
		for _, envelope := range []int64{0, 100, want - 1, want, want + 1, envelopeReserveBytes, 4 << 20} {
			ctx := withResponseEnvelope(context.Background(), envelope)
			decision := server.preflightPageSize(ctx, testCase.ref, testCase.cursor, testCase.pageB)
			wantFit := envelope >= 0 && fitsWire(want, envelope, server.limits.Output.MaxResponseBytes)
			if (decision == nil) != wantFit {
				t.Fatalf("case %+v envelope %d: decision %v, oracle fits=%v", testCase, envelope, decision, wantFit)
			}
		}
	}
}

// TestGateRecordsTheExactMeasurement proves the effect gate reports to the
// request memo exactly the payload the old code measured, that the memo lookup
// reproduces the fresh measurement of the final result, and that a value the
// gate did not measure never produces a memo hit.
func TestGateRecordsTheExactMeasurement(t *testing.T) {
	server := admissionTestServer(t, 4<<20, testLimits().Output.PageBytesDefault, testLimits().Output.PageBytesMax)
	envelope := int64(321)
	for _, page := range pageCorpus() {
		want, err := oracleGatePayload(server, "output_page", page)
		if err != nil {
			t.Fatalf("oracle gate: %v", err)
		}
		ctx := withResponseEnvelope(context.Background(), envelope)
		ctx = withMeasureMemo(ctx)
		call := server.call(ctx)
		if err := call.BeforeEffect("output_page", page); err != nil {
			t.Fatalf("gate rejected a page inside the budget: %v", err)
		}
		// The manager returns the page; the adapter builds the tool result from it.
		result, err := successResult(page)
		if err != nil {
			t.Fatalf("success result: %v", err)
		}
		fresh, err := server.measureResult(result)
		if err != nil {
			t.Fatalf("fresh measurement: %v", err)
		}
		if fresh != want {
			t.Fatalf("fresh measurement %d differs from the oracle gate %d", fresh, want)
		}
		memoized, ok := measureMemoFrom(ctx).payloadFor(result.StructuredContent)
		if !ok || memoized != want {
			t.Fatalf("memo payload %d hit=%v, want the gate payload %d", memoized, ok, want)
		}
		changed := page
		changed.Cursor = page.Cursor + "x"
		changedResult, err := successResult(changed)
		if err != nil {
			t.Fatalf("changed success result: %v", err)
		}
		if _, ok := measureMemoFrom(ctx).payloadFor(changedResult.StructuredContent); ok {
			t.Fatal("memo matched a value the gate never measured")
		}
	}
}

// TestGateDecisionEqualsOracleAroundTheBoundary proves acceptance and rejection
// are identical to the old gate for envelopes on both sides of the exact
// boundary of the measured payload.
func TestGateDecisionEqualsOracleAroundTheBoundary(t *testing.T) {
	server := admissionTestServer(t, 4<<20, testLimits().Output.PageBytesDefault, testLimits().Output.PageBytesMax)
	page := pageCorpus()[len(pageCorpus())-1]
	want, err := oracleGatePayload(server, "output_page", page)
	if err != nil {
		t.Fatalf("oracle gate: %v", err)
	}
	limit := server.limits.Output.MaxResponseBytes
	for _, envelope := range []int64{0, 1, envelopeReserveBytes, limit - want - 1, limit - want, limit - want + 1, limit} {
		if envelope < 0 {
			continue
		}
		ctx := withResponseEnvelope(context.Background(), envelope)
		ctx = withMeasureMemo(ctx)
		decision := server.call(ctx).BeforeEffect("output_page", page)
		wantFit := fitsWire(want, envelope, limit)
		if (decision == nil) != wantFit {
			t.Fatalf("envelope %d: gate decision %v, oracle fits=%v", envelope, decision, wantFit)
		}
	}
}

// TestMemoMissKeepsFreshMeasurementForUnGatedShapes proves responses the gate
// never measures keep the exact old behaviour: inline replies with HTML and
// multibyte text, and fault results, are measured fresh and never satisfy a
// memo lookup.
func TestMemoMissKeepsFreshMeasurementForUnGatedShapes(t *testing.T) {
	server := admissionTestServer(t, 4<<20, testLimits().Output.PageBytesDefault, testLimits().Output.PageBytesMax)
	replies := []contract.RDPReply{
		{Inline: []contract.InlineBlock{{Kind: contract.BlockKind("text"), Text: "a<b>&c ёжик", MIME: "text/plain"}}},
		{Inline: []contract.InlineBlock{
			{Kind: contract.BlockKind("text"), Text: "first <&>", MIME: "text/plain"},
			{Kind: contract.BlockKind("binary"), Text: "0x00", MIME: "application/octet-stream"},
		}},
	}
	ctx := withMeasureMemo(context.Background())
	memo := measureMemoFrom(ctx)
	for index, reply := range replies {
		result, err := successResult(reply)
		if err != nil {
			t.Fatalf("reply %d: success result: %v", index, err)
		}
		if _, err := server.measureResult(result); err != nil {
			t.Fatalf("reply %d: measurement: %v", index, err)
		}
		if _, ok := memo.payloadFor(result.StructuredContent); ok {
			t.Fatalf("reply %d: memo matched a reply that never passed a gate", index)
		}
	}
	faults := []*mcp.CallToolResult{
		faultResult(&contract.Fault{Code: "response_budget"}),
		faultResult(&contract.Fault{Code: "invalid_argument", Field: "name"}),
	}
	pendingAck, err := receiptResult("page_pending_ack", contract.PageAck{Cursor: "c9"})
	if err != nil {
		t.Fatalf("page_pending_ack receipt: %v", err)
	}
	faults = append(faults, pendingAck)
	for index, result := range faults {
		if !result.IsError {
			t.Fatalf("fault %d: not an error result", index)
		}
		if _, err := server.measureResult(result); err != nil {
			t.Fatalf("fault %d: measurement: %v", index, err)
		}
		if _, ok := memo.payloadFor(result.StructuredContent); ok {
			t.Fatalf("fault %d: memo matched a fault result", index)
		}
	}
	// A page_pending_ack gate candidate projects to a fault shape, so it must
	// not seed the memo either.
	call := server.call(ctx)
	if err := call.BeforeEffect("page_pending_ack", contract.PageAck{Cursor: "c9"}); err != nil {
		t.Fatalf("page_pending_ack gate: %v", err)
	}
	if memo.gatedCount() != 0 {
		t.Fatalf("page_pending_ack gate recorded %d memo entries, want 0", memo.gatedCount())
	}
}

// TestHandleConsumesTheMemo proves handle reports the recorded payload instead
// of measuring again, in both directions: a seeded payload above the budget
// rejects a response the true bytes would admit, and a seeded payload below it
// admits a response the true bytes would reject.
func TestHandleConsumesTheMemo(t *testing.T) {
	warm := admissionTestServer(t, 4<<20, testLimits().Output.PageBytesDefault, testLimits().Output.PageBytesMax)
	request := func(id string) *mcp.CallToolRequest {
		requestID, err := jsonrpc.MakeID(id)
		if err != nil {
			t.Fatalf("make id %q: %v", id, err)
		}
		return &mcp.CallToolRequest{
			ID: requestID,
			Params: &mcp.CallToolParamsRaw{
				Name:      "ssh_connections",
				Arguments: json.RawMessage(`{}`),
			},
		}
	}
	baseline, err := warm.handle(context.Background(), request("mention-1"))
	if err != nil {
		t.Fatalf("baseline handle: %v", err)
	}
	if baseline.IsError {
		t.Fatalf("baseline handle failed: %v", baseline.Content)
	}
	value := baseline.StructuredContent
	truePayload, err := warm.measureResult(baseline)
	if err != nil {
		t.Fatalf("baseline measurement: %v", err)
	}

	// Direction 1: seeded payload above the budget rejects what the true bytes admit.
	ctx := withMeasureMemo(context.Background())
	measureMemoFrom(ctx).record(value, warm.limits.Output.MaxResponseBytes+1)
	poisoned, err := warm.handle(ctx, request("mention-2"))
	if err != nil {
		t.Fatalf("poisoned handle: %v", err)
	}
	if !poisoned.IsError {
		t.Fatal("handle ignored the seeded oversized payload and returned success")
	}
	if text, ok := poisoned.Content[0].(*mcp.TextContent); !ok || !strings.Contains(text.Text, `"code":"response_budget"`) {
		t.Fatalf("poisoned response is not the canonical budget fault: %v", poisoned.Content)
	}

	// Direction 2: seeded payload under the budget admits what the true bytes reject.
	smallLimit := truePayload - 1
	if smallLimit < minimumResponseBudgetBytes {
		t.Fatalf("calibrated limit %d is below the construction minimum", smallLimit)
	}
	small := admissionTestServer(t, smallLimit, 64, 128)
	rejected, err := small.handle(context.Background(), request("mention-3"))
	if err != nil {
		t.Fatalf("small-budget handle: %v", err)
	}
	if !rejected.IsError {
		t.Fatal("small budget admitted a response whose true bytes exceed it")
	}
	ctx = withMeasureMemo(context.Background())
	measureMemoFrom(ctx).record(value, 0)
	admitted, err := small.handle(ctx, request("mention-4"))
	if err != nil {
		t.Fatalf("seeded small-budget handle: %v", err)
	}
	if admitted.IsError {
		t.Fatalf("handle re-measured instead of trusting the seeded memo: %v", admitted.Content)
	}
}
