package mcpserver

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/4q4r/sallyport/internal/contract"
)

func TestReceiptKindMapIsClosed(t *testing.T) {
	cases := map[contract.ReceiptKind]any{
		"connection":       contract.ConnectionInfo{},
		"local_target":     contract.LocalTargetInfo{},
		"job":              contract.JobInfo{},
		"resume":           contract.ResumeReceipt{},
		"operation":        contract.OperationInfo{},
		"task":             contract.TaskInfo{},
		"output_page":      contract.Page{},
		"page_pending_ack": contract.PageAck{Cursor: "c1"},
		"upload_begin":     contract.UploadInfo{},
		"upload_chunk":     contract.ChunkReceipt{},
		"upload_commit":    contract.UploadInfo{},
		"upload_abort":     contract.UploadInfo{},
		"cancel":           contract.CancelReceipt{},
	}
	for kind, candidate := range cases {
		result, err := receiptResult(kind, candidate)
		if err != nil {
			t.Fatalf("receipt kind %q rejected its own type: %v", kind, err)
		}
		if result == nil {
			t.Fatalf("receipt kind %q produced no result", kind)
		}
	}
	if len(cases) != len(receiptKinds) {
		t.Fatalf("test covers %d receipt kinds, table has %d", len(cases), len(receiptKinds))
	}
	if _, err := receiptResult("connection", contract.JobInfo{}); err == nil {
		t.Fatal("a mismatched receipt candidate was accepted")
	}
	if _, err := receiptResult("unknown_kind", contract.ConnectionInfo{}); err == nil {
		t.Fatal("an unknown receipt kind was accepted")
	}
	if _, err := receiptResult("connection", nil); err == nil {
		t.Fatal("a nil receipt candidate was accepted")
	}
}

// TestReceiptKindsDriftAgainstContract pins the adapter's membership set to the
// single contract source. Adding or removing a kind on either side turns this
// test red.
func TestReceiptKindsDriftAgainstContract(t *testing.T) {
	contractKinds := contract.ReceiptKinds()
	if len(contractKinds) != len(receiptKinds) {
		t.Fatalf("adapter knows %d receipt kinds, contract declares %d", len(receiptKinds), len(contractKinds))
	}
	for _, kind := range contractKinds {
		if _, ok := receiptKinds[kind]; !ok {
			t.Fatalf("contract kind %q is missing from the adapter set", kind)
		}
	}
	for kind := range receiptKinds {
		found := false
		for _, candidate := range contractKinds {
			if candidate == kind {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("adapter kind %q is not declared by the contract", kind)
		}
	}
}

func TestPageAckPreflightIsAPageNotReadyFault(t *testing.T) {
	ack := contract.PageAck{Cursor: "c-next", ReclaimedBytes: 3}
	result, err := receiptResult("page_pending_ack", ack)
	if err != nil {
		t.Fatalf("page ack receipt: %v", err)
	}
	if !result.IsError {
		t.Fatal("page_pending_ack must be an error result, not a success payload")
	}
	text := result.Content[0].(*mcp.TextContent).Text
	var fault contract.Fault
	if err := json.Unmarshal([]byte(text), &fault); err != nil {
		t.Fatalf("page ack fault: %v", err)
	}
	if fault.Code != "page_not_ready" {
		t.Fatalf("page ack code is %q, want page_not_ready", fault.Code)
	}
	if fault.Ack == nil || fault.Ack.Cursor != "c-next" || fault.Ack.ReclaimedBytes != 3 {
		t.Fatalf("page ack details lost: %#v", fault.Ack)
	}
}

func TestBudgetMeasuresTheWholeResponse(t *testing.T) {
	backend := &fakeBackend{t: t}
	server, err := NewServer(testOptions(), Dependencies{
		SSH: backend, RDP: rdpPort{backend}, Results: backend, CommandUploads: backend, Targets: backend,
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	if err := server.Preflight("connection", testConnectionInfo()); err != nil {
		t.Fatalf("a small receipt was rejected: %v", err)
	}
	large := contract.Page{
		Ref:       testHandle,
		Cursor:    "c1",
		PageBytes: 400_000,
		Data:      make([]byte, 400_000),
		Block:     contract.BlockSpec{Kind: contract.BlockKind("text"), Stream: "stdout", MIME: "text/plain"},
		Integrity: contract.Integrity("ok"),
	}
	// 400 KB of data become ~533 KB in each of the structured and duplicated
	// text copies, so the payload alone exceeds a 1 MiB ceiling.
	if err := server.Preflight("output_page", large); err == nil {
		t.Fatal("oversized page measured inside the response budget")
	} else if fault, ok := err.(*contract.Fault); !ok || fault.Code != "response_budget" {
		t.Fatalf("oversized page fault is %#v, want response_budget", err)
	}
	raised := testOptions()
	raised.Limits.Output.MaxResponseBytes = 8 << 20
	roomy, err := NewServer(raised, Dependencies{
		SSH: backend, RDP: rdpPort{backend}, Results: backend, CommandUploads: backend, Targets: backend,
	})
	if err != nil {
		t.Fatalf("new roomy server: %v", err)
	}
	if err := roomy.Preflight("output_page", large); err != nil {
		t.Fatalf("page rejected under a larger ceiling: %v", err)
	}
}

func TestGateRunsBeforeTheEffect(t *testing.T) {
	backend := &fakeBackend{t: t, requireGate: true}
	// The smallest legal budget cannot carry any success receipt once the
	// adapter measures the exact response instead of a fixed envelope reserve.
	tight := func(o *Options) { o.Limits.Output.MaxResponseBytes = minimumResponseBudgetBytes }
	_, session := newTestServer(t, backend, tight)
	result, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name: "rdp_upload_begin",
		Arguments: map[string]any{
			"connection_id": testHandle,
			"path":          `C:\temp\a.bin`,
			"size_bytes":    3,
			"sha256":        strings.Repeat("0", 64),
		},
	})
	if err != nil {
		t.Fatalf("call tool: %v", err)
	}
	if !result.IsError {
		t.Fatalf("tiny budget admitted a mutation: %#v", result.Content)
	}
	fault := decodeFaultText(t, result)
	if fault.Code != "response_budget" {
		t.Fatalf("fault code is %q, want response_budget", fault.Code)
	}
	if got := backend.effectCount(); got != 0 {
		t.Fatalf("%d effects ran before the receipt budget was enforced", got)
	}
	if got := backend.violationsSnapshot(); len(got) != 0 {
		t.Fatalf("gate contract violations: %v", got)
	}

	backend2 := &fakeBackend{t: t, requireGate: true}
	_, session2 := newTestServer(t, backend2, nil)
	result, err = session2.CallTool(t.Context(), &mcp.CallToolParams{
		Name: "rdp_upload_begin",
		Arguments: map[string]any{
			"connection_id": testHandle,
			"path":          `C:\temp\a.bin`,
			"size_bytes":    3,
			"sha256":        strings.Repeat("0", 64),
		},
	})
	if err != nil {
		t.Fatalf("call tool: %v", err)
	}
	if result.IsError {
		t.Fatalf("budgeted mutation failed: %#v", result.Content)
	}
	if got := backend2.effectCount(); got != 1 {
		t.Fatalf("%d effects ran for one admitted mutation", got)
	}
}

func TestPageReadsPreflightBeforeConsumingTheCursor(t *testing.T) {
	backend := &fakeBackend{t: t, requireGate: true}
	// The smallest legal budget cannot carry any success receipt once the
	// adapter measures the exact response instead of a fixed envelope reserve.
	tight := func(o *Options) { o.Limits.Output.MaxResponseBytes = minimumResponseBudgetBytes }
	_, session := newTestServer(t, backend, tight)
	result, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      "rdp_output_read",
		Arguments: map[string]any{"result_ref": testHandle, "cursor": "c1"},
	})
	if err != nil {
		t.Fatalf("call tool: %v", err)
	}
	if !result.IsError {
		t.Fatalf("oversized page read was admitted: %#v", result.Content)
	}
	if got := decodeFaultText(t, result).Code; got != "response_budget" {
		t.Fatalf("fault code is %q, want response_budget", got)
	}
	if got := backend.effectCount(); got != 0 {
		t.Fatalf("page read consumed %d effects before the budget gate", got)
	}
}

func decodeFaultText(t *testing.T, result *mcp.CallToolResult) contract.Fault {
	t.Helper()
	if len(result.Content) != 1 {
		t.Fatalf("fault result has %d content items, want 1", len(result.Content))
	}
	text, ok := result.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("fault content is %T, want text", result.Content[0])
	}
	var fault contract.Fault
	if err := json.Unmarshal([]byte(text.Text), &fault); err != nil {
		t.Fatalf("fault text is not JSON: %v (%s)", err, text.Text)
	}
	return fault
}

func TestBoundaryPreflightBlocksRDPEffectsBeforeDispatch(t *testing.T) {
	backend := &fakeBackend{t: t} // no manager gate: the adapter itself must guard
	// The smallest legal budget cannot carry any success receipt once the
	// adapter measures the exact response instead of a fixed envelope reserve.
	tight := func(o *Options) { o.Limits.Output.MaxResponseBytes = minimumResponseBudgetBytes }
	_, session := newTestServer(t, backend, tight)
	calls := []struct {
		name string
		args map[string]any
	}{
		{"rdp_connect", map[string]any{"target_id": "router"}},
		{"rdp_local_target_open", map[string]any{"target_id": "router"}},
		{"rdp_snapshot", map[string]any{"connection_id": testHandle}},
		{"rdp_upload_begin", map[string]any{
			"connection_id": testHandle, "path": `C:\temp\a.bin`, "size_bytes": 3, "sha256": strings.Repeat("0", 64),
		}},
		{"rdp_upload_chunk", map[string]any{"upload_id": testHandle, "offset": 0, "data_base64": "AAAA"}},
		{"rdp_cancel_task", map[string]any{"task_id": testHandle}},
	}
	for _, call := range calls {
		t.Run(call.name, func(t *testing.T) {
			result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: call.name, Arguments: call.args})
			if err != nil {
				t.Fatalf("call %s: %v", call.name, err)
			}
			if !result.IsError {
				t.Fatalf("%s dispatched a mutation that cannot fit", call.name)
			}
			if got := decodeFaultText(t, result).Code; got != "response_budget" {
				t.Fatalf("%s fault code is %q, want response_budget", call.name, got)
			}
		})
	}
	if got := backend.effectCount(); got != 0 {
		t.Fatalf("%d effects ran despite an impossible response budget", got)
	}
}
