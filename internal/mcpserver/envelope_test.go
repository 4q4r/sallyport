package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/4q4r/sallyport/internal/contract"
)

// admissionTestServer builds a server with the supplied response budget and
// page unit so admission boundaries are reachable with small frames.
func admissionTestServer(t *testing.T, maxResponse, pageDefault, pageMax int64) *Server {
	t.Helper()
	options := testOptions()
	options.Limits.Output.MaxResponseBytes = maxResponse
	options.Limits.Output.PageBytesDefault = pageDefault
	options.Limits.Output.PageBytesMax = pageMax
	backend := &fakeBackend{t: t}
	server, err := NewServer(options, Dependencies{
		SSH:            backend,
		RDP:            rdpPort{backend},
		Results:        backend,
		CommandUploads: backend,
		Targets:        backend,
	})
	if err != nil {
		t.Fatalf("new admission server: %v", err)
	}
	return server
}

func callFrame(id string, tool string) []byte {
	return []byte(`{"jsonrpc":"2.0","id":` + id + `,"method":"tools/call","params":{"name":"` + tool + `","arguments":{"connection_id":"0123456789abcdef0123456789abcdef"}}}`)
}

func TestAdmissionNormalizesNumericIDsExactly(t *testing.T) {
	server := admissionTestServer(t, testLimits().Output.MaxResponseBytes, testLimits().Output.PageBytesDefault, testLimits().Output.PageBytesMax)
	for _, tc := range []struct {
		id   string
		want any
	}{
		{`1e2`, int64(100)},
		{`7`, int64(7)},
		{`9007199254740993`, int64(9007199254740993)},
		{`"a\"b"`, `a"b`},
		{`"\u003c"`, `<`},
	} {
		admission := server.admitFrame(callFrame(tc.id, "rdp_get_system_info"))
		if admission.kind != frameAdmit {
			t.Fatalf("id %s: verdict %v, want admit", tc.id, admission.kind)
		}
		if admission.request == nil {
			t.Fatalf("id %s: no decoded request", tc.id)
		}
		if got := admission.request.ID.Raw(); got != tc.want {
			t.Fatalf("id %s: decoded %#v, want %#v", tc.id, got, tc.want)
		}
	}
}

func TestAdmissionMatchingErrorPreservesTheExactID(t *testing.T) {
	// Response budget 5000 bytes with a 64-byte page unit: a 4500-byte ID
	// leaves room for the matching code 1001 error but not for a page success.
	server := admissionTestServer(t, 5000, 64, 128)
	id := strings.Repeat("i", 4500)
	admission := server.admitFrame(callFrame(`"`+id+`"`, "rdp_get_system_info"))
	if admission.kind != frameRejectMatching {
		t.Fatalf("verdict %v, want matching rejection", admission.kind)
	}
	var response struct {
		ID    string `json:"id"`
		Error struct {
			Code    int64  `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(admission.response, &response); err != nil {
		t.Fatalf("decode rejection: %v", err)
	}
	if response.ID != id {
		t.Fatalf("rejection ID length %d does not equal the request ID length %d", len(response.ID), len(id))
	}
	if response.Error.Code != appCodeResponseBudget || response.Error.Message != "response_budget" {
		t.Fatalf("rejection error = %+v, want code 1001 response_budget", response.Error)
	}
	if int64(len(admission.response)) > server.limits.Output.MaxResponseBytes {
		t.Fatalf("matching rejection is itself over budget: %d bytes", len(admission.response))
	}
}

func TestAdmissionEscapedAndNumericIDsSurviveRejection(t *testing.T) {
	server := admissionTestServer(t, 5000, 64, 128)
	padding := strings.Repeat("p", 4500)
	rawID := `"quote\"and\\slash\u003c` + padding + `"`
	admission := server.admitFrame(callFrame(rawID, "rdp_get_system_info"))
	if admission.kind != frameRejectMatching {
		t.Fatalf("escaped verdict %v, want matching", admission.kind)
	}
	var wire struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(admission.response, &wire); err != nil {
		t.Fatalf("decode escaped rejection: %v", err)
	}
	want := `quote"and\slash<` + padding
	if wire.ID != want {
		t.Fatalf("escaped ID not preserved exactly")
	}
	if !strings.Contains(string(admission.response), `quote\"and\\slash<`) {
		t.Fatalf("escaped rejection does not use the outgoing serializer escaping: %s", admission.response[:120])
	}

	numeric := strings.Repeat("9", 4500)
	admission = server.admitFrame(callFrame(numeric, "rdp_get_system_info"))
	if admission.kind != framePassThrough {
		// A 4500-digit integer is not an int64 and the SDK rejects it with a
		// bounded parse error, so admission must not fabricate an ID.
		t.Fatalf("oversized numeric verdict %v, want pass-through", admission.kind)
	}
}

func TestAdmissionOpaqueWhenEvenTheMatchingErrorDoesNotFit(t *testing.T) {
	server := admissionTestServer(t, 5000, 64, 128)
	id := strings.Repeat("i", 6000)
	admission := server.admitFrame(callFrame(`"`+id+`"`, "rdp_get_system_info"))
	if admission.kind != frameRejectOpaque {
		t.Fatalf("verdict %v, want opaque rejection", admission.kind)
	}
	if len(admission.response) != 0 {
		t.Fatalf("opaque rejection fabricated a response")
	}
}

func TestAdmissionReservesOnePageUnit(t *testing.T) {
	// Same identifier and budget; only the page unit differs.
	id := strings.Repeat("i", 1000)
	small := admissionTestServer(t, 6000, 64, 128)
	large := admissionTestServer(t, 6000, 4096, 8192)
	if got := small.admitFrame(callFrame(`"`+id+`"`, "rdp_get_system_info")).kind; got != frameAdmit {
		t.Fatalf("small page verdict %v, want admit", got)
	}
	if got := large.admitFrame(callFrame(`"`+id+`"`, "rdp_get_system_info")).kind; got != frameRejectMatching {
		t.Fatalf("large page verdict %v, want matching rejection", got)
	}
}

func TestAdmissionProgressTokenReservation(t *testing.T) {
	server := admissionTestServer(t, 5000, 64, 128)
	base := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rdp_get_system_info","arguments":{},"_meta":{"progressToken":`
	for _, tc := range []struct {
		name  string
		token string
		want  frameKind
	}{
		{"small integer", `7`, frameAdmit},
		{"small string", `"p"`, frameAdmit},
		{"huge string", `"` + strings.Repeat("t", 5000) + `"`, frameRejectMatching},
		{"fractional", `1.5`, frameRejectProtocol},
		{"boolean", `true`, frameRejectProtocol},
		{"object", `{"x":1}`, frameRejectProtocol},
		{"null is absent", `null`, frameAdmit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			admission := server.admitFrame([]byte(base + tc.token + `}}}`))
			if admission.kind != tc.want {
				t.Fatalf("verdict %v, want %v (detail %q)", admission.kind, tc.want, admission.detail)
			}
			if admission.kind == frameRejectProtocol {
				var response struct {
					ID    int64 `json:"id"`
					Error struct {
						Code int64 `json:"code"`
					} `json:"error"`
				}
				if err := json.Unmarshal(admission.response, &response); err != nil {
					t.Fatalf("decode protocol rejection: %v", err)
				}
				if response.Error.Code != jsonrpc.CodeInvalidParams || response.ID != 1 {
					t.Fatalf("protocol rejection = %+v, want code -32602 with exact id", response)
				}
			}
		})
	}
}

func TestAdmissionBatchesAndNotifications(t *testing.T) {
	server := admissionTestServer(t, testLimits().Output.MaxResponseBytes, testLimits().Output.PageBytesDefault, testLimits().Output.PageBytesMax)
	batch := []byte(`[{"jsonrpc":"2.0","id":1,"method":"ping"}]`)
	if got := server.admitFrame(batch).kind; got != frameRejectBatch {
		t.Fatalf("batch verdict %v, want reject", got)
	}
	notification := []byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	admission := server.admitFrame(notification)
	if admission.kind != frameAdmit || admission.request == nil {
		t.Fatalf("notification verdict %v, want admit", admission.kind)
	}
	if admission.request.IsCall() {
		t.Fatalf("notification decoded as a call")
	}
	if got := server.admitFrame([]byte(`{"jsonrpc":`)).kind; got != framePassThrough {
		t.Fatalf("malformed verdict %v, want pass-through", got)
	}
	response := []byte(`{"jsonrpc":"2.0","id":1,"result":{}}`)
	if got := server.admitFrame(response).kind; got != framePassThrough {
		t.Fatalf("client response verdict %v, want pass-through", got)
	}
}

func TestAdmissionLeavesTheRegistryUntouched(t *testing.T) {
	server := admissionTestServer(t, 5000, 64, 128)
	id := strings.Repeat("i", 4500)
	admission := server.admitFrame(callFrame(`"`+id+`"`, "rdp_upload_begin"))
	if admission.kind != frameRejectMatching {
		t.Fatalf("verdict %v, want matching", admission.kind)
	}
	if len(server.registry) != 75 {
		t.Fatalf("registry size changed to %d", len(server.registry))
	}
	if server.owner.Principal != testPrincipal {
		t.Fatalf("rejection mutated the owner: %q", server.owner.Principal)
	}
	if got := server.owner.ServerGeneration; got != contract.Generation(string(testGeneration)) {
		t.Fatalf("rejection mutated the generation: %q", got)
	}
}

// exactPageResults returns a page of exactly the requested size and applies the
// manager effect gate, so a page that cannot fit never reaches the caller and
// never counts as a read.
type exactPageResults struct {
	*fakeBackend
	reads atomic.Int64
}

func (p *exactPageResults) Read(_ context.Context, call contract.Call, request contract.PageRequest) (contract.Page, error) {
	pageBytes := int64(0)
	if request.PageBytes != nil {
		pageBytes = *request.PageBytes
	}
	page := contract.Page{
		Ref:        request.Ref,
		Cursor:     request.Cursor,
		PageBytes:  pageBytes,
		Data:       bytes.Repeat([]byte("a"), int(pageBytes)),
		Block:      contract.BlockSpec{Index: 0, Kind: contract.BlockKind("text"), Stream: "stdout", MIME: "text/plain"},
		NextCursor: "next",
		EOF:        true,
		Integrity:  contract.Integrity("ok"),
		Ack:        contract.PageAck{Cursor: "next"},
	}
	if call.BeforeEffect != nil {
		if err := call.BeforeEffect("output_page", page); err != nil {
			return contract.Page{}, err
		}
	}
	p.reads.Add(1)
	p.record("results_read", call.Owner)
	return page, nil
}

// pageServer builds a server whose result store returns exactly the requested
// page, so a page response is as large as the request can make it.
func pageServer(t *testing.T, maxResponse, pageDefault, pageMax int64) *Server {
	t.Helper()
	options := testOptions()
	options.Limits.Output.MaxResponseBytes = maxResponse
	options.Limits.Output.PageBytesDefault = pageDefault
	options.Limits.Output.PageBytesMax = pageMax
	backend := &exactPageResults{fakeBackend: &fakeBackend{t: t}}
	server, err := NewServer(options, Dependencies{
		SSH:            backend,
		RDP:            rdpPort{backend.fakeBackend},
		Results:        backend,
		CommandUploads: backend,
		Targets:        backend,
	})
	if err != nil {
		t.Fatalf("new page server: %v", err)
	}
	return server
}

// TestAdmissionReservesTheRequestedPageBytes proves admission reserves the
// page size the request actually asks for, not the default: the review probe
// admitted a 40,000-byte identifier under a 60,000-byte budget because the
// success reserve used page_bytes_default (4,096) while the call requested
// page_bytes_max (16,384).
func TestAdmissionReservesTheRequestedPageBytes(t *testing.T) {
	server := admissionTestServer(t, 60000, 4096, 16384)
	id := strings.Repeat("i", 40000)
	frame := []byte(`{"jsonrpc":"2.0","id":"` + id + `","method":"tools/call","params":{"name":"rdp_output_read","arguments":{"result_ref":"` + testHandle + `","cursor":"c1","page_bytes":16384}}}`)
	if got := server.admitFrame(frame).kind; got != frameRejectMatching {
		t.Fatalf("requested page with a long identifier: verdict %v, want exact-ID rejection", got)
	}
}

// TestPageFinalWireIncludesTheExactIdentifier proves the handler measures the
// complete wire response, identifier included, before the output store is read.
// A fixed envelope reserve let a page whose final frame is 85,269 bytes pass a
// 60,000-byte budget.
func TestPageFinalWireIncludesTheExactIdentifier(t *testing.T) {
	server := pageServer(t, 60000, 4096, 16384)
	backend := server.deps.Results.(*exactPageResults)
	requestID, err := jsonrpc.MakeID(strings.Repeat("i", 40000))
	if err != nil {
		t.Fatalf("make id: %v", err)
	}
	result, err := server.handle(context.Background(), &mcp.CallToolRequest{
		ID: requestID,
		Params: &mcp.CallToolParamsRaw{
			Name:      "rdp_output_read",
			Arguments: json.RawMessage(`{"result_ref":"` + testHandle + `","cursor":"c1","page_bytes":16384}`),
		},
	})
	if err != nil {
		t.Fatalf("handle page: %v", err)
	}
	if !result.IsError {
		t.Fatal("a page whose final wire exceeds the budget was returned")
	}
	text, ok := result.Content[0].(*mcp.TextContent)
	if !ok || !strings.Contains(text.Text, `"code":"response_budget"`) {
		t.Fatalf("page response is not the canonical budget fault: %v", result)
	}
	if backend.reads.Load() != 0 {
		t.Fatalf("page store was read %d times for an unanswerable page", backend.reads.Load())
	}
}

// TestPageRequestWithinTheExactBudgetIsAdmitted pins the other side of the
// boundary: exact accounting must still admit a maximum page whose complete
// wire frame fits.
func TestPageRequestWithinTheExactBudgetIsAdmitted(t *testing.T) {
	server := pageServer(t, 60000, 4096, 16384)
	backend := server.deps.Results.(*exactPageResults)
	requestID, err := jsonrpc.MakeID("p1")
	if err != nil {
		t.Fatalf("make id: %v", err)
	}
	result, err := server.handle(context.Background(), &mcp.CallToolRequest{
		ID: requestID,
		Params: &mcp.CallToolParamsRaw{
			Name:      "rdp_output_read",
			Arguments: json.RawMessage(`{"result_ref":"` + testHandle + `","cursor":"c1","page_bytes":16384}`),
		},
	})
	if err != nil {
		t.Fatalf("handle page: %v", err)
	}
	if result.IsError {
		text, _ := result.Content[0].(*mcp.TextContent)
		t.Fatalf("page inside the exact budget was rejected: %v", text)
	}
	if backend.reads.Load() != 1 {
		t.Fatalf("page store reads = %d, want 1", backend.reads.Load())
	}
}

// TestAdmissionReservesTheMeasuredToolCatalogue proves the tools/list response
// is measured at construction instead of reserving an empty success object. A
// budget far below the real catalogue must reject before dispatch, while a
// budget above it admits.
func TestAdmissionReservesTheMeasuredToolCatalogue(t *testing.T) {
	frame := []byte(`{"jsonrpc":"2.0","id":"c1","method":"tools/list","params":{}}`)
	small := admissionTestServer(t, 200000, 64, 128)
	if got := small.admitFrame(frame).kind; got != frameRejectMatching {
		t.Fatalf("catalogue above the budget: verdict %v, want exact-ID rejection", got)
	}
	roomy := admissionTestServer(t, testLimits().Output.MaxResponseBytes, 64, 128)
	if got := roomy.admitFrame(frame).kind; got != frameAdmit {
		t.Fatalf("catalogue below the budget: verdict %v, want admit", got)
	}
}

// TestCatalogueReserveMatchesTheWireFrame pins the measured catalogue to a real
// tools/list frame captured from the SDK transport, including the SDK's
// resultType and serverInfo annotations.
func TestCatalogueReserveMatchesTheWireFrame(t *testing.T) {
	backend := &fakeBackend{t: t}
	server := stdioServer(t, backend, nil)
	harness := startStdioHarness(t, server, backend, 1<<20)
	harness.initialize(t)
	// A 2026-07-28 request carries the _meta protocol triple, which is what
	// makes the SDK add resultType and serverInfo to the result.
	harness.send(t, `{"jsonrpc":"2.0","id":"L","method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`)
	line := harness.stdout.waitForResponseID(t, `"L"`)
	requestID, err := jsonrpc.MakeID("L")
	if err != nil {
		t.Fatalf("make id: %v", err)
	}
	measured, err := server.catalogueWireBytes(requestID)
	if err != nil {
		t.Fatalf("measure catalogue: %v", err)
	}
	if int64(len(line)) != measured {
		t.Fatalf("catalogue wire frame is %d bytes, measured %d", len(line), measured)
	}
}

// TestAdmissionReservesProtocolErrorsThatEchoAdmittedValues proves the reserves
// cover the method and tool-name echoes the SDK produces, not just fixed text.
func TestAdmissionReservesProtocolErrorsThatEchoAdmittedValues(t *testing.T) {
	server := admissionTestServer(t, 8000, 64, 128)
	method := strings.Repeat("m", 9000)
	frame := []byte(`{"jsonrpc":"2.0","id":1,"method":"` + method + `"}`)
	if got := server.admitFrame(frame).kind; got == frameAdmit || got == framePassThrough {
		t.Fatalf("unknown method echo verdict %v, want a pre-dispatch rejection", got)
	}
	name := strings.Repeat("n", 9000)
	call := []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"` + name + `","arguments":{}}}`)
	if got := server.admitFrame(call).kind; got == frameAdmit || got == framePassThrough {
		t.Fatalf("unknown tool echo verdict %v, want a pre-dispatch rejection", got)
	}
}

// TestJSONRPCMethodAdmissionCapIsExact proves the shared cap on the JSON-RPC
// method string, the value the SDK embeds with %q in its plain-text
// unsupported-method error. The cap runs inside admission, so it covers calls
// and notifications and both transports; the rejection detail is fixed and
// never echoes the method.
func TestJSONRPCMethodAdmissionCapIsExact(t *testing.T) {
	server := admissionTestServer(t, testLimits().Output.MaxResponseBytes, 64, 128)
	frame := func(method string, call bool) []byte {
		if call {
			return []byte(`{"jsonrpc":"2.0","id":1,"method":"` + method + `"}`)
		}
		return []byte(`{"jsonrpc":"2.0","method":"` + method + `"}`)
	}
	atCap := strings.Repeat("m", maxJSONRPCMethodBytes)
	for _, call := range []bool{false, true} {
		if got := server.admitFrame(frame(atCap, call)); got.kind != frameAdmit {
			t.Fatalf("method at the %d-byte cap (call=%v) verdict = %v, want admission", maxJSONRPCMethodBytes, call, got.kind)
		}
	}
	over := strings.Repeat("m", maxJSONRPCMethodBytes+1)
	for _, call := range []bool{false, true} {
		got := server.admitFrame(frame(over, call))
		if got.kind != frameRejectOpaque {
			t.Fatalf("method one byte over the cap (call=%v) verdict = %v, want an opaque rejection", call, got.kind)
		}
		if strings.Contains(got.detail, over) {
			t.Fatalf("over-cap method rejection echoes the method: %q", got.detail)
		}
	}
}
