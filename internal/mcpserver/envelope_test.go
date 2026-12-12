package mcpserver

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"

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
