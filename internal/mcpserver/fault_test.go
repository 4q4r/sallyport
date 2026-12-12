package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/4q4r/sallyport/internal/contract"
)

// declaredCode mimics a backend error that states its bounded contract code,
// as the access policy does through ErrorCode, without importing that backend
// into the adapter.
type declaredCode struct{ code contract.ErrorCode }

func (e declaredCode) Error() string                 { return "declared " + string(e.code) }
func (e declaredCode) ErrorCode() contract.ErrorCode { return e.code }

// faultingRDP overrides one port call so the adapter dispatch path under test
// receives the error the real facade returns; every other method is unchanged.
type faultingRDP struct {
	rdpPort
	err error
}

func (p faultingRDP) OpenLocalTarget(context.Context, contract.Call, contract.TargetID) (contract.LocalTargetInfo, error) {
	return contract.LocalTargetInfo{}, p.err
}

// TestFacadeFaultKeepsDeclaredCodesAndFailsClosed keeps the closed canonical
// set intact: a declared bounded code survives, while an unclassified error
// stays outcome_unknown rather than being guessed into a caller mistake.
func TestFacadeFaultKeepsDeclaredCodesAndFailsClosed(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want contract.ErrorCode
	}{
		{"typed fault", &contract.Fault{Code: "not_found"}, "not_found"},
		{"typed fault without a code", &contract.Fault{}, "outcome_unknown"},
		{"declared code", declaredCode{code: "not_found"}, "not_found"},
		{"wrapped declared code", fmt.Errorf("resolve: %w", declaredCode{code: "credential_not_authorized"}), "credential_not_authorized"},
		{"declared empty code", declaredCode{}, "outcome_unknown"},
		{"unknown error", errors.New("dial 192.0.2.1:3389: connection refused"), "outcome_unknown"},
		{"wrapped cancellation", fmt.Errorf("stopping: %w", context.Canceled), "cancelled"},
		{"wrapped deadline", fmt.Errorf("slow: %w", context.DeadlineExceeded), "deadline_exceeded"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fault := facadeFault(tc.err)
			if fault == nil || fault.Code != tc.want {
				t.Fatalf("facadeFault(%v) = %+v, want code %q", tc.err, fault, tc.want)
			}
			if fault.Message != "" {
				t.Fatalf("facadeFault(%v) leaked message %q", tc.err, fault.Message)
			}
		})
	}
}

// TestUnknownLocalTargetFaultIsNotFoundAcrossDispatch proves the exact path the
// acceptance row exercises: a zero-effect access denial from the RDP port comes
// out of the adapter as the bounded not_found fault with no success fields and
// no backend effect.
func TestUnknownLocalTargetFaultIsNotFoundAcrossDispatch(t *testing.T) {
	backend := &fakeBackend{t: t}
	session := newFaultClient(t, backend, declaredCode{code: "not_found"})
	result, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      "rdp_local_target_open",
		Arguments: map[string]any{"target_id": "absent"},
	})
	if err != nil {
		t.Fatalf("rdp_local_target_open: %v", err)
	}
	if !result.IsError {
		t.Fatal("an unknown local target returned success")
	}
	if result.StructuredContent != nil {
		t.Fatalf("a failed call carried structured success content: %v", result.StructuredContent)
	}
	var fault map[string]any
	if err := json.Unmarshal([]byte(contentText(result)), &fault); err != nil {
		t.Fatalf("decoding the fault: %v", err)
	}
	if code := fault["code"]; code != "not_found" {
		t.Fatalf("unknown target fault = %v, want not_found", code)
	}
	for _, successKey := range []string{"ref", "binding", "capabilities"} {
		if _, present := fault[successKey]; present {
			t.Fatalf("a failed call carries the success field %q", successKey)
		}
	}
	if effects := backend.effectCount(); effects != 0 {
		t.Fatalf("an unknown local target produced %d backend effects", effects)
	}
	if violations := backend.violationsSnapshot(); len(violations) != 0 {
		t.Fatalf("port violations: %v", violations)
	}
}

// TestUnclassifiedBackendErrorStaysOutcomeUnknown keeps the fail-closed default
// through the same dispatch path, including bounded text.
func TestUnclassifiedBackendErrorStaysOutcomeUnknown(t *testing.T) {
	backend := &fakeBackend{t: t}
	session := newFaultClient(t, backend, errors.New("dial 192.0.2.1:3389: connection refused"))
	result, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      "rdp_local_target_open",
		Arguments: map[string]any{"target_id": "absent"},
	})
	if err != nil {
		t.Fatalf("rdp_local_target_open: %v", err)
	}
	if !result.IsError {
		t.Fatal("an unclassified backend error returned success")
	}
	var fault map[string]any
	if err := json.Unmarshal([]byte(contentText(result)), &fault); err != nil {
		t.Fatalf("decoding the fault: %v", err)
	}
	if code := fault["code"]; code != "outcome_unknown" {
		t.Fatalf("unclassified fault = %v, want outcome_unknown", code)
	}
	if message, _ := fault["message"].(string); message != "outcome unknown" {
		t.Fatalf("unclassified fault message = %q, want the bounded canonical text", message)
	}
	if effects := backend.effectCount(); effects != 0 {
		t.Fatalf("a refused call produced %d backend effects", effects)
	}
}

// newFaultClient starts one in-memory MCP session whose RDP port fails local
// target opening with err.
func newFaultClient(t *testing.T, backend *fakeBackend, err error) *mcp.ClientSession {
	t.Helper()
	server, newErr := NewServer(testOptions(), Dependencies{
		SSH:            backend,
		RDP:            faultingRDP{rdpPort: rdpPort{b: backend}, err: err},
		Results:        backend,
		CommandUploads: backend,
		Targets:        backend,
	})
	if newErr != nil {
		t.Fatalf("new server: %v", newErr)
	}
	serverTransport, clientTransport := mcp.NewInMemoryTransports()
	ctx := context.Background()
	if _, connectErr := server.mcp.Connect(ctx, serverTransport, nil); connectErr != nil {
		t.Fatalf("connect server: %v", connectErr)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "fault-test", Version: "1"}, nil)
	session, connectErr := client.Connect(ctx, clientTransport, nil)
	if connectErr != nil {
		t.Fatalf("connect client: %v", connectErr)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}
