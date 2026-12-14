package rdp

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/toolargs"
)

// declaredCode returns the bounded contract code an error declares to the MCP
// boundary, if any. A plain error declares nothing and the boundary falls back
// to outcome_unknown.
func declaredCode(t *testing.T, err error) contract.ErrorCode {
	t.Helper()
	var coded interface{ ErrorCode() contract.ErrorCode }
	if errors.As(err, &coded) && coded.ErrorCode() != "" {
		return coded.ErrorCode()
	}
	var fault *contract.Fault
	if errors.As(err, &fault) && fault != nil && fault.Code != "" {
		return fault.Code
	}
	return ""
}

// TestAnnotatedSnapshotWithoutAgentDeclaresConnectionLost pins the observed
// failure of a capability that needs the in-session agent while none is
// configured: no call can be delivered, so the effect provably did not happen
// and the call must not surface as outcome_unknown ("inspect existing state
// before any new operation") to the caller.
func TestAnnotatedSnapshotWithoutAgentDeclaresConnectionLost(t *testing.T) {
	target := remoteTestTarget("remote-1", "rdp_annotated_snapshot")
	svc, _, _ := newFacadeWithLimits(t, []contract.Target{target},
		map[contract.PrincipalID]map[contract.ToolName]bool{
			// The credential fixture grants access only alongside a shell or
			// wait capability, so keep one lifecycle grant.
			"alice": {"rdp_annotated_snapshot": true, "rdp_wait": true},
		},
		contract.RDPLimits{
			MaxPendingTasks: 8,
			MaxTaskHistory:  16,
			ConnectTimeout:  100 * time.Millisecond,
			ToolTimeout:     time.Second,
			ToolTimeoutMax:  5 * time.Second,
			ShellTimeout:    2 * time.Second,
			ShellTimeoutMax: 5 * time.Second,
			// The annotated snapshot bounds max_elements by this limit; zero
			// would reject every explicit value as out of range.
			MaxElements: 500,
		})
	call := callFor(ownerOf("alice"))
	info, err := svc.Connect(context.Background(), call, "remote-1")
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	_, err = svc.Invoke(context.Background(), call, toolargs.RDPRequest{
		Name:     "rdp_annotated_snapshot",
		Endpoint: contract.Endpoint{ConnectionID: info.ID},
		Arguments: toolargs.AnnotatedSnapshotArgs{
			MaxElements: toolargs.Optional[int32]{Present: true, Value: 40},
			Quality:     toolargs.Optional[int32]{Present: true, Value: 75},
			MaxWidth:    toolargs.Optional[int32]{Present: true, Value: 0},
		},
	})
	if err == nil {
		t.Fatal("an annotated snapshot without an agent unexpectedly succeeded")
	}
	if code := declaredCode(t, err); code != "connection_lost" {
		t.Fatalf("declared code = %q, want connection_lost (error: %v)", code, err)
	}
	if !strings.Contains(err.Error(), "needs the in-session agent") {
		t.Fatalf("the actionable cause is missing from the error: %v", err)
	}
}

// codedTestError declares a bounded code the way a shared facade error does.
type codedTestError struct{ code contract.ErrorCode }

func (e codedTestError) Error() string                 { return "declared " + string(e.code) }
func (e codedTestError) ErrorCode() contract.ErrorCode { return e.code }

// TestDeclareUndeliveredKeepsDeclaredCodes proves the annotation only applies
// to a failure that states nothing: a fault, a declared code or a context
// ending keeps its own more precise public mapping instead of being remapped.
func TestDeclareUndeliveredKeepsDeclaredCodes(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want contract.ErrorCode
	}{
		{"plain transport failure", errors.New("the in-session agent did not connect"), "connection_lost"},
		{"typed fault", &contract.Fault{Code: "trust_required"}, "trust_required"},
		{"declared code", codedTestError{code: "not_found"}, "not_found"},
		{"cancelled", context.Canceled, ""},
		{"deadline", context.DeadlineExceeded, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := declareUndelivered(tc.err)
			if code := declaredCode(t, got); code != tc.want {
				t.Fatalf("declared code = %q, want %q (error: %v)", code, tc.want, got)
			}
			if tc.want == "" && !errors.Is(got, tc.err) {
				t.Fatalf("context ending was not preserved: %v", got)
			}
		})
	}
}

// TestAgentCallDeclaresConnectionLostWhenUnreachable covers the observed
// mechanism: the agent channel never comes up, so the capability fails before
// any call is delivered. The transport code must reach the caller instead of
// outcome_unknown, while the cause stays in the error text.
func TestAgentCallDeclaresConnectionLostWhenUnreachable(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserving a closed port: %v", err)
	}
	addr := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatalf("closing the port reservation: %v", err)
	}
	session := &rdpSession{host: addr, size: sessionSize{width: 1280, height: 800}}
	t.Cleanup(session.stop)
	proxy := &agentProxy{session: session, link: newAgentLink("test", nil)}

	_, err = proxy.call(context.Background(), "AnnotatedSnapshot", map[string]any{"max_elements": 40})
	if err == nil {
		t.Fatal("a call to an unreachable agent unexpectedly succeeded")
	}
	if code := declaredCode(t, err); code != "connection_lost" {
		t.Fatalf("declared code = %q, want connection_lost (error: %v)", code, err)
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		t.Fatalf("a transport failure was reported as a context ending: %v", err)
	}
}
