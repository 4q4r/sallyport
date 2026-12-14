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

// facadeCode is a local replica of the MCP boundary's precedence, exactly as
// mcpserver.facadeFault orders it: context endings first, then a typed fault,
// then a declared ErrorCode. The order is load-bearing because errors.Join
// traverses joined children in order and the first match wins, so a replica
// that reordered the branches could bless a helper result the real boundary
// maps differently. The authoritative public mapping is pinned by
// TestFacadeFaultKeepsDeclaredCodesAndFailsClosed in internal/mcpserver; this
// replica only lets the rdp package assert which code the boundary would derive
// from a helper result.
func facadeCode(t *testing.T, err error) contract.ErrorCode {
	t.Helper()
	if errors.Is(err, context.Canceled) {
		return "cancelled"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "deadline_exceeded"
	}
	var fault *contract.Fault
	if errors.As(err, &fault) {
		if fault == nil || fault.Code == "" {
			return "outcome_unknown"
		}
		return fault.Code
	}
	var coded interface{ ErrorCode() contract.ErrorCode }
	if errors.As(err, &coded) {
		if code := coded.ErrorCode(); code != "" {
			return code
		}
		return "outcome_unknown"
	}
	return "outcome_unknown"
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
	if code := facadeCode(t, err); code != "connection_lost" {
		t.Fatalf("facade code = %q, want connection_lost (error: %v)", code, err)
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
// to a failure that states nothing. Every pass-through case asserts identity:
// the helper must return the very error it was given, because the boundary
// derives a more precise code from its fields. Each guard in declareUndelivered
// is therefore load-bearing, and this matrix fails if one is deleted even where
// the public code would stay the same: errors.Join always returns a new value.
func TestDeclareUndeliveredKeepsDeclaredCodes(t *testing.T) {
	for _, tc := range []struct {
		name        string
		err         error
		want        contract.ErrorCode
		passthrough bool
	}{
		{"plain transport failure", errors.New("the in-session agent did not connect"), "connection_lost", false},
		{"typed fault", &contract.Fault{Code: "trust_required"}, "trust_required", true},
		// An empty-code fault still declares that the boundary must answer
		// outcome_unknown; without the fault guard the helper would join it and
		// replace the value the caller was given.
		{"typed fault without a code", &contract.Fault{}, "outcome_unknown", true},
		{"declared code", codedTestError{code: "not_found"}, "not_found", true},
		// The context rows pin the helper's pass-through identity; the public
		// cancelled/deadline_exceeded mapping itself is pinned by
		// TestFacadeFaultKeepsDeclaredCodesAndFailsClosed in internal/mcpserver.
		{"cancelled", context.Canceled, "cancelled", true},
		{"deadline", context.DeadlineExceeded, "deadline_exceeded", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := declareUndelivered(tc.err)
			if code := facadeCode(t, got); code != tc.want {
				t.Fatalf("facade code = %q, want %q (error: %v)", code, tc.want, got)
			}
			if tc.passthrough && got != tc.err {
				t.Fatalf("the declared failure was replaced instead of passed through: %v", got)
			}
			if !tc.passthrough && got == tc.err {
				t.Fatalf("the plain transport failure was not declared: %v", got)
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
	if code := facadeCode(t, err); code != "connection_lost" {
		t.Fatalf("facade code = %q, want connection_lost (error: %v)", code, err)
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		t.Fatalf("a transport failure was reported as a context ending: %v", err)
	}
}
