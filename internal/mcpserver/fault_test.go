package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/4q4r/sallyport/internal/access"
	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/rdp"
)

// declaredCode mimics a backend error that states its bounded contract code,
// as the access policy does through ErrorCode, without importing that backend
// into the adapter.
type declaredCode struct{ code contract.ErrorCode }

func (e declaredCode) Error() string                 { return "declared " + string(e.code) }
func (e declaredCode) ErrorCode() contract.ErrorCode { return e.code }

// TestFacadeFaultKeepsDeclaredCodesAndFailsClosed keeps the closed canonical
// set intact: a declared bounded code survives, while an unclassified error
// stays outcome_unknown rather than being guessed into a caller mistake.
func TestFacadeFaultKeepsDeclaredCodesAndFailsClosed(t *testing.T) {
	var nilAccessError *access.Error
	var nilFault *contract.Fault
	cases := []struct {
		name string
		err  error
		want contract.ErrorCode
	}{
		{"typed fault", &contract.Fault{Code: "not_found"}, "not_found"},
		{"typed fault without a code", &contract.Fault{}, "outcome_unknown"},
		{"nil typed fault", nilFault, "outcome_unknown"},
		{"declared code", declaredCode{code: "not_found"}, "not_found"},
		{"wrapped declared code", fmt.Errorf("resolve: %w", declaredCode{code: "credential_not_authorized"}), "credential_not_authorized"},
		{"declared empty code", declaredCode{}, "outcome_unknown"},
		{"nil access error", nilAccessError, "outcome_unknown"},
		{"unknown error", errors.New("dial 192.0.2.1:3389: connection refused"), "outcome_unknown"},
		// errors.Join traverses children in order, so the first typed fault
		// wins. This is the precedence declareUndelivered relies on: it joins
		// connection_lost only after every earlier child has been consulted.
		{"joined declared fault first", errors.Join(&contract.Fault{Code: "not_found"}, &contract.Fault{Code: "connection_lost"}), "not_found"},
		{"joined plain then transport fault", errors.Join(errors.New("plain failure"), &contract.Fault{Code: "connection_lost"}), "connection_lost"},
		// Both a typed fault and a declared code are discoverable here, so
		// this row pins which branch facadeFault consults first: the typed
		// fault wins even when the declared-code error is the earlier child.
		// Moving the ErrorCode branch ahead of the fault branch flips this
		// row to not_found.
		{"joined declared code then transport fault", errors.Join(declaredCode{code: "not_found"}, &contract.Fault{Code: "connection_lost"}), "connection_lost"},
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

// TestUnknownAndForeignLocalTargetsAreNotFoundOnTheRealGraph drives the
// production object graph the acceptance row exercises: a real access policy,
// the real RDP facade and the real adapter. Both an unknown handle and a handle
// this caller may not use must answer not_found with no backend effect.
func TestUnknownAndForeignLocalTargetsAreNotFoundOnTheRealGraph(t *testing.T) {
	localTarget := contract.Target{
		ID:       "local-1",
		Ref:      "local-1",
		Protocol: contract.Protocol("rdp"),
		Mode:     contract.TargetMode("local"),
		Label:    "desk",
		Tools:    []contract.ToolName{"rdp_snapshot"},
	}
	cases := []struct {
		name        string
		principal   contract.PrincipalID
		policy      contract.AccessPolicy
		requestedID contract.TargetID
	}{
		{
			name:        "unknown handle",
			principal:   "operator",
			policy:      contract.AccessPolicy{LocalPrincipal: "operator", Targets: []contract.Target{localTarget}},
			requestedID: "absent",
		},
		{
			name:        "foreign handle",
			principal:   "intruder",
			policy:      contract.AccessPolicy{LocalPrincipal: "operator", Targets: []contract.Target{localTarget}},
			requestedID: "local-1",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			graph := newRealGraph(t, tc.principal, tc.policy)
			result, err := graph.session.CallTool(t.Context(), &mcp.CallToolParams{
				Name:      "rdp_local_target_open",
				Arguments: map[string]any{"target_id": string(tc.requestedID)},
			})
			if err != nil {
				t.Fatalf("rdp_local_target_open: %v", err)
			}
			if !result.IsError {
				t.Fatal("an unauthorized local target returned success")
			}
			if result.StructuredContent != nil {
				t.Fatalf("a failed call carried structured success content: %v", result.StructuredContent)
			}
			fault := decodeFaultContent(t, result)
			if code := fault["code"]; code != "not_found" {
				t.Fatalf("%s fault = %v, want not_found", tc.name, code)
			}
			if message, _ := fault["message"].(string); message != "reference not found" {
				t.Fatalf("%s fault message = %q, want the bounded canonical text", tc.name, message)
			}
			// The real facade can only reach these effects after a successful
			// resolution: credential acquisition, handle allocation, a clock
			// read, DNS, dialing or upload/output preparation. A denial that
			// touched any of them would be a real regression, not a fixture.
			if effects := graph.spy.snapshot(); len(effects) != 0 {
				t.Fatalf("a denied open reached backend effects: %v", effects)
			}
		})
	}
}

// TestPlainFacadeErrorStaysOutcomeUnknownOnTheRealGraph keeps the fail-closed
// default on the real facade: opening a configured remote target through the
// local-target tool fails with a plain error, which must stay outcome_unknown
// and must not carry the facade's text to the caller.
func TestPlainFacadeErrorStaysOutcomeUnknownOnTheRealGraph(t *testing.T) {
	policy := contract.AccessPolicy{
		LocalPrincipal: "operator",
		Credentials:    []contract.CredentialSource{{Ref: "rdp-cred", Kind: "rdp_password"}},
		Targets: []contract.Target{{
			ID:            "remote-1",
			Ref:           "remote-1",
			Protocol:      contract.Protocol("rdp"),
			Mode:          contract.TargetMode("remote"),
			Host:          "192.0.2.10",
			Port:          3389,
			Username:      "Administrator",
			CredentialRef: "rdp-cred",
			Tools:         []contract.ToolName{"rdp_snapshot"},
		}},
	}
	graph := newRealGraph(t, "operator", policy)
	result, err := graph.session.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      "rdp_local_target_open",
		Arguments: map[string]any{"target_id": "remote-1"},
	})
	if err != nil {
		t.Fatalf("rdp_local_target_open: %v", err)
	}
	if !result.IsError {
		t.Fatal("a remote target opened through the local-target tool")
	}
	fault := decodeFaultContent(t, result)
	if code := fault["code"]; code != "outcome_unknown" {
		t.Fatalf("plain facade error fault = %v, want outcome_unknown", code)
	}
	if message, _ := fault["message"].(string); message != "outcome unknown" {
		t.Fatalf("plain facade error message = %q, want the bounded canonical text", message)
	}
	text := contentText(result)
	if strings.Contains(text, "remote-1") || strings.Contains(text, "not a local target") {
		t.Fatalf("the fault leaked facade text: %s", text)
	}
	if effects := graph.spy.snapshot(); len(effects) != 0 {
		t.Fatalf("a rejected open reached backend effects: %v", effects)
	}
}

// TestStaleOperationCursorIsCursorReclaimedOnTheWire proves the cursor code is
// reachable through the adapter: the real facade answers a stale operation
// cursor, and the bounded wire fault carries cursor_reclaimed.
func TestStaleOperationCursorIsCursorReclaimedOnTheWire(t *testing.T) {
	graph := newRealGraph(t, "operator", contract.AccessPolicy{LocalPrincipal: "operator"})
	result, err := graph.session.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      "rdp_operation_list",
		Arguments: map[string]any{"cursor": strings.Repeat("a", 32)},
	})
	if err != nil {
		t.Fatalf("rdp_operation_list: %v", err)
	}
	if !result.IsError {
		t.Fatal("a stale operation cursor returned a page")
	}
	fault := decodeFaultContent(t, result)
	if code := fault["code"]; code != "cursor_reclaimed" {
		t.Fatalf("stale cursor fault = %v, want cursor_reclaimed", code)
	}
	if message, _ := fault["message"].(string); message != "cursor reclaimed" {
		t.Fatalf("stale cursor message = %q, want the bounded canonical text", message)
	}
	if effects := graph.spy.snapshot(); len(effects) != 0 {
		t.Fatalf("a stale cursor reached backend effects: %v", effects)
	}
}

// decodeFaultContent decodes the bounded fault the adapter returned as text.
func decodeFaultContent(t *testing.T, result *mcp.CallToolResult) map[string]any {
	t.Helper()
	var fault map[string]any
	if err := json.Unmarshal([]byte(contentText(result)), &fault); err != nil {
		t.Fatalf("decoding the fault: %v", err)
	}
	return fault
}

// effectSpy counts every collaborator effect the real RDP facade could reach.
// An empty snapshot after a rejected call is the zero-effect evidence.
type effectSpy struct {
	mu     sync.Mutex
	counts map[string]int
}

func newEffectSpy() *effectSpy { return &effectSpy{counts: map[string]int{}} }

func (s *effectSpy) hit(effect string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.counts[effect]++
}

func (s *effectSpy) snapshot() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]int, len(s.counts))
	for effect, count := range s.counts {
		out[effect] = count
	}
	return out
}

func (s *effectSpy) newID() (string, error) {
	s.hit("id")
	return "", errors.New("spy: no handle may be allocated")
}

type spyCredentials struct{ spy *effectSpy }

func (c spyCredentials) Acquire(context.Context, contract.CredentialSource) (rdp.SecretLease, error) {
	c.spy.hit("credential")
	return nil, errors.New("spy: no credential may be acquired")
}

type spyOutputs struct{ spy *effectSpy }

func (o spyOutputs) Prepare(context.Context, contract.Binding, []contract.BlockSpec) (rdp.OutputWriter, error) {
	o.spy.hit("output")
	return nil, errors.New("spy: no output may be prepared")
}

type spyUploads struct{ spy *effectSpy }

func (u spyUploads) Begin(context.Context, contract.Call, contract.UploadBegin) (contract.UploadInfo, error) {
	u.spy.hit("upload")
	return contract.UploadInfo{}, errors.New("spy: no upload may start")
}

func (u spyUploads) Chunk(context.Context, contract.Call, contract.UploadChunk) (contract.ChunkReceipt, error) {
	u.spy.hit("upload")
	return contract.ChunkReceipt{}, errors.New("spy: no upload may receive data")
}

func (u spyUploads) Commit(context.Context, contract.Call, contract.UploadID) (contract.UploadInfo, error) {
	u.spy.hit("upload")
	return contract.UploadInfo{}, errors.New("spy: no upload may commit")
}

func (u spyUploads) Abort(context.Context, contract.Call, contract.UploadID) (contract.UploadInfo, error) {
	u.spy.hit("upload")
	return contract.UploadInfo{}, errors.New("spy: no upload may abort")
}

func (u spyUploads) Status(context.Context, contract.Owner, contract.UploadID) (contract.UploadInfo, error) {
	u.spy.hit("upload")
	return contract.UploadInfo{}, errors.New("spy: no upload may be inspected")
}

type spyResolver struct{ spy *effectSpy }

func (r spyResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	r.spy.hit("dns")
	return nil, errors.New("spy: no name may be resolved")
}

type spyDialer struct{ spy *effectSpy }

func (d spyDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	d.spy.hit("dial")
	return nil, errors.New("spy: no socket may be opened")
}

type spyClock struct{ spy *effectSpy }

func (c spyClock) Now() time.Time {
	c.spy.hit("clock")
	return time.Unix(0, 0).UTC()
}

func (c spyClock) NewTimer(time.Duration) contract.Timer {
	c.spy.hit("timer")
	return spyTimer{}
}

type spyTimer struct{}

func (spyTimer) C() <-chan time.Time { return nil }
func (spyTimer) Stop() bool          { return false }

// realGraph is one production-shaped object graph: the real access policy, the
// real RDP facade and the real adapter, wired as internal/app wires them. Only
// the process-owned collaborators record effects; every RDP decision is real.
type realGraph struct {
	session *mcp.ClientSession
	spy     *effectSpy
}

func newRealGraph(t *testing.T, principal contract.PrincipalID, policy contract.AccessPolicy) *realGraph {
	t.Helper()
	spy := newEffectSpy()
	authorizer, err := access.NewPolicy(policy)
	if err != nil {
		t.Fatalf("building the access policy: %v", err)
	}
	service, err := rdp.NewService(context.Background(),
		rdp.Options{Mode: contract.ProcessMode("serve"), Generation: testGeneration, Limits: testLimits()},
		rdp.Dependencies{
			Authorizer:  authorizer,
			Credentials: spyCredentials{spy},
			Outputs:     spyOutputs{spy},
			Uploads:     spyUploads{spy},
			Resolver:    spyResolver{spy},
			Dialer:      spyDialer{spy},
			Clock:       spyClock{spy},
			NewID:       spy.newID,
			Jitter: func(time.Duration) time.Duration {
				spy.hit("jitter")
				return 0
			},
		})
	if err != nil {
		t.Fatalf("building the RDP facade: %v", err)
	}
	t.Cleanup(func() { _ = service.Close(context.Background()) })
	backend := &fakeBackend{t: t}
	options := testOptions()
	options.LocalPrincipal = principal
	server, err := NewServer(options, Dependencies{
		SSH:            backend,
		RDP:            service,
		Results:        backend,
		CommandUploads: backend,
		Targets:        backend,
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	serverTransport, clientTransport := mcp.NewInMemoryTransports()
	ctx := context.Background()
	if _, err := server.mcp.Connect(ctx, serverTransport, nil); err != nil {
		t.Fatalf("connect server: %v", err)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "real-graph-test", Version: "1"}, nil)
	session, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatalf("connect client: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return &realGraph{session: session, spy: spy}
}
