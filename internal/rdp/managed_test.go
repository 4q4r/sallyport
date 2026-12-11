package rdp

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	json "encoding/json/v2"

	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/toolargs"
)

// This file proves the managed (IF-1 v1) service path end to end: early
// handles, response-independent production, lost control replies without a
// replay, lost chunk acknowledgements, cancellation/deadline/shutdown joins,
// direct local_path routing and staging reservations. The agent and the
// controller run in one process over net.Pipe, so every payload byte and every
// dropped frame is observable.

// ---- consumer and endpoint doubles ----------------------------------------

type allowAllAuthorizer struct{}

func (allowAllAuthorizer) Resolve(context.Context, contract.Owner, contract.TargetSelection, contract.ToolName) (contract.Target, error) {
	return contract.Target{}, nil
}

func (allowAllAuthorizer) Check(context.Context, contract.Owner, contract.Binding, contract.ToolName) error {
	return nil
}

func (allowAllAuthorizer) Credential(context.Context, contract.Owner, contract.Target) (contract.CredentialSource, error) {
	return contract.CredentialSource{}, nil
}

// managedWriter is the prepared output of one managed operation. It records
// every block plus the publish/abort transitions the service performs.
type managedWriter struct {
	recordingWriter

	publishMu sync.Mutex
	published int
}

func (w *managedWriter) Publish() error {
	w.publishMu.Lock()
	w.published++
	w.publishMu.Unlock()
	return nil
}

func (w *managedWriter) publishCount() int {
	w.publishMu.Lock()
	defer w.publishMu.Unlock()
	return w.published
}

type fakeOutputs struct {
	mu       sync.Mutex
	prepared int
	writers  []*managedWriter
}

func (f *fakeOutputs) Prepare(context.Context, contract.Binding, []contract.BlockSpec) (OutputWriter, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	writer := &managedWriter{}
	f.prepared++
	f.writers = append(f.writers, writer)
	return writer, nil
}

func (f *fakeOutputs) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.prepared
}

func (f *fakeOutputs) last() *managedWriter {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.writers) == 0 {
		return nil
	}
	return f.writers[len(f.writers)-1]
}

func (f *fakeOutputs) publishTotal() int {
	f.mu.Lock()
	writers := append([]*managedWriter(nil), f.writers...)
	f.mu.Unlock()
	total := 0
	for _, writer := range writers {
		total += writer.publishCount()
	}
	return total
}

// ---- frame tap and drop filter --------------------------------------------

// frameTap observes controller-to-agent frames before they reach the pipe.
type frameTap struct {
	conn net.Conn

	mu      sync.Mutex
	onFrame func(wireMessage)
}

func (t *frameTap) Write(p []byte) (int, error) {
	if len(p) >= wireHeaderBytes {
		if msg, err := decodeWireBody(p[wireHeaderBytes:]); err == nil {
			t.mu.Lock()
			hook := t.onFrame
			t.mu.Unlock()
			if hook != nil {
				hook(msg)
			}
		}
	}
	return t.conn.Write(p)
}

// dropFilter drops the first frame of one kind on the way back to the
// controller, simulating a lost control reply or chunk acknowledgement.
type dropFilter struct {
	conn net.Conn

	mu      sync.Mutex
	kind    wireKind
	budget  int
	dropped int
}

func (d *dropFilter) Read(p []byte) (int, error) { return d.conn.Read(p) }

func (d *dropFilter) Write(p []byte) (int, error) {
	d.mu.Lock()
	if d.budget > 0 && len(p) >= wireHeaderBytes {
		if msg, err := decodeWireBody(p[wireHeaderBytes:]); err == nil && msg.Kind == d.kind {
			d.budget--
			d.dropped++
			d.mu.Unlock()
			return len(p), nil
		}
	}
	d.mu.Unlock()
	return d.conn.Write(p)
}

func (d *dropFilter) dropCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.dropped
}

// ---- service harness -------------------------------------------------------

type managedConfig struct {
	Staging int64
	Inline  int64
	Drop    wireKind
	Tools   []contract.ToolName
}

type managedHarness struct {
	svc     *Service
	outputs *fakeOutputs
	agent   *endpoint
	ep      *endpoint
	client  *wireClient
	tap     *frameTap
	filter  *dropFilter
}

var managedTools = []contract.ToolName{
	"rdp_shell", "rdp_file_read", "rdp_file_download", "rdp_file_write", "rdp_wait",
}

func newManagedHarness(t *testing.T, cfg managedConfig) *managedHarness {
	t.Helper()
	if cfg.Staging <= 0 {
		cfg.Staging = 16 << 20
	}
	if cfg.Inline <= 0 {
		cfg.Inline = 64 << 10
	}
	if cfg.Tools == nil {
		cfg.Tools = managedTools
	}
	outputs := &fakeOutputs{}
	svc, err := NewService(context.Background(), Options{
		Mode:       contract.ProcessMode("agent"),
		Generation: "gen-1",
		Limits: contract.Limits{
			MaxArgumentBytes: 1 << 20,
			RDP: contract.RDPLimits{
				MaxOperations:     8,
				MaxTransfers:      8,
				ChunkBytes:        wireChunkBytes,
				InlineResultBytes: cfg.Inline,
				ConnectTimeout:    2 * time.Second,
				ShellTimeout:      30 * time.Second,
				ShellTimeoutMax:   5 * time.Minute,
				ToolTimeout:       30 * time.Second,
				ToolTimeoutMax:    60 * time.Second,
			},
			Input: contract.InputLimits{
				ChunkBytes:      wireChunkBytes,
				MaxUploadBytes:  1 << 20,
				MaxStagingBytes: cfg.Staging,
				MaxUploads:      4,
			},
		},
	}, Dependencies{Authorizer: allowAllAuthorizer{}, Outputs: outputs})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := svc.Close(context.Background()); err != nil {
			t.Errorf("closing the managed test service: %v", err)
		}
	})

	agent, err := svc.newAgentEndpoint()
	if err != nil {
		t.Fatal(err)
	}
	clientConn, serverConn := net.Pipe()
	filter := &dropFilter{conn: serverConn, kind: cfg.Drop, budget: 1}
	tap := &frameTap{conn: clientConn}
	client := newWireClient(tap, 4)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = serveWire(context.Background(), filter, testBuild, agent)
	}()
	go func() {
		buf := make([]byte, 16<<10)
		for {
			n, rerr := clientConn.Read(buf)
			if n > 0 {
				if ferr := client.feed(buf[:n]); ferr != nil {
					client.close(ferr)
					_ = clientConn.Close()
					return
				}
			}
			if rerr != nil {
				client.close(rerr)
				return
			}
		}
	}()
	t.Cleanup(func() {
		_ = clientConn.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Errorf("serveWire did not join after the channel closed")
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := client.awaitHello(ctx); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	payload, err := json.Marshal(wireConfigurePayload{Tools: cfg.Tools})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.send(wireMessage{
		Version:              wireVersionNumber,
		Kind:                 wireConfigure,
		ControllerGeneration: "gen-1",
		Arguments:            payload,
	}); err != nil {
		t.Fatalf("configure: %v", err)
	}

	ep := attachManagedEndpoint(t, svc, client)
	return &managedHarness{svc: svc, outputs: outputs, agent: agent, ep: ep, client: client, tap: tap, filter: filter}
}

func attachManagedEndpoint(t *testing.T, svc *Service, client *wireClient) *endpoint {
	t.Helper()
	id, err := svc.newPublicID()
	if err != nil {
		t.Fatal(err)
	}
	binding := contract.Binding{
		Owner:           contract.Owner{Principal: "owner-1", ServerGeneration: "gen-1"},
		TargetID:        "target-1",
		TargetRef:       "target-ref-1",
		ConnectionID:    contract.ConnectionID(id),
		AgentGeneration: "gen-1",
	}
	ep := &endpoint{
		svc:      svc,
		binding:  binding,
		public:   publicBinding(binding),
		mode:     modeRemote,
		elements: &elementStore{},
		proxy:    &agentProxy{wire: client},
	}
	ep.manager = svc.newManager(binding, nil)
	svc.mu.Lock()
	svc.byConnection[binding.ConnectionID] = ep
	svc.endpoints[contract.Endpoint{ConnectionID: binding.ConnectionID}] = ep
	svc.mu.Unlock()
	return ep
}

func (h *managedHarness) call() contract.Call {
	return contract.Call{Owner: contract.Owner{Principal: "owner-1", ServerGeneration: "gen-1"}}
}

func (h *managedHarness) shellRequest(command string) toolargs.RDPRequest {
	return toolargs.RDPRequest{
		Name:      "rdp_shell",
		Endpoint:  contract.Endpoint{ConnectionID: h.ep.binding.ConnectionID},
		Arguments: toolargs.ShellArgs{Command: command},
	}
}

func (h *managedHarness) wireCalls() int {
	h.client.mu.Lock()
	defer h.client.mu.Unlock()
	return len(h.client.calls)
}

func (h *managedHarness) operations(t *testing.T) []contract.OperationInfo {
	t.Helper()
	page, err := h.svc.Operations(context.Background(), h.call().Owner, contract.ListQuery{})
	if err != nil {
		t.Fatal(err)
	}
	return page.Items
}

// waitOperation polls the public status until the operation is terminal.
func waitOperation(t *testing.T, svc *Service, owner contract.Owner, id contract.OperationID) contract.OperationInfo {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		info, err := svc.OperationStatus(context.Background(), owner, id)
		if err != nil {
			t.Fatalf("operation status: %v", err)
		}
		switch info.State {
		case "completed", "failed", "cancelled":
			return info
		}
		if time.Now().After(deadline) {
			t.Fatalf("operation %s stayed %q", id, info.State)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// stubShell replaces the process-wide shell executor for one test.
func stubShell(t *testing.T, fn func(ctx context.Context, command string, timeout time.Duration) (string, error)) {
	t.Helper()
	previous := runShell
	runShell = fn
	t.Cleanup(func() { runShell = previous })
}
