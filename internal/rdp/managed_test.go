package rdp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json/jsontext"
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

	publishMu  sync.Mutex
	published  int
	publishErr error
}

func (w *managedWriter) Publish() error {
	w.publishMu.Lock()
	defer w.publishMu.Unlock()
	w.published++
	return w.publishErr
}

func (w *managedWriter) publishCount() int {
	w.publishMu.Lock()
	defer w.publishMu.Unlock()
	return w.published
}

type fakeOutputs struct {
	mu             sync.Mutex
	prepared       int
	writers        []*managedWriter
	nextPublishErr error
}

func (f *fakeOutputs) Prepare(context.Context, contract.Binding, []contract.BlockSpec) (OutputWriter, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	writer := &managedWriter{publishErr: f.nextPublishErr}
	f.nextPublishErr = nil
	f.prepared++
	f.writers = append(f.writers, writer)
	return writer, nil
}

// failNextPublish makes the next prepared writer reject publication with the
// supplied fault, so the final reservation gate has a focused failure path.
func (f *fakeOutputs) failNextPublish(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextPublishErr = err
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
// controller, simulating a lost control reply or chunk acknowledgement. It can
// also retain the first frame of one kind without forwarding it, so a test can
// cancel while that acknowledgement is still in flight and release it later.
type dropFilter struct {
	conn net.Conn

	mu      sync.Mutex
	kind    wireKind
	budget  int
	dropped int

	hold     wireKind
	heldSet  bool
	heldData []byte
	heldCh   chan struct{}
	relOnce  sync.Once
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
	if d.heldCh != nil && !d.heldSet && len(p) >= wireHeaderBytes {
		if msg, err := decodeWireBody(p[wireHeaderBytes:]); err == nil && msg.Kind == d.hold {
			d.heldSet = true
			d.heldData = append([]byte(nil), p...)
			close(d.heldCh)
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

// waitHeld blocks until the watched frame has been retained by the filter.
func (d *dropFilter) waitHeld(t *testing.T, what string) {
	t.Helper()
	select {
	case <-d.heldCh:
	case <-time.After(5 * time.Second):
		t.Fatalf("the %s frame was never retained", what)
	}
}

// releaseHeld forwards the retained frame after the test released it.
func (d *dropFilter) releaseHeld() {
	d.relOnce.Do(func() {
		d.mu.Lock()
		frame := d.heldData
		d.mu.Unlock()
		if len(frame) > 0 {
			_, _ = d.conn.Write(frame)
		}
	})
}

// ---- service harness -------------------------------------------------------

type managedConfig struct {
	Staging int64
	Inline  int64
	Drop    wireKind
	Hold    wireKind
	Tools   []contract.ToolName
	// Outputs overrides the in-memory writer double with a real output
	// pipeline (for example the shared output.Store). It is opt-in, so every
	// existing test keeps the default fake without any behavioural change.
	Outputs Outputs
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
	var sink Outputs = outputs
	if cfg.Outputs != nil {
		sink = cfg.Outputs
	}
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
	}, Dependencies{Authorizer: allowAllAuthorizer{}, Outputs: sink})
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
	filter := &dropFilter{conn: serverConn, kind: cfg.Drop, budget: 1, hold: cfg.Hold}
	if cfg.Hold != "" {
		filter.heldCh = make(chan struct{})
	}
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
	return callFor(contract.Owner{Principal: "owner-1", ServerGeneration: "gen-1"})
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

// ---- frame counting --------------------------------------------------------

// frameCounts tallies controller-to-agent frames by kind from the frame tap.
type frameCounts struct {
	mu     sync.Mutex
	counts map[wireKind]int
}

func (f *frameCounts) observe(msg wireMessage) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.counts == nil {
		f.counts = map[wireKind]int{}
	}
	f.counts[msg.Kind]++
}

func (f *frameCounts) count(kind wireKind) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.counts[kind]
}

// watch installs a frame counter on the tap for the duration of the test.
func (h *managedHarness) watch() *frameCounts {
	counts := &frameCounts{}
	h.tap.mu.Lock()
	h.tap.onFrame = counts.observe
	h.tap.mu.Unlock()
	return counts
}

func (w *recordingWriter) abortedState() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.aborted
}

func waitFor(t *testing.T, what string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// ---- response-independent production --------------------------------------

// TestManagedInvokeReturnsBeforeProductionFinishes proves the early handles
// are real: Invoke returns while the tool is still running, the operation and
// task stay live, and the process-owned worker finishes the result after the
// reply is gone.
func TestManagedInvokeReturnsBeforeProductionFinishes(t *testing.T) {
	h := newManagedHarness(t, managedConfig{})
	counts := h.watch()
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	stubShell(t, func(ctx context.Context, command string, timeout time.Duration) (string, error) {
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-release:
			return "done:" + command, nil
		case <-ctx.Done():
			return "", ctx.Err()
		}
	})

	reply, err := h.svc.Invoke(context.Background(), h.call(), h.shellRequest("whoami"))
	if err != nil {
		t.Fatalf("invoke: %v", err)
	}
	if reply.Task == nil || reply.Operation == nil {
		t.Fatalf("managed reply lacks early handles: %+v", reply)
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the tool never started after the early reply")
	}
	live, err := h.svc.OperationStatus(context.Background(), h.call().Owner, reply.Operation.ID)
	if err != nil {
		t.Fatalf("operation status: %v", err)
	}
	if live.State != "pending" && live.State != "running" {
		t.Fatalf("operation reported %q before the tool finished", live.State)
	}
	if h.outputs.count() != 1 || h.outputs.publishTotal() != 1 {
		t.Fatalf("prepared=%d published=%d, want exactly one prepared and published result", h.outputs.count(), h.outputs.publishTotal())
	}
	if counts.count(wirePrepare) != 1 {
		t.Fatalf("prepare frames = %d, want 1", counts.count(wirePrepare))
	}

	close(release)
	final := waitOperation(t, h.svc, h.call().Owner, reply.Operation.ID)
	if final.State != "completed" {
		t.Fatalf("final operation state = %q, want completed", final.State)
	}
	writer := h.outputs.last()
	if writer == nil || len(writer.data(0)) == 0 {
		t.Fatal("the published result never received the produced bytes")
	}
	if got := string(writer.data(0)); !strings.Contains(got, "done:whoami") {
		t.Fatalf("result bytes = %q", got)
	}
	if writer.abortedState() {
		t.Fatal("a successful managed result was aborted")
	}
}

// TestManagedPublishFailureCarriesTheCanonicalCode proves publication is the
// last admission gate: a rejected publish fails the operation with the output
// fault's own canonical code (never raw text) and cancels the launched task.
func TestManagedPublishFailureCarriesTheCanonicalCode(t *testing.T) {
	h := newManagedHarness(t, managedConfig{})
	stubShell(t, func(ctx context.Context, _ string, _ time.Duration) (string, error) {
		<-ctx.Done()
		return "", ctx.Err()
	})
	h.outputs.failNextPublish(&contract.Fault{Code: "cancelled"})

	reply, err := h.svc.Invoke(context.Background(), h.call(), h.shellRequest("whoami"))
	if err == nil {
		t.Fatalf("invoke published a rejected result: %+v", reply)
	}
	var fault *contract.Fault
	if !errors.As(err, &fault) || fault.Code != "cancelled" {
		t.Fatalf("error = %v, want the canonical cancelled fault", err)
	}
	page, listErr := h.svc.Operations(context.Background(), h.call().Owner, contract.ListQuery{})
	if listErr != nil {
		t.Fatalf("operations: %v", listErr)
	}
	if len(page.Items) != 1 {
		t.Fatalf("operations = %d, want the failed record", len(page.Items))
	}
	if item := page.Items[0]; item.State != "failed" || item.Fault == nil || item.Fault.Code != "cancelled" {
		t.Fatalf("operation = %+v, want failed/cancelled", item)
	}
	waitFor(t, "the rejected writer abort", func() bool {
		writer := h.outputs.last()
		return writer != nil && writer.abortedState()
	})
}

// TestManagedLostPreparedReplyPollsInsteadOfReplaying drops the first prepared
// frame. The controller must learn the reservation exists from status and must
// not send the prepare again.
func TestManagedLostPreparedReplyPollsInsteadOfReplaying(t *testing.T) {
	h := newManagedHarness(t, managedConfig{Drop: wirePrepared})
	counts := h.watch()
	var runs atomic.Int32
	stubShell(t, func(context.Context, string, time.Duration) (string, error) {
		runs.Add(1)
		return "ok", nil
	})

	reply, err := h.svc.Invoke(context.Background(), h.call(), h.shellRequest("hostname"))
	if err != nil {
		t.Fatalf("invoke: %v", err)
	}
	final := waitOperation(t, h.svc, h.call().Owner, reply.Operation.ID)
	if final.State != "completed" {
		t.Fatalf("final operation state = %q", final.State)
	}
	if runs.Load() != 1 {
		t.Fatalf("the tool ran %d times after a lost prepared reply", runs.Load())
	}
	if got := counts.count(wirePrepare); got != 1 {
		t.Fatalf("prepare frames = %d, want exactly 1 (no replay)", got)
	}
	if counts.count(wireStatus) == 0 {
		t.Fatal("the controller never asked for the admitted state")
	}
	if h.filter.dropCount() != 1 {
		t.Fatalf("dropped frames = %d, want 1", h.filter.dropCount())
	}
}

// TestManagedLostStartedReplyPollsWithoutReplay drops the first started frame.
// Status must prove the invocation already runs and start is never resent.
func TestManagedLostStartedReplyPollsWithoutReplay(t *testing.T) {
	h := newManagedHarness(t, managedConfig{Drop: wireStarted})
	counts := h.watch()
	var runs atomic.Int32
	stubShell(t, func(context.Context, string, time.Duration) (string, error) {
		runs.Add(1)
		return "ok", nil
	})

	reply, err := h.svc.Invoke(context.Background(), h.call(), h.shellRequest("hostname"))
	if err != nil {
		t.Fatalf("invoke: %v", err)
	}
	final := waitOperation(t, h.svc, h.call().Owner, reply.Operation.ID)
	if final.State != "completed" {
		t.Fatalf("final operation state = %q", final.State)
	}
	waitFor(t, "the single tool run", func() bool { return runs.Load() == 1 })
	if got := counts.count(wireStart); got != 1 {
		t.Fatalf("start frames = %d, want exactly 1 (no replay)", got)
	}
	if counts.count(wireStatus) == 0 {
		t.Fatal("the controller never asked for the admitted state")
	}
}

// ---- cancellation and shutdown --------------------------------------------

// TestManagedCancelDuringStartReachesTheAgent is the deterministic form of the
// start-phase cancellation race: the started acknowledgement is held, the
// caller cancels while the controller still waits for it, and the frame is
// released afterwards. The target must receive the cancellation even though
// the controller never saw the start succeed, and its tool must stop and join.
func TestManagedCancelDuringStartReachesTheAgent(t *testing.T) {
	h := newManagedHarness(t, managedConfig{Hold: wireStarted})
	counts := h.watch()
	launched := make(chan struct{}, 1)
	stopped := make(chan struct{}, 1)
	stubShell(t, func(ctx context.Context, _ string, _ time.Duration) (string, error) {
		select {
		case launched <- struct{}{}:
		default:
		}
		<-ctx.Done()
		select {
		case stopped <- struct{}{}:
		default:
		}
		return "", ctx.Err()
	})

	reply, err := h.svc.Invoke(context.Background(), h.call(), h.shellRequest("blocked"))
	if err != nil {
		t.Fatalf("invoke: %v", err)
	}
	select {
	case <-launched:
	case <-time.After(5 * time.Second):
		t.Fatal("the tool never started")
	}
	h.filter.waitHeld(t, "started")
	if _, err := h.svc.CancelOperation(context.Background(), h.call(), reply.Operation.ID); err != nil {
		t.Fatalf("cancel: %v", err)
	}
	waitFor(t, "the start-phase cancellation frame", func() bool { return counts.count(wireCancel) == 1 })
	if got := counts.count(wireStatus); got != 0 {
		t.Fatalf("status requests = %d: the cancel did not land during the start exchange", got)
	}
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("the target tool never observed the cancellation")
	}
	h.filter.releaseHeld()
	writer := h.outputs.last()
	if writer == nil {
		t.Fatal("the cancelled operation never prepared a result")
	}
	// The operation becomes terminal at cancel time; the result owner (the
	// managed worker) aborts asynchronously, so the abort is the join proof.
	waitFor(t, "the cancelled result abort", writer.abortedState)
	if got := counts.count(wireStart); got != 1 {
		t.Fatalf("start frames = %d, want exactly 1", got)
	}
}

// TestManagedCancelStopsAndJoinsTheWorker cancels a live operation: the task
// context reaches the target, the agent sends the cancellation, and the
// operation becomes terminal without a second reply.
func TestManagedCancelStopsAndJoinsTheWorker(t *testing.T) {
	h := newManagedHarness(t, managedConfig{})
	counts := h.watch()
	started := make(chan struct{}, 1)
	stubShell(t, func(ctx context.Context, _ string, _ time.Duration) (string, error) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return "", ctx.Err()
	})

	reply, err := h.svc.Invoke(context.Background(), h.call(), h.shellRequest("blocked"))
	if err != nil {
		t.Fatalf("invoke: %v", err)
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the tool never started")
	}
	receipt, err := h.svc.CancelOperation(context.Background(), h.call(), reply.Operation.ID)
	if err != nil {
		t.Fatalf("cancel: %v", err)
	}
	if receipt.State != "cancelled" {
		t.Fatalf("cancel receipt = %+v", receipt)
	}
	final := waitOperation(t, h.svc, h.call().Owner, reply.Operation.ID)
	if final.State != "cancelled" {
		t.Fatalf("final operation state = %q, want cancelled", final.State)
	}
	writer := h.outputs.last()
	if writer == nil {
		t.Fatal("the cancelled operation never prepared a result")
	}
	// The operation state becomes terminal at cancel time; the result owner
	// (the transfer worker) aborts asynchronously, so wait for that join.
	waitFor(t, "the cancelled result abort", writer.abortedState)
	if counts.count(wireCancel) == 0 {
		t.Fatal("the target never received the cancellation")
	}
}

// TestManagedSequentialOperationsOutliveTheRegistry proves finished work stops
// consuming the target's live operation budget: the configured cap is eight,
// and ten sequential invocations on one association must all complete. Before
// the terminal-history bound existed, the ninth prepare was refused with
// queue_full despite zero live operations.
func TestManagedSequentialOperationsOutliveTheRegistry(t *testing.T) {
	h := newManagedHarness(t, managedConfig{})
	stubShell(t, func(context.Context, string, time.Duration) (string, error) { return "ok", nil })
	limit := int(h.svc.opts.Limits.RDP.MaxOperations)
	if limit <= 0 {
		limit = defaultMaxAgentOperations
	}
	for i := 1; i <= limit+2; i++ {
		reply, err := h.svc.Invoke(context.Background(), h.call(), h.shellRequest("hostname"))
		if err != nil {
			t.Fatalf("invocation %d: %v", i, err)
		}
		final := waitOperation(t, h.svc, h.call().Owner, reply.Operation.ID)
		if final.State != "completed" {
			t.Fatalf("invocation %d state = %q fault = %+v", i, final.State, final.Fault)
		}
	}
}

// trackWireCall registers a controller-side call so raw agent frames can be
// awaited without the managed admission path.
func trackWireCall(t *testing.T, client *wireClient, op, task, transfer string) *wireCall {
	t.Helper()
	call := &wireCall{
		transferID: contract.TransferID(transfer),
		operation:  contract.OperationID(op),
		task:       contract.TaskID(task),
		events:     make(chan wireMessage, wireCallQueue),
	}
	client.mu.Lock()
	client.calls[call.transferID] = call
	client.mu.Unlock()
	t.Cleanup(func() { client.finishCall(call) })
	return call
}

// TestAgentRegistryCapsLiveOperations proves the live cap still rejects work
// beyond the configured concurrency: eight prepared-but-unstarted operations
// fill the agent budget and the ninth is refused with queue_full. Finished
// sequential work no longer fills this budget (the regression above).
func TestAgentRegistryCapsLiveOperations(t *testing.T) {
	pair := newWirePair(t)
	// newWirePair configures MaxOperations: 8 on the served agent.
	const limit = 8
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	prepare := func(i int) wireMessage {
		call := trackWireCall(t, pair.client,
			fmt.Sprintf("op-%d", i), fmt.Sprintf("task-%d", i), fmt.Sprintf("tr-%d", i))
		if err := pair.client.send(wireMessage{
			Version:     wireVersionNumber,
			Kind:        wirePrepare,
			OperationID: call.operation,
			TaskID:      call.task,
			TransferID:  call.transferID,
			Direction:   wireResultDirection,
			Tool:        "rdp_wait",
			Arguments:   jsontext.Value(`{"seconds":1}`),
		}); err != nil {
			t.Fatalf("prepare %d: %v", i, err)
		}
		reply, err := pair.client.await(ctx, call, wirePrepared)
		if err != nil {
			t.Fatalf("prepare %d reply: %v", i, err)
		}
		return reply
	}
	for i := 0; i < limit; i++ {
		if reply := prepare(i); reply.Fault != nil {
			t.Fatalf("prepare %d faulted while the budget was free: %+v", i, reply.Fault)
		}
	}
	reply := prepare(limit)
	if reply.Fault == nil || reply.Fault.Code != "queue_full" {
		t.Fatalf("the ninth live prepare = %+v, want queue_full", reply.Fault)
	}
}

// TestAgentStatusReportsCancellation pins the lifecycle precedence: a canceled
// operation reports cancelled even though its worker also finished.
func TestAgentStatusReportsCancellation(t *testing.T) {
	buf := &bytes.Buffer{}
	session := newAgentSession(context.Background(), &wireWriter{w: buf}, "build-1", nil)
	defer session.cancel()
	session.ops["op-1"] = &agentOperation{
		transferID: "tr-1",
		operation:  "op-1",
		task:       "task-1",
		started:    true,
		done:       true,
		canceled:   true,
	}
	if err := session.onStatus(wireMessage{
		Version:     wireVersionNumber,
		Kind:        wireStatus,
		OperationID: "op-1",
		TaskID:      "task-1",
		TransferID:  "tr-1",
		Direction:   wireResultDirection,
	}); err != nil {
		t.Fatal(err)
	}
	var dec wireDecoder
	if err := dec.push(buf.Bytes()); err != nil {
		t.Fatalf("decoding the status reply: %v", err)
	}
	msg, ok := dec.next()
	if !ok {
		t.Fatal("the agent sent no status reply")
	}
	var payload struct {
		State string `json:"state"`
	}
	if err := json.Unmarshal(msg.Arguments, &payload); err != nil {
		t.Fatalf("decoding the reported state: %v", err)
	}
	if payload.State != "cancelled" {
		t.Fatalf("canceled operation status = %q, want cancelled", payload.State)
	}
}

// TestManagedCloseCancelsAndJoinsWorkers proves Close does not return while a
// managed worker still runs.
func TestManagedCloseCancelsAndJoinsWorkers(t *testing.T) {
	h := newManagedHarness(t, managedConfig{})
	started := make(chan struct{}, 1)
	stubShell(t, func(ctx context.Context, _ string, _ time.Duration) (string, error) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return "", ctx.Err()
	})

	reply, err := h.svc.Invoke(context.Background(), h.call(), h.shellRequest("blocked"))
	if err != nil {
		t.Fatalf("invoke: %v", err)
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the tool never started")
	}
	closed := make(chan error, 1)
	go func() { closed <- h.svc.Close(context.Background()) }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("close: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close returned before its managed worker joined")
	}
	op := h.svc.findOperation(h.call().Owner.Principal, reply.Operation.ID)
	if op == nil {
		t.Fatal("the operation disappeared instead of becoming terminal")
	}
	if state := op.snapshot().State; state != "cancelled" {
		t.Fatalf("operation state after Close = %q, want cancelled", state)
	}
}

// ---- direct local_path routing --------------------------------------------

// TestManagedLocalPathStaysDirect proves a local_path download never enters
// the v1 wire or the output pipeline: it is a controller-side copy.
func TestManagedLocalPathStaysDirect(t *testing.T) {
	h := newManagedHarness(t, managedConfig{})
	link := newAgentLink("test", nil)
	conn := &agentConn{link: link, pending: map[string]chan rpcMessage{}}
	link.current = conn
	h.ep.proxy = &agentProxy{
		session: &rdpSession{conn: &rdpConn{done: make(chan struct{})}, workdir: t.TempDir()},
		link:    link,
	}
	h.ep.mode = modeRemote

	local := filepath.Join(t.TempDir(), "copy.bin")
	reply, err := h.svc.Invoke(context.Background(), h.call(), toolargs.RDPRequest{
		Name:     "rdp_file_download",
		Endpoint: contract.Endpoint{ConnectionID: h.ep.binding.ConnectionID},
		Arguments: toolargs.FileDownloadArgs{
			Path:      `C:\payload.bin`,
			LocalPath: toolargs.Optional[string]{Present: true, Value: local},
		},
	})
	if err == nil {
		t.Fatalf("a direct transfer without a live agent must fail, got %+v", reply)
	}
	if !errors.Is(err, errAgentChannelClosed) {
		t.Fatalf("error = %v, want the closed-channel failure of the direct path", err)
	}
	if h.outputs.count() != 0 {
		t.Fatalf("direct local_path copy prepared %d result(s)", h.outputs.count())
	}
	if got := h.wireCalls(); got != 0 {
		t.Fatalf("direct local_path copy opened %d v1 call(s)", got)
	}
}

// ---- staging budget --------------------------------------------------------

// TestManagedStagingReservesAndReleasesBudget proves the agent bills declared
// bytes before staging and returns them once an aborted stage is cleaned.
func TestManagedStagingReservesAndReleasesBudget(t *testing.T) {
	h := newManagedHarness(t, managedConfig{Staging: 4096})
	endpoint := contract.Endpoint{ConnectionID: h.ep.binding.ConnectionID}
	digest := sha256.Sum256([]byte("staged"))

	first, err := h.svc.BeginUpload(context.Background(), h.call(), endpoint, filepath.Join(t.TempDir(), "one.bin"), 2048, digest)
	if err != nil {
		t.Fatalf("first begin: %v", err)
	}
	if first.State != "receiving" {
		t.Fatalf("first upload state = %q", first.State)
	}
	if first.Purpose != contract.UploadPurpose("rdp_file") {
		t.Fatalf("first upload purpose = %q, want the contract rdp_file value", first.Purpose)
	}
	_, err = h.svc.BeginUpload(context.Background(), h.call(), endpoint, filepath.Join(t.TempDir(), "two.bin"), 4096, digest)
	if err == nil || !strings.Contains(err.Error(), "staging_full") {
		t.Fatalf("over-budget begin error = %v, want the staging_full refusal", err)
	}
	if _, err := h.svc.AbortUpload(context.Background(), h.call(), first.ID); err != nil {
		t.Fatalf("abort: %v", err)
	}
	second, err := h.svc.BeginUpload(context.Background(), h.call(), endpoint, filepath.Join(t.TempDir(), "three.bin"), 4096, digest)
	if err != nil {
		t.Fatalf("begin after release: %v", err)
	}
	if second.SizeBytes != 4096 {
		t.Fatalf("second reservation = %+v", second)
	}
	if second.Purpose != contract.UploadPurpose("rdp_file") {
		t.Fatalf("second upload purpose = %q, want the contract rdp_file value", second.Purpose)
	}
}

// ---- uploads over the wire ------------------------------------------------

// TestManagedUploadRetransmitsALostChunkAck drops the first chunk
// acknowledgement. The controller resends the identical chunk, the agent
// answers from its receipt without appending twice, and the commit is atomic.
func TestManagedUploadRetransmitsALostChunkAck(t *testing.T) {
	h := newManagedHarness(t, managedConfig{Drop: wireAckKind})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	content := []byte(strings.Repeat("sallyport", 512)) // 4608 bytes, one chunk
	dest := filepath.Join(t.TempDir(), "incoming", "payload.bin")
	sum := sha256.Sum256(content)
	info, err := h.svc.BeginUpload(ctx, h.call(), contract.Endpoint{ConnectionID: h.ep.binding.ConnectionID}, dest, int64(len(content)), sum)
	if err != nil {
		t.Fatalf("begin upload: %v", err)
	}
	if info.Purpose != contract.UploadPurpose("rdp_file") {
		t.Fatalf("begin purpose = %q, want the contract rdp_file value", info.Purpose)
	}
	receipt, err := h.svc.UploadChunk(ctx, h.call(), contract.UploadChunk{ID: info.ID, Offset: 0, Data: content})
	if err != nil {
		t.Fatalf("chunk: %v", err)
	}
	if receipt.Upload.NextOffset != int64(len(content)) {
		t.Fatalf("next offset = %d, want %d", receipt.Upload.NextOffset, len(content))
	}
	if h.filter.dropCount() != 1 {
		t.Fatalf("dropped acknowledgements = %d, want 1", h.filter.dropCount())
	}
	committed, err := h.svc.CommitUpload(ctx, h.call(), info.ID)
	if err != nil {
		t.Fatalf("commit: %v", err)
	}
	if committed.State != "completed" || committed.Outcome != "committed" {
		t.Fatalf("commit info = %+v", committed)
	}
	if committed.Purpose != contract.UploadPurpose("rdp_file") {
		t.Fatalf("commit purpose = %q, want the received contract value", committed.Purpose)
	}
	stored, err := os.ReadFile(dest)
	if err != nil {
		t.Fatalf("reading the committed file: %v", err)
	}
	if string(stored) != string(content) {
		t.Fatalf("committed bytes differ: %d stored, %d sent", len(stored), len(content))
	}
	stage := filepath.Join(filepath.Dir(dest), ".sallyport-upload-"+string(info.ID))
	if _, err := os.Stat(stage); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the committed stage %s still exists (err=%v)", stage, err)
	}
}

// TestManagedUploadBeginSendsContractPurpose proves the remote begin populates
// the existing wire purpose field with the contract value while every other key
// and the v1 encoding order stay unchanged.
func TestManagedUploadBeginSendsContractPurpose(t *testing.T) {
	h := newManagedHarness(t, managedConfig{})
	var (
		mu      sync.Mutex
		payload jsontext.Value
	)
	h.tap.mu.Lock()
	h.tap.onFrame = func(msg wireMessage) {
		if msg.Kind != wireUploadBegin {
			return
		}
		mu.Lock()
		payload = append(jsontext.Value(nil), msg.Arguments...)
		mu.Unlock()
	}
	h.tap.mu.Unlock()

	content := []byte("payload")
	dest := filepath.Join(t.TempDir(), "incoming", "payload.bin")
	sum := sha256.Sum256(content)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	info, err := h.svc.BeginUpload(ctx, h.call(), contract.Endpoint{ConnectionID: h.ep.binding.ConnectionID}, dest, int64(len(content)), sum)
	if err != nil {
		t.Fatalf("begin upload: %v", err)
	}
	if info.Purpose != contract.UploadPurpose("rdp_file") {
		t.Fatalf("begin purpose = %q, want the contract rdp_file value", info.Purpose)
	}
	mu.Lock()
	observed := append(jsontext.Value(nil), payload...)
	mu.Unlock()
	if len(observed) == 0 {
		t.Fatal("the upload_begin frame was not observed")
	}
	want := fmt.Sprintf(`{"path":%s,"size_bytes":%d,"sha256":"%s","purpose":"rdp_file"}`, mustJSON(t, dest), len(content), sha256Hex(sum))
	if string(observed) != want {
		t.Fatalf("upload_begin payload = %s, want %s", observed, want)
	}
}

// ---- channel replacement ---------------------------------------------------

// TestAgentReconnectInvalidatesTheWireAssociation proves a replaced channel
// retires the old v1 association so stale transfer ids cannot look live.
func TestAgentReconnectInvalidatesTheWireAssociation(t *testing.T) {
	link := newAgentLink("test", nil)
	first := &agentConn{link: link, pending: map[string]chan rpcMessage{}}
	link.attach(first, "test")
	client := newWireClient(io.Discard, 4)
	first.wireMu.Lock()
	first.wire = client
	first.wireMu.Unlock()

	second := &agentConn{link: link, pending: map[string]chan rpcMessage{}}
	link.attach(second, "test")

	if !client.isClosed() {
		t.Fatal("the replaced channel left its v1 wire live")
	}
	first.wireMu.Lock()
	current := first.wire
	first.wireMu.Unlock()
	if current != nil {
		t.Fatal("the replaced channel still exposes its v1 wire")
	}
}
