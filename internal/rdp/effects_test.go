package rdp

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
)

var errGateDenied = errors.New("test gate denied the effect")

type seenEffect struct {
	kind contract.ReceiptKind
	typ  reflect.Type
}

// gateRecorder captures every receipt kind and candidate type a facade
// presents, and denies the configured subset with a sentinel error. Everything
// not denied is allowed, so one recorder can drive a whole multi-effect flow.
type gateRecorder struct {
	mu     sync.Mutex
	denied map[contract.ReceiptKind]bool
	seen   []seenEffect
}

func denying(kinds ...contract.ReceiptKind) *gateRecorder {
	recorder := &gateRecorder{denied: map[contract.ReceiptKind]bool{}}
	for _, kind := range kinds {
		recorder.denied[kind] = true
	}
	return recorder
}

func (r *gateRecorder) gate(kind contract.ReceiptKind, candidate any) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen = append(r.seen, seenEffect{kind: kind, typ: reflect.TypeOf(candidate)})
	if r.denied[kind] {
		// The production gate answers a typed capacity fault; keep the sentinel
		// for errors.Is and the canonical code for the operation record.
		return fmt.Errorf("%w: %w", errGateDenied, &contract.Fault{Code: "response_budget"})
	}
	return nil
}

func (r *gateRecorder) call(owner contract.Owner) contract.Call {
	return contract.Call{Owner: owner, BeforeEffect: r.gate}
}

func (r *gateRecorder) deny(kinds ...contract.ReceiptKind) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, kind := range kinds {
		r.denied[kind] = true
	}
}

func (r *gateRecorder) allowAll() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.denied = map[contract.ReceiptKind]bool{}
}

func (r *gateRecorder) effects() []seenEffect {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]seenEffect(nil), r.seen...)
}

func (r *gateRecorder) kinds() []contract.ReceiptKind {
	r.mu.Lock()
	defer r.mu.Unlock()
	kinds := make([]contract.ReceiptKind, 0, len(r.seen))
	for _, effect := range r.seen {
		kinds = append(kinds, effect.kind)
	}
	return kinds
}

func faultCodeOf(t *testing.T, err error) contract.ErrorCode {
	t.Helper()
	var fault *contract.Fault
	if !errors.As(err, &fault) {
		t.Fatalf("error %v is not a contract fault", err)
	}
	return fault.Code
}

func requireKinds(t *testing.T, recorder *gateRecorder, want ...contract.ReceiptKind) {
	t.Helper()
	if got := recorder.kinds(); !slices.Equal(got, want) {
		t.Fatalf("gate kinds = %v, want %v", got, want)
	}
}

// attachBareSession publishes an endpoint with a session that has never dialed.
// The reconnect facade reaches its gate before any transport work, so a denied
// reconnect can be proven without a network.
func attachBareSession(t *testing.T, svc *Service, owner contract.Owner) (*endpoint, contract.ConnectionID) {
	t.Helper()
	rawID, err := svc.newPublicID()
	if err != nil {
		t.Fatal(err)
	}
	binding := contract.Binding{
		Owner:        owner,
		TargetID:     "target-1",
		TargetRef:    "ref-1",
		ConnectionID: contract.ConnectionID(rawID),
	}
	session := &rdpSession{host: "127.0.0.1:9", life: context.Background()}
	ep := &endpoint{
		svc:      svc,
		binding:  binding,
		public:   publicBinding(binding),
		mode:     modeRemote,
		elements: &elementStore{},
		session:  session,
	}
	ep.manager = svc.newManager(binding, nil)
	svc.mu.Lock()
	svc.byConnection[binding.ConnectionID] = ep
	svc.endpoints[contract.Endpoint{ConnectionID: binding.ConnectionID}] = ep
	svc.mu.Unlock()
	return ep, binding.ConnectionID
}

func TestNilGateFailsClosedForEveryFacade(t *testing.T) {
	svc, _, _ := newFacade(t,
		[]contract.Target{
			remoteTestTarget("target-1", "rdp_wait"),
			localTestTarget("local-1", "rdp_wait"),
		},
		map[contract.PrincipalID]map[contract.ToolName]bool{
			"alice": {"rdp_wait": true},
		})
	call := contract.Call{Owner: ownerOf("alice")}

	if _, err := svc.Connect(context.Background(), call, "target-1"); faultCodeOf(t, err) != "response_budget" {
		t.Fatalf("connect without a gate = %v, want response_budget", err)
	}
	if page, err := svc.Connections(context.Background(), call.Owner, contract.ListQuery{}); err != nil || len(page.Items) != 0 {
		t.Fatalf("a denied connect published an endpoint: %+v, %v", page, err)
	}

	if _, err := svc.OpenLocalTarget(context.Background(), call, "local-1"); faultCodeOf(t, err) != "response_budget" {
		t.Fatalf("local target without a gate = %v, want response_budget", err)
	}
	if got := len(svc.snapshotEndpoints()); got != 0 {
		t.Fatalf("a denied local target published %d endpoint(s)", got)
	}
}

func TestConnectGateDenialPublishesNoEndpoint(t *testing.T) {
	svc, _, _ := newFacade(t,
		[]contract.Target{remoteTestTarget("target-1", "rdp_wait")},
		map[contract.PrincipalID]map[contract.ToolName]bool{"alice": {"rdp_wait": true}})
	recorder := denying("connection")

	if _, err := svc.Connect(context.Background(), recorder.call(ownerOf("alice")), "target-1"); !errors.Is(err, errGateDenied) {
		t.Fatalf("connect with a denying gate = %v, want the gate error", err)
	}
	requireKinds(t, recorder, "connection")
	effects := recorder.effects()
	if effects[0].typ != reflect.TypeOf(contract.ConnectionInfo{}) {
		t.Fatalf("connection candidate type = %v", effects[0].typ)
	}
	if page, err := svc.Connections(context.Background(), ownerOf("alice"), contract.ListQuery{}); err != nil || len(page.Items) != 0 {
		t.Fatalf("a denied connect published an endpoint: %+v, %v", page, err)
	}
}

func TestCloseConnectionGateDenialKeepsTheEndpoint(t *testing.T) {
	svc, _, _ := newFacade(t,
		[]contract.Target{remoteTestTarget("target-1", "rdp_wait")},
		map[contract.PrincipalID]map[contract.ToolName]bool{"alice": {"rdp_wait": true}})
	owner := ownerOf("alice")
	allow := denying()
	info, err := svc.Connect(context.Background(), allow.call(owner), "target-1")
	if err != nil {
		t.Fatalf("connect: %v", err)
	}

	recorder := denying("connection")
	if _, err := svc.CloseConnection(context.Background(), recorder.call(owner), info.ID); !errors.Is(err, errGateDenied) {
		t.Fatalf("close with a denying gate = %v, want the gate error", err)
	}
	page, err := svc.Connections(context.Background(), owner, contract.ListQuery{})
	if err != nil || len(page.Items) != 1 || page.Items[0].ID != info.ID {
		t.Fatalf("a denied close removed the endpoint: %+v, %v", page, err)
	}

	closed, err := svc.CloseConnection(context.Background(), allow.call(owner), info.ID)
	if err != nil {
		t.Fatalf("allowed close: %v", err)
	}
	if closed.State != contract.State("completed") {
		t.Fatalf("closed state = %q", closed.State)
	}
	if _, err := svc.endpointByConnection(owner, info.ID); err == nil {
		t.Fatal("the endpoint stayed published after an allowed close")
	}
}

func TestOpenLocalTargetGateDenialPublishesNothing(t *testing.T) {
	svc, _, _ := newFacade(t,
		[]contract.Target{localTestTarget("local-1", "rdp_wait")},
		map[contract.PrincipalID]map[contract.ToolName]bool{"alice": {"rdp_wait": true}})
	recorder := denying("local_target")

	if _, err := svc.OpenLocalTarget(context.Background(), recorder.call(ownerOf("alice")), "local-1"); !errors.Is(err, errGateDenied) {
		t.Fatalf("local target with a denying gate = %v, want the gate error", err)
	}
	requireKinds(t, recorder, "local_target")
	effects := recorder.effects()
	if effects[0].typ != reflect.TypeOf(contract.LocalTargetInfo{}) {
		t.Fatalf("local target candidate type = %v", effects[0].typ)
	}
	if got := len(svc.snapshotEndpoints()); got != 0 {
		t.Fatalf("a denied local target published %d endpoint(s)", got)
	}
}

func TestReconnectGateDenialLeavesTheSessionUntouched(t *testing.T) {
	svc, _, _ := newFacade(t, nil, nil)
	owner := ownerOf("alice")
	ep, id := attachBareSession(t, svc, owner)

	recorder := denying("connection")
	if _, err := svc.Reconnect(context.Background(), recorder.call(owner), id); !errors.Is(err, errGateDenied) {
		t.Fatalf("reconnect with a denying gate = %v, want the gate error", err)
	}
	requireKinds(t, recorder, "connection")
	ep.mu.Lock()
	connected := ep.session.connected || ep.session.conn != nil
	ep.mu.Unlock()
	if connected {
		t.Fatal("a denied reconnect touched the session")
	}

	if _, err := svc.Reconnect(context.Background(), contract.Call{Owner: owner}, id); faultCodeOf(t, err) != "response_budget" {
		t.Fatalf("reconnect without a gate = %v, want response_budget", err)
	}
}

func (h *managedHarness) operationSnapshots() []contract.OperationInfo {
	h.svc.opsMu.Lock()
	ops := make([]*managedOperation, 0, len(h.svc.ops))
	for _, op := range h.svc.ops {
		ops = append(ops, op)
	}
	h.svc.opsMu.Unlock()
	out := make([]contract.OperationInfo, 0, len(ops))
	for _, op := range ops {
		out = append(out, op.snapshot())
	}
	return out
}

func TestManagedOperationGateDenialPublishesNoOperation(t *testing.T) {
	h := newManagedHarness(t, managedConfig{})
	recorder := denying("operation")

	reply, err := h.svc.Invoke(context.Background(), recorder.call(h.ep.binding.Owner), h.shellRequest("whoami"))
	if !errors.Is(err, errGateDenied) {
		t.Fatalf("managed invoke with a denying operation gate = %v, want the gate error", err)
	}
	if reply.Operation != nil || reply.Task != nil {
		t.Fatalf("a denied operation returned handles: %+v", reply)
	}
	if ops := h.operationSnapshots(); len(ops) != 0 {
		t.Fatalf("a denied operation was published: %+v", ops)
	}
	if calls := h.wireCalls(); calls != 0 {
		t.Fatalf("a denied operation reached the agent with %d call(s)", calls)
	}
	requireKinds(t, recorder, "operation")
	effects := recorder.effects()
	if effects[0].typ != reflect.TypeOf(contract.OperationInfo{}) {
		t.Fatalf("operation candidate type = %v", effects[0].typ)
	}
	if writer := h.outputs.last(); writer == nil || !writer.abortedState() {
		t.Fatal("the prepared writer was not released after the denial")
	}
}

func TestManagedTaskGateDenialStopsTheOperationWithTheGateFault(t *testing.T) {
	h := newManagedHarness(t, managedConfig{})
	recorder := denying("task")

	_, err := h.svc.Invoke(context.Background(), recorder.call(h.ep.binding.Owner), h.shellRequest("whoami"))
	if !errors.Is(err, errGateDenied) {
		t.Fatalf("managed invoke with a denying task gate = %v, want the gate error", err)
	}
	ops := h.operationSnapshots()
	if len(ops) != 1 {
		t.Fatalf("operations after task denial = %d, want the admitted one", len(ops))
	}
	if ops[0].State != contract.State("failed") {
		t.Fatalf("operation state = %q, want failed", ops[0].State)
	}
	if ops[0].Fault == nil || ops[0].Fault.Code != "response_budget" {
		t.Fatalf("operation fault = %+v, want the gate's response_budget", ops[0].Fault)
	}
	if calls := h.wireCalls(); calls != 0 {
		t.Fatalf("a denied task reached the agent with %d call(s)", calls)
	}
	requireKinds(t, recorder, "operation", "task")
	effects := recorder.effects()
	if effects[1].typ != reflect.TypeOf(contract.TaskInfo{}) {
		t.Fatalf("task candidate type = %v", effects[1].typ)
	}
	if writer := h.outputs.last(); writer == nil || !writer.abortedState() {
		t.Fatal("the prepared writer was not released after the denial")
	}
}

func TestCancelOperationGateDenialKeepsTheOperationRunning(t *testing.T) {
	h := newManagedHarness(t, managedConfig{})
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	stubShell(t, func(ctx context.Context, command string, timeout time.Duration) (string, error) {
		started <- struct{}{}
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
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the tool never started")
	}

	recorder := denying("cancel")
	if _, err := h.svc.CancelOperation(context.Background(), recorder.call(h.call().Owner), reply.Operation.ID); !errors.Is(err, errGateDenied) {
		t.Fatalf("cancel with a denying gate = %v, want the gate error", err)
	}
	live, err := h.svc.OperationStatus(context.Background(), h.call().Owner, reply.Operation.ID)
	if err != nil {
		t.Fatalf("operation status: %v", err)
	}
	if live.State != "pending" && live.State != "running" {
		t.Fatalf("a denied cancel changed the operation to %q", live.State)
	}
	requireKinds(t, recorder, "cancel")

	recorder.allowAll()
	receipt, err := h.svc.CancelOperation(context.Background(), recorder.call(h.call().Owner), reply.Operation.ID)
	if err != nil || receipt.State != contract.State("cancelled") {
		t.Fatalf("allowed cancel = %+v, %v", receipt, err)
	}
	if final := waitOperation(t, h.svc, h.call().Owner, reply.Operation.ID); final.State != contract.State("cancelled") {
		t.Fatalf("cancelled operation ended %q", final.State)
	}
	close(release)
}

func TestCancelTaskGateDenialKeepsTheTaskRunning(t *testing.T) {
	m := newTestTaskManager(t)
	started := make(chan contract.TaskID, 1)
	release := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _, _ = m.run(context.Background(), "rdp_wait", "Wait", time.Minute, nil,
			func(ctx context.Context) (toolResult, error) {
				started <- m.list("alice", statusRunning)[0].ID
				select {
				case <-release:
				case <-ctx.Done():
				}
				return toolResult{}, ctx.Err()
			})
	}()
	id := <-started

	recorder := denying("cancel")
	if _, err := m.cancelTask(recorder.gate, "alice", id); !errors.Is(err, errGateDenied) {
		t.Fatalf("cancel with a denying gate = %v, want the gate error", err)
	}
	if task, ok := m.get("alice", id); !ok || task.State != contract.State("running") {
		t.Fatalf("a denied cancel changed the task: %+v", task)
	}
	if _, err := m.cancelTask(gateFor(contract.Call{}), "alice", id); faultCodeOf(t, err) != "response_budget" {
		t.Fatalf("cancel with an ungated call = %v, want response_budget", err)
	}
	if _, err := m.cancelTask(allowEffect, "alice", id); err != nil {
		t.Fatalf("allowed cancel: %v", err)
	}
	<-done
}

type fakeUploadReceiver struct {
	mu                                 sync.Mutex
	began, chunked, committed, aborted int
}

func (f *fakeUploadReceiver) Begin(_ context.Context, _ contract.Call, in contract.UploadBegin) (contract.UploadInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.began++
	return contract.UploadInfo{ID: "upload-1", Binding: publicBinding(in.Binding), SizeBytes: in.SizeBytes, State: "pending"}, nil
}

func (f *fakeUploadReceiver) Chunk(_ context.Context, _ contract.Call, in contract.UploadChunk) (contract.ChunkReceipt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.chunked++
	return contract.ChunkReceipt{Upload: contract.UploadInfo{ID: in.ID}, Offset: in.Offset, Length: int64(len(in.Data))}, nil
}

func (f *fakeUploadReceiver) Commit(_ context.Context, _ contract.Call, id contract.UploadID) (contract.UploadInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.committed++
	return contract.UploadInfo{ID: id, State: "completed"}, nil
}

func (f *fakeUploadReceiver) Abort(_ context.Context, _ contract.Call, id contract.UploadID) (contract.UploadInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.aborted++
	return contract.UploadInfo{ID: id, State: "cancelled"}, nil
}

func (f *fakeUploadReceiver) Status(_ context.Context, _ contract.Owner, id contract.UploadID) (contract.UploadInfo, error) {
	return contract.UploadInfo{ID: id}, nil
}

func (f *fakeUploadReceiver) counts() (began, chunked, committed, aborted int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.began, f.chunked, f.committed, f.aborted
}

func uploadFacade(t *testing.T) (*Service, *fakeUploadReceiver) {
	t.Helper()
	svc, _, _ := newFacade(t,
		[]contract.Target{localTestTarget("local-1", "rdp_wait")},
		map[contract.PrincipalID]map[contract.ToolName]bool{"alice": {"rdp_wait": true}})
	receiver := &fakeUploadReceiver{}
	svc.deps.Uploads = receiver
	return svc, receiver
}

func TestUploadFacadesGateEveryEffect(t *testing.T) {
	svc, receiver := uploadFacade(t)
	recorder := denying()
	call := recorder.call(ownerOf("alice"))
	info, err := svc.OpenLocalTarget(context.Background(), call, "local-1")
	if err != nil {
		t.Fatalf("open local target: %v", err)
	}
	endpoint := contract.Endpoint{LocalTargetRef: info.Ref}
	var digest [32]byte

	recorder.deny("upload_begin")
	if _, err := svc.BeginUpload(context.Background(), call, endpoint, "C:/out.bin", 3, digest); !errors.Is(err, errGateDenied) {
		t.Fatalf("begin with a denying gate = %v, want the gate error", err)
	}
	if began, _, _, _ := receiver.counts(); began != 0 {
		t.Fatalf("a denied begin reached the receiver %d time(s)", began)
	}
	recorder.allowAll()
	if _, err := svc.BeginUpload(context.Background(), call, endpoint, "C:/out.bin", 3, digest); err != nil {
		t.Fatalf("allowed begin: %v", err)
	}

	chunk := contract.UploadChunk{ID: "upload-1", Offset: 0, Data: []byte("abc")}
	recorder.deny("upload_chunk")
	if _, err := svc.UploadChunk(context.Background(), call, chunk); !errors.Is(err, errGateDenied) {
		t.Fatalf("chunk with a denying gate = %v, want the gate error", err)
	}
	recorder.allowAll()
	if _, err := svc.UploadChunk(context.Background(), call, chunk); err != nil {
		t.Fatalf("allowed chunk: %v", err)
	}

	recorder.deny("upload_commit")
	if _, err := svc.CommitUpload(context.Background(), call, "upload-1"); !errors.Is(err, errGateDenied) {
		t.Fatalf("commit with a denying gate = %v, want the gate error", err)
	}
	recorder.allowAll()
	if _, err := svc.CommitUpload(context.Background(), call, "upload-1"); err != nil {
		t.Fatalf("allowed commit: %v", err)
	}

	recorder.deny("upload_abort")
	if _, err := svc.AbortUpload(context.Background(), call, "upload-1"); !errors.Is(err, errGateDenied) {
		t.Fatalf("abort with a denying gate = %v, want the gate error", err)
	}
	recorder.allowAll()
	if _, err := svc.AbortUpload(context.Background(), call, "upload-1"); err != nil {
		t.Fatalf("allowed abort: %v", err)
	}

	if began, chunked, committed, aborted := receiver.counts(); began != 1 || chunked != 1 || committed != 1 || aborted != 1 {
		t.Fatalf("receiver calls = begin %d, chunk %d, commit %d, abort %d", began, chunked, committed, aborted)
	}
	kinds := recorder.kinds()
	want := []contract.ReceiptKind{"local_target", "upload_begin", "upload_begin", "upload_chunk", "upload_chunk", "upload_commit", "upload_commit", "upload_abort", "upload_abort"}
	if !slices.Equal(kinds, want) {
		t.Fatalf("gate kinds = %v, want %v", kinds, want)
	}
	types := map[contract.ReceiptKind]reflect.Type{}
	for _, effect := range recorder.effects() {
		types[effect.kind] = effect.typ
	}
	checks := map[contract.ReceiptKind]reflect.Type{
		"upload_begin":  reflect.TypeOf(contract.UploadInfo{}),
		"upload_chunk":  reflect.TypeOf(contract.ChunkReceipt{}),
		"upload_commit": reflect.TypeOf(contract.UploadInfo{}),
		"upload_abort":  reflect.TypeOf(contract.UploadInfo{}),
	}
	for kind, want := range checks {
		if got := types[kind]; got != want {
			t.Fatalf("%s candidate type = %v, want %v", kind, got, want)
		}
	}

	if _, err := svc.BeginUpload(context.Background(), contract.Call{Owner: ownerOf("alice")}, endpoint, "C:/out.bin", 3, digest); faultCodeOf(t, err) != "response_budget" {
		t.Fatalf("begin without a gate = %v, want response_budget", err)
	}
}

func TestGateCandidateTypeMismatchIsRejected(t *testing.T) {
	// The facade candidate must match the closed kind table; a wrong type is a
	// contract error, never a silently allowed effect.
	err := contract.CheckEffect(callFor(ownerOf("alice")), "connection", contract.TaskInfo{})
	if err == nil || errors.Is(err, errGateDenied) {
		t.Fatalf("a mismatched candidate = %v, want a contract rejection", err)
	}
}
