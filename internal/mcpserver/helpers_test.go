package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/toolargs"
)

const (
	testGeneration = contract.Generation("gen-1")
	testPrincipal  = contract.PrincipalID("local")
	testHandle     = "0123456789abcdef0123456789abcdef"
	testHandleB    = "fedcba9876543210fedcba9876543210"
	testAt         = "2026-01-02T03:04:05Z"
)

// testLimits is an explicit small-budget fixture for adapter unit tests, not
// the shipped defaults; shipped-default admission is covered by
// TestShippedDefaultsServeCallsThroughStdio.
func testLimits() contract.Limits {
	return contract.Limits{
		MaxArgumentBytes: 4 << 20,
		ListItemsMax:     1000,
		SSH:              contract.SSHLimits{CommandTimeout: 30 * time.Second, CommandTimeoutMax: 600 * time.Second},
		RDP: contract.RDPLimits{
			ShellTimeout: 30 * time.Second, ShellTimeoutMax: 600 * time.Second,
			ToolTimeout: 180 * time.Second, ToolTimeoutMax: 600 * time.Second,
			ChunkBytes: 65536, MaxElements: 500, MaxImageWidth: 16384, MaxImagePixels: 16777216,
		},
		Input:  contract.InputLimits{ChunkBytes: 65536, MaxUploadBytes: 268435456},
		Output: contract.OutputLimits{MaxResponseBytes: 1 << 20, PageBytesDefault: 65536, PageBytesMax: 262144},
	}
}

func testOptions() Options {
	return Options{
		Generation:     testGeneration,
		LocalPrincipal: testPrincipal,
		Limits:         testLimits(),
		Mode:           contract.ProcessMode("serve"),
	}
}

func testBinding() contract.PublicBinding {
	return contract.PublicBinding{
		TargetID:         "router",
		TargetRef:        "target-1",
		ConnectionID:     testHandle,
		LocalTargetRef:   testHandleB,
		ServerGeneration: testGeneration,
		AgentGeneration:  testGeneration,
	}
}

func testStream() contract.StreamInfo {
	return contract.StreamInfo{
		Block:         contract.BlockSpec{Index: 0, Kind: contract.BlockKind("text"), Stream: "stdout", MIME: "text/plain"},
		InitialCursor: "c1",
	}
}

func testResultInfo() contract.ResultInfo {
	return contract.ResultInfo{
		Ref:       testHandle,
		Binding:   testBinding(),
		State:     contract.State("sealed"),
		Integrity: contract.Integrity("ok"),
		Streams:   []contract.StreamInfo{testStream()},
	}
}

func testConnectionInfo() contract.ConnectionInfo {
	at, _ := time.Parse(time.RFC3339, testAt)
	return contract.ConnectionInfo{
		ID:        testHandle,
		Binding:   testBinding(),
		State:     contract.State("ready"),
		CreatedAt: at,
	}
}

func testJobInfo() contract.JobInfo {
	at, _ := time.Parse(time.RFC3339, testAt)
	return contract.JobInfo{
		ID:           testHandle,
		ConnectionID: testHandle,
		Binding:      testBinding(),
		State:        contract.State("running"),
		CreatedAt:    at,
		Output:       testResultInfo(),
	}
}

func testUploadInfo() contract.UploadInfo {
	at, _ := time.Parse(time.RFC3339, testAt)
	return contract.UploadInfo{
		ID:        testHandle,
		Binding:   testBinding(),
		Purpose:   contract.UploadPurpose("command"),
		State:     contract.State("staging"),
		ExpiresAt: at,
	}
}

func testPage() contract.Page {
	return contract.Page{
		Ref:        testHandle,
		Cursor:     "c1",
		PageBytes:  2,
		Data:       []byte("hi"),
		Block:      contract.BlockSpec{Index: 0, Kind: contract.BlockKind("text"), Stream: "stdout", MIME: "text/plain"},
		NextCursor: "c2",
		EOF:        true,
		Integrity:  contract.Integrity("ok"),
		Ack:        contract.PageAck{Cursor: "c2"},
	}
}

func testReply() contract.RDPReply {
	return contract.RDPReply{Inline: []contract.InlineBlock{
		{Kind: contract.BlockKind("text"), Text: "ok", MIME: "text/plain"},
	}}
}

// fakeBackend implements every consumer-owned port with deterministic DTOs and
// records effects. It never contacts a network, a process or a file.
type fakeBackend struct {
	t       *testing.T
	mu      sync.Mutex
	effects []string
	owners  []contract.Owner
	// violations records contract breaches observed inside a port call. A fake
	// must never call t.Fatalf from a protocol goroutine.
	violations []string
	// requireGate mirrors the managers: a mutation is only admitted when the
	// call carries a gate and that gate accepts the candidate receipt.
	requireGate bool
}

func (f *fakeBackend) violate(format string, args ...any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.violations = append(f.violations, fmt.Sprintf(format, args...))
}

func (f *fakeBackend) violationsSnapshot() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.violations...)
}

func (f *fakeBackend) record(effect string, owner contract.Owner) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.effects = append(f.effects, effect)
	f.owners = append(f.owners, owner)
}

func (f *fakeBackend) effectCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.effects)
}

func (f *fakeBackend) gated(call contract.Call, kind contract.ReceiptKind, candidate any) error {
	if !f.requireGate {
		return nil
	}
	if call.BeforeEffect == nil {
		f.violate("mutation %q arrived without an effect gate", kind)
		return &contract.Fault{Code: "response_budget"}
	}
	return call.BeforeEffect(kind, candidate)
}

func (f *fakeBackend) Connect(_ context.Context, call contract.Call, selection contract.TargetSelection) (contract.ConnectionInfo, error) {
	if selection.TargetID == "" && selection.Raw == nil {
		f.violate("ssh connect arrived without a profile or raw selection")
	}
	if selection.TargetID != "" && selection.Raw != nil {
		f.violate("ssh connect arrived with both a profile and a raw selection")
	}
	if err := f.gated(call, "connection", testConnectionInfo()); err != nil {
		return contract.ConnectionInfo{}, err
	}
	f.record("ssh_connect", call.Owner)
	return testConnectionInfo(), nil
}

func (f *fakeBackend) Reconnect(_ context.Context, call contract.Call, _ contract.ConnectionID) (contract.ConnectionInfo, error) {
	if err := f.gated(call, "connection", testConnectionInfo()); err != nil {
		return contract.ConnectionInfo{}, err
	}
	f.record("ssh_reconnect", call.Owner)
	return testConnectionInfo(), nil
}

func (f *fakeBackend) CloseConnection(_ context.Context, call contract.Call, _ contract.ConnectionID) (contract.ConnectionInfo, error) {
	if err := f.gated(call, "connection", testConnectionInfo()); err != nil {
		return contract.ConnectionInfo{}, err
	}
	f.record("ssh_close", call.Owner)
	return testConnectionInfo(), nil
}

func (f *fakeBackend) Connections(_ context.Context, owner contract.Owner, _ contract.ListQuery) (contract.ConnectionPage, error) {
	f.record("ssh_connections", owner)
	return contract.ConnectionPage{Items: []contract.ConnectionInfo{testConnectionInfo()}, Limit: 50}, nil
}

func (f *fakeBackend) Execute(_ context.Context, call contract.Call, _ toolargs.SSHExecute) (contract.JobInfo, error) {
	if err := f.gated(call, "job", testJobInfo()); err != nil {
		return contract.JobInfo{}, err
	}
	f.record("ssh_execute", call.Owner)
	return testJobInfo(), nil
}

func (f *fakeBackend) JobStatus(_ context.Context, owner contract.Owner, _ contract.JobID) (contract.JobInfo, error) {
	f.record("ssh_job_status", owner)
	return testJobInfo(), nil
}

func (f *fakeBackend) Jobs(_ context.Context, owner contract.Owner, _ contract.ConnectionID, _ contract.ListQuery) (contract.JobPage, error) {
	f.record("ssh_jobs", owner)
	return contract.JobPage{Items: []contract.JobInfo{testJobInfo()}, Limit: 50}, nil
}

func (f *fakeBackend) CancelJob(_ context.Context, call contract.Call, id contract.JobID) (contract.CancelReceipt, error) {
	receipt := contract.CancelReceipt{Reference: string(id), State: contract.State("cancelled")}
	if err := f.gated(call, "cancel", receipt); err != nil {
		return contract.CancelReceipt{}, err
	}
	f.record("ssh_job_cancel", call.Owner)
	return receipt, nil
}

func (f *fakeBackend) Resume(_ context.Context, call contract.Call, id contract.ConnectionID, ids []contract.JobID) (contract.ResumeReceipt, error) {
	receipt := contract.ResumeReceipt{ConnectionID: id, JobIDs: ids, State: contract.State("tracking")}
	if err := f.gated(call, "resume", receipt); err != nil {
		return contract.ResumeReceipt{}, err
	}
	f.record("ssh_jobs_resume", call.Owner)
	return receipt, nil
}

func (f *fakeBackend) BeginCommandUpload(_ context.Context, call contract.Call, _ contract.ConnectionID, _ int64, _ [32]byte) (contract.UploadInfo, error) {
	info := testUploadInfo()
	if err := f.gated(call, "upload_begin", info); err != nil {
		return contract.UploadInfo{}, err
	}
	f.record("ssh_upload_begin", call.Owner)
	return info, nil
}

func (f *fakeBackend) CommandUploadChunk(_ context.Context, call contract.Call, chunk contract.UploadChunk) (contract.ChunkReceipt, error) {
	receipt := contract.ChunkReceipt{Upload: testUploadInfo(), Offset: chunk.Offset, Length: int64(len(chunk.Data))}
	if err := f.gated(call, "upload_chunk", receipt); err != nil {
		return contract.ChunkReceipt{}, err
	}
	f.record("ssh_upload_chunk", call.Owner)
	return receipt, nil
}

func (f *fakeBackend) CommitCommandUpload(_ context.Context, call contract.Call, _ contract.UploadID) (contract.UploadInfo, error) {
	info := testUploadInfo()
	if err := f.gated(call, "upload_commit", info); err != nil {
		return contract.UploadInfo{}, err
	}
	f.record("ssh_upload_commit", call.Owner)
	return info, nil
}

func (f *fakeBackend) AbortCommandUpload(_ context.Context, call contract.Call, _ contract.UploadID) (contract.UploadInfo, error) {
	info := testUploadInfo()
	if err := f.gated(call, "upload_abort", info); err != nil {
		return contract.UploadInfo{}, err
	}
	f.record("ssh_upload_abort", call.Owner)
	return info, nil
}

func (f *fakeBackend) CommandUploadStatus(_ context.Context, owner contract.Owner, _ contract.UploadID) (contract.UploadInfo, error) {
	f.record("ssh_upload_status", owner)
	return testUploadInfo(), nil
}

func (f *fakeBackend) CloseConnectionRDP(_ context.Context, call contract.Call, _ contract.ConnectionID) (contract.ConnectionInfo, error) {
	if err := f.gated(call, "connection", testConnectionInfo()); err != nil {
		return contract.ConnectionInfo{}, err
	}
	f.record("rdp_close", call.Owner)
	return testConnectionInfo(), nil
}

func (f *fakeBackend) ConnectRDP(_ context.Context, call contract.Call, id contract.TargetID) (contract.ConnectionInfo, error) {
	if id == "" {
		f.violate("rdp connect arrived without a target")
	}
	if err := f.gated(call, "connection", testConnectionInfo()); err != nil {
		return contract.ConnectionInfo{}, err
	}
	f.record("rdp_connect", call.Owner)
	return testConnectionInfo(), nil
}

func (f *fakeBackend) ConnectionsRDP(_ context.Context, owner contract.Owner, _ contract.ListQuery) (contract.ConnectionPage, error) {
	f.record("rdp_connections", owner)
	return contract.ConnectionPage{Items: []contract.ConnectionInfo{testConnectionInfo()}, Limit: 50}, nil
}

func (f *fakeBackend) OpenLocalTarget(_ context.Context, call contract.Call, _ contract.TargetID) (contract.LocalTargetInfo, error) {
	info := contract.LocalTargetInfo{Ref: testHandleB, Binding: testBinding(), Capabilities: []contract.ToolName{"rdp_snapshot"}}
	if err := f.gated(call, "local_target", info); err != nil {
		return contract.LocalTargetInfo{}, err
	}
	f.record("rdp_local_target_open", call.Owner)
	return info, nil
}

func (f *fakeBackend) Invoke(_ context.Context, call contract.Call, request toolargs.RDPRequest) (contract.RDPReply, error) {
	f.record("rdp_invoke", call.Owner)
	if request.Name == "rdp_snapshot" {
		return contract.RDPReply{Inline: []contract.InlineBlock{
			{Kind: contract.BlockKind("image"), Data: []byte("png-bytes"), MIME: "image/png"},
			{Kind: contract.BlockKind("text"), Text: "ok", MIME: "text/plain"},
		}}, nil
	}
	return testReply(), nil
}

func (f *fakeBackend) OperationStatus(_ context.Context, owner contract.Owner, _ contract.OperationID) (contract.OperationInfo, error) {
	f.record("rdp_operation_status", owner)
	return testOperationInfo(), nil
}

func (f *fakeBackend) Operations(_ context.Context, owner contract.Owner, _ contract.ListQuery) (contract.OperationPage, error) {
	f.record("rdp_operation_list", owner)
	return contract.OperationPage{Items: []contract.OperationInfo{testOperationInfo()}, Limit: 50}, nil
}

func (f *fakeBackend) CancelOperation(_ context.Context, call contract.Call, id contract.OperationID) (contract.CancelReceipt, error) {
	receipt := contract.CancelReceipt{Reference: string(id), State: contract.State("cancelled")}
	if err := f.gated(call, "cancel", receipt); err != nil {
		return contract.CancelReceipt{}, err
	}
	f.record("rdp_operation_cancel", call.Owner)
	return receipt, nil
}

func (f *fakeBackend) TaskStatus(_ context.Context, owner contract.Owner, _ contract.TaskQuery) (contract.TaskPage, error) {
	f.record("rdp_task_status", owner)
	return contract.TaskPage{Items: []contract.TaskInfo{testTaskInfo()}, Limit: 50}, nil
}

func (f *fakeBackend) RunningTasks(_ context.Context, owner contract.Owner, _ contract.Endpoint, _ contract.ListQuery) (contract.TaskPage, error) {
	f.record("rdp_running_tasks", owner)
	return contract.TaskPage{Items: []contract.TaskInfo{testTaskInfo()}, Limit: 50}, nil
}

func (f *fakeBackend) CancelTask(_ context.Context, call contract.Call, id contract.TaskID) (contract.CancelReceipt, error) {
	receipt := contract.CancelReceipt{Reference: string(id), State: contract.State("cancelled")}
	if err := f.gated(call, "cancel", receipt); err != nil {
		return contract.CancelReceipt{}, err
	}
	f.record("rdp_cancel_task", call.Owner)
	return receipt, nil
}

func (f *fakeBackend) BeginUpload(_ context.Context, call contract.Call, _ contract.Endpoint, _ string, _ int64, _ [32]byte) (contract.UploadInfo, error) {
	info := testUploadInfo()
	if err := f.gated(call, "upload_begin", info); err != nil {
		return contract.UploadInfo{}, err
	}
	f.record("rdp_upload_begin", call.Owner)
	return info, nil
}

func (f *fakeBackend) UploadChunk(_ context.Context, call contract.Call, chunk contract.UploadChunk) (contract.ChunkReceipt, error) {
	receipt := contract.ChunkReceipt{Upload: testUploadInfo(), Offset: chunk.Offset, Length: int64(len(chunk.Data))}
	if err := f.gated(call, "upload_chunk", receipt); err != nil {
		return contract.ChunkReceipt{}, err
	}
	f.record("rdp_upload_chunk", call.Owner)
	return receipt, nil
}

func (f *fakeBackend) CommitUpload(_ context.Context, call contract.Call, _ contract.UploadID) (contract.UploadInfo, error) {
	info := testUploadInfo()
	if err := f.gated(call, "upload_commit", info); err != nil {
		return contract.UploadInfo{}, err
	}
	f.record("rdp_upload_commit", call.Owner)
	return info, nil
}

func (f *fakeBackend) AbortUpload(_ context.Context, call contract.Call, _ contract.UploadID) (contract.UploadInfo, error) {
	info := testUploadInfo()
	if err := f.gated(call, "upload_abort", info); err != nil {
		return contract.UploadInfo{}, err
	}
	f.record("rdp_upload_abort", call.Owner)
	return info, nil
}

func (f *fakeBackend) UploadStatus(_ context.Context, owner contract.Owner, _ contract.UploadID) (contract.UploadInfo, error) {
	f.record("rdp_upload_status", owner)
	return testUploadInfo(), nil
}

func (f *fakeBackend) Read(_ context.Context, call contract.Call, _ contract.PageRequest) (contract.Page, error) {
	page := testPage()
	if err := f.gated(call, "output_page", page); err != nil {
		return contract.Page{}, err
	}
	f.record("results_read", call.Owner)
	return page, nil
}

func (f *fakeBackend) Status(_ context.Context, owner contract.Owner, _ contract.ResultRef) (contract.ResultInfo, error) {
	f.record("results_status", owner)
	return testResultInfo(), nil
}

func (f *fakeBackend) Targets(_ context.Context, owner contract.Owner, _ contract.ListQuery) (contract.TargetPage, error) {
	f.record("targets_list", owner)
	return contract.TargetPage{Items: []contract.TargetInfo{{
		ID: "router", Label: "Router", Protocol: contract.Protocol("ssh"), Mode: contract.TargetMode("remote"),
		Capabilities: []contract.ToolName{"ssh_connect"},
	}}, Limit: 50}, nil
}

func testOperationInfo() contract.OperationInfo {
	at, _ := time.Parse(time.RFC3339, testAt)
	return contract.OperationInfo{
		ID:               testHandle,
		Binding:          testBinding(),
		State:            contract.State("running"),
		Result:           testResultInfo(),
		CreatedAt:        at,
		AbsoluteDeadline: at.Add(time.Minute),
	}
}

func testTaskInfo() contract.TaskInfo {
	at, _ := time.Parse(time.RFC3339, testAt)
	return contract.TaskInfo{
		ID:          testHandle,
		Binding:     testBinding(),
		OperationID: testHandle,
		ResultRef:   testHandle,
		Tool:        "rdp_snapshot",
		Category:    "read",
		State:       contract.State("running"),
		Integrity:   contract.Integrity("ok"),
		CreatedAt:   at,
	}
}

// newTestServer builds a server over the fake backend and an in-memory client
// session. The client is returned so tests exercise the real protocol path.
func newTestServer(t *testing.T, backend *fakeBackend, mutate func(*Options)) (*Server, *mcp.ClientSession) {
	t.Helper()
	options := testOptions()
	if mutate != nil {
		mutate(&options)
	}
	server, err := NewServer(options, Dependencies{
		SSH:            backend,
		RDP:            rdpPort{backend},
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
	client := mcp.NewClient(&mcp.Implementation{Name: "w9-test", Version: "1"}, nil)
	session, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatalf("connect client: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return server, session
}

// rdpPort adapts fakeBackend to the RDP port with its own method set, so the
// fake can implement both SSH and RDP Connect/Close names without collisions.
type rdpPort struct{ b *fakeBackend }

func (p rdpPort) Connect(ctx context.Context, call contract.Call, id contract.TargetID) (contract.ConnectionInfo, error) {
	return p.b.ConnectRDP(ctx, call, id)
}
func (p rdpPort) CloseConnection(ctx context.Context, call contract.Call, id contract.ConnectionID) (contract.ConnectionInfo, error) {
	return p.b.CloseConnectionRDP(ctx, call, id)
}
func (p rdpPort) Connections(ctx context.Context, owner contract.Owner, q contract.ListQuery) (contract.ConnectionPage, error) {
	return p.b.ConnectionsRDP(ctx, owner, q)
}
func (p rdpPort) OpenLocalTarget(ctx context.Context, call contract.Call, id contract.TargetID) (contract.LocalTargetInfo, error) {
	return p.b.OpenLocalTarget(ctx, call, id)
}
func (p rdpPort) Invoke(ctx context.Context, call contract.Call, req toolargs.RDPRequest) (contract.RDPReply, error) {
	return p.b.Invoke(ctx, call, req)
}
func (p rdpPort) OperationStatus(ctx context.Context, owner contract.Owner, id contract.OperationID) (contract.OperationInfo, error) {
	return p.b.OperationStatus(ctx, owner, id)
}
func (p rdpPort) Operations(ctx context.Context, owner contract.Owner, q contract.ListQuery) (contract.OperationPage, error) {
	return p.b.Operations(ctx, owner, q)
}
func (p rdpPort) CancelOperation(ctx context.Context, call contract.Call, id contract.OperationID) (contract.CancelReceipt, error) {
	return p.b.CancelOperation(ctx, call, id)
}
func (p rdpPort) TaskStatus(ctx context.Context, owner contract.Owner, q contract.TaskQuery) (contract.TaskPage, error) {
	return p.b.TaskStatus(ctx, owner, q)
}
func (p rdpPort) RunningTasks(ctx context.Context, owner contract.Owner, ep contract.Endpoint, q contract.ListQuery) (contract.TaskPage, error) {
	return p.b.RunningTasks(ctx, owner, ep, q)
}
func (p rdpPort) CancelTask(ctx context.Context, call contract.Call, id contract.TaskID) (contract.CancelReceipt, error) {
	return p.b.CancelTask(ctx, call, id)
}
func (p rdpPort) BeginUpload(ctx context.Context, call contract.Call, ep contract.Endpoint, path string, size int64, digest [32]byte) (contract.UploadInfo, error) {
	return p.b.BeginUpload(ctx, call, ep, path, size, digest)
}
func (p rdpPort) UploadChunk(ctx context.Context, call contract.Call, chunk contract.UploadChunk) (contract.ChunkReceipt, error) {
	return p.b.UploadChunk(ctx, call, chunk)
}
func (p rdpPort) CommitUpload(ctx context.Context, call contract.Call, id contract.UploadID) (contract.UploadInfo, error) {
	return p.b.CommitUpload(ctx, call, id)
}
func (p rdpPort) AbortUpload(ctx context.Context, call contract.Call, id contract.UploadID) (contract.UploadInfo, error) {
	return p.b.AbortUpload(ctx, call, id)
}
func (p rdpPort) UploadStatus(ctx context.Context, owner contract.Owner, id contract.UploadID) (contract.UploadInfo, error) {
	return p.b.UploadStatus(ctx, owner, id)
}

// wireCase mirrors testdata/mcp/wire-cases.json.
func readFixture(rel string) ([]byte, error) {
	return os.ReadFile(filepath.Join("..", "..", rel))
}

type wireCase struct {
	Tool      string          `json:"tool"`
	Arguments json.RawMessage `json:"arguments"`
	Raw       json.RawMessage `json:"raw"`
	Reason    string          `json:"reason"`
}

func loadWireCases(t *testing.T) (valid, invalid []wireCase) {
	t.Helper()
	data, err := readFixture("testdata/mcp/wire-cases.json")
	if err != nil {
		t.Fatalf("read wire cases: %v", err)
	}
	var doc struct {
		Valid   []wireCase `json:"valid"`
		Invalid []wireCase `json:"invalid"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("parse wire cases: %v", err)
	}
	if len(doc.Valid) == 0 || len(doc.Invalid) == 0 {
		t.Fatalf("wire cases are empty: %d valid, %d invalid", len(doc.Valid), len(doc.Invalid))
	}
	return doc.Valid, doc.Invalid
}
