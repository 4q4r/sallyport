package ssh

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/input"
	"github.com/4q4r/sallyport/internal/privatefs"
	"github.com/4q4r/sallyport/internal/toolargs"
)

// publishedStateVocabulary reads the state enum of every public DTO that
// carries one from the frozen output-schema fixture. The vocabulary is data,
// never a literal, and it is derived from every schema in the fixture, so a
// schema added with a state property is loaded without editing this file.
func publishedStateVocabulary(t *testing.T) map[string]map[string]bool {
	t.Helper()
	raw, err := os.ReadFile("../../testdata/contracts/output-schemas.json")
	if err != nil {
		t.Fatalf("read the published output schemas: %v", err)
	}
	var schemas map[string]struct {
		Properties map[string]struct {
			Enum []string `json:"enum"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(raw, &schemas); err != nil {
		t.Fatalf("parse the published output schemas: %v", err)
	}
	out := map[string]map[string]bool{}
	for name, schema := range schemas {
		state, ok := schema.Properties["state"]
		if !ok {
			continue
		}
		if len(state.Enum) == 0 {
			t.Fatalf("%s publishes a state property with no enum", name)
		}
		out[name] = map[string]bool{}
		for _, value := range state.Enum {
			out[name][value] = true
		}
	}
	return out
}

// stateVocabulary resolves one schema's enum out of the derived vocabulary. A
// name that the fixture does not publish a state for is a hard failure rather
// than an empty enum, so a renamed or dropped schema cannot silently weaken
// every assertion that used to target it.
func stateVocabulary(t *testing.T, all map[string]map[string]bool, schema string) map[string]bool {
	t.Helper()
	enum, ok := all[schema]
	if !ok {
		t.Fatalf("%s publishes no state property in the frozen output schemas", schema)
	}
	return enum
}

// TestPublishedStateVocabularyDerivesEveryStatefulSchema proves the derived
// vocabulary is not vacuous and does not invent an entry for a schema that
// publishes no state, such as the stateless page projection.
func TestPublishedStateVocabularyDerivesEveryStatefulSchema(t *testing.T) {
	all := publishedStateVocabulary(t)
	if len(all) == 0 {
		t.Fatal("the derived vocabulary is empty")
	}
	if _, ok := all["LocalTargetInfo"]; ok {
		t.Error("LocalTargetInfo publishes no state property but was loaded into the vocabulary")
	}
}

func assertPublishedState(t *testing.T, vocabulary map[string]bool, at string, state contract.State) {
	t.Helper()
	if !vocabulary[string(state)] {
		t.Errorf("%s emitted %q, which the published state enum does not contain", at, state)
	}
}

// TestConnectionProjectionsPublishContractStates proves Connect, the
// Connections page and CloseConnection all emit a published connection state,
// including the terminal handle a true close retains in the page.
func TestConnectionProjectionsPublishContractStates(t *testing.T) {
	connections := stateVocabulary(t, publishedStateVocabulary(t), "ConnectionInfo")
	f := newFixture(t, nil)
	connection := f.connect()
	assertPublishedState(t, connections, "Connect", connection.State)

	running := f.execute("sleep 5000", toolargs.ExecuteOptions{})
	f.waitJob(running.ID, func(info contract.JobInfo) bool { return info.State == "running" })
	f.waitDispatched("sleep 5000")
	retained := f.execute("tag retained", toolargs.ExecuteOptions{})
	f.waitJob(retained.ID, func(info contract.JobInfo) bool { return info.State == "queued" })
	f.loseTransport()
	f.waitTerminal(running.ID)
	f.waitConnection(connection.ID, func(info contract.ConnectionInfo) bool { return info.State == "blocked" })

	page, err := f.mgr.Connections(context.Background(), f.owner, contract.ListQuery{})
	if err != nil {
		t.Fatalf("Connections: %v", err)
	}
	if len(page.Items) == 0 {
		t.Fatal("the retained connection disappeared from the page")
	}
	for _, item := range page.Items {
		assertPublishedState(t, connections, "Connections item", item.State)
	}

	var gated []contract.State
	closeCall := f.call()
	closeCall.BeforeEffect = func(kind contract.ReceiptKind, candidate any) error {
		if kind != "connection" {
			return nil
		}
		if info, ok := candidate.(contract.ConnectionInfo); ok {
			gated = append(gated, info.State)
		}
		return nil
	}
	closed, err := f.mgr.CloseConnection(context.Background(), closeCall, connection.ID)
	if err != nil {
		t.Fatalf("CloseConnection: %v", err)
	}
	assertPublishedState(t, connections, "CloseConnection", closed.State)
	if len(gated) == 0 {
		t.Fatal("CloseConnection never gated a connection candidate")
	}
	for _, state := range gated {
		assertPublishedState(t, connections, "CloseConnection gate candidate", state)
	}

	// The terminal handle stays listable, so the page must publish it too.
	closedPage, err := f.mgr.Connections(context.Background(), f.owner, contract.ListQuery{})
	if err != nil {
		t.Fatalf("Connections after the true close: %v", err)
	}
	for _, item := range closedPage.Items {
		assertPublishedState(t, connections, "Connections item after the true close", item.State)
	}
}

// TestResumeReceiptPublishesContractState proves Reconnect and JobsResume emit
// published states on one recovered connection with retained queued work.
func TestResumeReceiptPublishesContractState(t *testing.T) {
	vocabulary := publishedStateVocabulary(t)
	f := newFixture(t, nil)
	connection := f.connect()
	running := f.execute("sleep 5000", toolargs.ExecuteOptions{})
	f.waitJob(running.ID, func(info contract.JobInfo) bool { return info.State == "running" })
	f.waitDispatched("sleep 5000")
	retained := f.execute("tag retained", toolargs.ExecuteOptions{})
	f.waitJob(retained.ID, func(info contract.JobInfo) bool { return info.State == "queued" })
	f.loseTransport()
	f.waitTerminal(running.ID)
	f.waitConnection(connection.ID, func(info contract.ConnectionInfo) bool {
		return info.State == "blocked" && info.BlockedReason == "awaiting_resume"
	})

	reconnected, err := f.mgr.Reconnect(context.Background(), f.call(), connection.ID)
	if err != nil {
		t.Fatalf("Reconnect: %v", err)
	}
	assertPublishedState(t, stateVocabulary(t, vocabulary, "ConnectionInfo"), "Reconnect", reconnected.State)

	receipt, err := f.mgr.Resume(context.Background(), f.call(), connection.ID, []contract.JobID{retained.ID})
	if err != nil {
		t.Fatalf("Resume: %v", err)
	}
	assertPublishedState(t, stateVocabulary(t, vocabulary, "ResumeReceipt"), "Resume", receipt.State)
}

// TestJobAndCancelReceiptsPublishContractStates proves the job projections and
// every CancelJob surface carry a published state: Execute and JobStatus on a
// running, queued and terminal job, the candidate the cancel effect gate
// inspects, the live cancellation receipt, and the echo a cancel returns when
// it loses the race against a terminal job.
func TestJobAndCancelReceiptsPublishContractStates(t *testing.T) {
	vocabulary := publishedStateVocabulary(t)
	f := newFixture(t, nil)
	f.connect()

	// CancelJob gates the receipt it built before it touches the job, and that
	// candidate is not the value returned on every path, so the gate is captured
	// directly. The terminal echo returns before applyGate, so a live or queued
	// cancellation is what must produce a candidate. The fixture's allowing gate
	// is preserved so the state machine still runs.
	call := f.call()
	allow := call.BeforeEffect
	var gated []contract.State
	call.BeforeEffect = func(kind contract.ReceiptKind, candidate any) error {
		if kind == "cancel" {
			if receipt, ok := candidate.(contract.CancelReceipt); ok {
				gated = append(gated, receipt.State)
			}
		}
		return allow(kind, candidate)
	}

	running := f.execute("sleep 5000", toolargs.ExecuteOptions{})
	assertPublishedState(t, vocabulary["JobInfo"], "Execute", running.State)
	running = f.waitJob(running.ID, func(info contract.JobInfo) bool { return info.State == "running" })
	assertPublishedState(t, vocabulary["JobInfo"], "JobStatus running", running.State)
	f.waitDispatched("sleep 5000")
	queued := f.execute("tag queued", toolargs.ExecuteOptions{})
	queued = f.waitJob(queued.ID, func(info contract.JobInfo) bool { return info.State == "queued" })
	assertPublishedState(t, vocabulary["JobInfo"], "JobStatus queued", queued.State)

	receipt, err := f.mgr.CancelJob(context.Background(), call, queued.ID)
	if err != nil {
		t.Fatalf("CancelJob queued: %v", err)
	}
	assertPublishedState(t, vocabulary["CancelReceipt"], "CancelJob queued", receipt.State)

	live, err := f.mgr.CancelJob(context.Background(), call, running.ID)
	if err != nil {
		t.Fatalf("CancelJob running: %v", err)
	}
	assertPublishedState(t, vocabulary["CancelReceipt"], "CancelJob running", live.State)
	if len(gated) == 0 {
		t.Fatal("CancelJob never gated a cancel candidate")
	}
	for _, state := range gated {
		assertPublishedState(t, vocabulary["CancelReceipt"], "CancelJob gate candidate", state)
	}

	terminal := f.waitTerminal(running.ID)
	assertPublishedState(t, vocabulary["JobInfo"], "JobStatus terminal", terminal.State)
	echo, err := f.mgr.CancelJob(context.Background(), call, running.ID)
	if err != nil {
		t.Fatalf("CancelJob terminal: %v", err)
	}
	assertPublishedState(t, vocabulary["CancelReceipt"], "CancelJob terminal echo", echo.State)
}

// TestCompletionProducerPublishesContractStates proves the completion finishJob
// builds for the output writer carries a published state. The writer is the
// production port every completion crosses, so the observation needs no direct
// call into the unexported producer.
func TestCompletionProducerPublishesContractStates(t *testing.T) {
	vocabulary := stateVocabulary(t, publishedStateVocabulary(t), "Completion")
	f := newFixture(t, nil)
	f.connect()
	job := f.execute("pwd", toolargs.ExecuteOptions{})
	f.waitTerminal(job.ID)
	writer := f.outs.lastWriter()
	if writer == nil {
		t.Fatal("the job prepared no output writer")
	}
	writer.mu.Lock()
	finished, completion := writer.finished, writer.completion
	writer.mu.Unlock()
	if !finished {
		t.Fatal("the terminal job never finished its output writer")
	}
	assertPublishedState(t, vocabulary, "finishJob completion", completion.State)
}

// captureGateStates wraps one call's effect gate so every state-bearing
// candidate is recorded per receipt kind. The fixture's allowing gate is
// preserved, because the connection and job state machines depend on it.
func captureGateStates(call contract.Call, sink map[contract.ReceiptKind][]contract.State) contract.Call {
	allow := call.BeforeEffect
	call.BeforeEffect = func(kind contract.ReceiptKind, candidate any) error {
		switch value := candidate.(type) {
		case contract.ConnectionInfo:
			sink[kind] = append(sink[kind], value.State)
		case contract.JobInfo:
			sink[kind] = append(sink[kind], value.State)
		case contract.ResumeReceipt:
			sink[kind] = append(sink[kind], value.State)
		case contract.CancelReceipt:
			sink[kind] = append(sink[kind], value.State)
		case contract.UploadInfo:
			sink[kind] = append(sink[kind], value.State)
		case contract.ChunkReceipt:
			sink[kind] = append(sink[kind], value.Upload.State)
		}
		return allow(kind, candidate)
	}
	return call
}

// assertGatedStates proves the gate was reached under one receipt kind and that
// every candidate it published carries a state the frozen enum contains.
func assertGatedStates(t *testing.T, vocabulary map[string]bool, sink map[contract.ReceiptKind][]contract.State, kind contract.ReceiptKind, schema, label string) {
	t.Helper()
	states := sink[kind]
	if len(states) == 0 {
		t.Fatalf("%s never gated a %s candidate", label, kind)
	}
	for _, state := range states {
		assertPublishedState(t, vocabulary, label+" "+string(kind)+" gate candidate", state)
	}
}

// TestEffectGateCandidatesPublishContractStates proves each candidate the
// manager's own gates inspect carries a published state: the connection the
// Connect gate approves before the transport exists, the blocked connection the
// Reconnect gate approves before re-establishment, the queued job the Execute
// gate approves, and the resume receipt gated before any job is requeued.
// Connect, Reconnect, Execute and Resume all return a freshly projected value,
// so only a capture at the gate can see the approved candidate.
func TestEffectGateCandidatesPublishContractStates(t *testing.T) {
	vocabulary := publishedStateVocabulary(t)
	connections := stateVocabulary(t, vocabulary, "ConnectionInfo")
	jobs := stateVocabulary(t, vocabulary, "JobInfo")
	resumes := stateVocabulary(t, vocabulary, "ResumeReceipt")

	f := newFixture(t, nil)
	gated := map[contract.ReceiptKind][]contract.State{}
	call := captureGateStates(f.call(), gated)
	ctx := context.Background()

	connection, err := f.mgr.Connect(ctx, call, contract.TargetSelection{TargetID: f.target.ID})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	f.conn = connection
	assertPublishedState(t, connections, "Connect", connection.State)

	command := "sleep 5000"
	running, err := f.mgr.Execute(ctx, call, toolargs.SSHExecute{ConnectionID: connection.ID, Command: &command})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	assertPublishedState(t, jobs, "Execute", running.State)
	f.waitJob(running.ID, func(info contract.JobInfo) bool { return info.State == "running" })
	f.waitDispatched(command)
	retainedCommand := "tag retained"
	retained, err := f.mgr.Execute(ctx, call, toolargs.SSHExecute{ConnectionID: connection.ID, Command: &retainedCommand})
	if err != nil {
		t.Fatalf("Execute the retained command: %v", err)
	}
	f.waitJob(retained.ID, func(info contract.JobInfo) bool { return info.State == "queued" })
	f.loseTransport()
	f.waitTerminal(running.ID)
	f.waitConnection(connection.ID, func(info contract.ConnectionInfo) bool {
		return info.State == "blocked" && info.BlockedReason == "awaiting_resume"
	})

	reconnected, err := f.mgr.Reconnect(ctx, call, connection.ID)
	if err != nil {
		t.Fatalf("Reconnect: %v", err)
	}
	assertPublishedState(t, connections, "Reconnect", reconnected.State)

	receipt, err := f.mgr.Resume(ctx, call, connection.ID, []contract.JobID{retained.ID})
	if err != nil {
		t.Fatalf("Resume: %v", err)
	}
	assertPublishedState(t, resumes, "Resume", receipt.State)

	assertGatedStates(t, connections, gated, "connection", "ConnectionInfo", "Connect/Reconnect")
	assertGatedStates(t, jobs, gated, "job", "JobInfo", "Execute")
	assertGatedStates(t, resumes, gated, "resume", "ResumeReceipt", "Resume")
}

// storeInputs adapts the production input store to the manager's Inputs port
// exactly as the application composition root does.
type storeInputs struct{ store *input.Store }

func (i storeInputs) StageDirect(ctx context.Context, _ contract.Call, binding contract.Binding, data []byte) (CommandLease, error) {
	claim, err := i.store.PrepareDirectCommand(ctx, binding, data)
	if err != nil {
		return nil, err
	}
	return claim, nil
}

func (i storeInputs) ClaimCommand(ctx context.Context, call contract.Call, id contract.UploadID, binding contract.Binding) (CommandLease, error) {
	claim, err := i.store.ClaimCommand(ctx, call, id, binding)
	if err != nil {
		return nil, err
	}
	return claim, nil
}

func (i storeInputs) Begin(ctx context.Context, call contract.Call, req contract.UploadBegin) (contract.UploadInfo, error) {
	return i.store.Begin(ctx, call, req)
}

func (i storeInputs) Chunk(ctx context.Context, call contract.Call, chunk contract.UploadChunk) (contract.ChunkReceipt, error) {
	return i.store.Chunk(ctx, call, chunk)
}

func (i storeInputs) Commit(ctx context.Context, call contract.Call, id contract.UploadID) (contract.UploadInfo, error) {
	return i.store.Commit(ctx, call, id)
}

func (i storeInputs) Abort(ctx context.Context, call contract.Call, id contract.UploadID) (contract.UploadInfo, error) {
	return i.store.Abort(ctx, call, id)
}

func (i storeInputs) Status(ctx context.Context, owner contract.Owner, id contract.UploadID) (contract.UploadInfo, error) {
	return i.store.Status(ctx, owner, id)
}

// advancingClock drives the store's idle expiry without waiting on wall time.
// Timers fall through to the real clock because the staging path never arms
// one; only Now is advanced.
type advancingClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *advancingClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *advancingClock) NewTimer(duration time.Duration) contract.Timer {
	return realTimer{timer: time.NewTimer(duration)}
}

func (c *advancingClock) advance(duration time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(duration)
}

// newCommandUploadStore wires the production input store for the command role
// the manager drives: a private staging root, the fixture authorizer and the
// test clock. Nothing about the store is doubled.
func newCommandUploadStore(t *testing.T, generation contract.Generation, authorizer input.Authorizer, clock contract.Clock, ids contract.NewID) *input.Store {
	t.Helper()
	root, err := privatefs.OpenRoot(privatefs.Options{Directory: filepath.Join(t.TempDir(), "input"), Generation: generation, Purpose: "input"})
	if err != nil {
		t.Fatalf("opening the private input root: %v", err)
	}
	store, err := input.NewStore(
		input.Options{
			Limits: contract.InputLimits{
				ChunkBytes:      65536,
				MaxUploadBytes:  8 << 20,
				MaxStagingBytes: 16 << 20,
				MaxUploads:      4,
				UploadIdleTTL:   time.Minute,
			},
			Generation: generation,
		},
		input.Dependencies{
			OpenFile:   root.Open,
			RemoveFile: root.Remove,
			PrepareAtomic: func(ctx context.Context, destination string, allowedRoots []string, size int64) (input.AtomicFile, error) {
				return privatefs.PrepareAtomic(ctx, root, destination, allowedRoots, size)
			},
			Authorizer: authorizer,
			Clock:      clock,
			NewID:      ids,
		},
	)
	if err != nil {
		t.Fatalf("building the input store: %v", err)
	}
	t.Cleanup(func() {
		if err := store.Close(context.Background()); err != nil {
			t.Errorf("closing the input store: %v", err)
		}
		if err := root.Cleanup(context.Background()); err != nil {
			t.Errorf("cleaning the private input root: %v", err)
		}
	})
	return store
}

// TestCommandUploadProjectionsPublishContractStates proves every ssh_upload_*
// surface carries a published state end to end through the production store:
// the begin, chunk, status, commit and abort values the caller receives, and
// every candidate the store's own gates inspect on the same call, including the
// ready echo, the integrity failure and the terminal abort echo.
func TestCommandUploadProjectionsPublishContractStates(t *testing.T) {
	vocabulary := publishedStateVocabulary(t)
	uploads := stateVocabulary(t, vocabulary, "UploadInfo")
	clock := &advancingClock{now: time.Now()}
	f := newFixture(t, func(f *fixture) {
		f.inputPort = storeInputs{store: newCommandUploadStore(t, f.owner.ServerGeneration, f.auth, clock, f.ids.New)}
	})
	connection := f.connect()
	gated := map[contract.ReceiptKind][]contract.State{}
	call := captureGateStates(f.call(), gated)
	ctx := context.Background()

	body := []byte("staged command body\n")
	digest := sha256.Sum256(body)
	begin, err := f.mgr.BeginCommandUpload(ctx, call, connection.ID, int64(len(body)), digest)
	if err != nil {
		t.Fatalf("BeginCommandUpload: %v", err)
	}
	assertPublishedState(t, uploads, "BeginCommandUpload", begin.State)

	chunk, err := f.mgr.CommandUploadChunk(ctx, call, contract.UploadChunk{ID: begin.ID, Offset: 0, Data: body})
	if err != nil {
		t.Fatalf("CommandUploadChunk: %v", err)
	}
	assertPublishedState(t, uploads, "CommandUploadChunk", chunk.Upload.State)

	status, err := f.mgr.CommandUploadStatus(ctx, f.owner, begin.ID)
	if err != nil {
		t.Fatalf("CommandUploadStatus: %v", err)
	}
	assertPublishedState(t, uploads, "CommandUploadStatus", status.State)

	committed, err := f.mgr.CommitCommandUpload(ctx, call, begin.ID)
	if err != nil {
		t.Fatalf("CommitCommandUpload: %v", err)
	}
	assertPublishedState(t, uploads, "CommitCommandUpload", committed.State)

	// A second commit answers from the ready branch, which is the store's ready
	// echo gate.
	echo, err := f.mgr.CommitCommandUpload(ctx, call, begin.ID)
	if err != nil {
		t.Fatalf("CommitCommandUpload echo: %v", err)
	}
	assertPublishedState(t, uploads, "CommitCommandUpload echo", echo.State)

	// Past the idle TTL the ready branch refuses before any gate runs, so the
	// manager sees only the fault and the expired projection stays internal.
	clock.advance(2 * time.Minute)
	if _, err := f.mgr.CommitCommandUpload(ctx, call, begin.ID); err == nil {
		t.Fatal("an expired stage committed")
	} else {
		_ = mustFault(t, err, "result_expired")
	}

	// A digest mismatch is the store's integrity failure gate; the commit itself
	// succeeds as a terminal failed receipt.
	mismatched, err := f.mgr.BeginCommandUpload(ctx, call, connection.ID, int64(len(body)), [32]byte{})
	if err != nil {
		t.Fatalf("BeginCommandUpload for the mismatch: %v", err)
	}
	if _, err := f.mgr.CommandUploadChunk(ctx, call, contract.UploadChunk{ID: mismatched.ID, Offset: 0, Data: body}); err != nil {
		t.Fatalf("CommandUploadChunk for the mismatch: %v", err)
	}
	failed, err := f.mgr.CommitCommandUpload(ctx, call, mismatched.ID)
	if err != nil {
		t.Fatalf("CommitCommandUpload for the mismatch: %v", err)
	}
	assertPublishedState(t, uploads, "CommitCommandUpload integrity failure", failed.State)

	// A second commit on the terminal record answers from the terminal branch,
	// which is the store's terminal echo gate.
	terminalEchoCommit, err := f.mgr.CommitCommandUpload(ctx, call, mismatched.ID)
	if err != nil {
		t.Fatalf("CommitCommandUpload terminal echo: %v", err)
	}
	assertPublishedState(t, uploads, "CommitCommandUpload terminal echo", terminalEchoCommit.State)

	open, err := f.mgr.BeginCommandUpload(ctx, call, connection.ID, 3, [32]byte{})
	if err != nil {
		t.Fatalf("BeginCommandUpload for the abort: %v", err)
	}
	aborted, err := f.mgr.AbortCommandUpload(ctx, call, open.ID)
	if err != nil {
		t.Fatalf("AbortCommandUpload: %v", err)
	}
	assertPublishedState(t, uploads, "AbortCommandUpload", aborted.State)

	// A second abort answers from the terminal branch, which is the store's
	// terminal echo gate.
	terminalEcho, err := f.mgr.AbortCommandUpload(ctx, call, open.ID)
	if err != nil {
		t.Fatalf("AbortCommandUpload echo: %v", err)
	}
	assertPublishedState(t, uploads, "AbortCommandUpload echo", terminalEcho.State)

	for _, kind := range []contract.ReceiptKind{"upload_begin", "upload_chunk", "upload_commit", "upload_abort"} {
		assertGatedStates(t, uploads, gated, kind, "UploadInfo", "the command staging path")
	}
}
