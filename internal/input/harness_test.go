package input

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
)

const testGeneration = contract.Generation("gen-1")

func baseLimits() contract.InputLimits {
	return contract.InputLimits{
		ChunkBytes:      4,
		MaxUploadBytes:  64,
		MaxStagingBytes: 128,
		MaxUploads:      4,
		UploadIdleTTL:   10 * time.Minute,
	}
}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func (c *fakeClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t
}

func (c *fakeClock) NewTimer(time.Duration) contract.Timer {
	return &fakeTimer{ch: make(chan time.Time)}
}

type fakeTimer struct{ ch chan time.Time }

func (t *fakeTimer) C() <-chan time.Time { return t.ch }
func (t *fakeTimer) Stop() bool          { return false }

type gateCall struct {
	kind      contract.ReceiptKind
	candidate any
}

type fakeGate struct {
	mu       sync.Mutex
	calls    []gateCall
	denyKind contract.ReceiptKind
}

func (g *fakeGate) Gate(kind contract.ReceiptKind, candidate any) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.calls = append(g.calls, gateCall{kind: kind, candidate: candidate})
	if g.denyKind == kind {
		return &contract.Fault{Code: "response_budget"}
	}
	return nil
}

func (g *fakeGate) count(kind contract.ReceiptKind) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	n := 0
	for _, call := range g.calls {
		if call.kind == kind {
			n++
		}
	}
	return n
}

func (g *fakeGate) last() (gateCall, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.calls) == 0 {
		return gateCall{}, false
	}
	return g.calls[len(g.calls)-1], true
}

type authCall struct {
	owner   contract.Owner
	binding contract.Binding
	tool    contract.ToolName
}

type fakeAuthorizer struct {
	mu      sync.Mutex
	calls   []authCall
	deny    bool
	revoked contract.PrincipalID
}

func (a *fakeAuthorizer) Check(ctx context.Context, owner contract.Owner, binding contract.Binding, tool contract.ToolName) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls = append(a.calls, authCall{owner: owner, binding: binding, tool: tool})
	if a.deny || (a.revoked != "" && owner.Principal == a.revoked) {
		return errors.New("denied")
	}
	return nil
}

func (a *fakeAuthorizer) tools() []contract.ToolName {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]contract.ToolName, 0, len(a.calls))
	for _, call := range a.calls {
		out = append(out, call.tool)
	}
	return out
}

type depsHarness struct {
	dir           string
	atomicDir     string
	gen           string
	mu            sync.Mutex
	ids           int
	idOverride    string
	openCalls     int
	openOverride  func(string) (*os.File, error)
	removeCalls   int
	rmErr         error
	removeErr     map[string]error
	strictRemove  bool
	openErr       error
	prepareCalls  int
	prepareErr    error
	preparePath   string
	prepareRoots  []string
	prepareSize   int64
	atomic        *fakeAtomic
	atomicFactory func(dest string) *fakeAtomic
}

func newDeps(t *testing.T) *depsHarness {
	t.Helper()
	return &depsHarness{
		dir:       t.TempDir(),
		atomicDir: t.TempDir(),
		gen:       "0123456789abcdef0123456789abcdef",
		removeErr: map[string]error{},
	}
}

func (d *depsHarness) nextID() (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.idOverride != "" {
		return d.idOverride, nil
	}
	d.ids++
	// 32 lowercase hex digits without collision with the fixed constants.
	return fmt.Sprintf("%08x%024x", d.ids, d.ids), nil
}

func (d *depsHarness) openFile(name string) (*os.File, error) {
	d.mu.Lock()
	d.openCalls++
	err := d.openErr
	override := d.openOverride
	d.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if override != nil {
		return override(name)
	}
	return os.OpenFile(filepath.Join(d.dir, name), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
}

func (d *depsHarness) removeFile(name string) error {
	d.mu.Lock()
	d.removeCalls++
	err := d.rmErr
	if specific, ok := d.removeErr[name]; ok {
		err = specific
	}
	strict := d.strictRemove
	d.mu.Unlock()
	if err != nil {
		return err
	}
	err = os.Remove(filepath.Join(d.dir, name))
	if errors.Is(err, os.ErrNotExist) && !strict {
		return nil
	}
	return err
}

func (d *depsHarness) prepareAtomic(_ context.Context, dest string, roots []string, size int64) (AtomicFile, error) {
	d.mu.Lock()
	d.prepareCalls++
	d.preparePath = dest
	d.prepareRoots = append([]string(nil), roots...)
	d.prepareSize = size
	err := d.prepareErr
	factory := d.atomicFactory
	d.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if factory != nil {
		return factory(dest), nil
	}
	target, err := newFakeAtomic(d.atomicDir, dest, size)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	d.atomic = target
	d.mu.Unlock()
	return target, nil
}

func (d *depsHarness) dependency() Dependencies {
	return Dependencies{
		OpenFile:      d.openFile,
		RemoveFile:    d.removeFile,
		PrepareAtomic: d.prepareAtomic,
	}
}

type fakeAtomic struct {
	mu          sync.Mutex
	file        *os.File
	path        string
	dest        string
	size        int64
	commitCalls int
	abortCalls  int
	outcome     contract.CommitOutcome
	commitErr   error
	abortErr    error
	keepOnAbort bool
}

func newFakeAtomic(dir, dest string, size int64) (*fakeAtomic, error) {
	file, err := os.CreateTemp(dir, "atomic-*.part")
	if err != nil {
		return nil, err
	}
	return &fakeAtomic{file: file, path: file.Name(), dest: dest, size: size, outcome: contract.CommitOutcome("committed")}, nil
}

func (a *fakeAtomic) File() *os.File { return a.file }

func (a *fakeAtomic) Commit(ctx context.Context) (contract.CommitOutcome, error) {
	if err := ctx.Err(); err != nil {
		return contract.CommitOutcome("not_attempted"), err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.commitCalls++
	switch a.outcome {
	case "not_attempted", "":
		return contract.CommitOutcome("not_attempted"), a.commitErr
	case "committed":
		if err := a.file.Sync(); err != nil {
			return contract.CommitOutcome("committed"), err
		}
		if err := a.file.Close(); err != nil {
			return contract.CommitOutcome("committed"), err
		}
		data, err := os.ReadFile(a.path)
		if err != nil {
			return contract.CommitOutcome("unknown"), err
		}
		if err := os.WriteFile(a.dest, data, 0o600); err != nil {
			return contract.CommitOutcome("unknown"), err
		}
		_ = os.Remove(a.path)
		return contract.CommitOutcome("committed"), a.commitErr
	case "failed":
		_ = a.file.Close()
		_ = os.Remove(a.path)
		return contract.CommitOutcome("failed"), a.commitErr
	case "unknown":
		_ = a.file.Close()
		return contract.CommitOutcome("unknown"), a.commitErr
	default:
		return contract.CommitOutcome("unknown"), errors.New("bad fake outcome")
	}
}

func (a *fakeAtomic) Abort(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.abortCalls++
	if a.abortErr != nil {
		return a.abortErr
	}
	if a.file != nil {
		if err := a.file.Close(); err != nil {
			return err
		}
	}
	if a.keepOnAbort || a.path == "" {
		return nil
	}
	err := os.Remove(a.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (a *fakeAtomic) calls() (commit, abort int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.commitCalls, a.abortCalls
}

func (a *fakeAtomic) state() contract.CommitOutcome {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.outcome
}

type harness struct {
	t      *testing.T
	store  *Store
	clock  *fakeClock
	gate   *fakeGate
	auth   *fakeAuthorizer
	deps   *depsHarness
	limits contract.InputLimits
}

func newHarness(t *testing.T, limits contract.InputLimits) *harness {
	t.Helper()
	deps := newDeps(t)
	clock := newFakeClock()
	gate := &fakeGate{}
	auth := &fakeAuthorizer{}
	d := deps.dependency()
	d.Clock = clock
	d.NewID = deps.nextID
	d.Authorizer = auth
	store, err := NewStore(Options{Limits: limits, Generation: testGeneration}, d)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	t.Cleanup(func() {
		if err := store.Close(context.Background()); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return &harness{t: t, store: store, clock: clock, gate: gate, auth: auth, deps: deps, limits: limits}
}

func (h *harness) binding(purpose contract.UploadPurpose, role contract.StageRole, path string) contract.Binding {
	protocol := contract.Protocol("ssh")
	agentGeneration := contract.Generation("")
	if purpose == "rdp_file" {
		protocol = "rdp"
		agentGeneration = testGeneration
	}
	return contract.Binding{
		Owner:           contract.Owner{Principal: "alice", ServerGeneration: testGeneration},
		TargetID:        "t1",
		TargetRef:       "ref1",
		ConnectionID:    "conn1",
		AgentGeneration: agentGeneration,
		Target: contract.Target{
			ID:           "t1",
			Ref:          "ref1",
			Protocol:     protocol,
			Mode:         "remote",
			Host:         "host.example",
			Port:         22,
			Username:     "alice",
			AllowedPaths: []string{h.deps.atomicDir},
			Tools: []contract.ToolName{
				"ssh_execute", "ssh_upload_begin", "ssh_upload_chunk", "ssh_upload_commit",
				"ssh_upload_abort", "ssh_upload_status", "rdp_upload_begin", "rdp_upload_chunk",
				"rdp_upload_commit", "rdp_upload_abort", "rdp_upload_status",
			},
			Limits: contract.Limits{Input: h.limits},
		},
	}
}

func (h *harness) call(binding contract.Binding) contract.Call {
	return contract.Call{Owner: binding.Owner, BeforeEffect: h.gate.Gate}
}

func (h *harness) begin(binding contract.Binding, purpose contract.UploadPurpose, role contract.StageRole, path string, size int64, digest [32]byte) contract.UploadInfo {
	h.t.Helper()
	info, err := h.store.Begin(context.Background(), h.call(binding), contract.UploadBegin{
		Binding: binding, Purpose: purpose, Role: role, Path: path, SizeBytes: size, SHA256: digest,
	})
	if err != nil {
		h.t.Fatalf("Begin: %v", err)
	}
	return info
}

func (h *harness) chunk(binding contract.Binding, id contract.UploadID, offset int64, data []byte) contract.ChunkReceipt {
	h.t.Helper()
	receipt, err := h.store.Chunk(context.Background(), h.call(binding), contract.UploadChunk{ID: id, Offset: offset, Data: data})
	if err != nil {
		h.t.Fatalf("Chunk(%d): %v", offset, err)
	}
	return receipt
}

func (h *harness) commit(binding contract.Binding, id contract.UploadID) (contract.UploadInfo, error) {
	return h.store.Commit(context.Background(), h.call(binding), id)
}

func (h *harness) abort(binding contract.Binding, id contract.UploadID) (contract.UploadInfo, error) {
	return h.store.Abort(context.Background(), h.call(binding), id)
}

func faultCode(t *testing.T, err error) contract.ErrorCode {
	t.Helper()
	var fault *contract.Fault
	if !errors.As(err, &fault) {
		t.Fatalf("error %v is not *contract.Fault", err)
	}
	return fault.Code
}

func mustFault(t *testing.T, err error, code contract.ErrorCode) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected fault %q, got nil", code)
	}
	if got := faultCode(t, err); got != code {
		t.Fatalf("fault code = %q, want %q (%v)", got, code, err)
	}
}

func sha(data []byte) [32]byte { return sha256.Sum256(data) }

func readAll(t *testing.T, r io.Reader) []byte {
	t.Helper()
	data, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func uploadID(t *testing.T, info contract.UploadInfo) contract.UploadID {
	t.Helper()
	if info.ID == "" {
		t.Fatal("empty upload ID")
	}
	return info.ID
}

func assertState(t *testing.T, info contract.UploadInfo, state contract.State) {
	t.Helper()
	if info.State != state {
		t.Fatalf("state = %q, want %q", info.State, state)
	}
}

func assertOutcome(t *testing.T, info contract.UploadInfo, outcome contract.CommitOutcome) {
	t.Helper()
	if info.Outcome != outcome {
		t.Fatalf("outcome = %q, want %q", info.Outcome, outcome)
	}
}
