package output_test

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/output"
)

const (
	testGeneration = contract.Generation("0123456789abcdef0123456789abcdef")
	testPrincipal  = contract.PrincipalID("principal")
)

var testOwner = contract.Owner{Principal: testPrincipal, ServerGeneration: testGeneration}

// ---------------------------------------------------------------- fake ports

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock() *testClock {
	return &testClock{now: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)}
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func (c *testClock) NewTimer(time.Duration) contract.Timer { return blockedTimer{} }

type blockedTimer struct{}

func (blockedTimer) C() <-chan time.Time { return nil }
func (blockedTimer) Stop() bool          { return true }

type testIDs struct {
	mu   sync.Mutex
	next uint64
}

func (i *testIDs) NewID() (string, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.next++
	return fmt.Sprintf("%032x", i.next), nil
}

type testAuth struct {
	mu    sync.Mutex
	err   error
	calls int
	tools []contract.ToolName
}

func (a *testAuth) Check(_ context.Context, _ contract.Owner, _ contract.Binding, tool contract.ToolName) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls++
	a.tools = append(a.tools, tool)
	return a.err
}

func (a *testAuth) setErr(err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.err = err
}

func (a *testAuth) snapshot() (int, []contract.ToolName) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.calls, append([]contract.ToolName(nil), a.tools...)
}

// testDisk is an injected private-root replacement. Names are flat; the store
// never receives or emits a path.
type testDisk struct {
	dir string

	mu             sync.Mutex
	failOpen       bool
	failRemoveAll  bool
	failRemoveName map[string]bool
	opens          int
	removes        int
}

func newTestDisk(t *testing.T) *testDisk {
	t.Helper()
	return &testDisk{dir: t.TempDir(), failRemoveName: map[string]bool{}}
}

func (d *testDisk) OpenFile(name string) (*os.File, error) {
	d.mu.Lock()
	d.opens++
	fail := d.failOpen
	d.mu.Unlock()
	if fail {
		return nil, errors.New("injected open failure")
	}
	if name == "" || filepath.Base(name) != name {
		return nil, errors.New("invalid injected file name")
	}
	return os.OpenFile(filepath.Join(d.dir, name), os.O_RDWR|os.O_CREATE, 0o600)
}

func (d *testDisk) RemoveFile(name string) error {
	d.mu.Lock()
	d.removes++
	fail := d.failRemoveAll || d.failRemoveName[name]
	d.mu.Unlock()
	if fail {
		return errors.New("injected remove failure")
	}
	err := os.Remove(filepath.Join(d.dir, name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

func (d *testDisk) setFailOpen(v bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.failOpen = v
}

func (d *testDisk) setFailRemoveAll(v bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.failRemoveAll = v
}

func (d *testDisk) footprint(t *testing.T) int64 {
	t.Helper()
	var total int64
	entries, err := os.ReadDir(d.dir)
	if err != nil {
		t.Fatalf("read injected root: %v", err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		total += info.Size()
	}
	return total
}

func (d *testDisk) fileCount(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir(d.dir)
	if err != nil {
		t.Fatalf("read injected root: %v", err)
	}
	return len(entries)
}

func (d *testDisk) names(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(d.dir)
	if err != nil {
		t.Fatalf("read injected root: %v", err)
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

// testGate records every effect candidate and can fail one receipt kind.
type testGate struct {
	mu         sync.Mutex
	calls      []contract.ReceiptKind
	candidates []any
	failKind   contract.ReceiptKind
	failCode   contract.ErrorCode
}

func (g *testGate) BeforeEffect(kind contract.ReceiptKind, candidate any) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.calls = append(g.calls, kind)
	g.candidates = append(g.candidates, candidate)
	if g.failKind != "" && kind == g.failKind {
		return &contract.Fault{Code: g.failCode}
	}
	return nil
}

func (g *testGate) call() contract.Call {
	return contract.Call{Owner: testOwner, BeforeEffect: g.BeforeEffect}
}

func (g *testGate) recorded() ([]contract.ReceiptKind, []any) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]contract.ReceiptKind(nil), g.calls...), append([]any(nil), g.candidates...)
}

// ------------------------------------------------------------------- harness

type testEnv struct {
	t      *testing.T
	store  *output.Store
	disk   *testDisk
	clock  *testClock
	auth   *testAuth
	ids    *testIDs
	limits contract.OutputLimits
}

func newTestEnv(t *testing.T, limits contract.OutputLimits) *testEnv {
	t.Helper()
	e := &testEnv{
		t:      t,
		disk:   newTestDisk(t),
		clock:  newTestClock(),
		auth:   &testAuth{},
		ids:    &testIDs{},
		limits: limits,
	}
	store, err := output.NewStore(
		output.Options{Limits: limits, Generation: testGeneration},
		output.Dependencies{
			OpenFile:   e.disk.OpenFile,
			RemoveFile: e.disk.RemoveFile,
			Authorizer: e.auth,
			Clock:      e.clock,
			NewID:      e.ids.NewID,
		},
	)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	e.store = store
	t.Cleanup(func() {
		if err := e.store.Close(context.Background()); err != nil {
			t.Logf("cleanup close: %v", err)
		}
	})
	return e
}

func baseLimits() contract.OutputLimits {
	return contract.OutputLimits{
		MaxResponseBytes:        1 << 20,
		PageBytesDefault:        32,
		PageBytesMax:            128,
		MaxUnreadBytes:          256,
		MaxUnreadBytesPerResult: 128,
		InitialBytesPerStream:   16,
		MaxResults:              4,
		MaxBlocks:               4,
		ResultIdleTTL:           60 * time.Second,
	}
}

func largeLimits() contract.OutputLimits {
	return contract.OutputLimits{
		MaxResponseBytes:        1 << 20,
		PageBytesDefault:        512,
		PageBytesMax:            4096,
		MaxUnreadBytes:          4 << 20,
		MaxUnreadBytesPerResult: 1 << 20,
		InitialBytesPerStream:   16,
		MaxResults:              8,
		MaxBlocks:               8,
		ResultIdleTTL:           60 * time.Second,
	}
}

func sshBinding() contract.Binding {
	return contract.Binding{
		Owner:        testOwner,
		TargetID:     "ssh-target",
		TargetRef:    contract.TargetRef("11111111111111111111111111111111"),
		ConnectionID: contract.ConnectionID("22222222222222222222222222222222"),
		Target: contract.Target{
			ID:       "ssh-target",
			Ref:      contract.TargetRef("11111111111111111111111111111111"),
			Protocol: "ssh",
			Mode:     "remote",
			Tools:    []contract.ToolName{"ssh_output_read"},
		},
	}
}

func rdpBinding() contract.Binding {
	return contract.Binding{
		Owner:     testOwner,
		TargetID:  "rdp-target",
		TargetRef: contract.TargetRef("33333333333333333333333333333333"),
		Target: contract.Target{
			ID:       "rdp-target",
			Ref:      contract.TargetRef("33333333333333333333333333333333"),
			Protocol: "rdp",
			Mode:     "remote",
			Tools:    []contract.ToolName{"rdp_output_read"},
		},
	}
}

func textSpec(index uint32, stream contract.Stream, mime string) contract.BlockSpec {
	return contract.BlockSpec{Index: index, Kind: "text", Stream: stream, MIME: mime}
}

func resultSpec(index uint32, kind contract.BlockKind, mime string) contract.BlockSpec {
	return contract.BlockSpec{Index: index, Kind: kind, Stream: "result", MIME: mime}
}

func (e *testEnv) prepare(binding contract.Binding, specs ...contract.BlockSpec) *output.Writer {
	e.t.Helper()
	w, err := e.store.Prepare(context.Background(), binding, specs)
	if err != nil {
		e.t.Fatalf("Prepare: %v", err)
	}
	return w
}

func (e *testEnv) publish(w *output.Writer) {
	e.t.Helper()
	if err := w.Publish(); err != nil {
		e.t.Fatalf("Publish: %v", err)
	}
}

func (e *testEnv) write(w *output.Writer, index uint32, data []byte) {
	e.t.Helper()
	if err := w.Write(context.Background(), index, data); err != nil {
		e.t.Fatalf("Write(%d, %d bytes): %v", index, len(data), err)
	}
}

func (e *testEnv) finish(w *output.Writer, completion contract.Completion) error {
	e.t.Helper()
	return w.Finish(context.Background(), completion)
}

type producedBlock struct {
	spec contract.BlockSpec
	data []byte
}

func buildCompletion(blocks []producedBlock, state contract.State, integrity contract.Integrity) contract.Completion {
	seals := make([]contract.BlockSeal, 0, len(blocks))
	hash := sha256.New()
	for _, b := range blocks {
		digest := sha256.Sum256(b.data)
		seals = append(seals, contract.BlockSeal{Index: b.spec.Index, SizeBytes: int64(len(b.data)), SHA256: digest})
		var index [4]byte
		binary.BigEndian.PutUint32(index[:], b.spec.Index)
		hash.Write(index[:])
		hash.Write([]byte{kindByte(b.spec.Kind)})
		var mimeLen [2]byte
		binary.BigEndian.PutUint16(mimeLen[:], uint16(len(b.spec.MIME)))
		hash.Write(mimeLen[:])
		hash.Write([]byte(b.spec.MIME))
		hash.Write([]byte{streamByte(b.spec.Stream)})
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(b.data)))
		hash.Write(size[:])
		hash.Write(digest[:])
	}
	var manifest [32]byte
	copy(manifest[:], hash.Sum(nil))
	return contract.Completion{State: state, Integrity: integrity, Blocks: seals, ManifestSHA256: manifest}
}

func kindByte(kind contract.BlockKind) byte {
	switch kind {
	case "text":
		return 1
	case "image":
		return 2
	case "binary":
		return 3
	}
	return 0
}

func streamByte(stream contract.Stream) byte {
	switch stream {
	case "stdout":
		return 1
	case "stderr":
		return 2
	case "result":
		return 3
	}
	return 0
}

func (e *testEnv) read(ref contract.ResultRef, cursor contract.Cursor, page *int64, gate *testGate) (contract.Page, error) {
	e.t.Helper()
	if gate == nil {
		gate = &testGate{}
	}
	return e.store.Read(context.Background(), gate.call(), contract.PageRequest{Ref: ref, Cursor: cursor, PageBytes: page})
}

func (e *testEnv) mustRead(ref contract.ResultRef, cursor contract.Cursor, page *int64) contract.Page {
	e.t.Helper()
	p, err := e.read(ref, cursor, page, nil)
	if err != nil {
		e.t.Fatalf("Read: %v", err)
	}
	return p
}

// drain reads forward-only until EOF and returns the exact concatenation.
func (e *testEnv) drain(ref contract.ResultRef, cursor contract.Cursor, budget int64) []byte {
	e.t.Helper()
	var out []byte
	for i := 0; i < 1_000_000; i++ {
		page := budget
		p, err := e.read(ref, cursor, &page, nil)
		if err != nil {
			e.t.Fatalf("drain page %d: %v", i, err)
		}
		out = append(out, p.Data...)
		if p.EOF {
			return out
		}
		if p.NextCursor == "" {
			e.t.Fatalf("page %d has no successor before EOF", i)
		}
		cursor = p.NextCursor
	}
	e.t.Fatal("drain did not terminate")
	return nil
}

func (e *testEnv) status(ref contract.ResultRef) contract.ResultInfo {
	e.t.Helper()
	info, err := e.store.Status(context.Background(), testOwner, ref)
	if err != nil {
		e.t.Fatalf("Status: %v", err)
	}
	return info
}

func wantFault(t *testing.T, err error, code contract.ErrorCode) *contract.Fault {
	t.Helper()
	if err == nil {
		t.Fatalf("expected fault %q, got nil", code)
	}
	var f *contract.Fault
	if !errors.As(err, &f) {
		t.Fatalf("expected *contract.Fault %q, got %T: %v", code, err, err)
	}
	if f.Code != code {
		t.Fatalf("expected fault %q, got %q: %v", code, f.Code, err)
	}
	return f
}

func fixtureBytes(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile("../../testdata/output/arbitrary.bin")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	return data
}

// -------------------------------------------------------------------- tests

func TestPreparePublishAndStatus(t *testing.T) {
	e := newTestEnv(t, baseLimits())
	spec := textSpec(0, "stdout", "text/plain")
	w := e.prepare(sshBinding(), spec)

	info := w.Info()
	if len(info.Ref) != 32 {
		t.Fatalf("result ref must be 32 hex chars, got %q", info.Ref)
	}
	if info.State != "prepared" {
		t.Fatalf("unpublished state = %q, want prepared", info.State)
	}
	if len(info.Streams) != 1 || info.Streams[0].InitialCursor == "" {
		t.Fatalf("missing initial stream cursor: %+v", info.Streams)
	}
	if info.Streams[0].AcceptedBytes != 0 || info.Streams[0].AvailableBytes != 0 {
		t.Fatalf("unpublished accounting = %+v", info.Streams[0])
	}

	if _, err := e.store.Status(context.Background(), testOwner, info.Ref); err == nil {
		t.Fatal("unpublished result is discoverable through Status")
	} else {
		wantFault(t, err, "not_found")
	}
	if err := w.Write(context.Background(), 0, []byte("x")); err == nil {
		t.Fatal("write before publish succeeded")
	} else {
		wantFault(t, err, "invalid_argument")
	}

	if err := w.Publish(); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	if err := w.Publish(); err != nil {
		t.Fatalf("idempotent Publish: %v", err)
	}

	status := e.status(info.Ref)
	if status.State != "receiving" || status.Integrity != "pending" {
		t.Fatalf("published status = %q/%q, want receiving/pending", status.State, status.Integrity)
	}
	if status.ExpiresAt != nil {
		t.Fatalf("active result has an idle TTL: %v", status.ExpiresAt)
	}

	e.write(w, 0, []byte("hello"))
	info = w.Info()
	if len(info.Streams) != 1 || info.Streams[0].AcceptedBytes != 5 || info.Streams[0].AvailableBytes != 5 {
		t.Fatalf("after write accounting = %+v", info.Streams)
	}

	done := buildCompletion([]producedBlock{{spec: spec, data: []byte("hello")}}, "completed", "verified")
	if err := e.finish(w, done); err != nil {
		t.Fatalf("Finish: %v", err)
	}
	status = e.status(info.Ref)
	if status.State != "completed" || status.Integrity != "verified" {
		t.Fatalf("terminal status = %q/%q", status.State, status.Integrity)
	}
	if status.ExpiresAt == nil {
		t.Fatal("terminal result has no TTL")
	}

	page := e.mustRead(info.Ref, info.Streams[0].InitialCursor, nil)
	if string(page.Data) != "hello" || !page.EOF {
		t.Fatalf("terminal page = %q eof=%v", page.Data, page.EOF)
	}
	if page.Ack.Advanced || page.Ack.Cursor != "" || page.Ack.ReclaimedBytes != 0 {
		t.Fatalf("initial page acknowledged something: %+v", page.Ack)
	}
	if page.NextCursor != "" {
		t.Fatalf("EOF page issued a successor cursor %q", page.NextCursor)
	}
	if page.Integrity != "verified" {
		t.Fatalf("page integrity = %q", page.Integrity)
	}

	if err := e.finish(w, done); err == nil {
		t.Fatal("second Finish succeeded")
	} else {
		wantFault(t, err, "invalid_argument")
	}
}

func TestCountAndReservationQuotas(t *testing.T) {
	spec := textSpec(0, "stdout", "text/plain")

	t.Run("count slots", func(t *testing.T) {
		limits := baseLimits()
		limits.MaxResults = 2
		limits.MaxUnreadBytes = 64
		limits.MaxUnreadBytesPerResult = 32
		limits.InitialBytesPerStream = 16
		e := newTestEnv(t, limits)
		a := e.prepare(sshBinding(), spec)
		b := e.prepare(sshBinding(), spec)
		if _, err := e.store.Prepare(context.Background(), sshBinding(), []contract.BlockSpec{spec}); err == nil {
			t.Fatal("third result admitted past MaxResults")
		} else {
			wantFault(t, err, "queue_full")
		}
		if err := b.Abort(context.Background()); err != nil {
			t.Fatalf("Abort: %v", err)
		}
		e.prepare(sshBinding(), spec)
		_ = a
	})

	t.Run("per-result reservation", func(t *testing.T) {
		limits := baseLimits()
		limits.MaxResults = 8
		limits.MaxUnreadBytes = 256
		limits.MaxUnreadBytesPerResult = 32
		limits.InitialBytesPerStream = 16
		e := newTestEnv(t, limits)
		tooMany := []contract.BlockSpec{
			textSpec(0, "stdout", "text/plain"),
			textSpec(1, "stderr", "text/plain"),
			textSpec(2, "stdout", "text/plain"),
		}
		if _, err := e.store.Prepare(context.Background(), sshBinding(), tooMany); err == nil {
			t.Fatal("over-reserved prepared result was admitted")
		} else {
			wantFault(t, err, "queue_full")
		}
	})

	t.Run("aggregate reservation", func(t *testing.T) {
		limits := baseLimits()
		limits.MaxResults = 8
		limits.MaxUnreadBytes = 64
		limits.MaxUnreadBytesPerResult = 32
		limits.InitialBytesPerStream = 16
		e := newTestEnv(t, limits)
		var writers []*output.Writer
		for i := 0; i < 4; i++ {
			writers = append(writers, e.prepare(sshBinding(), spec))
		}
		if _, err := e.store.Prepare(context.Background(), sshBinding(), []contract.BlockSpec{spec}); err == nil {
			t.Fatal("aggregate quota admitted another reservation")
		} else {
			wantFault(t, err, "queue_full")
		}
		for _, w := range writers {
			if err := w.Abort(context.Background()); err != nil {
				t.Fatalf("Abort: %v", err)
			}
		}
		e.prepare(sshBinding(), spec)
	})
}

func TestWriteBackpressureAndCancellation(t *testing.T) {
	limits := baseLimits()
	limits.MaxUnreadBytes = 64
	limits.MaxUnreadBytesPerResult = 32
	limits.InitialBytesPerStream = 16
	limits.PageBytesDefault = 16
	limits.PageBytesMax = 16
	e := newTestEnv(t, limits)
	spec := textSpec(0, "stdout", "text/plain")
	w := e.prepare(sshBinding(), spec)
	e.publish(w)
	e.write(w, 0, make([]byte, 32))

	blocked := make(chan error, 1)
	go func() { blocked <- w.Write(context.Background(), 0, []byte("x")) }()
	select {
	case err := <-blocked:
		t.Fatalf("write past the per-result quota did not block: %v", err)
	case <-time.After(40 * time.Millisecond):
	}

	info := w.Info()
	first := e.mustRead(info.Ref, info.Streams[0].InitialCursor, nil)
	if len(first.Data) != 16 || first.Ack.Advanced {
		t.Fatalf("first page = %d bytes ack=%+v", len(first.Data), first.Ack)
	}
	second := e.mustRead(info.Ref, first.NextCursor, nil)
	if len(second.Data) != 16 || !second.Ack.Advanced || second.Ack.ReclaimedBytes != 16 {
		t.Fatalf("second page = %d bytes ack=%+v", len(second.Data), second.Ack)
	}

	select {
	case err := <-blocked:
		if err != nil {
			t.Fatalf("unblocked write failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("write did not resume after cursor advancement released quota")
	}

	// Fill the quota again, then cancel a waiting writer.
	e.write(w, 0, make([]byte, 15))
	ctx, cancel := context.WithCancel(context.Background())
	cancelled := make(chan error, 1)
	go func() { cancelled <- w.Write(ctx, 0, []byte("y")) }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case err := <-cancelled:
		wantFault(t, err, "cancelled")
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled writer did not return")
	}
}

func TestAggregateBackpressureAndACKRelease(t *testing.T) {
	limits := baseLimits()
	limits.MaxResults = 4
	limits.MaxUnreadBytes = 80
	limits.MaxUnreadBytesPerResult = 64
	limits.InitialBytesPerStream = 16
	limits.PageBytesDefault = 32
	limits.PageBytesMax = 32
	e := newTestEnv(t, limits)
	spec := textSpec(0, "stdout", "text/plain")
	a := e.prepare(sshBinding(), spec)
	b := e.prepare(sshBinding(), spec)
	e.publish(a)
	e.publish(b)
	e.write(a, 0, make([]byte, 64)) // charge 64
	e.write(b, 0, make([]byte, 16)) // charge 16; total 80 == the hard cap

	// One byte more would charge 81 > 80, so the append must block rather than
	// overshoot the aggregate cap by one write.
	blocked := make(chan error, 1)
	go func() { blocked <- b.Write(context.Background(), 0, []byte("z")) }()
	select {
	case err := <-blocked:
		t.Fatalf("write past the aggregate cap did not block: %v", err)
	case <-time.After(40 * time.Millisecond):
	}

	infoA := a.Info()
	first := e.mustRead(infoA.Ref, infoA.Streams[0].InitialCursor, nil)
	second := e.mustRead(infoA.Ref, first.NextCursor, nil)
	if !second.Ack.Advanced || second.Ack.ReclaimedBytes != 32 {
		t.Fatalf("aggregate release ack = %+v", second.Ack)
	}

	select {
	case err := <-blocked:
		if err != nil {
			t.Fatalf("aggregate-blocked write failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("aggregate-blocked write did not resume after ACK")
	}
}

func TestConcurrentSSHStreamsExactBytes(t *testing.T) {
	e := newTestEnv(t, largeLimits())
	fixture := fixtureBytes(t)
	stdout := append([]byte(nil), fixture[:1200]...)
	stderr := append([]byte(nil), fixture[1200:]...)
	specs := []contract.BlockSpec{
		textSpec(0, "stdout", "text/plain"),
		textSpec(1, "stderr", "text/plain"),
	}
	w := e.prepare(sshBinding(), specs...)
	info := w.Info()
	e.publish(w)

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	writeChunks := func(block uint32, data []byte) {
		defer wg.Done()
		for off := 0; off < len(data); off += 7 {
			end := off + 7
			if end > len(data) {
				end = len(data)
			}
			if err := w.Write(context.Background(), block, data[off:end]); err != nil {
				errs <- err
				return
			}
		}
	}
	wg.Add(2)
	go writeChunks(0, stdout)
	go writeChunks(1, stderr)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent write: %v", err)
	}

	completion := buildCompletion([]producedBlock{
		{spec: specs[0], data: stdout},
		{spec: specs[1], data: stderr},
	}, "completed", "verified")
	if err := e.finish(w, completion); err != nil {
		t.Fatalf("Finish: %v", err)
	}

	gotStdout := e.drain(info.Ref, info.Streams[0].InitialCursor, 37)
	if string(gotStdout) != string(stdout) {
		t.Fatalf("stdout mismatch: got %d bytes want %d", len(gotStdout), len(stdout))
	}
	gotStderr := e.drain(info.Ref, info.Streams[1].InitialCursor, 41)
	if string(gotStderr) != string(stderr) {
		t.Fatalf("stderr mismatch: got %d bytes want %d", len(gotStderr), len(stderr))
	}
}

func TestBeginBlockOrderAndLimits(t *testing.T) {
	limits := largeLimits()
	limits.MaxBlocks = 2
	e := newTestEnv(t, limits)
	w := e.prepare(rdpBinding())
	e.publish(w)

	first := resultSpec(0, "text", "text/plain")
	if err := w.BeginBlock(context.Background(), first); err != nil {
		t.Fatalf("BeginBlock 0: %v", err)
	}
	e.write(w, 0, []byte("first"))
	if err := w.BeginBlock(context.Background(), resultSpec(2, "image", "image/png")); err == nil {
		t.Fatal("out-of-order block index was accepted")
	} else {
		wantFault(t, err, "invalid_argument")
	}
	if err := w.BeginBlock(context.Background(), resultSpec(0, "text", "text/plain")); err == nil {
		t.Fatal("duplicate block index was accepted")
	} else {
		wantFault(t, err, "invalid_argument")
	}
	second := resultSpec(1, "image", "image/png")
	if err := w.BeginBlock(context.Background(), second); err != nil {
		t.Fatalf("BeginBlock 1: %v", err)
	}
	e.write(w, 1, []byte{0x89, 0x50, 0x4e, 0x47})
	if err := w.BeginBlock(context.Background(), resultSpec(2, "binary", "application/octet-stream")); err == nil {
		t.Fatal("block beyond MaxBlocks was accepted")
	} else {
		wantFault(t, err, "invalid_argument")
	}

	completion := buildCompletion([]producedBlock{
		{spec: first, data: []byte("first")},
		{spec: second, data: []byte{0x89, 0x50, 0x4e, 0x47}},
	}, "completed", "verified")
	if err := e.finish(w, completion); err != nil {
		t.Fatalf("Finish: %v", err)
	}
	info := w.Info()
	p0 := e.mustRead(info.Ref, info.Streams[0].InitialCursor, nil)
	if p0.Block.Index != 0 || p0.Block.Kind != "text" || p0.Block.MIME != "text/plain" {
		t.Fatalf("block 0 descriptor = %+v", p0.Block)
	}
	p1 := e.mustRead(info.Ref, info.Streams[1].InitialCursor, nil)
	if p1.Block.Index != 1 || p1.Block.Kind != "image" || p1.Block.MIME != "image/png" {
		t.Fatalf("block 1 descriptor = %+v", p1.Block)
	}
}

func TestFinishSealAndManifestVerification(t *testing.T) {
	e := newTestEnv(t, largeLimits())
	spec := textSpec(0, "stdout", "text/plain")

	t.Run("correct", func(t *testing.T) {
		w := e.prepare(sshBinding(), spec)
		e.publish(w)
		e.write(w, 0, []byte("abc"))
		if err := e.finish(w, buildCompletion([]producedBlock{{spec: spec, data: []byte("abc")}}, "completed", "verified")); err != nil {
			t.Fatalf("Finish: %v", err)
		}
	})

	t.Run("bad seal", func(t *testing.T) {
		w := e.prepare(sshBinding(), spec)
		e.publish(w)
		e.write(w, 0, []byte("abc"))
		completion := buildCompletion([]producedBlock{{spec: spec, data: []byte("abc")}}, "completed", "verified")
		completion.Blocks[0].SHA256[0] ^= 0xff
		wantFault(t, e.finish(w, completion), "integrity_failed")
		info := w.Info()
		if info.State != "failed" || info.Integrity != "failed" {
			t.Fatalf("bad seal state = %q/%q", info.State, info.Integrity)
		}
		if info.ExpiresAt == nil {
			t.Fatal("failed result has no terminal TTL")
		}
	})

	t.Run("bad manifest", func(t *testing.T) {
		w := e.prepare(sshBinding(), spec)
		e.publish(w)
		e.write(w, 0, []byte("abc"))
		completion := buildCompletion([]producedBlock{{spec: spec, data: []byte("abc")}}, "completed", "verified")
		completion.ManifestSHA256[0] ^= 0xff
		wantFault(t, e.finish(w, completion), "integrity_failed")
	})

	t.Run("known size mismatch", func(t *testing.T) {
		known := spec
		known.SizeKnown = true
		known.SizeBytes = 10
		w := e.prepare(sshBinding(), known)
		e.publish(w)
		e.write(w, 0, []byte("abc"))
		completion := buildCompletion([]producedBlock{{spec: known, data: []byte("abc")}}, "completed", "verified")
		completion.Blocks[0].SizeBytes = 10
		wantFault(t, e.finish(w, completion), "integrity_failed")
	})

	t.Run("non-terminal state rejected without consuming the writer", func(t *testing.T) {
		w := e.prepare(sshBinding(), spec)
		e.publish(w)
		e.write(w, 0, []byte("abc"))
		completion := buildCompletion([]producedBlock{{spec: spec, data: []byte("abc")}}, "completed", "verified")
		completion.State = "running"
		wantFault(t, e.finish(w, completion), "invalid_argument")
		completion.State = "completed"
		if err := e.finish(w, completion); err != nil {
			t.Fatalf("valid Finish after rejected Finish: %v", err)
		}
	})

	t.Run("completed without verified integrity", func(t *testing.T) {
		w := e.prepare(sshBinding(), spec)
		e.publish(w)
		e.write(w, 0, []byte("abc"))
		completion := buildCompletion([]producedBlock{{spec: spec, data: []byte("abc")}}, "completed", "failed")
		wantFault(t, e.finish(w, completion), "integrity_failed")
	})
}

func TestAbortAndCleanupFailure(t *testing.T) {
	limits := baseLimits()
	limits.MaxResults = 1
	e := newTestEnv(t, limits)
	spec := textSpec(0, "stdout", "text/plain")

	prepared := e.prepare(sshBinding(), spec)
	if err := prepared.Abort(context.Background()); err != nil {
		t.Fatalf("Abort prepared: %v", err)
	}
	if _, err := e.store.Status(context.Background(), testOwner, prepared.Info().Ref); err == nil {
		t.Fatal("aborted prepared result is discoverable")
	} else {
		wantFault(t, err, "not_found")
	}

	active := e.prepare(sshBinding(), spec)
	info := active.Info()
	e.publish(active)
	e.write(active, 0, make([]byte, 100))
	e.disk.setFailRemoveAll(true)
	if err := active.Abort(context.Background()); err == nil {
		t.Fatal("Abort hid a cleanup failure")
	} else {
		wantFault(t, err, "cleanup_failed")
	}
	status := e.status(info.Ref)
	if status.State != "cancelled" || status.CleanupError == nil || status.CleanupError.Code != "cleanup_failed" {
		t.Fatalf("cleanup-failed status = %+v", status)
	}
	if e.disk.footprint(t) == 0 {
		t.Fatal("failed cleanup removed the files it claimed to retain")
	}
	// The count slot and charge stay owned until cleanup succeeds.
	if _, err := e.store.Prepare(context.Background(), sshBinding(), []contract.BlockSpec{spec}); err == nil {
		t.Fatal("cleanup-failed result released its count slot")
	} else {
		wantFault(t, err, "queue_full")
	}

	e.disk.setFailRemoveAll(false)
	if err := e.store.Sweep(context.Background()); err != nil {
		t.Fatalf("Sweep retry: %v", err)
	}
	if _, err := e.store.Status(context.Background(), testOwner, info.Ref); err == nil {
		t.Fatal("cleanup-succeeded aborted result is still discoverable")
	} else {
		wantFault(t, err, "not_found")
	}
	if e.disk.footprint(t) != 0 {
		t.Fatalf("Sweep left %d bytes", e.disk.footprint(t))
	}
}

func TestAbortWakesBlockedWriter(t *testing.T) {
	limits := baseLimits()
	limits.MaxUnreadBytesPerResult = 16
	limits.MaxUnreadBytes = 16
	limits.InitialBytesPerStream = 16
	e := newTestEnv(t, limits)
	spec := textSpec(0, "stdout", "text/plain")
	w := e.prepare(sshBinding(), spec)
	e.publish(w)
	e.write(w, 0, make([]byte, 16))

	blocked := make(chan error, 1)
	go func() { blocked <- w.Write(context.Background(), 0, []byte("x")) }()
	time.Sleep(20 * time.Millisecond)
	if err := w.Abort(context.Background()); err != nil {
		t.Fatalf("Abort: %v", err)
	}
	select {
	case err := <-blocked:
		if err == nil {
			t.Fatal("write unblocked by Abort reported success")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Abort did not wake the blocked writer")
	}
}

func TestSweepExpiryTombstoneAndRetry(t *testing.T) {
	e := newTestEnv(t, baseLimits())
	spec := textSpec(0, "stdout", "text/plain")
	w := e.prepare(sshBinding(), spec)
	info := w.Info()
	e.publish(w)
	e.write(w, 0, []byte("expire me"))
	if err := e.finish(w, buildCompletion([]producedBlock{{spec: spec, data: []byte("expire me")}}, "completed", "verified")); err != nil {
		t.Fatalf("Finish: %v", err)
	}

	e.clock.Advance(61 * time.Second)
	status := e.status(info.Ref)
	if status.State != "expired" {
		t.Fatalf("expired status state = %q", status.State)
	}
	if e.disk.footprint(t) == 0 {
		t.Fatal("Status performed cleanup")
	}
	if _, err := e.read(info.Ref, info.Streams[0].InitialCursor, nil, nil); err == nil {
		t.Fatal("expired result served a page")
	} else {
		wantFault(t, err, "result_expired")
	}

	e.disk.setFailRemoveAll(true)
	if err := e.store.Sweep(context.Background()); err == nil {
		t.Fatal("Sweep hid a cleanup failure")
	} else {
		wantFault(t, err, "cleanup_failed")
	}
	status = e.status(info.Ref)
	if status.State != "expired" || status.CleanupError == nil {
		t.Fatalf("cleanup-failed expired status = %+v", status)
	}
	e.disk.setFailRemoveAll(false)
	if err := e.store.Sweep(context.Background()); err != nil {
		t.Fatalf("Sweep retry: %v", err)
	}
	if e.disk.fileCount(t) != 0 {
		t.Fatalf("Sweep left %d files", e.disk.fileCount(t))
	}
	if _, err := e.store.Status(context.Background(), testOwner, info.Ref); err == nil {
		t.Fatal("expired result still present after cleanup")
	} else {
		wantFault(t, err, "result_expired")
	}

	// An unknown reference is still not_found, not expired.
	unknown := contract.ResultRef("ffffffffffffffffffffffffffffffff")
	if _, err := e.store.Status(context.Background(), testOwner, unknown); err == nil {
		t.Fatal("unknown ref succeeded")
	} else {
		wantFault(t, err, "not_found")
	}
}

func TestCloseRemovesFilesAndRetries(t *testing.T) {
	e := newTestEnv(t, baseLimits())
	spec := textSpec(0, "stdout", "text/plain")
	prepared := e.prepare(sshBinding(), spec)
	_ = prepared
	active := e.prepare(sshBinding(), spec)
	info := active.Info()
	e.publish(active)
	e.write(active, 0, []byte("close me"))

	e.disk.setFailRemoveAll(true)
	if err := e.store.Close(context.Background()); err == nil {
		t.Fatal("Close hid a cleanup failure")
	} else {
		wantFault(t, err, "cleanup_failed")
	}
	if e.disk.footprint(t) == 0 {
		t.Fatal("Close removed files despite the injected failure")
	}
	e.disk.setFailRemoveAll(false)
	if err := e.store.Close(context.Background()); err != nil {
		t.Fatalf("Close retry: %v", err)
	}
	if e.disk.fileCount(t) != 0 {
		t.Fatalf("Close left %d files", e.disk.fileCount(t))
	}
	if _, err := e.store.Status(context.Background(), testOwner, info.Ref); err == nil {
		t.Fatal("closed store still serves status")
	}
}

func TestGenerationAndRestartRejection(t *testing.T) {
	limits := baseLimits()
	sharedDisk := newTestDisk(t)
	clock := newTestClock()
	auth := &testAuth{}
	makeStore := func(generation contract.Generation) *output.Store {
		store, err := output.NewStore(
			output.Options{Limits: limits, Generation: generation},
			output.Dependencies{OpenFile: sharedDisk.OpenFile, RemoveFile: sharedDisk.RemoveFile, Authorizer: auth, Clock: clock, NewID: (&testIDs{}).NewID},
		)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		return store
	}
	oldStore := makeStore(testGeneration)
	t.Cleanup(func() { _ = oldStore.Close(context.Background()) })
	w, err := oldStore.Prepare(context.Background(), sshBinding(), []contract.BlockSpec{textSpec(0, "stdout", "text/plain")})
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if err := w.Publish(); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	if err := w.Write(context.Background(), 0, []byte("old")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	ref := w.Info().Ref

	newGeneration := contract.Generation("abcdefabcdefabcdefabcdefabcdefab")
	newStore := makeStore(newGeneration)
	t.Cleanup(func() { _ = newStore.Close(context.Background()) })

	// A stale caller generation is distinguishable for the same principal.
	_, err = newStore.Status(context.Background(), testOwner, ref)
	wantFault(t, err, "generation_changed")

	// A caller matching the new store cannot see the old generation's ref.
	_, err = newStore.Status(context.Background(), contract.Owner{Principal: testPrincipal, ServerGeneration: newGeneration}, ref)
	wantFault(t, err, "not_found")

	// Prepare refuses a binding owned by another generation.
	foreign := sshBinding()
	foreign.Owner.ServerGeneration = testGeneration
	_, err = newStore.Prepare(context.Background(), foreign, []contract.BlockSpec{textSpec(0, "stdout", "text/plain")})
	wantFault(t, err, "generation_changed")

	// A restart with the same generation still owns no live metadata and
	// cannot validate a cursor signed by the previous process key.
	restarted := makeStore(testGeneration)
	t.Cleanup(func() { _ = restarted.Close(context.Background()) })
	staleCursor := w.Info().Streams[0].InitialCursor
	if _, err := restarted.Status(context.Background(), testOwner, ref); err == nil {
		t.Fatal("same-generation restart found stale metadata")
	} else {
		wantFault(t, err, "not_found")
	}
	gate := &testGate{}
	if _, err := restarted.Read(context.Background(), gate.call(), contract.PageRequest{Ref: ref, Cursor: staleCursor}); err == nil {
		t.Fatal("same-generation restart accepted a stale cursor")
	} else {
		wantFault(t, err, "not_found")
	}
}

func TestBoundedPhysicalFootprintUnderRepeatedDrain(t *testing.T) {
	limits := baseLimits()
	limits.MaxUnreadBytesPerResult = 64
	limits.MaxUnreadBytes = 64
	limits.InitialBytesPerStream = 16
	limits.PageBytesDefault = 16
	limits.PageBytesMax = 16
	e := newTestEnv(t, limits)
	spec := textSpec(0, "stdout", "text/plain")
	w := e.prepare(sshBinding(), spec)
	info := w.Info()
	e.publish(w)
	cursor := info.Streams[0].InitialCursor
	var all []byte

	for cycle := 0; cycle < 4; cycle++ {
		payload := make([]byte, 64)
		for i := range payload {
			payload[i] = byte(cycle*64 + i)
		}
		all = append(all, payload...)
		e.write(w, 0, payload)
		for i := 0; i < 4; i++ {
			page := int64(16)
			p, err := e.read(info.Ref, cursor, &page, nil)
			if err != nil {
				t.Fatalf("cycle %d page %d: %v", cycle, i, err)
			}
			if len(p.Data) != 16 {
				t.Fatalf("cycle %d page %d length = %d", cycle, i, len(p.Data))
			}
			if string(p.Data) != string(payload[i*16:(i+1)*16]) {
				t.Fatalf("cycle %d page %d bytes changed", cycle, i)
			}
			cursor = p.NextCursor
			unread := w.Info().Streams[0].AvailableBytes
			footprint := e.disk.footprint(t)
			if footprint > unread+32 {
				t.Fatalf("cycle %d page %d footprint %d exceeds unread %d plus one segment of slack", cycle, i, footprint, unread)
			}
			if e.disk.fileCount(t) > int(unread/16)+2 {
				t.Fatalf("cycle %d page %d retained %d files for %d unread bytes", cycle, i, e.disk.fileCount(t), unread)
			}
		}
		if got := e.disk.footprint(t); got != 0 {
			t.Fatalf("cycle %d fully drained footprint = %d", cycle, got)
		}
		// A fully drained live stream is still pending, never a fabricated EOF.
		page := int64(16)
		if _, err := e.read(info.Ref, cursor, &page, nil); err == nil {
			t.Fatalf("cycle %d reported EOF or data while the producer is live", cycle)
		} else {
			wantFault(t, err, "page_not_ready")
		}
	}

	if err := e.finish(w, buildCompletion([]producedBlock{{spec: spec, data: all}}, "completed", "verified")); err != nil {
		t.Fatalf("Finish after repeated reuse: %v", err)
	}
	// The final empty EOF page is stable and frees the last segment.
	final, err := e.read(info.Ref, cursor, nil, nil)
	if err != nil {
		t.Fatalf("final EOF page: %v", err)
	}
	if !final.EOF || len(final.Data) != 0 {
		t.Fatalf("final page = %d bytes eof=%v", len(final.Data), final.EOF)
	}
	if got := e.disk.footprint(t); got != 0 {
		t.Fatalf("terminal fully drained footprint = %d", got)
	}
}

func TestWriteOpenFailureIsObservableAndCharged(t *testing.T) {
	e := newTestEnv(t, baseLimits())
	spec := textSpec(0, "stdout", "text/plain")
	w := e.prepare(sshBinding(), spec)
	info := w.Info()
	e.publish(w)

	e.disk.setFailOpen(true)
	wantFault(t, w.Write(context.Background(), 0, []byte("abc")), "integrity_failed")
	if avail := w.Info().Streams[0].AvailableBytes; avail != 0 {
		t.Fatalf("failed write exposed %d accepted bytes", avail)
	}
	if e.disk.footprint(t) != 0 {
		t.Fatalf("failed open left %d bytes", e.disk.footprint(t))
	}
	// The block stays failed rather than silently retrying into a different
	// file or fabricating a success path.
	wantFault(t, w.Write(context.Background(), 0, []byte("abc")), "integrity_failed")
	completion := buildCompletion([]producedBlock{{spec: spec, data: nil}}, "completed", "verified")
	wantFault(t, e.finish(w, completion), "integrity_failed")
	status := e.status(info.Ref)
	if status.State != "failed" || status.Integrity != "failed" || status.ExpiresAt == nil {
		t.Fatalf("failed storage status = %+v", status)
	}
	e.disk.setFailOpen(false)
	if err := e.store.Close(context.Background()); err != nil {
		t.Fatalf("Close after storage failure: %v", err)
	}
}

// TestConcurrentSweepAndBeginBlock exercises the sweeper's block iteration
// while a producer appends blocks. Iterating the live r.blocks slice without a
// snapshot is a data race with BeginBlock's append and fails under -race.
func TestConcurrentSweepAndBeginBlock(t *testing.T) {
	limits := largeLimits()
	limits.MaxBlocks = 64
	limits.InitialBytesPerStream = 4
	e := newTestEnv(t, limits)
	w := e.prepare(rdpBinding())
	e.publish(w)
	if err := w.BeginBlock(context.Background(), resultSpec(0, "text", "text/plain")); err != nil {
		t.Fatalf("BeginBlock 0: %v", err)
	}

	var wg sync.WaitGroup
	stop := make(chan struct{})
	ready := make(chan struct{})
	var readyOnce sync.Once
	sweepErr := make(chan error, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			if err := e.store.Sweep(context.Background()); err != nil {
				select {
				case sweepErr <- err:
				default:
				}
				return
			}
			readyOnce.Do(func() { close(ready) })
		}
	}()
	<-ready

	for i := uint32(1); i < limits.MaxBlocks; i++ {
		if err := w.BeginBlock(context.Background(), resultSpec(i, "text", "text/plain")); err != nil {
			close(stop)
			wg.Wait()
			t.Fatalf("BeginBlock %d: %v", i, err)
		}
		runtime.Gosched()
	}
	close(stop)
	wg.Wait()
	select {
	case err := <-sweepErr:
		t.Fatalf("Sweep: %v", err)
	default:
	}
	if got := len(w.Info().Streams); got != int(limits.MaxBlocks) {
		t.Fatalf("published blocks = %d want %d", got, limits.MaxBlocks)
	}
}

// TestCloseCleanupReportBoundedAndRetry proves a failed Close leaves a
// bounded, immutable per-result report naming the surviving result and
// segments, and that a second Close removes them and clears the report.
func TestCloseCleanupReportBoundedAndRetry(t *testing.T) {
	limits := baseLimits()
	limits.MaxUnreadBytesPerResult = 128
	e := newTestEnv(t, limits)
	spec := textSpec(0, "stdout", "text/plain")
	w := e.prepare(sshBinding(), spec)
	info := w.Info()
	e.publish(w)
	e.write(w, 0, make([]byte, 48)) // three 16-byte segments

	e.disk.setFailRemoveAll(true)
	if err := e.store.Close(context.Background()); err == nil {
		t.Fatal("Close hid a cleanup failure")
	} else {
		wantFault(t, err, "cleanup_failed")
	}
	report := e.store.CloseReport()
	if report.Attempts != 1 || report.TotalFailures != 1 || len(report.Failures) != 1 {
		t.Fatalf("close report = %+v", report)
	}
	failure := report.Failures[0]
	if failure.Ref != info.Ref {
		t.Fatalf("reported ref = %q want %q", failure.Ref, info.Ref)
	}
	if failure.TotalSegments != 3 || len(failure.Segments) != 2 || !report.Truncated {
		t.Fatalf("bounded segments = %d of %d truncated=%v", len(failure.Segments), failure.TotalSegments, report.Truncated)
	}
	remaining := e.disk.names(t)
	if len(remaining) != 3 {
		t.Fatalf("remaining files = %v", remaining)
	}
	for _, seg := range failure.Segments {
		found := false
		for _, name := range remaining {
			if name == seg.Name {
				found = true
			}
		}
		if seg.Bytes != 16 || !found {
			t.Fatalf("reported segment = %+v remaining=%v", seg, remaining)
		}
	}
	failure.Segments[0].Name = "mutated"
	if again := e.store.CloseReport(); again.Failures[0].Segments[0].Name == "mutated" {
		t.Fatal("close report aliases store-owned slices")
	}

	e.disk.setFailRemoveAll(false)
	if err := e.store.Close(context.Background()); err != nil {
		t.Fatalf("Close retry: %v", err)
	}
	report = e.store.CloseReport()
	if report.Attempts != 2 || report.TotalFailures != 0 || len(report.Failures) != 0 || report.Truncated {
		t.Fatalf("successful retry report = %+v", report)
	}
	if e.disk.fileCount(t) != 0 {
		t.Fatalf("Close retry left %d files", e.disk.fileCount(t))
	}
}
