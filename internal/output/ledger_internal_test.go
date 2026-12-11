package output

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
)

// White-box ledger regressions. The external output_test package cannot see
// the shared charge, so these tests exercise the real production removal,
// settlement and stale-commit paths directly.

type ledgerClock struct{ now time.Time }

func (c *ledgerClock) Now() time.Time                        { return c.now }
func (c *ledgerClock) NewTimer(time.Duration) contract.Timer { return ledgerTimer{} }

type ledgerTimer struct{}

func (ledgerTimer) C() <-chan time.Time { return nil }
func (ledgerTimer) Stop() bool          { return true }

type ledgerAuth struct{}

func (ledgerAuth) Check(context.Context, contract.Owner, contract.Binding, contract.ToolName) error {
	return nil
}

type ledgerIDs struct {
	mu sync.Mutex
	n  uint64
}

func (i *ledgerIDs) NewID() (string, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.n++
	return fmt.Sprintf("%032x", i.n), nil
}

type ledgerDisk struct {
	dir      string
	mu       sync.Mutex
	failName map[string]bool
}

func newLedgerDisk(t *testing.T) *ledgerDisk {
	t.Helper()
	return &ledgerDisk{dir: t.TempDir(), failName: map[string]bool{}}
}

func (d *ledgerDisk) OpenFile(name string) (*os.File, error) {
	return os.OpenFile(filepath.Join(d.dir, name), os.O_RDWR|os.O_CREATE, 0o600)
}

func (d *ledgerDisk) RemoveFile(name string) error {
	d.mu.Lock()
	fail := d.failName[name]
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

func (d *ledgerDisk) setFail(name string, v bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if v {
		d.failName[name] = true
		return
	}
	delete(d.failName, name)
}

func (d *ledgerDisk) footprint(t *testing.T) int64 {
	t.Helper()
	entries, err := os.ReadDir(d.dir)
	if err != nil {
		t.Fatalf("read injected root: %v", err)
	}
	var total int64
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			t.Fatalf("stat injected file: %v", err)
		}
		total += info.Size()
	}
	return total
}

const ledgerGeneration = contract.Generation("0123456789abcdef0123456789abcdef")

var ledgerBinding = contract.Binding{
	Owner:     contract.Owner{Principal: "principal", ServerGeneration: ledgerGeneration},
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

func ledgerLimits() contract.OutputLimits {
	return contract.OutputLimits{
		MaxResponseBytes:        1 << 20,
		PageBytesDefault:        16,
		PageBytesMax:            64,
		MaxUnreadBytes:          256,
		MaxUnreadBytesPerResult: 128,
		InitialBytesPerStream:   16,
		MaxResults:              4,
		MaxBlocks:               4,
		ResultIdleTTL:           60 * time.Second,
	}
}

type ledgerEnv struct {
	t      *testing.T
	store  *Store
	disk   *ledgerDisk
	clock  *ledgerClock
	limits contract.OutputLimits
}

func newLedgerEnv(t *testing.T) *ledgerEnv {
	t.Helper()
	e := &ledgerEnv{t: t, disk: newLedgerDisk(t), clock: &ledgerClock{now: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)}, limits: ledgerLimits()}
	store, err := NewStore(
		Options{Limits: e.limits, Generation: ledgerGeneration},
		Dependencies{
			OpenFile:   e.disk.OpenFile,
			RemoveFile: e.disk.RemoveFile,
			Authorizer: ledgerAuth{},
			Clock:      e.clock,
			NewID:      (&ledgerIDs{}).NewID,
		},
	)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	e.store = store
	return e
}

func (e *ledgerEnv) prepareWriter() *Writer {
	e.t.Helper()
	w, err := e.store.Prepare(context.Background(), ledgerBinding, []contract.BlockSpec{
		{Index: 0, Kind: "text", Stream: "stdout", MIME: "text/plain"},
	})
	if err != nil {
		e.t.Fatalf("Prepare: %v", err)
	}
	if err := w.Publish(); err != nil {
		e.t.Fatalf("Publish: %v", err)
	}
	return w
}

func (e *ledgerEnv) write(w *Writer, data []byte) {
	e.t.Helper()
	if err := w.Write(context.Background(), 0, data); err != nil {
		e.t.Fatalf("Write: %v", err)
	}
}

func ledgerCall() contract.Call {
	return contract.Call{Owner: ledgerBinding.Owner, BeforeEffect: func(contract.ReceiptKind, any) error { return nil }}
}

// ackPrefix reads forward until the block has acknowledged n bytes.
func (e *ledgerEnv) ackPrefix(w *Writer, n int64) {
	e.t.Helper()
	info := w.Info()
	cursor := info.Streams[0].InitialCursor
	for acked := int64(0); acked < n; {
		page, err := e.store.Read(context.Background(), ledgerCall(), contract.PageRequest{Ref: info.Ref, Cursor: cursor})
		if err != nil {
			e.t.Fatalf("Read: %v", err)
		}
		if page.Ack.Advanced {
			acked += page.Ack.ReclaimedBytes
		}
		cursor = page.NextCursor
	}
}

func ledgerState(s *Store) (total int64, live int64, negative bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	total = s.totalCharge
	for _, r := range s.results {
		if r.charge < 0 {
			negative = true
		}
		live += r.charge
	}
	return total, live, negative
}

// abortAccountingFixture builds A with 48 accepted bytes, 16 acknowledged
// bytes whose segment removal failed once (unremoved=16, charge=48), and B
// live with 32 charged bytes. The injected removal fault is then cleared, so
// the next cleanup succeeds.
func abortAccountingFixture(t *testing.T) (*ledgerEnv, *Writer, *Writer) {
	t.Helper()
	e := newLedgerEnv(t)
	a := e.prepareWriter()
	b := e.prepareWriter()
	e.write(a, make([]byte, 48))
	e.write(b, make([]byte, 32))

	e.store.mu.Lock()
	block := a.result.blocks[0]
	e.store.mu.Unlock()
	block.mu.Lock()
	seg := block.segs[0]
	block.mu.Unlock()
	e.disk.setFail(seg.name, true)
	e.ackPrefix(a, 16)
	e.disk.setFail(seg.name, false)

	total, live, negative := ledgerState(e.store)
	if total != 80 || live != 80 || negative {
		t.Fatalf("fixture ledger total=%d live=%d negative=%v want 80/80", total, live, negative)
	}
	e.store.mu.Lock()
	charge := a.result.charge
	e.store.mu.Unlock()
	block.mu.Lock()
	unremoved := block.unremoved
	block.mu.Unlock()
	if charge != 48 || unremoved != 16 {
		t.Fatalf("fixture A charge=%d unremoved=%d want 48/16", charge, unremoved)
	}
	return e, a, b
}

func TestStaleSweepCommitAfterAbortDeleteIsInert(t *testing.T) {
	e, a, _ := abortAccountingFixture(t)
	s := e.store

	// Mirror the review's scheduler-reachable ordering with the real
	// production functions: a sweeper pins A and snapshots its blocks, the
	// abort completes cleanup and deletes A, then the stale sweeper commits.
	s.mu.Lock()
	a.result.pins++
	blocks := append([]*block(nil), a.result.blocks...)
	s.mu.Unlock()

	out := s.removeAllFiles(blocks)
	if out.failures != 0 {
		t.Fatalf("cleanup failures = %d", out.failures)
	}
	s.settleRemovedCharge(a.result, blocks)
	s.mu.Lock()
	a.result.cleanupSettled = true
	if !s.deleteResultLocked(a.result, false) {
		s.mu.Unlock()
		t.Fatal("delete refused while the abort held the only pin")
	}
	s.mu.Unlock()

	// The stale pin now runs the sweeper's commit for a result that is gone.
	s.retrySegments(a.result, blocks)
	s.mu.Lock()
	a.result.pins--
	s.mu.Unlock()

	total, live, negative := ledgerState(s)
	if total != 32 || live != 32 || negative {
		t.Fatalf("ledger total=%d live=%d negative=%v want 32/32", total, live, negative)
	}
	s.mu.Lock()
	deadCharge := a.result.charge
	s.mu.Unlock()
	if deadCharge < 0 {
		t.Fatalf("dead result charge = %d", deadCharge)
	}
	for _, b := range blocks {
		b.mu.Lock()
		charge := b.charge
		b.mu.Unlock()
		if charge < 0 {
			t.Fatalf("block charge = %d", charge)
		}
	}
	if got := e.disk.footprint(t); got != 32 {
		t.Fatalf("physical footprint = %d want 32", got)
	}
}

func TestConcurrentAbortAndSweepLedger(t *testing.T) {
	for iteration := 0; iteration < 32; iteration++ {
		e, a, b := abortAccountingFixture(t)
		s := e.store

		start := make(chan struct{})
		var wg sync.WaitGroup
		var abortErr, sweepErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			abortErr = a.Abort(context.Background())
		}()
		go func() {
			defer wg.Done()
			<-start
			for i := 0; i < 4; i++ {
				if err := s.Sweep(context.Background()); err != nil {
					sweepErr = err
					return
				}
			}
		}()
		close(start)
		wg.Wait()
		if abortErr != nil {
			t.Fatalf("iteration %d Abort: %v", iteration, abortErr)
		}
		if sweepErr != nil {
			t.Fatalf("iteration %d Sweep: %v", iteration, sweepErr)
		}
		// Finish any deletion the abort deferred while a sweeper was pinned.
		if err := s.Sweep(context.Background()); err != nil {
			t.Fatalf("iteration %d final Sweep: %v", iteration, err)
		}

		s.mu.Lock()
		if s.results[a.result.ref] != nil {
			s.mu.Unlock()
			t.Fatalf("iteration %d abort left its result in the ledger", iteration)
		}
		if s.results[b.result.ref] == nil {
			s.mu.Unlock()
			t.Fatalf("iteration %d live result B disappeared", iteration)
		}
		s.mu.Unlock()

		total, live, negative := ledgerState(s)
		if total != live || negative {
			t.Fatalf("iteration %d total=%d live=%d negative=%v", iteration, total, live, negative)
		}
		if total != 32 {
			t.Fatalf("iteration %d total=%d want 32", iteration, total)
		}
		if got := e.disk.footprint(t); got != 32 {
			t.Fatalf("iteration %d footprint=%d want 32", iteration, got)
		}
		if err := s.Close(context.Background()); err != nil {
			t.Fatalf("iteration %d Close: %v", iteration, err)
		}
	}
}
