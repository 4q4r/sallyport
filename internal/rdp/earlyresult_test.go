package rdp

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/output"
	"github.com/4q4r/sallyport/internal/toolargs"
)

// This file proves the managed result reference is published when the transfer
// starts, not only when it reaches a terminal state: a consumer can observe the
// reference while production continues and drain pages larger than the unread
// quota without deadlocking the producer.

// ---- output store wiring for the managed harness ---------------------------

// storeOutputs adapts the shared output store to the managed service's narrow
// producer port. The managed harness binding carries no target protocol because
// every existing managed test uses the writer double; the real store validates
// the binding, so the adapter supplies the RDP target the endpoint association
// represents.
type storeOutputs struct{ store *output.Store }

func (o storeOutputs) Prepare(ctx context.Context, binding contract.Binding, initial []contract.BlockSpec) (OutputWriter, error) {
	if binding.Target.Protocol == "" {
		binding.Target = contract.Target{
			ID:       binding.TargetID,
			Ref:      binding.TargetRef,
			Protocol: "rdp",
			Mode:     "remote",
			Tools:    []contract.ToolName{"rdp_output_read"},
		}
	}
	writer, err := o.store.Prepare(ctx, binding, initial)
	if err != nil {
		return nil, err
	}
	return writer, nil
}

// earlyResultDisk stores result segments in a per-test directory and refuses
// any name that is not a plain segment file name.
type earlyResultDisk struct{ dir string }

func (d *earlyResultDisk) OpenFile(name string) (*os.File, error) {
	if name == "" || filepath.Base(name) != name {
		return nil, errors.New("test output: invalid segment name")
	}
	return os.OpenFile(filepath.Join(d.dir, name), os.O_RDWR|os.O_CREATE, 0o600)
}

func (d *earlyResultDisk) RemoveFile(name string) error {
	err := os.Remove(filepath.Join(d.dir, name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

type earlyResultClock struct{}

func (earlyResultClock) Now() time.Time { return time.Now() }

func (earlyResultClock) NewTimer(after time.Duration) contract.Timer {
	return &earlyResultTimer{timer: time.NewTimer(after)}
}

type earlyResultTimer struct{ timer *time.Timer }

func (t *earlyResultTimer) C() <-chan time.Time { return t.timer.C }

func (t *earlyResultTimer) Stop() bool { return t.timer.Stop() }

type earlyResultAuth struct{}

func (earlyResultAuth) Check(context.Context, contract.Owner, contract.Binding, contract.ToolName) error {
	return nil
}

// earlyResultIDs hands out distinct 32-lowercase-hex result references, the
// only shape the opaque cursor encoding accepts.
type earlyResultIDs struct {
	mu sync.Mutex
	n  uint64
}

func (i *earlyResultIDs) NewID() (string, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.n++
	return fmt.Sprintf("%032x", i.n), nil
}

// earlyResultLimits keeps the unread quota deliberately below the produced
// payload so the producer must wait for page acknowledgements. The numbers are
// small byte counts: one agent chunk fits the per-result quota and the next one
// does not.
func earlyResultLimits() contract.OutputLimits {
	return contract.OutputLimits{
		MaxResponseBytes:        1 << 20,
		PageBytesDefault:        8 << 10,
		PageBytesMax:            16 << 10,
		MaxUnreadBytes:          128 << 10,
		MaxUnreadBytesPerResult: 64 << 10,
		InitialBytesPerStream:   64,
		MaxResults:              4,
		MaxBlocks:               4,
		ResultIdleTTL:           60 * time.Second,
	}
}

func newEarlyResultStore(t *testing.T, limits contract.OutputLimits) *output.Store {
	t.Helper()
	disk := &earlyResultDisk{dir: t.TempDir()}
	store, err := output.NewStore(
		output.Options{Limits: limits, Generation: "gen-1"},
		output.Dependencies{
			OpenFile:   disk.OpenFile,
			RemoveFile: disk.RemoveFile,
			Authorizer: earlyResultAuth{},
			Clock:      earlyResultClock{},
			NewID:      (&earlyResultIDs{}).NewID,
		},
	)
	if err != nil {
		t.Fatalf("creating the output store: %v", err)
	}
	t.Cleanup(func() {
		if err := store.Close(context.Background()); err != nil {
			t.Errorf("closing the output store: %v", err)
		}
	})
	return store
}

// drainEarlyResult reads one result to its terminal page using only the
// reference the managed reply published at transfer start. A not-yet-produced
// page surfaces as the canonical page_not_ready fault and is retried with the
// same cursor; every returned page advances next_cursor.
func drainEarlyResult(t *testing.T, store *output.Store, call contract.Call, ref contract.ResultRef) ([]byte, contract.Page) {
	t.Helper()
	ctx := context.Background()
	deadline := time.Now().Add(20 * time.Second)
	var cursor contract.Cursor
	for {
		info, err := store.Status(ctx, call.Owner, ref)
		if err != nil {
			t.Fatalf("result status for %s: %v", ref, err)
		}
		if len(info.Streams) > 0 {
			cursor = info.Streams[0].InitialCursor
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the result never declared its first stream")
		}
		time.Sleep(time.Millisecond)
	}
	var (
		data     []byte
		last     contract.Page
		pages    int
		notReady int
	)
	for {
		page, err := store.Read(ctx, call, contract.PageRequest{Ref: ref, Cursor: cursor})
		if err != nil {
			var fault *contract.Fault
			if errors.As(err, &fault) && fault.Code == "page_not_ready" {
				notReady++
				if time.Now().After(deadline) {
					t.Fatalf("the result made no page available after %d page_not_ready retries: %v", notReady, err)
				}
				time.Sleep(time.Millisecond)
				continue
			}
			t.Fatalf("reading result %s: %v", ref, err)
		}
		pages++
		data = append(data, page.Data...)
		last = page
		if page.EOF {
			t.Logf("drained %d bytes in %d pages with %d page_not_ready retries", len(data), pages, notReady)
			return data, last
		}
		if page.NextCursor == "" {
			t.Fatalf("a non-terminal page exposed no next cursor: %+v", page)
		}
		cursor = page.NextCursor
	}
}

// ---- early reference while the operation is live ---------------------------

// TestManagedEarlyResultReferenceIsPublishedWhileRunning proves the operation
// reply and rdp_operation_status expose the same non-empty result reference
// while the tool is still running, and that the terminal state keeps that
// reference with a completed/verified result.
func TestManagedEarlyResultReferenceIsPublishedWhileRunning(t *testing.T) {
	store := newEarlyResultStore(t, earlyResultLimits())
	h := newManagedHarness(t, managedConfig{Outputs: storeOutputs{store: store}})
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	stubShell(t, func(ctx context.Context, command string, _ time.Duration) (string, error) {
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
	if reply.Operation == nil {
		t.Fatalf("managed reply lacks the operation handle: %+v", reply)
	}
	if reply.Operation.Result.Ref == "" {
		t.Fatalf("the managed reply exposed no result reference while the tool is still running: %+v", reply.Operation)
	}
	ref := reply.Operation.Result.Ref
	if got := reply.Operation.Result.State; got != "receiving" {
		t.Fatalf("reply result state = %q, want receiving", got)
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the tool never started after the early reply")
	}

	live, err := store.Status(context.Background(), h.call().Owner, ref)
	if err != nil {
		t.Fatalf("result status of the early reference: %v", err)
	}
	if live.Ref != ref || live.State != "receiving" {
		t.Fatalf("store reported ref=%q state=%q, want ref=%q state=receiving", live.Ref, live.State, ref)
	}
	status, err := h.svc.OperationStatus(context.Background(), h.call().Owner, reply.Operation.ID)
	if err != nil {
		t.Fatalf("operation status: %v", err)
	}
	if status.Result.Ref != ref || status.Result.State != "receiving" {
		t.Fatalf("operation status reported ref=%q state=%q, want ref=%q state=receiving", status.Result.Ref, status.Result.State, ref)
	}

	close(release)
	final := waitOperation(t, h.svc, h.call().Owner, reply.Operation.ID)
	if final.State != "completed" {
		t.Fatalf("final operation state = %q, want completed (fault %+v)", final.State, final.Fault)
	}
	if final.Result.Ref != ref {
		t.Fatalf("terminal result ref = %q, want the early ref %q", final.Result.Ref, ref)
	}
	if final.Result.State != "completed" || final.Result.Integrity != "verified" {
		t.Fatalf("terminal result = state %q integrity %q, want completed/verified", final.Result.State, final.Result.Integrity)
	}
	stored, err := store.Status(context.Background(), h.call().Owner, ref)
	if err != nil {
		t.Fatalf("terminal result status: %v", err)
	}
	if stored.Ref != ref || stored.State != "completed" || stored.Integrity != "verified" {
		t.Fatalf("store terminal result = ref %q state %q integrity %q, want %q/completed/verified",
			stored.Ref, stored.State, stored.Integrity, ref)
	}
}

// TestManagedEarlyResultReferenceDrainsBeyondTheUnreadQuota proves the
// production defect: a file read whose encoded payload exceeds the per-result
// unread quota can only finish if the consumer can drain pages while the
// producer is still running, using the reference published at transfer start.
// Without that reference the producer stalls on the quota and the short
// operation deadline fails the result.
func TestManagedEarlyResultReferenceDrainsBeyondTheUnreadQuota(t *testing.T) {
	content := make([]byte, 100<<10)
	for i := range content {
		content[i] = byte(i*7 + 3)
	}
	path := filepath.Join(t.TempDir(), "payload.bin")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}

	store := newEarlyResultStore(t, earlyResultLimits())
	h := newManagedHarness(t, managedConfig{Outputs: storeOutputs{store: store}})
	seconds := int32(4)
	reply, err := h.svc.Invoke(context.Background(), h.call(), toolargs.RDPRequest{
		Name:     "rdp_file_read",
		Endpoint: contract.Endpoint{ConnectionID: h.ep.binding.ConnectionID},
		Arguments: toolargs.FileReadArgs{
			Path:     path,
			Encoding: toolargs.Optional[string]{Present: true, Value: "binary"},
		},
		TimeoutSeconds: &seconds,
	})
	if err != nil {
		t.Fatalf("invoke: %v", err)
	}
	if reply.Operation == nil {
		t.Fatalf("managed reply lacks the operation handle: %+v", reply)
	}
	if reply.Operation.Result.Ref == "" {
		t.Fatalf("the managed reply exposed no result reference at transfer start: %+v", reply.Operation)
	}
	ref := reply.Operation.Result.Ref
	if got := reply.Operation.Result.State; got != "receiving" {
		t.Fatalf("reply result state = %q, want receiving", got)
	}

	want := base64.StdEncoding.EncodeToString(content)
	got, last := drainEarlyResult(t, store, h.call(), ref)
	if !bytes.Equal(got, []byte(want)) {
		t.Fatalf("drained %d bytes, want the %d byte base64 payload (integrity %q)", len(got), len(want), last.Integrity)
	}
	if last.Integrity != "verified" {
		t.Fatalf("terminal page integrity = %q, want verified", last.Integrity)
	}
	stored, err := store.Status(context.Background(), h.call().Owner, ref)
	if err != nil {
		t.Fatalf("terminal result status: %v", err)
	}
	if stored.Ref != ref || stored.State != "completed" || stored.Integrity != "verified" {
		t.Fatalf("store terminal result = ref %q state %q integrity %q, want %q/completed/verified",
			stored.Ref, stored.State, stored.Integrity, ref)
	}

	final := waitOperation(t, h.svc, h.call().Owner, reply.Operation.ID)
	if final.State != "completed" {
		t.Fatalf("final operation state = %q want completed (fault %+v): the production deadline fired", final.State, final.Fault)
	}
	if final.Result.Ref != ref || final.Result.State != "completed" || final.Result.Integrity != "verified" {
		t.Fatalf("terminal operation result = ref %q state %q integrity %q, want %q/completed/verified",
			final.Result.Ref, final.Result.State, final.Result.Integrity, ref)
	}
}
