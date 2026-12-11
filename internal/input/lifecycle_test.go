package input

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/privatefs"
)

func TestStatusIsAuthorizedReadOnlyAndExpiresLazily(t *testing.T) {
	limits := contract.InputLimits{
		ChunkBytes: 4, MaxUploadBytes: 8, MaxStagingBytes: 8, MaxUploads: 2, UploadIdleTTL: time.Minute,
	}
	h := newHarness(t, limits)
	binding := h.binding("ssh_command", "command", "")
	info := h.begin(binding, "ssh_command", "command", "", 8, sha([]byte("abcdefgh")))
	id := uploadID(t, info)
	h.chunk(binding, id, 0, []byte("abcd"))
	deadline := h.gate.count("upload_chunk")
	openCalls := h.deps.openCalls

	status, err := h.store.Status(context.Background(), binding.Owner, id)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if status.AcceptedBytes != 4 || !status.ExpiresAt.Equal(info.ExpiresAt) {
		t.Fatalf("status = %+v (begin deadline %v)", status, info.ExpiresAt)
	}
	if h.gate.count("upload_chunk") != deadline {
		t.Fatal("Status invoked a receipt gate")
	}
	if h.deps.openCalls != openCalls {
		t.Fatal("Status reopened a stage")
	}

	if _, err := h.store.Status(context.Background(), contract.Owner{Principal: "bob", ServerGeneration: testGeneration}, id); err == nil {
		t.Fatal("foreign status succeeded")
	} else {
		mustFault(t, err, "not_found")
	}
	h.auth.revoked = "alice"
	if _, err := h.store.Status(context.Background(), binding.Owner, id); err == nil {
		t.Fatal("revoked status succeeded")
	} else {
		mustFault(t, err, "not_found")
	}
	h.auth.revoked = ""

	h.clock.Advance(2 * time.Minute)
	expired, err := h.store.Status(context.Background(), binding.Owner, id)
	if err != nil {
		t.Fatalf("expired status: %v", err)
	}
	if expired.State != "expired" {
		t.Fatalf("expired state = %q", expired.State)
	}
	if expired.Fault == nil || expired.Fault.Code != "result_expired" {
		t.Fatalf("expired fault = %+v", expired.Fault)
	}
	// Status never cleans up; Sweep is process-owned.
	if h.deps.removeCalls != 0 {
		t.Fatal("Status removed a stage")
	}
	if err := h.store.Sweep(context.Background()); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	if _, err := h.store.Status(context.Background(), binding.Owner, id); err == nil {
		t.Fatal("swept stage is still visible")
	}
}

func TestSweepCleanupFailureRetainsCapacityUntilAccounted(t *testing.T) {
	limits := contract.InputLimits{
		ChunkBytes: 4, MaxUploadBytes: 4, MaxStagingBytes: 4, MaxUploads: 2, UploadIdleTTL: time.Minute,
	}
	h := newHarness(t, limits)
	binding := h.binding("ssh_command", "command", "")
	h.begin(binding, "ssh_command", "command", "", 4, sha([]byte("data")))
	h.clock.Advance(2 * time.Minute)
	h.deps.rmErr = errors.New("injected remove failure")
	err := h.store.Sweep(context.Background())
	if err == nil {
		t.Fatal("Sweep hid a cleanup failure")
	}
	var fault *contract.Fault
	if !errors.As(err, &fault) || fault.Code != "cleanup_failed" {
		t.Fatalf("Sweep error = %v", err)
	}
	if _, err := h.store.Begin(context.Background(), h.call(binding), contract.UploadBegin{
		Binding: binding, Purpose: "ssh_command", Role: "command", SizeBytes: 4, SHA256: sha([]byte("next")),
	}); err == nil {
		t.Fatal("uncleaned capacity was reused")
	} else {
		mustFault(t, err, "staging_full")
	}
	h.deps.rmErr = nil
	if err := h.store.Sweep(context.Background()); err != nil {
		t.Fatalf("retry Sweep: %v", err)
	}
	h.begin(binding, "ssh_command", "command", "", 4, sha([]byte("next")))
}

func TestCloseCleansClaimsStagesAndIsRetryable(t *testing.T) {
	h := newHarness(t, baseLimits())
	binding := h.binding("ssh_command", "command", "")
	payload := []byte("abcdefgh")
	info := h.begin(binding, "ssh_command", "command", "", int64(len(payload)), sha(payload))
	id := uploadID(t, info)
	h.uploadChunks(binding, id, payload, 4)
	if _, err := h.commit(binding, id); err != nil {
		t.Fatal(err)
	}
	claim, err := h.store.ClaimCommand(context.Background(), h.call(binding), id, binding)
	if err != nil {
		t.Fatal(err)
	}
	destination, _ := newDestination(h, "close.bin", nil)
	destInfo := h.begin(destination, "rdp_file", "destination", destination.Target.AllowedPaths[0]+"/close.bin", 4, sha([]byte("data")))
	_ = destInfo

	h.deps.rmErr = errors.New("injected close failure")
	if err := h.store.Close(context.Background()); err == nil {
		t.Fatal("Close hid a cleanup failure")
	}
	h.deps.rmErr = nil
	if err := h.store.Close(context.Background()); err != nil {
		t.Fatalf("retry Close: %v", err)
	}
	if err := h.store.Close(context.Background()); err != nil {
		t.Fatalf("idempotent Close: %v", err)
	}
	if err := claim.Release(context.Background()); err != nil {
		t.Fatalf("release after close: %v", err)
	}
	if _, err := claim.Open(context.Background()); err == nil {
		t.Fatal("closed claim opened")
	}
	if _, err := h.store.Status(context.Background(), binding.Owner, id); err == nil {
		t.Fatal("closed store retained a receipt")
	}
	if _, err := h.store.Begin(context.Background(), h.call(binding), contract.UploadBegin{
		Binding: binding, Purpose: "ssh_command", Role: "command", SizeBytes: 1, SHA256: sha(nil),
	}); err == nil {
		t.Fatal("closed store accepted a new stage")
	}
}

func TestRestartInvalidatesGenerationAndRemovesOwnedStages(t *testing.T) {
	deps := newDeps(t)
	clock := newFakeClock()
	gate := &fakeGate{}
	auth := &fakeAuthorizer{}
	d := deps.dependency()
	d.Clock = clock
	d.NewID = deps.nextID
	d.Authorizer = auth
	store1, err := NewStore(Options{Limits: baseLimits(), Generation: testGeneration}, d)
	if err != nil {
		t.Fatal(err)
	}
	binding := contract.Binding{
		Owner:    contract.Owner{Principal: "alice", ServerGeneration: testGeneration},
		TargetID: "t1", TargetRef: "ref1",
		Target: contract.Target{
			ID: "t1", Ref: "ref1", Protocol: "ssh", AllowedPaths: []string{deps.atomicDir},
			Limits: contract.Limits{Input: baseLimits()},
		},
	}
	call := contract.Call{Owner: binding.Owner, BeforeEffect: gate.Gate}
	info, err := store1.Begin(context.Background(), call, contract.UploadBegin{
		Binding: binding, Purpose: "ssh_command", Role: "command", SizeBytes: 4, SHA256: sha([]byte("data")),
	})
	if err != nil {
		t.Fatal(err)
	}
	id := info.ID
	if err := store1.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(deps.dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("Close left owned stages: %v", entries)
	}

	store2, err := NewStore(Options{Limits: baseLimits(), Generation: "gen-2"}, d)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store2.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
	}()
	if _, err := store2.Status(context.Background(), binding.Owner, id); err == nil {
		t.Fatal("new generation resolved an old upload ID")
	} else {
		mustFault(t, err, "not_found")
	}
	if _, err := store2.Begin(context.Background(), call, contract.UploadBegin{
		Binding: binding, Purpose: "ssh_command", Role: "command", SizeBytes: 4, SHA256: sha([]byte("data")),
	}); err == nil {
		t.Fatal("new store accepted an old-generation binding")
	} else {
		mustFault(t, err, "not_found")
	}
}

func TestConcurrentDuplicateChunksAndCommits(t *testing.T) {
	limits := contract.InputLimits{
		ChunkBytes: 4, MaxUploadBytes: 64, MaxStagingBytes: 64, MaxUploads: 2, UploadIdleTTL: time.Minute,
	}
	h := newHarness(t, limits)
	destination, path := newDestination(h, "race.bin", []byte("old"))
	payload := []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	info := h.begin(destination, "rdp_file", "destination", path, int64(len(payload)), sha(payload))
	id := uploadID(t, info)

	for offset := 0; offset < len(payload); offset += 4 {
		chunk := payload[offset : offset+4]
		var wg sync.WaitGroup
		results := make(chan contract.ChunkReceipt, 2)
		errs := make(chan error, 2)
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func(off int64, data []byte) {
				defer wg.Done()
				receipt, err := h.store.Chunk(context.Background(), h.call(destination), contract.UploadChunk{ID: id, Offset: off, Data: data})
				if err != nil {
					errs <- err
					return
				}
				results <- receipt
			}(int64(offset), chunk)
		}
		wg.Wait()
		close(results)
		close(errs)
		for err := range errs {
			t.Fatalf("concurrent chunk at %d: %v", offset, err)
		}
		n := 0
		for receipt := range results {
			n++
			if receipt.Upload.NextOffset != int64(offset+4) {
				t.Fatalf("receipt next = %d", receipt.Upload.NextOffset)
			}
		}
		if n != 2 {
			t.Fatalf("receipts at %d = %d", offset, n)
		}
	}

	h.deps.atomic.outcome = "committed"
	const commits = 8
	var wg sync.WaitGroup
	results := make(chan contract.UploadInfo, commits)
	errs := make(chan error, commits)
	for i := 0; i < commits; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			info, err := h.store.Commit(context.Background(), h.call(destination), id)
			if err != nil {
				errs <- err
				return
			}
			results <- info
		}()
	}
	wg.Wait()
	close(results)
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent commit: %v", err)
	}
	for info := range results {
		if info.State != "committing" && info.State != "completed" {
			t.Fatalf("concurrent commit state = %q", info.State)
		}
	}
	commit, _ := h.deps.atomic.calls()
	if commit != 1 {
		t.Fatalf("atomic commit calls = %d", commit)
	}
	h.deps.atomic.mu.Lock()
	h.deps.atomic.outcome = "committed"
	h.deps.atomic.mu.Unlock()
	final, err := h.commit(destination, id)
	if err != nil {
		t.Fatal(err)
	}
	assertState(t, final, "completed")
	data, _ := os.ReadFile(path)
	if string(data) != string(payload) {
		t.Fatalf("destination mismatch after race: %d bytes", len(data))
	}
}

type base64Fixture struct {
	ChunkBytes    int64  `json:"chunk_bytes"`
	SizeBytes     int64  `json:"size_bytes"`
	PayloadBase64 string `json:"payload_base64"`
	Valid         []struct {
		Offset     int64  `json:"offset"`
		DataBase64 string `json:"data_base64"`
		Length     int    `json:"length"`
	} `json:"valid"`
	InvalidBase64 []string `json:"invalid_base64"`
}

func TestBase64ChunkFixturesAtTheBoundary(t *testing.T) {
	path := filepath.Join("..", "..", "testdata", "input", "base64-chunks.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var fixture base64Fixture
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	payload, err := base64.StdEncoding.Strict().DecodeString(fixture.PayloadBase64)
	if err != nil {
		t.Fatalf("payload fixture: %v", err)
	}
	if int64(len(payload)) != fixture.SizeBytes {
		t.Fatalf("payload length = %d", len(payload))
	}
	for _, invalid := range fixture.InvalidBase64 {
		if _, err := base64.StdEncoding.Strict().DecodeString(invalid); err == nil {
			t.Fatalf("strict base64 accepted %q", invalid)
		}
	}

	limits := contract.InputLimits{
		ChunkBytes: fixture.ChunkBytes, MaxUploadBytes: fixture.SizeBytes,
		MaxStagingBytes: fixture.SizeBytes, MaxUploads: 2, UploadIdleTTL: time.Minute,
	}
	h := newHarness(t, limits)
	binding := h.binding("ssh_command", "command", "")
	info := h.begin(binding, "ssh_command", "command", "", fixture.SizeBytes, sha(payload))
	id := uploadID(t, info)
	var rebuilt []byte
	for _, chunk := range fixture.Valid {
		data, err := base64.StdEncoding.Strict().DecodeString(chunk.DataBase64)
		if err != nil {
			t.Fatalf("valid fixture %q: %v", chunk.DataBase64, err)
		}
		if len(data) != chunk.Length {
			t.Fatalf("fixture length = %d, want %d", len(data), chunk.Length)
		}
		receipt := h.chunk(binding, id, chunk.Offset, data)
		if receipt.Duplicate || receipt.Length != int64(chunk.Length) {
			t.Fatalf("receipt = %+v", receipt)
		}
		rebuilt = append(rebuilt, data...)
	}
	if string(rebuilt) != string(payload) {
		t.Fatalf("rebuilt payload mismatch")
	}
	if _, err := h.commit(binding, id); err != nil {
		t.Fatalf("commit: %v", err)
	}
}

func TestStatusDoesNotRenewAfterClaimOrTerminalTransitions(t *testing.T) {
	h := newHarness(t, baseLimits())
	binding := h.binding("ssh_command", "command", "")
	info := h.begin(binding, "ssh_command", "command", "", 4, sha([]byte("data")))
	id := uploadID(t, info)
	deadline := info.ExpiresAt
	h.clock.Advance(time.Second)
	status, err := h.store.Status(context.Background(), binding.Owner, id)
	if err != nil {
		t.Fatal(err)
	}
	if !status.ExpiresAt.Equal(deadline) {
		t.Fatal("status renewed a receiving upload")
	}
	// A newly accepted chunk is the only event that advances the idle deadline.
	h.uploadChunks(binding, id, []byte("data"), 4)
	status, err = h.store.Status(context.Background(), binding.Owner, id)
	if err != nil {
		t.Fatal(err)
	}
	deadline = status.ExpiresAt
	h.clock.Advance(time.Second)
	committed, err := h.commit(binding, id)
	if err != nil {
		t.Fatal(err)
	}
	if !committed.ExpiresAt.Equal(deadline) {
		t.Fatal("commit renewed the ready stage")
	}
	status, err = h.store.Status(context.Background(), binding.Owner, id)
	if err != nil {
		t.Fatal(err)
	}
	if !status.ExpiresAt.Equal(deadline) {
		t.Fatal("status renewed the ready stage")
	}
}

// --- real W3 privatefs integration -----------------------------------------

type privatefsAtomic struct{ target *privatefs.AtomicTarget }

func (a privatefsAtomic) File() *os.File { return a.target.File() }
func (a privatefsAtomic) Commit(ctx context.Context) (contract.CommitOutcome, error) {
	return a.target.Commit(ctx)
}
func (a privatefsAtomic) Abort(ctx context.Context) error { return a.target.Abort(ctx) }

func newPrivatefsHarness(t *testing.T) (*harness, *privatefs.Root) {
	t.Helper()
	deps := newDeps(t)
	root, err := privatefs.OpenRoot(privatefs.Options{
		Directory:  filepath.Join(t.TempDir(), "input-root"),
		Generation: testGeneration,
		Purpose:    "w5-test",
	})
	if err != nil {
		t.Skipf("private root unavailable: %v", err)
	}
	overridden := privatefsAtomicBridge{root: root}
	clock := newFakeClock()
	gate := &fakeGate{}
	auth := &fakeAuthorizer{}
	d := deps.dependency()
	d.PrepareAtomic = overridden.prepare
	d.Clock = clock
	d.NewID = deps.nextID
	d.Authorizer = auth
	limits := baseLimits()
	store, err := NewStore(Options{Limits: limits, Generation: testGeneration}, d)
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, store: store, clock: clock, gate: gate, auth: auth, deps: deps, limits: limits}
	t.Cleanup(func() {
		if err := store.Close(context.Background()); err != nil {
			t.Errorf("Close: %v", err)
		}
		if err := root.Cleanup(context.Background()); err != nil {
			t.Errorf("root cleanup: %v", err)
		}
	})
	return h, root
}

type privatefsAtomicBridge struct{ root *privatefs.Root }

func (b privatefsAtomicBridge) prepare(ctx context.Context, dest string, roots []string, size int64) (AtomicFile, error) {
	target, err := privatefs.PrepareAtomic(ctx, b.root, dest, roots, size)
	if err != nil {
		return nil, err
	}
	return privatefsAtomic{target: target}, nil
}

func TestDestinationRealPrivatefsAtomicCommit(t *testing.T) {
	h, _ := newPrivatefsHarness(t)
	binding, path := newDestination(h, "real.bin", []byte("old-bytes"))
	payload := []byte("abcdefghij")
	fixture, err := os.ReadFile(path)
	if err != nil || string(fixture) != "old-bytes" {
		t.Fatalf("fixture = %q, %v", fixture, err)
	}
	info := h.begin(binding, "rdp_file", "destination", path, int64(len(payload)), sha(payload))
	id := uploadID(t, info)
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "old-bytes" {
		t.Fatalf("Begin touched the destination: %q, %v", data, err)
	}
	h.uploadChunks(binding, id, payload, 4)
	final, err := h.commit(binding, id)
	if err != nil {
		t.Fatalf("commit: %v", err)
	}
	assertState(t, final, "completed")
	assertOutcome(t, final, "committed")
	data, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != string(payload) {
		t.Fatalf("destination = %q", data)
	}
}

func TestDestinationRealKnownFailurePreservesPriorBytes(t *testing.T) {
	h, _ := newPrivatefsHarness(t)
	binding, path := newDestination(h, "real-fail.bin", []byte("old-bytes"))
	payload := []byte("abcdefgh")
	info := h.begin(binding, "rdp_file", "destination", path, int64(len(payload)), sha(payload))
	id := uploadID(t, info)
	h.uploadChunks(binding, id, payload, 4)

	// Change the destination identity after preparation; W3 must refuse the
	// replacement and leave the current bytes untouched.
	moved := path + ".moved"
	if err := os.Rename(path, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("intruder"), 0o600); err != nil {
		t.Fatal(err)
	}
	final, err := h.commit(binding, id)
	if err != nil {
		t.Fatalf("known failure returned error: %v", err)
	}
	assertState(t, final, "failed")
	assertOutcome(t, final, "failed")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "intruder" {
		t.Fatalf("destination changed on known failure: %q", data)
	}
	old, err := os.ReadFile(moved)
	if err != nil || string(old) != "old-bytes" {
		t.Fatalf("old bytes lost: %q, %v", old, err)
	}
}

func TestDestinationRealDigestFailureKeepsOldBytes(t *testing.T) {
	h, _ := newPrivatefsHarness(t)
	binding, path := newDestination(h, "real-digest.bin", []byte("old-bytes"))
	payload := []byte("abcdefgh")
	info := h.begin(binding, "rdp_file", "destination", path, int64(len(payload)), sha([]byte("different")))
	id := uploadID(t, info)
	h.uploadChunks(binding, id, payload, 4)
	final, err := h.commit(binding, id)
	if err != nil {
		t.Fatalf("digest failure returned error: %v", err)
	}
	assertState(t, final, "failed")
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "old-bytes" {
		t.Fatalf("prior bytes changed: %q, %v", data, err)
	}
}

func TestNoStageFileLeaksAcrossQuotaRejection(t *testing.T) {
	h := newHarness(t, contract.InputLimits{
		ChunkBytes: 4, MaxUploadBytes: 4, MaxStagingBytes: 4, MaxUploads: 1, UploadIdleTTL: time.Minute,
	})
	binding := h.binding("ssh_command", "command", "")
	h.begin(binding, "ssh_command", "command", "", 4, sha([]byte("data")))
	if _, err := h.store.Begin(context.Background(), h.call(binding), contract.UploadBegin{
		Binding: binding, Purpose: "ssh_command", Role: "command", SizeBytes: 1, SHA256: sha(nil),
	}); err == nil {
		t.Fatal("slot limit not enforced")
	}
	entries, err := os.ReadDir(h.deps.dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("rejected begin leaked stages: %v", entries)
	}
}

func TestSweepExpiresTerminalReceiptWithoutRenewal(t *testing.T) {
	h := newHarness(t, baseLimits())
	binding := h.binding("ssh_command", "command", "")
	info := h.begin(binding, "ssh_command", "command", "", 4, sha([]byte("data")))
	id := uploadID(t, info)
	h.uploadChunks(binding, id, []byte("data"), 4)
	if _, err := h.commit(binding, id); err != nil {
		t.Fatal(err)
	}
	h.clock.Advance(11 * time.Minute)
	if err := h.store.Sweep(context.Background()); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	if _, err := h.store.Status(context.Background(), binding.Owner, id); err == nil {
		t.Fatal("terminal receipt outlived its TTL")
	}
}

func TestUploadIDValidationRejectsMalformedDependencyIDs(t *testing.T) {
	deps := newDeps(t)
	clock := newFakeClock()
	auth := &fakeAuthorizer{}
	d := deps.dependency()
	d.Clock = clock
	d.NewID = func() (string, error) { return "not-a-32-hex-id", nil }
	d.Authorizer = auth
	store, err := NewStore(Options{Limits: baseLimits(), Generation: testGeneration}, d)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
	}()
	binding := contract.Binding{
		Owner:    contract.Owner{Principal: "alice", ServerGeneration: testGeneration},
		Target:   contract.Target{ID: "t1", Ref: "ref1", Protocol: "ssh", AllowedPaths: []string{deps.atomicDir}, Limits: contract.Limits{Input: baseLimits()}},
		TargetID: "t1", TargetRef: "ref1",
	}
	_, err = store.Begin(context.Background(), contract.Call{Owner: binding.Owner, BeforeEffect: (&fakeGate{}).Gate}, contract.UploadBegin{
		Binding: binding, Purpose: "ssh_command", Role: "command", SizeBytes: 1, SHA256: sha(nil),
	})
	if err == nil {
		t.Fatal("malformed dependency IDs were published")
	}
}

func TestOwnerCannotUseAnotherStage(t *testing.T) {
	h := newHarness(t, baseLimits())
	binding := h.binding("ssh_command", "command", "")
	info := h.begin(binding, "ssh_command", "command", "", 4, sha([]byte("data")))
	id := uploadID(t, info)
	foreign := contract.Call{Owner: contract.Owner{Principal: "bob", ServerGeneration: testGeneration}, BeforeEffect: h.gate.Gate}
	if _, err := h.store.Chunk(context.Background(), foreign, contract.UploadChunk{ID: id, Offset: 0, Data: []byte("data")}); err == nil {
		t.Fatal("foreign chunk accepted")
	} else {
		mustFault(t, err, "not_found")
	}
	if _, err := h.store.Commit(context.Background(), foreign, id); err == nil {
		t.Fatal("foreign commit accepted")
	} else {
		mustFault(t, err, "not_found")
	}
	if _, err := h.store.Abort(context.Background(), foreign, id); err == nil {
		t.Fatal("foreign abort accepted")
	} else {
		mustFault(t, err, "not_found")
	}
}

// A ready stage that expired must not keep returning a cached ready proof from
// Commit: Status, ClaimCommand and Commit agree on result_expired, and no call
// renews the deadline.
func TestCommitAfterExpiryFailsClosedWithExpiredProjection(t *testing.T) {
	h := newHarness(t, baseLimits())
	binding := h.binding("ssh_command", "command", "")
	payload := []byte("data")
	info := h.begin(binding, "ssh_command", "command", "", int64(len(payload)), sha(payload))
	id := uploadID(t, info)
	h.uploadChunks(binding, id, payload, 4)
	ready, err := h.commit(binding, id)
	if err != nil {
		t.Fatalf("commit: %v", err)
	}
	assertState(t, ready, "ready")
	deadline := ready.ExpiresAt
	h.clock.Advance(11 * time.Minute)

	expired, err := h.commit(binding, id)
	if err == nil {
		t.Fatal("expired ready stage returned a cached success from Commit")
	}
	mustFault(t, err, "result_expired")
	assertState(t, expired, "expired")
	if expired.Fault == nil || expired.Fault.Code != "result_expired" {
		t.Fatalf("commit projection fault = %+v", expired.Fault)
	}
	if !expired.ExpiresAt.Equal(deadline) {
		t.Fatal("expired commit renewed the ready stage")
	}
	status, err := h.store.Status(context.Background(), binding.Owner, id)
	if err != nil {
		t.Fatal(err)
	}
	assertState(t, status, "expired")
	if !status.ExpiresAt.Equal(deadline) {
		t.Fatal("status disagreed with the commit projection")
	}
	if _, err := h.store.ClaimCommand(context.Background(), h.call(binding), id, binding); err == nil {
		t.Fatal("expired ready stage was claimed")
	} else {
		mustFault(t, err, "result_expired")
	}

	// A receiving stage uses the same projection and error.
	second := h.binding("ssh_command", "command", "")
	secondInfo := h.begin(second, "ssh_command", "command", "", 4, sha(payload))
	secondID := uploadID(t, secondInfo)
	h.clock.Advance(11 * time.Minute)
	receivingExpired, err := h.commit(second, secondID)
	if err == nil {
		t.Fatal("expired receiving stage returned success from Commit")
	}
	mustFault(t, err, "result_expired")
	assertState(t, receivingExpired, "expired")
	if !receivingExpired.ExpiresAt.Equal(secondInfo.ExpiresAt) {
		t.Fatal("expired receiving commit renewed the stage")
	}
}

// A retry is an idempotent ACK only at the original fixed chunk boundary and
// shape; byte-equal sub-ranges are rejected without appending.
func TestCleanupTreatsMissingStageAsAlreadyRemoved(t *testing.T) {
	t.Run("missing file with nil handle", func(t *testing.T) {
		h := newHarness(t, baseLimits())
		binding := h.binding("ssh_command", "command", "")
		info := h.begin(binding, "ssh_command", "command", "", 4, sha([]byte("data")))
		id := uploadID(t, info)
		rec := h.store.records[id]
		if err := rec.file.Close(); err != nil {
			t.Fatal(err)
		}
		rec.file = nil
		if err := os.Remove(filepath.Join(h.deps.dir, rec.stageName)); err != nil {
			t.Fatal(err)
		}

		// A strict removal dependency reports ENOENT as an error. The store
		// boundary must still treat the already-missing stage as removed.
		h.deps.strictRemove = true
		final, err := h.abort(binding, id)
		if err != nil {
			t.Fatalf("abort with a missing stage: %v", err)
		}
		assertState(t, final, "cancelled")
		if h.store.charged != 0 {
			t.Fatalf("missing stage kept %d bytes charged", h.store.charged)
		}
		h.begin(binding, "ssh_command", "command", "", 4, sha([]byte("next")))
	})

	t.Run("already closed handle", func(t *testing.T) {
		h := newHarness(t, baseLimits())
		binding := h.binding("ssh_command", "command", "")
		info := h.begin(binding, "ssh_command", "command", "", 4, sha([]byte("data")))
		id := uploadID(t, info)
		rec := h.store.records[id]
		if err := rec.file.Close(); err != nil {
			t.Fatal(err)
		}
		// Keep the closed handle: cleanup must classify ErrClosed as a finished
		// close and proceed to remove the stage instead of wedging on a retry.
		h.deps.strictRemove = true
		final, err := h.abort(binding, id)
		if err != nil {
			t.Fatalf("abort with an already closed handle: %v", err)
		}
		assertState(t, final, "cancelled")
		if h.store.charged != 0 {
			t.Fatalf("closed handle kept %d bytes charged", h.store.charged)
		}
	})
}

func TestFaultNeverLeaksUnderlyingText(t *testing.T) {
	h := newHarness(t, baseLimits())
	binding := h.binding("ssh_command", "command", "")
	info := h.begin(binding, "ssh_command", "command", "", 4, sha([]byte("data")))
	id := uploadID(t, info)
	_, err := h.store.Chunk(context.Background(), h.call(binding), contract.UploadChunk{ID: id, Offset: 9, Data: []byte("x")})
	if err == nil {
		t.Fatal("expected a fault")
	}
	if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), h.deps.dir) {
		t.Fatalf("fault leaked internal text: %v", err)
	}
}
