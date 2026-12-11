package input

import (
	"context"
	"errors"
	"math"
	"os"
	"testing"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
)

func TestNewStoreRejectsUnboundedOrInvalidLimits(t *testing.T) {
	deps := newDeps(t)
	base := deps.dependency()
	base.Clock = newFakeClock()
	base.NewID = deps.nextID
	base.Authorizer = &fakeAuthorizer{}
	valid := baseLimits()

	cases := []struct {
		name   string
		limit  contract.InputLimits
		gen    contract.Generation
		mutate func(*Dependencies)
	}{
		{name: "zero chunk", limit: contract.InputLimits{ChunkBytes: 0, MaxUploadBytes: 8, MaxStagingBytes: 8, MaxUploads: 1, UploadIdleTTL: time.Second}, gen: testGeneration},
		{name: "chunk over upload", limit: contract.InputLimits{ChunkBytes: 9, MaxUploadBytes: 8, MaxStagingBytes: 8, MaxUploads: 1, UploadIdleTTL: time.Second}, gen: testGeneration},
		{name: "upload over staging", limit: contract.InputLimits{ChunkBytes: 1, MaxUploadBytes: 9, MaxStagingBytes: 8, MaxUploads: 1, UploadIdleTTL: time.Second}, gen: testGeneration},
		{name: "zero uploads", limit: contract.InputLimits{ChunkBytes: 1, MaxUploadBytes: 8, MaxStagingBytes: 8, MaxUploads: 0, UploadIdleTTL: time.Second}, gen: testGeneration},
		{name: "zero ttl", limit: contract.InputLimits{ChunkBytes: 1, MaxUploadBytes: 8, MaxStagingBytes: 8, MaxUploads: 1}, gen: testGeneration},
		{name: "empty generation", limit: valid, gen: ""},
		{name: "unbounded receipts", limit: contract.InputLimits{ChunkBytes: 1, MaxUploadBytes: 4097, MaxStagingBytes: 4097, MaxUploads: 1, UploadIdleTTL: time.Second}, gen: testGeneration},
		{name: "nil open", limit: valid, gen: testGeneration, mutate: func(d *Dependencies) { d.OpenFile = nil }},
		{name: "nil remove", limit: valid, gen: testGeneration, mutate: func(d *Dependencies) { d.RemoveFile = nil }},
		{name: "nil prepare", limit: valid, gen: testGeneration, mutate: func(d *Dependencies) { d.PrepareAtomic = nil }},
		{name: "nil authorizer", limit: valid, gen: testGeneration, mutate: func(d *Dependencies) { d.Authorizer = nil }},
		{name: "nil clock", limit: valid, gen: testGeneration, mutate: func(d *Dependencies) { d.Clock = nil }},
		{name: "nil new id", limit: valid, gen: testGeneration, mutate: func(d *Dependencies) { d.NewID = nil }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := base
			if tc.mutate != nil {
				tc.mutate(&d)
			}
			store, err := NewStore(Options{Limits: tc.limit, Generation: tc.gen}, d)
			if err == nil {
				_ = store.Close(context.Background())
				t.Fatal("NewStore accepted an invalid configuration")
			}
		})
	}

	// The declared starting limits permit exactly 4096 fixed-size receipts.
	starting := contract.InputLimits{
		ChunkBytes:      64 * 1024,
		MaxUploadBytes:  256 * 1024 * 1024,
		MaxStagingBytes: 1024 * 1024 * 1024,
		MaxUploads:      16,
		UploadIdleTTL:   10 * time.Minute,
	}
	store, err := NewStore(Options{Limits: starting, Generation: testGeneration}, base)
	if err != nil {
		t.Fatalf("NewStore starting limits: %v", err)
	}
	if err := store.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := chunkCount(starting.MaxUploadBytes, starting.ChunkBytes); got != 4096 {
		t.Fatalf("starting chunk count = %d, want 4096", got)
	}
}

func TestBeginReservesBeforeAnyStageEffect(t *testing.T) {
	h := newHarness(t, contract.InputLimits{
		ChunkBytes: 4, MaxUploadBytes: 8, MaxStagingBytes: 8, MaxUploads: 2, UploadIdleTTL: time.Minute,
	})
	command := h.binding("ssh_command", "command", "")

	first := h.begin(command, "ssh_command", "command", "", 4, sha([]byte("aaaa")))
	if first.State != "receiving" || first.AcceptedBytes != 0 || first.NextOffset != 0 {
		t.Fatalf("unexpected begin info: %+v", first)
	}
	if first.ChunkBytes != 4 || first.SizeBytes != 4 {
		t.Fatalf("limits not projected: %+v", first)
	}
	h.begin(command, "ssh_command", "command", "", 4, sha([]byte("bbbb")))

	openCalls := h.deps.openCalls
	prepareCalls := h.deps.prepareCalls
	_, err := h.store.Begin(context.Background(), h.call(command), contract.UploadBegin{
		Binding: command, Purpose: "ssh_command", Role: "command", SizeBytes: 1, SHA256: sha([]byte("c")),
	})
	mustFault(t, err, "staging_full")
	if h.deps.openCalls != openCalls || h.deps.prepareCalls != prepareCalls {
		t.Fatal("rejected admission created a stage")
	}

	// One stage slot is free but the byte quota is already fully reserved.
	if _, err := h.store.Begin(context.Background(), h.call(command), contract.UploadBegin{
		Binding: command, Purpose: "ssh_command", Role: "command", SizeBytes: 9, SHA256: sha(nil),
	}); err == nil {
		t.Fatal("Begin accepted an oversize upload")
	} else if code := faultCode(t, err); code != "request_too_large" && code != "staging_full" {
		t.Fatalf("oversize fault = %q", code)
	}
}

func TestBeginRejectedPreparationsHaveNoDestinationEffects(t *testing.T) {
	h := newHarness(t, baseLimits())
	destination := h.binding("rdp_file", "destination", h.deps.atomicDir+"/target.bin")

	before, err := os.ReadDir(h.deps.atomicDir)
	if err != nil {
		t.Fatal(err)
	}

	h.deps.prepareErr = errors.New("atomic stage unavailable")
	if _, err := h.store.Begin(context.Background(), h.call(destination), contract.UploadBegin{
		Binding: destination, Purpose: "rdp_file", Role: "destination",
		Path: destination.Target.AllowedPaths[0] + "/never.bin", SizeBytes: 4, SHA256: sha([]byte("data")),
	}); err == nil {
		t.Fatal("Begin accepted a failed atomic preparation")
	}
	if h.deps.prepareCalls != 1 {
		t.Fatalf("prepare calls = %d", h.deps.prepareCalls)
	}
	after, err := os.ReadDir(h.deps.atomicDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before) {
		t.Fatalf("destination directory changed: %v -> %v", before, after)
	}

	// A denied response budget publishes no ID and allocates nothing.
	h.deps.prepareErr = nil
	h.gate.denyKind = "upload_begin"
	openCalls := h.deps.openCalls
	if _, err := h.store.Begin(context.Background(), h.call(destination), contract.UploadBegin{
		Binding: destination, Purpose: "rdp_file", Role: "destination",
		Path: destination.Target.AllowedPaths[0] + "/never.bin", SizeBytes: 4, SHA256: sha([]byte("data")),
	}); err == nil {
		t.Fatal("Begin accepted a denied receipt budget")
	} else {
		mustFault(t, err, "response_budget")
	}
	if h.deps.openCalls != openCalls {
		t.Fatal("denied Begin opened a stage")
	}
	if _, err := h.store.Status(context.Background(), destination.Owner, "00000000000000000000000000000000"); err == nil {
		t.Fatal("denied Begin published an ID")
	}
}

func TestBeginBindingRoleAndGenerationValidation(t *testing.T) {
	h := newHarness(t, baseLimits())
	command := h.binding("ssh_command", "command", "")
	destination := h.binding("rdp_file", "destination", h.deps.atomicDir+"/t.bin")
	relay := h.binding("rdp_file", "relay", "")
	relay.AgentGeneration = "gen-other"

	cases := []struct {
		name    string
		binding contract.Binding
		call    contract.Call
		req     contract.UploadBegin
		code    contract.ErrorCode
	}{
		{
			name: "authorizer denial", binding: command, call: h.call(command),
			req:  contract.UploadBegin{Binding: command, Purpose: "ssh_command", Role: "command", SizeBytes: 1, SHA256: sha(nil)},
			code: "not_found",
		},
		{
			name: "owner mismatch", binding: command,
			call: contract.Call{Owner: contract.Owner{Principal: "bob", ServerGeneration: testGeneration}, BeforeEffect: h.gate.Gate},
			req:  contract.UploadBegin{Binding: command, Purpose: "ssh_command", Role: "command", SizeBytes: 1, SHA256: sha(nil)},
			code: "not_found",
		},
		{
			name: "stale generation", binding: command, call: h.call(command),
			req: contract.UploadBegin{
				Binding: func() contract.Binding {
					b := command
					b.Owner.ServerGeneration = "gen-old"
					return b
				}(),
				Purpose: "ssh_command", Role: "command", SizeBytes: 1, SHA256: sha(nil),
			},
			code: "not_found",
		},
		{
			name: "command path", binding: command, call: h.call(command),
			req:  contract.UploadBegin{Binding: command, Purpose: "ssh_command", Role: "command", Path: "/tmp/x", SizeBytes: 1, SHA256: sha(nil)},
			code: "invalid_argument",
		},
		{
			name: "command role for file", binding: destination, call: h.call(destination),
			req:  contract.UploadBegin{Binding: destination, Purpose: "rdp_file", Role: "command", SizeBytes: 1, SHA256: sha(nil)},
			code: "invalid_argument",
		},
		{
			name: "relay path", binding: relay, call: h.call(relay),
			req:  contract.UploadBegin{Binding: relay, Purpose: "rdp_file", Role: "relay", Path: "C:\\target.txt", SizeBytes: 1, SHA256: sha(nil)},
			code: "invalid_argument",
		},
		{
			name: "destination path", binding: destination, call: h.call(destination),
			req:  contract.UploadBegin{Binding: destination, Purpose: "rdp_file", Role: "destination", SizeBytes: 1, SHA256: sha(nil)},
			code: "invalid_argument",
		},
		{
			name: "destination agent generation", binding: destination, call: h.call(destination),
			req: contract.UploadBegin{
				Binding: func() contract.Binding { b := destination; b.AgentGeneration = "gen-other"; return b }(),
				Purpose: "rdp_file", Role: "destination", Path: destination.Target.AllowedPaths[0] + "/x", SizeBytes: 1, SHA256: sha(nil),
			},
			code: "invalid_argument",
		},
		{
			name: "unknown purpose", binding: command, call: h.call(command),
			req:  contract.UploadBegin{Binding: command, Purpose: "nope", Role: "command", SizeBytes: 1, SHA256: sha(nil)},
			code: "invalid_argument",
		},
		{
			name: "unknown role", binding: command, call: h.call(command),
			req:  contract.UploadBegin{Binding: command, Purpose: "ssh_command", Role: "destination", SizeBytes: 1, SHA256: sha(nil)},
			code: "invalid_argument",
		},
		{
			name: "protocol mismatch", binding: command, call: h.call(command),
			req: contract.UploadBegin{
				Binding: func() contract.Binding { b := command; b.Target.Protocol = "rdp"; return b }(),
				Purpose: "ssh_command", Role: "command", SizeBytes: 1, SHA256: sha(nil),
			},
			code: "invalid_argument",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "authorizer denial" {
				h.auth.deny = true
				defer func() { h.auth.deny = false }()
			}
			_, err := h.store.Begin(context.Background(), tc.call, tc.req)
			mustFault(t, err, tc.code)
		})
	}

	// A valid relay may bind another endpoint generation; it never prepares or
	// touches a target path locally.
	info := h.begin(relay, "rdp_file", "relay", "", 4, sha([]byte("data")))
	if info.State != "receiving" {
		t.Fatalf("relay state = %q", info.State)
	}
	if h.deps.prepareCalls != 0 {
		t.Fatalf("relay called PrepareAtomic %d times", h.deps.prepareCalls)
	}
	if h.deps.openCalls == 0 {
		t.Fatal("relay did not allocate a private stage")
	}
	if _, err := os.Stat(h.deps.atomicDir + "/target.bin"); err == nil {
		t.Fatal("relay touched a target path")
	}
}

func TestBeginDestinationPassesAuthorizedPolicyToAtomicBridge(t *testing.T) {
	h := newHarness(t, baseLimits())
	destination := h.binding("rdp_file", "destination", h.deps.atomicDir+"/t.bin")
	path := destination.Target.AllowedPaths[0] + "/t.bin"
	h.begin(destination, "rdp_file", "destination", path, 4, sha([]byte("data")))
	if h.deps.preparePath != path {
		t.Fatalf("prepare path = %q, want %q", h.deps.preparePath, path)
	}
	if h.deps.prepareSize != 4 {
		t.Fatalf("prepare size = %d", h.deps.prepareSize)
	}
	if len(h.deps.prepareRoots) != 1 || h.deps.prepareRoots[0] != destination.Target.AllowedPaths[0] {
		t.Fatalf("prepare roots = %v", h.deps.prepareRoots)
	}
}

func TestCommandChunksReceiptsAndConflicts(t *testing.T) {
	h := newHarness(t, baseLimits())
	binding := h.binding("ssh_command", "command", "")
	payload := []byte("abcdefghij")
	info := h.begin(binding, "ssh_command", "command", "", int64(len(payload)), sha(payload))
	id := uploadID(t, info)

	r0 := h.chunk(binding, id, 0, payload[0:4])
	if r0.Duplicate || r0.Offset != 0 || r0.Length != 4 || r0.Upload.AcceptedBytes != 4 || r0.Upload.NextOffset != 4 {
		t.Fatalf("first receipt = %+v", r0)
	}
	r1 := h.chunk(binding, id, 4, payload[4:8])
	if r1.Duplicate || r1.Length != 4 || r1.Upload.AcceptedBytes != 8 {
		t.Fatalf("second receipt = %+v", r1)
	}
	r2 := h.chunk(binding, id, 8, payload[8:10])
	if r2.Duplicate || r2.Length != 2 || r2.Upload.AcceptedBytes != 10 || r2.Upload.NextOffset != 10 {
		t.Fatalf("last receipt = %+v", r2)
	}

	deadline := r2.Upload.ExpiresAt
	h.clock.Advance(time.Minute)
	dup := h.chunk(binding, id, 4, payload[4:8])
	if !dup.Duplicate || dup.Offset != 4 || dup.Length != 4 || dup.Upload.AcceptedBytes != 10 {
		t.Fatalf("duplicate receipt = %+v", dup)
	}
	if !dup.Upload.ExpiresAt.Equal(deadline) {
		t.Fatalf("duplicate renewed TTL: %v != %v", dup.Upload.ExpiresAt, deadline)
	}

	conflicts := []struct {
		name   string
		offset int64
		data   []byte
	}{
		{"same offset different bytes", 4, []byte("xxxx")},
		{"inside accepted chunk", 5, []byte("vwx")},
		{"gap", 12, []byte("zz")},
		{"overrun", 10, []byte("z")},
		{"short non-final", 10, []byte("z")},
	}
	for _, tc := range conflicts {
		t.Run(tc.name, func(t *testing.T) {
			_, err := h.store.Chunk(context.Background(), h.call(binding), contract.UploadChunk{ID: id, Offset: tc.offset, Data: tc.data})
			if err == nil {
				t.Fatal("conflicting chunk accepted")
			}
			if got := faultCode(t, err); got != "invalid_argument" && got != "request_too_large" {
				t.Fatalf("code = %q", got)
			}
		})
	}
	status, err := h.store.Status(context.Background(), binding.Owner, id)
	if err != nil {
		t.Fatal(err)
	}
	if status.AcceptedBytes != 10 {
		t.Fatalf("conflicting chunks changed accepted bytes: %+v", status)
	}

	// Neither the duplicate ACK nor the rejected conflicts may append bytes.
	ready, err := h.commit(binding, id)
	if err != nil {
		t.Fatalf("commit: %v", err)
	}
	assertState(t, ready, "ready")
	claim, err := h.store.ClaimCommand(context.Background(), h.call(binding), id, binding)
	if err != nil {
		t.Fatalf("ClaimCommand: %v", err)
	}
	reader, err := claim.Open(context.Background())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if got := readAll(t, reader); string(got) != string(payload) {
		t.Fatalf("claimed bytes = %q", got)
	}
	_ = reader.Close()
	if err := claim.Release(context.Background()); err != nil {
		t.Fatalf("Release: %v", err)
	}

	// A short first chunk is not the declared fixed shape.
	fresh := h.binding("ssh_command", "command", "")
	freshInfo := h.begin(fresh, "ssh_command", "command", "", 10, sha(payload))
	freshID := uploadID(t, freshInfo)
	if _, err := h.store.Chunk(context.Background(), h.call(fresh), contract.UploadChunk{ID: freshID, Offset: 0, Data: []byte("ab")}); err == nil {
		t.Fatal("short non-final chunk accepted")
	}
	if _, err := h.store.Chunk(context.Background(), h.call(fresh), contract.UploadChunk{ID: freshID, Offset: 0, Data: nil}); err == nil {
		t.Fatal("empty chunk accepted")
	}
}

func TestChunkGateDenialAndTTLAdvance(t *testing.T) {
	h := newHarness(t, baseLimits())
	binding := h.binding("ssh_command", "command", "")
	payload := []byte("abcdefgh")
	info := h.begin(binding, "ssh_command", "command", "", int64(len(payload)), sha(payload))
	id := uploadID(t, info)
	firstDeadline := info.ExpiresAt

	h.clock.Advance(time.Minute)
	h.gate.denyKind = "upload_chunk"
	if _, err := h.store.Chunk(context.Background(), h.call(binding), contract.UploadChunk{ID: id, Offset: 0, Data: payload[0:4]}); err == nil {
		t.Fatal("denied chunk accepted")
	} else {
		mustFault(t, err, "response_budget")
	}
	h.gate.denyKind = ""
	status, err := h.store.Status(context.Background(), binding.Owner, id)
	if err != nil {
		t.Fatal(err)
	}
	if status.AcceptedBytes != 0 || !status.ExpiresAt.Equal(firstDeadline) {
		t.Fatalf("denied chunk changed state: %+v", status)
	}

	h.clock.Advance(time.Minute)
	r := h.chunk(binding, id, 0, payload[0:4])
	if !r.Upload.ExpiresAt.Equal(h.clock.Now().Add(h.limits.UploadIdleTTL)) {
		t.Fatalf("accepted chunk did not advance TTL: %v", r.Upload.ExpiresAt)
	}
	secondDeadline := r.Upload.ExpiresAt
	h.clock.Advance(time.Minute)
	status, err = h.store.Status(context.Background(), binding.Owner, id)
	if err != nil {
		t.Fatal(err)
	}
	if !status.ExpiresAt.Equal(secondDeadline) {
		t.Fatalf("status renewed TTL: %v != %v", status.ExpiresAt, secondDeadline)
	}
}

func TestZeroFileHasNoChunksAndCommitsEmptyDigest(t *testing.T) {
	h := newHarness(t, baseLimits())
	binding := h.binding("rdp_file", "destination", h.deps.atomicDir+"/empty.bin")
	path := binding.Target.AllowedPaths[0] + "/empty.bin"
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	info := h.begin(binding, "rdp_file", "destination", path, 0, sha(nil))
	id := uploadID(t, info)
	if _, err := h.store.Chunk(context.Background(), h.call(binding), contract.UploadChunk{ID: id, Offset: 0, Data: []byte("x")}); err == nil {
		t.Fatal("zero-file accepted a chunk")
	}
	final, err := h.commit(binding, id)
	if err != nil {
		t.Fatalf("commit: %v", err)
	}
	assertState(t, final, "completed")
	assertOutcome(t, final, "committed")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != 0 {
		t.Fatalf("zero-file destination = %q", data)
	}
	if h.deps.atomic.commitCalls != 1 || h.deps.atomic.abortCalls != 0 {
		t.Fatalf("atomic calls = %d/%d", h.deps.atomic.commitCalls, h.deps.atomic.abortCalls)
	}
}

// Only an exact fixed-offset chunk retry is an idempotent ACK. Byte-equal
// sub-ranges inside the accepted prefix must not be acknowledged as duplicates.
func TestChunkDuplicateACKRequiresExactFixedShape(t *testing.T) {
	h := newHarness(t, baseLimits())
	binding := h.binding("ssh_command", "command", "")
	payload := []byte("abcdef")
	info := h.begin(binding, "ssh_command", "command", "", int64(len(payload)), sha(payload))
	id := uploadID(t, info)
	h.chunk(binding, id, 0, payload[0:4])
	h.chunk(binding, id, 4, payload[4:6])
	status, err := h.store.Status(context.Background(), binding.Owner, id)
	if err != nil {
		t.Fatal(err)
	}
	deadline := status.ExpiresAt
	h.clock.Advance(time.Minute)

	subranges := []struct {
		name   string
		offset int64
		data   []byte
	}{
		{name: "inside first chunk", offset: 1, data: payload[1:3]},
		{name: "misaligned span", offset: 2, data: payload[2:6]},
		{name: "short final chunk", offset: 4, data: payload[4:5]},
		{name: "short first chunk", offset: 0, data: payload[0:2]},
	}
	for _, tc := range subranges {
		t.Run(tc.name, func(t *testing.T) {
			_, err := h.store.Chunk(context.Background(), h.call(binding), contract.UploadChunk{ID: id, Offset: tc.offset, Data: tc.data})
			if err == nil {
				t.Fatalf("byte-equal sub-range at %d was acknowledged as a duplicate", tc.offset)
			}
			mustFault(t, err, "invalid_argument")
		})
	}

	for _, tc := range []struct {
		offset int64
		data   []byte
	}{{0, payload[0:4]}, {4, payload[4:6]}} {
		receipt := h.chunk(binding, id, tc.offset, tc.data)
		if !receipt.Duplicate {
			t.Fatalf("exact retry at %d was not a duplicate", tc.offset)
		}
	}
	status, err = h.store.Status(context.Background(), binding.Owner, id)
	if err != nil {
		t.Fatal(err)
	}
	if !status.ExpiresAt.Equal(deadline) {
		t.Fatal("sub-range or duplicate retry renewed the idle deadline")
	}
	if status.AcceptedBytes != int64(len(payload)) {
		t.Fatalf("accepted bytes = %d, want %d", status.AcceptedBytes, len(payload))
	}

	ready, err := h.commit(binding, id)
	if err != nil {
		t.Fatalf("commit after retries: %v", err)
	}
	assertState(t, ready, "ready")
	claim, err := h.store.ClaimCommand(context.Background(), h.call(binding), id, binding)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := claim.Open(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, reader); string(got) != string(payload) {
		t.Fatalf("retries appended bytes: %q", got)
	}
	_ = reader.Close()
	if err := claim.Release(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// A broken atomic dependency that reports a nil file must surface its abort
// failure instead of discarding it.
func TestBeginNilAtomicFileSurfacesAbortFailure(t *testing.T) {
	t.Run("abort failure", func(t *testing.T) {
		h := newHarness(t, baseLimits())
		binding, path := newDestination(h, "nil-file-fail.bin", nil)
		target := &fakeAtomic{outcome: "committed", abortErr: errors.New("injected abort failure")}
		h.deps.atomicFactory = func(string) *fakeAtomic { return target }
		_, err := h.store.Begin(context.Background(), h.call(binding), contract.UploadBegin{
			Binding: binding, Purpose: "rdp_file", Role: "destination", Path: path, SizeBytes: 1, SHA256: sha(nil),
		})
		if err == nil {
			t.Fatal("nil atomic file was accepted")
		}
		mustFault(t, err, "cleanup_failed")
		commit, abort := target.calls()
		if commit != 0 || abort != 1 {
			t.Fatalf("atomic calls = %d/%d, want 0/1", commit, abort)
		}
		if len(h.store.records) != 0 || h.store.charged != 0 {
			t.Fatalf("failed preparation published a record or charge")
		}
	})

	t.Run("abort success", func(t *testing.T) {
		h := newHarness(t, baseLimits())
		binding, path := newDestination(h, "nil-file-ok.bin", nil)
		target := &fakeAtomic{outcome: "committed"}
		h.deps.atomicFactory = func(string) *fakeAtomic { return target }
		_, err := h.store.Begin(context.Background(), h.call(binding), contract.UploadBegin{
			Binding: binding, Purpose: "rdp_file", Role: "destination", Path: path, SizeBytes: 1, SHA256: sha(nil),
		})
		if err == nil {
			t.Fatal("nil atomic file was accepted")
		}
		mustFault(t, err, "invalid_argument")
		_, abort := target.calls()
		if abort != 1 {
			t.Fatalf("abort calls = %d, want 1", abort)
		}
	})
}

// Generated IDs must not collide with hidden direct-command stages, whose
// stage names are not published but share the same naming scheme.
func TestNewIDDoesNotCollideWithHiddenDirectStages(t *testing.T) {
	h := newHarness(t, baseLimits())
	binding := h.binding("ssh_command", "command", "")
	claim, err := h.store.PrepareDirectCommand(context.Background(), binding, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	var directID contract.UploadID
	for rec := range h.store.directs {
		directID = rec.id
	}
	if directID == "" {
		t.Fatal("hidden direct stage is not tracked")
	}
	opens := h.deps.openCalls
	h.deps.idOverride = string(directID)
	_, err = h.store.Begin(context.Background(), h.call(binding), contract.UploadBegin{
		Binding: binding, Purpose: "ssh_command", Role: "command", SizeBytes: 1, SHA256: sha(nil),
	})
	if err == nil {
		t.Fatal("Begin reused a hidden direct stage ID")
	}
	mustFault(t, err, "invalid_argument")
	if h.deps.openCalls != opens {
		t.Fatal("duplicate hidden ID reached OpenFile")
	}
	if len(h.store.records) != 0 {
		t.Fatal("duplicate hidden ID published a record")
	}
	if err := claim.Release(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestChunkReceiptBoundDerivation(t *testing.T) {
	if got := chunkCount(0, 4); got != 0 {
		t.Fatalf("zero chunk count = %d", got)
	}
	if got := chunkCount(1, 4); got != 1 {
		t.Fatalf("one byte count = %d", got)
	}
	if got := chunkCount(10, 4); got != 3 {
		t.Fatalf("ten byte count = %d", got)
	}
	if got := chunkCount(math.MaxInt64, 1); got != math.MaxInt64 {
		t.Fatalf("max count = %d", got)
	}
}
