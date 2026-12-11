package input

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
)

func newDestination(h *harness, name string, old []byte) (contract.Binding, string) {
	h.t.Helper()
	path := h.deps.atomicDir + "/" + name
	if old != nil {
		if err := os.WriteFile(path, old, 0o600); err != nil {
			h.t.Fatal(err)
		}
	}
	binding := h.binding("rdp_file", "destination", path)
	return binding, path
}

func (h *harness) uploadChunks(binding contract.Binding, id contract.UploadID, payload []byte, chunk int) {
	h.t.Helper()
	_ = chunk
	for offset := 0; offset < len(payload); offset += int(h.limits.ChunkBytes) {
		end := offset + int(h.limits.ChunkBytes)
		if end > len(payload) {
			end = len(payload)
		}
		h.chunk(binding, id, int64(offset), payload[offset:end])
	}
}

func TestCommandCommitVerifiesBeforeReady(t *testing.T) {
	h := newHarness(t, baseLimits())
	binding := h.binding("ssh_command", "command", "")
	payload := []byte("abcdefghij")
	info := h.begin(binding, "ssh_command", "command", "", int64(len(payload)), sha(payload))
	id := uploadID(t, info)

	if _, err := h.commit(binding, id); err == nil {
		t.Fatal("commit accepted an incomplete upload")
	} else {
		mustFault(t, err, "invalid_argument")
	}
	status, err := h.store.Status(context.Background(), binding.Owner, id)
	if err != nil {
		t.Fatal(err)
	}
	if status.State != "receiving" || status.AcceptedBytes != 0 {
		t.Fatalf("incomplete commit changed state: %+v", status)
	}

	h.uploadChunks(binding, id, []byte("xxxxxxxxxx"), 4)
	failed, err := h.commit(binding, id)
	if err != nil {
		t.Fatalf("terminal integrity failure returned error: %v", err)
	}
	assertState(t, failed, "failed")
	assertOutcome(t, failed, "not_attempted")
	if failed.Fault == nil || failed.Fault.Code != "integrity_failed" {
		t.Fatalf("fault = %+v", failed.Fault)
	}
	// A failed stage is terminal; late chunks never restart it.
	if _, err := h.store.Chunk(context.Background(), h.call(binding), contract.UploadChunk{ID: id, Offset: 10, Data: []byte("z")}); err == nil {
		t.Fatal("terminal failed stage accepted a chunk")
	}

	second := h.binding("ssh_command", "command", "")
	secondInfo := h.begin(second, "ssh_command", "command", "", int64(len(payload)), sha(payload))
	secondID := uploadID(t, secondInfo)
	h.uploadChunks(second, secondID, payload, 4)
	ready, err := h.commit(second, secondID)
	if err != nil {
		t.Fatalf("commit: %v", err)
	}
	assertState(t, ready, "ready")
	assertOutcome(t, ready, "not_attempted")
	if ready.Fault != nil {
		t.Fatalf("ready fault = %+v", ready.Fault)
	}
	deadline := ready.ExpiresAt

	h.clock.Advance(time.Minute)
	cached, err := h.commit(second, secondID)
	if err != nil {
		t.Fatalf("repeat commit: %v", err)
	}
	assertState(t, cached, "ready")
	if !cached.ExpiresAt.Equal(deadline) {
		t.Fatalf("repeat commit renewed TTL")
	}

	// The commit receipt gate is evaluated for every response, including the
	// cached one, but the stage is never verified/committed twice.
	if h.gate.count("upload_commit") < 2 {
		t.Fatalf("commit gate calls = %d", h.gate.count("upload_commit"))
	}
}

func TestCommitGateDenialLeavesStageUnchanged(t *testing.T) {
	h := newHarness(t, baseLimits())
	binding := h.binding("ssh_command", "command", "")
	payload := []byte("abcdefgh")
	info := h.begin(binding, "ssh_command", "command", "", int64(len(payload)), sha(payload))
	id := uploadID(t, info)
	h.uploadChunks(binding, id, payload, 4)
	h.gate.denyKind = "upload_commit"
	if _, err := h.commit(binding, id); err == nil {
		t.Fatal("denied commit accepted")
	} else {
		mustFault(t, err, "response_budget")
	}
	status, err := h.store.Status(context.Background(), binding.Owner, id)
	if err != nil {
		t.Fatal(err)
	}
	if status.State != "receiving" {
		t.Fatalf("denied commit changed state: %q", status.State)
	}
	h.gate.denyKind = ""
	if _, err := h.commit(binding, id); err != nil {
		t.Fatalf("commit after denial: %v", err)
	}
}

func TestDestinationAtomicOutcomesAndCachedProof(t *testing.T) {
	t.Run("committed", func(t *testing.T) {
		h := newHarness(t, baseLimits())
		binding, path := newDestination(h, "committed.bin", []byte("old-bytes"))
		payload := []byte("abcdefghij")
		info := h.begin(binding, "rdp_file", "destination", path, int64(len(payload)), sha(payload))
		id := uploadID(t, info)
		h.uploadChunks(binding, id, payload, 4)
		h.deps.atomic.outcome = "committed"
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
		if string(data) != string(payload) {
			t.Fatalf("destination = %q", data)
		}
		commit, abort := h.deps.atomic.calls()
		if commit != 1 || abort != 0 {
			t.Fatalf("atomic calls = %d/%d", commit, abort)
		}
		again, err := h.commit(binding, id)
		if err != nil {
			t.Fatalf("repeat commit: %v", err)
		}
		assertState(t, again, "completed")
		assertOutcome(t, again, "committed")
		commit, _ = h.deps.atomic.calls()
		if commit != 1 {
			t.Fatalf("repeat commit performed a second replacement: %d", commit)
		}
	})

	t.Run("pre commit known failure", func(t *testing.T) {
		h := newHarness(t, baseLimits())
		binding, path := newDestination(h, "pre.bin", []byte("old-bytes"))
		payload := []byte("abcdefgh")
		info := h.begin(binding, "rdp_file", "destination", path, int64(len(payload)), sha(payload))
		id := uploadID(t, info)
		h.uploadChunks(binding, id, payload, 4)
		h.deps.atomic.outcome = "not_attempted"
		h.deps.atomic.commitErr = io.ErrUnexpectedEOF
		final, err := h.commit(binding, id)
		if err != nil {
			t.Fatalf("known pre-commit failure returned error: %v", err)
		}
		assertState(t, final, "failed")
		assertOutcome(t, final, "not_attempted")
		commit, abort := h.deps.atomic.calls()
		if commit != 1 || abort != 1 {
			t.Fatalf("atomic calls = %d/%d, want 1/1", commit, abort)
		}
		data, _ := os.ReadFile(path)
		if string(data) != "old-bytes" {
			t.Fatalf("prior destination changed: %q", data)
		}
	})

	t.Run("known failed replacement", func(t *testing.T) {
		h := newHarness(t, baseLimits())
		binding, path := newDestination(h, "failed.bin", []byte("old-bytes"))
		payload := []byte("abcdefgh")
		info := h.begin(binding, "rdp_file", "destination", path, int64(len(payload)), sha(payload))
		id := uploadID(t, info)
		h.uploadChunks(binding, id, payload, 4)
		h.deps.atomic.outcome = "failed"
		h.deps.atomic.commitErr = io.ErrClosedPipe
		final, err := h.commit(binding, id)
		if err != nil {
			t.Fatalf("known failed replacement returned error: %v", err)
		}
		assertState(t, final, "failed")
		assertOutcome(t, final, "failed")
		data, _ := os.ReadFile(path)
		if string(data) != "old-bytes" {
			t.Fatalf("prior destination changed: %q", data)
		}
		again, err := h.commit(binding, id)
		if err != nil {
			t.Fatalf("repeat failed commit: %v", err)
		}
		assertOutcome(t, again, "failed")
		commit, _ := h.deps.atomic.calls()
		if commit != 1 {
			t.Fatalf("failed commit retried: %d", commit)
		}
	})

	t.Run("lost ack unknown", func(t *testing.T) {
		h := newHarness(t, baseLimits())
		binding, path := newDestination(h, "unknown.bin", []byte("old-bytes"))
		payload := []byte("abcdefgh")
		info := h.begin(binding, "rdp_file", "destination", path, int64(len(payload)), sha(payload))
		id := uploadID(t, info)
		h.uploadChunks(binding, id, payload, 4)
		h.deps.atomic.outcome = "unknown"
		h.deps.atomic.commitErr = io.ErrUnexpectedEOF
		final, err := h.commit(binding, id)
		if err != nil {
			t.Fatalf("unknown outcome returned error: %v", err)
		}
		assertState(t, final, "unknown")
		assertOutcome(t, final, "unknown")
		if final.Fault == nil || final.Fault.Code != "outcome_unknown" {
			t.Fatalf("fault = %+v", final.Fault)
		}
		again, err := h.commit(binding, id)
		if err != nil {
			t.Fatalf("repeat unknown commit: %v", err)
		}
		assertState(t, again, "unknown")
		assertOutcome(t, again, "unknown")
		commit, _ := h.deps.atomic.calls()
		if commit != 1 {
			t.Fatalf("unknown commit retried replacement: %d", commit)
		}
		// Abort cannot undo a possibly committed replacement.
		aborted, err := h.abort(binding, id)
		if err != nil {
			t.Fatalf("abort after unknown: %v", err)
		}
		assertState(t, aborted, "unknown")
		assertOutcome(t, aborted, "unknown")
		data, _ := os.ReadFile(path)
		if string(data) != "old-bytes" {
			t.Fatalf("fake unknown changed the prior destination: %q", data)
		}
	})
}

func TestKnownFailedDestinationRetainsChargeUntilExpiry(t *testing.T) {
	limits := contract.InputLimits{
		ChunkBytes: 4, MaxUploadBytes: 8, MaxStagingBytes: 8, MaxUploads: 2, UploadIdleTTL: time.Minute,
	}
	h := newHarness(t, limits)
	binding, path := newDestination(h, "known-fail-charge.bin", []byte("old-bytes"))
	payload := []byte("abcdefgh")
	info := h.begin(binding, "rdp_file", "destination", path, int64(len(payload)), sha(payload))
	id := uploadID(t, info)
	h.uploadChunks(binding, id, payload, 4)
	h.deps.atomic.outcome = "failed"
	final, err := h.commit(binding, id)
	if err != nil {
		t.Fatalf("known failure returned error: %v", err)
	}
	assertState(t, final, "failed")
	assertOutcome(t, final, "failed")
	if _, err := h.store.Begin(context.Background(), h.call(binding), contract.UploadBegin{
		Binding: binding, Purpose: "rdp_file", Role: "destination", Path: path + ".other", SizeBytes: 1, SHA256: sha(nil),
	}); err == nil {
		t.Fatal("known failed replacement released its charge before expiry")
	} else {
		mustFault(t, err, "staging_full")
	}
	h.clock.Advance(2 * time.Minute)
	if err := h.store.Sweep(context.Background()); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	h.begin(binding, "rdp_file", "destination", path+".other", 8, sha(payload))
}

func TestUnknownDestinationChargeIsNotReusedInProcess(t *testing.T) {
	limits := contract.InputLimits{
		ChunkBytes: 4, MaxUploadBytes: 8, MaxStagingBytes: 8, MaxUploads: 2, UploadIdleTTL: time.Minute,
	}
	h := newHarness(t, limits)
	binding, path := newDestination(h, "unknown-charge.bin", []byte("old-bytes"))
	payload := []byte("abcdefgh")
	info := h.begin(binding, "rdp_file", "destination", path, int64(len(payload)), sha(payload))
	id := uploadID(t, info)
	h.uploadChunks(binding, id, payload, 4)
	h.deps.atomic.outcome = "unknown"
	final, err := h.commit(binding, id)
	if err != nil {
		t.Fatalf("unknown outcome returned error: %v", err)
	}
	assertState(t, final, "unknown")
	if final.Fault == nil || final.Fault.Code != "outcome_unknown" {
		t.Fatalf("fault = %+v", final.Fault)
	}
	h.clock.Advance(2 * time.Minute)
	if err := h.store.Sweep(context.Background()); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	if _, err := h.store.Begin(context.Background(), h.call(binding), contract.UploadBegin{
		Binding: binding, Purpose: "rdp_file", Role: "destination", Path: path + ".other", SizeBytes: 1, SHA256: sha(nil),
	}); err == nil {
		t.Fatal("unknown outcome recycled its unresolved charge")
	} else {
		mustFault(t, err, "staging_full")
	}
}

func TestDestinationDigestMismatchNeverAttemptsReplacement(t *testing.T) {
	h := newHarness(t, baseLimits())
	binding, path := newDestination(h, "mismatch.bin", []byte("old-bytes"))
	payload := []byte("abcdefgh")
	info := h.begin(binding, "rdp_file", "destination", path, int64(len(payload)), sha([]byte("expected")))
	id := uploadID(t, info)
	h.uploadChunks(binding, id, payload, 4)
	final, err := h.commit(binding, id)
	if err != nil {
		t.Fatalf("digest mismatch returned error: %v", err)
	}
	assertState(t, final, "failed")
	assertOutcome(t, final, "not_attempted")
	if final.Fault == nil || final.Fault.Code != "integrity_failed" {
		t.Fatalf("fault = %+v", final.Fault)
	}
	commit, abort := h.deps.atomic.calls()
	if commit != 0 {
		t.Fatalf("replacement attempted after digest mismatch: %d", commit)
	}
	if abort != 1 {
		t.Fatalf("prepared atomic stage not aborted: %d", abort)
	}
	data, _ := os.ReadFile(path)
	if string(data) != "old-bytes" {
		t.Fatalf("prior destination changed: %q", data)
	}
}

func TestAbortIdempotentAndCannotUndoTerminalStates(t *testing.T) {
	h := newHarness(t, baseLimits())
	binding := h.binding("ssh_command", "command", "")
	info := h.begin(binding, "ssh_command", "command", "", 4, sha([]byte("data")))
	id := uploadID(t, info)
	removes := h.deps.removeCalls
	cancelled, err := h.abort(binding, id)
	if err != nil {
		t.Fatalf("abort: %v", err)
	}
	assertState(t, cancelled, "cancelled")
	assertOutcome(t, cancelled, "not_attempted")
	if cancelled.ExpiresAt.IsZero() {
		t.Fatal("cancelled receipt lost its expiry")
	}
	if h.deps.removeCalls == removes {
		t.Fatal("abort did not remove the private stage")
	}
	again, err := h.abort(binding, id)
	if err != nil {
		t.Fatalf("repeat abort: %v", err)
	}
	assertState(t, again, "cancelled")

	after, err := h.commit(binding, id)
	if err != nil {
		t.Fatalf("commit after abort: %v", err)
	}
	assertState(t, after, "cancelled")
	assertOutcome(t, after, "not_attempted")
	if h.deps.atomic != nil {
		t.Fatal("commit after abort touched an atomic target")
	}
}

func TestCommandClaimPinsStageAndQuotaUntilRelease(t *testing.T) {
	limits := contract.InputLimits{
		ChunkBytes: 4, MaxUploadBytes: 10, MaxStagingBytes: 10, MaxUploads: 2, UploadIdleTTL: time.Minute,
	}
	h := newHarness(t, limits)
	binding := h.binding("ssh_command", "command", "")
	payload := []byte("abcdefghij")
	info := h.begin(binding, "ssh_command", "command", "", int64(len(payload)), sha(payload))
	id := uploadID(t, info)
	h.uploadChunks(binding, id, payload, 4)
	if _, err := h.commit(binding, id); err != nil {
		t.Fatal(err)
	}

	// Quota is fully reserved by the ready stage.
	if _, err := h.store.Begin(context.Background(), h.call(binding), contract.UploadBegin{
		Binding: binding, Purpose: "ssh_command", Role: "command", SizeBytes: 1, SHA256: sha(nil),
	}); err == nil {
		t.Fatal("Begin exceeded the staging reservation")
	} else {
		mustFault(t, err, "staging_full")
	}

	claim, err := h.store.ClaimCommand(context.Background(), h.call(binding), id, binding)
	if err != nil {
		t.Fatalf("ClaimCommand: %v", err)
	}
	status, err := h.store.Status(context.Background(), binding.Owner, id)
	if err != nil {
		t.Fatal(err)
	}
	if status.State != "ready" || !status.ExpiresAt.IsZero() {
		t.Fatalf("claimed status = %+v", status)
	}
	if _, err := h.store.ClaimCommand(context.Background(), h.call(binding), id, binding); err == nil {
		t.Fatal("stage was claimed twice")
	}
	if _, err := h.abort(binding, id); err == nil {
		t.Fatal("abort released a claimed stage")
	}

	h.clock.Advance(2 * time.Minute)
	if err := h.store.Sweep(context.Background()); err != nil {
		t.Fatalf("Sweep claimed: %v", err)
	}
	status, err = h.store.Status(context.Background(), binding.Owner, id)
	if err != nil {
		t.Fatalf("claimed stage expired: %v", err)
	}
	if status.State != "ready" {
		t.Fatalf("claimed state = %q", status.State)
	}

	reader, err := claim.Open(context.Background())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if data := readAll(t, reader); string(data) != string(payload) {
		t.Fatalf("claim stream = %q", data)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := claim.Open(context.Background()); err == nil {
		t.Fatal("claim opened twice")
	}
	if err := claim.Release(context.Background()); err != nil {
		t.Fatalf("Release: %v", err)
	}
	if err := claim.Release(context.Background()); err != nil {
		t.Fatalf("repeat Release: %v", err)
	}
	if _, err := claim.Open(context.Background()); err == nil {
		t.Fatal("released claim opened")
	}
	status, err = h.store.Status(context.Background(), binding.Owner, id)
	if err != nil {
		t.Fatal(err)
	}
	if status.State != "completed" || status.ExpiresAt.IsZero() {
		t.Fatalf("released status = %+v", status)
	}

	// Release frees the full declared reservation for new work.
	h.begin(binding, "ssh_command", "command", "", 10, sha(payload))
}

func TestClaimRequiresReadyCommandAndMatchingBinding(t *testing.T) {
	h := newHarness(t, baseLimits())
	binding := h.binding("ssh_command", "command", "")
	info := h.begin(binding, "ssh_command", "command", "", 4, sha([]byte("data")))
	id := uploadID(t, info)
	if _, err := h.store.ClaimCommand(context.Background(), h.call(binding), id, binding); err == nil {
		t.Fatal("uncommitted stage was claimed")
	} else {
		mustFault(t, err, "invalid_argument")
	}

	destination, _ := newDestination(h, "claim-dest.bin", nil)
	destInfo := h.begin(destination, "rdp_file", "destination", destination.Target.AllowedPaths[0]+"/claim-dest.bin", 4, sha([]byte("data")))
	if _, err := h.store.ClaimCommand(context.Background(), h.call(destination), uploadID(t, destInfo), destination); err == nil {
		t.Fatal("file stage was claimed as a command")
	}

	h.uploadChunks(binding, id, []byte("data"), 4)
	if _, err := h.commit(binding, id); err != nil {
		t.Fatal(err)
	}
	wrong := binding
	wrong.TargetRef = "other"
	if _, err := h.store.ClaimCommand(context.Background(), h.call(binding), id, wrong); err == nil {
		t.Fatal("mismatched binding claimed the stage")
	} else {
		mustFault(t, err, "not_found")
	}

	h.auth.revoked = "alice"
	if _, err := h.store.ClaimCommand(context.Background(), h.call(binding), id, binding); err == nil {
		t.Fatal("revoked principal claimed the stage")
	} else {
		mustFault(t, err, "not_found")
	}
}

func TestClaimOpenReauthorizesAndStreams(t *testing.T) {
	h := newHarness(t, baseLimits())
	binding := h.binding("ssh_command", "command", "")
	payload := []byte(strings.Repeat("0123456789", 6))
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
	h.auth.revoked = "alice"
	if _, err := claim.Open(context.Background()); err == nil {
		t.Fatal("revoked claim opened")
	} else {
		mustFault(t, err, "not_found")
	}
	h.auth.revoked = ""
	reader, err := claim.Open(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if data := readAll(t, reader); string(data) != string(payload) {
		t.Fatalf("stream mismatch: %d bytes", len(data))
	}
	_ = reader.Close()
	if err := claim.Release(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestPrepareDirectCommandChargedWithoutUploadID(t *testing.T) {
	limits := contract.InputLimits{
		ChunkBytes: 4, MaxUploadBytes: 10, MaxStagingBytes: 10, MaxUploads: 2, UploadIdleTTL: time.Minute,
	}
	h := newHarness(t, limits)
	binding := h.binding("ssh_command", "command", "")
	claim, err := h.store.PrepareDirectCommand(context.Background(), binding, []byte("echo hi"))
	if err != nil {
		t.Fatalf("PrepareDirectCommand: %v", err)
	}
	reader, err := claim.Open(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if data := readAll(t, reader); string(data) != "echo hi" {
		t.Fatalf("direct stream = %q", data)
	}
	_ = reader.Close()

	// Direct data is charged against the same staging bytes.
	if _, err := h.store.Begin(context.Background(), h.call(binding), contract.UploadBegin{
		Binding: binding, Purpose: "ssh_command", Role: "command", SizeBytes: 4, SHA256: sha([]byte("data")),
	}); err == nil {
		t.Fatal("direct claim was not charged")
	} else {
		mustFault(t, err, "staging_full")
	}

	// No public upload ID exists to query.
	if _, err := h.store.Status(context.Background(), binding.Owner, "00000000000000000000000000000000"); err == nil {
		t.Fatal("direct claim published a queryable upload ID")
	}
	if err := claim.Release(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.Begin(context.Background(), h.call(binding), contract.UploadBegin{
		Binding: binding, Purpose: "ssh_command", Role: "command", SizeBytes: 4, SHA256: sha([]byte("data")),
	}); err != nil {
		t.Fatalf("release did not free direct charge: %v", err)
	}
}

func TestPrepareDirectCommandRejectsEmptyAndDenied(t *testing.T) {
	h := newHarness(t, baseLimits())
	binding := h.binding("ssh_command", "command", "")
	if _, err := h.store.PrepareDirectCommand(context.Background(), binding, nil); err == nil {
		t.Fatal("empty direct command accepted")
	} else {
		mustFault(t, err, "invalid_argument")
	}
	h.auth.deny = true
	if _, err := h.store.PrepareDirectCommand(context.Background(), binding, []byte("x")); err == nil {
		t.Fatal("denied direct command accepted")
	} else {
		mustFault(t, err, "not_found")
	}
}

func TestRelayRoleSealsWithoutAtomicDestination(t *testing.T) {
	h := newHarness(t, baseLimits())
	relay := h.binding("rdp_file", "relay", "")
	relay.AgentGeneration = "gen-other"
	payload := []byte("abcdefgh")
	info := h.begin(relay, "rdp_file", "relay", "", int64(len(payload)), sha(payload))
	id := uploadID(t, info)
	h.uploadChunks(relay, id, payload, 4)
	final, err := h.commit(relay, id)
	if err != nil {
		t.Fatalf("relay commit: %v", err)
	}
	assertState(t, final, "ready")
	assertOutcome(t, final, "not_attempted")
	if h.deps.prepareCalls != 0 {
		t.Fatalf("relay prepared an atomic destination: %d", h.deps.prepareCalls)
	}
	if _, err := os.Stat(h.deps.atomicDir + "/never.bin"); err == nil {
		t.Fatal("relay touched a target path")
	}

	bad := h.binding("rdp_file", "relay", "")
	bad.AgentGeneration = "gen-other"
	if _, err := h.store.Begin(context.Background(), h.call(bad), contract.UploadBegin{
		Binding: bad, Purpose: "rdp_file", Role: "relay", Path: h.deps.atomicDir + "/x", SizeBytes: 1, SHA256: sha(nil),
	}); err == nil {
		t.Fatal("relay accepted a target path")
	}
}

// A failed direct-command write must surface a rollback cleanup failure while
// remaining pre-publication: no record, no charge, no upload ID.
func TestPrepareDirectCommandWriteFailureSurfacesCleanup(t *testing.T) {
	t.Run("retained stage is visible", func(t *testing.T) {
		h := newHarness(t, baseLimits())
		binding := h.binding("ssh_command", "command", "")
		var stageName string
		h.deps.openOverride = func(name string) (*os.File, error) {
			stageName = name
			// O_RDONLY makes WriteAt fail after the dependency has created the
			// stage path, exercising the rollback branch.
			return os.OpenFile(filepath.Join(h.deps.dir, name), os.O_RDONLY|os.O_CREATE|os.O_EXCL, 0o600)
		}
		h.deps.rmErr = errors.New("injected remove failure")
		_, err := h.store.PrepareDirectCommand(context.Background(), binding, []byte("echo hi"))
		if err == nil {
			t.Fatal("failed direct write was accepted")
		}
		mustFault(t, err, "cleanup_failed")
		if stageName == "" {
			t.Fatal("direct dependency was not called")
		}
		if _, statErr := os.Stat(filepath.Join(h.deps.dir, stageName)); statErr != nil {
			t.Fatalf("retained stage is not visible: %v", statErr)
		}
		if h.deps.removeCalls != 1 {
			t.Fatalf("remove calls = %d, want 1", h.deps.removeCalls)
		}
		if len(h.store.directs) != 0 || h.store.charged != 0 {
			t.Fatal("failed direct write published a record or charge")
		}
		// The failed rollback did not consume quota or a slot.
		h.deps.rmErr = nil
		h.deps.openOverride = nil
		h.begin(binding, "ssh_command", "command", "", 4, sha([]byte("data")))
	})

	t.Run("successful rollback", func(t *testing.T) {
		h := newHarness(t, baseLimits())
		binding := h.binding("ssh_command", "command", "")
		h.deps.openOverride = func(name string) (*os.File, error) {
			return os.OpenFile(filepath.Join(h.deps.dir, name), os.O_RDONLY|os.O_CREATE|os.O_EXCL, 0o600)
		}
		_, err := h.store.PrepareDirectCommand(context.Background(), binding, []byte("echo hi"))
		if err == nil {
			t.Fatal("failed direct write was accepted")
		}
		mustFault(t, err, "staging_full")
		entries, err := os.ReadDir(h.deps.dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("successful rollback left stages: %v", entries)
		}
		if h.store.charged != 0 {
			t.Fatalf("successful rollback kept %d bytes charged", h.store.charged)
		}
	})
}

// A direct command is a command-role stage: it must reject a non-empty agent
// generation exactly like Begin does.
func TestPrepareDirectCommandRejectsAgentGenerationBinding(t *testing.T) {
	h := newHarness(t, baseLimits())
	binding := h.binding("ssh_command", "command", "")
	binding.AgentGeneration = "agent-generation"
	if _, err := h.store.PrepareDirectCommand(context.Background(), binding, []byte("echo hi")); err == nil {
		t.Fatal("direct command accepted a non-empty agent generation")
	} else {
		mustFault(t, err, "invalid_argument")
	}
	if h.deps.openCalls != 0 {
		t.Fatalf("rejected direct command opened %d stages", h.deps.openCalls)
	}
	if len(h.store.directs) != 0 || h.store.charged != 0 {
		t.Fatal("rejected direct command created hidden state")
	}
	if _, err := h.store.Begin(context.Background(), h.call(binding), contract.UploadBegin{
		Binding: binding, Purpose: "ssh_command", Role: "command", SizeBytes: 1, SHA256: sha(nil),
	}); err == nil {
		t.Fatal("Begin and PrepareDirectCommand disagree on the same binding")
	} else {
		mustFault(t, err, "invalid_argument")
	}
}

// W3 joins a discarded-stage cleanup failure into the Commit error of a known
// failed replacement. W5 cannot distinguish it from the replacement failure, so
// it surfaces the bounded cleanup fault without retrying the replacement.
func TestKnownFailedDestinationSurfacesDiscardedStageFailure(t *testing.T) {
	h := newHarness(t, baseLimits())
	binding, path := newDestination(h, "failed-cleanup.bin", []byte("old-bytes"))
	payload := []byte("abcdefgh")
	info := h.begin(binding, "rdp_file", "destination", path, int64(len(payload)), sha(payload))
	id := uploadID(t, info)
	h.uploadChunks(binding, id, payload, 4)
	h.deps.atomic.outcome = "failed"
	h.deps.atomic.commitErr = errors.New("stage removal failed after replacement failure")
	final, err := h.commit(binding, id)
	if err != nil {
		t.Fatalf("terminal failed outcome returned a method error: %v", err)
	}
	assertState(t, final, "failed")
	assertOutcome(t, final, "failed")
	if final.Fault == nil || final.Fault.Code != "cleanup_failed" {
		t.Fatalf("failed outcome fault = %+v, want cleanup_failed", final.Fault)
	}
	commit, _ := h.deps.atomic.calls()
	if commit != 1 {
		t.Fatalf("atomic commit calls = %d, want 1", commit)
	}
	again, err := h.commit(binding, id)
	if err != nil {
		t.Fatalf("repeat failed commit: %v", err)
	}
	assertState(t, again, "failed")
	if again.Fault == nil || again.Fault.Code != "cleanup_failed" {
		t.Fatalf("cached failed fault = %+v", again.Fault)
	}
	commit, _ = h.deps.atomic.calls()
	if commit != 1 {
		t.Fatalf("repeat commit retried the replacement: %d", commit)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "old-bytes" {
		t.Fatalf("prior destination changed: %q, %v", data, err)
	}
}

func TestDestinationCleanupFailureRetainsChargeAndIsVisible(t *testing.T) {
	limits := contract.InputLimits{
		ChunkBytes: 4, MaxUploadBytes: 8, MaxStagingBytes: 8, MaxUploads: 2, UploadIdleTTL: time.Minute,
	}
	h := newHarness(t, limits)
	binding, path := newDestination(h, "cleanup.bin", []byte("old"))
	payload := []byte("abcdefgh")
	info := h.begin(binding, "rdp_file", "destination", path, int64(len(payload)), sha([]byte("different")))
	id := uploadID(t, info)
	h.uploadChunks(binding, id, payload, 4)
	h.deps.atomic.abortErr = io.ErrClosedPipe
	defer func() { h.deps.atomic.abortErr = nil }()
	final, err := h.commit(binding, id)
	if err != nil {
		t.Fatalf("digest failure with abort failure returned error: %v", err)
	}
	assertState(t, final, "failed")
	if final.Fault == nil || final.Fault.Code != "cleanup_failed" {
		t.Fatalf("fault = %+v", final.Fault)
	}
	if _, err := h.store.Begin(context.Background(), h.call(binding), contract.UploadBegin{
		Binding: binding, Purpose: "rdp_file", Role: "destination", Path: path + ".other", SizeBytes: 1, SHA256: sha(nil),
	}); err == nil {
		t.Fatal("unaccounted atomic capacity was reused")
	}
}
