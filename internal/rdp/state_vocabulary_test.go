package rdp

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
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
// publishes no state, such as the stateless local-target projection.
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

// TestManagedFileReadPublishesContractStates proves the two receipts a managed
// rdp_file_read presents before launch carry a published state. The operation
// and task gates observe exactly the DTOs the early reply publishes, and both
// run before the tool is launched, so the observation needs no race with the
// running transition.
func TestManagedFileReadPublishesContractStates(t *testing.T) {
	vocabulary := publishedStateVocabulary(t)
	h := newManagedHarness(t, managedConfig{})
	seen := map[contract.ReceiptKind][]contract.State{}
	call := h.call()
	call.BeforeEffect = func(kind contract.ReceiptKind, candidate any) error {
		switch value := candidate.(type) {
		case contract.OperationInfo:
			seen["operation"] = append(seen["operation"], value.State)
		case contract.TaskInfo:
			seen["task"] = append(seen["task"], value.State)
		}
		return nil
	}
	raw := fmt.Sprintf(`{"connection_id":%q,"path":"C:\\logs\\app.log"}`, h.ep.binding.ConnectionID)
	request, err := toolargs.DecodeRDP("rdp_file_read", []byte(raw), h.svc.opts.Limits)
	if err != nil {
		t.Fatalf("decode the managed file read: %v", err)
	}
	if _, err := h.svc.Invoke(context.Background(), call, request); err != nil {
		t.Fatalf("invoke the managed file read: %v", err)
	}
	for _, expect := range []struct {
		kind   contract.ReceiptKind
		schema string
	}{
		{kind: "operation", schema: "OperationInfo"},
		{kind: "task", schema: "TaskInfo"},
	} {
		states := seen[expect.kind]
		if len(states) == 0 {
			t.Fatalf("the managed file read never gated a %s candidate", expect.kind)
		}
		for _, state := range states {
			assertPublishedState(t, stateVocabulary(t, vocabulary, expect.schema), string(expect.kind)+" candidate", state)
		}
	}
}

// TestConnectionProjectionsPublishContractStates proves Connect, the
// Connections page and CloseConnection all emit a published connection state.
// Connect returns the very struct it gates today, so the return path already
// witnesses the candidate; the capture is asserted anyway because
// CloseConnection shows the two can diverge, and only the capture survives
// such a divergence.
func TestConnectionProjectionsPublishContractStates(t *testing.T) {
	vocabulary := stateVocabulary(t, publishedStateVocabulary(t), "ConnectionInfo")
	svc, _, _ := newFacade(t,
		[]contract.Target{remoteTestTarget("remote-1", "rdp_wait")},
		map[contract.PrincipalID]map[contract.ToolName]bool{"alice": {"rdp_wait": true}})
	var connectGated []contract.State
	call := callFor(ownerOf("alice"))
	call.BeforeEffect = func(kind contract.ReceiptKind, candidate any) error {
		if kind != "connection" {
			return nil
		}
		if gated, ok := candidate.(contract.ConnectionInfo); ok {
			connectGated = append(connectGated, gated.State)
		}
		return nil
	}

	info, err := svc.Connect(context.Background(), call, "remote-1")
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	assertPublishedState(t, vocabulary, "Connect", info.State)
	if len(connectGated) == 0 {
		t.Fatal("Connect never gated a connection candidate")
	}
	for _, state := range connectGated {
		assertPublishedState(t, vocabulary, "Connect gate candidate", state)
	}

	page, err := svc.Connections(context.Background(), call.Owner, contract.ListQuery{})
	if err != nil {
		t.Fatalf("connections: %v", err)
	}
	for _, item := range page.Items {
		assertPublishedState(t, vocabulary, "Connections item", item.State)
	}

	// CloseConnection presents its candidate to the effect gate and then
	// re-assigns the state on the same struct before returning it, so the
	// returned handle can never witness what the gate saw. Capture every gated
	// candidate, the way the SSH facade test does, and fail if the gate was
	// never reached.
	var gated []contract.State
	closeCall := call
	closeCall.BeforeEffect = func(kind contract.ReceiptKind, candidate any) error {
		if kind != "connection" {
			return nil
		}
		if info, ok := candidate.(contract.ConnectionInfo); ok {
			gated = append(gated, info.State)
		}
		return nil
	}
	closed, err := svc.CloseConnection(context.Background(), closeCall, info.ID)
	if err != nil {
		t.Fatalf("close connection: %v", err)
	}
	assertPublishedState(t, vocabulary, "CloseConnection", closed.State)
	if len(gated) == 0 {
		t.Fatal("CloseConnection never gated a connection candidate")
	}
	for _, state := range gated {
		assertPublishedState(t, vocabulary, "CloseConnection gate candidate", state)
	}
}

// TestReconnectGateCandidatePublishesContractStates proves Service.Reconnect
// presents a published connection state to the effect gate. The method passes
// connectionInfo(ep) computed at the call site and then returns a second,
// freshly computed projection (service.go:589 and :596), so the captured
// candidate is the only witness of what the gate authorized.
func TestReconnectGateCandidatePublishesContractStates(t *testing.T) {
	vocabulary := stateVocabulary(t, publishedStateVocabulary(t), "ConnectionInfo")
	svc, _, _ := newFacade(t, nil, nil)
	owner := ownerOf("alice")
	_, id := attachBareSession(t, svc, owner)

	var gated []contract.State
	call := callFor(owner)
	call.BeforeEffect = func(kind contract.ReceiptKind, candidate any) error {
		if kind != "connection" {
			return nil
		}
		if info, ok := candidate.(contract.ConnectionInfo); ok {
			gated = append(gated, info.State)
		}
		return nil
	}
	// The gate runs before ensureConnected, so the unreachable host that fails
	// the dial afterwards cannot hide whether the gate was reached or what it
	// was shown.
	_, _ = svc.Reconnect(context.Background(), call, id)
	if len(gated) == 0 {
		t.Fatal("Reconnect never gated a connection candidate")
	}
	for _, state := range gated {
		assertPublishedState(t, vocabulary, "Reconnect gate candidate", state)
	}
}

// TestUploadBeginPublishesContractStates proves the upload_begin boundary uses
// the published vocabulary in both shapes it produces: the candidate the effect
// gate sees before the wire call and the placeholder carried until the target
// acknowledges the reservation.
func TestUploadBeginPublishesContractStates(t *testing.T) {
	vocabulary := stateVocabulary(t, publishedStateVocabulary(t), "UploadInfo")
	h := newManagedHarness(t, managedConfig{Hold: wireUploadReady})
	gated := make(chan contract.State, 1)
	call := h.call()
	call.BeforeEffect = func(kind contract.ReceiptKind, candidate any) error {
		if kind != "upload_begin" {
			return nil
		}
		if info, ok := candidate.(contract.UploadInfo); ok {
			select {
			case gated <- info.State:
			default:
			}
		}
		return nil
	}
	done := make(chan error, 1)
	dest := t.TempDir() + "/payload.bin"
	go func() {
		_, err := h.svc.BeginUpload(context.Background(), call,
			contract.Endpoint{ConnectionID: h.ep.binding.ConnectionID}, dest, 7, [32]byte{})
		done <- err
	}()

	select {
	case state := <-gated:
		assertPublishedState(t, vocabulary, "upload_begin gate candidate", state)
	case <-time.After(5 * time.Second):
		t.Fatal("the upload_begin gate never received a candidate")
	}

	// The acknowledgement is held, so the wire record still carries the
	// placeholder the controller publishes when the stage is not yet accepted.
	h.filter.waitHeld(t, "upload_ready")
	h.client.mu.Lock()
	if len(h.client.uploads) != 1 {
		t.Errorf("live wire uploads = %d, want exactly 1", len(h.client.uploads))
	}
	for _, state := range h.client.uploads {
		assertPublishedState(t, vocabulary, "upload_begin placeholder", state.snapshot().State)
	}
	h.client.mu.Unlock()
	h.filter.releaseHeld()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("begin upload: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("begin upload did not finish after the acknowledgement was released")
	}
}

// TestManagedCancelOperationPublishesContractStates proves every cancel surface
// carries a published state: the candidate the effect gate inspects, the
// receipt of a live cancellation and the echo of an operation that is already
// terminal, which is projected through snapshot() instead of being cancelled.
func TestManagedCancelOperationPublishesContractStates(t *testing.T) {
	vocabulary := stateVocabulary(t, publishedStateVocabulary(t), "CancelReceipt")
	h := newManagedHarness(t, managedConfig{})

	// The gated candidate is not the returned receipt: cancelIfActive builds its
	// own CancelReceipt for the gate and CancelOperation later builds another for
	// the caller, so only a capture at the gate can see what the gate saw. The
	// terminal echoes never gate (cancelIfActive returns early on a terminal
	// state, before CheckEffect), so a live cancellation is the one path that
	// must produce a candidate.
	call := h.call()
	var gated []contract.State
	call.BeforeEffect = func(kind contract.ReceiptKind, candidate any) error {
		if kind != "cancel" {
			return nil
		}
		if receipt, ok := candidate.(contract.CancelReceipt); ok {
			gated = append(gated, receipt.State)
		}
		return nil
	}

	started := make(chan struct{}, 1)
	stubShell(t, func(ctx context.Context, command string, _ time.Duration) (string, error) {
		if command != "hold" {
			return "done:" + command, nil
		}
		select {
		case started <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return "", ctx.Err()
	})

	reply, err := h.svc.Invoke(context.Background(), h.call(), h.shellRequest("hold"))
	if err != nil {
		t.Fatalf("invoke the held tool: %v", err)
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the held tool never started")
	}
	live, err := h.svc.CancelOperation(context.Background(), call, reply.Operation.ID)
	if err != nil {
		t.Fatalf("cancel the live operation: %v", err)
	}
	assertPublishedState(t, vocabulary, "CancelOperation live", live.State)
	if len(gated) == 0 {
		t.Fatal("CancelOperation never gated a cancel candidate")
	}
	for _, state := range gated {
		assertPublishedState(t, vocabulary, "CancelOperation gate candidate", state)
	}
	waitOperation(t, h.svc, h.call().Owner, reply.Operation.ID)
	echo, err := h.svc.CancelOperation(context.Background(), call, reply.Operation.ID)
	if err != nil {
		t.Fatalf("cancel the terminal operation: %v", err)
	}
	assertPublishedState(t, vocabulary, "CancelOperation terminal echo", echo.State)

	// The echo of a naturally completed operation is the second terminal shape
	// snapshot() can hand back.
	quick, err := h.svc.Invoke(context.Background(), h.call(), h.shellRequest("quick"))
	if err != nil {
		t.Fatalf("invoke the quick tool: %v", err)
	}
	done := waitOperation(t, h.svc, h.call().Owner, quick.Operation.ID)
	if done.State != "completed" {
		t.Fatalf("quick operation state = %q, want completed", done.State)
	}
	completed, err := h.svc.CancelOperation(context.Background(), call, quick.Operation.ID)
	if err != nil {
		t.Fatalf("cancel the completed operation: %v", err)
	}
	assertPublishedState(t, vocabulary, "CancelOperation completed echo", completed.State)
}

// TestManagedResultStatusPublishesContractStates proves the real output status
// path behind rdp_output_status publishes a contract result state both while
// the transfer is live and after its terminal close. The store is the production
// one; only its disk and clock are fixtures.
func TestManagedResultStatusPublishesContractStates(t *testing.T) {
	vocabulary := stateVocabulary(t, publishedStateVocabulary(t), "ResultInfo")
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
	if reply.Operation == nil || reply.Operation.Result.Ref == "" {
		t.Fatalf("the managed reply exposed no result reference: %+v", reply)
	}
	ref := reply.Operation.Result.Ref
	live, err := store.Status(context.Background(), h.call().Owner, ref)
	if err != nil {
		t.Fatalf("result status while running: %v", err)
	}
	assertPublishedState(t, vocabulary, "rdp_output_status live", live.State)

	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the tool never started")
	}
	close(release)
	if final := waitOperation(t, h.svc, h.call().Owner, reply.Operation.ID); final.State != "completed" {
		t.Fatalf("final operation state = %q, want completed", final.State)
	}
	closed, err := store.Status(context.Background(), h.call().Owner, ref)
	if err != nil {
		t.Fatalf("result status after completion: %v", err)
	}
	assertPublishedState(t, vocabulary, "rdp_output_status terminal", closed.State)
}

// TestManagedCompletionPublishesContractStates observes both contract.Completion
// producers the managed wire has: the controller's inline-result completion and
// the agent's streamed-result completion, which crosses the wire as a terminal
// frame and is rebuilt on the controller side. The output writer is the
// production port both cross, so the assertion sits on the boundary the result
// record is published through.
func TestManagedCompletionPublishesContractStates(t *testing.T) {
	vocabulary := stateVocabulary(t, publishedStateVocabulary(t), "Completion")

	observe := func(t *testing.T, h *managedHarness, operation contract.OperationID, what string) contract.State {
		t.Helper()
		if final := waitOperation(t, h.svc, h.call().Owner, operation); final.State != "completed" {
			t.Fatalf("final operation state = %q, want completed", final.State)
		}
		writer := h.outputs.last()
		if writer == nil {
			t.Fatal("the completed operation prepared no output writer")
		}
		waitFor(t, "the terminal completion to reach the output writer", func() bool {
			writer.mu.Lock()
			defer writer.mu.Unlock()
			return writer.finished != nil
		})
		writer.mu.Lock()
		completion := *writer.finished
		writer.mu.Unlock()
		assertPublishedState(t, vocabulary, what, completion.State)
		return completion.State
	}

	t.Run("inline result", func(t *testing.T) {
		h := newManagedHarness(t, managedConfig{})
		stubShell(t, func(_ context.Context, command string, _ time.Duration) (string, error) {
			return "done:" + command, nil
		})
		reply, err := h.svc.Invoke(context.Background(), h.call(), h.shellRequest("whoami"))
		if err != nil {
			t.Fatalf("invoke: %v", err)
		}
		observe(t, h, reply.Operation.ID, "inline completion")
	})

	t.Run("streamed result", func(t *testing.T) {
		// A payload above the inline bound is the only way to reach the agent
		// completion producer, so the bound is lowered rather than the fixture
		// inflated.
		content := make([]byte, 64<<10)
		for i := range content {
			content[i] = byte(i*11 + 5)
		}
		path := filepath.Join(t.TempDir(), "streamed.bin")
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatalf("write the fixture: %v", err)
		}
		h := newManagedHarness(t, managedConfig{Inline: 4 << 10})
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
			t.Fatalf("invoke the streamed read: %v", err)
		}
		observe(t, h, reply.Operation.ID, "streamed completion")
	})
}

// TestManagedWireUploadProjectionsPublishContractStates proves the remote-agent
// upload path carries a published state on every surface: the three effect-gate
// candidates the controller inspects before it speaks to the agent (chunk,
// commit, abort) and the values those calls return. The begin candidate is
// already observed by TestUploadBeginPublishesContractStates.
func TestManagedWireUploadProjectionsPublishContractStates(t *testing.T) {
	vocabulary := stateVocabulary(t, publishedStateVocabulary(t), "UploadInfo")
	h := newManagedHarness(t, managedConfig{})
	captured := map[contract.ReceiptKind][]contract.State{}
	call := h.call()
	call.BeforeEffect = func(kind contract.ReceiptKind, candidate any) error {
		switch value := candidate.(type) {
		case contract.UploadInfo:
			captured[kind] = append(captured[kind], value.State)
		case contract.ChunkReceipt:
			captured[kind] = append(captured[kind], value.Upload.State)
		}
		return nil
	}
	ctx := context.Background()
	endpoint := contract.Endpoint{ConnectionID: h.ep.binding.ConnectionID}

	content := []byte("staged bytes")
	digest := sha256.Sum256(content)
	dest := filepath.Join(t.TempDir(), "incoming", "payload.bin")
	info, err := h.svc.BeginUpload(ctx, call, endpoint, dest, int64(len(content)), digest)
	if err != nil {
		t.Fatalf("begin upload: %v", err)
	}
	assertPublishedState(t, vocabulary, "BeginUpload", info.State)

	chunk, err := h.svc.UploadChunk(ctx, call, contract.UploadChunk{ID: info.ID, Offset: 0, Data: content})
	if err != nil {
		t.Fatalf("upload chunk: %v", err)
	}
	assertPublishedState(t, vocabulary, "UploadChunk", chunk.Upload.State)

	committed, err := h.svc.CommitUpload(ctx, call, info.ID)
	if err != nil {
		t.Fatalf("commit upload: %v", err)
	}
	assertPublishedState(t, vocabulary, "CommitUpload", committed.State)

	// A second stage reaches the abort candidate; a committed stage is already
	// terminal and would answer from the retained receipt instead.
	second, err := h.svc.BeginUpload(ctx, call, endpoint, filepath.Join(t.TempDir(), "incoming", "second.bin"), 3, [32]byte{})
	if err != nil {
		t.Fatalf("begin the second upload: %v", err)
	}
	aborted, err := h.svc.AbortUpload(ctx, call, second.ID)
	if err != nil {
		t.Fatalf("abort upload: %v", err)
	}
	assertPublishedState(t, vocabulary, "AbortUpload", aborted.State)

	for _, kind := range []contract.ReceiptKind{"upload_begin", "upload_chunk", "upload_commit", "upload_abort"} {
		states := captured[kind]
		if len(states) == 0 {
			t.Fatalf("the wire path never gated a %s candidate", kind)
		}
		for _, state := range states {
			assertPublishedState(t, vocabulary, string(kind)+" gate candidate", state)
		}
	}
}

// TestLocalUploadProjectionsPublishContractStates proves the local receiver
// path carries a published state on every surface: the candidates the
// controller gates and the store's own candidates, which run behind them on the
// same call, plus every value returned to the caller. The store is the
// production one; only its root and authorizer are fixtures.
func TestLocalUploadProjectionsPublishContractStates(t *testing.T) {
	vocabulary := stateVocabulary(t, publishedStateVocabulary(t), "UploadInfo")
	clock := &stageClock{now: time.Now()}
	svc, _, destination, _ := localUploadFacadeClock(t, clock)
	captured := map[contract.ReceiptKind][]contract.State{}
	call := callFor(ownerOf("alice"))
	call.BeforeEffect = func(kind contract.ReceiptKind, candidate any) error {
		switch value := candidate.(type) {
		case contract.UploadInfo:
			captured[kind] = append(captured[kind], value.State)
		case contract.ChunkReceipt:
			captured[kind] = append(captured[kind], value.Upload.State)
		}
		return nil
	}
	ctx := context.Background()
	open, err := svc.OpenLocalTarget(ctx, call, "local-1")
	if err != nil {
		t.Fatalf("opening the local target: %v", err)
	}
	endpoint := contract.Endpoint{LocalTargetRef: open.Ref}

	payload := []byte("staged payload")
	digest := sha256.Sum256(payload)
	info, err := svc.BeginUpload(ctx, call, endpoint, filepath.Join(destination, "payload.bin"), int64(len(payload)), digest)
	if err != nil {
		t.Fatalf("begin upload: %v", err)
	}
	assertPublishedState(t, vocabulary, "BeginUpload", info.State)

	chunk, err := svc.UploadChunk(ctx, call, contract.UploadChunk{ID: info.ID, Offset: 0, Data: payload})
	if err != nil {
		t.Fatalf("upload chunk: %v", err)
	}
	assertPublishedState(t, vocabulary, "UploadChunk", chunk.Upload.State)

	committed, err := svc.CommitUpload(ctx, call, info.ID)
	if err != nil {
		t.Fatalf("commit upload: %v", err)
	}
	assertPublishedState(t, vocabulary, "CommitUpload", committed.State)

	status, err := svc.UploadStatus(ctx, call.Owner, info.ID)
	if err != nil {
		t.Fatalf("upload status: %v", err)
	}
	assertPublishedState(t, vocabulary, "UploadStatus", status.State)

	second, err := svc.BeginUpload(ctx, call, endpoint, filepath.Join(destination, "second.bin"), 3, [32]byte{})
	if err != nil {
		t.Fatalf("begin the second upload: %v", err)
	}
	aborted, err := svc.AbortUpload(ctx, call, second.ID)
	if err != nil {
		t.Fatalf("abort upload: %v", err)
	}
	assertPublishedState(t, vocabulary, "AbortUpload", aborted.State)

	// A second abort on the terminal record answers from the retained receipt,
	// which is the store's other upload_abort gate.
	echo, err := svc.AbortUpload(ctx, call, second.ID)
	if err != nil {
		t.Fatalf("abort the terminal upload: %v", err)
	}
	assertPublishedState(t, vocabulary, "AbortUpload terminal echo", echo.State)

	// Past the idle TTL the store refuses the commit and still returns the
	// expired projection, so this producer is observable only by its return
	// value; the controller gate ahead of it publishes no state.
	expiring, err := svc.BeginUpload(ctx, call, endpoint, filepath.Join(destination, "expiring.bin"), 3, [32]byte{})
	if err != nil {
		t.Fatalf("begin the expiring upload: %v", err)
	}
	clock.advance(2 * time.Minute)
	expired, err := svc.CommitUpload(ctx, call, expiring.ID)
	if err == nil {
		t.Fatal("an expired stage committed")
	}
	if code := faultCodeOf(t, err); code != "result_expired" {
		t.Fatalf("expired commit code = %q, want result_expired", code)
	}
	assertPublishedState(t, vocabulary, "CommitUpload expired", expired.State)

	for _, kind := range []contract.ReceiptKind{"upload_begin", "upload_chunk", "upload_commit", "upload_abort"} {
		states := captured[kind]
		if len(states) == 0 {
			t.Fatalf("the local path never gated a %s candidate", kind)
		}
		// The controller gates first and the store gates the same call again on
		// its own boundary, so one candidate per kind would mean the store's
		// gate escaped the capture.
		if len(states) < 2 {
			t.Fatalf("the local path gated only %d %s candidate(s); the store gate was not reached", len(states), kind)
		}
		for _, state := range states {
			assertPublishedState(t, vocabulary, string(kind)+" gate candidate", state)
		}
	}
}

// stageClock drives the staging idle TTL without waiting on wall time. Timers
// fall through to the real clock; only Now is advanced.
type stageClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *stageClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *stageClock) NewTimer(duration time.Duration) contract.Timer {
	return wallTimer{t: time.NewTimer(duration)}
}

func (c *stageClock) advance(duration time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(duration)
}

// TestManagedTaskCancelPublishesContractStates proves the candidate the task
// cancellation gate inspects carries a published cancel state. CancelTask
// returns a receipt built from the task projection after the gate ran, so only
// a capture at the gate can see the value that was approved. The task admission
// gate is captured alongside it so both task-family candidates are observed.
func TestManagedTaskCancelPublishesContractStates(t *testing.T) {
	vocabulary := publishedStateVocabulary(t)
	h := newManagedHarness(t, managedConfig{})
	started := make(chan struct{}, 1)
	stubShell(t, func(ctx context.Context, command string, _ time.Duration) (string, error) {
		if command != "hold" {
			return "done:" + command, nil
		}
		select {
		case started <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return "", ctx.Err()
	})

	var gatedTasks, gatedCancels []contract.State
	call := h.call()
	call.BeforeEffect = func(kind contract.ReceiptKind, candidate any) error {
		switch kind {
		case "task":
			if info, ok := candidate.(contract.TaskInfo); ok {
				gatedTasks = append(gatedTasks, info.State)
			}
		case "cancel":
			if receipt, ok := candidate.(contract.CancelReceipt); ok {
				gatedCancels = append(gatedCancels, receipt.State)
			}
		}
		return nil
	}

	reply, err := h.svc.Invoke(context.Background(), call, h.shellRequest("hold"))
	if err != nil {
		t.Fatalf("invoke the held tool: %v", err)
	}
	if reply.Task == nil {
		t.Fatal("the held tool exposed no task")
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the held tool never started")
	}
	receipt, err := h.svc.CancelTask(context.Background(), call, reply.Task.ID)
	if err != nil {
		t.Fatalf("cancel the held task: %v", err)
	}
	assertPublishedState(t, stateVocabulary(t, vocabulary, "CancelReceipt"), "CancelTask", receipt.State)
	if len(gatedCancels) == 0 {
		t.Fatal("CancelTask never gated a cancel candidate")
	}
	for _, state := range gatedCancels {
		assertPublishedState(t, stateVocabulary(t, vocabulary, "CancelReceipt"), "CancelTask gate candidate", state)
	}
	if len(gatedTasks) == 0 {
		t.Fatal("the task admission gate saw no task candidate")
	}
	for _, state := range gatedTasks {
		assertPublishedState(t, stateVocabulary(t, vocabulary, "TaskInfo"), "task gate candidate", state)
	}
	waitOperation(t, h.svc, h.call().Owner, reply.Operation.ID)
}
