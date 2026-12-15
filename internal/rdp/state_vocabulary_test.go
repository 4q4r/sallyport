package rdp

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/toolargs"
)

// publishedStateVocabulary reads the state enum of every public DTO that
// carries one from the frozen output-schema fixture. The vocabulary is data,
// never a literal, so this test cannot drift from the published contract.
func publishedStateVocabulary(t *testing.T) map[string]map[string]bool {
	t.Helper()
	raw, err := os.ReadFile("../../testdata/contracts/output-schemas.json")
	if err != nil {
		t.Fatalf("read the published output schemas: %v", err)
	}
	var schemas map[string]struct {
		Properties struct {
			State struct {
				Enum []string `json:"enum"`
			} `json:"state"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(raw, &schemas); err != nil {
		t.Fatalf("parse the published output schemas: %v", err)
	}
	out := map[string]map[string]bool{}
	for _, name := range []string{"CancelReceipt", "Completion", "ConnectionInfo", "OperationInfo", "ResultInfo", "TaskInfo", "UploadInfo"} {
		values := schemas[name].Properties.State.Enum
		if len(values) == 0 {
			t.Fatalf("%s publishes no state enum", name)
		}
		out[name] = map[string]bool{}
		for _, value := range values {
			out[name][value] = true
		}
	}
	return out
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
			assertPublishedState(t, vocabulary[expect.schema], string(expect.kind)+" candidate", state)
		}
	}
}

// TestConnectionProjectionsPublishContractStates proves Connect, the
// Connections page and CloseConnection all emit a published connection state.
func TestConnectionProjectionsPublishContractStates(t *testing.T) {
	vocabulary := publishedStateVocabulary(t)["ConnectionInfo"]
	svc, _, _ := newFacade(t,
		[]contract.Target{remoteTestTarget("remote-1", "rdp_wait")},
		map[contract.PrincipalID]map[contract.ToolName]bool{"alice": {"rdp_wait": true}})
	call := callFor(ownerOf("alice"))

	info, err := svc.Connect(context.Background(), call, "remote-1")
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	assertPublishedState(t, vocabulary, "Connect", info.State)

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

// TestUploadBeginPublishesContractStates proves the upload_begin boundary uses
// the published vocabulary in both shapes it produces: the candidate the effect
// gate sees before the wire call and the placeholder carried until the target
// acknowledges the reservation.
func TestUploadBeginPublishesContractStates(t *testing.T) {
	vocabulary := publishedStateVocabulary(t)["UploadInfo"]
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
	vocabulary := publishedStateVocabulary(t)["CancelReceipt"]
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
	vocabulary := publishedStateVocabulary(t)["ResultInfo"]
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
	vocabulary := publishedStateVocabulary(t)["Completion"]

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
