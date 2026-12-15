package rdp

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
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
	for _, name := range []string{"ConnectionInfo", "OperationInfo", "TaskInfo", "UploadInfo"} {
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

	closed, err := svc.CloseConnection(context.Background(), call, info.ID)
	if err != nil {
		t.Fatalf("close connection: %v", err)
	}
	assertPublishedState(t, vocabulary, "CloseConnection", closed.State)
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
