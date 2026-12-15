package ssh

import (
	"context"
	"encoding/json"
	"os"
	"testing"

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
	for _, name := range []string{"CancelReceipt", "Completion", "ConnectionInfo", "JobInfo", "ResumeReceipt"} {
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

// TestConnectionProjectionsPublishContractStates proves Connect, the
// Connections page and CloseConnection all emit a published connection state,
// including the terminal handle a true close retains in the page.
func TestConnectionProjectionsPublishContractStates(t *testing.T) {
	connections := publishedStateVocabulary(t)["ConnectionInfo"]
	f := newFixture(t, nil)
	connection := f.connect()
	assertPublishedState(t, connections, "Connect", connection.State)

	running := f.execute("sleep 5000", toolargs.ExecuteOptions{})
	f.waitJob(running.ID, func(info contract.JobInfo) bool { return info.State == "running" })
	f.waitDispatched("sleep 5000")
	retained := f.execute("tag retained", toolargs.ExecuteOptions{})
	f.waitJob(retained.ID, func(info contract.JobInfo) bool { return info.State == "queued" })
	f.loseTransport()
	f.waitTerminal(running.ID)
	f.waitConnection(connection.ID, func(info contract.ConnectionInfo) bool { return info.State == "blocked" })

	page, err := f.mgr.Connections(context.Background(), f.owner, contract.ListQuery{})
	if err != nil {
		t.Fatalf("Connections: %v", err)
	}
	if len(page.Items) == 0 {
		t.Fatal("the retained connection disappeared from the page")
	}
	for _, item := range page.Items {
		assertPublishedState(t, connections, "Connections item", item.State)
	}

	var gated []contract.State
	closeCall := f.call()
	closeCall.BeforeEffect = func(kind contract.ReceiptKind, candidate any) error {
		if kind != "connection" {
			return nil
		}
		if info, ok := candidate.(contract.ConnectionInfo); ok {
			gated = append(gated, info.State)
		}
		return nil
	}
	closed, err := f.mgr.CloseConnection(context.Background(), closeCall, connection.ID)
	if err != nil {
		t.Fatalf("CloseConnection: %v", err)
	}
	assertPublishedState(t, connections, "CloseConnection", closed.State)
	if len(gated) == 0 {
		t.Fatal("CloseConnection never gated a connection candidate")
	}
	for _, state := range gated {
		assertPublishedState(t, connections, "CloseConnection gate candidate", state)
	}

	// The terminal handle stays listable, so the page must publish it too.
	closedPage, err := f.mgr.Connections(context.Background(), f.owner, contract.ListQuery{})
	if err != nil {
		t.Fatalf("Connections after the true close: %v", err)
	}
	for _, item := range closedPage.Items {
		assertPublishedState(t, connections, "Connections item after the true close", item.State)
	}
}

// TestResumeReceiptPublishesContractState proves Reconnect and JobsResume emit
// published states on one recovered connection with retained queued work.
func TestResumeReceiptPublishesContractState(t *testing.T) {
	vocabulary := publishedStateVocabulary(t)
	f := newFixture(t, nil)
	connection := f.connect()
	running := f.execute("sleep 5000", toolargs.ExecuteOptions{})
	f.waitJob(running.ID, func(info contract.JobInfo) bool { return info.State == "running" })
	f.waitDispatched("sleep 5000")
	retained := f.execute("tag retained", toolargs.ExecuteOptions{})
	f.waitJob(retained.ID, func(info contract.JobInfo) bool { return info.State == "queued" })
	f.loseTransport()
	f.waitTerminal(running.ID)
	f.waitConnection(connection.ID, func(info contract.ConnectionInfo) bool {
		return info.State == "blocked" && info.BlockedReason == "awaiting_resume"
	})

	reconnected, err := f.mgr.Reconnect(context.Background(), f.call(), connection.ID)
	if err != nil {
		t.Fatalf("Reconnect: %v", err)
	}
	assertPublishedState(t, vocabulary["ConnectionInfo"], "Reconnect", reconnected.State)

	receipt, err := f.mgr.Resume(context.Background(), f.call(), connection.ID, []contract.JobID{retained.ID})
	if err != nil {
		t.Fatalf("Resume: %v", err)
	}
	assertPublishedState(t, vocabulary["ResumeReceipt"], "Resume", receipt.State)
}

// TestJobAndCancelReceiptsPublishContractStates proves the job projections and
// every CancelJob surface carry a published state: Execute and JobStatus on a
// running, queued and terminal job, the candidate the cancel effect gate
// inspects, the live cancellation receipt, and the echo a cancel returns when
// it loses the race against a terminal job.
func TestJobAndCancelReceiptsPublishContractStates(t *testing.T) {
	vocabulary := publishedStateVocabulary(t)
	f := newFixture(t, nil)
	f.connect()

	// CancelJob gates the receipt it built before it touches the job, and that
	// candidate is not the value returned on every path, so the gate is captured
	// directly. The terminal echo returns before applyGate, so a live or queued
	// cancellation is what must produce a candidate. The fixture's allowing gate
	// is preserved so the state machine still runs.
	call := f.call()
	allow := call.BeforeEffect
	var gated []contract.State
	call.BeforeEffect = func(kind contract.ReceiptKind, candidate any) error {
		if kind == "cancel" {
			if receipt, ok := candidate.(contract.CancelReceipt); ok {
				gated = append(gated, receipt.State)
			}
		}
		return allow(kind, candidate)
	}

	running := f.execute("sleep 5000", toolargs.ExecuteOptions{})
	assertPublishedState(t, vocabulary["JobInfo"], "Execute", running.State)
	running = f.waitJob(running.ID, func(info contract.JobInfo) bool { return info.State == "running" })
	assertPublishedState(t, vocabulary["JobInfo"], "JobStatus running", running.State)
	f.waitDispatched("sleep 5000")
	queued := f.execute("tag queued", toolargs.ExecuteOptions{})
	queued = f.waitJob(queued.ID, func(info contract.JobInfo) bool { return info.State == "queued" })
	assertPublishedState(t, vocabulary["JobInfo"], "JobStatus queued", queued.State)

	receipt, err := f.mgr.CancelJob(context.Background(), call, queued.ID)
	if err != nil {
		t.Fatalf("CancelJob queued: %v", err)
	}
	assertPublishedState(t, vocabulary["CancelReceipt"], "CancelJob queued", receipt.State)

	live, err := f.mgr.CancelJob(context.Background(), call, running.ID)
	if err != nil {
		t.Fatalf("CancelJob running: %v", err)
	}
	assertPublishedState(t, vocabulary["CancelReceipt"], "CancelJob running", live.State)
	if len(gated) == 0 {
		t.Fatal("CancelJob never gated a cancel candidate")
	}
	for _, state := range gated {
		assertPublishedState(t, vocabulary["CancelReceipt"], "CancelJob gate candidate", state)
	}

	terminal := f.waitTerminal(running.ID)
	assertPublishedState(t, vocabulary["JobInfo"], "JobStatus terminal", terminal.State)
	echo, err := f.mgr.CancelJob(context.Background(), call, running.ID)
	if err != nil {
		t.Fatalf("CancelJob terminal: %v", err)
	}
	assertPublishedState(t, vocabulary["CancelReceipt"], "CancelJob terminal echo", echo.State)
}

// TestCompletionProducerPublishesContractStates proves the completion finishJob
// builds for the output writer carries a published state. The writer is the
// production port every completion crosses, so the observation needs no direct
// call into the unexported producer.
func TestCompletionProducerPublishesContractStates(t *testing.T) {
	vocabulary := publishedStateVocabulary(t)["Completion"]
	f := newFixture(t, nil)
	f.connect()
	job := f.execute("pwd", toolargs.ExecuteOptions{})
	f.waitTerminal(job.ID)
	writer := f.outs.lastWriter()
	if writer == nil {
		t.Fatal("the job prepared no output writer")
	}
	writer.mu.Lock()
	finished, completion := writer.finished, writer.completion
	writer.mu.Unlock()
	if !finished {
		t.Fatal("the terminal job never finished its output writer")
	}
	assertPublishedState(t, vocabulary, "finishJob completion", completion.State)
}
