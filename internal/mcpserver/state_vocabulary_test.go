package mcpserver

import (
	"encoding/json"
	"testing"

	"github.com/4q4r/sallyport/internal/contract"
)

// minimalReceiptStates returns the state enum of every receipt shape a minimal
// receipt can produce, read from the frozen output-schema fixture. The
// vocabulary is data, never a literal, so this test cannot drift from the
// published contract.
func minimalReceiptStates(t *testing.T) map[string]map[string]bool {
	t.Helper()
	raw, err := readFixture("testdata/contracts/output-schemas.json")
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
	for _, name := range []string{"CancelReceipt", "ConnectionInfo", "JobInfo", "OperationInfo", "ResumeReceipt", "TaskInfo", "UploadInfo"} {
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

// receiptState projects one minimal receipt onto the schema that publishes it.
func receiptState(t *testing.T, candidate any) (string, contract.State) {
	t.Helper()
	switch value := candidate.(type) {
	case contract.CancelReceipt:
		return "CancelReceipt", value.State
	case contract.ChunkReceipt:
		return "UploadInfo", value.Upload.State
	case contract.ConnectionInfo:
		return "ConnectionInfo", value.State
	case contract.JobInfo:
		return "JobInfo", value.State
	case contract.OperationInfo:
		return "OperationInfo", value.State
	case contract.ResumeReceipt:
		return "ResumeReceipt", value.State
	case contract.TaskInfo:
		return "TaskInfo", value.State
	case contract.UploadInfo:
		return "UploadInfo", value.State
	default:
		t.Fatalf("no published state schema for receipt shape %T", candidate)
		return "", ""
	}
}

// TestMinimalReceiptsUsePublishedStates proves every receipt shape the mutation
// preflight proves fits carries a state from its own published enum.
func TestMinimalReceiptsUsePublishedStates(t *testing.T) {
	vocabulary := minimalReceiptStates(t)
	kinds := []contract.ReceiptKind{
		"connection", "job", "resume", "operation", "task",
		"upload_begin", "upload_commit", "upload_abort", "upload_chunk", "cancel",
	}
	for _, kind := range kinds {
		candidate, err := minimalReceipt(kind, "0123456789abcdef0123456789abcdef")
		if err != nil {
			t.Fatalf("minimal receipt for %q: %v", kind, err)
		}
		schema, state := receiptState(t, candidate)
		if !vocabulary[schema][string(state)] {
			t.Errorf("%q minimal receipt emits %s.state=%q, which the published enum does not contain", kind, schema, state)
		}
	}
}
