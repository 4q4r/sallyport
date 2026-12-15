package mcpserver

import (
	"encoding/json"
	"testing"

	"github.com/4q4r/sallyport/internal/contract"
)

// publishedSchema holds one published output schema's state vocabulary read
// from the frozen fixture. hasState distinguishes a schema that publishes no
// state property from one whose enum is merely empty, so a receipt that should
// carry a state cannot hide behind a missing property.
type publishedSchema struct {
	hasState bool
	states   map[string]bool
}

// publishedSchemaStates reads the state enum of every published output schema.
// The vocabulary is data, never a literal, so this test cannot drift from the
// published contract.
func publishedSchemaStates(t *testing.T) map[string]publishedSchema {
	t.Helper()
	raw, err := readFixture("testdata/contracts/output-schemas.json")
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
	out := map[string]publishedSchema{}
	for name, schema := range schemas {
		state, ok := schema.Properties["state"]
		entry := publishedSchema{hasState: ok}
		if ok {
			if len(state.Enum) == 0 {
				t.Fatalf("%s publishes a state property with no enum", name)
			}
			entry.states = map[string]bool{}
			for _, value := range state.Enum {
				entry.states[value] = true
			}
		}
		out[name] = entry
	}
	return out
}

// receiptSchema projects one minimal receipt onto the schema that publishes it.
// The third result reports whether the shape carries a state at all: a mutation
// preflight is legitimate without one, because not every public receipt has a
// lifecycle.
func receiptSchema(t *testing.T, candidate any) (string, contract.State, bool) {
	t.Helper()
	switch value := candidate.(type) {
	case contract.CancelReceipt:
		return "CancelReceipt", value.State, true
	case contract.ChunkReceipt:
		return "UploadInfo", value.Upload.State, true
	case contract.ConnectionInfo:
		return "ConnectionInfo", value.State, true
	case contract.JobInfo:
		return "JobInfo", value.State, true
	case contract.LocalTargetInfo:
		return "LocalTargetInfo", "", false
	case contract.OperationInfo:
		return "OperationInfo", value.State, true
	case contract.ResumeReceipt:
		return "ResumeReceipt", value.State, true
	case contract.TaskInfo:
		return "TaskInfo", value.State, true
	case contract.UploadInfo:
		return "UploadInfo", value.State, true
	default:
		t.Fatalf("no published state schema for receipt shape %T", candidate)
		return "", "", false
	}
}

// readOnlyReceiptKinds are the receipt kinds that never reach preflightMutation,
// each with the reason it is exempt. Verified against every call site in
// internal/mcpserver/dispatch.go: the mutations that preflight pass cancel
// (dispatch.go:79 and :270), connection (:227), local_target (:248),
// upload_begin (:285), upload_chunk (:306), upload_commit (:315) and
// upload_abort (:324) only. A page and its acknowledgement are gated where the
// bytes move, by the output store, so neither has a minimal mutation receipt.
var readOnlyReceiptKinds = map[contract.ReceiptKind]string{
	"output_page":      "the output store gates the page itself (internal/output/page.go:204)",
	"page_pending_ack": "the output store gates the acknowledgement (internal/output/page.go:155)",
}

// TestMinimalReceiptsUsePublishedStates proves every kind in the closed contract
// receipt set is classified: a kind with a minimal mutation shape either carries
// a state from its own published enum or belongs to a schema that publishes none,
// and a kind with no minimal shape must be declared read-only above. A receipt
// kind added to contract.ReceiptKinds() without a matching classification fails
// the test instead of silently escaping the conformance check.
func TestMinimalReceiptsUsePublishedStates(t *testing.T) {
	schemas := publishedSchemaStates(t)
	const reference = "0123456789abcdef0123456789abcdef"
	seen := map[contract.ReceiptKind]bool{}
	for _, kind := range contract.ReceiptKinds() {
		seen[kind] = true
		if _, ok := readOnlyReceiptKinds[kind]; ok {
			continue
		}
		candidate, err := minimalReceipt(kind, reference)
		if err != nil {
			t.Fatalf("receipt kind %q is neither handled by minimalReceipt nor declared read-only: %v", kind, err)
		}
		schema, state, stateful := receiptSchema(t, candidate)
		published, ok := schemas[schema]
		if !ok {
			t.Fatalf("%q projects onto %s, which the fixture does not publish", kind, schema)
		}
		if !stateful {
			if published.hasState {
				t.Errorf("%q minimal receipt carries no state but %s publishes one", kind, schema)
			}
			continue
		}
		if !published.hasState {
			t.Errorf("%q minimal receipt carries a state but %s publishes none", kind, schema)
			continue
		}
		if !published.states[string(state)] {
			t.Errorf("%q minimal receipt emits %s.state=%q, which the published enum does not contain", kind, schema, state)
		}
	}
	for kind, reason := range readOnlyReceiptKinds {
		if !seen[kind] {
			t.Errorf("read-only receipt kind %q is not in contract.ReceiptKinds(): %s", kind, reason)
		}
	}
}
