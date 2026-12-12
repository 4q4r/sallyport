package contract

import (
	"reflect"
	"slices"
	"testing"
)

func TestReceiptKindsAndNilGate(t *testing.T) {
	cases := []struct {
		kind  ReceiptKind
		value any
	}{
		{"connection", ConnectionInfo{}}, {"local_target", LocalTargetInfo{}}, {"job", JobInfo{}}, {"resume", ResumeReceipt{}}, {"operation", OperationInfo{}}, {"task", TaskInfo{}},
		{"output_page", Page{}}, {"page_pending_ack", PageAck{}}, {"upload_begin", UploadInfo{}}, {"upload_chunk", ChunkReceipt{}}, {"upload_commit", UploadInfo{}}, {"upload_abort", UploadInfo{}}, {"cancel", CancelReceipt{}},
	}
	inventory := map[string]string{}
	for _, tc := range cases {
		inventory[string(tc.kind)] = reflect.TypeOf(tc.value).Name()
	}
	writeFixture(t, "receipt-kinds.json", inventory)
	for _, tc := range cases {
		t.Run(string(tc.kind), func(t *testing.T) {
			called := 0
			c := Call{BeforeEffect: func(kind ReceiptKind, _ any) error {
				called++
				if kind != tc.kind {
					t.Error("wrong kind")
				}
				return nil
			}}
			if err := checkEffect(c, tc.kind, tc.value); err != nil || called != 1 {
				t.Fatalf("valid pair rejected %v", err)
			}
			if err := checkEffect(Call{}, tc.kind, tc.value); err == nil {
				t.Fatal("nil gate accepted effect")
			}
			if err := checkEffect(c, tc.kind, struct{}{}); err == nil || called != 1 {
				t.Fatal("mismatched type reached gate")
			}
		})
	}
	var typedNil *Page
	if err := checkReceipt("output_page", typedNil); err == nil {
		t.Fatal("typed nil accepted")
	}
	if err := checkReceipt("unknown", Page{}); err == nil {
		t.Fatal("unknown receipt kind accepted")
	}
	denied := &Fault{Code: "response_budget"}
	c := Call{BeforeEffect: func(ReceiptKind, any) error { return denied }}
	if err := checkEffect(c, "cancel", CancelReceipt{}); err != denied {
		t.Fatal("gate failure not preserved")
	}
}

// TestReceiptKindsIsCompleteAndSorted pins the exported read-only inventory to
// the closed kind/type source. Adding or removing a kind without updating the
// fixtures turns this test red.
func TestReceiptKindsIsCompleteAndSorted(t *testing.T) {
	kinds := ReceiptKinds()
	if len(kinds) != len(receiptTypes) || len(kinds) != 13 {
		t.Fatalf("ReceiptKinds returned %d kinds, want 13", len(kinds))
	}
	if !slices.IsSorted(kinds) {
		t.Fatalf("ReceiptKinds is not sorted: %v", kinds)
	}
	for _, kind := range kinds {
		if _, ok := receiptTypes[kind]; !ok {
			t.Fatalf("ReceiptKinds returned unknown kind %q", kind)
		}
	}
	// The accessor returns a copy: mutating it must not change the closed set.
	kinds[0] = "mutated"
	if _, ok := receiptTypes["mutated"]; ok {
		t.Fatal("ReceiptKinds exposed the internal inventory")
	}
	if err := CheckEffect(Call{}, "connection", ConnectionInfo{}); err == nil {
		t.Fatal("CheckEffect accepted a nil gate")
	}
}
