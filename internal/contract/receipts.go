package contract

import (
	"errors"
	"reflect"
	"slices"
)

// receiptTypes is the single closed IF-1 receipt kind/type source. Both the
// contract gate and every adapter-side consumer derive their inventory from it,
// so a new kind cannot be added in one place and missed in another.
var receiptTypes = map[ReceiptKind]reflect.Type{
	"connection":       reflect.TypeFor[ConnectionInfo](),
	"local_target":     reflect.TypeFor[LocalTargetInfo](),
	"job":              reflect.TypeFor[JobInfo](),
	"resume":           reflect.TypeFor[ResumeReceipt](),
	"operation":        reflect.TypeFor[OperationInfo](),
	"task":             reflect.TypeFor[TaskInfo](),
	"output_page":      reflect.TypeFor[Page](),
	"page_pending_ack": reflect.TypeFor[PageAck](),
	"upload_begin":     reflect.TypeFor[UploadInfo](),
	"upload_chunk":     reflect.TypeFor[ChunkReceipt](),
	"upload_commit":    reflect.TypeFor[UploadInfo](),
	"upload_abort":     reflect.TypeFor[UploadInfo](),
	"cancel":           reflect.TypeFor[CancelReceipt](),
}

// ReceiptKinds returns the closed IF-1 receipt kinds in sorted order. The
// returned slice is a copy, so callers can neither extend nor reorder the set.
func ReceiptKinds() []ReceiptKind {
	kinds := make([]ReceiptKind, 0, len(receiptTypes))
	for kind := range receiptTypes {
		kinds = append(kinds, kind)
	}
	slices.Sort(kinds)
	return kinds
}

// CheckEffect specifies the closed IF-1 receipt kind/type boundary before
// invoking the transport's pure capacity predicate. A nil gate cannot authorize
// an effect. The gate error is returned unchanged so a typed fault survives.
func CheckEffect(c Call, kind ReceiptKind, candidate any) error {
	if c.BeforeEffect == nil {
		return &Fault{Code: "response_budget"}
	}
	if err := checkReceipt(kind, candidate); err != nil {
		return err
	}
	return c.BeforeEffect(kind, candidate)
}

// checkEffect is the internal compatibility wrapper for the packages that
// already share this contract.
func checkEffect(c Call, kind ReceiptKind, candidate any) error {
	return CheckEffect(c, kind, candidate)
}

func checkReceipt(kind ReceiptKind, candidate any) error {
	want, ok := receiptTypes[kind]
	if !ok || candidate == nil || reflect.TypeOf(candidate) != want {
		return errors.New("contract: receipt kind and value type mismatch")
	}
	return nil
}
