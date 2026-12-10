package contract

import (
	"errors"
	"reflect"
)

// checkEffect specifies the closed IF-1 receipt kind/type boundary before invoking the
// transport's pure capacity predicate. A nil gate cannot authorize an effect.
func checkEffect(c Call, kind ReceiptKind, candidate any) error {
	if c.BeforeEffect == nil {
		return &Fault{Code: "response_budget"}
	}
	if err := checkReceipt(kind, candidate); err != nil {
		return err
	}
	return c.BeforeEffect(kind, candidate)
}
func checkReceipt(kind ReceiptKind, candidate any) error {
	types := map[ReceiptKind]reflect.Type{
		"connection": reflect.TypeFor[ConnectionInfo](), "local_target": reflect.TypeFor[LocalTargetInfo](),
		"job": reflect.TypeFor[JobInfo](), "resume": reflect.TypeFor[ResumeReceipt](),
		"operation": reflect.TypeFor[OperationInfo](), "task": reflect.TypeFor[TaskInfo](),
		"output_page": reflect.TypeFor[Page](), "page_pending_ack": reflect.TypeFor[PageAck](),
		"upload_begin": reflect.TypeFor[UploadInfo](), "upload_chunk": reflect.TypeFor[ChunkReceipt](),
		"upload_commit": reflect.TypeFor[UploadInfo](), "upload_abort": reflect.TypeFor[UploadInfo](),
		"cancel": reflect.TypeFor[CancelReceipt](),
	}
	want, ok := types[kind]
	if !ok || candidate == nil || reflect.TypeOf(candidate) != want {
		return errors.New("contract: receipt kind and value type mismatch")
	}
	return nil
}
