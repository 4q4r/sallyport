package mcpserver

import (
	"errors"
	"fmt"
	"reflect"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/4q4r/sallyport/internal/contract"
)

// receiptKinds mirrors the closed IF-1 receipt kind/type map. A gate that
// cannot name its candidate type cannot authorize an effect.
var receiptKinds = map[contract.ReceiptKind]reflect.Type{
	"connection":       reflect.TypeFor[contract.ConnectionInfo](),
	"local_target":     reflect.TypeFor[contract.LocalTargetInfo](),
	"job":              reflect.TypeFor[contract.JobInfo](),
	"resume":           reflect.TypeFor[contract.ResumeReceipt](),
	"operation":        reflect.TypeFor[contract.OperationInfo](),
	"task":             reflect.TypeFor[contract.TaskInfo](),
	"output_page":      reflect.TypeFor[contract.Page](),
	"page_pending_ack": reflect.TypeFor[contract.PageAck](),
	"upload_begin":     reflect.TypeFor[contract.UploadInfo](),
	"upload_chunk":     reflect.TypeFor[contract.ChunkReceipt](),
	"upload_commit":    reflect.TypeFor[contract.UploadInfo](),
	"upload_abort":     reflect.TypeFor[contract.UploadInfo](),
	"cancel":           reflect.TypeFor[contract.CancelReceipt](),
}

// receiptResult reconstructs the exact response the adapter will return for a
// receipt candidate. It is the single serializer used by both the per-manager
// gate and the exported W10 preflight, so both measure the same bytes.
func receiptResult(kind contract.ReceiptKind, candidate any) (*mcp.CallToolResult, error) {
	want, ok := receiptKinds[kind]
	if !ok {
		return nil, fmt.Errorf("mcpserver: unknown receipt kind %q", kind)
	}
	if candidate == nil || reflect.TypeOf(candidate) != want {
		return nil, fmt.Errorf("mcpserver: receipt kind %q and value type mismatch", kind)
	}
	if ack, ok := candidate.(contract.PageAck); ok {
		return faultResult(&contract.Fault{Code: "page_not_ready", Ack: &ack}), nil
	}
	return successResult(candidate)
}

// budget enforces the exact response ceiling for one receipt candidate. The
// measurement includes the structured copy, the duplicated JSON text, image
// data, escaping and SDK metadata, plus the fixed envelope reserve.
func (s *Server) budget(kind contract.ReceiptKind, candidate any) error {
	result, err := receiptResult(kind, candidate)
	if err != nil {
		return &contract.Fault{Code: "response_budget"}
	}
	payload, err := measureResult(result)
	if err != nil {
		return &contract.Fault{Code: "response_budget"}
	}
	if !fitsResponse(payload, s.limits.Output.MaxResponseBytes) {
		return &contract.Fault{Code: "response_budget"}
	}
	return nil
}

// Preflight reports whether the adapter can return a receipt of the given kind
// and value inside the response budget. W10 uses it to reject a request before
// dispatch; managers receive the same predicate through every contract.Call.
func (s *Server) Preflight(kind contract.ReceiptKind, candidate any) error {
	return s.budget(kind, candidate)
}

// call builds the per-request contract call. The owner is the configured local
// identity; the gate measures every receipt before its manager performs the
// effect.
func (s *Server) call() contract.Call {
	return contract.Call{Owner: s.owner, BeforeEffect: s.budget}
}

// preflightPageSize rejects a page request whose worst-case response cannot
// fit before the output store acknowledges any consumed bytes. The worst case
// uses full-length cursors and exactly the requested payload, because those
// are the only unbounded parts of a page response.
func (s *Server) preflightPageSize(ref contract.ResultRef, cursor contract.Cursor, pageBytes int64) error {
	worst := contract.Page{
		Ref:        ref,
		Cursor:     cursor,
		PageBytes:  pageBytes,
		Data:       make([]byte, pageBytes),
		NextCursor: contract.Cursor(repeatASCII('!', 192)),
		Ack:        contract.PageAck{Cursor: contract.Cursor(repeatASCII('!', 192))},
	}
	if err := s.budget("output_page", worst); err != nil {
		return &contract.Fault{Code: "response_budget"}
	}
	return nil
}

func repeatASCII(c byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = c
	}
	return out
}

// errNilServer guards method calls on a server that was never constructed.
func (s *Server) errNilServer() error {
	if s == nil || s.mcp == nil {
		return errors.New("mcpserver: server is not constructed")
	}
	return nil
}
