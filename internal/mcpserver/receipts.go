package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/4q4r/sallyport/internal/contract"
)

// receiptKinds is the closed set of kinds this adapter can serialize. The
// kind/type inventory itself lives only in contract.receiptTypes; this set is a
// fast membership check and is pinned to contract.ReceiptKinds() by a drift
// test.
var receiptKinds = func() map[contract.ReceiptKind]struct{} {
	kinds := contract.ReceiptKinds()
	out := make(map[contract.ReceiptKind]struct{}, len(kinds))
	for _, kind := range kinds {
		out[kind] = struct{}{}
	}
	return out
}()

// allowEffect is the internal type-validation gate. It never authorizes a
// backend effect; it only lets contract.CheckEffect apply the closed kind/type
// boundary on the single contract source.
func allowEffect(contract.ReceiptKind, any) error { return nil }

// receiptResult reconstructs the exact response the adapter will return for a
// receipt candidate. It is the single serializer used by both the per-manager
// gate and the exported W10 preflight, so both measure the same bytes.
func receiptResult(kind contract.ReceiptKind, candidate any) (*mcp.CallToolResult, error) {
	if _, ok := receiptKinds[kind]; !ok {
		return nil, fmt.Errorf("mcpserver: unknown receipt kind %q", kind)
	}
	if err := contract.CheckEffect(contract.Call{BeforeEffect: allowEffect}, kind, candidate); err != nil {
		return nil, fmt.Errorf("mcpserver: receipt kind %q: %w", kind, err)
	}
	if ack, ok := candidate.(contract.PageAck); ok {
		return faultResult(&contract.Fault{Code: "page_not_ready", Ack: &ack}), nil
	}
	return successResult(candidate)
}

// budget enforces the exact response ceiling for one receipt candidate with the
// conservative identifier-free reserve. Request paths use budgetWithEnvelope
// with the exact envelope of their own response.
func (s *Server) budget(kind contract.ReceiptKind, candidate any) error {
	return s.budgetWithEnvelope(envelopeReserveBytes, kind, candidate)
}

// budgetWithEnvelope enforces the exact response ceiling for one receipt
// candidate without a request memo. It is the identifier-free gate path;
// request gates go through budgetWithEnvelopeIn.
func (s *Server) budgetWithEnvelope(envelope int64, kind contract.ReceiptKind, candidate any) error {
	return s.budgetWithEnvelopeIn(nil, envelope, kind, candidate)
}

// budgetWithEnvelopeIn enforces the exact response ceiling for one receipt
// candidate. The measurement includes the structured copy, the duplicated JSON
// text, image data, escaping and SDK metadata, plus the exact envelope of the
// response being measured. When the request carries a memo, the measured
// payload of a successful candidate is recorded there so the final response
// check reports the same bytes without serializing the same value twice.
func (s *Server) budgetWithEnvelopeIn(memo *measureMemo, envelope int64, kind contract.ReceiptKind, candidate any) error {
	result, err := receiptResult(kind, candidate)
	if err != nil {
		return &contract.Fault{Code: "response_budget"}
	}
	payload, err := s.measureResult(result)
	if err != nil {
		return &contract.Fault{Code: "response_budget"}
	}
	if !fitsWire(payload, envelope, s.limits.Output.MaxResponseBytes) {
		return &contract.Fault{Code: "response_budget"}
	}
	if !result.IsError {
		memo.record(result.StructuredContent, payload)
	}
	return nil
}

// Preflight reports whether the adapter can return a receipt of the given kind
// and value inside the response budget. W10 uses it to reject a request before
// dispatch; managers receive the same predicate through every contract.Call.
func (s *Server) Preflight(kind contract.ReceiptKind, candidate any) error {
	return s.budget(kind, candidate)
}

// zeroHandle is the fixed-width placeholder for a server-issued handle. IDs are
// always 32 lowercase hex characters, so a boundary feasibility check may use a
// same-width placeholder without guessing a real value.
func zeroHandle() string { return strings.Repeat("0", 32) }

func minimalBinding() contract.PublicBinding {
	return contract.PublicBinding{
		TargetID:         contract.TargetID(zeroHandle()),
		TargetRef:        contract.TargetRef(zeroHandle()),
		ConnectionID:     contract.ConnectionID(zeroHandle()),
		LocalTargetRef:   contract.LocalTargetRef(zeroHandle()),
		ServerGeneration: contract.Generation(zeroHandle()),
		AgentGeneration:  contract.Generation(zeroHandle()),
	}
}

// minimalReceipt builds the smallest success shape of one receipt kind. The MCP
// boundary proves that at least this shape fits before a backend mutation is
// dispatched; each manager then gates the exact candidate under its lock.
func minimalReceipt(kind contract.ReceiptKind, reference string) (any, error) {
	at := time.Unix(0, 0).UTC()
	switch kind {
	case "connection":
		return contract.ConnectionInfo{ID: contract.ConnectionID(zeroHandle()), Binding: minimalBinding(), State: contract.State("ready"), CreatedAt: at}, nil
	case "local_target":
		return contract.LocalTargetInfo{Ref: contract.LocalTargetRef(zeroHandle()), Binding: minimalBinding()}, nil
	case "job":
		return contract.JobInfo{ID: contract.JobID(zeroHandle()), ConnectionID: contract.ConnectionID(zeroHandle()), Binding: minimalBinding(), State: contract.State("running"), CreatedAt: at}, nil
	case "resume":
		return contract.ResumeReceipt{ConnectionID: contract.ConnectionID(zeroHandle()), State: contract.State("tracking")}, nil
	case "operation":
		return contract.OperationInfo{ID: contract.OperationID(zeroHandle()), Binding: minimalBinding(), State: contract.State("running"), CreatedAt: at, AbsoluteDeadline: at}, nil
	case "task":
		return contract.TaskInfo{ID: contract.TaskID(zeroHandle()), Binding: minimalBinding(), OperationID: contract.OperationID(zeroHandle()), Tool: "rdp_snapshot", Category: "read", State: contract.State("running"), Integrity: contract.Integrity("ok"), CreatedAt: at}, nil
	case "upload_begin", "upload_commit", "upload_abort":
		return contract.UploadInfo{ID: contract.UploadID(zeroHandle()), Binding: minimalBinding(), State: contract.State("staging"), ExpiresAt: at}, nil
	case "upload_chunk":
		upload := contract.UploadInfo{ID: contract.UploadID(zeroHandle()), Binding: minimalBinding(), State: contract.State("staging"), ExpiresAt: at}
		return contract.ChunkReceipt{Upload: upload}, nil
	case "cancel":
		return contract.CancelReceipt{Reference: reference, State: contract.State("cancelled")}, nil
	default:
		return nil, fmt.Errorf("mcpserver: no minimal shape for receipt kind %q", kind)
	}
}

// preflightMutation proves minimum success feasibility before one mutation is
// dispatched. A failure is the canonical response_budget fault and the backend
// never sees the request.
func (s *Server) preflightMutation(ctx context.Context, kind contract.ReceiptKind, reference string) *contract.Fault {
	candidate, err := minimalReceipt(kind, reference)
	if err != nil {
		return &contract.Fault{Code: "response_budget"}
	}
	if err := s.budgetWithEnvelope(responseEnvelope(ctx), kind, candidate); err != nil {
		return &contract.Fault{Code: "response_budget"}
	}
	return nil
}

// preflightReply proves that one inline text reply still fits before a
// preserved RDP capability is dispatched.
func (s *Server) preflightReply(ctx context.Context) *contract.Fault {
	reply := contract.RDPReply{Inline: []contract.InlineBlock{{Kind: contract.BlockKind("text"), MIME: "text/plain"}}}
	result, err := successResult(reply)
	if err != nil {
		return &contract.Fault{Code: "response_budget"}
	}
	payload, err := s.measureResult(result)
	if err != nil || !fitsWire(payload, responseEnvelope(ctx), s.limits.Output.MaxResponseBytes) {
		return &contract.Fault{Code: "response_budget"}
	}
	return nil
}

// call builds the per-request contract call. The owner is the configured local
// identity; the gate measures every receipt with the exact envelope of this
// request before its manager performs the effect and records that measurement
// in the request memo, so the final response check can reuse it.
func (s *Server) call(ctx context.Context) contract.Call {
	envelope := responseEnvelope(ctx)
	memo := measureMemoFrom(ctx)
	return contract.Call{Owner: s.owner, BeforeEffect: func(kind contract.ReceiptKind, candidate any) error {
		return s.budgetWithEnvelopeIn(memo, envelope, kind, candidate)
	}}
}

// preflightPageSize rejects a page request whose worst-case response cannot
// fit before the output store acknowledges any consumed bytes. The worst case
// uses full-length cursors and exactly the requested payload, because those
// are the only unbounded parts of a page response.
func (s *Server) preflightPageSize(ctx context.Context, ref contract.ResultRef, cursor contract.Cursor, pageBytes int64) error {
	payload, err := s.preflightPagePayload(ref, cursor, pageBytes)
	if err != nil {
		return &contract.Fault{Code: "response_budget"}
	}
	if !fitsWire(payload, responseEnvelope(ctx), s.limits.Output.MaxResponseBytes) {
		return &contract.Fault{Code: "response_budget"}
	}
	return nil
}

// preflightPagePayload measures the worst-case page response of one read. The
// page is a pure function of (ref, cursor, pageBytes), so the measurement is
// memoized per server; a key too large or a map too full is simply measured
// again, never approximated.
func (s *Server) preflightPagePayload(ref contract.ResultRef, cursor contract.Cursor, pageBytes int64) (int64, error) {
	key, cacheable := preflightPageKey(ref, cursor, pageBytes)
	if cacheable {
		if payload, ok := s.synthetic.preflightPayload(key); ok {
			return payload, nil
		}
	}
	worst := contract.Page{
		Ref:        ref,
		Cursor:     cursor,
		PageBytes:  pageBytes,
		Data:       make([]byte, pageBytes),
		NextCursor: contract.Cursor(repeatASCII('!', 192)),
		Ack:        contract.PageAck{Cursor: contract.Cursor(repeatASCII('!', 192))},
	}
	result, err := receiptResult("output_page", worst)
	if err != nil {
		return 0, err
	}
	payload, err := s.measureResult(result)
	if err != nil {
		return 0, err
	}
	if cacheable {
		s.synthetic.recordPreflight(key, payload)
	}
	return payload, nil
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
