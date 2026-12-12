package mcpserver

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/4q4r/sallyport/internal/contract"
)

// appCodeResponseBudget is the product application error code used when an
// admitted request cannot be answered inside the response budget. It sits
// outside the JSON-RPC reserved range; it is not an MCP-standard code.
const appCodeResponseBudget = 1001

// maxProgressMessageBytes bounds the progress message the adapter itself can
// emit. It is used only to size the progress reservation; arbitrary client
// metadata never reaches a response.
const maxProgressMessageBytes = 64

// maxProtocolMessageBytes bounds the message text of server-generated protocol
// errors that can follow after admission, including header mismatches.
const maxProtocolMessageBytes = 160

var (
	errInvalidProgressToken = errors.New("invalid progress token")
	errFrameTooLarge        = errors.New("stdio request exceeds the configured bound")
	errMissingDelimiter     = errors.New("stdio frame is missing its newline delimiter")
	errBatchUnsupported     = errors.New("JSON-RPC batches are not supported")
)

// frameKind is the admission outcome for one decoded transport frame.
type frameKind int

const (
	// frameAdmit forwards an admitted request or notification to the SDK.
	frameAdmit frameKind = iota
	// framePassThrough forwards data this layer does not interpret so the SDK
	// produces its own bounded protocol error (malformed JSON, client response).
	framePassThrough
	// frameRejectBatch rejects a JSON-RPC batch before any dispatch.
	frameRejectBatch
	// frameRejectMatching returns the exact-ID code 1001 response.
	frameRejectMatching
	// frameRejectProtocol returns an exact-ID protocol error built here.
	frameRejectProtocol
	// frameRejectOpaque rejects with no JSON-RPC response at all: HTTP 413 with
	// an empty body, or a bounded stdio diagnostic and transport close.
	frameRejectOpaque
)

// frameAdmission is the complete decision for one frame. response is the exact
// wire response for matching and protocol rejections; request is the decoded
// request when the frame was a single request or notification.
type frameAdmission struct {
	kind     frameKind
	request  *jsonrpc.Request
	response []byte
	detail   string
}

// progressTokenOf extracts the optional _meta.progressToken as an exact value.
// MCP permits only a string or an integer token; anything else is rejected by
// the product admission instead of being echoed by progress notifications.
func progressTokenOf(params json.RawMessage) (any, bool, error) {
	meta, ok := requestMetaMap(params)
	if !ok {
		return nil, false, nil
	}
	raw, present := meta[keyProgressToken]
	if !present {
		return nil, false, nil
	}
	var value any
	for _, candidate := range []json.RawMessage{raw} {
		decoder := json.NewDecoder(bytes.NewReader(candidate))
		decoder.UseNumber()
		if err := decoder.Decode(&value); err != nil {
			return nil, false, errInvalidProgressToken
		}
	}
	switch typed := value.(type) {
	case nil:
		return nil, false, nil
	case string:
		return typed, true, nil
	case json.Number:
		integer, err := typed.Int64()
		if err != nil {
			return nil, false, errInvalidProgressToken
		}
		return integer, true, nil
	default:
		return nil, false, errInvalidProgressToken
	}
}

// protocolVersionMeta returns the exact _meta.protocolVersion string when the
// request carries one.
func protocolVersionMeta(params json.RawMessage) (string, bool) {
	meta, ok := requestMetaMap(params)
	if !ok {
		return "", false
	}
	raw, present := meta[keyProtocolVersion]
	if !present {
		return "", false
	}
	var version string
	if err := json.Unmarshal(raw, &version); err != nil || version == "" {
		return "", false
	}
	return version, true
}

const (
	keyProgressToken   = "progressToken"
	keyProtocolVersion = "protocolVersion"
)

// requestMetaMap decodes params._meta without importing any SDK internal
// decoder. Anything that is not a JSON object with an object _meta yields no
// metadata; the SDK remains responsible for rejecting an invalid request.
func requestMetaMap(params json.RawMessage) (map[string]json.RawMessage, bool) {
	if len(bytes.TrimSpace(params)) == 0 {
		return nil, false
	}
	var wrapper struct {
		Meta map[string]json.RawMessage `json:"_meta"`
	}
	if err := json.Unmarshal(params, &wrapper); err != nil || wrapper.Meta == nil {
		return nil, false
	}
	return wrapper.Meta, true
}

// admitFrame performs the exact P2 envelope admission for one transport frame
// before the SDK sees it. It decodes the identifier with the same coercion the
// outgoing serializer uses, so a rejection carries the exact ID value rather
// than the raw request bytes.
func (s *Server) admitFrame(frame []byte) frameAdmission {
	trimmed := bytes.TrimSpace(frame)
	if len(trimmed) == 0 {
		return frameAdmission{kind: framePassThrough}
	}
	if trimmed[0] == '[' {
		return frameAdmission{kind: frameRejectBatch, detail: errBatchUnsupported.Error()}
	}
	message, err := jsonrpc.DecodeMessage(frame)
	if err != nil {
		return frameAdmission{kind: framePassThrough}
	}
	request, ok := message.(*jsonrpc.Request)
	if !ok || !request.IsCall() {
		// Notifications and non-request frames need no response reservation.
		if ok {
			return frameAdmission{kind: frameAdmit, request: request}
		}
		return frameAdmission{kind: framePassThrough}
	}
	token, tokenPresent, err := progressTokenOf(request.Params)
	if err != nil {
		return s.protocolReject(request.ID, jsonrpc.CodeInvalidParams, "invalid _meta.progressToken")
	}
	limit := s.limits.Output.MaxResponseBytes
	successBytes, err := s.minimumSuccessBytes(request)
	if err != nil {
		return s.matchingOrOpaque(request.ID, limit)
	}
	faultBytes, err := s.minimumFaultBytes(request.ID)
	if err != nil {
		return s.matchingOrOpaque(request.ID, limit)
	}
	protocolBytes, err := s.protocolErrorReserveBytes(request.ID)
	if err != nil {
		return s.matchingOrOpaque(request.ID, limit)
	}
	var progressBytes int64
	if tokenPresent {
		progressBytes, err = progressNotificationBytes(token)
		if err != nil {
			return s.matchingOrOpaque(request.ID, limit)
		}
	}
	if fitsLine(successBytes, limit) && fitsLine(faultBytes, limit) &&
		fitsLine(protocolBytes, limit) && fitsLine(progressBytes, limit) {
		return frameAdmission{kind: frameAdmit, request: request}
	}
	return s.matchingOrOpaque(request.ID, limit)
}

// fitsLine reports whether one complete serialized frame fits the limit. A
// zero measurement (absent progress reservation) always fits.
func fitsLine(size, limit int64) bool {
	return size <= limit
}

// matchingOrOpaque returns the canonical P2 rejection: the exact-ID code 1001
// error when it fits, otherwise an opaque transport rejection with no
// fabricated JSON-RPC response.
func (s *Server) matchingOrOpaque(id jsonrpc.ID, limit int64) frameAdmission {
	response, err := jsonrpc.EncodeMessage(&jsonrpc.Response{
		ID:    id,
		Error: &jsonrpc.Error{Code: appCodeResponseBudget, Message: "response_budget"},
	})
	if err != nil || int64(len(response)) > limit {
		return frameAdmission{kind: frameRejectOpaque, detail: "request identifier cannot fit the response budget"}
	}
	return frameAdmission{kind: frameRejectMatching, response: response}
}

// protocolReject builds one exact-ID protocol error, falling back to an opaque
// rejection when even that error cannot fit the response budget.
func (s *Server) protocolReject(id jsonrpc.ID, code int64, message string) frameAdmission {
	response, err := jsonrpc.EncodeMessage(&jsonrpc.Response{
		ID:    id,
		Error: &jsonrpc.Error{Code: code, Message: message},
	})
	if err != nil || int64(len(response)) > s.limits.Output.MaxResponseBytes {
		return frameAdmission{kind: frameRejectOpaque, detail: message}
	}
	return frameAdmission{kind: frameRejectProtocol, response: response, detail: message}
}

// encodeWireResponse serializes one exact JSON-RPC response around a tool
// result payload using the SDK encoder, which is the encoder the transports use.
func encodeWireResponse(id jsonrpc.ID, result json.RawMessage) ([]byte, error) {
	return jsonrpc.EncodeMessage(&jsonrpc.Response{ID: id, Result: result})
}

// minimumSuccessBytes measures the exact response envelope for the smallest
// meaningful success of the request method. tools/call reserves one page unit
// with maximum-width cursors and ACK so a page response can never be admitted
// with an identifier that pushes it past the budget.
func (s *Server) minimumSuccessBytes(request *jsonrpc.Request) (int64, error) {
	var result *mcp.CallToolResult
	var err error
	if request.Method == "tools/call" {
		page := contract.Page{
			PageBytes:  s.limits.Output.PageBytesDefault,
			Data:       make([]byte, s.limits.Output.PageBytesDefault),
			NextCursor: contract.Cursor(strings.Repeat("A", 192)),
			Ack:        contract.PageAck{Cursor: contract.Cursor(strings.Repeat("A", 192))},
		}
		result, err = successResult(page)
	} else {
		result, err = successResult(struct{}{})
	}
	if err != nil {
		return 0, err
	}
	payload, err := marshalWire(result)
	if err != nil {
		return 0, err
	}
	response, err := encodeWireResponse(request.ID, payload)
	if err != nil {
		return 0, err
	}
	return int64(len(response)), nil
}

// minimumFaultBytes measures the exact envelope of the adapter's bounded tool
// fault shape with the request identifier.
func (s *Server) minimumFaultBytes(id jsonrpc.ID) (int64, error) {
	payload, err := marshalWire(faultResult(&contract.Fault{Code: "response_budget"}))
	if err != nil {
		return 0, err
	}
	response, err := encodeWireResponse(id, payload)
	if err != nil {
		return 0, err
	}
	return int64(len(response)), nil
}

// protocolErrorReserveBytes measures the largest protocol error envelope the
// SDK can generate after admission for this identifier, including the header
// mismatch error and the matching 1001 error.
func (s *Server) protocolErrorReserveBytes(id jsonrpc.ID) (int64, error) {
	candidates := []*jsonrpc.Error{
		{Code: jsonrpc.CodeMethodNotFound, Message: "method not found: " + strings.Repeat("x", maxProtocolMessageBytes)},
		{Code: -32020, Message: "header mismatch: " + strings.Repeat("x", maxProtocolMessageBytes)},
		{Code: jsonrpc.CodeInvalidParams, Message: strings.Repeat("x", maxProtocolMessageBytes)},
		{Code: appCodeResponseBudget, Message: "response_budget"},
	}
	var largest int64
	for _, candidate := range candidates {
		response, err := jsonrpc.EncodeMessage(&jsonrpc.Response{ID: id, Error: candidate})
		if err != nil {
			return 0, err
		}
		if int64(len(response)) > largest {
			largest = int64(len(response))
		}
	}
	return largest, nil
}

// progressNotificationBytes measures one full bounded progress notification
// carrying the exact client token.
func progressNotificationBytes(token any) (int64, error) {
	params, err := marshalWire(&mcp.ProgressNotificationParams{
		ProgressToken: token,
		Progress:      1,
		Total:         1,
		Message:       strings.Repeat("m", maxProgressMessageBytes),
	})
	if err != nil {
		return 0, err
	}
	notification, err := jsonrpc.EncodeMessage(&jsonrpc.Request{
		Method: "notifications/progress",
		Params: params,
	})
	if err != nil {
		return 0, err
	}
	return int64(len(notification)), nil
}
