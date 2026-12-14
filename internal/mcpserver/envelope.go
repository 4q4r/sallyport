package mcpserver

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/4q4r/sallyport/internal/contract"
)

// minimumResponseBudgetBytes is the smallest response budget that can carry the
// canonical exact-identifier rejection of this package. A budget below it
// cannot answer any call, so construction rejects it.
var minimumResponseBudgetBytes = func() int64 {
	id, err := jsonrpc.MakeID("0")
	if err != nil {
		return envelopeReserveBytes
	}
	response, err := jsonrpc.EncodeMessage(&jsonrpc.Response{
		ID:    id,
		Error: &jsonrpc.Error{Code: appCodeResponseBudget, Message: "response_budget"},
	})
	if err != nil {
		return envelopeReserveBytes
	}
	return int64(len(response))
}()

// appCodeResponseBudget is the product application error code used when an
// admitted request cannot be answered inside the response budget. It sits
// outside the JSON-RPC reserved range; it is not an MCP-standard code.
const appCodeResponseBudget = 1001

// maxProgressMessageBytes bounds the progress message the adapter itself can
// emit. It is used only to size the progress reservation; arbitrary client
// metadata never reaches a response.
const maxProgressMessageBytes = 64

// maxJSONRPCMethodBytes bounds the JSON-RPC method string at admission. The SDK
// embeds an unsupported method with %q in a plain-text http.Error for
// non-call frames, so the bound is what keeps that body small; every MCP
// method name is far shorter. Notifications are capped too because the SDK
// validates them as well.
const maxJSONRPCMethodBytes = 256

// maxJSONRPCVersionTagBytes bounds the raw width of the jsonrpc version-tag
// value the SDK embeds with %q in its plain-text malformed-payload error. A
// valid tag is 5 bytes ("2.0"); the bound only rejects tags far outside any
// real encoding, and a frame whose tag is short still reaches the SDK
// unchanged.
const maxJSONRPCVersionTagBytes = 64

var (
	errInvalidProgressToken = errors.New("invalid progress token")
	errFrameTooLarge        = errors.New("stdio request exceeds the configured bound")
	errMissingDelimiter     = errors.New("stdio frame is missing its newline delimiter")
	errBatchUnsupported     = errors.New("JSON-RPC batches are not supported")
)

// batchRejectionWire is the canonical JSON-RPC invalid-request response for a
// batch: a null identifier, code -32600 and no batch array echo.
var batchRejectionWire = []byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"invalid request"}}`)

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

const keyProgressToken = "progressToken"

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

// jsonrpcVersionTagWithinBound reports whether the raw jsonrpc version-tag
// value in frame is within the admission bound. Frames that do not unmarshal
// as a JSON object are left to the SDK: its syntax and type errors quote at
// most a single character, never a long payload string.
func jsonrpcVersionTagWithinBound(frame []byte) bool {
	var envelope struct {
		VersionTag json.RawMessage `json:"jsonrpc"`
	}
	if json.Unmarshal(frame, &envelope) != nil {
		return true
	}
	return len(envelope.VersionTag) <= maxJSONRPCVersionTagBytes
}

// admitFrame performs the exact P2 envelope admission for one transport frame
// before the SDK sees it. It decodes the identifier with the same coercion the
// outgoing serializer uses, so a rejection carries the exact ID value rather
// than the raw request bytes.
func (s *Server) admitFrame(frame []byte) frameAdmission {
	return s.admitFrameWithReserve(frame, 0)
}

// admitFrameWithReserve adds one transport-specific reserve measured from the
// admitted header values. The HTTP layer uses it to prove the SDK's -32020
// header-mismatch error, which echoes those values, still fits the budget.
func (s *Server) admitFrameWithReserve(frame []byte, extraReserve int64) frameAdmission {
	return s.admitFrameWithEcho(frame, extraReserve)
}

// admitFrameWithEcho performs admission with an extra reserve for values the
// transport lets the SDK echo into a post-admission protocol error (the MCP
// protocol headers of a Streamable HTTP request). headerEcho is the sum of the
// admitted header names and values; zero for stdio.
func (s *Server) admitFrameWithEcho(frame []byte, headerEcho int64) frameAdmission {
	trimmed := bytes.TrimSpace(frame)
	if len(trimmed) == 0 {
		return frameAdmission{kind: framePassThrough}
	}
	if trimmed[0] == '[' {
		return frameAdmission{kind: frameRejectBatch, response: batchRejectionWire, detail: errBatchUnsupported.Error()}
	}
	message, err := jsonrpc.DecodeMessage(frame)
	if err != nil {
		if !jsonrpcVersionTagWithinBound(frame) {
			return frameAdmission{kind: frameRejectOpaque, detail: "jsonrpc version tag exceeds the admit cap"}
		}
		return frameAdmission{kind: framePassThrough}
	}
	request, ok := message.(*jsonrpc.Request)
	if !ok {
		return frameAdmission{kind: framePassThrough}
	}
	if len(request.Method) > maxJSONRPCMethodBytes {
		return frameAdmission{kind: frameRejectOpaque, detail: "jsonrpc method exceeds the admit cap"}
	}
	if !request.IsCall() {
		// Notifications still reach the SDK's header validation, which writes a
		// -32020 body echoing admitted header and _meta values even though a
		// notification has no identifier to answer. Reserve that body; when it
		// cannot fit, the only bounded rejection is opaque.
		if headerEcho > 0 {
			protocolBytes, err := s.protocolErrorReserveBytes(request, headerEcho, protocolMetaEcho(request.Params))
			if err != nil || !fitsLine(protocolBytes, s.limits.Output.MaxResponseBytes) {
				return frameAdmission{kind: frameRejectOpaque, detail: "notification protocol error cannot fit the response budget"}
			}
		}
		return frameAdmission{kind: frameAdmit, request: request}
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
	var metaEcho int64
	if headerEcho > 0 {
		// Only the HTTP transport admits protocol-header echoes, and only its
		// SDK path echoes _meta.protocolVersion in the same mismatch error.
		metaEcho = protocolMetaEcho(request.Params)
	}
	protocolBytes, err := s.protocolErrorReserveBytes(request, headerEcho, metaEcho)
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

// successWireBytes returns the exact wire size of one result response for the
// request identifier, including the SDK resultType annotation.
func (s *Server) successWireBytes(id jsonrpc.ID, result *mcp.CallToolResult) (int64, error) {
	payload, err := s.measureResult(result)
	if err != nil {
		return 0, err
	}
	return wireBytesFor(id, payload), nil
}

// wireBytesFor adds the exact envelope cost of one response identifier to a
// measured result payload.
func wireBytesFor(id jsonrpc.ID, payload int64) int64 {
	envelope, exact := responseEnvelopeBytes(id)
	if !exact {
		envelope = envelopeReserveBytes
	}
	return payload + envelope
}

// catalogueWireBytes returns the exact wire size of the tools/list response for
// one request identifier, including the SDK resultType annotation.
func (s *Server) catalogueWireBytes(id jsonrpc.ID) (int64, error) {
	envelope, exact := responseEnvelopeBytes(id)
	if !exact {
		envelope = envelopeReserveBytes
	}
	return int64(len(s.cataloguePayload)) + resultTypeSuffixBytes + envelope, nil
}

// successfulPageBytes returns the page size a tools/call can actually return.
// A page-reading tool reserves the exact requested page_bytes when it is a
// valid value inside the configured maximum; every other call keeps the
// default-sized page reserve.
func (s *Server) successfulPageBytes(request *jsonrpc.Request) int64 {
	if request.Method != "tools/call" {
		return s.limits.Output.PageBytesDefault
	}
	var params struct {
		Name      string                     `json:"name"`
		Arguments map[string]json.RawMessage `json:"arguments"`
	}
	if len(bytes.TrimSpace(request.Params)) == 0 || json.Unmarshal(request.Params, &params) != nil {
		return s.limits.Output.PageBytesDefault
	}
	switch params.Name {
	case "ssh_output_read", "rdp_output_read":
	default:
		return s.limits.Output.PageBytesDefault
	}
	raw, ok := params.Arguments["page_bytes"]
	if !ok {
		return s.limits.Output.PageBytesDefault
	}
	var requested int64
	if json.Unmarshal(raw, &requested) != nil {
		// An invalid value cannot produce a page success; the default page
		// reserve still covers the bounded fault that dispatch returns.
		return s.limits.Output.PageBytesDefault
	}
	if requested <= 0 || requested > s.limits.Output.PageBytesMax {
		return s.limits.Output.PageBytesDefault
	}
	return requested
}

// minimumSuccessBytes measures the exact response envelope for the smallest
// meaningful success of the request method. A tools/list response reserves the
// measured catalogue, and a page-reading call reserves the page size the
// request actually asks for with the exact identifier.
func (s *Server) minimumSuccessBytes(request *jsonrpc.Request) (int64, error) {
	if request.Method == "tools/list" {
		return s.catalogueWireBytes(request.ID)
	}
	var payload int64
	var err error
	if request.Method == "tools/call" {
		payload, err = s.minimumPagePayload(s.successfulPageBytes(request))
	} else {
		var result *mcp.CallToolResult
		result, err = successResult(struct{}{})
		if err == nil {
			payload, err = s.measureResult(result)
		}
	}
	if err != nil {
		return 0, err
	}
	return wireBytesFor(request.ID, payload), nil
}

// minimumPagePayload returns the measured payload of the synthetic page the
// admission reserve uses for a tools/call. The page depends only on pageBytes,
// so each size is measured once per server instead of once per request.
func (s *Server) minimumPagePayload(pageBytes int64) (int64, error) {
	if payload, ok := s.synthetic.admissionPayload(pageBytes); ok {
		return payload, nil
	}
	page := contract.Page{
		PageBytes:  pageBytes,
		Data:       make([]byte, pageBytes),
		NextCursor: contract.Cursor(strings.Repeat("A", 192)),
		Ack:        contract.PageAck{Cursor: contract.Cursor(strings.Repeat("A", 192))},
	}
	result, err := successResult(page)
	if err != nil {
		return 0, err
	}
	payload, err := s.measureResult(result)
	if err != nil {
		return 0, err
	}
	s.synthetic.recordAdmission(pageBytes, payload)
	return payload, nil
}

// minimumFaultBytes measures the exact envelope of the adapter's bounded tool
// fault shape with the request identifier, annotations included.
func (s *Server) minimumFaultBytes(id jsonrpc.ID) (int64, error) {
	return s.successWireBytes(id, faultResult(&contract.Fault{Code: "response_budget"}))
}

// protocolEchoMessageMarginBytes covers the SDK's fixed message text around one
// echoed value in its -32020 errors. The widest such skeleton is the
// protocol-version mismatch (96 bytes including both empty quoted values); the
// smallest generic candidate reserved below is "invalid params" (14 bytes), so
// 128 bytes covers that delta and leaves slack for the %q quote marks and
// server-supplied header names.
const protocolEchoMessageMarginBytes = 128

// protocolMetaEcho measures the bytes the SDK adds when it renders
// _meta.protocolVersion with %q inside its -32020 header-mismatch error. The
// value comes from the request body, so only the transport whose SDK path can
// emit that error reserves it.
func protocolMetaEcho(params json.RawMessage) int64 {
	meta, ok := requestMetaMap(params)
	if !ok {
		return 0
	}
	raw, present := meta[mcp.MetaKeyProtocolVersion]
	if !present {
		return 0
	}
	var value string
	if json.Unmarshal(raw, &value) != nil || value == "" {
		return 0
	}
	return jsonEscapedLen(strconv.Quote(value)) + protocolEchoMessageMarginBytes
}

// protocolErrorReserveBytes measures the largest protocol error envelope the
// SDK can generate after admission for this request. The candidates echo the
// admitted method, tool name and resource URI verbatim, so a fixed synthetic
// message would under-count them. extraEcho and metaEcho carry the measured
// JSON-escape width of the transport values the SDK echoes separately.
func (s *Server) protocolErrorReserveBytes(request *jsonrpc.Request, extraEcho, metaEcho int64) (int64, error) {
	candidates := []*jsonrpc.Error{
		{Code: jsonrpc.CodeMethodNotFound, Message: `method not found: "` + request.Method + `"`},
		{Code: jsonrpc.CodeInvalidParams, Message: "invalid params"},
		{Code: appCodeResponseBudget, Message: "response_budget"},
	}
	params := namedParams(request.Params)
	switch request.Method {
	case "tools/call":
		if name, ok := params["name"]; ok {
			candidates = append(candidates, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: `unknown tool "` + name + `"`})
		}
	case "prompts/get":
		if name, ok := params["name"]; ok {
			candidates = append(candidates, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: `unknown prompt "` + name + `"`})
		}
	case "resources/read":
		if uri, ok := params["uri"]; ok {
			data, err := json.Marshal(struct {
				URI string `json:"uri"`
			}{URI: uri})
			if err != nil {
				return 0, err
			}
			candidates = append(candidates, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "Resource not found", Data: data})
		}
	}
	var largest int64
	for _, candidate := range candidates {
		response, err := jsonrpc.EncodeMessage(&jsonrpc.Response{ID: request.ID, Error: candidate})
		if err != nil {
			return 0, err
		}
		if int64(len(response)) > largest {
			largest = int64(len(response))
		}
	}
	if largest > 0 {
		largest += extraEcho + metaEcho
	}
	return largest, nil
}

// namedParams decodes the top-level string members of one request's params.
func namedParams(raw json.RawMessage) map[string]string {
	out := map[string]string{}
	if len(bytes.TrimSpace(raw)) == 0 {
		return out
	}
	var params map[string]json.RawMessage
	if json.Unmarshal(raw, &params) != nil {
		return out
	}
	for key, value := range params {
		var text string
		if json.Unmarshal(value, &text) == nil {
			out[key] = text
		}
	}
	return out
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
