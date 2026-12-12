package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/4q4r/sallyport/internal/contract"
)

// envelopeReserveBytes is the conservative fixed reserve used only when a
// measurement has no exact request identifier to account for (the exported
// Preflight predicate and defensive fallbacks). Request paths measure the exact
// identifier envelope instead.
const envelopeReserveBytes = int64(4096)

// resultTypeSuffixBytes is the exact byte increase that the SDK's 2026-07-28
// annotateResultType adds to a complete result payload: the comma and the
// resultType member it appends after the last field. The adapter measures the
// result before the SDK sees it, so the annotation must be accounted for here.
var resultTypeSuffixBytes = int64(len(`,"resultType":"complete"`))

// marshalWire mirrors the SDK's jsonrpc2 encoding exactly: standard library
// JSON with HTML escaping disabled and no trailing newline. Budget arithmetic
// must use the same encoder the transport uses, or a result that measures
// inside the limit could still exceed the wire budget.
func marshalWire(value any) ([]byte, error) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// annotateResult stamps the SDK serverInfo metadata the SDK itself would add
// after the handler returns. Setting it here keeps the measured payload
// byte-identical to the frame the transport actually writes.
func (s *Server) annotateResult(result *mcp.CallToolResult) {
	if result == nil || s.impl == nil {
		return
	}
	meta := result.GetMeta()
	if meta == nil {
		meta = map[string]any{}
	}
	if _, ok := meta[mcp.MetaKeyServerInfo]; ok {
		return
	}
	meta[mcp.MetaKeyServerInfo] = s.impl
	result.SetMeta(meta)
}

// measureResult returns the exact wire size of one annotated tool result,
// including the SDK's resultType annotation.
func (s *Server) measureResult(result *mcp.CallToolResult) (int64, error) {
	if result == nil {
		return 0, errors.New("mcpserver: nil tool result")
	}
	s.annotateResult(result)
	data, err := marshalWire(result)
	if err != nil {
		return 0, fmt.Errorf("mcpserver: measure tool result: %w", err)
	}
	return int64(len(data)) + resultTypeSuffixBytes, nil
}

// fitsResponse reports whether a measured payload plus the conservative
// envelope reserve stays inside the configured response ceiling. It is the
// identifier-free gate; request paths use fitsWire with the exact envelope.
func fitsResponse(payload, limit int64) bool {
	return fitsWire(payload, envelopeReserveBytes, limit)
}

// fitsWire reports whether a measured payload plus the exact envelope of the
// current response stays inside the configured response ceiling. A wrap-around
// sum never fits.
func fitsWire(payload, envelope, limit int64) bool {
	if payload < 0 || envelope < 0 || limit <= 0 || envelope > limit {
		return false
	}
	return payload <= limit-envelope
}

// responseEnvelopeBytes measures the exact JSON-RPC envelope cost of one
// response identifier: the bytes the encoded identifier adds around any result
// payload. It reports false when the request carries no valid identifier, where
// the conservative fixed reserve applies.
func responseEnvelopeBytes(id jsonrpc.ID) (int64, bool) {
	if !id.IsValid() {
		return envelopeReserveBytes, false
	}
	wire, err := encodeWireResponse(id, json.RawMessage("0"))
	if err != nil || len(wire) < 2 {
		return envelopeReserveBytes, false
	}
	return int64(len(wire)) - 1, true
}

// envelopeContextKey carries the exact response envelope of the current
// request so every receipt gate, the page preflight and the final measurement
// all account for the same wire.
type envelopeContextKey struct{}

// withResponseEnvelope attaches the exact envelope of the current request.
func withResponseEnvelope(ctx context.Context, envelope int64) context.Context {
	return context.WithValue(ctx, envelopeContextKey{}, envelope)
}

// responseEnvelope returns the exact envelope attached to the request, or the
// conservative fixed reserve when a caller has no request identifier.
func responseEnvelope(ctx context.Context) int64 {
	if envelope, ok := ctx.Value(envelopeContextKey{}).(int64); ok && envelope >= 0 {
		return envelope
	}
	return envelopeReserveBytes
}

// successResult is the single success shape of the adapter: the typed public
// projection as structured content, the same projection duplicated as bounded
// JSON text, and ordered inline images where the DTO carries them. No other
// success representation exists.
//
// Image bytes travel exactly once, in the typed mcp.ImageContent blocks. The
// structured value and the duplicated JSON text carry the image descriptor
// (kind, MIME, text) with the payload omitted, which the frozen schema allows:
// InlineBlock requires only kind and mime, and data is optional.
func successResult(value any) (*mcp.CallToolResult, error) {
	if value == nil {
		return nil, errors.New("mcpserver: nil success value")
	}
	projected := value
	var images []mcp.Content
	if reply, ok := value.(contract.RDPReply); ok {
		projected = projectReply(reply)
		var err error
		images, err = inlineImages(reply)
		if err != nil {
			return nil, err
		}
	}
	structured, err := json.Marshal(projected)
	if err != nil {
		return nil, fmt.Errorf("mcpserver: marshal success value: %w", err)
	}
	result := &mcp.CallToolResult{
		StructuredContent: projected,
		Content:           []mcp.Content{&mcp.TextContent{Text: string(structured)}},
	}
	result.Content = append(result.Content, images...)
	return result, nil
}

// projectReply removes only image payloads from the structured projection.
// Non-image blocks keep every field, so a binary or text block whose bytes are
// not emitted as MCP content never loses its data.
func projectReply(reply contract.RDPReply) contract.RDPReply {
	if len(reply.Inline) == 0 {
		return reply
	}
	projected := reply
	projected.Inline = make([]contract.InlineBlock, len(reply.Inline))
	copy(projected.Inline, reply.Inline)
	for i := range projected.Inline {
		if projected.Inline[i].Kind == contract.BlockKind("image") {
			projected.Inline[i].Data = nil
		}
	}
	return projected
}

// inlineImages converts only image blocks into typed image content, preserving
// their original order. Text and binary blocks stay in the structured and text
// JSON; page fragments never become images because they are descriptors.
func inlineImages(reply contract.RDPReply) ([]mcp.Content, error) {
	var images []mcp.Content
	for i, block := range reply.Inline {
		if block.Kind != contract.BlockKind("image") {
			continue
		}
		if block.MIME == "" || len(block.MIME) < 6 || block.MIME[:6] != "image/" {
			return nil, fmt.Errorf("mcpserver: inline block %d claims an image kind with MIME %q", i, block.MIME)
		}
		if len(block.Data) == 0 {
			return nil, fmt.Errorf("mcpserver: inline image block %d has no data", i)
		}
		images = append(images, &mcp.ImageContent{MIMEType: block.MIME, Data: block.Data})
	}
	return images, nil
}

// faultResult is the single failure shape: bounded JSON text carrying the
// sanitized fault, isError set, and no structured success value. The fault's
// MarshalJSON applies the canonical message/field/reference allowlist.
func faultResult(fault *contract.Fault) *mcp.CallToolResult {
	if fault == nil {
		fault = &contract.Fault{Code: "invalid_argument"}
	}
	payload, err := marshalWire(fault)
	if err != nil {
		fallback := &contract.Fault{Code: "invalid_argument"}
		payload, _ = marshalWire(fallback)
	}
	return &mcp.CallToolResult{
		IsError: true,
		Content: []mcp.Content{&mcp.TextContent{Text: string(payload)}},
	}
}
