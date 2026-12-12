package mcpserver

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/4q4r/sallyport/internal/contract"
)

// envelopeReserveBytes mirrors the reserve used by the configuration and output
// layers. It covers the JSON-RPC envelope, the SDK's protocol metadata and the
// call identifier around one tool result, so the payload budget is the result
// payload alone plus this fixed reserve.
const envelopeReserveBytes = int64(4096)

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

// measureResult returns the exact wire size of one tool result in bytes.
func measureResult(result *mcp.CallToolResult) (int64, error) {
	if result == nil {
		return 0, errors.New("mcpserver: nil tool result")
	}
	data, err := marshalWire(result)
	if err != nil {
		return 0, fmt.Errorf("mcpserver: measure tool result: %w", err)
	}
	return int64(len(data)), nil
}

// fitsResponse reports whether a measured payload plus the envelope reserve
// stays inside the configured response ceiling. A wrap-around sum never fits.
func fitsResponse(payload, limit int64) bool {
	if payload < 0 || limit <= 0 || payload > math.MaxInt64-envelopeReserveBytes {
		return false
	}
	return payload+envelopeReserveBytes <= limit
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
