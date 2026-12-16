package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sync"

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

// measureMemo carries one request's exact receipt measurement from the effect
// gate to the final response check. The gate already serialized the candidate
// that becomes the tool result, so serializing the same value again in handle
// repeats the most expensive operation of the request for no new information.
//
// A memo entry is exact by construction: marshalWire is a pure function of the
// value, so two deeply equal contract values encode to the same bytes. record is
// called only after a candidate passed the gate, and payloadFor is keyed by that
// equality. Anything else falls back to a fresh measurement.
type measureMemo struct {
	mu    sync.Mutex
	gated []gatedMeasurement
}

// gatedMeasurement is one measured candidate. Gate callers pass the contract
// value by value (for example a contract.Page), so the interface holds a
// copied struct, not the caller's variable; only a slice field's header and
// backing array are shared. That copy is the safe direction: a later mutation
// of the manager's own struct makes DeepEqual miss instead of returning a
// payload that no longer describes the value, and the payload was measured
// from the copy that is stored here.
type gatedMeasurement struct {
	value   any
	payload int64
}

type measureMemoKey struct{}

// withMeasureMemo attaches an empty memo to one request context. An existing
// memo is preserved, so the owner of an outer request scope decides which
// measurements its handler may reuse.
func withMeasureMemo(ctx context.Context) context.Context {
	if measureMemoFrom(ctx) != nil {
		return ctx
	}
	return context.WithValue(ctx, measureMemoKey{}, &measureMemo{})
}

// measureMemoFrom returns the request memo, or nil when the context carries
// none, such as the identifier-free Preflight path.
func measureMemoFrom(ctx context.Context) *measureMemo {
	memo, _ := ctx.Value(measureMemoKey{}).(*measureMemo)
	return memo
}

// record stores the measured payload of a receipt candidate that passed the
// effect gate. A nil memo is a no-op so the same gate implementation serves
// paths without a request.
func (m *measureMemo) record(value any, payload int64) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.gated = append(m.gated, gatedMeasurement{value: value, payload: payload})
	m.mu.Unlock()
}

// payloadFor reports the recorded payload when value is the same value the gate
// measured. A non-match is not an error: the caller measures the response.
//
// The comparison is a full reflect.DeepEqual walk of the structured value,
// including a page's Data bytes (PageBytesDefault, 64 KiB, by default; up to
// PageBytesMax). That is O(page) per gated response. The comparison walks the
// page bytes; the measurement it replaces serializes them and expands them in
// base64, so the comparison is the cheaper of the two operations for the same
// value. The memo holds at most the handful of candidates one request gated.
func (m *measureMemo) payloadFor(value any) (int64, bool) {
	if m == nil {
		return 0, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, gated := range m.gated {
		if reflect.DeepEqual(gated.value, value) {
			return gated.payload, true
		}
	}
	return 0, false
}

// gatedCount reports how many candidates the gate recorded.
func (m *measureMemo) gatedCount() int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.gated)
}

// preflightKey identifies one measured preflight page. It is comparable by
// value — the reference, the cursor and the page size are compared field by
// field — so two different (ref, cursor, pageBytes) triples can never share a
// key.
type preflightKey struct {
	ref       contract.ResultRef
	cursor    contract.Cursor
	pageBytes int64
}

// syntheticPageCache memoizes the measured payloads of the two synthetic pages
// this adapter constructs for itself: the admission reserve page and the page
// preflight. Neither page carries a request identifier, and both are pure
// functions of their key, so a cached payload is byte-identical to a fresh
// measurement. Without the cache a page read serializes the same reserve page
// on every request, on top of the effect gate measuring the real page.
//
// Both maps are bounded. The preflight key embeds client-controlled strings, so
// that map is a least-recently-used window of syntheticCacheEntries entries: a
// hit refreshes recency and the coldest entry is the one evicted when a new
// triple arrives. Eviction is safe because a miss re-measures the same pure
// function. A key whose variable part exceeds syntheticCacheKeyCap is never
// stored and never evicts anything, and a payload is never truncated, never
// stored under a different key and never approximated.
type syntheticPageCache struct {
	mu        sync.Mutex
	admission map[int64]int64
	preflight map[preflightKey]int64
	// preflightOrder holds the resident preflight keys, coldest first. It has
	// the same length as the preflight map and no duplicates; both properties
	// are maintained under mu.
	preflightOrder []preflightKey
}

const (
	// syntheticCacheEntries bounds each map. Real sessions repeat a handful of
	// page sizes and cursors, so the cap captures the steady state without
	// letting an adversarial client grow the cache.
	syntheticCacheEntries = 16
	// syntheticCacheKeyCap bounds the variable part of one preflight key. A
	// longer reference or cursor is measured without caching.
	syntheticCacheKeyCap = 4096
)

// admissionPayload returns the cached payload for one reserved page size.
func (c *syntheticPageCache) admissionPayload(pageBytes int64) (int64, bool) {
	if c == nil {
		return 0, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	payload, ok := c.admission[pageBytes]
	return payload, ok
}

// recordAdmission caches one measured admission payload. A full map keeps what
// it has; the next measurement is simply not cached.
func (c *syntheticPageCache) recordAdmission(pageBytes, payload int64) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.admission == nil {
		c.admission = make(map[int64]int64, syntheticCacheEntries)
	}
	if _, exists := c.admission[pageBytes]; exists || len(c.admission) >= syntheticCacheEntries {
		return
	}
	c.admission[pageBytes] = payload
}

// preflightPayload returns the cached payload for one preflight page key and
// marks that key as the most recently used entry of the window.
func (c *syntheticPageCache) preflightPayload(key preflightKey) (int64, bool) {
	if c == nil {
		return 0, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	payload, ok := c.preflight[key]
	if !ok {
		return 0, false
	}
	c.touchPreflightLocked(key)
	return payload, true
}

// touchPreflightLocked moves one resident key to the back of preflightOrder,
// the most recently used end. The caller holds c.mu.
func (c *syntheticPageCache) touchPreflightLocked(key preflightKey) {
	for i, resident := range c.preflightOrder {
		if resident != key {
			continue
		}
		copy(c.preflightOrder[i:], c.preflightOrder[i+1:])
		c.preflightOrder[len(c.preflightOrder)-1] = key
		return
	}
}

// recordPreflight caches one measured preflight payload in the bounded
// least-recently-used window. Re-recording a resident key only refreshes its
// recency: the measurement is a pure function of the same key, so the stored
// payload already equals the new one. A new key on a full window first evicts
// the coldest entry from the map and from the order together, so the window
// holds exactly syntheticCacheEntries entries and never grows with the keys an
// adversarial client sends.
func (c *syntheticPageCache) recordPreflight(key preflightKey, payload int64) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.preflight == nil {
		c.preflight = make(map[preflightKey]int64, syntheticCacheEntries)
	}
	if _, exists := c.preflight[key]; exists {
		c.touchPreflightLocked(key)
		return
	}
	if len(c.preflight) >= syntheticCacheEntries {
		coldest := c.preflightOrder[0]
		delete(c.preflight, coldest)
		copy(c.preflightOrder, c.preflightOrder[1:])
		c.preflightOrder = c.preflightOrder[:len(c.preflightOrder)-1]
	}
	c.preflight[key] = payload
	c.preflightOrder = append(c.preflightOrder, key)
}

// preflightPageKey builds the cache key of one preflight page. The key is a
// comparable value, so two different (ref, cursor, pageBytes) triples can never
// produce the same key. A key whose variable part exceeds the cap is reported
// uncacheable rather than folded.
func preflightPageKey(ref contract.ResultRef, cursor contract.Cursor, pageBytes int64) (preflightKey, bool) {
	if len(ref)+len(cursor) > syntheticCacheKeyCap {
		return preflightKey{}, false
	}
	return preflightKey{ref: ref, cursor: cursor, pageBytes: pageBytes}, true
}
