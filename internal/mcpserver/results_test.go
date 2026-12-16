package mcpserver

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/4q4r/sallyport/internal/config"
	"github.com/4q4r/sallyport/internal/contract"
)

// measureResultForTest measures one result exactly as the request path does:
// with the SDK serverInfo annotation and the resultType suffix included.
func measureResultForTest(t *testing.T, result *mcp.CallToolResult) (int64, error) {
	t.Helper()
	server := &Server{impl: &mcp.Implementation{Name: "sallyport", Version: "test"}}
	return server.measureResult(result)
}

func TestSuccessResultIsStructuredPlusDuplicatedText(t *testing.T) {
	reply := testReply()
	result, err := successResult(reply)
	if err != nil {
		t.Fatalf("success result: %v", err)
	}
	if result.IsError {
		t.Fatal("success result is marked as an error")
	}
	structured, ok := result.StructuredContent.(contract.RDPReply)
	if !ok {
		t.Fatalf("structured content is %T, want contract.RDPReply", result.StructuredContent)
	}
	if len(structured.Inline) != 1 || structured.Inline[0].Text != "ok" {
		t.Fatalf("structured content lost inline data: %#v", structured)
	}
	if len(result.Content) != 1 {
		t.Fatalf("success result has %d content items, want 1 text item", len(result.Content))
	}
	text, ok := result.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("duplicated content is %T, want text", result.Content[0])
	}
	want, err := json.Marshal(reply)
	if err != nil {
		t.Fatalf("marshal reply: %v", err)
	}
	if text.Text != string(want) {
		t.Fatalf("duplicated text drifted:\n got %s\nwant %s", text.Text, want)
	}
}

func TestSuccessResultPreservesOrderedImages(t *testing.T) {
	reply := contract.RDPReply{Inline: []contract.InlineBlock{
		{Kind: contract.BlockKind("text"), Text: "before", MIME: "text/plain"},
		{Kind: contract.BlockKind("image"), Data: []byte("first"), MIME: "image/png"},
		{Kind: contract.BlockKind("binary"), Data: []byte("blob"), MIME: "application/octet-stream"},
		{Kind: contract.BlockKind("image"), Data: []byte("second"), MIME: "image/gif"},
	}}
	result, err := successResult(reply)
	if err != nil {
		t.Fatalf("success result: %v", err)
	}
	if len(result.Content) != 3 {
		t.Fatalf("result has %d content items, want one text plus two images", len(result.Content))
	}
	var images []*mcp.ImageContent
	for _, item := range result.Content {
		if image, ok := item.(*mcp.ImageContent); ok {
			images = append(images, image)
		}
	}
	if len(images) != 2 {
		t.Fatalf("result carries %d images, want 2", len(images))
	}
	if images[0].MIMEType != "image/png" || images[1].MIMEType != "image/gif" {
		t.Fatalf("image order changed: %q then %q", images[0].MIMEType, images[1].MIMEType)
	}
	if got, want := string(images[0].Data), "first"; got != want {
		t.Fatalf("first image data is %q, want raw bytes %q", got, want)
	}
	structured, ok := result.StructuredContent.(contract.RDPReply)
	if !ok {
		t.Fatalf("structured content is %T, want contract.RDPReply", result.StructuredContent)
	}
	if len(structured.Inline) != 4 {
		t.Fatalf("structured inline blocks = %d, want 4", len(structured.Inline))
	}
	if structured.Inline[1].Data != nil || structured.Inline[3].Data != nil {
		t.Fatalf("structured projection kept image bytes: %#v", structured.Inline)
	}
	if got, want := string(structured.Inline[2].Data), "blob"; got != want {
		t.Fatalf("non-image block data is %q, want %q", got, want)
	}
	text := result.Content[0].(*mcp.TextContent).Text
	if strings.Contains(text, base64.StdEncoding.EncodeToString([]byte("first"))) {
		t.Fatal("duplicated JSON text kept an image payload")
	}
	if !strings.Contains(text, base64.StdEncoding.EncodeToString([]byte("blob"))) {
		t.Fatal("duplicated JSON text dropped a non-image payload")
	}
}

// TestInlineImageBytesAreDeliveredExactlyOnce pins the single-copy result
// shape: one base64 copy in the typed image content and none in the structured
// value or the duplicated JSON text.
func TestInlineImageBytesAreDeliveredExactlyOnce(t *testing.T) {
	payload := []byte("unique-image-payload")
	encoded := base64.StdEncoding.EncodeToString(payload)
	reply := contract.RDPReply{Inline: []contract.InlineBlock{
		{Kind: contract.BlockKind("text"), Text: "caption", MIME: "text/plain"},
		{Kind: contract.BlockKind("image"), Data: payload, MIME: "image/png"},
		{Kind: contract.BlockKind("binary"), Data: []byte("keep-me"), MIME: "application/octet-stream"},
	}}
	result, err := successResult(reply)
	if err != nil {
		t.Fatalf("success result: %v", err)
	}
	structured, ok := result.StructuredContent.(contract.RDPReply)
	if !ok {
		t.Fatalf("structured content is %T, want contract.RDPReply", result.StructuredContent)
	}
	if len(structured.Inline) != 3 {
		t.Fatalf("structured inline blocks = %d, want 3", len(structured.Inline))
	}
	if got := structured.Inline[1]; got.Kind != contract.BlockKind("image") || got.MIME != "image/png" || got.Data != nil {
		t.Fatalf("structured image descriptor = %#v, want kind/mime without data", got)
	}
	if got, want := string(structured.Inline[2].Data), "keep-me"; got != want {
		t.Fatalf("structured non-image data = %q, want %q", got, want)
	}
	text := result.Content[0].(*mcp.TextContent).Text
	if strings.Contains(text, encoded) {
		t.Fatal("duplicated JSON text kept the image payload")
	}
	raw, err := marshalWire(result)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if got := strings.Count(string(raw), encoded); got != 1 {
		t.Fatalf("image payload appears %d times on the wire, want exactly 1: %s", got, raw)
	}
	if !strings.Contains(string(raw), `"kind":"image"`) || !strings.Contains(string(raw), `"mime":"image/png"`) {
		t.Fatalf("wire lost the image descriptor: %s", raw)
	}
}

// TestInlineImagesAreBase64EncodedExactlyOnce pins the released SDK contract:
// mcp.ImageContent.Data holds raw image bytes and the SDK base64-encodes them
// once when marshaling. Pre-encoding here would double-encode the wire value.
func TestInlineImagesAreBase64EncodedExactlyOnce(t *testing.T) {
	reply := contract.RDPReply{Inline: []contract.InlineBlock{
		{Kind: contract.BlockKind("image"), Data: []byte("first"), MIME: "image/png"},
	}}
	result, err := successResult(reply)
	if err != nil {
		t.Fatalf("success result: %v", err)
	}
	raw, err := marshalWire(result)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(raw), `"data":"Zmlyc3Q="`) {
		t.Fatalf("wire image data is not single-base64 encoded: %s", raw)
	}
	if got := strings.Count(string(raw), "Zmlyc3Q="); got != 1 {
		t.Fatalf("wire image data appears %d times, want exactly 1: %s", got, raw)
	}
	if strings.Contains(string(raw), "Wm1seWMzUT0=") {
		t.Fatal("wire image data is double-base64 encoded")
	}
}

// TestMeasureResultUsesTheSingleCopyShape proves the budget arithmetic sees the
// same result the transport sends, not a pre-projection shape.
func TestMeasureResultUsesTheSingleCopyShape(t *testing.T) {
	reply := contract.RDPReply{Inline: []contract.InlineBlock{
		{Kind: contract.BlockKind("image"), Data: []byte(strings.Repeat("x", 1024)), MIME: "image/png"},
	}}
	result, err := successResult(reply)
	if err != nil {
		t.Fatalf("success result: %v", err)
	}
	measured, err := measureResultForTest(t, result)
	if err != nil {
		t.Fatalf("measure: %v", err)
	}
	raw, err := marshalWire(result)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if measured != int64(len(raw))+resultTypeSuffixBytes {
		t.Fatalf("measured %d bytes, encoded %d bytes plus %d resultType bytes", measured, len(raw), resultTypeSuffixBytes)
	}
	// One base64 copy of 1024 bytes is about 1368 bytes; a triplicated shape
	// would add roughly 2x more.
	if measured > 4096 {
		t.Fatalf("single-copy result measured %d bytes, want well under 4096", measured)
	}
}

func TestSuccessResultRejectsUnusableInlineImages(t *testing.T) {
	cases := map[string]contract.RDPReply{
		"wrong mime": {Inline: []contract.InlineBlock{{Kind: contract.BlockKind("image"), Data: []byte("x"), MIME: "text/plain"}}},
		"no data":    {Inline: []contract.InlineBlock{{Kind: contract.BlockKind("image"), MIME: "image/png"}}},
		"no mime":    {Inline: []contract.InlineBlock{{Kind: contract.BlockKind("image"), Data: []byte("x")}}},
	}
	for name, reply := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := successResult(reply); err == nil {
				t.Fatal("unusable inline image was serialized")
			}
		})
	}
}

func TestFaultResultIsBoundedAndTyped(t *testing.T) {
	fault := &contract.Fault{Code: "invalid_argument", Field: "page_bytes", Message: "raw producer detail must not leak", Reference: strings.Repeat("z", 40)}
	result := faultResult(fault)
	if !result.IsError {
		t.Fatal("fault result is not marked as an error")
	}
	if result.StructuredContent != nil {
		t.Fatalf("fault result carries structured success content: %#v", result.StructuredContent)
	}
	if len(result.Content) != 1 {
		t.Fatalf("fault result has %d content items, want 1", len(result.Content))
	}
	text, ok := result.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("fault content is %T, want text", result.Content[0])
	}
	var decoded contract.Fault
	if err := json.Unmarshal([]byte(text.Text), &decoded); err != nil {
		t.Fatalf("fault text is not a fault JSON object: %v", err)
	}
	if decoded.Code != "invalid_argument" {
		t.Fatalf("fault code is %q, want invalid_argument", decoded.Code)
	}
	if strings.Contains(text.Text, "raw producer detail") {
		t.Fatal("fault text leaked the producer message")
	}
	if decoded.Reference != "" {
		t.Fatal("fault text kept a non-handle reference")
	}
	if !strings.Contains(text.Text, "recovery") {
		t.Fatalf("invalid_argument fault has no recovery guidance: %s", text.Text)
	}
}

func TestFaultResultCollapsesUnknownCodes(t *testing.T) {
	result := faultResult(&contract.Fault{Code: contract.ErrorCode("made_up")})
	text := result.Content[0].(*mcp.TextContent).Text
	var decoded contract.Fault
	if err := json.Unmarshal([]byte(text), &decoded); err != nil {
		t.Fatalf("fault text: %v", err)
	}
	if decoded.Code != "invalid_argument" {
		t.Fatalf("unknown code collapsed to %q, want invalid_argument", decoded.Code)
	}
}

func TestMeasureResultMatchesWireEncoding(t *testing.T) {
	reply := testReply()
	result, err := successResult(reply)
	if err != nil {
		t.Fatalf("success result: %v", err)
	}
	measured, err := measureResultForTest(t, result)
	if err != nil {
		t.Fatalf("measure: %v", err)
	}
	raw, err := marshalWire(result)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if measured != int64(len(raw))+resultTypeSuffixBytes {
		t.Fatalf("measured %d bytes, encoded %d bytes plus %d resultType bytes", measured, len(raw), resultTypeSuffixBytes)
	}
	if strings.Contains(string(raw), "\\u003c") {
		t.Fatal("wire encoding HTML-escaped the payload")
	}
	if _, err := measureResultForTest(t, nil); err == nil {
		t.Fatal("nil result was measured")
	}
}

func TestFitsResponseBoundary(t *testing.T) {
	limit := int64(8192)
	if !fitsResponse(limit-envelopeReserveBytes, limit) {
		t.Fatal("exact-fit payload was rejected")
	}
	if fitsResponse(limit-envelopeReserveBytes+1, limit) {
		t.Fatal("payload beyond the reserve was accepted")
	}
	if fitsResponse(-1, limit) || fitsResponse(1, 0) {
		t.Fatal("invalid budget arithmetic was accepted")
	}
	if fitsResponse(int64(^uint64(0)>>1), limit) {
		t.Fatal("overflowing payload was accepted")
	}
}

// TestBackendFitTargetFitsTheMeasuredBudget cross-checks the conservative
// backend target pinned in internal/rdp (imagefit.go) with the adapter's
// authoritative measurement. The budget is loaded from the documented
// no-override configuration fixture, so the check follows the shipped
// max_response_bytes instead of pinning a stale copy. The backend reserves
// 64 KiB of the response budget for the reply envelope and gives the image
// the remaining three quarters as binary bytes; a single-copy result at that
// limit must measure inside the public budget with a realistic caption
// attached.
func TestBackendFitTargetFitsTheMeasuredBudget(t *testing.T) {
	snap, err := config.Load("../../testdata/config/minimal.toml")
	if err != nil {
		t.Fatalf("load shipped defaults: %v", err)
	}
	maxResponseBytes := snap.Limits().Output.MaxResponseBytes
	const envelopeReserve = 64 << 10
	imageBytes := (maxResponseBytes - envelopeReserve) * 3 / 4
	reply := contract.RDPReply{Inline: []contract.InlineBlock{
		{Kind: contract.BlockKind("image"), Data: bytes.Repeat([]byte{0xa5}, int(imageBytes)), MIME: "image/jpeg"},
		{Kind: contract.BlockKind("text"), Text: strings.Repeat("element - center (100,200)\n", 160), MIME: "text/plain"},
	}}
	result, err := successResult(reply)
	if err != nil {
		t.Fatalf("success result: %v", err)
	}
	measured, err := measureResultForTest(t, result)
	if err != nil {
		t.Fatalf("measure: %v", err)
	}
	if measured > maxResponseBytes {
		t.Fatalf("backend target measured %d bytes, budget %d", measured, maxResponseBytes)
	}
}

// TestWorstCaseInlineReplyFitsTheValidatedBudget pins the three-copy inline
// budget against the real adapter measurement. A legal agent reply spends
// nearly the whole encoded wire allowance on text made of raw quotes; the
// success response duplicates that JSON as text, and the outer JSON string
// escaping turns each two-byte escaped quote into four bytes, so the measured
// payload lands above twice the wire allowance and must still fit the
// configured response ceiling with a populated task attached.
func TestWorstCaseInlineReplyFitsTheValidatedBudget(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sallyport.toml")
	const toml = "[output]\nmax_response_bytes = 64096\npage_bytes_default = 100\npage_bytes_max = 100\n[rdp]\ninline_result_bytes = 20000\n"
	if err := os.WriteFile(path, []byte(toml), 0o600); err != nil {
		t.Fatal(err)
	}
	snap, err := config.Load(path)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	limits := snap.Limits()
	const inlineLimit = 20000

	blockFor := func(q int) contract.InlineBlock {
		return contract.InlineBlock{Kind: contract.BlockKind("text"), Text: strings.Repeat("\"", q), MIME: "text/plain"}
	}
	wireLenFor := func(q int) int {
		encoded, err := json.Marshal([]contract.InlineBlock{blockFor(q)})
		if err != nil {
			t.Fatalf("marshal inline block: %v", err)
		}
		return len(`{"inline":`) + len(encoded) + len(`}`)
	}
	lo, hi := 0, inlineLimit
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if wireLenFor(mid) <= inlineLimit {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	block := blockFor(lo)
	encodedInline, err := json.Marshal([]contract.InlineBlock{block})
	if err != nil {
		t.Fatalf("marshal inline blocks: %v", err)
	}
	wireLen := len(`{"inline":`) + len(encodedInline) + len(`}`)
	if wireLen > inlineLimit || wireLen <= inlineLimit-200 {
		t.Fatalf("wire payload %d bytes, want within 200 bytes of the %d-byte allowance", wireLen, inlineLimit)
	}

	hex := strings.Repeat("0123456789abcdef", 2)
	reply := contract.RDPReply{
		Inline: []contract.InlineBlock{block},
		Task: &contract.TaskInfo{
			ID: contract.TaskID(hex),
			Binding: contract.PublicBinding{
				TargetID:         contract.TargetID(hex),
				TargetRef:        contract.TargetRef(hex),
				ConnectionID:     contract.ConnectionID(hex),
				LocalTargetRef:   contract.LocalTargetRef(hex),
				ServerGeneration: contract.Generation(hex),
				AgentGeneration:  contract.Generation(hex),
			},
			OperationID: contract.OperationID(hex),
			ResultRef:   contract.ResultRef(hex),
			Tool:        contract.ToolName("GetClipboard"),
			Category:    "clipboard",
			State:       contract.State("completed"),
			Integrity:   contract.Integrity("verified"),
			CreatedAt:   time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC),
		},
	}
	result, err := successResult(reply)
	if err != nil {
		t.Fatalf("success result: %v", err)
	}
	payload, err := measureResultForTest(t, result)
	if err != nil {
		t.Fatalf("measure: %v", err)
	}
	if payload <= 2*int64(wireLen) {
		t.Fatalf("measured payload %d bytes, want above twice the %d-byte wire allowance", payload, wireLen)
	}
	id, err := jsonrpc.MakeID(json.Number("1"))
	if err != nil {
		t.Fatalf("make request id: %v", err)
	}
	envelope, exact := responseEnvelopeBytes(id)
	if !exact {
		t.Fatal("response envelope is not exact for a numeric request id")
	}
	if !fitsWire(payload, envelope, limits.Output.MaxResponseBytes) {
		t.Fatalf("measured payload %d bytes + %d-byte envelope exceeds max_response_bytes %d", payload, envelope, limits.Output.MaxResponseBytes)
	}
	t.Logf("inline_result_bytes=%d wire=%d bytes measured payload=%d bytes envelope=%d bytes max_response_bytes=%d",
		limits.RDP.InlineResultBytes, wireLen, payload, envelope, limits.Output.MaxResponseBytes)
}
