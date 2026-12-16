package mcpserver

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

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

// inlineWirePayloadForTest mirrors internal/rdp's wireInlinePayload: the exact
// struct the agent sizes against rdp.inline_result_bytes. The agent encodes it
// with encoding/json/v2, which leaves '<', '>', '&' and U+2028/U+2029 as raw
// bytes, so the wire measurement here must use the same encoder.
type inlineWirePayloadForTest struct {
	Inline  []contract.InlineBlock `json:"inline,omitempty"`
	IsError bool                   `json:"is_error,omitempty"`
}

func agentWireLen(t *testing.T, blocks []contract.InlineBlock) int64 {
	t.Helper()
	encoded, err := jsonv2.Marshal(inlineWirePayloadForTest{Inline: blocks})
	if err != nil {
		t.Fatalf("marshal agent wire payload: %v", err)
	}
	return int64(len(encoded))
}

// TestInlineEscapingClassesFitTheValidatedBudget measures the real success
// response for every legal escaping class when the agent fills the whole
// encoded allowance. The agent wire leaves '<', '>', '&' as one raw byte each;
// the success response serializes the structured copy through the SDK's
// HTML-escaping v1 encoder (six bytes per '<'), the duplicated JSON text
// through that encoder a second time (seven bytes, the escaped backslash), and
// an image block's MIME a third time as mcp.ImageContent.mimeType (six more
// bytes), so the worst class expands nineteen bytes per wire byte. The image
// MIME classes are reachable from legal agent wire: the inline schema bounds
// mime only by maxLength 4096, decodeInline accepts it unchanged, inlineImages
// only checks the "image/" prefix and non-empty data, and the reply path keeps
// a small image's MIME byte-for-byte unchanged. At the exact nineteen-copy
// boundary (19 * 20_000 + 4_096 = 384_096) every class must fit, and the three
// one-byte classes in an image MIME must measure above eighteen times the wire
// allowance.
func TestInlineEscapingClassesFitTheValidatedBudget(t *testing.T) {
	// 19 * 20_000 + 4_096 = 384_096: the exact nineteen-copy boundary.
	const toml = "[output]\nmax_response_bytes = 384096\npage_bytes_default = 100\npage_bytes_max = 100\n[rdp]\ninline_result_bytes = 20000\n"
	path := filepath.Join(t.TempDir(), "sallyport.toml")
	if err := os.WriteFile(path, []byte(toml), 0o600); err != nil {
		t.Fatal(err)
	}
	snap, err := config.Load(path)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	limits := snap.Limits()
	const inlineLimit = int64(20000)

	textBlock := func(s string) []contract.InlineBlock {
		return []contract.InlineBlock{{Kind: contract.BlockKind("text"), Text: s, MIME: "text/plain"}}
	}
	// imageBlock builds five image blocks whose MIME carries n units of the
	// class after the required "image/" prefix. The JSON schema bounds mime
	// only by maxLength 4096, inlineImages checks only that prefix and a
	// non-empty data field, and the reply path keeps a small image's MIME
	// unchanged, so these schema-legal MIMEs are reachable from legal agent
	// wire.
	imageBlock := func(unit string, n int) []contract.InlineBlock {
		mime := "image/" + strings.Repeat(unit, n)
		blocks := make([]contract.InlineBlock, 5)
		for i := range blocks {
			blocks[i] = contract.InlineBlock{Kind: contract.BlockKind("image"), MIME: mime, Data: []byte("A")}
		}
		return blocks
	}
	classes := []struct {
		name string
		// blocks builds a reply from units of the class; units is the binary
		// search variable and costs at least one wire byte each.
		blocks func(units int) []contract.InlineBlock
		// minRatio, when non-zero, requires payload > minRatio*wireLen.
		minRatio int64
	}{
		{"less-than", func(n int) []contract.InlineBlock { return textBlock(strings.Repeat("<", n)) }, 12},
		{"greater-than", func(n int) []contract.InlineBlock { return textBlock(strings.Repeat(">", n)) }, 12},
		{"ampersand", func(n int) []contract.InlineBlock { return textBlock(strings.Repeat("&", n)) }, 12},
		{"line-separator-u2028", func(n int) []contract.InlineBlock { return textBlock(strings.Repeat("\u2028", n)) }, 0},
		{"paragraph-separator-u2029", func(n int) []contract.InlineBlock { return textBlock(strings.Repeat("\u2029", n)) }, 0},
		{"quote", func(n int) []contract.InlineBlock { return textBlock(strings.Repeat(`"`, n)) }, 0},
		{"backslash", func(n int) []contract.InlineBlock { return textBlock(strings.Repeat(`\`, n)) }, 0},
		{"control-u0001", func(n int) []contract.InlineBlock { return textBlock(strings.Repeat("\x01", n)) }, 0},
		{"newline", func(n int) []contract.InlineBlock { return textBlock(strings.Repeat("\n", n)) }, 0},
		{"latin-1-supplement", func(n int) []contract.InlineBlock { return textBlock(strings.Repeat("é", n)) }, 0},
		{"cjk", func(n int) []contract.InlineBlock { return textBlock(strings.Repeat("漢", n)) }, 0},
		{"base64-data", func(n int) []contract.InlineBlock {
			return []contract.InlineBlock{{Kind: contract.BlockKind("binary"), Data: make([]byte, n), MIME: "application/octet-stream"}}
		}, 0},
		{"thirty-two-blocks", func(n int) []contract.InlineBlock {
			blocks := make([]contract.InlineBlock, 32)
			for i := range blocks {
				blocks[i] = contract.InlineBlock{Kind: contract.BlockKind("text"), Text: strings.Repeat("<", n), MIME: "text/plain"}
			}
			return blocks
		}, 0},
		{"image-mime-less-than", func(n int) []contract.InlineBlock { return imageBlock("<", n) }, 18},
		{"image-mime-greater-than", func(n int) []contract.InlineBlock { return imageBlock(">", n) }, 18},
		{"image-mime-ampersand", func(n int) []contract.InlineBlock { return imageBlock("&", n) }, 18},
		{"image-mime-line-separator-u2028", func(n int) []contract.InlineBlock { return imageBlock("\u2028", n) }, 0},
		{"image-mime-paragraph-separator-u2029", func(n int) []contract.InlineBlock { return imageBlock("\u2029", n) }, 0},
		{"image-mime-control-u0001", func(n int) []contract.InlineBlock { return imageBlock("\x01", n) }, 0},
		{"image-mime-quote", func(n int) []contract.InlineBlock { return imageBlock(`"`, n) }, 0},
		{"image-mime-backslash", func(n int) []contract.InlineBlock { return imageBlock(`\`, n) }, 0},
		{"image-mime-non-bmp", func(n int) []contract.InlineBlock { return imageBlock("\U0001F600", n) }, 0},
	}

	hex := strings.Repeat("0123456789abcdef", 2)
	replyFor := func(blocks []contract.InlineBlock) contract.RDPReply {
		return contract.RDPReply{
			Inline: blocks,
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
	}
	id, err := jsonrpc.MakeID(json.Number("1"))
	if err != nil {
		t.Fatalf("make request id: %v", err)
	}
	envelope, exact := responseEnvelopeBytes(id)
	if !exact {
		t.Fatal("response envelope is not exact for a numeric request id")
	}

	for _, tc := range classes {
		t.Run(tc.name, func(t *testing.T) {
			lo, hi := 0, int(inlineLimit)
			for lo < hi {
				mid := (lo + hi + 1) / 2
				if agentWireLen(t, tc.blocks(mid)) <= inlineLimit {
					lo = mid
				} else {
					hi = mid - 1
				}
			}
			blocks := tc.blocks(lo)
			for _, block := range blocks {
				if n := utf8.RuneCountInString(block.MIME); n > 4096 {
					t.Fatalf("block MIME is %d characters, over the schema maxLength 4096", n)
				}
			}
			wireLen := agentWireLen(t, blocks)
			if wireLen > inlineLimit {
				t.Fatalf("wire payload %d bytes exceeds the %d-byte allowance", wireLen, inlineLimit)
			}
			if wireLen < inlineLimit-256 {
				t.Fatalf("wire payload %d bytes leaves more than 256 bytes of the %d-byte allowance unused", wireLen, inlineLimit)
			}
			result, err := successResult(replyFor(blocks))
			if err != nil {
				t.Fatalf("success result: %v", err)
			}
			payload, err := measureResultForTest(t, result)
			if err != nil {
				t.Fatalf("measure: %v", err)
			}
			if tc.minRatio > 0 && payload <= tc.minRatio*wireLen {
				t.Fatalf("measured payload %d bytes, want above %d times the %d-byte wire allowance", payload, tc.minRatio, wireLen)
			}
			if !fitsWire(payload, envelope, limits.Output.MaxResponseBytes) {
				t.Fatalf("measured payload %d bytes + %d-byte envelope exceeds max_response_bytes %d", payload, envelope, limits.Output.MaxResponseBytes)
			}
			t.Logf("%-24s wire=%5d payload=%7d envelope=%d max_response_bytes=%d expansion=%.2fx",
				tc.name, wireLen, payload, envelope, limits.Output.MaxResponseBytes, float64(payload)/float64(wireLen))
		})
	}

	// One byte below the analytic boundary, or one byte more allowance at it,
	// must be rejected: the measurements above are what that boundary protects.
	for _, bad := range []string{
		"[output]\nmax_response_bytes = 384095\npage_bytes_default = 100\npage_bytes_max = 100\n[rdp]\ninline_result_bytes = 20000\n",
		"[output]\nmax_response_bytes = 384096\npage_bytes_default = 100\npage_bytes_max = 100\n[rdp]\ninline_result_bytes = 20001\n",
	} {
		badPath := filepath.Join(t.TempDir(), "sallyport.toml")
		if err := os.WriteFile(badPath, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := config.Load(badPath); err == nil {
			t.Fatalf("config above the nineteen-copy boundary was accepted: %q", bad)
		}
	}
}
