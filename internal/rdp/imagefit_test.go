package rdp

import (
	"bytes"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"image"
	"image/color"
	"image/color/palette"
	"image/draw"
	"image/gif"
	"image/jpeg"
	"image/png"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/4q4r/sallyport/internal/contract"
)

// noiseRGBA builds a deterministic high-entropy image. Noise is the worst case
// for every encoder, so a budget that holds for noise holds for a desktop.
func noiseRGBA(width, height int) *image.RGBA {
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	state := uint32(0x9e3779b9)
	for y := range height {
		for x := range width {
			state ^= state << 13
			state ^= state >> 17
			state ^= state << 5
			img.SetRGBA(x, y, color.RGBA{R: uint8(state), G: uint8(state >> 8), B: uint8(state >> 16), A: 255})
		}
	}
	return img
}

func encodeTestJPEG(t *testing.T, img image.Image, quality int) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: quality}); err != nil {
		t.Fatalf("encode jpeg: %v", err)
	}
	return buf.Bytes()
}

func encodeTestPNG(t *testing.T, img image.Image) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return buf.Bytes()
}

func TestImageByteBudgetFormula(t *testing.T) {
	const max = 1 << 20
	if got, want := imageByteBudget(max, 1), (max-rdpImageEnvelopeReserve)*3/4; got != want {
		t.Fatalf("one-image budget = %d, want %d", got, want)
	}
	if got, want := imageByteBudget(max, 2), ((max-rdpImageEnvelopeReserve)*3/4)/2; got != want {
		t.Fatalf("two-image budget = %d, want %d", got, want)
	}
	if got := imageByteBudget(0, 1); got != (rdpDefaultMaxResponseBytes-rdpImageEnvelopeReserve)*3/4 {
		t.Fatalf("default budget = %d", got)
	}
	if got := imageByteBudget(rdpImageEnvelopeReserve, 1); got != 0 {
		t.Fatalf("reserve-only budget = %d, want 0", got)
	}
	if got := imageByteBudget(max, 0); got != 0 {
		t.Fatalf("no-image budget = %d, want 0", got)
	}
}

func TestFittingImageIsReturnedUntouched(t *testing.T) {
	payload := encodeTestJPEG(t, noiseRGBA(64, 48), 80)
	fitted, err := fitInlineImage(payload, "image/jpeg", len(payload)+1)
	if err != nil {
		t.Fatalf("fit: %v", err)
	}
	if !bytes.Equal(fitted.Data, payload) {
		t.Fatal("an image inside the budget was re-encoded")
	}
	if fitted.Scaled || fitted.Reencoded {
		t.Fatalf("untouched image flagged as fitted: %+v", fitted)
	}
	if fitted.Width != 64 || fitted.Height != 48 {
		t.Fatalf("dimensions = %dx%d, want 64x48", fitted.Width, fitted.Height)
	}
}

func TestOversizedJPEGIsDownscaledIntoBudget(t *testing.T) {
	payload := encodeTestJPEG(t, noiseRGBA(1600, 900), 90)
	budget := len(payload) / 4
	fitted, err := fitInlineImage(payload, "image/jpeg", budget)
	if err != nil {
		t.Fatalf("fit: %v", err)
	}
	if len(fitted.Data) > budget {
		t.Fatalf("fitted jpeg is %d bytes, budget %d", len(fitted.Data), budget)
	}
	if !fitted.Scaled || fitted.Width >= 1600 || fitted.Height >= 900 {
		t.Fatalf("jpeg was not downscaled: %dx%d scaled=%v", fitted.Width, fitted.Height, fitted.Scaled)
	}
	decoded, err := jpeg.Decode(bytes.NewReader(fitted.Data))
	if err != nil {
		t.Fatalf("fitted jpeg does not decode: %v", err)
	}
	if got := decoded.Bounds().Dx(); got != fitted.Width {
		t.Fatalf("declared width %d, decoded width %d", fitted.Width, got)
	}
}

func TestOversizedPNGIsDownscaledIntoBudget(t *testing.T) {
	payload := encodeTestPNG(t, noiseRGBA(900, 900))
	budget := len(payload) / 5
	fitted, err := fitInlineImage(payload, "image/png", budget)
	if err != nil {
		t.Fatalf("fit: %v", err)
	}
	if len(fitted.Data) > budget {
		t.Fatalf("fitted png is %d bytes, budget %d", len(fitted.Data), budget)
	}
	if !fitted.Scaled {
		t.Fatal("png was not downscaled")
	}
	decoded, err := png.Decode(bytes.NewReader(fitted.Data))
	if err != nil {
		t.Fatalf("fitted png does not decode: %v", err)
	}
	if got := decoded.Bounds().Dx(); got != fitted.Width {
		t.Fatalf("declared width %d, decoded width %d", fitted.Width, got)
	}
}

func TestOversizedGIFIsDownscaledIntoBudget(t *testing.T) {
	const frames = 12
	anim := &gif.GIF{LoopCount: 0}
	for i := range frames {
		img := noiseRGBA(640, 480)
		// Shift a band per frame so the animation is not one repeated frame.
		for y := i * 30; y < min((i+1)*30, 480); y++ {
			for x := range 640 {
				img.SetRGBA(x, y, color.RGBA{R: uint8(x), G: uint8(y), B: uint8(i * 20), A: 255})
			}
		}
		paletted := image.NewPaletted(img.Bounds(), palette.Plan9)
		draw.FloydSteinberg.Draw(paletted, paletted.Bounds(), img, img.Bounds().Min)
		anim.Image = append(anim.Image, paletted)
		anim.Delay = append(anim.Delay, 5)
	}
	anim.Config = image.Config{Width: 640, Height: 480}
	var buf bytes.Buffer
	if err := gif.EncodeAll(&buf, anim); err != nil {
		t.Fatalf("encode gif: %v", err)
	}
	budget := buf.Len() / 3
	fitted, err := fitInlineImage(buf.Bytes(), "image/gif", budget)
	if err != nil {
		t.Fatalf("fit: %v", err)
	}
	if len(fitted.Data) > budget {
		t.Fatalf("fitted gif is %d bytes, budget %d", len(fitted.Data), budget)
	}
	if !fitted.Scaled {
		t.Fatal("gif was not downscaled")
	}
	decoded, err := gif.DecodeAll(bytes.NewReader(fitted.Data))
	if err != nil {
		t.Fatalf("fitted gif does not decode: %v", err)
	}
	if len(decoded.Image) != frames {
		t.Fatalf("fitted gif has %d frames, want %d", len(decoded.Image), frames)
	}
	if !slices.Equal(decoded.Delay, anim.Delay) {
		t.Fatalf("fitted gif delays = %v, want %v", decoded.Delay, anim.Delay)
	}
}

func TestImageFitFloorIsResponseBudgetFault(t *testing.T) {
	payload := encodeTestJPEG(t, noiseRGBA(800, 600), 100)
	_, err := fitInlineImage(payload, "image/jpeg", 1200)
	var fault *contract.Fault
	if !errors.As(err, &fault) {
		t.Fatalf("floor error is %v, want a contract fault", err)
	}
	if fault.Code != "response_budget" {
		t.Fatalf("floor fault code is %q, want response_budget", fault.Code)
	}
}

func TestReplyFitsEveryImageIntoTheSharedBudget(t *testing.T) {
	jpegPayload := encodeTestJPEG(t, noiseRGBA(1200, 800), 90)
	pngPayload := encodeTestPNG(t, noiseRGBA(600, 600))
	const max = 1 << 20
	svc := &Service{opts: Options{Limits: contract.Limits{Output: contract.OutputLimits{MaxResponseBytes: max}}}}
	result := toolResult{Content: []contentBlock{
		{Type: "image", Data: jpegPayload, MIME: "image/jpeg"},
		{Type: "image", Data: pngPayload, MIME: "image/png"},
		{Type: "text", Text: "capture complete", MIME: "text/plain"},
	}}
	reply, err := svc.replyFor(result, contract.TaskInfo{ID: "task-1"})
	if err != nil {
		t.Fatalf("reply: %v", err)
	}
	budget := imageByteBudget(max, 2)
	total := 0
	notes := 0
	for _, block := range reply.Inline {
		if block.Kind == "image" {
			total += len(block.Data)
			continue
		}
		if strings.HasPrefix(block.Text, "image scaled to ") {
			notes++
			if !strings.HasSuffix(block.Text, "to fit the response budget") {
				t.Fatalf("scale note = %q", block.Text)
			}
		}
	}
	if total > budget*2 {
		t.Fatalf("images total %d bytes, shared budget %d", total, budget*2)
	}
	if notes != 2 {
		t.Fatalf("scale notes = %d, want one per fitted image", notes)
	}
	if len(reply.Inline) != 5 {
		t.Fatalf("inline blocks = %d, want 5 (2 images, 2 notes, 1 caption)", len(reply.Inline))
	}
	if got := reply.Inline[4].Text; got != "capture complete" {
		t.Fatalf("caption was reordered or rewritten: %q", got)
	}
}

func TestReplyWithoutLimitsUsesTheDefaultBudget(t *testing.T) {
	payload := encodeTestJPEG(t, noiseRGBA(96, 64), 80)
	result := toolResult{Content: []contentBlock{{Type: "image", Data: payload, MIME: "image/jpeg"}}}
	reply, err := (&Service{}).replyFor(result, contract.TaskInfo{})
	if err != nil {
		t.Fatalf("reply: %v", err)
	}
	if len(reply.Inline) != 1 || !bytes.Equal(reply.Inline[0].Data, payload) {
		t.Fatal("a small image under the default budget was rewritten")
	}
}

// TestInlineImageProducerInventory is the completeness proof for the reply
// fitter: it pins every non-test place that encodes image bytes or builds an
// image content block. A new producer anywhere in the package turns this test
// red, forcing a reviewer to confirm it reaches Service.replyFor (the single
// funnel that applies the budget) or is not delivered inline at all.
func TestInlineImageProducerInventory(t *testing.T) {
	pinned := []string{
		"controller_session.go:rdpSession.snapshot:contentBlock-image",
		"controller_session.go:rdpSession.snapshot:jpegBytes",
		"desktop.go:annotatedSnapshotTool:imageResult",
		"desktop.go:annotatedSnapshotTool:jpegBytes",
		"desktop.go:ocrTool:pngBytes",
		"desktop.go:screenRecordTool:gifBytes",
		"desktop.go:screenRecordTool:imageResult",
		"desktop.go:snapshotTool:contentBlock-image",
		"desktop.go:snapshotTool:jpegBytes",
		"rdpvc_controller.go:wireInlinePayload.result:contentBlock-image",
		"result.go:imageResult:contentBlock-image",
	}
	slices.Sort(pinned)
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("glob: %v", err)
	}
	var found []string
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		file, err := parser.ParseFile(fset, name, raw, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			owner := fn.Name.Name
			if fn.Recv != nil && len(fn.Recv.List) > 0 {
				owner = receiverName(fn.Recv.List[0].Type) + "." + owner
			}
			ast.Inspect(fn.Body, func(node ast.Node) bool {
				switch typed := node.(type) {
				case *ast.CallExpr:
					if callee, ok := typed.Fun.(*ast.Ident); ok && imageEncoderCall(callee.Name) {
						found = append(found, name+":"+owner+":"+callee.Name)
					}
				case *ast.CompositeLit:
					if isImageBlockLiteral(typed) {
						found = append(found, name+":"+owner+":contentBlock-image")
					}
				case *ast.AssignStmt:
					if len(typed.Lhs) == 1 && len(typed.Rhs) == 1 && isImageTypeAssignment(typed) {
						found = append(found, name+":"+owner+":contentBlock-image")
					}
				}
				return true
			})
		}
	}
	slices.Sort(found)
	found = slices.Compact(found)
	if !slices.Equal(found, pinned) {
		t.Fatalf("inline image producer inventory changed:\n got: %v\nwant: %v", found, pinned)
	}
}

func receiverName(expr ast.Expr) string {
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	if ident, ok := expr.(*ast.Ident); ok {
		return ident.Name
	}
	return "?"
}

func imageEncoderCall(name string) bool {
	switch name {
	case "jpegBytes", "pngBytes", "gifBytes", "imageResult":
		return true
	}
	return false
}

func isImageBlockLiteral(lit *ast.CompositeLit) bool {
	for _, element := range lit.Elts {
		kv, ok := element.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		key, ok := kv.Key.(*ast.Ident)
		if !ok || key.Name != "Type" {
			continue
		}
		value, ok := kv.Value.(*ast.BasicLit)
		if ok && value.Kind == token.STRING && strings.Trim(value.Value, `"`) == "image" {
			return true
		}
	}
	return false
}

func isImageTypeAssignment(assign *ast.AssignStmt) bool {
	if assign.Tok != token.ASSIGN {
		return false
	}
	selector, ok := assign.Lhs[0].(*ast.SelectorExpr)
	if !ok || selector.Sel.Name != "Type" {
		return false
	}
	value, ok := assign.Rhs[0].(*ast.BasicLit)
	return ok && value.Kind == token.STRING && strings.Trim(value.Value, `"`) == "image"
}
