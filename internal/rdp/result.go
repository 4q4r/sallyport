package rdp

import (
	"bytes"
	"fmt"
	"image"
	"image/color"
	"image/color/palette"
	"image/draw"
	"image/gif"
	"image/jpeg"
	"image/png"
	"math/bits"
	"strings"
	"time"

	xdraw "golang.org/x/image/draw"
	"golang.org/x/image/font"
	"golang.org/x/image/font/basicfont"
	"golang.org/x/image/math/fixed"
)

// contentBlock is one piece of a tool result: text, or an inline image the
// client renders (screenshots, annotated snapshots, screen recordings).
// contentBlock is one piece of a tool result. The JSON tags are what the dir
// transport puts on the wire between agent and controller (Data []byte marshals
// as base64), so an image result rides the same file channel as text.
type contentBlock struct {
	Type string `json:"type"` // "text" or "image"
	Text string `json:"text,omitempty"`
	Data []byte `json:"data,omitempty"` // raw image bytes; base64 on the wire
	MIME string `json:"mime,omitempty"`
}

type toolResult struct {
	Content []contentBlock
	IsError bool
}

func textResult(format string, args ...any) toolResult {
	text := format
	if len(args) > 0 {
		text = fmt.Sprintf(format, args...)
	}
	return toolResult{Content: []contentBlock{{Type: "text", Text: text, MIME: "text/plain"}}}
}

func imageResult(data []byte, mime, caption string) toolResult {
	return toolResult{Content: []contentBlock{
		{Type: "image", Data: data, MIME: mime},
		{Type: "text", Text: caption, MIME: "text/plain"},
	}}
}

// withTaskID stamps the result with the task that produced it, so a later
// GetTaskStatus or CancelTask has an ID to name. It goes on the first text
// block, or becomes one when the result is image-only.
func (r toolResult) withTaskID(id string) toolResult {
	prefix := "[task:" + id + "] "
	for i, c := range r.Content {
		if c.Type == "text" {
			r.Content[i].Text = prefix + c.Text
			if r.Content[i].MIME == "" {
				r.Content[i].MIME = "text/plain"
			}
			return r
		}
	}
	r.Content = append(r.Content, contentBlock{Type: "text", Text: strings.TrimSpace(prefix), MIME: "text/plain"})
	return r
}

// ── Image encoding ───────────────────────────────────────────────────────────

// resizeToWidth scales img down to maxWidth, preserving aspect. maxWidth of 0,
// or an image already narrower, is returned untouched — upscaling a screenshot
// only costs bytes.
//
// The RGBA fast path is a fused separable box filter: each destination pixel is
// the rounded integer average of the source pixels inside its rectangular
// footprint. CatmullRom.Scale measured 150 ms and 48.20 MB per 1920x1080 ->
// 1280 frame; the box filter measures about 7 ms and one destination buffer.
// Non-RGBA images use the x/image bilinear scaler instead of the previous
// CatmullRom: it is cheaper and handles every color model. Production
// screenshots are RGBA captures, so they take the box path above.
func resizeToWidth(img image.Image, maxWidth int) image.Image {
	b := img.Bounds()
	if b.Dx() <= 0 || b.Dy() <= 0 {
		return img
	}
	if maxWidth <= 0 || b.Dx() <= maxWidth {
		return img
	}
	height := b.Dy() * maxWidth / b.Dx()
	dst := image.NewRGBA(image.Rect(0, 0, maxWidth, max(height, 1)))
	if src, ok := img.(*image.RGBA); ok && src.Stride >= 4*src.Rect.Dx() {
		scaleBoxRGBA(dst, src)
		return dst
	}
	xdraw.ApproxBiLinear.Scale(dst, dst.Bounds(), img, b, xdraw.Src, nil)
	return dst
}

// boxSpan is one destination pixel's half-open source range on an axis.
type boxSpan struct{ lo, hi int }

// scaleBoxRGBA averages each destination pixel over its source rectangle.
// Region boundaries use integer arithmetic, so every source pixel contributes
// to exactly one destination pixel and the result is deterministic. Averaging
// straight (non-premultiplied) channels is enough for opaque screenshots and
// keeps the loop to four accumulators.
//
// The 3:2 screenshot ratio (1920 -> 1280) only produces 1x1, 2x1, 1x2 and 2x2
// footprints, whose averages are computed with adds and a shift. Other ratios
// accumulate the rectangle and divide through the fixed-point reciprocal table,
// because a division per channel was the expensive part of the naive form.
func scaleBoxRGBA(dst, src *image.RGBA) {
	sb, db := src.Bounds(), dst.Bounds()
	srcW, srcH := sb.Dx(), sb.Dy()
	dstW, dstH := db.Dx(), db.Dy()

	xs := make([]boxSpan, dstW)
	for x := range xs {
		xs[x] = boxSpan{lo: x * srcW / dstW, hi: (x + 1) * srcW / dstW}
	}
	ys := make([]boxSpan, dstH)
	for y := range ys {
		ys[y] = boxSpan{lo: y * srcH / dstH, hi: (y + 1) * srcH / dstH}
	}
	reciprocals := newBoxReciprocals(srcW/dstW, srcH/dstH)

	pix, stride := src.Pix, src.Stride
	for y, spanY := range ys {
		row0 := spanY.lo * stride
		row1 := row0 + stride
		height := spanY.hi - spanY.lo
		for x, spanX := range xs {
			col := 4 * spanX.lo
			width := spanX.hi - spanX.lo
			var outR, outG, outB, outA byte
			switch {
			// The usual screenshot ratio is 3:2 (1920 -> 1280), whose spans
			// are only 1 or 2 wide and high. Those averages are exact with a
			// couple of adds, so the fixed-point path never runs for them.
			case width == 1 && height == 1:
				p := pix[row0+col : row0+col+4]
				outR, outG, outB, outA = p[0], p[1], p[2], p[3]
			case width == 2 && height == 1:
				p := pix[row0+col : row0+col+8]
				outR = byte((uint16(p[0]) + uint16(p[4]) + 1) >> 1)
				outG = byte((uint16(p[1]) + uint16(p[5]) + 1) >> 1)
				outB = byte((uint16(p[2]) + uint16(p[6]) + 1) >> 1)
				outA = byte((uint16(p[3]) + uint16(p[7]) + 1) >> 1)
			case width == 1 && height == 2:
				p := pix[row0+col : row0+col+4]
				q := pix[row1+col : row1+col+4]
				outR = byte((uint16(p[0]) + uint16(q[0]) + 1) >> 1)
				outG = byte((uint16(p[1]) + uint16(q[1]) + 1) >> 1)
				outB = byte((uint16(p[2]) + uint16(q[2]) + 1) >> 1)
				outA = byte((uint16(p[3]) + uint16(q[3]) + 1) >> 1)
			case width == 2 && height == 2:
				p := pix[row0+col : row0+col+8]
				q := pix[row1+col : row1+col+8]
				outR = byte((uint16(p[0]) + uint16(p[4]) + uint16(q[0]) + uint16(q[4]) + 2) >> 2)
				outG = byte((uint16(p[1]) + uint16(p[5]) + uint16(q[1]) + uint16(q[5]) + 2) >> 2)
				outB = byte((uint16(p[2]) + uint16(p[6]) + uint16(q[2]) + uint16(q[6]) + 2) >> 2)
				outA = byte((uint16(p[3]) + uint16(p[7]) + uint16(q[3]) + uint16(q[7]) + 2) >> 2)
			default:
				var r, g, b, a uint64
				for sy := spanY.lo; sy < spanY.hi; sy++ {
					base := sy*stride + col
					for sx := 0; sx < width; sx++ {
						i := base + 4*sx
						r += uint64(pix[i+0])
						g += uint64(pix[i+1])
						b += uint64(pix[i+2])
						a += uint64(pix[i+3])
					}
				}
				area := width * height
				reciprocal := reciprocals.get(area)
				outR = boxAverage(r, area, reciprocal)
				outG = boxAverage(g, area, reciprocal)
				outB = boxAverage(b, area, reciprocal)
				outA = boxAverage(a, area, reciprocal)
			}
			i := y*dst.Stride + 4*x
			dst.Pix[i+0] = outR
			dst.Pix[i+1] = outG
			dst.Pix[i+2] = outB
			dst.Pix[i+3] = outA
		}
	}
}

// boxReciprocals holds the four possible footprint areas and their fixed-point
// reciprocals. Along each axis a span is floor(src/dst) or that value plus one,
// so four area combinations cover every destination pixel without a table
// proportional to the (user-controlled) downscale ratio.
type boxReciprocals struct {
	areas [4]int
	recip [4]uint64
}

func newBoxReciprocals(baseW, baseH int) boxReciprocals {
	var f boxReciprocals
	n := 0
	for _, w := range [2]int{baseW, baseW + 1} {
		for _, h := range [2]int{baseH, baseH + 1} {
			f.areas[n] = w * h
			f.recip[n] = fixedReciprocal(w * h)
			n++
		}
	}
	return f
}

func (f boxReciprocals) get(area int) uint64 {
	for i, a := range f.areas {
		if a == area {
			return f.recip[i]
		}
	}
	return fixedReciprocal(area)
}

// boxAverage returns round-half-up(sum/area) using a 64-bit fixed-point
// reciprocal. The reciprocal is rounded up, so the product is at most
// 255*area/2^64 above sum/area; for every realistic (and, in practice, every
// possible) image area that is far below the half-unit rounding boundary.
// Ties land exactly on the boundary and therefore round up, matching
// (sum + area/2) / area.
func boxAverage(sum uint64, area int, reciprocal uint64) byte {
	if area == 1 {
		return byte(sum)
	}
	hi, lo := bits.Mul64(sum, reciprocal)
	_, carry := bits.Add64(lo, 1<<63, 0)
	hi += carry
	return byte(hi)
}

// fixedReciprocal returns ceil(2^64/n) for a rectangle area of n pixels,
// computed without overflowing: floor((2^64-1)/n) + 1 is exactly ceil(2^64/n).
func fixedReciprocal(n int) uint64 {
	return ^uint64(0)/uint64(n) + 1
}

func jpegBytes(img image.Image, quality, maxWidth int) ([]byte, error) {
	quality = min(max(quality, 1), 100)
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, resizeToWidth(img, maxWidth), &jpeg.Options{Quality: quality}); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func pngBytes(img image.Image) ([]byte, error) {
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// gifBytes quantizes each frame onto the Plan9 palette and packs them into one
// looping animation. Floyd-Steinberg keeps gradients from banding into blocks.
func gifBytes(frames []image.Image, frameDelay time.Duration, maxWidth int) ([]byte, error) {
	if len(frames) == 0 {
		return nil, fmt.Errorf("no frames captured")
	}
	out := &gif.GIF{LoopCount: 0}
	// GIF delays are in hundredths of a second, and 0 means "as fast as
	// possible", which most viewers render inconsistently — floor at one tick.
	delay := max(int(frameDelay/(10*time.Millisecond)), 1)

	for _, frame := range frames {
		scaled := resizeToWidth(frame, maxWidth)
		paletted := image.NewPaletted(scaled.Bounds(), palette.Plan9)
		draw.FloydSteinberg.Draw(paletted, paletted.Bounds(), scaled, scaled.Bounds().Min)
		out.Image = append(out.Image, paletted)
		out.Delay = append(out.Delay, delay)
	}

	var buf bytes.Buffer
	if err := gif.EncodeAll(&buf, out); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ── Annotation ───────────────────────────────────────────────────────────────

var (
	annotationBox   = color.RGBA{R: 0xE0, G: 0x1B, B: 0x24, A: 0xFF}
	annotationLabel = color.RGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF}
)

// annotate draws a numbered red box around each element, so a model can say
// "click 7" instead of guessing pixel coordinates. Element rectangles are in
// screen coordinates; scale maps them onto a resized image.
func annotate(img *image.RGBA, elements []uiElement, origin image.Point, scale float64) {
	for _, el := range elements {
		r := image.Rect(
			int(float64(el.Rect.Min.X-origin.X)*scale),
			int(float64(el.Rect.Min.Y-origin.Y)*scale),
			int(float64(el.Rect.Max.X-origin.X)*scale),
			int(float64(el.Rect.Max.Y-origin.Y)*scale),
		).Intersect(img.Bounds())
		if r.Empty() {
			continue
		}
		strokeRect(img, r, annotationBox, 2)
		drawLabel(img, r.Min, fmt.Sprint(el.Index))
	}
}

func strokeRect(img *image.RGBA, r image.Rectangle, c color.Color, width int) {
	fill := image.NewUniform(c)
	edges := []image.Rectangle{
		image.Rect(r.Min.X, r.Min.Y, r.Max.X, r.Min.Y+width),
		image.Rect(r.Min.X, r.Max.Y-width, r.Max.X, r.Max.Y),
		image.Rect(r.Min.X, r.Min.Y, r.Min.X+width, r.Max.Y),
		image.Rect(r.Max.X-width, r.Min.Y, r.Max.X, r.Max.Y),
	}
	for _, e := range edges {
		draw.Draw(img, e.Intersect(img.Bounds()), fill, image.Point{}, draw.Src)
	}
}

// drawLabel paints the index in white on a solid red chip, placed above the box
// when there is room and inside it otherwise, so a control at y=0 stays legible.
func drawLabel(img *image.RGBA, at image.Point, text string) {
	face := basicfont.Face7x13
	width := font.MeasureString(face, text).Ceil() + 6
	height := face.Metrics().Height.Ceil() + 2

	top := at.Y - height
	if top < 0 {
		top = at.Y
	}
	chip := image.Rect(at.X, top, at.X+width, top+height).Intersect(img.Bounds())
	if chip.Empty() {
		return
	}
	draw.Draw(img, chip, image.NewUniform(annotationBox), image.Point{}, draw.Src)

	drawer := &font.Drawer{
		Dst: img, Src: image.NewUniform(annotationLabel), Face: face,
		Dot: fixed.P(chip.Min.X+3, chip.Min.Y+face.Metrics().Ascent.Ceil()),
	}
	drawer.DrawString(text)
}
