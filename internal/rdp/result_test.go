package rdp

import (
	"bytes"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"testing"
	"time"
)

func TestResizeToWidthReturnsOriginal(t *testing.T) {
	img := image.NewRGBA(image.Rect(0, 0, 100, 50))
	tests := []struct {
		name     string
		maxWidth int
	}{
		{name: "zero width", maxWidth: 0},
		{name: "negative width", maxWidth: -10},
		{name: "equal width", maxWidth: 100},
		{name: "narrower width", maxWidth: 200},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := resizeToWidth(img, tt.maxWidth); got != image.Image(img) {
				t.Fatalf("resizeToWidth(maxWidth=%d) returned a new image, want the original", tt.maxWidth)
			}
		})
	}
}

func TestResizeToWidthEmptyDimensions(t *testing.T) {
	tests := []struct {
		name          string
		width, height int
		maxWidth      int
	}{
		{name: "zero height", width: 100, height: 0, maxWidth: 50},
		{name: "zero width", width: 0, height: 50, maxWidth: 10},
		{name: "zero both", width: 0, height: 0, maxWidth: 10},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := image.NewRGBA(image.Rect(0, 0, tt.width, tt.height))
			if got := resizeToWidth(src, tt.maxWidth); got != image.Image(src) {
				t.Fatalf("resizeToWidth(%dx%d, maxWidth=%d) returned a new image, want the original", tt.width, tt.height, tt.maxWidth)
			}
		})
	}
}

func TestResizeToWidthDimensions(t *testing.T) {
	tests := []struct {
		name         string
		srcW, srcH   int
		maxWidth     int
		wantW, wantH int
	}{
		{name: "1920x1080 to 1280", srcW: 1920, srcH: 1080, maxWidth: 1280, wantW: 1280, wantH: 720},
		{name: "odd source width", srcW: 1001, srcH: 777, maxWidth: 500, wantW: 500, wantH: 388},
		{name: "odd target height", srcW: 1000, srcH: 999, maxWidth: 333, wantW: 333, wantH: 332},
		{name: "height floors at one", srcW: 100, srcH: 1, maxWidth: 1, wantW: 1, wantH: 1},
		{name: "small width floors height", srcW: 10, srcH: 3, maxWidth: 2, wantW: 2, wantH: 1},
		{name: "narrow source keeps aspect", srcW: 3, srcH: 100, maxWidth: 2, wantW: 2, wantH: 66},
		{name: "one pixel down", srcW: 64, srcH: 64, maxWidth: 63, wantW: 63, wantH: 63},
		{name: "two to one", srcW: 2, srcH: 2, maxWidth: 1, wantW: 1, wantH: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sources := map[string]image.Image{
				"RGBA":  image.NewRGBA(image.Rect(0, 0, tt.srcW, tt.srcH)),
				"NRGBA": image.NewNRGBA(image.Rect(0, 0, tt.srcW, tt.srcH)),
			}
			for kind, src := range sources {
				got := resizeToWidth(src, tt.maxWidth)
				if got.Bounds().Dx() != tt.wantW || got.Bounds().Dy() != tt.wantH {
					t.Errorf("%s: bounds = %v, want %dx%d", kind, got.Bounds(), tt.wantW, tt.wantH)
				}
				if _, ok := got.(*image.RGBA); !ok {
					t.Errorf("%s: output type = %T, want *image.RGBA", kind, got)
				}
			}
		})
	}
}

func TestResizeToWidthNonRGBA(t *testing.T) {
	tests := []struct {
		name string
		img  image.Image
	}{
		{name: "NRGBA", img: image.NewNRGBA(image.Rect(0, 0, 200, 100))},
		{name: "Gray", img: image.NewGray(image.Rect(0, 0, 200, 100))},
		{name: "Paletted", img: image.NewPaletted(image.Rect(0, 0, 200, 100), color.Palette{color.Black, color.White})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := resizeToWidth(tt.img, 100)
			if got.Bounds().Dx() != 100 || got.Bounds().Dy() != 50 {
				t.Fatalf("bounds = %v, want 100x50", got.Bounds())
			}
			if _, ok := got.(*image.RGBA); !ok {
				t.Fatalf("output type = %T, want *image.RGBA", got)
			}
		})
	}
}

func TestResizeToWidthPixels(t *testing.T) {
	t.Run("deterministic RGBA", func(t *testing.T) {
		src := patternRGBA(97, 61)
		first := resizeToWidth(src, 48).(*image.RGBA)
		second := resizeToWidth(src, 48).(*image.RGBA)
		if !bytes.Equal(first.Pix, second.Pix) {
			t.Fatal("two identical resizes produced different pixels")
		}
	})

	t.Run("deterministic NRGBA fallback", func(t *testing.T) {
		src := image.NewNRGBA(image.Rect(0, 0, 97, 61))
		for y := 0; y < 61; y++ {
			for x := 0; x < 97; x++ {
				src.SetNRGBA(x, y, color.NRGBA{R: uint8(x * 2), G: uint8(y * 3), B: uint8((x + y) * 5), A: 0xFF})
			}
		}
		first := resizeToWidth(src, 48).(*image.RGBA)
		second := resizeToWidth(src, 48).(*image.RGBA)
		if !bytes.Equal(first.Pix, second.Pix) {
			t.Fatal("two identical resizes produced different pixels")
		}
	})

	t.Run("box average keeps colours in range", func(t *testing.T) {
		src := image.NewRGBA(image.Rect(0, 0, 4, 4))
		for y := 0; y < 4; y++ {
			for x := 0; x < 4; x++ {
				c := color.RGBA{A: 0xFF}
				if x >= 2 {
					c = color.RGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF}
				}
				src.SetRGBA(x, y, c)
			}
		}
		got := resizeToWidth(src, 2).(*image.RGBA)
		if c := got.RGBAAt(0, 0); c != (color.RGBA{A: 0xFF}) {
			t.Errorf("left pixel = %v, want black", c)
		}
		if c := got.RGBAAt(1, 0); c != (color.RGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF}) {
			t.Errorf("right pixel = %v, want white", c)
		}
	})

	t.Run("alpha is averaged", func(t *testing.T) {
		src := image.NewRGBA(image.Rect(0, 0, 8, 8))
		want := color.RGBA{R: 10, G: 20, B: 30, A: 128}
		for y := 0; y < 8; y++ {
			for x := 0; x < 8; x++ {
				src.SetRGBA(x, y, want)
			}
		}
		got := resizeToWidth(src, 4).(*image.RGBA)
		for y := 0; y < 4; y++ {
			for x := 0; x < 4; x++ {
				if c := got.RGBAAt(x, y); c != want {
					t.Fatalf("pixel (%d,%d) = %v, want %v", x, y, c, want)
				}
			}
		}
	})

	t.Run("non-zero origin subimage", func(t *testing.T) {
		src := image.NewRGBA(image.Rect(0, 0, 200, 200))
		want := color.RGBA{R: 40, G: 80, B: 120, A: 200}
		for y := 0; y < 200; y++ {
			for x := 0; x < 200; x++ {
				src.SetRGBA(x, y, want)
			}
		}
		sub := src.SubImage(image.Rect(50, 40, 150, 140)).(*image.RGBA)
		got := resizeToWidth(sub, 50).(*image.RGBA)
		if b := got.Bounds(); b.Dx() != 50 || b.Dy() != 50 {
			t.Fatalf("bounds = %v, want 50x50", b)
		}
		for y := 0; y < 50; y++ {
			for x := 0; x < 50; x++ {
				if c := got.RGBAAt(x, y); c != want {
					t.Fatalf("pixel (%d,%d) = %v, want %v", x, y, c, want)
				}
			}
		}
	})
}

// boxAverageReference is the exact area-average oracle: each destination pixel
// is round-half-up of its rectangular footprint, computed with plain integer
// arithmetic instead of fixed-point reciprocals.
func boxAverageReference(src *image.RGBA, width int) *image.RGBA {
	b := src.Bounds()
	height := max(b.Dy()*width/b.Dx(), 1)
	dst := image.NewRGBA(image.Rect(0, 0, width, height))
	for y := 0; y < height; y++ {
		y0, y1 := y*b.Dy()/height, (y+1)*b.Dy()/height
		for x := 0; x < width; x++ {
			x0, x1 := x*b.Dx()/width, (x+1)*b.Dx()/width
			var r, g, bl, a uint64
			for sy := y0; sy < y1; sy++ {
				for sx := x0; sx < x1; sx++ {
					c := src.RGBAAt(sx, sy)
					r += uint64(c.R)
					g += uint64(c.G)
					bl += uint64(c.B)
					a += uint64(c.A)
				}
			}
			n := uint64((x1 - x0) * (y1 - y0))
			dst.SetRGBA(x, y, color.RGBA{
				R: uint8((r + n/2) / n),
				G: uint8((g + n/2) / n),
				B: uint8((bl + n/2) / n),
				A: uint8((a + n/2) / n),
			})
		}
	}
	return dst
}

func TestScaleBoxRGBAMatchesReference(t *testing.T) {
	tests := []struct {
		width, height, maxWidth int
	}{
		{width: 1920, height: 1080, maxWidth: 1280}, // 3:2, many 1x1 and 2x2 footprints
		{width: 1920, height: 1080, maxWidth: 800},  // 12:5, 2-3 wide footprints
		{width: 1001, height: 777, maxWidth: 500},
		{width: 97, height: 61, maxWidth: 48},
		{width: 300, height: 200, maxWidth: 7}, // harsh ratio, generic accumulator path
	}
	for _, tt := range tests {
		src := patternRGBA(tt.width, tt.height)
		got := resizeToWidth(src, tt.maxWidth).(*image.RGBA)
		want := boxAverageReference(src, tt.maxWidth)
		if got.Bounds() != want.Bounds() {
			t.Fatalf("%dx%d -> %d: bounds = %v, want %v", tt.width, tt.height, tt.maxWidth, got.Bounds(), want.Bounds())
		}
		for y := 0; y < want.Bounds().Dy(); y++ {
			for x := 0; x < want.Bounds().Dx(); x++ {
				if g, w := got.RGBAAt(x, y), want.RGBAAt(x, y); g != w {
					t.Fatalf("%dx%d -> %d: pixel (%d,%d) = %v, want %v", tt.width, tt.height, tt.maxWidth, x, y, g, w)
				}
			}
		}
	}
}

func TestBoxAverageExact(t *testing.T) {
	for area := 1; area <= 64; area++ {
		reciprocal := fixedReciprocal(area)
		for sum := 0; sum <= 255*area; sum++ {
			want := uint64((sum + area/2) / area)
			if got := uint64(boxAverage(uint64(sum), area, reciprocal)); got != want {
				t.Fatalf("boxAverage(%d, %d) = %d, want %d", sum, area, got, want)
			}
		}
	}
	// Areas above the exhaustive range use the same reciprocal, whose error
	// still leaves the estimate within one correction step.
	for _, area := range []int{100, 255, 256, 999, 4096} {
		reciprocal := fixedReciprocal(area)
		for _, sum := range []int{0, 1, area / 2, area, 255 * area / 2, 255 * area} {
			want := uint64((sum + area/2) / area)
			if got := uint64(boxAverage(uint64(sum), area, reciprocal)); got != want {
				t.Fatalf("boxAverage(%d, %d) = %d, want %d", sum, area, got, want)
			}
		}
	}
}

func TestJPEGResizeRoundTrip(t *testing.T) {
	src := syntheticScreen(320, 240)
	for _, tt := range []struct {
		name     string
		maxWidth int
		wantW    int
		wantH    int
	}{
		{name: "downscaled", maxWidth: 160, wantW: 160, wantH: 120},
		{name: "untouched", maxWidth: 0, wantW: 320, wantH: 240},
	} {
		t.Run(tt.name, func(t *testing.T) {
			data, err := jpegBytes(src, 75, tt.maxWidth)
			if err != nil {
				t.Fatalf("jpegBytes: %v", err)
			}
			img, err := jpeg.Decode(bytes.NewReader(data))
			if err != nil {
				t.Fatalf("jpeg.Decode: %v", err)
			}
			if b := img.Bounds(); b.Dx() != tt.wantW || b.Dy() != tt.wantH {
				t.Fatalf("decoded bounds = %v, want %dx%d", b, tt.wantW, tt.wantH)
			}
		})
	}
}

func TestGIFResizeRoundTrip(t *testing.T) {
	frames := []image.Image{syntheticScreen(320, 240), syntheticScreen(160, 120)}
	data, err := gifBytes(frames, 50*time.Millisecond, 160)
	if err != nil {
		t.Fatalf("gifBytes: %v", err)
	}
	anim, err := gif.DecodeAll(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("gif.DecodeAll: %v", err)
	}
	if len(anim.Image) != len(frames) {
		t.Fatalf("decoded %d frames, want %d", len(anim.Image), len(frames))
	}
	for i, frame := range anim.Image {
		if b := frame.Bounds(); b.Dx() != 160 || b.Dy() != 120 {
			t.Fatalf("frame %d bounds = %v, want 160x120", i, b)
		}
	}
}

// patternRGBA builds a deterministic non-uniform frame.
func patternRGBA(width, height int) *image.RGBA {
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			img.SetRGBA(x, y, color.RGBA{
				R: uint8(x * 255 / width),
				G: uint8(y * 255 / height),
				B: uint8((x ^ y) & 0xFF),
				A: 0xFF,
			})
		}
	}
	return img
}
