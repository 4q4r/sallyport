package rdp

import (
	"image"
	"testing"
)

// syntheticScreen builds a deterministic 1920x1080 RGBA frame with gradients
// and per-pixel variation, so JPEG entropy is closer to a real desktop than a
// flat fill.
func syntheticScreen(width, height int) *image.RGBA {
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	for y := 0; y < height; y++ {
		row := img.Pix[y*img.Stride : y*img.Stride+width*4]
		for x := 0; x < width; x++ {
			i := x * 4
			row[i+0] = byte(x * 255 / width)
			row[i+1] = byte(y * 255 / height)
			row[i+2] = byte((x ^ y) & 0xff)
			row[i+3] = 0xff
		}
	}
	return img
}

func BenchmarkJPEGBytes(b *testing.B) {
	img := syntheticScreen(1920, 1080)

	b.Run("1920x1080-quality75", func(b *testing.B) {
		b.ReportAllocs()
		var out []byte
		for b.Loop() {
			var err error
			out, err = jpegBytes(img, 75, 0)
			if err != nil {
				b.Fatal(err)
			}
		}
		if len(out) == 0 {
			b.Fatal("empty JPEG")
		}
	})

	// The screenshot path may downscale before encoding; keep that branch
	// measured as well.
	b.Run("1920x1080-quality75-maxwidth1280", func(b *testing.B) {
		b.ReportAllocs()
		var out []byte
		for b.Loop() {
			var err error
			out, err = jpegBytes(img, 75, 1280)
			if err != nil {
				b.Fatal(err)
			}
		}
		if len(out) == 0 {
			b.Fatal("empty JPEG")
		}
	})
}
