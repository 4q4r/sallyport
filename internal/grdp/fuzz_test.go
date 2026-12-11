package grdp

import "testing"

// FuzzBitmapConvert bounds every Bitmap pixel converter: arbitrary depths,
// dimensions and payload lengths must never panic or read/write out of bounds.
// Depths outside the negotiated set (0, 1, 4, 8, >4-byte strides) must fall
// back to the untouched output, not to an out-of-range access.
func FuzzBitmapConvert(f *testing.F) {
	f.Add(uint8(32), uint8(32), uint8(4), uint8(4), []byte{0, 1, 2, 3, 4, 5, 6, 7})
	f.Add(uint8(24), uint8(24), uint8(2), uint8(2), []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11})
	f.Add(uint8(16), uint8(15), uint8(3), uint8(3), []byte{0, 1, 2, 3})
	f.Add(uint8(8), uint8(0), uint8(0), uint8(0), []byte{})
	f.Fuzz(func(t *testing.T, bpp, srcBPP, width, height uint8, data []byte) {
		bm := Bitmap{
			Width:           int(width) % 128,
			Height:          int(height) % 128,
			BitsPerPixel:    int(bpp) % 9,
			SrcBitsPerPixel: int(srcBPP),
			Data:            data,
			DestLeft:        0,
			DestTop:         0,
			DestRight:       int(width) % 128,
			DestBottom:      int(height) % 128,
		}
		if dst := bm.FillRGBA(nil); dst == nil {
			t.Fatal("FillRGBA returned no image")
		}
		_ = bm.FillBGRA(nil)
		_ = bm.RGBA()
	})
}
