package rdpgfx

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strconv"
	"testing"

	"remote-any-mcp/internal/grdp/core"
)

func TestAllocatingAVC444ParserPreservesStreams(t *testing.T) {
	stream := []byte{0, 0, 0, 0, 0x65, 1, 2} // zero region rectangles, one NAL payload
	for _, lc := range []uint32{0, 1, 2} {
		data := binary.LittleEndian.AppendUint32(nil, lc<<30|uint32(len(stream)))
		data = append(data, stream...)
		if lc == 0 {
			data = append(data, stream...)
		}
		a, b, gotLC, err := parseAVC444Stream(data)
		if err != nil || uint32(gotLC) != lc {
			t.Fatalf("LC %d: %v", lc, err)
		}
		if lc != 2 && (a == nil || !bytes.Equal(a.h264Data, stream[4:])) {
			t.Fatalf("LC %d main stream", lc)
		}
		if lc != 1 && (b == nil || !bytes.Equal(b.h264Data, stream[4:])) {
			t.Fatalf("LC %d auxiliary stream", lc)
		}
	}
	if _, _, _, err := parseAVC444Stream([]byte{1, 2, 3}); err == nil {
		t.Fatal("truncated AVC444 header accepted")
	}
	if _, _, _, err := parseAVC444Stream([]byte{0, 0, 0, 0xc0}); err == nil {
		t.Fatal("reserved LC accepted")
	}
}

func TestBT709ReferenceEndpoints(t *testing.T) {
	for _, tc := range []struct {
		y    byte
		full bool
		want byte
	}{{0, true, 0}, {255, true, 255}, {16, false, 0}, {235, false, 255}} {
		var got [4]byte
		avc444bt709BGRA(tc.y, 128, 128, tc.full, got[:])
		if got != [4]byte{tc.want, tc.want, tc.want, 255} {
			t.Fatalf("BT709 %+v: %v", tc, got)
		}
	}
}

func TestDecoderFactoriesWithoutRegisteredBackend(t *testing.T) {
	if h264Backend != nil {
		t.Skip("a platform-specific decoder backend is registered")
	}
	if newH264Decoder() != nil || newH264DecoderSWWithWatchdog(nil) != nil {
		t.Fatal("absent backend must remain unavailable")
	}
}

func TestLegacyBitReaderCrossesByteBoundary(t *testing.T) {
	r := newBitReader([]byte{0xa5, 0xc3})
	if r.getBits(4) != 10 || r.getBits(8) != 0x5c || r.getBits(4) != 3 || r.getBit() != 0 {
		t.Fatal("MSB-first bit stream corrupted")
	}
}

func TestUncompressedRDP8SegmentOwnsOutput(t *testing.T) {
	g := &GfxHandler{zgfx: newZgfxContext()}
	input := []byte{zgfxCompressedRDP8, 1, 2, 3}
	out, pooled := g.decompressSegment(input)
	defer releaseBitmapBuf(out)
	input[1] = 9
	if !pooled || !bytes.Equal(out, []byte{1, 2, 3}) {
		t.Fatalf("segment output %x", out)
	}
}

func TestUncompressedRDP8SegmentRejectsOutputBeyondProtocolLimit(t *testing.T) {
	g := &GfxHandler{zgfx: newZgfxContext()}
	segment := make([]byte, 1+zgfxMaxSegmentOutput+1)
	segment[0] = zgfxCompressedRDP8
	if got, pooled := g.decompressSegment(segment); pooled || got != nil {
		if pooled {
			releaseBitmapBuf(got)
		}
		t.Fatalf("uncompressed segment produced %d bytes, want rejection", len(got))
	}
}

func TestMultipartAdvertisedSizeDoesNotPreallocate(t *testing.T) {
	for _, size := range []uint32{0x7fffffff, 0x80000000, 0xffffffff} {
		if got := multipartPreallocationSize(size, 6); got != 0 {
			t.Fatalf("advertised size %08x requested %d-byte preallocation", size, got)
		}
	}
	if got := multipartPreallocationSize(4, 4); got != 4 {
		t.Fatalf("valid advertised size preallocation: got %d, want 4", got)
	}
}

func TestMultipartRejectsDecodedSegmentsBeyondAdvertisedSize(t *testing.T) {
	data := binary.LittleEndian.AppendUint16(nil, 2)
	data = binary.LittleEndian.AppendUint32(data, 1)
	for _, value := range []byte{1, 2} {
		segment := []byte{zgfxCompressedRDP8, value}
		data = binary.LittleEndian.AppendUint32(data, uint32(len(segment)))
		data = append(data, segment...)
	}
	g := &GfxHandler{zgfx: newZgfxContext()}
	got, pooled := g.decompressMultipart(data)
	if pooled || got != nil {
		if pooled {
			releaseBitmapBuf(got)
		}
		t.Fatalf("multipart decoded %d bytes beyond its one-byte declaration", len(got))
	}
}

func TestMultipartRejectsOutputAboveSupportedLimitBeforeDecoding(t *testing.T) {
	data := binary.LittleEndian.AppendUint16(nil, 1)
	data = binary.LittleEndian.AppendUint32(data, uint32(core.MaxRDPImagePixels*4+1))
	segment := []byte{zgfxCompressedRDP8, 'x'}
	data = binary.LittleEndian.AppendUint32(data, uint32(len(segment)))
	data = append(data, segment...)
	g := &GfxHandler{zgfx: newZgfxContext()}

	got, pooled := g.decompressMultipart(data)
	if pooled || got != nil {
		if pooled {
			releaseBitmapBuf(got)
		}
		t.Fatalf("oversized multipart output was dispatched: %d bytes", len(got))
	}
	if g.zgfx.historyIdx != 0 || g.zgfx.history[0] != 0 {
		t.Fatal("oversized multipart output was decoded before its limit was checked")
	}
}

func TestGraphicsRejectUntrustedLengths(t *testing.T) {
	for _, length := range []uint32{0x7fffffff, 0x80000000, 0xffffffff} {
		for _, name := range []string{"multipart", "wire1", "wire2", "subcodec", "nscodec"} {
			t.Run(fmt.Sprintf("%s/%08x", name, length), func(t *testing.T) {
				defer func() {
					if recovered := recover(); recovered != nil {
						t.Fatalf("graphics length panicked: %v", recovered)
					}
				}()
				g := &GfxHandler{zgfx: newZgfxContext()}
				switch name {
				case "multipart":
					data := make([]byte, 10)
					binary.LittleEndian.PutUint16(data, 1)
					binary.LittleEndian.PutUint32(data[6:], length)
					out, pooled := g.decompressMultipart(data)
					if pooled || out != nil {
						t.Fatal("malformed multipart dispatched")
					}
				case "wire1":
					data := make([]byte, 17)
					binary.LittleEndian.PutUint32(data[13:], length)
					g.onWireToSurface1Decode(data, false)
				case "wire2":
					data := make([]byte, 13)
					binary.LittleEndian.PutUint32(data[9:], length)
					g.onWireToSurface2Decode(data, false)
				case "subcodec":
					data := make([]byte, 13)
					binary.LittleEndian.PutUint32(data[8:], length)
					new(clearCodecCtx).decodeSubcodec(data, 1, 1, make([]byte, 4))
				case "nscodec":
					data := make([]byte, 21)
					binary.LittleEndian.PutUint32(data, length)
					if decodeNSCodec(data, 1, 1, make([]byte, 4), 0, 0, 1, 1) {
						t.Fatal("malformed NSCodec dispatched")
					}
				}
			})
		}
	}
}

func TestCreateSurfaceRejectsUnsupportedDimensions(t *testing.T) {
	g := &GfxHandler{surfaces: make(map[uint16]*surface)}
	data := make([]byte, 7)
	binary.LittleEndian.PutUint16(data, 1)
	binary.LittleEndian.PutUint16(data[2:], 16_385)
	binary.LittleEndian.PutUint16(data[4:], 1)
	g.onCreateSurface(data)
	if _, ok := g.surfaces[1]; ok {
		t.Fatal("surface above the supported image width was created")
	}
}

func TestWireToSurfaceRejectsRectangleOutsideSupportedImageWidth(t *testing.T) {
	s := &surface{width: 2, height: 2, data: make([]byte, 2*2*4), mapped: true}
	updates := 0
	g := &GfxHandler{
		surfaces: map[uint16]*surface{1: s},
		onBitmap: func([]BitmapUpdate) { updates++ },
	}
	data := make([]byte, 17)
	binary.LittleEndian.PutUint16(data, 1)
	binary.LittleEndian.PutUint16(data[9:], 16_385)
	binary.LittleEndian.PutUint16(data[11:], 1)
	g.onWireToSurface1Decode(data, false)
	if updates != 0 {
		t.Fatalf("unsupported wire rectangle emitted %d updates", updates)
	}
}

func TestCreateSurfaceRejectsDimensionProductOverflowOn32Bit(t *testing.T) {
	if strconv.IntSize != 32 {
		t.Skip("the overflow is specific to 32-bit int arithmetic")
	}
	g := &GfxHandler{surfaces: make(map[uint16]*surface)}
	data := make([]byte, 7)
	binary.LittleEndian.PutUint16(data, 1)
	binary.LittleEndian.PutUint16(data[2:], 65_535)
	binary.LittleEndian.PutUint16(data[4:], 65_535)
	defer func() {
		if recovered := recover(); recovered != nil {
			t.Fatalf("surface dimension overflow panicked before rejection: %v", recovered)
		}
	}()
	g.onCreateSurface(data)
	if _, ok := g.surfaces[1]; ok {
		t.Fatal("surface with overflowing dimensions was created")
	}
}

func TestSolidFillClipsTheOutputRectangleToTheSurface(t *testing.T) {
	s := &surface{width: 2, height: 2, data: make([]byte, 2*2*4), mapped: true}
	var got []BitmapUpdate
	g := &GfxHandler{
		surfaces: map[uint16]*surface{1: s},
		onBitmap: func(updates []BitmapUpdate) {
			for _, update := range updates {
				update.Data = bytes.Clone(update.Data)
				got = append(got, update)
			}
		},
	}
	data := make([]byte, 16)
	binary.LittleEndian.PutUint16(data, 1)
	binary.LittleEndian.PutUint16(data[6:], 1)
	binary.LittleEndian.PutUint16(data[12:], 3)
	binary.LittleEndian.PutUint16(data[14:], 2)
	g.onSolidFill(data)
	if len(got) != 1 {
		t.Fatalf("got %d updates, want one clipped update", len(got))
	}
	if got[0].Width != 2 || got[0].Height != 2 || len(got[0].Data) != 16 {
		t.Fatalf("update dimensions/data: %dx%d/%d bytes, want 2x2/16 bytes", got[0].Width, got[0].Height, len(got[0].Data))
	}
}

func TestSurfaceToSurfaceRejectsSourceRectangleOutsideSurface(t *testing.T) {
	src := &surface{width: 2, height: 2, data: make([]byte, 2*2*4)}
	dst := &surface{width: 2, height: 2, data: make([]byte, 2*2*4), mapped: true}
	updates := 0
	g := &GfxHandler{
		surfaces: map[uint16]*surface{1: src, 2: dst},
		onBitmap: func([]BitmapUpdate) { updates++ },
	}
	data := make([]byte, 18)
	binary.LittleEndian.PutUint16(data, 1)
	binary.LittleEndian.PutUint16(data[2:], 2)
	binary.LittleEndian.PutUint16(data[8:], 3)
	binary.LittleEndian.PutUint16(data[10:], 2)
	binary.LittleEndian.PutUint16(data[12:], 1)
	g.onSurfaceToSurface(data)
	if updates != 0 {
		t.Fatalf("out-of-bounds source rectangle emitted %d updates", updates)
	}
}

func TestSurfaceToCacheRejectsSourceRectangleOutsideSurface(t *testing.T) {
	src := &surface{width: 2, height: 2, data: make([]byte, 2*2*4)}
	g := &GfxHandler{
		surfaces:     map[uint16]*surface{1: src},
		cacheEntries: make(map[uint16]cacheEntry),
	}
	data := make([]byte, 20)
	binary.LittleEndian.PutUint16(data, 1)
	binary.LittleEndian.PutUint16(data[10:], 3)
	binary.LittleEndian.PutUint16(data[16:], 3)
	binary.LittleEndian.PutUint16(data[18:], 2)
	g.onSurfaceToCache(data)
	if _, ok := g.cacheEntries[3]; ok {
		t.Fatal("out-of-bounds source rectangle was cached")
	}
}

func TestNSCodecRejectsUnsupportedDimensions(t *testing.T) {
	if decodeNSCodec(make([]byte, 20), 16_385, 1, make([]byte, 2*2*4), 0, 0, 2, 2) {
		t.Fatal("NSCodec accepted dimensions above the supported image width")
	}
}

func TestUncompressedPixelFormatsPreserveBytesAndClearTail(t *testing.T) {
	for _, tc := range []struct {
		name   string
		format uint8
	}{
		{"xrgb", pixelFormatXRGB8888}, {"argb", pixelFormatARGB8888},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := []byte{1, 2, 3, 255}
			out := decodeUncompressed(input, 2, 1, tc.format)
			defer releaseBitmapBuf(out)
			input[0] = 99
			if !bytes.Equal(out, []byte{1, 2, 3, 255, 0, 0, 0, 0}) {
				t.Fatalf("decoded %x", out)
			}
		})
	}
}
