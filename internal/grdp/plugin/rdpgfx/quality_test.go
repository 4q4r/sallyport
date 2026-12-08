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

func TestRDPGFXRetainedSurfaceAndCacheShareAggregateBudget(t *testing.T) {
	g := &GfxHandler{
		memoryBudget: newGfxMemoryBudget(24),
		surfaces:     make(map[uint16]*surface),
		cacheEntries: make(map[uint16]cacheEntry),
	}

	createSurface := func(id, width, height uint16) {
		data := make([]byte, 7)
		binary.LittleEndian.PutUint16(data, id)
		binary.LittleEndian.PutUint16(data[2:], width)
		binary.LittleEndian.PutUint16(data[4:], height)
		g.onCreateSurface(data)
	}
	createSurface(1, 2, 2) // 16 retained bytes.
	createSurface(2, 2, 2) // Must be rejected: aggregate would exceed 24 bytes.
	if len(g.surfaces) != 1 || g.memoryBudget.used() != 16 {
		t.Fatalf("surfaces=%d retained=%d, want one 16-byte surface", len(g.surfaces), g.memoryBudget.used())
	}

	cacheRect := make([]byte, 20)
	binary.LittleEndian.PutUint16(cacheRect, 1)
	binary.LittleEndian.PutUint16(cacheRect[10:], 3)
	binary.LittleEndian.PutUint16(cacheRect[16:], 1)
	binary.LittleEndian.PutUint16(cacheRect[18:], 1)
	g.onSurfaceToCache(cacheRect) // 4 more retained bytes.
	if g.memoryBudget.used() != 20 {
		t.Fatalf("retained after first cache entry=%d, want 20", g.memoryBudget.used())
	}

	binary.LittleEndian.PutUint16(cacheRect[10:], 4)
	g.onSurfaceToCache(cacheRect)
	if g.memoryBudget.used() != 24 || len(g.cacheEntries) != 2 {
		t.Fatalf("cache entries=%d retained=%d, want two entries and 24 bytes", len(g.cacheEntries), g.memoryBudget.used())
	}

	g.onEvictCacheEntry([]byte{3, 0})
	createSurface(2, 1, 1)
	if len(g.surfaces) != 2 || g.memoryBudget.used() != 24 {
		t.Fatalf("eviction did not release retained bytes: surfaces=%d used=%d", len(g.surfaces), g.memoryBudget.used())
	}
}

func TestRDPGFXSurfaceReplacementPreservesOldSurfaceWhenPeakBudgetIsFull(t *testing.T) {
	budget := newGfxMemoryBudget(24)
	g := &GfxHandler{
		memoryBudget: budget,
		surfaces:     make(map[uint16]*surface),
		cacheEntries: make(map[uint16]cacheEntry),
	}

	create := func(width, height uint16) {
		data := make([]byte, 7)
		binary.LittleEndian.PutUint16(data, 1)
		binary.LittleEndian.PutUint16(data[2:], width)
		binary.LittleEndian.PutUint16(data[4:], height)
		g.onCreateSurface(data)
	}
	create(2, 2)
	create(3, 2)
	if got := g.surfaces[1]; got.width != 2 || got.height != 2 || len(got.data) != 16 {
		t.Fatalf("over-budget replacement changed the old surface: %dx%d/%d bytes", got.width, got.height, len(got.data))
	}
	if budget.used() != 16 {
		t.Fatalf("rejected replacement charged %d bytes, want 16", budget.used())
	}
}

func TestRDPGFXCacheReplacementPreservesOldEntryWhenPeakBudgetIsFull(t *testing.T) {
	budget := newGfxMemoryBudget(24)
	g := &GfxHandler{
		memoryBudget: budget,
		surfaces: map[uint16]*surface{
			1: {width: 2, height: 2, data: make([]byte, 16), reservedBytes: 16},
		},
		cacheEntries: map[uint16]cacheEntry{
			2: {data: make([]byte, 4), width: 1, height: 1, reservedBytes: 4},
		},
	}
	if !budget.reserveRetained(20) {
		t.Fatal("failed to reserve the surface and existing cache fixture")
	}

	data := make([]byte, 20)
	binary.LittleEndian.PutUint16(data, 1)
	binary.LittleEndian.PutUint16(data[10:], 2)
	binary.LittleEndian.PutUint16(data[16:], 2)
	binary.LittleEndian.PutUint16(data[18:], 1)
	g.onSurfaceToCache(data)

	entry := g.cacheEntries[2]
	if entry.width != 1 || entry.height != 1 || len(entry.data) != 4 {
		t.Fatalf("over-budget replacement changed old cache entry to %dx%d/%d bytes", entry.width, entry.height, len(entry.data))
	}
	if budget.used() != 20 {
		t.Fatalf("rejected replacement charged %d bytes, want 20", budget.used())
	}
}

func TestRFXProgressiveTileCacheSharesAggregateBudget(t *testing.T) {
	const tileCacheBytes = uint64(6 * 4096 * 2)
	budget := newGfxMemoryBudget(tileCacheBytes)
	decoder := newRfxProgressiveDecoder(budget)

	newTile := func() *rfxTileCoeffs {
		return &rfxTileCoeffs{
			y:      new(coeffArr),
			cb:     new(coeffArr),
			cr:     new(coeffArr),
			signY:  new(coeffArr),
			signCb: new(coeffArr),
			signCr: new(coeffArr),
		}
	}
	if !decoder.storeTileCache(1, newTile()) {
		t.Fatal("first progressive tile was rejected at the budget boundary")
	}
	if budget.used() != tileCacheBytes {
		t.Fatalf("progressive tile cache charged %d bytes, want %d", budget.used(), tileCacheBytes)
	}
	if decoder.storeTileCache(2, newTile()) {
		t.Fatal("second progressive tile exceeded the aggregate budget")
	}
	if len(decoder.tileCache) != 1 || budget.used() != tileCacheBytes {
		t.Fatalf("over-budget tile changed cache state: entries=%d used=%d", len(decoder.tileCache), budget.used())
	}

	decoder.Reset()
	if budget.used() != 0 {
		t.Fatalf("progressive cache reset left %d bytes reserved", budget.used())
	}
}

func TestAVC444RetainedPlanesShareAggregateBudget(t *testing.T) {
	budget := newGfxMemoryBudget(12)
	g := &GfxHandler{memoryBudget: budget}
	frame := &H264FrameI420{
		Width: 2, Height: 2,
		Y: []byte{1, 2, 3, 4},
		U: []byte{5},
		V: []byte{6},
	}

	g.updateAVC444YCache(frame)
	if got := budget.used(); got != 6 {
		t.Fatalf("AVC444 Y/U/V cache charged %d bytes, want 6", got)
	}
	g.copyAVC444YToIDRCache()
	if got := budget.used(); got != 12 {
		t.Fatalf("AVC444 IDR snapshot charged %d bytes, want 12", got)
	}
	g.maybeCacheStream1IDR([]byte("idr"))
	if len(g.lastStream1IDR) != 0 || budget.used() != 12 {
		t.Fatalf("over-budget IDR packet cache retained %d bytes; total budget use=%d", len(g.lastStream1IDR), budget.used())
	}

	g.clearRetainedState()
	if budget.used() != 0 {
		t.Fatalf("retained RDPGFX cleanup left %d bytes reserved", budget.used())
	}
}

func TestAVC444PlaneReplacementPreservesOldCacheWhenPeakBudgetIsFull(t *testing.T) {
	budget := newGfxMemoryBudget(12)
	g := &GfxHandler{memoryBudget: budget}
	first := &H264FrameI420{
		Width: 2, Height: 2,
		Y: []byte{1, 2, 3, 4}, U: []byte{5}, V: []byte{6},
	}
	g.updateAVC444YCache(first)
	g.copyAVC444YToIDRCache()
	if budget.used() != 12 {
		t.Fatalf("fixture used %d bytes, want 12", budget.used())
	}

	replacement := &H264FrameI420{
		Width: 4, Height: 2,
		Y: make([]byte, 8), U: make([]byte, 2), V: make([]byte, 2),
	}
	g.updateAVC444YCache(replacement)

	if g.avc444YPlane.w != 2 || g.avc444YPlane.h != 2 || len(g.avc444YPlane.data) != 4 {
		t.Fatalf("rejected replacement discarded old plane: %dx%d/%d bytes",
			g.avc444YPlane.w, g.avc444YPlane.h, len(g.avc444YPlane.data))
	}
	if budget.used() != 12 {
		t.Fatalf("rejected replacement changed budget use to %d, want 12", budget.used())
	}
}

func TestStream1IDRReplacementPreservesOldCacheWhenPeakBudgetIsFull(t *testing.T) {
	budget := newGfxMemoryBudget(8)
	g := &GfxHandler{memoryBudget: budget}
	oldIDR := []byte{0, 0, 0, 1, 0x65}
	g.framesDecoded.Store(7)
	g.maybeCacheStream1IDR(oldIDR)
	if !bytes.Equal(g.lastStream1IDR, oldIDR) || g.lastStream1IDRTime.IsZero() || g.lastStream1IDRFrame != 7 {
		t.Fatal("initial IDR cache was not retained with its metadata")
	}
	if !budget.reserveRetained(3) {
		t.Fatal("failed to reserve the competing retained-cache fixture")
	}

	g.framesDecoded.Store(9)
	g.maybeCacheStream1IDR([]byte{0, 0, 0, 1, 0x65, 1, 2, 3})
	if !bytes.Equal(g.lastStream1IDR, oldIDR) {
		t.Fatalf("rejected replacement discarded old IDR cache: %x", g.lastStream1IDR)
	}
	if g.lastStream1IDRTime.IsZero() || g.lastStream1IDRFrame != 7 {
		t.Fatalf("rejected replacement changed old IDR metadata: time=%v frame=%d",
			g.lastStream1IDRTime, g.lastStream1IDRFrame)
	}
	if budget.used() != 8 {
		t.Fatalf("rejected replacement changed budget use to %d, want 8", budget.used())
	}
}

func TestRDPGFXDecodePDUsRejectsOversizedPDUlength(t *testing.T) {
	data := make([]byte, headerSize)
	binary.LittleEndian.PutUint32(data[4:], 0x80000000)

	(&GfxHandler{}).decodePDUs(data)
}

func TestRDPGFXDroppedFrameScanRejectsOversizedPDUlength(t *testing.T) {
	data := make([]byte, headerSize)
	binary.LittleEndian.PutUint32(data[4:], 0x80000000)

	(&GfxHandler{}).ackDroppedFrames(decodePkt{data: data})
}

func TestRDPGFXRejectsOversizedRemoteFXRectangleBeforeAllocating(t *testing.T) {
	called := false
	g := &GfxHandler{
		memoryBudget: newGfxMemoryBudget(maxGfxMemoryBytes),
		onBitmap: func([]BitmapUpdate) {
			called = true
		},
	}
	s := &surface{
		width:  2,
		height: 2,
		data:   make([]byte, 2*2*4),
		mapped: true,
	}

	g.emitCaVideoRects(s, []rfxRect{{x: 0, y: 0, w: 65535, h: 32769}})
	if called {
		t.Fatal("oversized RemoteFX rectangle was emitted")
	}
	if used := g.gfxMemoryBudget().used(); used != 0 {
		t.Fatalf("oversized RemoteFX rectangle retained %d bytes", used)
	}
}

func TestDecodeSurfaceRFXRejectsUnsupportedDimensions(t *testing.T) {
	if got := DecodeSurfaceRFX(nil, core.MaxRDPImageWidth+1, 1); got != nil {
		t.Fatalf("unsupported image dimensions returned %d bytes", len(got))
	}
}

func TestRFXDecodeRejectsOversizedBlockLength(t *testing.T) {
	data := make([]byte, 6)
	binary.LittleEndian.PutUint16(data, wbtSync)
	binary.LittleEndian.PutUint32(data[2:], 0x80000000)

	newRfxDecoder().Decode(data, 0, 0, nil, 0, 0)
}

func TestRFXTileSetRejectsOversizedTileBlockLength(t *testing.T) {
	data := make([]byte, 20)
	binary.LittleEndian.PutUint16(data, cbtTileset)
	binary.LittleEndian.PutUint16(data[8:], 1)
	binary.LittleEndian.PutUint16(data[14:], cbtTile)
	binary.LittleEndian.PutUint32(data[16:], 0x80000000)

	newRfxDecoder().decodeTileset(data, 0, 0, nil, 0, 0)
}

func TestRDPGFXPendingUpdatesAreChargedBeforeRectangleCopies(t *testing.T) {
	var callbackBytes uint64
	var callbackUpdates int
	var gfx *GfxHandler
	g := &GfxHandler{
		memoryBudget: newGfxMemoryBudget(32),
		surfaces:     make(map[uint16]*surface),
		cacheEntries: make(map[uint16]cacheEntry),
		onBitmap: func(updates []BitmapUpdate) {
			callbackUpdates += len(updates)
			callbackBytes = max(callbackBytes, gfx.memoryBudget.used())
		},
	}
	gfx = g
	data := make([]byte, 7)
	binary.LittleEndian.PutUint16(data, 1)
	binary.LittleEndian.PutUint16(data[2:], 2)
	binary.LittleEndian.PutUint16(data[4:], 2)
	g.onCreateSurface(data) // Surface retains 16 bytes.
	g.surfaces[1].mapped = true

	fill := make([]byte, 8+3*8)
	binary.LittleEndian.PutUint16(fill, 1)
	binary.LittleEndian.PutUint16(fill[6:], 3)
	for i := 0; i < 3; i++ {
		offset := 8 + i*8
		binary.LittleEndian.PutUint16(fill[offset+4:], 1)
		binary.LittleEndian.PutUint16(fill[offset+6:], 2) // Each update copies 8 pixels bytes.
	}
	g.onSolidFill(fill)

	if callbackUpdates != 3 || callbackBytes != 32 {
		t.Fatalf("callbacks got %d updates with peak %d charged bytes; want 3 updates within 32 bytes", callbackUpdates, callbackBytes)
	}
	if got := g.memoryBudget.used(); got != 16 {
		t.Fatalf("pending update release left %d bytes charged, want retained surface's 16", got)
	}
}

func TestRDPGFXQueuedDecodedPacketsShareAggregateBudget(t *testing.T) {
	g := &GfxHandler{
		memoryBudget: newGfxMemoryBudget(6),
		decodeCh:     make(chan decodePkt, 1024),
		doneCh:       make(chan struct{}),
		zgfx:         newZgfxContext(),
	}
	packet := []byte{0x7f, 1, 2} // Unknown descriptor is retained as one opaque decoded packet.
	g.Process(packet)
	g.Process(packet)
	g.Process(packet)

	if len(g.decodeCh) != 2 || g.memoryBudget.used() != 6 {
		t.Fatalf("queued=%d charged=%d, want two 3-byte packets at the 6-byte budget", len(g.decodeCh), g.memoryBudget.used())
	}
}

func TestRDPGFXProcessReleasesReservationAfterRecoveredPanic(t *testing.T) {
	budget := newGfxMemoryBudget(zgfxMaxSegmentOutput)
	g := &GfxHandler{
		memoryBudget: budget,
		decodeCh:     make(chan decodePkt, 1),
		doneCh:       make(chan struct{}),
		zgfx:         nil,
	}

	g.Process([]byte{zgfxSingle, 0x20, 0, 0, 0})
	if got := budget.used(); got != 0 {
		t.Fatalf("recovered decoder panic leaked %d bytes from the packet budget", got)
	}
}

func TestRDPGFXActivePacketRemainsChargedThroughDecodeAndCallback(t *testing.T) {
	callbackEntered := make(chan struct{})
	callbackRelease := make(chan struct{})
	g := &GfxHandler{
		memoryBudget: newGfxMemoryBudget(64),
		surfaces: map[uint16]*surface{
			1: {width: 2, height: 2, data: make([]byte, 16), mapped: true, reservedBytes: 16},
		},
		cacheEntries: make(map[uint16]cacheEntry),
		decodeCh:     make(chan decodePkt, 1),
		doneCh:       make(chan struct{}),
		zgfx:         newZgfxContext(),
		onBitmap: func([]BitmapUpdate) {
			close(callbackEntered)
			<-callbackRelease
		},
	}
	if !g.memoryBudget.reserveRetained(16) {
		t.Fatal("could not reserve the test surface")
	}

	pdu := make([]byte, 8+8+8)
	binary.LittleEndian.PutUint16(pdu, cmdidSolidFill)
	binary.LittleEndian.PutUint32(pdu[4:], uint32(len(pdu)))
	binary.LittleEndian.PutUint16(pdu[8:], 1)
	binary.LittleEndian.PutUint16(pdu[14:], 1)
	binary.LittleEndian.PutUint16(pdu[20:], 2)
	binary.LittleEndian.PutUint16(pdu[22:], 2)
	g.Process(append([]byte{zgfxSingle, 0}, pdu...))
	if len(g.decodeCh) != 1 || g.memoryBudget.used() != uint64(len(pdu)+16) {
		t.Fatalf("queued packet state: queue=%d used=%d", len(g.decodeCh), g.memoryBudget.used())
	}

	decodeDone := make(chan struct{})
	go func() {
		g.decodePacket(<-g.decodeCh)
		close(decodeDone)
	}()
	<-callbackEntered
	if got := g.memoryBudget.used(); got != 16+uint64(len(pdu))+16 {
		t.Fatalf("active decoder and callback charged %d bytes, want %d", got, 16+len(pdu)+16)
	}
	close(callbackRelease)
	<-decodeDone
	if got := g.memoryBudget.used(); got != 16 {
		t.Fatalf("completed decoder retained %d bytes, want the 16-byte surface", got)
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

func TestSurfaceToSurfaceReleasesScratchBudgetWhenCallbackPanics(t *testing.T) {
	budget := newGfxMemoryBudget(8)
	g := &GfxHandler{
		memoryBudget: budget,
		surfaces: map[uint16]*surface{
			1: {width: 1, height: 1, data: make([]byte, 4)},
			2: {width: 1, height: 1, data: make([]byte, 4), mapped: true},
		},
		cacheEntries: make(map[uint16]cacheEntry),
		onBitmap:     func([]BitmapUpdate) { panic("fixture callback panic") },
	}
	data := make([]byte, 18)
	binary.LittleEndian.PutUint16(data, 1)
	binary.LittleEndian.PutUint16(data[2:], 2)
	binary.LittleEndian.PutUint16(data[8:], 1)
	binary.LittleEndian.PutUint16(data[10:], 1)
	binary.LittleEndian.PutUint16(data[12:], 1)

	panicked := false
	func() {
		defer func() {
			panicked = recover() != nil
		}()
		g.onSurfaceToSurface(data)
	}()
	if !panicked {
		t.Fatal("bitmap callback panic was not propagated to the decoder recovery boundary")
	}
	if got := budget.used(); got != 0 {
		t.Fatalf("callback panic leaked %d bytes from the surface-copy budget", got)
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
