package grdp

import (
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"testing"

	"github.com/4q4r/sallyport/internal/grdp/core"
	"github.com/4q4r/sallyport/internal/grdp/emission"
	"github.com/4q4r/sallyport/internal/grdp/plugin"
	"github.com/4q4r/sallyport/internal/grdp/protocol/pdu"
)

type sessionTestTransport struct{ emitter *emission.Emitter }

func (t *sessionTestTransport) Read([]byte) (int, error)    { return 0, nil }
func (t *sessionTestTransport) Write(p []byte) (int, error) { return len(p), nil }
func (t *sessionTestTransport) Close() error                { return nil }
func (t *sessionTestTransport) On(event, listener any) *emission.Emitter {
	return t.emitter.On(event, listener)
}
func (t *sessionTestTransport) Once(event, listener any) *emission.Emitter {
	return t.emitter.Once(event, listener)
}
func (t *sessionTestTransport) Emit(event any, arguments ...any) *emission.Emitter {
	return t.emitter.Emit(event, arguments...)
}

type sessionChannelFixture struct {
	pending bool
	reset   int
	calls   int
}

func (*sessionChannelFixture) GetType() (string, uint32) {
	return "session", plugin.CHANNEL_OPTION_INITIALIZED
}
func (*sessionChannelFixture) Sender(core.ChannelSender) {}
func (s *sessionChannelFixture) Process([]byte) {
	s.pending = true
	s.calls++
}
func (s *sessionChannelFixture) ResetReassembly() {
	s.pending = false
	s.reset++
}

// 15 bpp sources must decode as RGB555 (5-5-5), not RGB565.
// RGB555 pure red 0x7C00, big-endian on the wire.
func TestFillBGRA15bpp(t *testing.T) {
	bm := Bitmap{Width: 1, Height: 1, BitsPerPixel: 2, SrcBitsPerPixel: 15, Data: []byte{0x7C, 0x00}}
	out := bm.FillBGRA(nil)
	if out[2] != 0xF8 || out[0] != 0 || out[1] != 0 || out[3] != 0xFF {
		t.Errorf("15bpp red decoded as %v, want BGRA(0,0,0xF8,0xFF)", out)
	}
}

// 16 bpp sources stay RGB565 (5-6-5).  RGB565 pure green 0x07E0.
func TestFillBGRA16bpp(t *testing.T) {
	bm := Bitmap{Width: 1, Height: 1, BitsPerPixel: 2, SrcBitsPerPixel: 16, Data: []byte{0x07, 0xE0}}
	out := bm.FillBGRA(nil)
	if out[1] != 0xFC || out[0] != 0 || out[2] != 0 || out[3] != 0xFF {
		t.Errorf("16bpp green decoded as %v, want BGRA(0,0xFC,0,0xFF)", out)
	}
}

// SrcBitsPerPixel == 0 must behave as 16 bpp (RGB565) for 2-byte pixels.
func TestFillBGRADefaultSrcDepth(t *testing.T) {
	bm := Bitmap{Width: 1, Height: 1, BitsPerPixel: 2, Data: []byte{0x07, 0xE0}}
	out := bm.FillBGRA(nil)
	if out[1] != 0xFC {
		t.Errorf("default depth decoded as %v, want G=0xFC", out)
	}
}

// Unsupported depths (BitsPerPixel 0 = 1/4/8 bpp indexed) must return a
// zeroed buffer without panicking (previously a divide-by-zero).
func TestFillBGRAUnsupportedDepth(t *testing.T) {
	bm := Bitmap{Width: 2, Height: 2, BitsPerPixel: 0, Data: []byte{1, 2, 3}}
	out := bm.FillBGRA(nil)
	if len(out) != 16 {
		t.Fatalf("len = %d, want 16", len(out))
	}
	for i, b := range out {
		if b != 0 {
			t.Fatalf("out[%d] = %d, want 0", i, b)
		}
	}
	if rgba := bm.FillRGBA(nil); rgba == nil {
		t.Fatal("FillRGBA returned nil for unsupported depth")
	}
}

func TestFailedReconnectReleasesPriorConnectionReassembly(t *testing.T) {
	transport := &sessionTestTransport{emitter: emission.NewEmitter()}
	channels := plugin.NewChannels(transport)
	channel := &sessionChannelFixture{pending: true}
	channels.Register(channel)

	client := &RdpClient{
		hostPort: "example.invalid:3389",
		channels: channels,
		dialer:   func(string) (net.Conn, error) { return nil, errors.New("fixture dial failure") },
	}
	if err := client.doLogin(nil); err == nil {
		t.Fatal("fixture reconnect unexpectedly succeeded")
	}
	if channel.pending || channel.reset != 1 {
		t.Fatalf("failed reconnect left old channel pending=%t resets=%d", channel.pending, channel.reset)
	}
	outer := binary.LittleEndian.AppendUint32(nil, 1)
	outer = binary.LittleEndian.AppendUint32(outer, plugin.CHANNEL_FLAG_FIRST|plugin.CHANNEL_FLAG_LAST)
	outer = append(outer, 'x')
	transport.Emit("channel", "session", outer)
	if channel.calls != 0 {
		t.Fatal("old connection accepted channel data after reconnect failure")
	}
}

func TestClassicBitmapBatchRejectsCumulativeDecodedOutput(t *testing.T) {
	g := &RdpClient{decompressPool: sync.Pool{New: func() any { return new([]byte) }}}
	var rects []pdu.BitmapData
	for i := range 3 {
		rects = append(rects, pdu.BitmapData{DestLeft: uint16(i), Width: 1, Height: 1,
			BitsPerPixel: 32, Flags: pdu.BITMAP_COMPRESSION, BitmapDataStream: []byte{0}})
	}
	for range 2 {
		calls := 0
		g.paintBitmapBatch(rects, func(bitmaps []Bitmap) {
			calls++
			if len(bitmaps) != 2 {
				t.Fatalf("paint retained %d rectangles, want two within 8 bytes", len(bitmaps))
			}
			for i, b := range bitmaps {
				if b.DestLeft != i || len(b.Data) != 4 {
					t.Fatalf("bitmap %d changed order or data size: %+v", i, b)
				}
			}
		}, 8)
		if calls != 1 {
			t.Fatalf("paint calls=%d, want one", calls)
		}
	}
}

func TestClassicBitmapBatchPolicyArithmetic(t *testing.T) {
	budget := bitmapBatchBudget{limit: maxClassicBitmapBatchBytes}
	for range 4 {
		if !budget.reserve(64 << 20) {
			t.Fatal("valid aggregate output was rejected")
		}
	}
	if budget.reserve(1) || budget.reserve(^uint64(0)) {
		t.Fatal("oversized aggregate output was accepted")
	}
	if budget.used != 256<<20 {
		t.Fatalf("rejection changed accounted bytes: %d", budget.used)
	}
}

func TestClassicBitmapCallbackKeepsSmallBatchAndRecoversBudgetAfterPanic(t *testing.T) {
	g := &RdpClient{pdu: pdu.NewClient(&sessionTestTransport{emitter: emission.NewEmitter()}),
		decompressPool: sync.Pool{New: func() any { return new([]byte) }}}
	rect := pdu.BitmapData{Width: 1, Height: 1, BitsPerPixel: 32,
		Flags: pdu.BITMAP_COMPRESSION, BitmapDataStream: []byte{0}}
	calls := 0
	g.OnBitmap(func(bitmaps []Bitmap) {
		calls++
		if len(bitmaps) != 2 || len(bitmaps[0].Data) != 4 || len(bitmaps[1].Data) != 4 {
			t.Fatalf("valid small batch changed: %+v", bitmaps)
		}
	})
	g.pdu.Emit("bitmap", []pdu.BitmapData{rect, rect})
	if calls != 1 {
		t.Fatalf("public bitmap callback calls=%d, want 1", calls)
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("paint panic was swallowed")
			}
		}()
		g.paintBitmapBatch([]pdu.BitmapData{rect}, func([]Bitmap) { panic("fixture") }, 4)
	}()
	g.paintBitmapBatch([]pdu.BitmapData{rect}, func(bitmaps []Bitmap) {
		if len(bitmaps) != 1 {
			t.Fatal("previous paint failure retained the batch budget")
		}
	}, 4)
}
