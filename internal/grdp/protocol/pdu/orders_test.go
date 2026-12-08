package pdu

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestFastPathCacheBrushRejectsTruncatedCompressedBody(t *testing.T) {
	data := make([]byte, 2+1+2+2+1+7)
	binary.LittleEndian.PutUint16(data, 1)
	data[2] = TS_STANDARD | TS_SECONDARY
	data[7] = ORDER_TYPE_CACHE_BRUSH
	data[9] = 5 // bpp 5 means three bytes per palette entry
	data[10] = 8
	data[11] = 8
	data[13] = 28   // 16 encoded pixels + 4 * 3 palette bytes
	data[14] = 0xaa // only one byte follows the six-byte brush header

	if err := new(FastPathOrdersPDU).Unpack(bytes.NewReader(data)); err == nil {
		t.Fatal("truncated compressed Cache Brush body was accepted")
	}
}

func TestPolygonSCRejectsPointBodyPastOrderBoundary(t *testing.T) {
	data := []byte{
		1,    // one point
		4,    // four point-data bytes are advertised
		0, 0, // only two bytes remain in this order
	}
	order := new(PolygonSc)
	err := order.Unpack(bytes.NewReader(data), 0x0020|0x0040, false)
	if err == nil {
		t.Fatal("truncated PolygonSC point body was accepted")
	}
}
