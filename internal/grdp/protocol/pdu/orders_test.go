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

func TestFastPathPolygonSCRejectsMissingInnerFields(t *testing.T) {
	for _, tc := range []struct {
		name    string
		present byte
		control byte
		body    []byte
	}{
		{"point flags", 0x60, 0, []byte{1, 0}},
		{"x delta", 0x60, 0, []byte{1, 1, 0}},
		{"y delta", 0x60, 0, []byte{1, 2, 0, 1}},
		{"two byte delta", 0x60, 0, []byte{1, 2, 0x40, 0x80}},
		{"absolute x", 1, 0, []byte{0}},
		{"relative y", 2, TS_DELTA_COORDINATES, nil},
		{"opcode", 4, 0, nil},
		{"fill mode", 8, 0, nil},
		{"field mask", 0, TS_ZERO_FIELD_BYTE_BIT1, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := []byte{1, 0, TS_STANDARD | TS_TYPE_CHANGE | tc.control, ORDER_TYPE_POLYGON_SC, tc.present}
			data = append(data, tc.body...)
			if tc.name == "field mask" {
				data = data[:4]
				data[2] = TS_STANDARD | TS_TYPE_CHANGE
			}
			if err := new(FastPathOrdersPDU).Unpack(bytes.NewReader(data)); err == nil {
				t.Fatal("truncated PolygonSC field was accepted by FastPath Unpack")
			}
		})
	}
}

func TestFastPathPolygonSCAcceptsCompleteDeltas(t *testing.T) {
	data := []byte{1, 0, TS_STANDARD | TS_TYPE_CHANGE, ORDER_TYPE_POLYGON_SC, 0x60, 1, 3, 0, 1, 2}
	if err := new(FastPathOrdersPDU).Unpack(bytes.NewReader(data)); err != nil {
		t.Fatalf("valid small PolygonSC was rejected: %v", err)
	}
}
