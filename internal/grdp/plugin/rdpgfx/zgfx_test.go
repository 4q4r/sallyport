package rdpgfx

import (
	"strings"
	"testing"
)

func packZGFXTestBits(bits string) []byte {
	byteCount := (len(bits) + 7) / 8
	data := make([]byte, byteCount+1)
	for index, bit := range bits {
		if bit == '1' {
			data[index/8] |= 1 << (7 - index%8)
		}
	}
	data[byteCount] = byte(byteCount*8 - len(bits))
	return data
}

// A match distance beyond the history window must be rejected; adding
// zgfxHistorySize once would leave the source index negative and panic.
func TestZgfxOutputMatchRejectsOversizedDistance(t *testing.T) {
	z := newZgfxContext()
	var out []byte
	z.outputMatch(zgfxHistorySize+1, 10, &out)
	if len(out) != 0 {
		t.Fatalf("expected no output for out-of-range distance, got %d bytes", len(out))
	}
	// A distance exactly at the window size is valid (wraps to index 0).
	z.history[0] = 0xAB
	z.outputMatch(zgfxHistorySize, 1, &out)
	if len(out) != 1 || out[0] != 0xAB {
		t.Fatalf("expected wrapped history byte 0xAB, got %v", out)
	}
}

// Truncated streams must fail cleanly instead of underflowing bitsRemaining
// (uint32 wraparound) and producing a huge bogus match count.
func TestZgfxDecodeMatchCountTruncated(t *testing.T) {
	z := newZgfxContext()

	br := &bitReader{} // no data, no decodable bits
	if _, ok := z.decodeMatchCount(br); ok {
		t.Fatal("expected failure on empty stream")
	}
	if br.bitsRemaining != 0 {
		t.Fatalf("bitsRemaining underflowed: %d", br.bitsRemaining)
	}

	// All-ones prefix bits: every leading 1 doubles the count; the reader
	// must bail out once the bits run out instead of underflowing.
	br = &bitReader{data: []byte{0xFF, 0xFF}, bitPos: 8, bitsRemaining: 16}
	if _, ok := z.decodeMatchCount(br); ok {
		t.Fatal("expected failure when prefix bits exceed remaining input")
	}
}

func TestZgfxRejectsMatchBeyondSegmentOutputLimit(t *testing.T) {
	// Match token: distance 1, followed by a valid count token for 65,536.
	// The fixture is 7 bytes and exercises the real compressed-segment path.
	bits := "10001" + "00001" + strings.Repeat("1", 15) + "0" + strings.Repeat("0", 16)
	data := packZGFXTestBits(bits)
	if len(data) > 8 {
		t.Fatalf("test fixture unexpectedly grew to %d bytes", len(data))
	}

	got := newZgfxContext().Decompress(data, nil)
	if len(got) != 0 {
		t.Fatalf("oversized compressed segment produced %d bytes, want rejection", len(got))
	}
}

func TestZgfxAcceptsMaximumProtocolSegmentOutput(t *testing.T) {
	// Match token: distance 1, followed by the maximum valid 65,535-byte count.
	bits := "10001" + "00001" + strings.Repeat("1", 14) + "0" + strings.Repeat("1", 15)
	got := newZgfxContext().Decompress(packZGFXTestBits(bits), nil)
	if len(got) != zgfxMaxSegmentOutput {
		t.Fatalf("maximum valid segment produced %d bytes, want %d", len(got), zgfxMaxSegmentOutput)
	}
}
