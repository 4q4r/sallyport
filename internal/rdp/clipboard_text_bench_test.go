package rdp

import (
	"fmt"
	"testing"
)

// clipboardBlock builds a valid NUL-terminated UTF-16LE buffer of exactly size
// bytes (size must be even and at least 2).
func clipboardBlock(size int) []byte {
	units := size / 2
	buf := make([]byte, size)
	for i := 0; i < units-1; i++ {
		buf[2*i] = byte('a' + i%26)
	}
	// The final code unit stays NUL: the decoder stops there.
	return buf
}

func BenchmarkDecodeClipboardText(b *testing.B) {
	sizes := []int{64, 1 << 10, 64 << 10, 1 << 20}
	for _, size := range sizes {
		buf := clipboardBlock(size)
		want := (size/2 - 1)
		b.Run(fmt.Sprintf("bytes=%d", size), func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(size))
			var got string
			for b.Loop() {
				var err error
				got, err = decodeClipboardText(buf)
				if err != nil {
					b.Fatal(err)
				}
			}
			if len(got) != want {
				b.Fatalf("decoded %d bytes, want %d", len(got), want)
			}
		})
	}

	// The rejection paths are cheap but sit on the clipboard hot path too.
	unterminated := make([]byte, 64)
	for i := 0; i < len(unterminated); i += 2 {
		unterminated[i] = 'a'
	}
	invalid := []struct {
		name string
		buf  []byte
	}{
		{name: "error=empty", buf: nil},
		{name: "error=odd", buf: []byte{0x41}},
		{name: "error=unterminated", buf: unterminated},
	}
	for _, tc := range invalid {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := decodeClipboardText(tc.buf); err == nil {
					b.Fatal("expected a decode error")
				}
			}
		})
	}
}
