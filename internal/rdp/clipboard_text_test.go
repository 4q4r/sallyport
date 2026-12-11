package rdp

import (
	"errors"
	"fmt"
	"testing"
	"unicode/utf16"
)

func TestDecodeClipboardText(t *testing.T) {
	tests := []struct {
		name    string
		buf     []byte
		want    string
		wantErr bool
	}{
		{name: "empty slice", buf: []byte{}, wantErr: true},
		{name: "single NUL", buf: utf16LEBytes(0), want: ""},
		{name: "ASCII", buf: utf16LETerminated("hello"), want: "hello"},
		{name: "BMP", buf: utf16LETerminated("Ω"), want: "Ω"},
		{name: "surrogate pair", buf: utf16LETerminated("😀"), want: "😀"},
		{name: "unterminated buffer", buf: utf16LEBytes(utf16.Encode([]rune("open"))...), wantErr: true},
		{name: "terminator is final code unit", buf: utf16LEBytes('h', 'i', 0), want: "hi"},
		{name: "truncated surrogate without terminator", buf: utf16LEBytes(0xD83D), wantErr: true},
		{name: "interior NUL with trailing garbage", buf: utf16LEBytes('a', 'b', 'c', 0, 'x', 'y'), want: "abc"},
		{name: "lone surrogate", buf: utf16LEBytes(0xD83D, 0), want: "\uFFFD"},
		{name: "odd byte length", buf: []byte{0x41}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := decodeClipboardText(tt.buf)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("decodeClipboardText(%v) = %q, nil; want error", tt.buf, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("decodeClipboardText(%v) error = %v; want nil", tt.buf, err)
			}
			if got != tt.want {
				t.Errorf("decodeClipboardText(%v) = %q, want %q", tt.buf, got, tt.want)
			}
		})
	}
}

// decodeClipboardTextReference is the pre-optimization implementation kept as
// the equivalence oracle: a []uint16 intermediate, a terminator search, and
// unicode/utf16.Decode. The optimized decoder must match it byte for byte,
// including error messages, for every input.
func decodeClipboardTextReference(buf []byte) (string, error) {
	if len(buf) == 0 {
		return "", errors.New("clipboard text block is empty")
	}
	if len(buf)%2 != 0 {
		return "", fmt.Errorf("clipboard text block has odd byte length %d", len(buf))
	}
	units := make([]uint16, len(buf)/2)
	for i := range units {
		units[i] = uint16(buf[2*i]) | uint16(buf[2*i+1])<<8
	}
	terminator := -1
	for i, unit := range units {
		if unit == 0 {
			terminator = i
			break
		}
	}
	if terminator < 0 {
		return "", fmt.Errorf("clipboard text block of %d bytes has no NUL code unit", len(buf))
	}
	return string(utf16.Decode(units[:terminator])), nil
}

// TestDecodeClipboardTextMatchesReference compares the decoder against the
// reference implementation over adversarial and pseudo-random buffers. The
// generator is a fixed xorshift, so the corpus is identical on every run.
func TestDecodeClipboardTextMatchesReference(t *testing.T) {
	cases := [][]byte{
		nil,
		{},
		{0x41},
		{0x00},
		utf16LEBytes(0),
		utf16LEBytes(0xD800),             // lone high surrogate, unterminated
		utf16LEBytes(0xDC00),             // lone low surrogate, unterminated
		utf16LEBytes(0xD800, 0),          // lone high surrogate before NUL
		utf16LEBytes(0xDC00, 0),          // lone low surrogate before NUL
		utf16LEBytes(0x41, 0xD800, 0),    // lone high at end before NUL
		utf16LEBytes(0xD800, 0xD800, 0),  // high then high
		utf16LEBytes(0xD800, 0x41, 0),    // high then BMP
		utf16LEBytes(0xD800, 0xDC00, 0),  // valid pair
		utf16LEBytes(0xDC00, 0xD800, 0),  // low then high
		utf16LEBytes(0x41, 0, 0xD800, 0), // trailing bytes after NUL are ignored
		utf16LEBytes(0x41, 0, 0xDC00, 0, 0x42),
		utf16LEBytes(0xD800, 0xDC00, 0x41, 0),
		utf16LEBytes(0x41, 0xD800, 0xDC00, 0x42, 0),
		utf16LEBytes(0xFFFF, 0xFFFD, 0x7FF, 0x800, 0),
	}

	var state uint64 = 0x9E3779B97F4A7C15
	next := func() uint64 {
		state ^= state << 13
		state ^= state >> 7
		state ^= state << 17
		return state
	}
	pool := []uint16{0, 0x41, 0x42, 0x7F, 0x80, 0x7FF, 0x800, 0x03A9, 0xD7FF,
		0xD800, 0xDBFF, 0xDC00, 0xDFFF, 0xE000, 0xFFFF}
	for range 2000 {
		n := int(next() % 80)
		units := make([]uint16, n)
		for i := range units {
			units[i] = pool[next()%uint64(len(pool))]
		}
		buf := utf16LEBytes(units...)
		switch next() % 4 {
		case 0:
			buf = append(buf, 0, 0) // terminate
		case 1:
			// keep unterminated
		case 2:
			// terminate early, then append trailing units
			cut := int(next() % uint64(len(buf)/2+1))
			trailer := make([]byte, 0, (len(buf)/2-cut)*2)
			for i := cut; i < len(buf)/2; i++ {
				trailer = append(trailer, byte(units[i]), byte(units[i]>>8))
			}
			buf = append(append(buf[:2*cut:2*cut], 0, 0), trailer...)
		case 3:
			if len(buf) > 1 {
				buf = buf[:len(buf)-1] // odd length
			}
		}
		cases = append(cases, buf)
	}

	for _, buf := range cases {
		want, wantErr := decodeClipboardTextReference(buf)
		got, gotErr := decodeClipboardText(buf)
		if (wantErr == nil) != (gotErr == nil) {
			t.Fatalf("decodeClipboardText(%x) error = %v, reference error = %v", buf, gotErr, wantErr)
		}
		if wantErr != nil {
			if gotErr.Error() != wantErr.Error() {
				t.Fatalf("decodeClipboardText(%x) error = %q, reference error = %q", buf, gotErr, wantErr)
			}
			continue
		}
		if got != want {
			t.Fatalf("decodeClipboardText(%x) = %q, reference = %q", buf, got, want)
		}
	}
}

// TestDecodeClipboardTextAllocs pins the single-buffer decoder. The old
// implementation allocated the []uint16 intermediate, the []rune result of
// utf16.Decode and the final string (29 allocs/op on a 1 MiB block); a stable
// bound here makes those intermediates impossible to reintroduce unnoticed.
func TestDecodeClipboardTextAllocs(t *testing.T) {
	const size = 1 << 20
	buf := clipboardBlock(size)
	wantLen := size/2 - 1
	allocs := testing.AllocsPerRun(10, func() {
		got, err := decodeClipboardText(buf)
		if err != nil {
			t.Fatalf("decodeClipboardText: %v", err)
		}
		if len(got) != wantLen {
			t.Fatalf("decoded %d bytes, want %d", len(got), wantLen)
		}
	})
	if allocs > 4 {
		t.Fatalf("decodeClipboardText allocates %.0f times per 1 MiB block; want at most 4 (a []uint16/[]rune intermediate would exceed this)", allocs)
	}
}

// utf16LEBytes encodes UTF-16 code units as little-endian bytes.
func utf16LEBytes(units ...uint16) []byte {
	buf := make([]byte, len(units)*2)
	for i, unit := range units {
		buf[2*i] = byte(unit)
		buf[2*i+1] = byte(unit >> 8)
	}
	return buf
}

// utf16LETerminated encodes s and appends the NUL terminator.
func utf16LETerminated(s string) []byte {
	return utf16LEBytes(append(utf16.Encode([]rune(s)), 0)...)
}
