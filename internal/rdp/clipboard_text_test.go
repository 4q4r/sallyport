package rdp

import (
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
