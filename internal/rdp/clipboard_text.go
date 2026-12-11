package rdp

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// decodeClipboardText decodes a NUL-terminated UTF-16LE clipboard block.
//
// buf must contain the complete byte range read from the clipboard block: an
// even number of bytes with a NUL code unit inside. Decoding stops at the first
// NUL code unit; any bytes after it are ignored. Unpaired surrogate halves are
// decoded as U+FFFD, following the standard UTF-16 rules implemented by
// unicode/utf16.
//
// The decoder walks the little-endian bytes directly and stores UTF-8 in one
// preallocated builder. The old path built a []uint16, then a []rune through
// utf16.Decode, then the string: 12.16 MB and 29 allocs per 1 MiB block.
// Growing to 3 bytes per code unit is a hard upper bound for UTF-16 (a
// surrogate pair yields 4 bytes for 2 units), so the builder allocates once.
func decodeClipboardText(buf []byte) (string, error) {
	if len(buf) == 0 {
		return "", errors.New("clipboard text block is empty")
	}
	if len(buf)%2 != 0 {
		return "", fmt.Errorf("clipboard text block has odd byte length %d", len(buf))
	}

	units := len(buf) / 2
	terminator := -1
	for i := range units {
		if buf[2*i] == 0 && buf[2*i+1] == 0 {
			terminator = i
			break
		}
	}
	if terminator < 0 {
		return "", fmt.Errorf("clipboard text block of %d bytes has no NUL code unit", len(buf))
	}

	var out strings.Builder
	out.Grow(3 * terminator)
	for i := 0; i < terminator; i++ {
		unit := uint16(buf[2*i]) | uint16(buf[2*i+1])<<8
		switch {
		case unit >= 0xD800 && unit <= 0xDBFF: // high surrogate
			if i+1 < terminator {
				next := uint16(buf[2*(i+1)]) | uint16(buf[2*(i+1)+1])<<8
				if next >= 0xDC00 && next <= 0xDFFF { // low surrogate: valid pair
					out.WriteRune(0x10000 + (rune(unit)-0xD800)<<10 + (rune(next) - 0xDC00))
					i++
					continue
				}
			}
			out.WriteRune(utf8.RuneError)
		case unit >= 0xDC00 && unit <= 0xDFFF: // lone low surrogate
			out.WriteRune(utf8.RuneError)
		default:
			out.WriteRune(rune(unit))
		}
	}
	return out.String(), nil
}
