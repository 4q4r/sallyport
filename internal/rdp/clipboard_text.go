package rdp

import (
	"errors"
	"fmt"
	"unicode/utf16"
)

// decodeClipboardText decodes a NUL-terminated UTF-16LE clipboard block.
//
// buf must contain the complete byte range read from the clipboard block: an
// even number of bytes with a NUL code unit inside. Decoding stops at the first
// NUL code unit; any bytes after it are ignored. Unpaired surrogate halves are
// decoded as U+FFFD, following the standard UTF-16 rules implemented by
// unicode/utf16.
func decodeClipboardText(buf []byte) (string, error) {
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
