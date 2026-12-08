package core

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestReadBytesRejectsNegativeLength(t *testing.T) {
	defer func() {
		if recovered := recover(); recovered != nil {
			t.Fatalf("ReadBytes panicked for negative length: %v", recovered)
		}
	}()
	if _, err := ReadBytes(-1, bytes.NewReader(nil)); err == nil {
		t.Fatal("negative length accepted")
	}
}

func TestReadBytesBoundedRejectsUntrustedLengths(t *testing.T) {
	for _, length := range []uint64{0x7fffffff, 0x80000000, 0xffffffff} {
		t.Run(hex.EncodeToString([]byte{
			byte(length >> 24),
			byte(length >> 16),
			byte(length >> 8),
			byte(length),
		}), func(t *testing.T) {
			if _, err := ReadBytesBounded(length, bytes.NewReader(nil)); err == nil {
				t.Fatal("untrusted length accepted")
			}
		})
	}
	if got, err := ReadBytesBounded(2, bytes.NewReader([]byte{1, 2})); err != nil || !bytes.Equal(got, []byte{1, 2}) {
		t.Fatalf("valid bounded read: %x %v", got, err)
	}
}

func TestRDPImageByteSizeLimitsDimensionsAndPixelCount(t *testing.T) {
	for _, tc := range []struct {
		name   string
		width  int
		height int
		want   int
		valid  bool
	}{
		{name: "single pixel", width: 1, height: 1, want: 4, valid: true},
		{name: "pixel budget boundary", width: 4_096, height: 4_096, want: 67_108_864, valid: true},
		{name: "width exceeds budget", width: 16_385, height: 1},
		{name: "pixel count exceeds budget", width: 16_384, height: 1_025},
		{name: "zero width", width: 0, height: 1},
		{name: "zero height", width: 1, height: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := RDPImageByteSize(tc.width, tc.height)
			if ok != tc.valid || got != tc.want {
				t.Fatalf("RDPImageByteSize(%d, %d) = %d, %t; want %d, %t", tc.width, tc.height, got, ok, tc.want, tc.valid)
			}
		})
	}
}

func TestWriteUInt16LE(t *testing.T) {
	buff := &bytes.Buffer{}
	if _, err := WriteUInt32LE(66538, buff); err != nil {
		t.Fatal(err)
	}
	result := hex.EncodeToString(buff.Bytes())
	expected := "ea030100"
	if result != expected {
		t.Error(result, "not equals to", expected)
	}
}
