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
