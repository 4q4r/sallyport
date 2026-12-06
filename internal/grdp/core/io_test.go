package core

import (
	"bytes"
	"encoding/hex"
	"testing"
)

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
