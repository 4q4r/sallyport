package gcc

import (
	"bytes"
	"testing"

	"remote-any-mcp/internal/grdp/core"
	"remote-any-mcp/internal/grdp/protocol/t125/per"
)

func TestConferenceResponseRejectsTruncation(t *testing.T) {
	b := &bytes.Buffer{}
	per.WriteChoice(0, b)
	per.WriteObjectIdentifier(t124_02_98_oid, b)
	per.WriteLength(0, b)
	per.WriteChoice(0, b)
	per.WriteInteger16(1001, b)
	per.WriteInteger(1, b)
	per.WriteSelection(0, b)
	per.WriteNumberOfSet(1, b)
	per.WriteChoice(0, b)
	per.WriteOctetStream(h221_sc_key, 4, b)
	per.WriteLength(4, b)
	core.BufferUInt16LE(0xffff, b) // unknown extension is still skipped
	core.BufferUInt16LE(4, b)
	data := b.Bytes()
	if got, err := ReadConferenceCreateResponse(data); err != nil || len(got) != 0 {
		t.Fatalf("valid extension: %v %v", got, err)
	}
	for cut := range len(data) {
		if got, err := ReadConferenceCreateResponse(data[:cut]); err == nil {
			t.Fatalf("accepted prefix %d: %v", cut, got)
		}
	}
	bad := bytes.Clone(data)
	bad[len(bad)-2] = 3
	if _, err := ReadConferenceCreateResponse(bad); err == nil {
		t.Fatal("block length underflow accepted")
	}
}

func TestClientCorePackWireLength(t *testing.T) {
	data, err := NewClientCoreData(uint32(US), uint32(KT_IBM_101_102_KEYS), 0).Pack()
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != 216 || !bytes.Equal(data[:4], []byte{1, 0xc0, 0xd8, 0}) {
		t.Fatalf("client core length/header: %d %x", len(data), data[:4])
	}
}
