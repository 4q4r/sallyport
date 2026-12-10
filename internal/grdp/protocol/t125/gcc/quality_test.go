package gcc

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"

	"github.com/4q4r/sallyport/internal/grdp/core"
	"github.com/4q4r/sallyport/internal/grdp/protocol/t125/per"
)

func TestConferenceResponseRejectsTruncation(t *testing.T) {
	data := conferenceResponse(4, 0xffff, 4, nil, nil)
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

func TestConferenceResponseRejectsBlockLengthPastDeclaredGCCLength(t *testing.T) {
	data := conferenceResponse(4, 0xffff, 8, nil, []byte("tail"))
	if _, err := ReadConferenceCreateResponse(data); err == nil {
		t.Fatal("GCC block extending beyond its declared field was accepted")
	}
}

func TestConferenceResponseRejectsBlockBodyPastDeclaredUserDataLength(t *testing.T) {
	// The 0x2A connectPDU length is a dummy that [MS-RDPBCGR] 2.2.1.4 says to
	// ignore, so the user-data length is the containing field: a block header
	// that claims more body bytes than that field holds must be rejected.
	data := conferenceResponse(8, 0xffff, 12, []byte("tail"), nil)
	if _, err := ReadConferenceCreateResponse(data); err == nil {
		t.Fatal("GCC block body extending beyond the declared user-data field was accepted")
	}
}

func conferenceResponse(gccLength, blockType, blockLength uint16, blockBody, trailing []byte) []byte {
	inner := &bytes.Buffer{}
	core.BufferUInt16LE(blockType, inner)
	core.BufferUInt16LE(blockLength, inner)
	inner.Write(blockBody)

	responseField := &bytes.Buffer{}
	per.WriteChoice(0, responseField)
	per.WriteInteger16(1001, responseField)
	per.WriteInteger(1, responseField)
	per.WriteSelection(0, responseField)
	per.WriteNumberOfSet(1, responseField)
	per.WriteChoice(0, responseField)
	per.WriteOctetStream(h221_sc_key, 4, responseField)
	per.WriteLength(int(gccLength), responseField)
	responseField.Write(inner.Bytes())

	response := &bytes.Buffer{}
	per.WriteChoice(0, response)
	per.WriteObjectIdentifier(t124_02_98_oid, response)
	per.WriteLength(responseField.Len(), response)
	response.Write(responseField.Bytes())
	response.Write(trailing)
	return response.Bytes()
}

func TestProprietaryCertificateRejectsShortLengths(t *testing.T) {
	for length := uint32(0); length < 8; length++ {
		for _, lengthOffset := range []int{16, 42} {
			t.Run(fmt.Sprintf("%d/%d", lengthOffset, length), func(t *testing.T) {
				base := make([]byte, 52)
				binary.LittleEndian.PutUint32(base[16:], 8)
				binary.LittleEndian.PutUint16(base[42:], 8)
				if lengthOffset == 16 {
					binary.LittleEndian.PutUint32(base[lengthOffset:], length)
				} else {
					binary.LittleEndian.PutUint16(base[lengthOffset:], uint16(length))
				}
				if err := new(ProprietaryServerCertificate).Unpack(bytes.NewReader(base)); err == nil {
					t.Fatalf("accepted short certificate length %d", length)
				}
			})
		}
	}
}

func TestServerSecurityRejectsUntrustedLengths(t *testing.T) {
	for _, length := range []uint32{0x7fffffff, 0x80000000, 0xffffffff} {
		for _, offset := range []int{8, 12} {
			t.Run(fmt.Sprintf("%d/%08x", offset, length), func(t *testing.T) {
				data := make([]byte, 16)
				binary.LittleEndian.PutUint32(data[0:], 1)
				binary.LittleEndian.PutUint32(data[offset:], length)
				if err := new(ServerSecurityData).Unpack(bytes.NewReader(data)); err == nil {
					t.Fatalf("accepted untrusted server security length at offset %d", offset)
				}
			})
		}
	}
}

func TestX509CertificateChainRejectsEmptyChain(t *testing.T) {
	if err := new(X509CertificateChain).Unpack(bytes.NewReader(make([]byte, 16))); err == nil {
		t.Fatal("empty certificate chain accepted")
	}
}

func TestX509CertificateChainBoundsBlobsAndPreservesValidData(t *testing.T) {
	for _, length := range []uint32{0x7fffffff, 0x80000000, 0xffffffff} {
		data := make([]byte, 8)
		binary.LittleEndian.PutUint32(data, 1)
		binary.LittleEndian.PutUint32(data[4:], length)
		if err := new(X509CertificateChain).Unpack(bytes.NewReader(data)); err == nil {
			t.Fatalf("accepted untrusted X.509 certificate length %08x", length)
		}
	}

	data := make([]byte, 4+4+3+12)
	binary.LittleEndian.PutUint32(data, 1)
	binary.LittleEndian.PutUint32(data[4:], 3)
	copy(data[8:], "der")
	var chain X509CertificateChain
	if err := chain.Unpack(bytes.NewReader(data)); err != nil {
		t.Fatalf("valid X.509 chain: %v", err)
	}
	if len(chain.CertBlobArray) != 1 || string(chain.CertBlobArray[0].AbCert) != "der" {
		t.Fatalf("decoded X.509 chain: %+v", chain)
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
