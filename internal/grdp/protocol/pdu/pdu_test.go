package pdu

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/4q4r/sallyport/internal/grdp/emission"
	"github.com/4q4r/sallyport/internal/grdp/protocol/t125/gcc"
)

type recordingTransport struct {
	emission.Emitter
	written bytes.Buffer
}

func (r *recordingTransport) Read([]byte) (int, error)    { return 0, nil }
func (r *recordingTransport) Write(b []byte) (int, error) { return r.written.Write(b) }
func (r *recordingTransport) Close() error                { return nil }

type failingTransport struct {
	recordingTransport
	err    error
	writes int
}

func (f *failingTransport) Write([]byte) (int, error) {
	f.writes++
	return 0, f.err
}

type orderedTransport struct {
	recordingTransport
	events *[]string
}

func (t *orderedTransport) Write(b []byte) (int, error) {
	*t.events = append(*t.events, "write")
	return t.written.Write(b)
}

func serverFontMapPacket(t *testing.T) []byte {
	t.Helper()
	message, err := NewDataPDU(&FontMapDataPDU{}, 1)
	if err != nil {
		t.Fatal(err)
	}
	packet, err := NewPDU(1001, message).serialize()
	if err != nil {
		t.Fatal(err)
	}
	return packet
}

func TestSendPDUEmitsTransportFailure(t *testing.T) {
	fault := errors.New("injected PDU write")
	transport := &failingTransport{recordingTransport: recordingTransport{Emitter: *emission.NewEmitter()}, err: fault}
	p := NewPDULayer(transport)
	var got error
	p.On("error", func(err error) { got = err })
	if err := p.sendDataPDU(NewSynchronizeDataPDU(1001)); !errors.Is(err, fault) {
		t.Fatalf("send return %v, want injected error", err)
	}
	if !errors.Is(got, fault) {
		t.Fatalf("got %v, want injected error", got)
	}
}

func TestFontMapSendFailureDoesNotEmitReadyOnInitialActivationOrReactivation(t *testing.T) {
	for _, tc := range []struct {
		name           string
		initiallyReady bool
	}{
		{name: "initial activation"},
		{name: "reactivation", initiallyReady: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fault := errors.New("injected allow-display-updates failure")
			transport := &failingTransport{recordingTransport: recordingTransport{Emitter: *emission.NewEmitter()}, err: fault}
			c := NewClient(transport)
			c.clientCoreData = gcc.NewClientCoreData(0, 0, 0)
			ready := tc.initiallyReady
			var got error
			c.On("error", func(err error) {
				got = err
				if ready {
					ready = false
				}
			})
			c.On("ready", func() { ready = true })
			if tc.initiallyReady {
				c.On("deactivateAll", func() { ready = false })
				c.Emit("deactivateAll")
			}

			c.recvServerFontMapPDU(serverFontMapPacket(t))

			if !errors.Is(got, fault) {
				t.Fatalf("missing send error: %v", got)
			}
			if ready {
				t.Fatal("ready state restored after failed allow-display-updates send")
			}
		})
	}
}

func TestFontMapReadyFollowsSuccessfulAllowDisplayUpdatesWrite(t *testing.T) {
	events := make([]string, 0, 2)
	transport := &orderedTransport{
		recordingTransport: recordingTransport{Emitter: *emission.NewEmitter()},
		events:             &events,
	}
	c := NewClient(transport)
	c.clientCoreData = gcc.NewClientCoreData(0, 0, 0)
	c.On("ready", func() { events = append(events, "ready") })

	c.recvServerFontMapPDU(serverFontMapPacket(t))

	if len(events) != 2 || events[0] != "write" || events[1] != "ready" {
		t.Fatalf("event order %v, want [write ready]", events)
	}
}

func TestDemandActiveSendFailureStopsActivationSequence(t *testing.T) {
	fault := errors.New("injected confirm-active write")
	transport := &failingTransport{recordingTransport: recordingTransport{Emitter: *emission.NewEmitter()}, err: fault}
	c := NewClient(transport)
	c.clientCoreData = gcc.NewClientCoreData(0, 0, 0)
	var got error
	c.On("error", func(err error) { got = err })

	demand := &DemandActivePDU{
		SharedId:               1,
		LengthSourceDescriptor: 3,
		SourceDescriptor:       []byte("RDP"),
		SessionId:              1,
	}
	packet, err := NewPDU(1001, demand).serialize()
	if err != nil {
		t.Fatal(err)
	}
	c.recvDemandActivePDU(packet)

	if !errors.Is(got, fault) {
		t.Fatalf("missing activation send error: %v", got)
	}
	if transport.writes != 1 {
		t.Fatalf("activation continued after first failed send: writes=%d, want 1", transport.writes)
	}
}

type failingPDUMessage struct{ err error }

func (*failingPDUMessage) Type() uint16                 { return PDUTYPE_DATAPDU }
func (m *failingPDUMessage) Serialize() ([]byte, error) { return nil, m.err }

// Unsupported fields exercise the actual packing boundary rather than replacing it.
type invalidCapability struct{ Unsupported chan int }

func (*invalidCapability) Type() CapsType { return CAPSTYPE_GENERAL }

func TestSendPDUStopsBeforeTransportOnSerializationFailure(t *testing.T) {
	transport := &recordingTransport{Emitter: *emission.NewEmitter()}
	p := NewPDULayer(transport)
	fault := errors.New("injected PDU serialization")
	var got error
	p.On("error", func(err error) { got = err })
	err := p.sendPDU(&failingPDUMessage{err: fault})
	if !errors.Is(err, fault) || !errors.Is(got, fault) || transport.written.Len() != 0 {
		t.Fatalf("serialization failure: %v, bytes sent=%d", got, transport.written.Len())
	}
}

func TestCapabilitySerializationErrorsReachCaller(t *testing.T) {
	for _, tc := range []struct {
		name    string
		message PDUMessage
	}{
		{"demand", &DemandActivePDU{CapabilitySets: []Capability{&invalidCapability{}}}},
		{"confirm", &ConfirmActivePDU{CapabilitySets: []Capability{&invalidCapability{}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if data, err := tc.message.Serialize(); err == nil || data != nil {
				t.Fatalf("invalid capability returned %x, %v", data, err)
			}
		})
	}
}

func confirmActiveCapabilitySets(t *testing.T, b []byte) map[CapsType][]byte {
	t.Helper()
	const shareControlHeaderLen = 6
	r := bytes.NewReader(b[shareControlHeaderLen:])
	var fixed struct {
		SharedID                   uint32
		OriginatorID               uint16
		LengthSourceDescriptor     uint16
		LengthCombinedCapabilities uint16
	}
	if err := binary.Read(r, binary.LittleEndian, &fixed); err != nil {
		t.Fatalf("reading the Confirm Active PDU header: %v", err)
	}
	if _, err := r.Seek(int64(fixed.LengthSourceDescriptor), 1); err != nil {
		t.Fatalf("skipping the source descriptor: %v", err)
	}
	var counts struct {
		NumberCapabilities uint16
		Pad2Octets         uint16
	}
	if err := binary.Read(r, binary.LittleEndian, &counts); err != nil {
		t.Fatalf("reading the capability count: %v", err)
	}
	sets := make(map[CapsType][]byte, counts.NumberCapabilities)
	for range counts.NumberCapabilities {
		var capHead struct {
			Type   uint16
			Length uint16
		}
		if err := binary.Read(r, binary.LittleEndian, &capHead); err != nil {
			t.Fatalf("reading a capability set header: %v", err)
		}
		body := make([]byte, int(capHead.Length)-4)
		if _, err := io.ReadFull(r, body); err != nil {
			t.Fatalf("reading capability set 0x%04x: %v", capHead.Type, err)
		}
		set := binary.LittleEndian.AppendUint16(nil, capHead.Type)
		set = binary.LittleEndian.AppendUint16(set, capHead.Length)
		sets[CapsType(capHead.Type)] = append(set, body...)
	}
	return sets
}

func TestConfirmActiveGeneralCapabilitySetLeavesCompressionTypesZero(t *testing.T) {
	transport := &recordingTransport{Emitter: *emission.NewEmitter()}
	c := NewClient(transport)
	c.clientCoreData = gcc.NewClientCoreData(uint32(gcc.US), uint32(gcc.KT_IBM_101_102_KEYS), 0)
	c.demandActivePDU = &DemandActivePDU{SourceDescriptor: []byte("RDP")}

	if err := c.sendConfirmActivePDU(); err != nil {
		t.Fatal(err)
	}

	got, ok := confirmActiveCapabilitySets(t, transport.written.Bytes())[CAPSTYPE_GENERAL]
	if !ok {
		t.Fatal("the Confirm Active PDU carries no General Capability Set")
	}
	want, _ := hex.DecodeString("0100" + "1800" + "0100" + "0300" + "0002" + "0000" + "0000" + "0d04" + "0000" + "0000" + "0000" + "01" + "01")
	if !bytes.Equal(got, want) {
		t.Errorf("General Capability Set\n got %x\nwant %x", got, want)
	}
}

func TestReadPDURejectsBulkCompressedShareDataPDU(t *testing.T) {
	header := &ShareDataHeader{PDUType2: PDUTYPE2_UPDATE, CompressedType: 0x21}
	var share bytes.Buffer
	if err := binary.Write(&share, binary.LittleEndian, header); err != nil {
		t.Fatal(err)
	}
	share.Write([]byte{0xde, 0xad, 0xbe, 0xef})
	var pdu bytes.Buffer
	if err := binary.Write(&pdu, binary.LittleEndian, ShareControlHeader{
		TotalLength: uint16(6 + share.Len()),
		PDUType:     PDUTYPE_DATAPDU,
	}); err != nil {
		t.Fatal(err)
	}
	pdu.Write(share.Bytes())

	_, err := readPDU(bytes.NewReader(pdu.Bytes()))
	if err == nil || !strings.Contains(err.Error(), "compressedType 0x21") {
		t.Fatalf("want an error naming the unnegotiated compressedType, got %v", err)
	}
}
