package t125

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"

	"github.com/4q4r/sallyport/internal/grdp/core"
	"github.com/4q4r/sallyport/internal/grdp/emission"
	"github.com/4q4r/sallyport/internal/grdp/protocol/t125/ber"
	"github.com/4q4r/sallyport/internal/grdp/protocol/t125/gcc"
	"github.com/4q4r/sallyport/internal/grdp/protocol/t125/per"
)

// errorTransport injects real interface-boundary I/O failures for unit tests.
type errorTransport struct {
	emission.Emitter
	err    error
	writes int
}

func (t *errorTransport) Read([]byte) (int, error)  { return 0, io.EOF }
func (t *errorTransport) Write([]byte) (int, error) { t.writes++; return 0, t.err }
func (t *errorTransport) Close() error              { return nil }

type recordingMCSTransport struct {
	emission.Emitter
	writes [][]byte
}

func (t *recordingMCSTransport) Read([]byte) (int, error) { return 0, io.EOF }
func (t *recordingMCSTransport) Write(b []byte) (int, error) {
	t.writes = append(t.writes, bytes.Clone(b))
	return len(b), nil
}
func (t *recordingMCSTransport) Close() error { return nil }

func TestMCSSendFailuresPropagate(t *testing.T) {
	fault := errors.New("injected MCS send")
	transport := &errorTransport{Emitter: *emission.NewEmitter(), err: fault}
	c := NewMCSClient(transport, 0, 0, 0)
	for _, send := range []func() error{c.sendErectDomainRequest, c.sendAttachUserRequest, func() error { return c.sendChannelJoinRequest(1003) }} {
		if err := send(); !errors.Is(err, fault) {
			t.Fatalf("send error %v", err)
		}
	}
	var got error
	c.On("error", func(err error) { got = err })
	c.channelsConnected = len(c.channels)
	c.messageChannelId = 1004
	c.connectChannels()
	if !errors.Is(got, fault) || c.messageChannelJoined {
		t.Fatalf("join failure: %v, joined=%t", got, c.messageChannelJoined)
	}
}

func TestMCSStaticJoinFailureDoesNotAdvanceRequestCursor(t *testing.T) {
	fault := errors.New("injected static channel join failure")
	transport := &errorTransport{Emitter: *emission.NewEmitter(), err: fault}
	c := NewMCSClient(transport, 0, 0, 0)
	c.channelsConnected = len(c.channels)
	c.serverNetworkData = &gcc.ServerNetworkData{ChannelCount: 1, ChannelIdArray: []uint16{2000}}
	var got error
	c.On("error", func(err error) { got = err })

	c.connectChannels()

	if !errors.Is(got, fault) {
		t.Fatalf("missing write error: %v", got)
	}
	if c.nbChannelRequested != 0 {
		t.Fatalf("failed join advanced request cursor to %d", c.nbChannelRequested)
	}
}

func TestMCSStaticJoinRequestsPreserveChannelOrder(t *testing.T) {
	transport := &recordingMCSTransport{Emitter: *emission.NewEmitter()}
	c := NewMCSClient(transport, 0, 0, 0)
	c.channelsConnected = len(c.channels)
	c.serverNetworkData = &gcc.ServerNetworkData{ChannelCount: 2, ChannelIdArray: []uint16{2000, 2001}}

	c.connectChannels()
	c.connectChannels()

	if len(transport.writes) != 2 || c.nbChannelRequested != 2 {
		t.Fatalf("writes=%d request cursor=%d, want two successful ordered requests", len(transport.writes), c.nbChannelRequested)
	}
	for i, want := range []uint16{2000, 2001} {
		if got := binary.BigEndian.Uint16(transport.writes[i][3:5]); got != want {
			t.Errorf("write %d requested channel %d, want %d", i, got, want)
		}
	}
}

func TestMCSRecvDataRejectsTruncatedFrameBeforeDispatch(t *testing.T) {
	transport := &recordingMCSTransport{Emitter: *emission.NewEmitter()}
	c := NewMCSClient(transport, 0, 0, 0)
	var errorsSeen []error
	var secEvents int
	c.On("error", func(err error) { errorsSeen = append(errorsSeen, err) })
	c.On("sec", func(string, []byte) { secEvents++ })

	frame := &bytes.Buffer{}
	writeMCSPDUHeader(SEND_DATA_INDICATION, 0, frame)
	per.WriteInteger16(c.userId-MCS_USERCHANNEL_BASE, frame)
	per.WriteInteger16(MCS_GLOBAL_CHANNEL_ID, frame)
	core.BufferUInt8(0x70, frame)
	payload := bytes.Repeat([]byte{1}, 130)
	per.WriteLength(len(payload), frame)
	core.BufferBytes(payload, frame)

	for cut := 0; cut < frame.Len(); cut++ {
		errorsSeen = nil
		c.recvData(frame.Bytes()[:cut])
		if len(errorsSeen) != 1 || errorsSeen[0] == nil {
			t.Fatalf("prefix %d: got errors %v, want one parse error", cut, errorsSeen)
		}
		if secEvents != 0 {
			t.Fatalf("prefix %d: dispatched %d sec events", cut, secEvents)
		}
	}
}

func TestMCSRecvDataRejectsTruncatedAutoDetectPayloadBeforeHandling(t *testing.T) {
	transport := &recordingMCSTransport{Emitter: *emission.NewEmitter()}
	c := NewMCSClient(transport, 0, 0, 0)
	c.messageChannelId = 2000
	var got error
	c.On("error", func(err error) { got = err })

	payload := &bytes.Buffer{}
	core.BufferUInt16LE(secAutoDetectReq, payload)
	core.BufferUInt16LE(0, payload)
	core.BufferUInt8(6, payload)    // headerLength
	core.BufferUInt8(1, payload)    // headerTypeId
	core.BufferUInt16LE(1, payload) // sequence number
	core.BufferUInt16LE(rdpBwStartConnecttime, payload)
	frame := &bytes.Buffer{}
	writeMCSPDUHeader(SEND_DATA_INDICATION, 0, frame)
	per.WriteInteger16(c.userId-MCS_USERCHANNEL_BASE, frame)
	per.WriteInteger16(c.messageChannelId, frame)
	core.BufferUInt8(0x70, frame)
	per.WriteLength(payload.Len()+2, frame)
	core.BufferBytes(payload.Bytes(), frame)

	c.recvData(frame.Bytes())
	if got == nil {
		t.Fatal("truncated auto-detect payload did not emit a parse error")
	}
	if !c.bwStartTime.IsZero() {
		t.Fatalf("truncated payload changed bandwidth start time to %v", c.bwStartTime)
	}
	if len(transport.writes) != 0 {
		t.Fatalf("truncated payload wrote %d responses", len(transport.writes))
	}
}

func TestDomainParametersPreserveAllFieldsAndRejectTruncation(t *testing.T) {
	values := []int{34, 2, 3, 4, 5, 6, 65535, 2}
	body := &bytes.Buffer{}
	for _, v := range values {
		ber.WriteInteger(v, body)
	}
	packet := &bytes.Buffer{}
	ber.WriteUniversalTag(ber.TAG_SEQUENCE, true, packet)
	ber.WriteLength(body.Len(), packet)
	core.BufferBytes(body.Bytes(), packet)
	data := packet.Bytes()
	got, err := ReadDomainParameters(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if *got != (DomainParameters{34, 2, 3, 4, 5, 6, 65535, 2}) {
		t.Fatalf("domain fields %+v", got)
	}
	for cut := range len(data) {
		if _, err := ReadDomainParameters(bytes.NewReader(data[:cut])); err == nil {
			t.Fatalf("accepted prefix %d", cut)
		}
	}
}
