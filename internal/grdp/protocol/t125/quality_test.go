package t125

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"remote-any-mcp/internal/grdp/core"
	"remote-any-mcp/internal/grdp/emission"
	"remote-any-mcp/internal/grdp/protocol/t125/ber"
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
