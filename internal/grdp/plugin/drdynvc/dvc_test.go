package drdynvc

import (
	"bytes"
	"encoding/binary"
	"errors"
	"sync"
	"testing"

	"remote-any-mcp/internal/grdp/core"
	"remote-any-mcp/internal/grdp/emission"
	"remote-any-mcp/internal/grdp/plugin"
)

type pduSink struct {
	mu   sync.Mutex
	pdus [][]byte
}

type failedSink struct {
	err   error
	calls int
}

type channelTransportFixture struct{ emitter *emission.Emitter }

func newChannelTransportFixture() *channelTransportFixture {
	return &channelTransportFixture{emitter: emission.NewEmitter()}
}

func (t *channelTransportFixture) Read([]byte) (int, error)    { return 0, nil }
func (t *channelTransportFixture) Write(p []byte) (int, error) { return len(p), nil }
func (t *channelTransportFixture) Close() error                { return nil }
func (t *channelTransportFixture) On(event, listener any) *emission.Emitter {
	return t.emitter.On(event, listener)
}
func (t *channelTransportFixture) Once(event, listener any) *emission.Emitter {
	return t.emitter.Once(event, listener)
}
func (t *channelTransportFixture) Emit(event any, arguments ...any) *emission.Emitter {
	return t.emitter.Emit(event, arguments...)
}

type staticTransportFixture struct{ name string }

func (s *staticTransportFixture) GetType() (string, uint32) {
	return s.name, plugin.CHANNEL_OPTION_INITIALIZED
}
func (s *staticTransportFixture) Sender(core.ChannelSender) {}
func (s *staticTransportFixture) Process([]byte)            {}

func (s *failedSink) SendToChannel(_ string, _ []byte) (int, error) { s.calls++; return 0, s.err }

func TestCreateFailureDoesNotActivateHandler(t *testing.T) {
	c := NewDvcClient()
	sink := &failedSink{err: errors.New("injected create response failure")}
	c.Sender(sink)
	rec := &recorder{}
	c.RegisterHandler("Test", rec)
	c.Process(append([]byte{DYNVC_CREATE_REQ << 4, 7}, "Test\x00"...))
	if rec.created != 0 {
		t.Fatalf("handler activated %d times after failed response", rec.created)
	}
	if err := c.SendDvcData(7, []byte("x")); err == nil {
		t.Fatal("failed channel remained open")
	}
	if sink.calls != 1 {
		t.Fatalf("sent %d packets after failed create, want one", sink.calls)
	}
}

func TestCapsFailureDoesNotNegotiate(t *testing.T) {
	c := NewDvcClient()
	c.Sender(&failedSink{err: errors.New("injected capabilities response failure")})
	c.Process([]byte{DYNVC_CAPABILITIES << 4, 0, 3, 0})
	if c.negotiatedVersion != 0 {
		t.Fatalf("negotiated version %d despite send failure", c.negotiatedVersion)
	}
}

func TestTruncatedControlPDUDoesNotSend(t *testing.T) {
	for _, data := range [][]byte{{DYNVC_CAPABILITIES << 4}, {DYNVC_CAPABILITIES << 4, 0}, {DYNVC_SOFT_SYNC_REQUEST << 4}, {DYNVC_CREATE_REQ << 4}} {
		c := NewDvcClient()
		sink := &pduSink{}
		c.Sender(sink)
		c.Process(data)
		if len(sink.pdus) != 0 {
			t.Fatalf("sent %x in response to truncated %x", sink.pdus, data)
		}
	}
}

func (s *pduSink) SendToChannel(_ string, b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pdus = append(s.pdus, bytes.Clone(b))
	return len(b), nil
}

type recorder struct {
	mu      sync.Mutex
	send    func([]byte)
	got     [][]byte
	created int
	closed  int
}

func (r *recorder) Process(b []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, bytes.Clone(b))
}
func (r *recorder) SetSendFunc(f func([]byte)) { r.send = f }
func (r *recorder) OnChannelCreated() {
	r.created++
	r.send([]byte("hello"))
}
func (r *recorder) OnChannelClosed() { r.closed++ }

func openChannel(t *testing.T, name string) (*DvcClient, *pduSink, *recorder) {
	t.Helper()
	c := NewDvcClient()
	sink := &pduSink{}
	c.Sender(sink)
	rec := &recorder{}
	c.RegisterHandler(name, rec)
	c.Process(append([]byte{DYNVC_CREATE_REQ << 4, 7}, append([]byte(name), 0)...))
	if rec.created != 1 {
		t.Fatalf("OnChannelCreated called %d times", rec.created)
	}
	return c, sink, rec
}

func TestCreateRespondsThenLetsTheHandlerSend(t *testing.T) {
	_, sink, _ := openChannel(t, "Test")
	if len(sink.pdus) != 2 {
		t.Fatalf("got %d PDUs, want create response then data", len(sink.pdus))
	}
	if sink.pdus[0][0]>>4 != DYNVC_CREATE_REQ || binary.LittleEndian.Uint32(sink.pdus[0][2:]) != 0 {
		t.Fatalf("create response = %x", sink.pdus[0])
	}
	if sink.pdus[1][0]>>4 != DYNVC_DATA || string(sink.pdus[1][2:]) != "hello" {
		t.Fatalf("data PDU = %x", sink.pdus[1])
	}
}

func TestLargeSendsAreFragmentedAndReassemble(t *testing.T) {
	c, sink, rec := openChannel(t, "Test")
	sink.pdus = nil
	payload := bytes.Repeat([]byte("0123456789abcdef"), 1000)
	if err := c.SendDvcData(7, payload); err != nil {
		t.Fatal(err)
	}
	if len(sink.pdus) < 2 || sink.pdus[0][0]>>4 != DYNVC_DATA_FIRST {
		t.Fatalf("%d PDUs, first %x; want a DATA_FIRST and continuation", len(sink.pdus), sink.pdus[0][:2])
	}
	for i, p := range sink.pdus {
		if len(p) > dvcMaxPDU {
			t.Fatalf("PDU %d is %d bytes, over the %d byte limit", i, len(p), dvcMaxPDU)
		}
	}
	for _, p := range sink.pdus {
		c.Process(p)
	}
	if len(rec.got) != 1 || !bytes.Equal(rec.got[0], payload) {
		t.Fatalf("reassembled %d messages, first %d bytes; want the %d byte payload once", len(rec.got), len(rec.got[0]), len(payload))
	}
}

func TestReassemblyRejectsExcessContinuationAndClearsState(t *testing.T) {
	c, _, rec := openChannel(t, "Test")
	rec.got = nil
	c.Process([]byte{DYNVC_DATA_FIRST << 4, 7, 3, 'a', 'b'})
	if c.reassembly[7] == nil {
		t.Fatal("short first fragment did not create reassembly state")
	}
	c.Process([]byte{DYNVC_DATA << 4, 7, 'c', 'd'})
	if len(rec.got) != 0 {
		t.Fatalf("overlong continuation dispatched %q", rec.got)
	}
	if _, ok := c.reassembly[7]; ok {
		t.Fatal("overlong continuation retained reassembly state")
	}

	// A new, complete message must not inherit bytes from the rejected one.
	c.Process([]byte{DYNVC_DATA_FIRST << 4, 7, 1, 'z'})
	if len(rec.got) != 1 || string(rec.got[0]) != "z" {
		t.Fatalf("after rejection got %q, want only [z]", rec.got)
	}
}

func TestDVCReassemblyBoundsAdvertisedAndAggregateMemory(t *testing.T) {
	const (
		maxMessageBytes  = uint32(plugin.MaxChannelMessageBytes)
		halfMessageBytes = maxMessageBytes / 2
	)

	t.Run("rejects message above budget before buffering", func(t *testing.T) {
		c, _, rec := openChannel(t, "Test")
		rec.got = nil
		c.Process(dvcFirstPDU(7, maxMessageBytes+1, 'x'))
		if c.reassembly[7] != nil || len(rec.got) != 0 {
			t.Fatalf("oversized DVC message retained state=%+v, messages=%q", c.reassembly[7], rec.got)
		}
	})

	t.Run("connection budget covers concurrent channels and is released", func(t *testing.T) {
		c, sink, rec := openChannel(t, "Test")
		sink.pdus = nil
		rec.got = nil
		c.Process(append([]byte{DYNVC_CREATE_REQ << 4, 8}, append([]byte("Test"), 0)...))
		c.Process(append([]byte{DYNVC_CREATE_REQ << 4, 9}, append([]byte("Test"), 0)...))
		sink.pdus = nil
		rec.got = nil

		c.Process(dvcFirstPDU(7, halfMessageBytes, 'a'))
		c.Process(dvcFirstPDU(8, halfMessageBytes, 'b'))
		c.Process(dvcFirstPDU(9, 2, 'c'))

		if c.reassembly[7] == nil || c.reassembly[8] == nil {
			t.Fatal("first two DVC channel reservations were not retained")
		}
		if c.reassembly[9] != nil {
			t.Fatalf("connection budget admitted third reservation: %+v", c.reassembly[9])
		}

		// A new complete message replaces the first incomplete message and frees
		// its reservation so the previously rejected channel can start.
		c.Process([]byte{DYNVC_DATA_FIRST << 4, 7, 1, 'z'})
		c.Process(dvcFirstPDU(9, 2, 'c'))
		if c.reassembly[9] == nil {
			t.Fatal("replacing an incomplete message did not release its reservation")
		}
	})

	t.Run("static and dynamic channels share one connection budget", func(t *testing.T) {
		transport := newChannelTransportFixture()
		channels := plugin.NewChannels(transport)
		channels.SetChannelSender(&pduSink{})
		channels.Register(&staticTransportFixture{name: "static"})

		dvc := NewDvcClient()
		dvcHandler := &recorder{}
		dvc.RegisterHandler("Test", dvcHandler)
		channels.Register(dvc)

		create := []byte{DYNVC_CREATE_REQ << 4, 7}
		create = append(create, []byte("Test\x00")...)
		transport.Emit("channel", ChannelName, staticPDU(uint32(len(create)), plugin.CHANNEL_FLAG_FIRST|plugin.CHANNEL_FLAG_LAST, create))
		if dvcHandler.created != 1 {
			t.Fatalf("DVC handler created %d times", dvcHandler.created)
		}

		transport.Emit("channel", "static", staticPDU(uint32(plugin.MaxChannelMessageBytes), plugin.CHANNEL_FLAG_FIRST, []byte{'s'}))
		firstFragment := dvcFirstPDU(7, 2, 'd')
		transport.Emit("channel", ChannelName, staticPDU(uint32(len(firstFragment)),
			plugin.CHANNEL_FLAG_FIRST|plugin.CHANNEL_FLAG_LAST, firstFragment))
		if dvc.reassembly[7] != nil {
			t.Fatal("DVC reassembly was admitted after static channel consumed connection budget")
		}
		channels.ResetReassembly()

		transport.Emit("channel", ChannelName, staticPDU(uint32(len(firstFragment)),
			plugin.CHANNEL_FLAG_FIRST|plugin.CHANNEL_FLAG_LAST, firstFragment))
		if dvc.reassembly[7] == nil {
			t.Fatal("DVC message was not admitted after static reservation was released")
		}
		channels.ResetReassembly()
		if dvc.reassembly[7] != nil {
			t.Fatalf("connection reset retained DVC state=%+v", dvc.reassembly[7])
		}
		transport.Emit("channel", ChannelName, staticPDU(uint32(len(firstFragment)),
			plugin.CHANNEL_FLAG_FIRST|plugin.CHANNEL_FLAG_LAST, firstFragment))
		if dvc.reassembly[7] == nil {
			t.Fatal("DVC reservation was not released on reset")
		}
	})
}

func dvcFirstPDU(channelID uint8, total uint32, payload byte) []byte {
	header := uint8(DYNVC_DATA_FIRST<<4) | (2 << 2)
	return append(binary.LittleEndian.AppendUint32([]byte{header, channelID}, total), payload)
}

func staticPDU(total uint32, flags uint32, payload []byte) []byte {
	b := binary.LittleEndian.AppendUint32(nil, total)
	b = binary.LittleEndian.AppendUint32(b, flags)
	return append(b, payload...)
}

func TestCloseNotifiesAndStopsSends(t *testing.T) {
	c, _, rec := openChannel(t, "Test")
	c.Process([]byte{DYNVC_CLOSE << 4, 7})
	if rec.closed != 1 {
		t.Fatalf("OnChannelClosed called %d times", rec.closed)
	}
	if err := c.SendDvcData(7, []byte("x")); err == nil {
		t.Fatal("send on a closed channel succeeded")
	}
}

type factory struct{ made []*recorder }

func (f *factory) Process([]byte) {}
func (f *factory) NewChannelHandler() DvcChannelHandler {
	r := &recorder{}
	f.made = append(f.made, r)
	return r
}

func TestFactoryGivesEachInstanceItsOwnHandler(t *testing.T) {
	c := NewDvcClient()
	c.Sender(&pduSink{})
	f := &factory{}
	c.RegisterHandler("Multi", f)
	c.Process(append([]byte{DYNVC_CREATE_REQ << 4, 1}, "Multi\x00"...))
	c.Process(append([]byte{DYNVC_CREATE_REQ << 4, 2}, "Multi\x00"...))
	c.Process([]byte{DYNVC_DATA << 4, 2, 'b'})
	c.Process([]byte{DYNVC_DATA << 4, 1, 'a'})
	if len(f.made) != 2 || string(f.made[0].got[0]) != "a" || string(f.made[1].got[0]) != "b" {
		t.Fatalf("instances did not get their own data: %+v", f.made)
	}
}
