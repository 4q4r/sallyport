package plugin

import (
	"bytes"
	"encoding/binary"
	"errors"
	"sync"
	"testing"

	"remote-any-mcp/internal/grdp/core"
)

type recordingTransport struct {
	name     string
	messages [][]byte
}

func (r *recordingTransport) GetType() (string, uint32) { return r.name, CHANNEL_OPTION_INITIALIZED }
func (r *recordingTransport) Sender(core.ChannelSender) {}
func (r *recordingTransport) Process(s []byte)          { r.messages = append(r.messages, bytes.Clone(s)) }

func newTestChannels(names ...string) (*Channels, map[string]*recordingTransport) {
	c := &Channels{channels: map[string]ChannelClient{}}
	out := map[string]*recordingTransport{}
	for _, n := range names {
		t := &recordingTransport{name: n}
		c.Register(t)
		out[n] = t
	}
	return c, out
}

func chunk(total int, flags uint32, payload string) []byte {
	b := binary.LittleEndian.AppendUint32(nil, uint32(total))
	b = binary.LittleEndian.AppendUint32(b, flags)
	return append(b, payload...)
}

func TestInterleavedChunksReassemblePerChannel(t *testing.T) {
	c, got := newTestChannels(RDPDR_SVC_CHANNEL_NAME, DRDYNVC_SVC_CHANNEL_NAME)

	c.process(DRDYNVC_SVC_CHANNEL_NAME, chunk(6, CHANNEL_FLAG_FIRST, "abc"))
	c.process(RDPDR_SVC_CHANNEL_NAME, chunk(4, CHANNEL_FLAG_FIRST, "12"))
	c.process(DRDYNVC_SVC_CHANNEL_NAME, chunk(6, CHANNEL_FLAG_LAST, "def"))
	c.process(RDPDR_SVC_CHANNEL_NAME, chunk(4, CHANNEL_FLAG_LAST, "34"))

	if m := got[DRDYNVC_SVC_CHANNEL_NAME].messages; len(m) != 1 || string(m[0]) != "abcdef" {
		t.Fatalf("drdynvc received %q, want [abcdef]", m)
	}
	if m := got[RDPDR_SVC_CHANNEL_NAME].messages; len(m) != 1 || string(m[0]) != "1234" {
		t.Fatalf("rdpdr received %q, want [1234]", m)
	}
}

func TestMalformedChunkSequencesAreDropped(t *testing.T) {
	c, got := newTestChannels(RDPDR_SVC_CHANNEL_NAME)

	c.process(RDPDR_SVC_CHANNEL_NAME, chunk(4, CHANNEL_FLAG_LAST, "34"))
	c.process(RDPDR_SVC_CHANNEL_NAME, chunk(9, CHANNEL_FLAG_FIRST, "12"))
	c.process(RDPDR_SVC_CHANNEL_NAME, chunk(9, CHANNEL_FLAG_LAST, "34"))
	c.process(RDPDR_SVC_CHANNEL_NAME, chunk(2, CHANNEL_FLAG_FIRST|CHANNEL_FLAG_LAST, "ok"))

	if m := got[RDPDR_SVC_CHANNEL_NAME].messages; len(m) != 1 || string(m[0]) != "ok" {
		t.Fatalf("rdpdr received %q, want only [ok]", m)
	}
}

func TestStaticReassemblyRejectsExcessAndClearsState(t *testing.T) {
	for _, tc := range []struct {
		name       string
		lastLength int
	}{
		{name: "cumulative payload exceeds advertised length", lastLength: 3},
		{name: "continuation changes advertised length", lastLength: 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, got := newTestChannels(RDPDR_SVC_CHANNEL_NAME)
			c.process(RDPDR_SVC_CHANNEL_NAME, chunk(3, CHANNEL_FLAG_FIRST, "ab"))
			c.process(RDPDR_SVC_CHANNEL_NAME, chunk(tc.lastLength, 0, "cd"))

			if len(got[RDPDR_SVC_CHANNEL_NAME].messages) != 0 {
				t.Fatalf("malformed continuation dispatched %q", got[RDPDR_SVC_CHANNEL_NAME].messages)
			}
			re := c.channels[RDPDR_SVC_CHANNEL_NAME].reassembly
			if re.active || re.buf.Len() != 0 {
				t.Fatalf("invalid reassembly retained active=%t bytes=%d", re.active, re.buf.Len())
			}
		})
	}
}

func TestStaticReassemblyBoundsAdvertisedAndAggregateMemory(t *testing.T) {
	const (
		maxMessageBytes  = int(MaxChannelMessageBytes)
		halfMessageBytes = maxMessageBytes / 2
	)

	t.Run("rejects message above budget before buffering", func(t *testing.T) {
		c, _ := newTestChannels("channel")
		c.process("channel", chunk(maxMessageBytes+1, CHANNEL_FLAG_FIRST, "x"))

		re := c.channels["channel"].reassembly
		if re.active || re.buf.Len() != 0 {
			t.Fatalf("oversized static message retained active=%t bytes=%d", re.active, re.buf.Len())
		}
	})

	t.Run("connection budget covers concurrent channels", func(t *testing.T) {
		c, _ := newTestChannels("channel-a", "channel-b", "channel-c")
		c.process("channel-a", chunk(halfMessageBytes, CHANNEL_FLAG_FIRST, "x"))
		c.process("channel-b", chunk(halfMessageBytes, CHANNEL_FLAG_FIRST, "x"))
		c.process("channel-c", chunk(2, CHANNEL_FLAG_FIRST, "x"))

		if !c.channels["channel-a"].reassembly.active || !c.channels["channel-b"].reassembly.active {
			t.Fatal("first two channel reservations were not retained")
		}
		if c.channels["channel-c"].reassembly.active || c.channels["channel-c"].reassembly.buf.Len() != 0 {
			t.Fatalf("connection budget admitted third reservation: %+v", c.channels["channel-c"].reassembly)
		}

		c.process("channel-a", chunk(1, CHANNEL_FLAG_FIRST|CHANNEL_FLAG_LAST, "z"))
		c.process("channel-c", chunk(2, CHANNEL_FLAG_FIRST, "x"))
		if !c.channels["channel-c"].reassembly.active {
			t.Fatal("superseding an incomplete message did not release its reservation")
		}
	})
}

func TestStaticResetReleasesIncompleteReassembly(t *testing.T) {
	c, _ := newTestChannels("channel")
	c.process("channel", chunk(int(MaxChannelMessageBytes), CHANNEL_FLAG_FIRST, "x"))
	if got := c.reassemblyBudget.Used(); got != MaxChannelMessageBytes {
		t.Fatalf("reserved %d bytes, want %d", got, MaxChannelMessageBytes)
	}

	c.ResetReassembly()
	if got := c.reassemblyBudget.Used(); got != 0 {
		t.Fatalf("reset left %d bytes reserved", got)
	}
	if c.channels["channel"].reassembly.active {
		t.Fatal("reset retained active static reassembly")
	}
}

func TestStaticReassemblyResetIsSafeDuringInput(t *testing.T) {
	c, _ := newTestChannels("channel")
	for range 128 {
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			c.process("channel", chunk(1024, CHANNEL_FLAG_FIRST, "x"))
		}()
		go func() {
			defer wg.Done()
			<-start
			c.ResetReassembly()
		}()
		close(start)
		wg.Wait()
	}
	c.ResetReassembly()
	if got := c.reassemblyBudget.Used(); got != 0 {
		t.Fatalf("concurrent reset left %d bytes reserved", got)
	}
}

type failingSender struct{ calls int }

func (f *failingSender) SendToChannel(string, []byte) (int, error) {
	f.calls++
	if f.calls == 2 {
		return 0, errors.New("link down")
	}
	return 0, nil
}

func TestSendToChannelReportsTransportErrors(t *testing.T) {
	c, _ := newTestChannels(RDPDR_SVC_CHANNEL_NAME)
	sender := &failingSender{}
	c.SetChannelSender(sender)

	n, err := c.SendToChannel(RDPDR_SVC_CHANNEL_NAME, make([]byte, CHANNEL_CHUNK_LENGTH*3))
	if err == nil {
		t.Fatal("a failed chunk write was not reported")
	}
	if n != CHANNEL_CHUNK_LENGTH || sender.calls != 2 {
		t.Fatalf("reported %d bytes after %d writes, want %d after 2", n, sender.calls, CHANNEL_CHUNK_LENGTH)
	}
}
