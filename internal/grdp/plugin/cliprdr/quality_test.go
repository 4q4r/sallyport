package cliprdr

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

type qualitySink struct {
	data []byte
	err  error
}

func (s *qualitySink) SendToChannel(_ string, b []byte) (int, error) {
	s.data = bytes.Clone(b)
	if s.err != nil {
		return 0, s.err
	}
	return len(b), nil
}

func TestLegacyClipboardWireEncoders(t *testing.T) {
	header := NewCliprdrPDUHeader(CB_FORMAT_DATA_REQUEST, 0, 4)
	if got := header.serialize(); !bytes.Equal(got, []byte{4, 0, 0, 0, 4, 0, 0, 0}) {
		t.Fatalf("header %x", got)
	}
	sink := &qualitySink{}
	c := NewCliprdrClient()
	c.Sender(sink)
	c.sendFormatDataRequest(CF_UNICODETEXT)
	want := append(header.serialize(), 13, 0, 0, 0)
	if !bytes.Equal(sink.data, want) {
		t.Fatalf("format request %x, want %x", sink.data, want)
	}
	f := &FileDescriptor{Flags: FD_ATTRIBUTES | FD_FILESIZE, FileAttributes: FILE_ATTRIBUTE_DIRECTORY, LastWriteTime: make([]byte, 8), FileSizeLow: 123, FileName: []byte{'x', 0, 0, 0}}
	encoded := f.serialize()
	if len(encoded) != 584 || binary.LittleEndian.Uint32(encoded[68:]) != 123 || !f.isDir() || !f.hasFileSize() {
		t.Fatalf("descriptor len=%d flags=%x", len(encoded), f.Flags)
	}
	group := &FileGroupDescriptor{}
	if err := group.Unpack(append([]byte{1, 0, 0, 0}, encoded...)); err != nil {
		t.Fatal(err)
	}
	if len(group.Fgd) != 1 || group.Fgd[0].FileSizeLow != 123 || !bytes.Equal(group.Fgd[0].FileName[:4], f.FileName) {
		t.Fatalf("descriptor round trip %+v", group)
	}
	f.Flags = 0
	if f.isDir() || f.hasFileSize() {
		t.Fatal("attributes must be gated by flags")
	}
}

func TestClipboardSendFailureIsLogged(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	// A failing channel is allowed here as an explicit I/O fault test.
	sink := &qualitySink{err: errors.New("injected clipboard send")}
	sendClipPDU(sink, CB_FORMAT_DATA_REQUEST, 0, []byte{13, 0, 0, 0})
	if len(sink.data) != 12 {
		t.Fatalf("wire frame length %d", len(sink.data))
	}
	if !strings.Contains(logs.String(), "injected clipboard send") {
		t.Fatalf("missing send failure: %s", logs.String())
	}
}

func TestClipboardHandlersRejectUntrustedLengths(t *testing.T) {
	for _, length := range []uint32{0x7fffffff, 0x80000000, 0xffffffff} {
		t.Run(fmt.Sprintf("%08x", length), func(t *testing.T) {
			frame := make([]byte, 8)
			binary.LittleEndian.PutUint16(frame, CB_FORMAT_DATA_RESPONSE)
			binary.LittleEndian.PutUint16(frame[2:], CB_RESPONSE_OK)
			binary.LittleEndian.PutUint32(frame[4:], length)
			defer func() {
				if recovered := recover(); recovered != nil {
					t.Fatalf("clipboard handler panicked: %v", recovered)
				}
			}()
			callbackCalled := false
			NewHandler(func(string) { callbackCalled = true }, nil).Process(frame)
			if callbackCalled {
				t.Fatal("malformed clipboard body reached callback")
			}

			frame = bytes.Clone(frame)
			binary.LittleEndian.PutUint16(frame, CB_MONITOR_READY)
			sink := &qualitySink{}
			(&CliprdrClient{w: sink}).Process(frame)
			if len(sink.data) != 0 {
				t.Fatalf("malformed clipboard PDU dispatched: %x", sink.data)
			}
		})
	}

	body := []byte{'o', 0, 'k', 0, 0, 0}
	frame := make([]byte, 8+len(body))
	binary.LittleEndian.PutUint16(frame[0:], CB_FORMAT_DATA_RESPONSE)
	binary.LittleEndian.PutUint16(frame[2:], CB_RESPONSE_OK)
	binary.LittleEndian.PutUint32(frame[4:], uint32(len(body)))
	copy(frame[8:], body)
	got := ""
	NewHandler(func(text string) { got = text }, nil).Process(frame)
	if got != "ok" {
		t.Fatalf("valid clipboard payload: %q", got)
	}
	client := &CliprdrClient{reply: make(chan []byte, 1)}
	client.Process(frame)
	select {
	case response := <-client.reply:
		if !bytes.Equal(response, body) {
			t.Fatalf("valid clipboard client payload: %x", response)
		}
	default:
		t.Fatal("valid clipboard client response not delivered")
	}
}
