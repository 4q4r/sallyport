package cliprdr

import (
	"bytes"
	"encoding/binary"
	"errors"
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
