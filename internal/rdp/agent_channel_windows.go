package rdp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procWTSVirtualChannelOpenEx = wtsapi32.NewProc("WTSVirtualChannelOpenEx")
	procWTSVirtualChannelQuery  = wtsapi32.NewProc("WTSVirtualChannelQuery")
	procWTSVirtualChannelClose  = wtsapi32.NewProc("WTSVirtualChannelClose")
)

const (
	wtsCurrentSession       = 0xFFFFFFFF
	wtsChannelOptionDynamic = 0x1
	wtsVirtualFileHandle    = 1
	channelPDUHeader        = 8
	channelReadBuffer       = 64 << 10
	channelWriteChunk       = 64 << 10
)

type virtualChannel struct {
	vc      uintptr
	file    windows.Handle
	readEv  windows.Handle
	writeEv windows.Handle
	readBuf []byte
	pending []byte
}

func openAgentChannel(name string) (io.ReadWriteCloser, error) {
	cname, err := windows.BytePtrFromString(name)
	if err != nil {
		return nil, err
	}
	vc, _, e := procWTSVirtualChannelOpenEx.Call(wtsCurrentSession, uintptr(unsafe.Pointer(cname)), wtsChannelOptionDynamic)
	if vc == 0 {
		return nil, fmt.Errorf("opening dynamic virtual channel %s: %w", name, e)
	}
	ch := &virtualChannel{vc: vc, readBuf: make([]byte, channelReadBuffer)}
	var handle *windows.Handle
	var size uint32
	if r, _, e := procWTSVirtualChannelQuery.Call(vc, wtsVirtualFileHandle,
		uintptr(unsafe.Pointer(&handle)), uintptr(unsafe.Pointer(&size))); r == 0 {
		return nil, errors.Join(fmt.Errorf("querying the file handle of channel %s: %w", name, e), ch.Close())
	}
	ch.file = *handle
	windows.WTSFreeMemory(uintptr(unsafe.Pointer(handle)))
	for _, ev := range []*windows.Handle{&ch.readEv, &ch.writeEv} {
		if *ev, err = windows.CreateEvent(nil, 1, 0, nil); err != nil {
			return nil, errors.Join(fmt.Errorf("creating an I/O event: %w", err), ch.Close())
		}
	}
	return ch, nil
}

func (c *virtualChannel) overlapped(ev windows.Handle, buf []byte, write bool) (uint32, error) {
	ov := windows.Overlapped{HEvent: ev}
	var done uint32
	var err error
	if write {
		err = windows.WriteFile(c.file, buf, &done, &ov)
	} else {
		err = windows.ReadFile(c.file, buf, &done, &ov)
	}
	if errors.Is(err, windows.ERROR_IO_PENDING) {
		err = windows.GetOverlappedResult(c.file, &ov, &done, true)
	}
	return done, err
}

func (c *virtualChannel) Read(p []byte) (int, error) {
	for len(c.pending) == 0 {
		n, err := c.overlapped(c.readEv, c.readBuf, false)
		if err != nil {
			return 0, fmt.Errorf("reading the virtual channel: %w", err)
		}
		if n < channelPDUHeader {
			return 0, fmt.Errorf("reading the virtual channel: %d-byte chunk is shorter than its header", n)
		}
		length := binary.LittleEndian.Uint32(c.readBuf)
		payload := c.readBuf[channelPDUHeader:n]
		if uint32(len(payload)) > length {
			payload = payload[:length]
		}
		c.pending = append(c.pending, payload...)
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

func (c *virtualChannel) Write(p []byte) (int, error) {
	written := 0
	for written < len(p) {
		end := min(len(p), written+channelWriteChunk)
		n, err := c.overlapped(c.writeEv, p[written:end], true)
		written += int(n)
		if err != nil {
			return written, fmt.Errorf("writing the virtual channel: %w", err)
		}
	}
	return written, nil
}

func (c *virtualChannel) Close() error {
	var errs []error
	if c.vc != 0 {
		if r, _, e := procWTSVirtualChannelClose.Call(c.vc); r == 0 {
			errs = append(errs, fmt.Errorf("closing the virtual channel: %w", e))
		}
		c.vc = 0
	}
	for _, ev := range []windows.Handle{c.readEv, c.writeEv} {
		if ev != 0 {
			errs = append(errs, windows.CloseHandle(ev))
		}
	}
	return errors.Join(errs...)
}
