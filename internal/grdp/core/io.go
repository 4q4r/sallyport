package core

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Buffer encoders accept a concrete in-memory destination. Unlike the io.Writer
// helpers below, bytes.Buffer.Write/WriteByte cannot return an I/O error. Keep
// network/file writes on the error-returning helpers.
func BufferUInt8(data uint8, b *bytes.Buffer)  { b.WriteByte(data) }
func BufferBytes(data []byte, b *bytes.Buffer) { b.Write(data) }
func BufferUInt16LE(data uint16, b *bytes.Buffer) {
	var buf [2]byte
	binary.LittleEndian.PutUint16(buf[:], data)
	b.Write(buf[:])
}
func BufferUInt16BE(data uint16, b *bytes.Buffer) {
	var buf [2]byte
	binary.BigEndian.PutUint16(buf[:], data)
	b.Write(buf[:])
}
func BufferUInt32LE(data uint32, b *bytes.Buffer) {
	var buf [4]byte
	binary.LittleEndian.PutUint32(buf[:], data)
	b.Write(buf[:])
}
func BufferUInt32BE(data uint32, b *bytes.Buffer) {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], data)
	b.Write(buf[:])
}

type ReadBytesComplete func(result []byte, err error)

func StartReadBytes(len int, r io.Reader, cb ReadBytesComplete) {
	if len < 0 {
		cb(nil, fmt.Errorf("negative length %d", len))
		return
	}
	b := make([]byte, len)
	go func() {
		_, err := io.ReadFull(r, b)
		cb(b, err)
	}()
}

func ReadBytes(len int, r io.Reader) ([]byte, error) {
	if len < 0 {
		return nil, fmt.Errorf("negative length %d", len)
	}
	b := make([]byte, len)
	length, err := io.ReadFull(r, b)
	return b[:length], err
}

type boundedReader interface {
	io.Reader
	Len() int
}

const (
	// MaxRDPImageWidth is the largest supported decoded RDP image width.
	MaxRDPImageWidth = 16_384
	// MaxRDPImagePixels is the largest supported decoded RDP image area.
	MaxRDPImagePixels = 16_777_216
)

// RDPImageByteSize returns the BGRA buffer size for supported image dimensions.
func RDPImageByteSize(width, height int) (int, bool) {
	if width <= 0 || height <= 0 || width > MaxRDPImageWidth {
		return 0, false
	}
	if height > MaxRDPImagePixels/width {
		return 0, false
	}
	pixels := width * height
	maxInt := int(^uint(0) >> 1)
	if pixels > maxInt/4 {
		return 0, false
	}
	return pixels * 4, true
}

func ReadBytesBounded(length uint64, r io.Reader) ([]byte, error) {
	maxInt := uint64(^uint(0) >> 1)
	if length > maxInt {
		return nil, fmt.Errorf("length %d overflows int", length)
	}
	br, ok := r.(boundedReader)
	if !ok {
		return nil, errors.New("reader does not expose a bounded length")
	}
	if length > uint64(br.Len()) {
		return nil, fmt.Errorf("length %d exceeds %d remaining bytes", length, br.Len())
	}
	return ReadBytes(int(length), br)
}

func ReadByte(r io.Reader) (byte, error) {
	var buf [1]byte
	_, err := io.ReadFull(r, buf[:])
	return buf[0], err
}

func ReadUInt8(r io.Reader) (uint8, error) {
	var buf [1]byte
	_, err := io.ReadFull(r, buf[:])
	return buf[0], err
}

func ReadUint16LE(r io.Reader) (uint16, error) {
	var buf [2]byte
	_, err := io.ReadFull(r, buf[:])
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint16(buf[:]), nil
}

func ReadUint16BE(r io.Reader) (uint16, error) {
	var buf [2]byte
	_, err := io.ReadFull(r, buf[:])
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(buf[:]), nil
}

func ReadUInt32LE(r io.Reader) (uint32, error) {
	var buf [4]byte
	_, err := io.ReadFull(r, buf[:])
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(buf[:]), nil
}

func ReadUInt32BE(r io.Reader) (uint32, error) {
	var buf [4]byte
	_, err := io.ReadFull(r, buf[:])
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(buf[:]), nil
}

func WriteByte(data byte, w io.Writer) (int, error) {
	buf := [1]byte{data}
	return w.Write(buf[:])
}

func WriteBytes(data []byte, w io.Writer) (int, error) {
	return w.Write(data)
}

func WriteUInt8(data uint8, w io.Writer) (int, error) {
	buf := [1]byte{data}
	return w.Write(buf[:])
}

func WriteUInt16BE(data uint16, w io.Writer) (int, error) {
	var buf [2]byte
	binary.BigEndian.PutUint16(buf[:], data)
	return w.Write(buf[:])
}

func WriteUInt16LE(data uint16, w io.Writer) (int, error) {
	var buf [2]byte
	binary.LittleEndian.PutUint16(buf[:], data)
	return w.Write(buf[:])
}

func WriteUInt32LE(data uint32, w io.Writer) (int, error) {
	var buf [4]byte
	binary.LittleEndian.PutUint32(buf[:], data)
	return w.Write(buf[:])
}

func WriteUInt32BE(data uint32, w io.Writer) (int, error) {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], data)
	return w.Write(buf[:])
}

func PutUint16BE(data uint16) (uint8, uint8) {
	return uint8(data >> 8), uint8(data)
}

func Uint16BE(d0, d1 uint8) uint16 {
	return uint16(d0)<<8 | uint16(d1)
}

func RGB565ToRGB(data uint16) (r, g, b uint8) {
	r = uint8((data & 0xF800) >> 8)
	g = uint8((data & 0x07E0) >> 3)
	b = uint8((data & 0x001F) << 3)

	return
}
func RGB555ToRGB(data uint16) (r, g, b uint8) {
	r = uint8((data & 0x7C00) >> 7)
	g = uint8((data & 0x03E0) >> 2)
	b = uint8((data & 0x001F) << 3)

	return
}
