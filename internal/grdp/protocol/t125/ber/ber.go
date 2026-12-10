package ber

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"github.com/4q4r/sallyport/internal/grdp/core"
)

const (
	CLASS_MASK uint8 = 0xC0
	CLASS_UNIV uint8 = 0x00
	CLASS_APPL uint8 = 0x40
	CLASS_CTXT uint8 = 0x80
	CLASS_PRIV uint8 = 0xC0
)

const (
	PC_MASK      uint8 = 0x20
	PC_PRIMITIVE uint8 = 0x00
	PC_CONSTRUCT uint8 = 0x20
)

const (
	TAG_MASK            uint8 = 0x1F
	TAG_BOOLEAN         uint8 = 0x01
	TAG_INTEGER         uint8 = 0x02
	TAG_BIT_STRING      uint8 = 0x03
	TAG_OCTET_STRING    uint8 = 0x04
	TAG_OBJECT_IDENFIER uint8 = 0x06
	TAG_ENUMERATED      uint8 = 0x0A
	TAG_SEQUENCE        uint8 = 0x10
	TAG_SEQUENCE_OF     uint8 = 0x10
)

func berPC(pc bool) uint8 {
	if pc {
		return PC_CONSTRUCT
	}
	return PC_PRIMITIVE
}

func ReadEnumerated(r io.Reader) (uint8, error) {
	if !ReadUniversalTag(TAG_ENUMERATED, false, r) {
		return 0, errors.New("invalid ber tag")
	}
	length, err := ReadLength(r)
	if err != nil {
		return 0, err
	}
	if length != 1 {
		return 0, fmt.Errorf("enumerate size is wrong, get %v, expect 1", length)
	}
	return core.ReadUInt8(r)
}

func ReadUniversalTag(tag uint8, pc bool, r io.Reader) bool {
	bb, _ := core.ReadUInt8(r)
	return bb == (CLASS_UNIV|berPC(pc))|(TAG_MASK&tag)
}

func WriteUniversalTag(tag uint8, pc bool, w *bytes.Buffer) {
	core.BufferUInt8((CLASS_UNIV|berPC(pc))|(TAG_MASK&tag), w)
}

func ReadLength(r io.Reader) (int, error) {
	ret := 0
	size, err := core.ReadUInt8(r)
	if err != nil {
		return 0, err
	}
	if size&0x80 > 0 {
		size = size &^ 0x80
		switch size {
		case 1:
			r, err := core.ReadUInt8(r)
			if err != nil {
				return 0, err
			}
			ret = int(r)
		case 2:
			r, err := core.ReadUint16BE(r)
			if err != nil {
				return 0, err
			}
			ret = int(r)
		default:
			return 0, errors.New("BER length may be 1 or 2")
		}
	} else {
		ret = int(size)
	}
	return ret, nil
}

func WriteLength(size int, w *bytes.Buffer) {
	if size > 0x7f {
		core.BufferUInt8(0x82, w)
		core.BufferUInt16BE(uint16(size), w)
	} else {
		core.BufferUInt8(uint8(size), w)
	}
}

func ReadInteger(r io.Reader) (int, error) {
	if !ReadUniversalTag(TAG_INTEGER, false, r) {
		return 0, errors.New("bad integer tag")
	}
	size, err := ReadLength(r)
	if err != nil {
		return 0, err
	}
	switch size {
	case 1:
		num, err := core.ReadUInt8(r)
		return int(num), err
	case 2:
		num, err := core.ReadUint16BE(r)
		return int(num), err
	case 3:
		integer1, err := core.ReadUInt8(r)
		if err != nil {
			return 0, err
		}
		integer2, err := core.ReadUint16BE(r)
		return int(integer2) + int(uint32(integer1)<<16), err
	case 4:
		num, err := core.ReadUInt32BE(r)
		return int(num), err
	default:
		return 0, errors.New("wrong size")
	}
}

func WriteInteger(n int, w *bytes.Buffer) {
	WriteUniversalTag(TAG_INTEGER, false, w)
	if n <= 0xff {
		WriteLength(1, w)
		core.BufferUInt8(uint8(n), w)
	} else if n <= 0xffff {
		WriteLength(2, w)
		core.BufferUInt16BE(uint16(n), w)
	} else {
		WriteLength(4, w)
		core.BufferUInt32BE(uint32(n), w)
	}
}

func WriteOctetstring(str string, w *bytes.Buffer) {
	WriteUniversalTag(TAG_OCTET_STRING, false, w)
	WriteLength(len(str), w)
	w.WriteString(str)
}

func WriteBoolean(b bool, w *bytes.Buffer) {
	bb := uint8(0)
	if b {
		bb = uint8(0xff)
	}
	WriteUniversalTag(TAG_BOOLEAN, false, w)
	WriteLength(1, w)
	core.BufferUInt8(bb, w)
}

func ReadApplicationTag(tag uint8, r io.Reader) (int, error) {
	bb, _ := core.ReadUInt8(r)
	if tag > 30 {
		if bb != (CLASS_APPL|PC_CONSTRUCT)|TAG_MASK {
			return 0, fmt.Errorf("ReadApplicationTag error tag=0x%x,bb=0x%x", tag, bb)
		}
		bb, _ := core.ReadUInt8(r)
		if bb != tag {
			return 0, errors.New("ReadApplicationTag bad tag")
		}
	} else {
		if bb != (CLASS_APPL|PC_CONSTRUCT)|(TAG_MASK&tag) {
			return 0, fmt.Errorf("ReadApplicationTag error valiable length tag=0x%x,bb=0x%x", tag, bb)
		}
	}
	return ReadLength(r)
}

func WriteApplicationTag(tag uint8, size int, w *bytes.Buffer) {
	if tag > 30 {
		core.BufferUInt8((CLASS_APPL|PC_CONSTRUCT)|TAG_MASK, w)
		core.BufferUInt8(tag, w)
		WriteLength(size, w)
	} else {
		core.BufferUInt8((CLASS_APPL|PC_CONSTRUCT)|(TAG_MASK&tag), w)
		WriteLength(size, w)
	}
}

func WriteEncodedDomainParams(data []byte, w *bytes.Buffer) {
	WriteUniversalTag(TAG_SEQUENCE, true, w)
	WriteLength(len(data), w)
	w.Write(data)
}
