package pdu

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"testing"
)

// failOnceReader resumes after an injected I/O error, so a parser that overwrites
// the first failure cannot accidentally pass by encountering EOF later.
type failOnceReader struct {
	data      []byte
	remaining int
	err       error
	failed    bool
}

func (r *failOnceReader) Read(p []byte) (int, error) {
	if !r.failed && r.remaining == 0 {
		r.failed = true
		return 0, r.err
	}
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := min(len(p), len(r.data))
	if !r.failed {
		n = min(n, r.remaining)
		r.remaining -= n
	}
	copy(p, r.data[:n])
	r.data = r.data[n:]
	return n, nil
}

func (r *failOnceReader) Len() int {
	return len(r.data)
}

func TestBitmapReadersPreserveFirstIOError(t *testing.T) {
	// One uncompressed 1x1, 24-bpp rectangle containing one BGR pixel.
	slow := []byte{1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 24, 0, 0, 0, 3, 0, 1, 2, 3}
	fast := append([]byte{1, 0}, slow...)
	compressed := []byte{1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 24, 0, 1, 0, 11, 0, 0, 0, 3, 0, 3, 0, 3, 0, 1, 2, 3}
	for _, tc := range []struct {
		name  string
		data  []byte
		parse func(io.Reader) error
	}{
		{"slow", slow, func(r io.Reader) error { return new(BitmapUpdateDataPDU).Unpack(r) }},
		{"fast", fast, func(r io.Reader) error { return new(FastPathBitmapUpdateDataPDU).Unpack(r) }},
		{"slow-compressed", compressed, func(r io.Reader) error { return new(BitmapUpdateDataPDU).Unpack(r) }},
		{"fast-compressed", append([]byte{1, 0}, compressed...), func(r io.Reader) error { return new(FastPathBitmapUpdateDataPDU).Unpack(r) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.parse(bytes.NewReader(tc.data)); err != nil {
				t.Fatal(err)
			}
			for offset := range len(tc.data) {
				t.Run(fmt.Sprint(offset), func(t *testing.T) {
					fault := errors.New("injected bitmap read")
					r := &failOnceReader{data: tc.data, remaining: offset, err: fault}
					if err := tc.parse(r); !errors.Is(err, fault) {
						t.Fatalf("got %v, want injected error", err)
					}
				})
			}
		})
	}
}

func TestActiveReadersPreserveFirstIOError(t *testing.T) {
	demand := make([]byte, 16) // empty descriptor/capability list plus session id
	confirm := make([]byte, 18)
	for _, tc := range []struct {
		name  string
		data  []byte
		parse func(io.Reader) error
	}{
		{"demand", demand, func(r io.Reader) error { _, err := readDemandActivePDU(r); return err }},
		{"confirm", confirm, func(r io.Reader) error { _, err := readConfirmActivePDU(r); return err }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.parse(bytes.NewReader(tc.data)); err != nil {
				t.Fatal(err)
			}
			for offset := range len(tc.data) - 4 {
				t.Run(fmt.Sprint(offset), func(t *testing.T) {
					fault := errors.New("injected activation read")
					if err := tc.parse(&failOnceReader{data: tc.data, remaining: offset, err: fault}); !errors.Is(err, fault) {
						t.Fatalf("got %v, want injected error", err)
					}
				})
			}
		})
	}
}

func TestSaveSessionInfoRejectsTruncation(t *testing.T) {
	data := make([]byte, 4+576)
	binary.LittleEndian.PutUint32(data, INFOTYPE_LOGON_PLAINNOTIFY)
	for _, cut := range []int{0, 1, 3, 4, 20, len(data) - 1} {
		t.Run(fmt.Sprint(cut), func(t *testing.T) {
			if err := new(SaveSessionInfo).Unpack(bytes.NewReader(data[:cut])); err == nil {
				t.Fatal("truncated logon accepted")
			}
		})
	}
}

func TestSaveSessionInfoExtendedOptionalFields(t *testing.T) {
	for _, tc := range []struct {
		name          string
		fieldsPresent uint32
		wantLogonID   uint32
		wantRandom    []byte
	}{
		{name: "neither"},
		{name: "cookie only", fieldsPresent: LOGON_EX_AUTORECONNECTCOOKIE, wantLogonID: 42, wantRandom: []byte("0123456789abcdef")},
		{name: "notification only", fieldsPresent: LOGON_EX_LOGONERRORS, wantLogonID: 42},
		{name: "both", fieldsPresent: LOGON_EX_AUTORECONNECTCOOKIE | LOGON_EX_LOGONERRORS, wantLogonID: 42, wantRandom: []byte("0123456789abcdef")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			optionalLength := 0
			if tc.fieldsPresent&LOGON_EX_AUTORECONNECTCOOKIE != 0 {
				optionalLength += 32
			}
			if tc.fieldsPresent&LOGON_EX_LOGONERRORS != 0 {
				optionalLength += 12
			}
			data := make([]byte, 4+6+optionalLength+570)
			binary.LittleEndian.PutUint32(data, INFOTYPE_LOGON_EXTENDED_INFO)
			binary.LittleEndian.PutUint16(data[4:], uint16(len(data)-4))
			binary.LittleEndian.PutUint32(data[6:], tc.fieldsPresent)

			offset := 10
			if tc.fieldsPresent&LOGON_EX_AUTORECONNECTCOOKIE != 0 {
				binary.LittleEndian.PutUint32(data[offset:], 28)
				binary.LittleEndian.PutUint32(data[offset+4:], 28)
				binary.LittleEndian.PutUint32(data[offset+8:], 1)
				binary.LittleEndian.PutUint32(data[offset+12:], 42)
				copy(data[offset+16:offset+32], []byte("0123456789abcdef"))
				offset += 32
			}
			if tc.fieldsPresent&LOGON_EX_LOGONERRORS != 0 {
				binary.LittleEndian.PutUint32(data[offset:], 8)
				binary.LittleEndian.PutUint32(data[offset+4:], 0xfffffffe)
				binary.LittleEndian.PutUint32(data[offset+8:], 42)
			}

			r := bytes.NewReader(data)
			var got SaveSessionInfo
			if err := got.Unpack(r); err != nil {
				t.Fatalf("valid extended logon rejected: %v", err)
			}
			if got.Length != uint16(len(data)-4) {
				t.Fatalf("packet length %d, want %d", got.Length, len(data)-4)
			}
			if got.LogonId != tc.wantLogonID || !bytes.Equal(got.Random, tc.wantRandom) {
				t.Fatalf("parsed optional fields: logonID=%d random=%x", got.LogonId, got.Random)
			}
			if r.Len() != 0 {
				t.Fatalf("parser left %d bytes unread", r.Len())
			}
		})
	}
}

func TestSaveSessionInfoPreservesFirstIOError(t *testing.T) {
	v1 := make([]byte, 4+576)
	binary.LittleEndian.PutUint32(v1, INFOTYPE_LOGON)
	binary.LittleEndian.PutUint32(v1[len(v1)-4:], 42)
	v2 := make([]byte, 4+576+4)
	binary.LittleEndian.PutUint32(v2, INFOTYPE_LOGON_LONG)
	binary.LittleEndian.PutUint16(v2[4:], 1)
	binary.LittleEndian.PutUint32(v2[10:], 42)
	binary.LittleEndian.PutUint32(v2[14:], 2)
	binary.LittleEndian.PutUint32(v2[18:], 2)
	plain := make([]byte, 4+576)
	binary.LittleEndian.PutUint32(plain, INFOTYPE_LOGON_PLAINNOTIFY)
	cookie := make([]byte, 4+6+32+570)
	binary.LittleEndian.PutUint32(cookie, INFOTYPE_LOGON_EXTENDED_INFO)
	binary.LittleEndian.PutUint16(cookie[4:], uint16(len(cookie)-4))
	binary.LittleEndian.PutUint32(cookie[6:], LOGON_EX_AUTORECONNECTCOOKIE)
	binary.LittleEndian.PutUint32(cookie[10:], 28)
	binary.LittleEndian.PutUint32(cookie[14:], 28)
	binary.LittleEndian.PutUint32(cookie[18:], 1)
	binary.LittleEndian.PutUint32(cookie[22:], 42)
	copy(cookie[26:42], []byte("0123456789abcdef"))
	logonError := make([]byte, 4+6+12+570)
	binary.LittleEndian.PutUint32(logonError, INFOTYPE_LOGON_EXTENDED_INFO)
	binary.LittleEndian.PutUint16(logonError[4:], uint16(len(logonError)-4))
	binary.LittleEndian.PutUint32(logonError[6:], LOGON_EX_LOGONERRORS)
	binary.LittleEndian.PutUint32(logonError[18:], 42)
	for _, tc := range []struct {
		name    string
		data    []byte
		logonID uint32
		random  []byte
	}{
		{"v1", v1, 42, nil}, {"v2", v2, 42, nil}, {"plain", plain, 0, nil},
		{"cookie", cookie, 42, []byte("0123456789abcdef")}, {"logon-error", logonError, 42, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got SaveSessionInfo
			if err := got.Unpack(bytes.NewReader(tc.data)); err != nil {
				t.Fatal(err)
			}
			if got.LogonId != tc.logonID || !bytes.Equal(got.Random, tc.random) {
				t.Fatalf("logon ID/random: %d %x", got.LogonId, got.Random)
			}
			for offset := range len(tc.data) {
				fault := errors.New("injected logon read")
				if err := new(SaveSessionInfo).Unpack(&failOnceReader{data: tc.data, remaining: offset, err: fault}); !errors.Is(err, fault) {
					t.Fatalf("offset %d: %v", offset, err)
				}
			}
		})
	}
}

func TestAllocatingNSCodecPlaneDecoders(t *testing.T) {
	if got := nscDecompressPlane(nil, 0, 4); !bytes.Equal(got, []byte{255, 255, 255, 255}) {
		t.Fatalf("opaque plane %x", got)
	}
	if got := nscDecompressPlane([]byte{1, 2, 3, 4}, 4, 4); !bytes.Equal(got, []byte{1, 2, 3, 4}) {
		t.Fatalf("raw plane %x", got)
	}
	if got := nrleDecode([]byte{7, 7, 4, 1, 2, 3, 4}, 10); !bytes.Equal(got, []byte{7, 7, 7, 7, 7, 7, 1, 2, 3, 4}) {
		t.Fatalf("NRLE run %x", got)
	}
}

func TestOrderReadersRejectTruncatedColorAndCaches(t *testing.T) {
	fault := errors.New("injected order read")
	for _, parse := range []func(io.Reader) error{
		func(r io.Reader) error { _, _, _, _, err := updateReadColorRef(r); return err },
		func(r io.Reader) error { return new(Secondary).updateCacheBitmapOrder(r, false, 0) },
		func(r io.Reader) error { return new(Secondary).updateCacheBitmapV3Order(r, 0) },
		func(r io.Reader) error { return new(FastPathOrdersPDU).Unpack(r) },
	} {
		if err := parse(&failOnceReader{data: make([]byte, 64), err: fault}); !errors.Is(err, fault) {
			t.Fatalf("got %v, want injected error", err)
		}
	}
	colors := append([]byte{0, 0, 1}, make([]byte, 256*4)...)
	if err := new(Secondary).updateCacheColorTableOrder(bytes.NewReader(colors), 0); err != nil {
		t.Fatal(err)
	}
	if err := new(Secondary).updateCacheColorTableOrder(bytes.NewReader(colors[:len(colors)-1]), 0); err == nil {
		t.Fatal("truncated color table accepted")
	}
}

func TestSurfaceExtendedHeaderRejectsTruncationAndLengthUnderflow(t *testing.T) {
	// TS_SURFCMD_SET_SURF_BITS without the command type: 8-byte rectangle,
	// 12-byte bitmap header, 24-byte extended header and one 32-bit pixel.
	data := make([]byte, 20+24+4)
	data[4], data[6], data[8], data[9] = 1, 1, 32, 1
	binary.LittleEndian.PutUint16(data[12:], 1)
	binary.LittleEndian.PutUint16(data[14:], 1)
	binary.LittleEndian.PutUint32(data[16:], 28)
	copy(data[44:], []byte{1, 2, 3, 255})
	if _, err := decodeSurfaceBitsCmd(bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	fixedHeaderFields := []struct {
		end  int
		name string
	}{
		{2, "destLeft"}, {4, "destTop"}, {6, "destRight"}, {8, "destBottom"},
		{9, "bpp"}, {10, "flags"}, {11, "reserved"}, {12, "codecID"},
		{14, "width"}, {16, "height"}, {20, "bitmapDataLength"},
	}
	for cut := 0; cut < 20; cut++ {
		wantField := ""
		for _, field := range fixedHeaderFields {
			if cut < field.end {
				wantField = field.name
				break
			}
		}
		_, err := decodeSurfaceBitsCmd(bytes.NewReader(data[:cut]))
		if err == nil || !strings.Contains(err.Error(), wantField) {
			t.Fatalf("fixed-header prefix %d: got %v, want error for %s", cut, err, wantField)
		}
	}
	for cut := 20; cut < len(data); cut++ {
		if _, err := decodeSurfaceBitsCmd(bytes.NewReader(data[:cut])); err == nil {
			t.Fatalf("accepted surface prefix %d", cut)
		}
	}
	binary.LittleEndian.PutUint32(data[16:], 23)
	if _, err := decodeSurfaceBitsCmd(bytes.NewReader(data)); err == nil {
		t.Fatal("extended header length underflow accepted")
	}
}

func TestSurfaceBitmapRejectsUntrustedPayloadLengths(t *testing.T) {
	for _, length := range []uint32{0x7fffffff, 0x80000000, 0xffffffff} {
		t.Run(fmt.Sprintf("%08x", length), func(t *testing.T) {
			data := make([]byte, 20)
			binary.LittleEndian.PutUint32(data[16:], length)
			defer func() {
				if recovered := recover(); recovered != nil {
					t.Fatalf("surface bitmap panicked: %v", recovered)
				}
			}()
			if _, err := decodeSurfaceBitsCmd(bytes.NewReader(data)); err == nil {
				t.Fatal("untrusted surface bitmap length accepted")
			}
		})
	}
}

func TestSurfaceBitmapRejectsUnsupportedDimensions(t *testing.T) {
	data := make([]byte, 20+20)
	data[8] = 32
	data[11] = 1 // NSCodec
	binary.LittleEndian.PutUint16(data[12:], 16_385)
	binary.LittleEndian.PutUint16(data[14:], 1)
	binary.LittleEndian.PutUint32(data[16:], 20)
	if _, err := decodeSurfaceBitsCmd(bytes.NewReader(data)); err == nil {
		t.Fatal("surface dimensions above the supported image width were accepted")
	}
}

func TestNSCodecRejectsDimensionsThatOverflow32BitPixelMath(t *testing.T) {
	if strconv.IntSize != 32 {
		t.Skip("the overflow is specific to 32-bit int arithmetic")
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			t.Fatalf("NSCodec dimensions panicked before rejection: %v", recovered)
		}
	}()
	if got := decodeNSCodec(make([]byte, 20), 65_535, 65_535); got != nil {
		t.Fatalf("unsupported dimensions produced %d output bytes", len(got))
	}
}

func TestServerRedirectionRejectsUntrustedLengths(t *testing.T) {
	for _, length := range []uint32{0x7fffffff, 0x80000000, 0xffffffff} {
		for _, flags := range []uint32{LB_TARGET_NET_ADDRESS, LB_LOAD_BALANCE_INFO} {
			t.Run(fmt.Sprintf("%08x/%08x", flags, length), func(t *testing.T) {
				data := make([]byte, 18)
				binary.LittleEndian.PutUint32(data[10:], flags)
				binary.LittleEndian.PutUint32(data[14:], length)
				defer func() {
					if recovered := recover(); recovered != nil {
						t.Fatalf("redirection panicked: %v", recovered)
					}
				}()
				if _, err := readServerRedirectionPDU(bytes.NewReader(data)); err == nil {
					t.Fatal("untrusted redirection length accepted")
				}
			})
		}
	}
}

func TestServerRedirectionReadsLoadBalanceInfo(t *testing.T) {
	data := make([]byte, 14+4+2+4+4)
	binary.LittleEndian.PutUint32(data[10:], LB_TARGET_NET_ADDRESS|LB_LOAD_BALANCE_INFO)
	binary.LittleEndian.PutUint32(data[14:], 2)
	copy(data[18:], []byte{'1', '2'})
	binary.LittleEndian.PutUint32(data[20:], 4)
	copy(data[24:], []byte{'t', 'o', 'k', 'n'})
	got, err := readServerRedirectionPDU(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.LoadBalanceInfo, []byte("tokn")) {
		t.Fatalf("load balance info %q", got.LoadBalanceInfo)
	}
}

func TestCacheBitmapV3RejectsUntrustedLengths(t *testing.T) {
	for _, length := range []uint32{0x7fffffff, 0x80000000, 0xffffffff} {
		t.Run(fmt.Sprintf("%08x", length), func(t *testing.T) {
			data := make([]byte, 22)
			binary.LittleEndian.PutUint32(data[18:], length)
			defer func() {
				if recovered := recover(); recovered != nil {
					t.Fatalf("V3 bitmap panicked: %v", recovered)
				}
			}()
			if err := new(Secondary).updateCacheBitmapV3Order(bytes.NewReader(data), 0); err == nil {
				t.Fatal("untrusted V3 bitmap length accepted")
			}
		})
	}

	data := make([]byte, 22+3)
	binary.LittleEndian.PutUint32(data[18:], 3)
	copy(data[22:], []byte{1, 2, 3})
	if err := new(Secondary).updateCacheBitmapV3Order(bytes.NewReader(data), 0); err != nil {
		t.Fatalf("valid V3 bitmap rejected: %v", err)
	}
}

func TestNSCodecRejectsOverflowingPlaneLengths(t *testing.T) {
	data := make([]byte, 20)
	binary.LittleEndian.PutUint32(data, 0xffffffff)
	binary.LittleEndian.PutUint32(data[4:], 1)
	defer func() {
		if recovered := recover(); recovered != nil {
			t.Fatalf("NSCodec panicked: %v", recovered)
		}
	}()
	if got := decodeNSCodec(data, 1, 1); got != nil {
		t.Fatal("overflowing plane lengths accepted")
	}
}

func TestLegacySurfaceCommandsShareClassicOutputBatchLimit(t *testing.T) {
	for _, codec := range []byte{0, 1, 3} {
		t.Run(fmt.Sprint(codec), func(t *testing.T) {
			var input []byte
			for range 3 {
				body := make([]byte, 22)
				binary.LittleEndian.PutUint16(body, CMDTYPE_SET_SURFACE_BITS)
				body[10] = 32
				body[13] = codec
				binary.LittleEndian.PutUint16(body[14:], 1)
				binary.LittleEndian.PutUint16(body[16:], 1)
				payload := []byte{1, 2, 3, 255}
				if codec == 1 {
					payload = make([]byte, 20)
				}
				binary.LittleEndian.PutUint32(body[18:], uint32(len(payload)))
				input = append(input, body...)
				input = append(input, payload...)
			}
			input = binary.LittleEndian.AppendUint16(input, CMDTYPE_FRAME_MARKER)
			input = binary.LittleEndian.AppendUint16(input, SURFCMD_FRAMEACTION_END)
			input = binary.LittleEndian.AppendUint32(input, 73)
			oldDecoder := DecodeRemoteFX
			defer func() { DecodeRemoteFX = oldDecoder }()
			decodes := 0
			DecodeRemoteFX = func([]byte, int, int) []byte { decodes++; return []byte{1, 2, 3, 255} }
			result := parseSurfaceCommandsWithLimit(input, 8)
			if len(result.Rects) != 2 {
				t.Fatalf("legacy surface batch retained %d outputs, want two", len(result.Rects))
			}
			if len(result.FrameIDs) != 1 || result.FrameIDs[0] != 73 {
				t.Fatal("batch rejection lost legacy frame ACK metadata")
			}
			if codec == 3 && decodes != 2 {
				t.Fatalf("RFX allocations=%d, want two before rejection", decodes)
			}
		})
	}
}
