package sec

import (
	"bytes"
	"crypto/rsa"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"strings"
	"testing"

	"github.com/lunixbochs/struc"

	"github.com/4q4r/sallyport/internal/grdp/emission"
	"github.com/4q4r/sallyport/internal/grdp/protocol/lic"
	"github.com/4q4r/sallyport/internal/grdp/protocol/t125/gcc"
)

type recordingTransport struct {
	emission.Emitter
	written bytes.Buffer
}

type failingTransport struct {
	recordingTransport
	err error
}

func (t *failingTransport) Write([]byte) (int, error) { return 0, t.err }

func TestInfoPacketEmitsSendFailure(t *testing.T) {
	fault := errors.New("injected security packet write")
	transport := &failingTransport{recordingTransport: recordingTransport{Emitter: *emission.NewEmitter()}, err: fault}
	c := NewClient(transport)
	c.clientData = []any{gcc.NewClientCoreData(0, 0, 0)}
	var got error
	c.On("error", func(err error) { got = err })
	c.sendInfoPkt()
	if !errors.Is(got, fault) {
		t.Fatalf("send failure %v", got)
	}
}

type invalidLicenseCertificate struct{}

func (*invalidLicenseCertificate) Verify() bool           { return true }
func (*invalidLicenseCertificate) Unpack(io.Reader) error { return nil }
func (*invalidLicenseCertificate) GetPublicKey() (*rsa.PublicKey, error) {
	// A public modulus too small to encode the premaster secret; no private key.
	return &rsa.PublicKey{N: big.NewInt(65537), E: 3}, nil
}

func TestLicenseEncryptionFailureDoesNotSendPartialPacket(t *testing.T) {
	transport := &recordingTransport{Emitter: *emission.NewEmitter()}
	c := NewClient(transport)
	c.clientData = []any{gcc.NewClientCoreData(0, 0, 0)}
	c.serverData = []any{nil, &gcc.ServerSecurityData{ServerCertificate: gcc.ServerCertificate{DwVersion: 1, CertData: &invalidLicenseCertificate{}}}}
	var got error
	c.On("error", func(err error) { got = err })
	var request bytes.Buffer
	if err := struc.Pack(&request, &lic.ServerLicenseRequest{ServerRandom: make([]byte, 32)}); err != nil {
		t.Fatal(err)
	}
	c.sendClientNewLicenseRequest(request.Bytes())
	if got == nil || transport.written.Len() != 0 {
		t.Fatalf("encryption failure: %v, bytes sent=%d", got, transport.written.Len())
	}
}

func TestTruncatedLicensePacketsEmitErrorWithoutSending(t *testing.T) {
	for _, tc := range []struct {
		name      string
		challenge bool
	}{{"request", false}, {"challenge", true}} {
		t.Run(tc.name, func(t *testing.T) {
			transport := &recordingTransport{Emitter: *emission.NewEmitter()}
			c := NewClient(transport)
			var got error
			c.On("error", func(err error) { got = err })
			if tc.challenge {
				c.sendClientChallengeResponse([]byte{1})
			} else {
				c.sendClientNewLicenseRequest([]byte{1})
			}
			if got == nil || transport.written.Len() != 0 {
				t.Fatalf("truncated licensing: %v, bytes sent=%d", got, transport.written.Len())
			}
		})
	}
}

func TestMalformedLicenseFramingDoesNotDispatch(t *testing.T) {
	for _, msgType := range []byte{lic.NEW_LICENSE, lic.ERROR_ALERT, lic.LICENSE_REQUEST, lic.PLATFORM_CHALLENGE} {
		for _, size := range []uint16{0, 1, 2, 3, 12} {
			t.Run(fmt.Sprintf("%02x/%d", msgType, size), func(t *testing.T) {
				transport := &recordingTransport{Emitter: *emission.NewEmitter()}
				c := NewClient(transport)
				errorsSeen, successes := 0, 0
				c.On("error", func(error) { errorsSeen++ })
				c.On("success", func() { successes++ })
				c.On("connect", func(...any) { successes++ })
				frame := make([]byte, 8)
				binary.LittleEndian.PutUint16(frame, LICENSE_PKT)
				frame[4] = msgType
				binary.LittleEndian.PutUint16(frame[6:], size)
				defer func() {
					if recovered := recover(); recovered != nil {
						t.Fatalf("malformed license panicked: %v", recovered)
					}
				}()
				c.recvLicenceInfo("global", frame)
				if errorsSeen != 1 || successes != 0 || transport.written.Len() != 0 {
					t.Fatalf("errors=%d successes=%d writes=%d", errorsSeen, successes, transport.written.Len())
				}
			})
		}
	}
}

func TestNewLicenseFrameStillCompletesNegotiation(t *testing.T) {
	transport := &recordingTransport{Emitter: *emission.NewEmitter()}
	c := NewClient(transport)
	c.clientData = []any{gcc.NewClientCoreData(uint32(gcc.US), uint32(gcc.KT_IBM_101_102_KEYS), 0)}
	successes, connects := 0, 0
	c.On("success", func() { successes++ })
	c.On("connect", func(...any) { connects++ })
	frame := make([]byte, 8)
	binary.LittleEndian.PutUint16(frame, LICENSE_PKT)
	frame[4] = lic.NEW_LICENSE
	binary.LittleEndian.PutUint16(frame[6:], 4)
	c.recvLicenceInfo("global", frame)
	if successes != 1 || connects != 1 {
		t.Fatalf("valid NEW_LICENSE: successes=%d connects=%d", successes, connects)
	}
}

func TestServerLicenseRequestRejectsUntrustedFieldLengths(t *testing.T) {
	for _, length := range []uint32{0x7fffffff, 0x80000000, 0xffffffff} {
		for _, offset := range []int{36, 40} {
			t.Run(fmt.Sprintf("%d/%08x", offset, length), func(t *testing.T) {
				data := make([]byte, 54)
				binary.LittleEndian.PutUint32(data[offset:], length)
				var request lic.ServerLicenseRequest
				if err := request.Unpack(bytes.NewReader(data)); err == nil {
					t.Fatalf("accepted untrusted field length at offset %d", offset)
				}
			})
		}
	}
	for _, length := range []uint16{0x7fff, 0x8000, 0xffff} {
		for _, offset := range []int{46, 50} {
			t.Run(fmt.Sprintf("%d/%04x", offset, length), func(t *testing.T) {
				data := make([]byte, 54)
				binary.LittleEndian.PutUint16(data[offset:], length)
				var request lic.ServerLicenseRequest
				if err := request.Unpack(bytes.NewReader(data)); err == nil {
					t.Fatalf("accepted untrusted blob length at offset %d", offset)
				}
			})
		}
	}
}

func (r *recordingTransport) Read([]byte) (int, error)    { return 0, nil }
func (r *recordingTransport) Write(b []byte) (int, error) { return r.written.Write(b) }
func (r *recordingTransport) Close() error                { return nil }

func captureDebugLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &logs
}

func TestInfoPacketCarriesThePasswordWithoutLoggingIt(t *testing.T) {
	logs := captureDebugLogs(t)
	transport := &recordingTransport{Emitter: *emission.NewEmitter()}
	c := NewClient(transport)
	c.clientData = []any{gcc.NewClientCoreData(uint32(gcc.US), uint32(gcc.KT_IBM_101_102_KEYS), 0), gcc.NewClientSecurityData(), gcc.NewClientNetworkData()}
	const password = "Tr0ub4dor&3"
	c.SetPwd(password)

	c.sendInfoPkt()

	encoded := c.info.Password[:len(c.info.Password)-2]
	if !bytes.Contains(transport.written.Bytes(), encoded) {
		t.Fatal("the info packet does not carry the password")
	}
	out := logs.String()
	if strings.Contains(out, hex.EncodeToString(encoded)) || strings.Contains(out, password) {
		t.Errorf("the password reached the log:\n%s", out)
	}
	if !strings.Contains(out, "sendFlagged") {
		t.Errorf("expected the send to be logged at debug level, got:\n%s", out)
	}
}
