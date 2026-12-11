package rdpdr

import (
	"os"
	"testing"
)

// FuzzDriveProcess feeds arbitrary server-channel packets to the RDPDR
// dispatcher. A truncated or hostile packet must be dropped, never panic or
// escape the reader's bounds, and the handshake/IRP parsers must stay total.
func FuzzDriveProcess(f *testing.F) {
	seed := func(component, id uint16, body ...[]byte) []byte {
		w := header(component, id)
		for _, b := range body {
			w.bytes(b)
		}
		return w.buf
	}
	f.Add(seed(componentCore, packetServerAnnounce, []byte{1, 0, 0x0D, 0}, le32(7)))
	f.Add(seed(componentCore, packetServerCapability, []byte{0, 0, 0, 0}))
	f.Add(seed(componentCore, packetClientIDConfirm, []byte{1, 0, 0x0D, 0}, le32(7)))
	f.Add(seed(componentCore, packetUserLoggedOn))
	f.Add(seed(componentCore, packetDeviceIORequest, le32(0), le32(0)))
	f.Add(seed(componentCore, packetDeviceReply, le32(0), le32(0)))
	f.Add(seed(componentPrinter, packetDeviceIORequest))
	f.Add([]byte{0})
	f.Add([]byte{})

	dir, err := os.MkdirTemp("", "rdpdr-fuzz-")
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { _ = os.RemoveAll(dir) })
	drive, err := NewDrive("mcp", dir)
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { _ = drive.Close() })

	f.Fuzz(func(t *testing.T, data []byte) {
		// Drive.Process owns a mutex and a bounded reader; one shared drive is
		// the production dispatcher, so fuzz its real entrypoint.
		drive.Process(data)
	})
}

// FuzzDecodeUTF16 bounds the RDPDR string decoder used by every name field.
func FuzzDecodeUTF16(f *testing.F) {
	f.Add([]byte{})
	f.Add(encodeUTF16("mcp", true))
	f.Add(encodeUTF16(string(make([]rune, 0)), false))
	f.Add([]byte{0xff, 0xfe, 0xfd})
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = decodeUTF16(data)
	})
}
