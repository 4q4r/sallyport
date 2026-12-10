package gcc

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// serverConnectDataHex is the exact GCC ConnectData captured from the
// server-to-client MCS Connect Response of Windows 11 25H2 build 26200.6584.
//
// The PER length at offset 7 is the constant 0x2A that [MS-RDPBCGR] 2.2.1.4
// requires clients to ignore. The real UserData::value length (0x32 = 50)
// follows the "McDn" H.221 key and runs to the end of the BER OCTET STRING.
// Treating the 0x2A as a bound truncates this frame to 42 bytes and rejects
// the 50-byte user data with "length 50 exceeds 28 remaining bytes".
const serverConnectDataHex = "000500147c00012a14760a01010001c0004d63446e32010c1000110008000300000004000000030c1000eb030300ec03ed03ee030000020c0c000000000000000000040c0600ef03"

func capturedServerConnectData(t *testing.T) []byte {
	t.Helper()
	data, err := hex.DecodeString(serverConnectDataHex)
	if err != nil {
		t.Fatalf("decoding the captured server response: %v", err)
	}
	if len(data) != 72 {
		t.Fatalf("captured server response is %d bytes, want 72", len(data))
	}
	if data[7] != 0x2A {
		t.Fatalf("captured connectPDU length is 0x%02X, want the 0x2A dummy", data[7])
	}
	return data
}

func TestConferenceResponseIgnoresConnectPDULength(t *testing.T) {
	data := capturedServerConnectData(t)

	got, err := ReadConferenceCreateResponse(data)
	if err != nil {
		t.Fatalf("ReadConferenceCreateResponse: %v", err)
	}
	if len(got) != 4 {
		t.Fatalf("decoded %d blocks, want 4: %#v", len(got), got)
	}

	core, ok := got[0].(*ServerCoreData)
	if !ok {
		t.Fatalf("block 0 is %T, want *ServerCoreData", got[0])
	}
	if core.RdpVersion != 0x00080011 || core.ClientRequestedProtocol != 3 || core.EarlyCapabilityFlags != 4 {
		t.Errorf("SC_CORE = %+v, want version 0x00080011, protocols 3, flags 4", *core)
	}

	network, ok := got[1].(*ServerNetworkData)
	if !ok {
		t.Fatalf("block 1 is %T, want *ServerNetworkData", got[1])
	}
	if network.MCSChannelId != 1003 || network.ChannelCount != 3 {
		t.Errorf("SC_NET = %+v, want channel 1003 with 3 channels", *network)
	}
	if want := []uint16{1004, 1005, 1006}; !slicesEqual(network.ChannelIdArray, want) {
		t.Errorf("SC_NET channels = %v, want %v", network.ChannelIdArray, want)
	}

	security, ok := got[2].(*ServerSecurityData)
	if !ok {
		t.Fatalf("block 2 is %T, want *ServerSecurityData", got[2])
	}
	if security.EncryptionMethod != 0 || security.EncryptionLevel != 0 {
		t.Errorf("SC_SECURITY = %+v, want method 0 level 0", *security)
	}

	msgChannel, ok := got[3].(*ServerMsgChannelData)
	if !ok {
		t.Fatalf("block 3 is %T, want *ServerMsgChannelData", got[3])
	}
	if msgChannel.MCSChannelId != 1007 {
		t.Errorf("SC_MCS_MSGCHANNEL = %d, want 1007", msgChannel.MCSChannelId)
	}
}

// TestConferenceResponseRejectsTruncatedServerData keeps the bound that makes
// the parser fail closed: every proper prefix of the real frame is rejected,
// including prefixes that stop inside the trailing SC_NET/SC_SECURITY blocks
// that the ignored connectPDU length used to cut off.
func TestConferenceResponseRejectsTruncatedServerData(t *testing.T) {
	data := capturedServerConnectData(t)
	for cut := range len(data) {
		if got, err := ReadConferenceCreateResponse(data[:cut]); err == nil {
			t.Fatalf("accepted a %d-byte prefix of the server response: %#v", cut, got)
		}
	}
}

// TestConferenceResponseBoundsUserDataLength proves the length that follows the
// H.221 key is still authoritative: one byte more than the frame holds must be
// an error, not a silent truncation.
func TestConferenceResponseBoundsUserDataLength(t *testing.T) {
	data := capturedServerConnectData(t)
	key := bytes.Index(data, []byte(h221_sc_key))
	if key < 0 {
		t.Fatal("captured response has no McDn key")
	}
	lengthOffset := key + len(h221_sc_key)
	if data[lengthOffset] != 0x32 {
		t.Fatalf("user-data length byte is 0x%02X, want 0x32", data[lengthOffset])
	}
	data[lengthOffset]++

	if _, err := ReadConferenceCreateResponse(data); err == nil {
		t.Fatal("accepted user data longer than the captured frame")
	}
}

func slicesEqual(a, b []uint16) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
