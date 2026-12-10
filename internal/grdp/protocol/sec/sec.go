package sec

import (
	"bytes"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"crypto/rsa"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"unicode/utf16"

	"github.com/lunixbochs/struc"

	"github.com/4q4r/sallyport/internal/grdp/core"
	"github.com/4q4r/sallyport/internal/grdp/emission"
	"github.com/4q4r/sallyport/internal/grdp/protocol/lic"
	"github.com/4q4r/sallyport/internal/grdp/protocol/nla"
	"github.com/4q4r/sallyport/internal/grdp/protocol/t125"
	"github.com/4q4r/sallyport/internal/grdp/protocol/t125/gcc"
)

// Pre-computed padding bytes used in MAC generation (avoids per-call allocations).
var (
	macPad36 [40]byte
	macPad5C [48]byte
)

func init() {
	for i := range macPad36 {
		macPad36[i] = 0x36
	}
	for i := range macPad5C {
		macPad5C[i] = 0x5c
	}
}

/**
 * SecurityFlag
 * @see http://msdn.microsoft.com/en-us/library/cc240579.aspx
 */
const (
	EXCHANGE_PKT       uint16 = 0x0001
	TRANSPORT_REQ      uint16 = 0x0002
	TRANSPORT_RSP      uint16 = 0x0004
	ENCRYPT            uint16 = 0x0008
	RESET_SEQNO        uint16 = 0x0010
	IGNORE_SEQNO       uint16 = 0x0020
	INFO_PKT           uint16 = 0x0040
	LICENSE_PKT        uint16 = 0x0080
	LICENSE_ENCRYPT_CS uint16 = 0x0200
	LICENSE_ENCRYPT_SC uint16 = 0x0200
	REDIRECTION_PKT    uint16 = 0x0400
	SECURE_CHECKSUM    uint16 = 0x0800
	AUTODETECT_REQ     uint16 = 0x1000
	AUTODETECT_RSP     uint16 = 0x2000
	HEARTBEAT          uint16 = 0x4000
	FLAGSHI_VALID      uint16 = 0x8000
)

const (
	INFO_MOUSE                  uint32 = 0x00000001
	INFO_DISABLECTRLALTDEL      uint32 = 0x00000002
	INFO_AUTOLOGON              uint32 = 0x00000008
	INFO_UNICODE                uint32 = 0x00000010
	INFO_MAXIMIZESHELL          uint32 = 0x00000020
	INFO_LOGONNOTIFY            uint32 = 0x00000040
	INFO_COMPRESSION            uint32 = 0x00000080
	INFO_ENABLEWINDOWSKEY       uint32 = 0x00000100
	INFO_REMOTECONSOLEAUDIO     uint32 = 0x00002000
	INFO_FORCE_ENCRYPTED_CS_PDU uint32 = 0x00004000
	INFO_RAIL                   uint32 = 0x00008000
	INFO_LOGONERRORS            uint32 = 0x00010000
	INFO_MOUSE_HAS_WHEEL        uint32 = 0x00020000
	INFO_PASSWORD_IS_SC_PIN     uint32 = 0x00040000
	INFO_NOAUDIOPLAYBACK        uint32 = 0x00080000
	INFO_USING_SAVED_CREDS      uint32 = 0x00100000
	INFO_AUDIOCAPTURE           uint32 = 0x00200000
	INFO_VIDEO_DISABLE          uint32 = 0x00400000
	INFO_CompressionTypeMask    uint32 = 0x00001E00
)

const (
	AF_INET  uint16 = 0x00002
	AF_INET6 uint16 = 0x0017
)

const (
	PERF_DISABLE_WALLPAPER          uint32 = 0x00000001
	PERF_DISABLE_FULLWINDOWDRAG     uint32 = 0x00000002
	PERF_DISABLE_MENUANIMATIONS     uint32 = 0x00000004
	PERF_DISABLE_THEMING            uint32 = 0x00000008
	PERF_DISABLE_CURSOR_SHADOW      uint32 = 0x00000020
	PERF_DISABLE_CURSORSETTINGS     uint32 = 0x00000040
	PERF_ENABLE_FONT_SMOOTHING      uint32 = 0x00000080
	PERF_ENABLE_DESKTOP_COMPOSITION uint32 = 0x00000100
)

const (
	FASTPATH_OUTPUT_SECURE_CHECKSUM = 0x1
	FASTPATH_OUTPUT_ENCRYPTED       = 0x2
)

type ClientAutoReconnect struct {
	CbAutoReconnectLen uint16
	CbLen              uint32
	Version            uint32
	LogonId            uint32
	SecVerifier        []byte
}

func NewClientAutoReconnect(id uint32, random []byte) *ClientAutoReconnect {
	return &ClientAutoReconnect{
		CbAutoReconnectLen: 28,
		CbLen:              28,
		Version:            1,
		LogonId:            id,
		SecVerifier:        nla.HMAC_MD5(random, random),
	}
}

type RDPExtendedInfo struct {
	ClientAddressFamily uint16 `struc:"little"`
	CbClientAddress     uint16 `struc:"little,sizeof=ClientAddress"`
	ClientAddress       []byte `struc:"[]byte"`
	CbClientDir         uint16 `struc:"little,sizeof=ClientDir"`
	ClientDir           []byte `struc:"[]byte"`
	ClientTimeZone      []byte `struc:"[172]byte"`
	ClientSessionId     uint32 `struc:"litttle"`
	PerformanceFlags    uint32 `struc:"little"`
	AutoReconnect       *ClientAutoReconnect
}

func NewExtendedInfo(auto *ClientAutoReconnect) *RDPExtendedInfo {
	return &RDPExtendedInfo{
		ClientAddressFamily: AF_INET,
		ClientAddress:       []byte{0, 0},
		ClientDir:           []byte{0, 0},
		ClientTimeZone:      make([]byte, 172),
		ClientSessionId:     0,
		PerformanceFlags: (PERF_DISABLE_FULLWINDOWDRAG |
			PERF_DISABLE_WALLPAPER |
			PERF_DISABLE_MENUANIMATIONS |
			PERF_ENABLE_FONT_SMOOTHING |
			PERF_ENABLE_DESKTOP_COMPOSITION),
		AutoReconnect: auto,
	}
}

func (o *RDPExtendedInfo) Serialize() []byte {
	buff := &bytes.Buffer{}
	core.BufferUInt16LE(o.ClientAddressFamily, buff)
	core.BufferUInt16LE(uint16(len(o.ClientAddress)), buff)
	core.BufferBytes(o.ClientAddress, buff)
	core.BufferUInt16LE(uint16(len(o.ClientDir)), buff)
	core.BufferBytes(o.ClientDir, buff)
	core.BufferBytes(o.ClientTimeZone, buff)
	core.BufferUInt32LE(o.ClientSessionId, buff)
	core.BufferUInt32LE(o.PerformanceFlags, buff)

	if o.AutoReconnect != nil {
		core.BufferUInt16LE(o.AutoReconnect.CbAutoReconnectLen, buff)
		core.BufferUInt32LE(o.AutoReconnect.CbLen, buff)
		core.BufferUInt32LE(o.AutoReconnect.Version, buff)
		core.BufferUInt32LE(o.AutoReconnect.LogonId, buff)
		core.BufferBytes(o.AutoReconnect.SecVerifier, buff)
	}

	return buff.Bytes()
}

type RDPInfo struct {
	CodePage         uint32
	Flag             uint32
	CbDomain         uint16
	CbUserName       uint16
	CbPassword       uint16
	CbAlternateShell uint16
	CbWorkingDir     uint16
	Domain           []byte
	UserName         []byte
	Password         []byte
	AlternateShell   []byte
	WorkingDir       []byte
	ExtendedInfo     *RDPExtendedInfo
}

func NewRDPInfo() *RDPInfo {
	info := &RDPInfo{
		Flag: INFO_MOUSE | INFO_UNICODE | INFO_MAXIMIZESHELL |
			INFO_ENABLEWINDOWSKEY | INFO_DISABLECTRLALTDEL | INFO_MOUSE_HAS_WHEEL |
			INFO_FORCE_ENCRYPTED_CS_PDU | INFO_AUTOLOGON,
		Domain:         []byte{0, 0},
		UserName:       []byte{0, 0},
		Password:       []byte{0, 0},
		AlternateShell: []byte{0, 0},
		WorkingDir:     []byte{0, 0},
		ExtendedInfo:   NewExtendedInfo(nil),
	}
	return info
}

func (o *RDPInfo) SetClientAutoReconnect(auto *ClientAutoReconnect) {
	o.ExtendedInfo.AutoReconnect = auto
}

func (o *RDPInfo) SetClientInfo() {
	o.Flag |= INFO_LOGONNOTIFY | INFO_LOGONERRORS
}

func (o *RDPInfo) Serialize(hasExtended bool) []byte {
	buff := &bytes.Buffer{}
	core.BufferUInt32LE(o.CodePage, buff)                      // 0000000
	core.BufferUInt32LE(o.Flag, buff)                          // 0530101
	core.BufferUInt16LE(uint16(len(o.Domain)-2), buff)         // 001c
	core.BufferUInt16LE(uint16(len(o.UserName)-2), buff)       // 0008
	core.BufferUInt16LE(uint16(len(o.Password)-2), buff)       //000c
	core.BufferUInt16LE(uint16(len(o.AlternateShell)-2), buff) //0000
	core.BufferUInt16LE(uint16(len(o.WorkingDir)-2), buff)     //0000
	core.BufferBytes(o.Domain, buff)
	core.BufferBytes(o.UserName, buff)
	core.BufferBytes(o.Password, buff)
	core.BufferBytes(o.AlternateShell, buff)
	core.BufferBytes(o.WorkingDir, buff)
	if hasExtended {
		core.BufferBytes(o.ExtendedInfo.Serialize(), buff)
	}
	return buff.Bytes()
}

type SecurityHeader struct {
	securityFlag   uint16
	securityFlagHi uint16
}

func readSecurityHeader(r io.Reader) *SecurityHeader {
	s := &SecurityHeader{}
	s.securityFlag, _ = core.ReadUint16LE(r)
	s.securityFlagHi, _ = core.ReadUint16LE(r)
	return s
}

type SEC struct {
	emission.Emitter
	transport  core.Transport
	info       *RDPInfo
	clientData []any
	serverData []any

	// fastPathSender is the underlying transport (typically TPKT) that knows
	// how to wrap a payload in a fast-path frame.  Set via SetFastPathSender
	// to enable Fast-Path Client Input PDUs (MS-RDPBCGR §2.2.8.1.2).
	fastPathSender core.FastPathSender
}

func NewSEC(t core.Transport) *SEC {
	sec := &SEC{
		Emitter:   *emission.NewEmitter(),
		transport: t,
		info:      NewRDPInfo(),
	}

	t.On("close", func() {
		sec.Emit("close")
	}).On("error", func(err error) {
		sec.Emit("error", err)
	})
	return sec
}

func (s *SEC) Read(data []byte) (n int, err error) {
	return s.transport.Read(data)
}

func (s *SEC) Write(b []byte) (n int, err error) {
	return s.transport.Write(b)
}

func (s *SEC) Close() error {
	return s.transport.Close()
}

// SetFastPathSender wires the underlying transport that can frame fast-path
// PDUs.  When set, SendFastPath is usable.
func (s *SEC) SetFastPathSender(f core.FastPathSender) {
	s.fastPathSender = f
}

func (s *SEC) SendFastPath(secFlag byte, b []byte) (int, error) {
	if s.fastPathSender == nil {
		return 0, fmt.Errorf("sec: fastPathSender not set")
	}
	return s.fastPathSender.SendFastPath(secFlag, b)
}

func (s *SEC) sendFlagged(flag uint16, data []byte) (n int, err error) {
	slog.Debug("sendFlagged", "flag", flag, "len", len(data))
	return s.transport.Write(withSecurityHeader(flag, data))
}

/*
@see: http://msdn.microsoft.com/en-us/library/cc241995.aspx
@param macSaltKey: {str} mac key
@param data: {str} data to sign
@return: {str} signature
*/
func macData(macSaltKey, data []byte) []byte {
	sha1Digest := sha1.New()
	md5Digest := md5.New()

	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(data)))

	sha1Digest.Write(macSaltKey)
	sha1Digest.Write(macPad36[:])
	sha1Digest.Write(lenBuf[:])
	sha1Digest.Write(data)

	sha1Sig := sha1Digest.Sum(nil)

	md5Digest.Write(macSaltKey)
	md5Digest.Write(macPad5C[:])
	md5Digest.Write(sha1Sig)

	return md5Digest.Sum(nil)
}
func withSecurityHeader(flag uint16, data []byte) []byte {
	result := make([]byte, 4+len(data))
	binary.LittleEndian.PutUint16(result[0:], flag)
	copy(result[4:], data)
	return result
}

type Client struct {
	*SEC
	userId    uint16
	channelId uint16

	licenseMacSaltKey    []byte
	licenseEncryptionKey []byte

	fastPathListener core.FastPathListener
	channelSender    core.ChannelSender
}

func NewClient(t core.Transport) *Client {
	c := &Client{
		SEC: NewSEC(t),
	}
	t.On("connect", c.connect)
	return c
}

func (c *Client) SetClientAutoReconnect(id uint32, random []byte) {
	auto := NewClientAutoReconnect(id, random)
	c.info.SetClientAutoReconnect(auto)
}

func (c *Client) SetAlternateShell(shell string) {
	buff := &bytes.Buffer{}
	for _, ch := range utf16.Encode([]rune(shell)) {
		core.BufferUInt16LE(ch, buff)
	}
	core.BufferUInt16LE(0, buff)
	c.info.AlternateShell = buff.Bytes()
	c.info.Flag |= INFO_RAIL
}

func (c *Client) SetUser(user string) {
	buff := &bytes.Buffer{}
	for _, ch := range utf16.Encode([]rune(user)) {
		core.BufferUInt16LE(ch, buff)
	}
	core.BufferUInt16LE(0, buff)
	c.info.UserName = buff.Bytes()
}

func (c *Client) SetPwd(pwd string) {
	buff := &bytes.Buffer{}
	for _, ch := range utf16.Encode([]rune(pwd)) {
		core.BufferUInt16LE(ch, buff)
	}
	core.BufferUInt16LE(0, buff)
	c.info.Password = buff.Bytes()
}

func (c *Client) SetDomain(domain string) {
	buff := &bytes.Buffer{}
	for _, ch := range utf16.Encode([]rune(domain)) {
		core.BufferUInt16LE(ch, buff)
	}
	core.BufferUInt16LE(0, buff)
	c.info.Domain = buff.Bytes()
}

func (c *Client) connect(clientData []any, serverData []any, userId uint16, channels []t125.MCSChannelInfo) {
	slog.Debug("connected!", "clientData", clientData, "serverData", serverData, "userId", userId, "channels", channels)
	c.clientData = clientData
	c.serverData = serverData
	c.userId = userId
	for _, channel := range channels {
		if channel.Name == t125.GLOBAL_CHANNEL_NAME {
			c.channelId = channel.ID
			//break
		}
	}
	c.sendInfoPkt()
	c.transport.Once("sec", c.recvLicenceInfo)
}

func (c *Client) ClientCoreData() *gcc.ClientCoreData {
	return c.clientData[0].(*gcc.ClientCoreData)
}
func (c *Client) ClientSecurityData() *gcc.ClientSecurityData {
	return c.clientData[1].(*gcc.ClientSecurityData)
}
func (c *Client) ClientNetworkData() *gcc.ClientNetworkData {
	return c.clientData[2].(*gcc.ClientNetworkData)
}

func (c *Client) ServerSecurityData() *gcc.ServerSecurityData {
	return c.serverData[1].(*gcc.ServerSecurityData)
}

/*
@summary: Generate particular signature from combination of sha1 and md5
@see: http://msdn.microsoft.com/en-us/library/cc241992.aspx
@param inputData: strange input (see doc)
@param salt: salt for context call
@param salt1: another salt (ex : client random)
@param salt2: another another salt (ex: server random)
@return : MD5(Salt + SHA1(Input + Salt + Salt1 + Salt2))
*/
func saltedHash(inputData, salt, salt1, salt2 []byte) []byte {
	sha1Digest := sha1.New()
	md5Digest := md5.New()

	sha1Digest.Write(inputData)
	sha1Digest.Write(salt[:48])
	sha1Digest.Write(salt1)
	sha1Digest.Write(salt2)
	sha1Sig := sha1Digest.Sum(nil)

	md5Digest.Write(salt[:48])
	md5Digest.Write(sha1Sig)

	return md5Digest.Sum(nil)[:16]
}

/*
@summary: MD5(in0[:16] + in1[:32] + in2[:32])
@param key: in 16
@param random1: in 32
@param random2: in 32
@return MD5(in0[:16] + in1[:32] + in2[:32])
*/
func finalHash(key, random1, random2 []byte) []byte {
	md5Digest := md5.New()
	md5Digest.Write(key)
	md5Digest.Write(random1)
	md5Digest.Write(random2)
	return md5Digest.Sum(nil)
}

/*
@summary: Generate master secret
@param secret: {str} secret
@param clientRandom : {str} client random
@param serverRandom : {str} server random
@see: http://msdn.microsoft.com/en-us/library/cc241992.aspx
*/
func masterSecret(secret, random1, random2 []byte) []byte {
	sh1 := saltedHash([]byte("A"), secret, random1, random2)
	sh2 := saltedHash([]byte("BB"), secret, random1, random2)
	sh3 := saltedHash([]byte("CCC"), secret, random1, random2)
	ms := bytes.NewBuffer(nil)
	ms.Write(sh1)
	ms.Write(sh2)
	ms.Write(sh3)
	return ms.Bytes()
}

func (c *Client) sendInfoPkt() {
	extended := c.ClientCoreData().RdpVersion >= gcc.RDP_VERSION_5_PLUS
	slog.Debug("sendInfoPkt", "hasExtended", extended)
	if _, err := c.sendFlagged(INFO_PKT, c.info.Serialize(extended)); err != nil {
		c.Emit("error", err)
	}
}

func (c *Client) recvLicenceInfo(channel string, s []byte) {
	slog.Debug("recvLicenceInfo", "s", core.Hex(s))
	r := bytes.NewReader(s)
	h := readSecurityHeader(r)
	if (h.securityFlag & LICENSE_PKT) == 0 {
		c.Emit("error", errors.New("NODE_RDP_PROTOCOL_PDU_SEC_BAD_LICENSE_HEADER"))
		return
	}

	p := lic.ReadLicensePacket(r)
	if p == nil {
		c.Emit("error", errors.New("invalid license packet length"))
		return
	}
	switch p.BMsgtype {
	case lic.NEW_LICENSE:
		slog.Debug("sec NEW_LICENSE")
		c.Emit("success")
		goto connect
	case lic.ERROR_ALERT:
		message := p.LicensingMessage.(*lic.ErrorMessage)
		slog.Debug("recvLicenceInfo ERROR_ALERT", "ErrorCode", message.DwErrorCode)
		if message.DwErrorCode == lic.STATUS_VALID_CLIENT && message.DwStateTransaction == lic.ST_NO_TRANSITION {
			goto connect
		}
		goto retry
	case lic.LICENSE_REQUEST:
		slog.Debug("recvLicenceInfo LICENSE_REQUEST")
		c.sendClientNewLicenseRequest(p.LicensingMessage.([]byte))
		goto retry
	case lic.PLATFORM_CHALLENGE:
		slog.Debug("recvLicenceInfo PLATFORM_CHALLENGE")
		c.sendClientChallengeResponse(p.LicensingMessage.([]byte))
		goto retry
	default:
		slog.Error("Not a valid license packet")
		c.Emit("error", errors.New("not a valid license packet"))
		return
	}

connect:
	c.transport.On("sec", c.recvData)
	c.Emit("connect", c.clientData[0].(*gcc.ClientCoreData), c.userId, c.channelId)
	return

retry:
	c.transport.Once("sec", c.recvLicenceInfo)
}

func (c *Client) sendClientNewLicenseRequest(data []byte) {
	var req lic.ServerLicenseRequest
	if err := req.Unpack(bytes.NewReader(data)); err != nil {
		c.Emit("error", err)
		return
	}

	var sc gcc.ServerCertificate
	if c.ServerSecurityData().ServerCertificate.DwVersion != 0 {
		sc = c.ServerSecurityData().ServerCertificate
	} else {
		rd := bytes.NewReader(req.ServerCertificate.BlobData)
		err := sc.Unpack(rd)
		if err != nil {
			c.Emit("error", err)
			return
		}
	}

	serverRandom := req.ServerRandom
	clientRandom := core.Random(32)
	preMasterSecret := core.Random(48)
	masSecret := masterSecret(preMasterSecret, clientRandom, serverRandom)
	sessionKeyBlob := masterSecret(masSecret, serverRandom, clientRandom)
	c.licenseMacSaltKey = sessionKeyBlob[:16]
	c.licenseEncryptionKey = finalHash(sessionKeyBlob[16:32], clientRandom, serverRandom)

	//format message
	message := &lic.ClientNewLicenseRequest{}
	message.PreferredKeyExchangeAlg = 0x00000001
	message.PlatformId = 0x04000000 | 0x00010000
	message.ClientRandom = clientRandom

	buff := &bytes.Buffer{}

	serverPubKey, err := sc.CertData.GetPublicKey()
	if err != nil {
		c.Emit("error", err)
		return
	}
	// Keep the imported X.509 licensing encoding; OAEP changes the wire format.
	// MS-RDPELE 5.1.1.1 requires RSA, but does not specify PKCS #1 v1.5 padding.
	// This narrow compatibility retention is not a claim that v1.5 is required
	// by that specification; peer interoperability remains a Windows runtime gate.
	ret, err := rsa.EncryptPKCS1v15(rand.Reader, serverPubKey, core.Reverse(preMasterSecret)) //nolint:staticcheck // SA1019: preserve this upstream licensing branch during W0 characterization.
	if err != nil {
		c.Emit("error", err)
		return
	}

	buff.Write(core.Reverse(ret))
	buff.Write([]byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	message.EncryptedPreMasterSecret.BlobData = buff.Bytes()
	message.EncryptedPreMasterSecret.WBlobLen = uint16(buff.Len())
	message.EncryptedPreMasterSecret.WBlobType = lic.BB_RANDOM_BLOB

	buff.Reset()
	buff.Write(c.info.UserName)
	buff.Write([]byte{0x00})
	message.ClientUserName.BlobData = buff.Bytes()
	message.ClientUserName.WBlobLen = uint16(buff.Len())
	message.ClientUserName.WBlobType = lic.BB_CLIENT_USER_NAME_BLOB

	buff.Reset()
	buff.Write(c.ClientCoreData().ClientName[:])
	buff.Write([]byte{0x00})
	message.ClientMachineName.BlobData = buff.Bytes()
	message.ClientMachineName.WBlobLen = uint16(buff.Len())
	message.ClientMachineName.WBlobType = lic.BB_CLIENT_MACHINE_NAME_BLOB

	buff.Reset()
	err = struc.Pack(buff, message)
	if err != nil {
		c.Emit("error", err)
		return
	}

	if _, err := c.sendFlagged(LICENSE_PKT, buff.Bytes()); err != nil {
		c.Emit("error", err)
	}
}

func (c *Client) sendClientChallengeResponse(data []byte) {
	var pc lic.ServerPlatformChallenge
	if err := struc.Unpack(bytes.NewReader(data), &pc); err != nil {
		c.Emit("error", err)
		return
	}

	serverEncryptedChallenge := pc.EncryptedPlatformChallenge.BlobData
	//decrypt server challenge
	//it should be TEST word in unicode format
	rc, _ := rc4.NewCipher(c.licenseEncryptionKey)
	serverChallenge := make([]byte, 20)
	rc.XORKeyStream(serverChallenge, serverEncryptedChallenge)
	//if serverChallenge != "T\x00E\x00S\x00T\x00\x00\x00":
	//raise InvalidExpectedDataException("bad license server challenge")

	//generate hwid
	b := &bytes.Buffer{}
	b.Write(c.ClientCoreData().ClientName[:])
	b.Write(c.info.UserName)
	for range 2 {
		b.Write([]byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	}
	hwid := b.Bytes()[:20]

	encryptedHWID := make([]byte, 20)
	rc.XORKeyStream(encryptedHWID, hwid)

	b.Reset()
	b.Write(serverChallenge)
	b.Write(hwid)

	message := &lic.ClientPLatformChallengeResponse{}
	message.EncryptedPlatformChallengeResponse.BlobData = serverEncryptedChallenge
	message.EncryptedHWID.BlobData = encryptedHWID
	message.MACData = macData(c.licenseMacSaltKey, b.Bytes())[:16]

	b.Reset()
	if err := struc.Pack(b, message); err != nil {
		c.Emit("error", err)
		return
	}
	if _, err := c.sendFlagged(LICENSE_PKT, b.Bytes()); err != nil {
		c.Emit("error", err)
	}
}

func (c *Client) recvData(channel string, data []byte) {
	if channel != t125.GLOBAL_CHANNEL_NAME {
		c.Emit("channel", channel, data)
		return
	}
	c.Emit("data", data)
}
func (c *Client) SetFastPathListener(f core.FastPathListener) {
	c.fastPathListener = f
}

func (c *Client) RecvFastPath(secFlag byte, s []byte) {
	c.fastPathListener.RecvFastPath(secFlag, s)
}

func (c *Client) SetChannelSender(f core.ChannelSender) {
	c.channelSender = f
}

func (c *Client) SendToChannel(channel string, b []byte) (int, error) {
	return c.channelSender.SendToChannel(channel, b)
}
