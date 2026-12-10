package gcc

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"os"

	"github.com/4q4r/sallyport/internal/grdp/core"
	"github.com/4q4r/sallyport/internal/grdp/protocol/t125/per"

	"github.com/lunixbochs/struc"
)

var t124_02_98_oid = []byte{0, 0, 20, 124, 0, 1}
var h221_cs_key = "Duca"
var h221_sc_key = "McDn"

/**
 * @see http://msdn.microsoft.com/en-us/library/cc240509.aspx
 */
type Message uint16

const (
	//server -> client
	SC_CORE           Message = 0x0C01
	SC_SECURITY       Message = 0x0C02
	SC_NET            Message = 0x0C03
	SC_MCS_MSGCHANNEL Message = 0x0C04 // TS_UD_SC_MCS_MSGCHANNEL
	//client -> server
	CS_CORE           = 0xC001
	CS_SECURITY       = 0xC002
	CS_NET            = 0xC003
	CS_CLUSTER        = 0xC004
	CS_MONITOR        = 0xC005
	CS_MCS_MSGCHANNEL = 0xC006 // TS_UD_CS_MCS_MSGCHANNEL
)

/**
 * @see http://msdn.microsoft.com/en-us/library/cc240510.aspx
 */
type ColorDepth uint16

const (
	RNS_UD_COLOR_8BPP      ColorDepth = 0xCA01
	RNS_UD_COLOR_16BPP_555 ColorDepth = 0xCA02
	RNS_UD_COLOR_16BPP_565 ColorDepth = 0xCA03
	RNS_UD_COLOR_24BPP     ColorDepth = 0xCA04
)

/**
 * @see http://msdn.microsoft.com/en-us/library/cc240510.aspx
 */
type HighColor uint16

const (
	HIGH_COLOR_4BPP  HighColor = 0x0004
	HIGH_COLOR_8BPP  HighColor = 0x0008
	HIGH_COLOR_15BPP HighColor = 0x000f
	HIGH_COLOR_16BPP HighColor = 0x0010
	HIGH_COLOR_24BPP HighColor = 0x0018
)

/**
 * @see http://msdn.microsoft.com/en-us/library/cc240510.aspx
 */
type Support uint16

const (
	RNS_UD_24BPP_SUPPORT uint16 = 0x0001
	RNS_UD_16BPP_SUPPORT uint16 = 0x0002
	RNS_UD_15BPP_SUPPORT uint16 = 0x0004
	RNS_UD_32BPP_SUPPORT uint16 = 0x0008
)

/**
 * @see http://msdn.microsoft.com/en-us/library/cc240510.aspx
 */
type CapabilityFlag uint16

const (
	RNS_UD_CS_SUPPORT_ERRINFO_PDU        uint16 = 0x0001
	RNS_UD_CS_WANT_32BPP_SESSION         uint16 = 0x0002
	RNS_UD_CS_SUPPORT_STATUSINFO_PDU     uint16 = 0x0004
	RNS_UD_CS_STRONG_ASYMMETRIC_KEYS     uint16 = 0x0008
	RNS_UD_CS_UNUSED                     uint16 = 0x0010
	RNS_UD_CS_VALID_CONNECTION_TYPE      uint16 = 0x0020
	RNS_UD_CS_SUPPORT_MONITOR_LAYOUT_PDU uint16 = 0x0040
	RNS_UD_CS_SUPPORT_NETCHAR_AUTODETECT uint16 = 0x0080
	RNS_UD_CS_SUPPORT_DYNVC_GFX_PROTOCOL uint16 = 0x0100
	RNS_UD_CS_SUPPORT_DYNAMIC_TIME_ZONE  uint16 = 0x0200
	RNS_UD_CS_SUPPORT_HEARTBEAT_PDU      uint16 = 0x0400
)

/**
 * @see http://msdn.microsoft.com/en-us/library/cc240510.aspx
 */
type ConnectionType uint8

const (
	CONNECTION_TYPE_MODEM          ConnectionType = 0x01
	CONNECTION_TYPE_BROADBAND_LOW  ConnectionType = 0x02
	CONNECTION_TYPE_SATELLITEV     ConnectionType = 0x03
	CONNECTION_TYPE_BROADBAND_HIGH ConnectionType = 0x04
	CONNECTION_TYPE_WAN            ConnectionType = 0x05
	CONNECTION_TYPE_LAN            ConnectionType = 0x06
	CONNECTION_TYPE_AUTODETECT     ConnectionType = 0x07
)

/**
 * @see http://msdn.microsoft.com/en-us/library/cc240510.aspx
 */
type VERSION uint32

const (
	RDP_VERSION_4      VERSION = 0x00080001
	RDP_VERSION_5_PLUS VERSION = 0x00080004
	RDP_VERSION_10     VERSION = 0x00080005
	RDP_VERSION_10_1   VERSION = 0x00080006
	RDP_VERSION_10_2   VERSION = 0x00080007
)

type Sequence uint16

const (
	RNS_UD_SAS_DEL Sequence = 0xAA03
)

/**
 * @see http://msdn.microsoft.com/en-us/library/cc240511.aspx
 */
type EncryptionMethod uint32

const (
	ENCRYPTION_FLAG_40BIT  uint32 = 0x00000001
	ENCRYPTION_FLAG_128BIT uint32 = 0x00000002
	ENCRYPTION_FLAG_56BIT  uint32 = 0x00000008
	FIPS_ENCRYPTION_FLAG   uint32 = 0x00000010
)

/**
 * @see http://msdn.microsoft.com/en-us/library/cc240518.aspx
 */
type EncryptionLevel uint32

const (
	ENCRYPTION_LEVEL_NONE              EncryptionLevel = 0x00000000
	ENCRYPTION_LEVEL_LOW               EncryptionLevel = 0x00000001
	ENCRYPTION_LEVEL_CLIENT_COMPATIBLE EncryptionLevel = 0x00000002
	ENCRYPTION_LEVEL_HIGH              EncryptionLevel = 0x00000003
	ENCRYPTION_LEVEL_FIPS              EncryptionLevel = 0x00000004
)

/**
 * @see http://msdn.microsoft.com/en-us/library/cc240513.aspx
 */
type ChannelOptions uint32

const (
	CHANNEL_OPTION_INITIALIZED   ChannelOptions = 0x80000000
	CHANNEL_OPTION_ENCRYPT_RDP   ChannelOptions = 0x40000000
	CHANNEL_OPTION_ENCRYPT_SC    ChannelOptions = 0x20000000
	CHANNEL_OPTION_ENCRYPT_CS    ChannelOptions = 0x10000000
	CHANNEL_OPTION_PRI_HIGH      ChannelOptions = 0x08000000
	CHANNEL_OPTION_PRI_MED       ChannelOptions = 0x04000000
	CHANNEL_OPTION_PRI_LOW       ChannelOptions = 0x02000000
	CHANNEL_OPTION_COMPRESS_RDP  ChannelOptions = 0x00800000
	CHANNEL_OPTION_COMPRESS      ChannelOptions = 0x00400000
	CHANNEL_OPTION_SHOW_PROTOCOL ChannelOptions = 0x00200000
	REMOTE_CONTROL_PERSISTENT    ChannelOptions = 0x00100000
)

/**
 * IBM_101_102_KEYS is the most common keyboard type
 */
type KeyboardType uint32

const (
	KT_IBM_PC_XT_83_KEY KeyboardType = 0x00000001
	KT_OLIVETTI         KeyboardType = 0x00000002
	KT_IBM_PC_AT_84_KEY KeyboardType = 0x00000003
	KT_IBM_101_102_KEYS KeyboardType = 0x00000004
	KT_NOKIA_1050       KeyboardType = 0x00000005
	KT_NOKIA_9140       KeyboardType = 0x00000006
	KT_JAPANESE         KeyboardType = 0x00000007
)

/**
 * @see http://technet.microsoft.com/en-us/library/cc766503%28WS.10%29.aspx
 */
type KeyboardLayout uint32

const (
	ARABIC              KeyboardLayout = 0x00000401
	BULGARIAN           KeyboardLayout = 0x00000402
	CHINESE_US_KEYBOARD KeyboardLayout = 0x00000404
	CZECH               KeyboardLayout = 0x00000405
	DANISH              KeyboardLayout = 0x00000406
	GERMAN              KeyboardLayout = 0x00000407
	GREEK               KeyboardLayout = 0x00000408
	US                  KeyboardLayout = 0x00000409
	SPANISH             KeyboardLayout = 0x0000040a
	FINNISH             KeyboardLayout = 0x0000040b
	FRENCH              KeyboardLayout = 0x0000040c
	HEBREW              KeyboardLayout = 0x0000040d
	HUNGARIAN           KeyboardLayout = 0x0000040e
	ICELANDIC           KeyboardLayout = 0x0000040f
	ITALIAN             KeyboardLayout = 0x00000410
	JAPANESE            KeyboardLayout = 0x00000411
	KOREAN              KeyboardLayout = 0x00000412
	DUTCH               KeyboardLayout = 0x00000413
	NORWEGIAN           KeyboardLayout = 0x00000414
)

/**
 * @see http://msdn.microsoft.com/en-us/library/cc240521.aspx
 */
type CertificateType uint32

const (
	CERT_CHAIN_VERSION_1 CertificateType = 0x00000001
	CERT_CHAIN_VERSION_2 CertificateType = 0x00000002
)

type ChannelDef struct {
	Name    string `struc:"little"`
	Options uint32 `struc:"little"`
}

type ClientCoreData struct {
	RdpVersion             VERSION        `struc:"uint32,little"`
	DesktopWidth           uint16         `struc:"little"`
	DesktopHeight          uint16         `struc:"little"`
	ColorDepth             ColorDepth     `struc:"little"`
	SasSequence            Sequence       `struc:"little"`
	KbdLayout              KeyboardLayout `struc:"little"`
	ClientBuild            uint32         `struc:"little"`
	ClientName             [32]byte       `struc:"[32]byte"`
	KeyboardType           uint32         `struc:"little"`
	KeyboardSubType        uint32         `struc:"little"`
	KeyboardFnKeys         uint32         `struc:"little"`
	ImeFileName            [64]byte       `struc:"[64]byte"`
	PostBeta2ColorDepth    ColorDepth     `struc:"little"`
	ClientProductId        uint16         `struc:"little"`
	SerialNumber           uint32         `struc:"little"`
	HighColorDepth         HighColor      `struc:"little"`
	SupportedColorDepths   uint16         `struc:"little"`
	EarlyCapabilityFlags   uint16         `struc:"little"`
	ClientDigProductId     [64]byte       `struc:"[64]byte"`
	ConnectionType         uint8          `struc:"uint8"`
	Pad1octet              uint8          `struc:"uint8"`
	ServerSelectedProtocol uint32         `struc:"little"`
}

func NewClientCoreData(kbdLayout uint32, keyboardType uint32, keyboardSubType uint32) *ClientCoreData {
	name, _ := os.Hostname()
	var ClientName [32]byte
	copy(ClientName[:], core.UnicodeEncode(name)[:])
	return &ClientCoreData{
		RDP_VERSION_10_2, 1280, 800, RNS_UD_COLOR_8BPP,
		RNS_UD_SAS_DEL, KeyboardLayout(kbdLayout), 22621, ClientName, keyboardType,
		keyboardSubType, 12, [64]byte{}, RNS_UD_COLOR_8BPP, 1, 0, HIGH_COLOR_24BPP,
		RNS_UD_15BPP_SUPPORT | RNS_UD_16BPP_SUPPORT | RNS_UD_24BPP_SUPPORT | RNS_UD_32BPP_SUPPORT,
		RNS_UD_CS_SUPPORT_ERRINFO_PDU | RNS_UD_CS_WANT_32BPP_SESSION | RNS_UD_CS_VALID_CONNECTION_TYPE | RNS_UD_CS_SUPPORT_NETCHAR_AUTODETECT,
		[64]byte{}, uint8(CONNECTION_TYPE_LAN), 0, 0}
}

func (data *ClientCoreData) Pack() ([]byte, error) {
	buff := &bytes.Buffer{}
	core.BufferUInt16LE(CS_CORE, buff) // 01C0
	core.BufferUInt16LE(0xd8, buff)    // d800
	if err := struc.Pack(buff, data); err != nil {
		return nil, err
	}
	return buff.Bytes(), nil
}

type ClientNetworkData struct {
	ChannelCount    uint32
	ChannelDefArray []ChannelDef
}

func NewClientNetworkData() *ClientNetworkData {
	n := &ClientNetworkData{ChannelDefArray: make([]ChannelDef, 0, 100)}

	/*var d1 ChannelDef
	d1.Name = plugin.RDPDR_SVC_CHANNEL_NAME
	d1.Options = uint32(CHANNEL_OPTION_INITIALIZED | CHANNEL_OPTION_ENCRYPT_RDP |
		CHANNEL_OPTION_COMPRESS_RDP)
	n.ChannelDefArray = append(n.ChannelDefArray, d1)

	var d2 ChannelDef
	d2.Name = plugin.RDPSND_SVC_CHANNEL_NAME
	d2.Options = uint32(CHANNEL_OPTION_INITIALIZED | CHANNEL_OPTION_ENCRYPT_RDP |
		CHANNEL_OPTION_COMPRESS_RDP | CHANNEL_OPTION_SHOW_PROTOCOL)
	n.ChannelDefArray = append(n.ChannelDefArray, d2)*/

	return n
}

func (n *ClientNetworkData) AddVirtualChannel(name string, option uint32) {
	var d ChannelDef
	d.Name = name
	d.Options = option
	n.ChannelDefArray = append(n.ChannelDefArray, d)
	n.ChannelCount++
}

func (n *ClientNetworkData) Pack() []byte {
	buff := &bytes.Buffer{}
	core.BufferUInt16LE(CS_NET, buff) // type
	length := uint16(n.ChannelCount*12 + 8)
	core.BufferUInt16LE(length, buff) // len 8
	core.BufferUInt32LE(n.ChannelCount, buff)
	for i := 0; i < int(n.ChannelCount); i++ {
		v := n.ChannelDefArray[i]
		var name [8]byte
		copy(name[:], v.Name)
		core.BufferBytes(name[:], buff)
		core.BufferUInt32LE(v.Options, buff)
	}
	return buff.Bytes()
}

type ClientSecurityData struct {
	EncryptionMethods    uint32
	ExtEncryptionMethods uint32
}

func NewClientSecurityData() *ClientSecurityData {
	return &ClientSecurityData{
		ENCRYPTION_FLAG_40BIT | ENCRYPTION_FLAG_56BIT | ENCRYPTION_FLAG_128BIT,
		00}
}

func (d *ClientSecurityData) Pack() []byte {
	buff := &bytes.Buffer{}
	core.BufferUInt16LE(CS_SECURITY, buff) // type
	core.BufferUInt16LE(0x0c, buff)        // len 12
	core.BufferUInt32LE(d.EncryptionMethods, buff)
	core.BufferUInt32LE(d.ExtEncryptionMethods, buff)
	return buff.Bytes()
}

type RSAPublicKey struct {
	Magic   uint32 `struc:"little"` //0x31415352
	Keylen  uint32 `struc:"little,sizeof=Modulus"`
	Bitlen  uint32 `struc:"little"`
	Datalen uint32 `struc:"little"`
	PubExp  uint32 `struc:"little"`
	Modulus []byte `struc:"little"`
	Padding []byte `struc:"[8]byte"`
}

type ProprietaryServerCertificate struct {
	DwSigAlgId        uint32       `struc:"little"` //0x00000001
	DwKeyAlgId        uint32       `struc:"little"` //0x00000001
	PublicKeyBlobType uint16       `struc:"little"` //0x0006
	PublicKeyBlobLen  uint16       `struc:"little,sizeof=PublicKeyBlob"`
	PublicKeyBlob     RSAPublicKey `struc:"little"`
	SignatureBlobType uint16       `struc:"little"` //0x0008
	SignatureBlobLen  uint16       `struc:"little,sizeof=SignatureBlob"`
	SignatureBlob     []byte       `struc:"little"`
	//PaddingLen        uint16       `struc:"little,sizeof=Padding,skip"`
	Padding []byte `struc:"[8]byte"`
}

func (p *ProprietaryServerCertificate) GetPublicKey() (*rsa.PublicKey, error) {
	b := new(big.Int).SetBytes(core.Reverse(p.PublicKeyBlob.Modulus))
	e := new(big.Int).SetInt64(int64(p.PublicKeyBlob.PubExp))
	return &rsa.PublicKey{N: b, E: int(e.Int64())}, nil
}
func (p *ProprietaryServerCertificate) Verify() bool {
	return true
}
func (p *ProprietaryServerCertificate) Encrypt() []byte {
	//todo
	return nil
}
func (p *ProprietaryServerCertificate) Unpack(r io.Reader) error {
	var err error
	p.DwSigAlgId, err = core.ReadUInt32LE(r)
	if err != nil {
		return err
	}
	p.DwKeyAlgId, err = core.ReadUInt32LE(r)
	if err != nil {
		return err
	}
	p.PublicKeyBlobType, err = core.ReadUint16LE(r)
	if err != nil {
		return err
	}
	p.PublicKeyBlobLen, err = core.ReadUint16LE(r)
	if err != nil {
		return err
	}
	var b RSAPublicKey
	b.Magic, err = core.ReadUInt32LE(r)
	if err != nil {
		return err
	}
	b.Keylen, err = core.ReadUInt32LE(r)
	if err != nil {
		return err
	}
	b.Bitlen, err = core.ReadUInt32LE(r)
	if err != nil {
		return err
	}
	b.Datalen, err = core.ReadUInt32LE(r)
	if err != nil {
		return err
	}
	b.PubExp, err = core.ReadUInt32LE(r)
	if err != nil {
		return err
	}
	if b.Keylen < 8 {
		return errors.New("invalid RSA public key length")
	}
	b.Modulus, err = core.ReadBytesBounded(uint64(b.Keylen-8), r)
	if err != nil {
		return err
	}
	b.Padding, err = core.ReadBytesBounded(8, r)
	if err != nil {
		return err
	}
	p.PublicKeyBlob = b
	p.SignatureBlobType, err = core.ReadUint16LE(r)
	if err != nil {
		return err
	}
	p.SignatureBlobLen, err = core.ReadUint16LE(r)
	if err != nil {
		return err
	}
	if p.SignatureBlobLen < 8 {
		return errors.New("invalid signature blob length")
	}
	p.SignatureBlob, err = core.ReadBytesBounded(uint64(p.SignatureBlobLen-8), r)
	if err != nil {
		return err
	}
	p.Padding, err = core.ReadBytesBounded(8, r)
	if err != nil {
		return err
	}

	return nil
}

type CertBlob struct {
	CbCert uint32 `struc:"little,sizeof=AbCert"`
	AbCert []byte `struc:"little"`
}
type X509CertificateChain struct {
	NumCertBlobs  uint32     `struc:"little,sizeof=CertBlobArray"`
	CertBlobArray []CertBlob `struc:"little"`
	Padding       []byte     `struc:"[12]byte"`
}

func (x *X509CertificateChain) GetPublicKey() (*rsa.PublicKey, error) {
	data := x.CertBlobArray[len(x.CertBlobArray)-1].AbCert
	cert, err := x509.ParseCertificate(data)
	if err != nil {
		slog.Error("X509 ParseCertificate", "err", err)
		return nil, err
	}
	var rsaPublicKey *rsa.PublicKey
	if cert.PublicKey == nil {
		var pubKeyInfo struct {
			Algorithm        pkix.AlgorithmIdentifier
			SubjectPublicKey asn1.BitString
		}
		_, err = asn1.Unmarshal(cert.RawSubjectPublicKeyInfo, &pubKeyInfo)
		if err != nil {
			return nil, err
		}
		rsaPublicKey, err = x509.ParsePKCS1PublicKey(pubKeyInfo.SubjectPublicKey.Bytes)
		if err != nil {
			return nil, err
		}
	} else {
		rsaPublicKey = cert.PublicKey.(*rsa.PublicKey)
	}

	return rsaPublicKey, nil
}
func (x *X509CertificateChain) Verify() bool {
	return true
}
func (x *X509CertificateChain) Encrypt() []byte {
	//todo
	return nil
}
func (x *X509CertificateChain) Unpack(r io.Reader) error {
	var err error
	x.NumCertBlobs, err = core.ReadUInt32LE(r)
	if err != nil {
		return err
	}
	if x.NumCertBlobs == 0 {
		return errors.New("empty certificate chain")
	}
	x.CertBlobArray = nil
	for range x.NumCertBlobs {
		var blob CertBlob
		blob.CbCert, err = core.ReadUInt32LE(r)
		if err != nil {
			return err
		}
		blob.AbCert, err = core.ReadBytesBounded(uint64(blob.CbCert), r)
		if err != nil {
			return err
		}
		x.CertBlobArray = append(x.CertBlobArray, blob)
	}
	x.Padding, err = core.ReadBytesBounded(12, r)
	return err
}

type ServerCoreData struct {
	RdpVersion              VERSION `struc:"uint32,little"`
	ClientRequestedProtocol uint32  `struc:"little"`
	EarlyCapabilityFlags    uint32  `struc:"little"`
}

func NewServerCoreData() *ServerCoreData {
	return &ServerCoreData{
		RDP_VERSION_5_PLUS, 0, 0}
}

func (d *ServerCoreData) Serialize() []byte {
	return []byte{}
}

func (d *ServerCoreData) ScType() Message {
	return SC_CORE
}
func (d *ServerCoreData) Unpack(r io.Reader) error {
	version, _ := core.ReadUInt32LE(r)
	d.RdpVersion = VERSION(version)
	d.ClientRequestedProtocol, _ = core.ReadUInt32LE(r)
	d.EarlyCapabilityFlags, _ = core.ReadUInt32LE(r)

	return nil
	//return struc.Unpack(r, d)
}

type ServerNetworkData struct {
	MCSChannelId   uint16   `struc:"little"`
	ChannelCount   uint16   `struc:"little,sizeof=ChannelIdArray"`
	ChannelIdArray []uint16 `struc:"little"`
}

func NewServerNetworkData() *ServerNetworkData {
	return &ServerNetworkData{}
}
func (d *ServerNetworkData) ScType() Message {
	return SC_NET
}
func (d *ServerNetworkData) Unpack(r io.Reader) error {
	return struc.Unpack(r, d)
}

type CertData interface {
	GetPublicKey() (*rsa.PublicKey, error)
	Verify() bool
	Unpack(io.Reader) error
}
type ServerCertificate struct {
	DwVersion uint32
	CertData  CertData
}

func (sc *ServerCertificate) Unpack(r io.Reader) error {
	var err error
	sc.DwVersion, err = core.ReadUInt32LE(r)
	if err != nil {
		return err
	}
	var cd CertData
	switch CertificateType(sc.DwVersion & 0x7fffffff) {
	case CERT_CHAIN_VERSION_1:
		slog.Debug("ProprietaryServerCertificate")
		cd = &ProprietaryServerCertificate{}
	case CERT_CHAIN_VERSION_2:
		slog.Debug("X509CertificateChain")
		cd = &X509CertificateChain{}
	default:
		slog.Error("Unpack", "Unsupported version", sc.DwVersion&0x7fffffff)
		return errors.New("unsupported version")
	}
	if cd != nil {
		err = cd.Unpack(r)
		if err != nil {
			slog.Error("Unpack", "err", err)
			return err
		}
	}
	sc.CertData = cd

	return nil
}

type ServerSecurityData struct {
	EncryptionMethod  uint32 `struc:"little"`
	EncryptionLevel   uint32 `struc:"little"`
	ServerRandomLen   uint32 //0x00000020
	ServerCertLen     uint32
	ServerRandom      []byte
	ServerCertificate ServerCertificate
}

func NewServerSecurityData() *ServerSecurityData {
	return &ServerSecurityData{
		0, 0, 0x00000020, 0, []byte{}, ServerCertificate{}}
}
func (d *ServerSecurityData) ScType() Message {
	return SC_SECURITY
}
func (s *ServerSecurityData) Unpack(r io.Reader) error {
	var err error
	s.EncryptionMethod, err = core.ReadUInt32LE(r)
	if err != nil {
		return err
	}
	s.EncryptionLevel, err = core.ReadUInt32LE(r)
	if err != nil {
		return err
	}
	if s.EncryptionMethod != 0 || s.EncryptionLevel != 0 {
		s.ServerRandomLen, err = core.ReadUInt32LE(r)
		if err != nil {
			return err
		}
		s.ServerCertLen, err = core.ReadUInt32LE(r)
		if err != nil {
			return err
		}
		s.ServerRandom, err = core.ReadBytesBounded(uint64(s.ServerRandomLen), r)
		if err != nil {
			return err
		}
		var sc ServerCertificate
		data, err := core.ReadBytesBounded(uint64(s.ServerCertLen), r)
		if err != nil {
			return err
		}
		rd := bytes.NewReader(data)
		err = sc.Unpack(rd)
		if err != nil {
			return err
		}
		s.ServerCertificate = sc
	}

	return nil
}

// ServerMsgChannelData holds the message channel ID allocated by the server
// (TS_UD_SC_MCS_MSGCHANNEL). Used for connect-time network auto-detection.
type ServerMsgChannelData struct {
	MCSChannelId uint16
}

func (d *ServerMsgChannelData) ScType() Message {
	return SC_MCS_MSGCHANNEL
}

func (d *ServerMsgChannelData) Unpack(r io.Reader) error {
	var err error
	d.MCSChannelId, err = core.ReadUint16LE(r)
	return err
}

// PackClientMsgChannelData serialises the TS_UD_CS_MCS_MSGCHANNEL block.
// Advertising this block requests that the server allocate a dedicated message
// channel for connect-time network auto-detection (RTT/BW measurements).
func PackClientMsgChannelData() []byte {
	buff := &bytes.Buffer{}
	core.BufferUInt16LE(CS_MCS_MSGCHANNEL, buff) // type 0xC006
	core.BufferUInt16LE(0x08, buff)              // length = 8
	core.BufferUInt32LE(0, buff)                 // flags = 0
	return buff.Bytes()
}

func MakeConferenceCreateRequest(userData []byte) []byte {
	buff := &bytes.Buffer{}
	per.WriteChoice(0, buff)                        // 00
	per.WriteObjectIdentifier(t124_02_98_oid, buff) // 05:00:14:7c:00:01
	per.WriteLength(len(userData)+14, buff)
	per.WriteChoice(0, buff)                   // 00
	per.WriteSelection(0x08, buff)             // 08
	per.WriteNumericString("1", 1, buff)       // 00 10
	per.WritePadding(1, buff)                  // 00
	per.WriteNumberOfSet(1, buff)              // 01
	per.WriteChoice(0xc0, buff)                // c0
	per.WriteOctetStream(h221_cs_key, 4, buff) // 00 44:75:63:61
	per.WriteOctetStream(string(userData), 0, buff)
	return buff.Bytes()
}

type ScData interface {
	ScType() Message
	Unpack(io.Reader) error
}

func ReadConferenceCreateResponse(data []byte) ([]any, error) {
	ret := make([]any, 0, 3)

	r := bytes.NewReader(data)
	if r.Len() < 1 {
		return nil, io.ErrUnexpectedEOF
	}
	per.ReadChoice(r)
	if !per.ReadObjectIdentifier(r, t124_02_98_oid) {
		return nil, errors.New("invalid GCC object identifier")
	}
	// ConnectData::connectPDU carries a PER length of the fixed value 0x2A,
	// which [MS-RDPBCGR] 2.2.1.4 requires clients to ignore: the conference
	// response continues to the end of the BER OCTET STRING that supplied
	// data. Treating it as a bound truncates any server whose user data is
	// longer than the remaining prefix, which is the normal Windows layout.
	if _, err := per.ReadLength(r); err != nil {
		return nil, err
	}
	response := r
	if response.Len() < 1 {
		return nil, io.ErrUnexpectedEOF
	}
	per.ReadChoice(response)
	if _, err := per.ReadInteger16(response); err != nil {
		return nil, err
	}
	if response.Len() < 1 {
		return nil, io.ErrUnexpectedEOF
	}
	per.ReadInteger(response)
	if _, err := per.ReadEnumerates(response); err != nil {
		return nil, err
	}
	if response.Len() < 2 {
		return nil, io.ErrUnexpectedEOF
	}
	per.ReadNumberOfSet(response)
	per.ReadChoice(response)

	if !per.ReadOctetStream(response, h221_sc_key, 4) {
		return nil, errors.New("invalid GCC H221 server key")
	}

	gccLength, err := per.ReadLength(response)
	if err != nil {
		return nil, err
	}
	gccBytes, err := core.ReadBytesBounded(uint64(gccLength), response)
	if err != nil {
		return nil, fmt.Errorf("read GCC user-data field: %w", err)
	}
	gcc := bytes.NewReader(gccBytes)
	for gcc.Len() > 0 {
		remaining := gcc.Len()
		t, err := core.ReadUint16LE(gcc)
		if err != nil {
			return nil, err
		}
		l, err := core.ReadUint16LE(gcc)
		if err != nil {
			return nil, err
		}
		if l < 4 || int(l) > remaining {
			return nil, fmt.Errorf("invalid GCC block length %d (remaining %d)", l, remaining)
		}
		dataBytes, err := core.ReadBytesBounded(uint64(l-4), gcc)
		if err != nil {
			return nil, err
		}
		var d ScData
		switch Message(t) {
		case SC_CORE:
			d = &ServerCoreData{}
		case SC_SECURITY:
			d = &ServerSecurityData{}
		case SC_NET:
			d = &ServerNetworkData{}
		case SC_MCS_MSGCHANNEL:
			d = &ServerMsgChannelData{}
		default:
			slog.Debug("ReadConferenceCreateResponse: ignoring unknown block", "type", t)
			continue
		}

		if d != nil {
			r := bytes.NewReader(dataBytes)
			err := d.Unpack(r)
			if err != nil {
				return nil, err
			}
			ret = append(ret, d)
		}
	}

	return ret, nil
}
