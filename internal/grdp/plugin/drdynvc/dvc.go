package drdynvc

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"

	"github.com/4q4r/sallyport/internal/grdp/core"
	"github.com/4q4r/sallyport/internal/grdp/plugin"
)

const (
	ChannelName   = plugin.DRDYNVC_SVC_CHANNEL_NAME
	ChannelOption = plugin.CHANNEL_OPTION_INITIALIZED |
		plugin.CHANNEL_OPTION_ENCRYPT_RDP
)

const (
	MAX_DVC_CHANNELS = 20
)

const (
	DYNVC_CREATE_REQ            = 0x01
	DYNVC_DATA_FIRST            = 0x02
	DYNVC_DATA                  = 0x03
	DYNVC_CLOSE                 = 0x04
	DYNVC_CAPABILITIES          = 0x05
	DYNVC_DATA_FIRST_COMPRESSED = 0x06
	DYNVC_DATA_COMPRESSED       = 0x07
	DYNVC_SOFT_SYNC_REQUEST     = 0x08
	DYNVC_SOFT_SYNC_RESPONSE    = 0x09
)

// DvcChannelHandler processes data for a specific dynamic virtual channel.
type DvcChannelHandler interface {
	Process(data []byte)
}

// DvcChannelFactory, when registered in place of a handler, is asked for a
// fresh handler for every channel instance the server creates under its
// name, so concurrent instances keep separate state.
type DvcChannelFactory interface {
	DvcChannelHandler
	NewChannelHandler() DvcChannelHandler
}

type dvcChannelInfo struct {
	name    string
	id      uint32
	cbChId  uint8
	handler DvcChannelHandler
}

type dvcReassembly struct {
	buf      bytes.Buffer
	totalLen uint32
	reserved uint64
}

type DvcClient struct {
	mu                sync.Mutex
	w                 core.ChannelSender
	handlers          map[string]DvcChannelHandler // channelName → handler
	rejectedChannels  map[string]bool              // channelName → explicitly rejected
	channelById       map[uint32]*dvcChannelInfo   // channelId → info
	reassembly        map[uint32]*dvcReassembly    // channelId → reassembly state
	negotiatedVersion uint16
	reassemblyBudget  *core.ReassemblyBudget
}

func NewDvcClient() *DvcClient {
	return &DvcClient{
		handlers:         make(map[string]DvcChannelHandler),
		rejectedChannels: make(map[string]bool),
		channelById:      make(map[uint32]*dvcChannelInfo),
		reassembly:       make(map[uint32]*dvcReassembly),
		reassemblyBudget: core.NewReassemblyBudget(plugin.MaxChannelReassemblyBytes),
	}
}

// SetReassemblyBudget shares the parent static-channel connection budget.
// It must be called before the client processes channel data.
func (c *DvcClient) SetReassemblyBudget(budget *core.ReassemblyBudget) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reassemblyBudget = budget
}

// ResetReassembly discards incomplete channel messages and releases their
// connection-scoped reservations.
func (c *DvcClient) ResetReassembly() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for channelID := range c.reassembly {
		c.discardReassembly(channelID)
	}
}

// RegisterHandler registers a handler for a named DVC channel.
func (c *DvcClient) RegisterHandler(name string, handler DvcChannelHandler) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.handlers[name] = handler
}

// RegisterRejectedChannel marks a DVC channel to be explicitly rejected
// (non-zero CreationStatus) so the server does not use it.
// Use this to steer servers toward a fallback channel; for example,
// rejecting AUDIO_PLAYBACK_LOSSY_DVC forces gnome-remote-desktop to
// fall back to lossless AUDIO_PLAYBACK_DVC (PCM).
func (c *DvcClient) RegisterRejectedChannel(name string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rejectedChannels[name] = true
}

func (c *DvcClient) LoadAddin(f core.ChannelSender) {

}

type DvcHeader struct {
	cmd    uint8
	sp     uint8
	cbChId uint8
}

func readHeader(r io.Reader) (*DvcHeader, error) {
	value, err := core.ReadUInt8(r)
	if err != nil {
		return nil, err
	}
	cmd := (value & 0xf0) >> 4
	sp := (value & 0x0c) >> 2
	cbChId := (value & 0x03) >> 0
	return &DvcHeader{cmd, sp, cbChId}, nil
}

func (h *DvcHeader) serialize(channelId uint32) []byte {
	b := []byte{(h.cmd << 4) | (h.sp << 2) | h.cbChId}
	switch h.cbChId {
	case 0:
		b = append(b, uint8(channelId))
	case 1:
		b = binary.LittleEndian.AppendUint16(b, uint16(channelId))
	default:
		b = binary.LittleEndian.AppendUint32(b, channelId)
	}

	return b
}

func (c *DvcClient) Send(s []byte) (int, error) {
	slog.Debug("dvc Send", "len", len(s), "data", hex.EncodeToString(s))
	name, _ := c.GetType()
	return c.w.SendToChannel(name, s)
}

const dvcMaxPDU = plugin.CHANNEL_CHUNK_LENGTH

// SendDvcData sends data on a DVC channel, splitting it into a
// DYNVC_DATA_FIRST followed by DYNVC_DATA PDUs when it does not fit one PDU
// (MS-RDPEDYC 3.1.5.1.4).
func (c *DvcClient) SendDvcData(channelId uint32, data []byte) error {
	c.mu.Lock()
	ch, ok := c.channelById[channelId]
	c.mu.Unlock()
	if !ok {
		return fmt.Errorf("dvc: channel %d is not open", channelId)
	}
	single := &DvcHeader{cmd: DYNVC_DATA, sp: 0, cbChId: ch.cbChId}
	head := single.serialize(channelId)
	if len(head)+len(data) <= dvcMaxPDU {
		_, err := c.Send(append(head, data...))
		return err
	}
	first := &DvcHeader{cmd: DYNVC_DATA_FIRST, sp: 2, cbChId: ch.cbChId}
	pdu := first.serialize(channelId)
	pdu = binary.LittleEndian.AppendUint32(pdu, uint32(len(data)))
	n := dvcMaxPDU - len(pdu)
	if _, err := c.Send(append(pdu, data[:n]...)); err != nil {
		return err
	}
	for rest := data[n:]; len(rest) > 0; {
		n = min(len(rest), dvcMaxPDU-len(head))
		if _, err := c.Send(append(bytes.Clone(head), rest[:n]...)); err != nil {
			return err
		}
		rest = rest[n:]
	}
	return nil
}
func (c *DvcClient) Sender(f core.ChannelSender) {
	c.w = f
}
func (c *DvcClient) GetType() (string, uint32) {
	return ChannelName, ChannelOption
}

func (c *DvcClient) Process(s []byte) {
	defer func() {
		if r := recover(); r != nil {
			slog.Error("dvc: panic in Process", "err", r)
		}
	}()
	r := bytes.NewReader(s)
	if r.Len() == 0 {
		slog.Warn("dvc: missing header")
		return
	}
	hdr, err := readHeader(r)
	if err != nil {
		slog.Warn("dvc: invalid header", "err", err)
		return
	}
	b, _ := core.ReadBytes(r.Len(), r)

	switch hdr.cmd {
	case DYNVC_DATA_FIRST, DYNVC_DATA:
		handler, payload, reserved := c.reassemble(hdr, b)
		if reserved > 0 {
			defer c.releaseReassemblyReservation(reserved)
		}
		if handler != nil {
			handler.Process(payload)
		}
		return
	case DYNVC_CLOSE:
		if closed := c.processClose(hdr, b); closed != nil {
			closed.OnChannelClosed()
		}
		return
	case DYNVC_CREATE_REQ:
		slog.Debug("DYNVC_CREATE_REQ")
		if created := c.processCreateReq(hdr, b); created != nil {
			created.OnChannelCreated()
		}
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	switch hdr.cmd {
	case DYNVC_CAPABILITIES:
		slog.Debug("DYNVC_CAPABILITIES")
		c.processCapsPdu(hdr, b)
	case DYNVC_SOFT_SYNC_REQUEST:
		slog.Debug("DYNVC_SOFT_SYNC_REQUEST")
		c.processSoftSyncRequest(hdr, b)
	default:
		slog.Warn("dvc: unhandled cmd", "cmd", hdr.cmd)
	}
}

type channelCloser interface{ OnChannelClosed() }

func (c *DvcClient) processClose(hdr *DvcHeader, s []byte) channelCloser {
	r := bytes.NewReader(s)
	channelId, err := readDvcId(r, hdr.cbChId)
	if err != nil {
		slog.Warn("dvc: truncated close channel id", "err", err)
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	ch, ok := c.channelById[channelId]
	if !ok {
		slog.Debug("dvc: CLOSE", "channelId", channelId, "name", "(unknown)")
		return nil
	}
	delete(c.channelById, channelId)
	c.discardReassembly(channelId)
	slog.Debug("dvc: CLOSE", "channelId", channelId, "name", ch.name)
	closer, _ := ch.handler.(channelCloser)
	return closer
}

type channelCreator interface{ OnChannelCreated() }

func (c *DvcClient) processCreateReq(hdr *DvcHeader, s []byte) channelCreator {
	c.mu.Lock()
	defer c.mu.Unlock()
	r := bytes.NewReader(s)
	channelId, err := readDvcId(r, hdr.cbChId)
	if err != nil {
		slog.Warn("dvc: truncated channel id", "err", err)
		return nil
	}
	nameBytes, _ := core.ReadBytes(r.Len(), r)
	channelName := strings.TrimRight(string(nameBytes), "\x00")
	slog.Debug("dvc: create request", "channelId", channelId, "name", channelName)

	// Associate handler if registered
	var handler DvcChannelHandler
	if h, ok := c.handlers[channelName]; ok {
		handler = h
		if factory, ok := h.(DvcChannelFactory); ok {
			handler = factory.NewChannelHandler()
		}
		info := &dvcChannelInfo{
			name:    channelName,
			id:      channelId,
			cbChId:  hdr.cbChId,
			handler: handler,
		}
		c.channelById[channelId] = info

		// Provide send callback if handler supports it
		if setter, ok := handler.(interface{ SetSendFunc(func([]byte)) }); ok {
			chId := channelId
			setter.SetSendFunc(func(data []byte) {
				if err := c.SendDvcData(chId, data); err != nil {
					slog.Warn("dvc: send failed", "channel", channelName, "err", err)
				}
			})
		}
		slog.Debug("dvc: handler registered", "channel", channelName, "id", channelId)
	}

	// If explicitly rejected, send a non-zero CreationStatus so the server
	// does not use this channel (e.g. AUDIO_PLAYBACK_LOSSY_DVC → fallback to PCM).
	if c.rejectedChannels[channelName] {
		slog.Debug("dvc: rejecting channel", "channel", channelName, "id", channelId)
		rspHdr := &DvcHeader{cmd: DYNVC_CREATE_REQ, sp: 0, cbChId: hdr.cbChId}
		b := binary.LittleEndian.AppendUint32(rspHdr.serialize(channelId), 0x80004005) // E_FAIL
		delete(c.channelById, channelId)
		if _, err := c.Send(b); err != nil {
			slog.Warn("dvc: rejection response failed", "err", err)
		}
		return nil
	}

	// Send success response (Sp SHOULD be 0 per MS-RDPEDYC 2.2.2.2).
	// Always accept: some Windows servers stop sending data on static
	// virtual channels (e.g. cliprdr) when DVC creation requests are
	// rejected, even for unrelated channels.
	rspHdr := &DvcHeader{cmd: DYNVC_CREATE_REQ, sp: 0, cbChId: hdr.cbChId}
	b := binary.LittleEndian.AppendUint32(rspHdr.serialize(channelId), 0)
	if _, err := c.Send(b); err != nil {
		delete(c.channelById, channelId)
		slog.Warn("dvc: create response failed", "err", err)
		return nil
	}

	creator, _ := handler.(channelCreator)
	return creator
}

func readDvcId(r io.Reader, cbLen uint8) (uint32, error) {
	switch cbLen {
	case 0:
		i, err := core.ReadUInt8(r)
		return uint32(i), err
	case 1:
		i, err := core.ReadUint16LE(r)
		return uint32(i), err
	}
	return core.ReadUInt32LE(r)
}

func (c *DvcClient) reassemble(hdr *DvcHeader, s []byte) (DvcChannelHandler, []byte, uint64) {
	r := bytes.NewReader(s)
	channelId, err := readDvcId(r, hdr.cbChId)
	if err != nil {
		slog.Warn("dvc: truncated data channel id", "err", err)
		return nil, nil, 0
	}
	var totalLen uint32
	if hdr.cmd == DYNVC_DATA_FIRST {
		switch hdr.sp {
		case 0:
			l, err := core.ReadUInt8(r)
			if err != nil {
				c.discardMalformedFirst(channelId)
				slog.Warn("dvc: truncated DATA_FIRST length", "err", err)
				return nil, nil, 0
			}
			totalLen = uint32(l)
		case 1:
			l, err := core.ReadUint16LE(r)
			if err != nil {
				c.discardMalformedFirst(channelId)
				slog.Warn("dvc: truncated DATA_FIRST length", "err", err)
				return nil, nil, 0
			}
			totalLen = uint32(l)
		default:
			totalLen, err = core.ReadUInt32LE(r)
			if err != nil {
				c.discardMalformedFirst(channelId)
				slog.Warn("dvc: truncated DATA_FIRST length", "err", err)
				return nil, nil, 0
			}
		}
	}
	data, _ := core.ReadBytes(r.Len(), r)

	c.mu.Lock()
	defer c.mu.Unlock()
	ch, ok := c.channelById[channelId]
	if !ok || ch.handler == nil {
		return nil, nil, 0
	}
	if hdr.cmd == DYNVC_DATA_FIRST {
		c.discardReassembly(channelId)
		if !dvcMessageLengthAllowed(totalLen) {
			slog.Warn("dvc: DATA_FIRST message exceeds the virtual channel message limit",
				"channelId", channelId, "total", totalLen, "limit", plugin.MaxChannelMessageBytes)
			return nil, nil, 0
		}
		if uint64(len(data)) > uint64(totalLen) {
			slog.Warn("dvc: first data fragment exceeds its advertised message length",
				"channelId", channelId, "fragment", len(data), "total", totalLen)
			return nil, nil, 0
		}
		if uint64(len(data)) == uint64(totalLen) {
			return ch.handler, data[:totalLen], 0
		}
		if totalLen == 0 || c.reassemblyBudget == nil ||
			!c.reassemblyBudget.TryReserve(uint64(totalLen)) {
			slog.Warn("dvc: message exceeds the virtual channel reassembly budget",
				"channelId", channelId, "total", totalLen, "maxMessage", plugin.MaxChannelMessageBytes)
			return nil, nil, 0
		}
		ra := &dvcReassembly{totalLen: totalLen, reserved: uint64(totalLen)}
		ra.buf.Grow(int(totalLen))
		ra.buf.Write(data)
		c.reassembly[channelId] = ra
		return nil, nil, 0
	}
	if uint64(len(data)) > plugin.MaxChannelMessageBytes {
		c.discardReassembly(channelId)
		slog.Warn("dvc: DATA message exceeds the virtual channel message limit",
			"channelId", channelId, "length", len(data), "limit", plugin.MaxChannelMessageBytes)
		return nil, nil, 0
	}
	ra, ok := c.reassembly[channelId]
	if !ok {
		return ch.handler, data, 0
	}
	accumulated := uint64(ra.buf.Len())
	if accumulated > uint64(ra.totalLen) || uint64(len(data)) > uint64(ra.totalLen)-accumulated {
		c.discardReassembly(channelId)
		slog.Warn("dvc: continuation exceeds its advertised message length",
			"channelId", channelId, "fragment", len(data), "accumulated", accumulated, "total", ra.totalLen)
		return nil, nil, 0
	}
	ra.buf.Write(data)
	if uint64(ra.buf.Len()) < uint64(ra.totalLen) {
		return nil, nil, 0
	}
	delete(c.reassembly, channelId)
	return ch.handler, ra.buf.Bytes(), ra.reserved
}

func dvcMessageLengthAllowed(total uint32) bool {
	return uint64(total) <= plugin.MaxChannelMessageBytes
}

func (c *DvcClient) discardMalformedFirst(channelID uint32) {
	c.mu.Lock()
	c.discardReassembly(channelID)
	c.mu.Unlock()
}

func (c *DvcClient) discardReassembly(channelID uint32) {
	ra, ok := c.reassembly[channelID]
	if !ok {
		return
	}
	delete(c.reassembly, channelID)
	ra.buf = bytes.Buffer{}
	c.releaseReassemblyReservation(ra.reserved)
}

func (c *DvcClient) releaseReassemblyReservation(size uint64) bool {
	if c.reassemblyBudget == nil {
		return size == 0
	}
	if !c.reassemblyBudget.Release(size) {
		slog.Error("dvc: reassembly budget release invariant failed", "reserved", size)
		return false
	}
	return true
}

func (c *DvcClient) processCapsPdu(hdr *DvcHeader, s []byte) {
	if len(s) < 3 {
		slog.Warn("dvc: truncated capabilities")
		return
	}
	ver := binary.LittleEndian.Uint16(s[1:])
	slog.Debug("Server supports dvc", "version", ver)

	// Respond with the server's version (up to 3).
	// Version 3 is required for some servers to activate RDPGFX.
	ver = min(ver, 3)

	// Client CAPS response: header(1) + pad(1) + version(2) = 4 bytes
	// Priority charges are only in the server's CAPS request, not the client response.
	b := binary.LittleEndian.AppendUint16([]byte{0x50, 0}, ver)
	slog.Debug("dvc: CAPS response", "version", ver, "len", len(b))
	if _, err := c.Send(b); err != nil {
		slog.Warn("dvc: capabilities response failed", "err", err)
		return
	}
	c.negotiatedVersion = ver
}

func (c *DvcClient) processSoftSyncRequest(hdr *DvcHeader, s []byte) {
	if len(s) < 9 {
		slog.Warn("dvc: truncated soft sync")
		return
	}
	length := binary.LittleEndian.Uint32(s[1:])
	flags := binary.LittleEndian.Uint16(s[5:])
	numTunnels := binary.LittleEndian.Uint16(s[7:])
	slog.Debug("DYNVC_SOFT_SYNC_REQUEST", "length", length, "flags", flags, "numTunnels", numTunnels)

	// Send SOFT_SYNC_RESPONSE: header + pad + length(4)
	b := binary.LittleEndian.AppendUint32([]byte{DYNVC_SOFT_SYNC_RESPONSE << 4, 0}, 4)
	if _, err := c.Send(b); err != nil {
		slog.Warn("dvc: soft sync response failed", "err", err)
	}
}
