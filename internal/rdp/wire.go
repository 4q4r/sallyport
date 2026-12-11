package rdp

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"sync"

	"github.com/4q4r/sallyport/internal/contract"
)

// The private RDPVC wire is versioned separately from the product version. It
// is never imported into an MCP adapter: the types below are internal to the
// controller/agent protocol and exist only in this package.
const (
	wireVersionNumber    uint16 = 1
	maxWireBody                 = 64 << 20
	wireHeaderBytes             = 4
	maxWireChunk                = 64 << 10
	wireChunkBytes              = 64 << 10
	maxInlineResultBytes        = 64 << 20
	maxWireArgumentBytes        = 1 << 20
	maxWireAssociations         = 64
)

type wireKind string

const (
	wireHello         wireKind = "hello"
	wireConfigure     wireKind = "configure"
	wirePrepare       wireKind = "prepare"
	wirePrepared      wireKind = "prepared"
	wireStart         wireKind = "start"
	wireStarted       wireKind = "started"
	wireInlineResult  wireKind = "inline_result"
	wireBlockBegin    wireKind = "block_begin"
	wireChunkKind     wireKind = "chunk"
	wireAckKind       wireKind = "ack"
	wireComplete      wireKind = "complete"
	wireCompleteAck   wireKind = "complete_ack"
	wireUploadBegin   wireKind = "upload_begin"
	wireUploadReady   wireKind = "upload_ready"
	wireUploadCommit  wireKind = "upload_commit"
	wireUploadCommitd wireKind = "upload_committed"
	wireStatus        wireKind = "status"
	wireStatusResult  wireKind = "status_result"
	wireCancel        wireKind = "cancel"
	wireCancelled     wireKind = "cancelled"
	wireAbort         wireKind = "abort"
	wireAborted       wireKind = "aborted"
	wireBye           wireKind = "bye"
)

type wireDirection string

const (
	wireResultDirection wireDirection = "result"
	wireUploadDirection wireDirection = "upload"
)

// wireChunk is one ordered piece of a transfer. Data is decoded payload bytes
// (JSON base64 on the wire); SHA256 covers exact raw data.
type wireChunk struct {
	Sequence uint64 `json:"sequence"`
	Block    uint32 `json:"block"`
	Offset   int64  `json:"offset"`
	Data     []byte `json:"data"`
	SHA256   string `json:"sha256"`
}

// wireAck acknowledges exactly one chunk sequence and grants bounded credit.
// Stop-and-wait means a receiver grants one chunk at a time for result
// transfers and uploads.
type wireAck struct {
	Sequence     uint64 `json:"sequence"`
	NextOffset   int64  `json:"next_offset"`
	CreditChunks uint32 `json:"credit_chunks"`
}

// wireBlockSeal is the wire projection of one sealed block. Digests are
// lowercase hex strings on the wire; the binary array form is never sent.
type wireBlockSeal struct {
	Index     uint32 `json:"index"`
	SizeBytes int64  `json:"size_bytes"`
	SHA256    string `json:"sha256"`
}

// wireCompletion is the wire projection of a finished transfer.
type wireCompletion struct {
	State          contract.State     `json:"state"`
	Integrity      contract.Integrity `json:"integrity"`
	Blocks         []wireBlockSeal    `json:"blocks"`
	ManifestSHA256 string             `json:"manifest_sha256"`
	Fault          *contract.Fault    `json:"fault,omitempty"`
}

func (c *wireCompletion) contract() contract.Completion {
	out := contract.Completion{State: c.State, Integrity: c.Integrity, Fault: c.Fault}
	for _, seal := range c.Blocks {
		out.Blocks = append(out.Blocks, contract.BlockSeal{
			Index: seal.Index, SizeBytes: seal.SizeBytes, SHA256: hexToSHA256(seal.SHA256),
		})
	}
	out.ManifestSHA256 = hexToSHA256(c.ManifestSHA256)
	return out
}

// wireAssociation is the admitted controller/agent association. It is trusted
// only after the channel handshake and the agent's own admitted policy, never
// because an inbound frame names an owner.
type wireAssociation struct {
	Principal            contract.PrincipalID  `json:"principal"`
	TargetID             contract.TargetID     `json:"target_id"`
	TargetRef            contract.TargetRef    `json:"target_ref"`
	ConnectionID         contract.ConnectionID `json:"connection_id"`
	ControllerGeneration contract.Generation   `json:"controller_generation"`
	AgentGeneration      contract.Generation   `json:"agent_generation"`
}

// wireMessage is the complete RDPVC frame body. Every kind has a strict
// allowed/required field set; unrelated fields fail closed.
type wireMessage struct {
	Version              uint16               `json:"version"`
	Kind                 wireKind             `json:"kind"`
	Build                string               `json:"build,omitempty"`
	ControllerGeneration contract.Generation  `json:"controller_generation,omitempty"`
	AgentGeneration      contract.Generation  `json:"agent_generation,omitempty"`
	Association          *wireAssociation     `json:"association,omitempty"`
	OperationID          contract.OperationID `json:"operation_id,omitempty"`
	TaskID               contract.TaskID      `json:"task_id,omitempty"`
	TransferID           contract.TransferID  `json:"transfer_id,omitempty"`
	Direction            wireDirection        `json:"direction,omitempty"`
	Tool                 contract.ToolName    `json:"tool,omitempty"`
	Arguments            jsontext.Value       `json:"arguments,omitempty"`
	Block                *contract.BlockSpec  `json:"block,omitempty"`
	Chunk                *wireChunk           `json:"chunk,omitempty"`
	Ack                  *wireAck             `json:"ack,omitempty"`
	Upload               *contract.UploadInfo `json:"upload,omitempty"`
	Completion           *wireCompletion      `json:"completion,omitempty"`
	Fault                *contract.Fault      `json:"fault,omitempty"`
}

// wireSpec is the strict allowed/required field table for one kind.
type wireSpec struct {
	allowed  []string
	required []string
}

var wireSpecs = map[wireKind]wireSpec{
	wireHello: {allowed: []string{"build", "controller_generation", "agent_generation"},
		required: []string{"build", "agent_generation"}},
	wireConfigure: {allowed: []string{"arguments", "controller_generation", "agent_generation"},
		required: []string{"arguments"}},
	wirePrepare: {allowed: []string{"association", "operation_id", "task_id", "transfer_id", "tool", "arguments", "direction"},
		required: []string{"operation_id", "task_id", "transfer_id", "tool", "arguments", "direction"}},
	wirePrepared: {allowed: []string{"operation_id", "task_id", "transfer_id", "direction", "fault"},
		required: []string{"operation_id", "task_id", "transfer_id"}},
	wireStart: {allowed: []string{"operation_id", "task_id", "transfer_id"},
		required: []string{"operation_id", "task_id", "transfer_id"}},
	wireStarted: {allowed: []string{"operation_id", "task_id", "transfer_id", "fault"},
		required: []string{"operation_id", "task_id", "transfer_id"}},
	wireInlineResult: {allowed: []string{"operation_id", "task_id", "transfer_id", "arguments", "fault"},
		required: []string{"operation_id", "task_id", "transfer_id"}},
	wireBlockBegin: {allowed: []string{"transfer_id", "direction", "block", "fault"},
		required: []string{"transfer_id", "direction", "block"}},
	wireChunkKind: {allowed: []string{"transfer_id", "direction", "chunk", "fault"},
		required: []string{"transfer_id", "direction", "chunk"}},
	wireAckKind: {allowed: []string{"transfer_id", "direction", "ack", "fault"},
		required: []string{"transfer_id", "direction", "ack"}},
	wireComplete: {allowed: []string{"transfer_id", "direction", "completion", "fault"},
		required: []string{"transfer_id", "direction", "completion"}},
	wireCompleteAck: {allowed: []string{"transfer_id", "direction", "fault"},
		required: []string{"transfer_id"}},
	wireUploadBegin: {allowed: []string{"association", "operation_id", "task_id", "transfer_id", "direction", "arguments"},
		required: []string{"transfer_id", "direction", "arguments"}},
	wireUploadReady: {allowed: []string{"transfer_id", "direction", "upload", "fault"},
		required: []string{"transfer_id"}},
	wireUploadCommit: {allowed: []string{"transfer_id", "direction", "fault"},
		required: []string{"transfer_id", "direction"}},
	wireUploadCommitd: {allowed: []string{"transfer_id", "direction", "upload", "fault"},
		required: []string{"transfer_id"}},
	wireStatus: {allowed: []string{"operation_id", "task_id", "transfer_id", "direction", "arguments"},
		required: []string{"transfer_id"}},
	wireStatusResult: {allowed: []string{"operation_id", "task_id", "transfer_id", "direction", "upload", "arguments", "fault"},
		required: []string{"transfer_id"}},
	wireCancel: {allowed: []string{"operation_id", "task_id", "transfer_id", "direction"},
		required: []string{"transfer_id"}},
	wireCancelled: {allowed: []string{"operation_id", "task_id", "transfer_id", "direction", "fault"},
		required: []string{"transfer_id"}},
	wireAbort: {allowed: []string{"transfer_id", "direction"},
		required: []string{"transfer_id"}},
	wireAborted: {allowed: []string{"transfer_id", "direction", "fault"},
		required: []string{"transfer_id"}},
	wireBye: {allowed: nil},
}

func (m wireMessage) presentFields() map[string]bool {
	present := map[string]bool{"version": true, "kind": true}
	add := func(name string, ok bool) {
		if ok {
			present[name] = true
		}
	}
	add("build", m.Build != "")
	add("controller_generation", m.ControllerGeneration != "")
	add("agent_generation", m.AgentGeneration != "")
	add("association", m.Association != nil)
	add("operation_id", m.OperationID != "")
	add("task_id", m.TaskID != "")
	add("transfer_id", m.TransferID != "")
	add("direction", m.Direction != "")
	add("tool", m.Tool != "")
	add("arguments", len(m.Arguments) > 0)
	add("block", m.Block != nil)
	add("chunk", m.Chunk != nil)
	add("ack", m.Ack != nil)
	add("upload", m.Upload != nil)
	add("completion", m.Completion != nil)
	add("fault", m.Fault != nil)
	return present
}

func (m wireMessage) validate() error {
	if m.Version != wireVersionNumber {
		return fmt.Errorf("rdpvc: unsupported wire version %d", m.Version)
	}
	spec, ok := wireSpecs[m.Kind]
	if !ok {
		return fmt.Errorf("rdpvc: unknown message kind %q", m.Kind)
	}
	present := m.presentFields()
	allowed := make(map[string]bool, len(spec.allowed)+2)
	allowed["version"], allowed["kind"] = true, true
	for _, name := range spec.allowed {
		allowed[name] = true
	}
	for name := range present {
		if !allowed[name] {
			return fmt.Errorf("rdpvc: %s frame carries a forbidden %q field", m.Kind, name)
		}
	}
	for _, name := range spec.required {
		if !present[name] {
			return fmt.Errorf("rdpvc: %s frame is missing the required %q field", m.Kind, name)
		}
	}
	if len(m.Arguments) > maxWireArgumentBytes {
		return fmt.Errorf("rdpvc: %s arguments are %d bytes, over the %d byte bound", m.Kind, len(m.Arguments), maxWireArgumentBytes)
	}
	if m.Direction != "" && m.Direction != wireResultDirection && m.Direction != wireUploadDirection {
		return fmt.Errorf("rdpvc: unknown transfer direction %q", m.Direction)
	}
	if m.Chunk != nil {
		if err := validateWireChunk(m.Chunk); err != nil {
			return err
		}
	}
	if m.Ack != nil {
		if err := validateWireAck(m.Ack); err != nil {
			return err
		}
	}
	if m.Block != nil {
		if err := validateWireBlock(m.Block); err != nil {
			return err
		}
	}
	if m.Fault != nil && m.Fault.Code == "" {
		return errors.New("rdpvc: a fault carries an empty code")
	}
	if m.Association != nil && m.Association.Principal == "" {
		return errors.New("rdpvc: an association carries an empty principal")
	}
	return nil
}

func validateWireChunk(c *wireChunk) error {
	if c.Offset < 0 {
		return fmt.Errorf("rdpvc: negative chunk offset %d", c.Offset)
	}
	if len(c.Data) > maxWireChunk {
		return fmt.Errorf("rdpvc: decoded chunk is %d bytes, over the %d byte bound", len(c.Data), maxWireChunk)
	}
	if c.SHA256 == "" && len(c.Data) == 0 {
		return nil
	}
	if !validSHA256(c.SHA256) {
		return fmt.Errorf("rdpvc: chunk sha256 %q is not 64 lowercase hex digits", c.SHA256)
	}
	sum := sha256.Sum256(c.Data)
	if sum != hexToSHA256(c.SHA256) {
		return errors.New("rdpvc: chunk sha256 does not match its decoded data")
	}
	return nil
}

func validateWireAck(a *wireAck) error {
	if a.NextOffset < 0 {
		return fmt.Errorf("rdpvc: ack next_offset %d is negative", a.NextOffset)
	}
	if a.CreditChunks > 1 {
		return fmt.Errorf("rdpvc: ack grants %d chunks of credit, but stop-and-wait permits one", a.CreditChunks)
	}
	return nil
}

func validateWireBlock(b *contract.BlockSpec) error {
	if b.Kind != "text" && b.Kind != "image" && b.Kind != "binary" {
		return fmt.Errorf("rdpvc: unknown block kind %q", b.Kind)
	}
	if b.Stream != "stdout" && b.Stream != "stderr" && b.Stream != "result" {
		return fmt.Errorf("rdpvc: unknown block stream %q", b.Stream)
	}
	if b.MIME == "" {
		return errors.New("rdpvc: a block carries an empty MIME")
	}
	if len(b.MIME) > math.MaxUint16 {
		return errors.New("rdpvc: a block MIME is too long")
	}
	if b.SizeBytes < 0 {
		return fmt.Errorf("rdpvc: negative block size %d", b.SizeBytes)
	}
	return nil
}

func validSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' || c >= 'a' && c <= 'f' {
			continue
		}
		return false
	}
	return true
}

func hexToSHA256(s string) (out [32]byte) {
	for i := 0; i < 32; i++ {
		out[i] = hexNibble(s[2*i])<<4 | hexNibble(s[2*i+1])
	}
	return out
}

func hexNibble(c byte) byte {
	if c >= '0' && c <= '9' {
		return c - '0'
	}
	return c - 'a' + 10
}

func sha256Hex(sum [32]byte) string {
	const digits = "0123456789abcdef"
	var out [64]byte
	for i, b := range sum {
		out[2*i] = digits[b>>4]
		out[2*i+1] = digits[b&0x0f]
	}
	return string(out[:])
}

// manifestEntry pairs the declared block with its received seal.
type manifestEntry struct {
	Spec contract.BlockSpec
	Seal contract.BlockSeal
}

// manifestRoot hashes the ordered block records exactly as IF-1 specifies:
// big-endian index, kind byte, big-endian MIME length, MIME bytes, stream byte,
// big-endian final length, then the digest.
func manifestRoot(entries []manifestEntry) [32]byte {
	h := sha256.New()
	var buf [8]byte
	for i, entry := range entries {
		binary.BigEndian.PutUint32(buf[:4], uint32(i))
		_, _ = h.Write(buf[:4])
		_, _ = h.Write([]byte{kindByte(entry.Spec.Kind)})
		binary.BigEndian.PutUint16(buf[:2], uint16(len(entry.Spec.MIME)))
		_, _ = h.Write(buf[:2])
		_, _ = h.Write([]byte(entry.Spec.MIME))
		_, _ = h.Write([]byte{streamByte(entry.Spec.Stream)})
		binary.BigEndian.PutUint64(buf[:8], uint64(entry.Seal.SizeBytes))
		_, _ = h.Write(buf[:8])
		_, _ = h.Write(entry.Seal.SHA256[:])
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func kindByte(k contract.BlockKind) byte {
	switch k {
	case "text":
		return 1
	case "image":
		return 2
	case "binary":
		return 3
	}
	return 0
}

func streamByte(s contract.Stream) byte {
	switch s {
	case "stdout":
		return 1
	case "stderr":
		return 2
	case "result":
		return 3
	}
	return 0
}

// encodeWire serializes one bounded frame. The declared body limit is checked
// before the header is written; an oversized arguments payload is rejected
// before JSON serialization can amplify it.
func encodeWire(msg wireMessage) ([]byte, error) {
	if err := msg.validate(); err != nil {
		return nil, err
	}
	if len(msg.Arguments) > maxWireArgumentBytes {
		return nil, fmt.Errorf("rdpvc: %s arguments exceed the %d byte bound", msg.Kind, maxWireArgumentBytes)
	}
	body, err := json.Marshal(msg)
	if err != nil {
		return nil, fmt.Errorf("encoding a %s frame: %w", msg.Kind, err)
	}
	if len(body) > maxWireBody {
		return nil, fmt.Errorf("rdpvc: %s frame is %d bytes, over the %d byte limit", msg.Kind, len(body), maxWireBody)
	}
	frame := make([]byte, wireHeaderBytes, wireHeaderBytes+len(body))
	binary.LittleEndian.PutUint32(frame, uint32(len(body)))
	return append(frame, body...), nil
}

// wireDecoder is an incremental frame reader. It reads the header, validates
// the declared length in unsigned wide arithmetic before converting or
// allocating, and never appends an unbounded input batch. Coalesced and
// fragmented inputs both yield one bounded message at a time.
type wireDecoder struct {
	header  [wireHeaderBytes]byte
	headerN int
	length  uint64
	body    []byte
	bodyN   int
	queued  []wireMessage
}

func (d *wireDecoder) push(data []byte) error {
	for len(data) > 0 {
		if d.headerN < wireHeaderBytes {
			n := copy(d.header[d.headerN:], data)
			d.headerN += n
			data = data[n:]
			if d.headerN < wireHeaderBytes {
				return nil
			}
			d.length = uint64(binary.LittleEndian.Uint32(d.header[:]))
			if d.length > maxWireBody {
				return fmt.Errorf("rdpvc: frame of %d bytes exceeds the %d byte limit", d.length, maxWireBody)
			}
			if d.length > uint64(maxInt()) {
				return fmt.Errorf("rdpvc: frame of %d bytes exceeds this architecture's capacity", d.length)
			}
			d.body = make([]byte, int(d.length))
			d.bodyN = 0
			if d.length == 0 {
				return errors.New("rdpvc: empty frame body")
			}
		}
		n := copy(d.body[d.bodyN:], data)
		d.bodyN += n
		data = data[n:]
		if d.bodyN == len(d.body) {
			msg, err := decodeWireBody(d.body)
			if err != nil {
				return err
			}
			d.queued = append(d.queued, msg)
			d.headerN = 0
			d.body = nil
			d.bodyN = 0
		}
	}
	return nil
}

func (d *wireDecoder) next() (wireMessage, bool) {
	if len(d.queued) == 0 {
		return wireMessage{}, false
	}
	msg := d.queued[0]
	d.queued[0] = wireMessage{}
	d.queued = d.queued[1:]
	return msg, true
}

// decodeWireBody strictly decodes one complete IF-1 v1 body: duplicate or
// unknown members fail closed, and the kind's allowed/required field table is
// enforced before any state transition.
func decodeWireBody(body []byte) (wireMessage, error) {
	var msg wireMessage
	if err := json.Unmarshal(body, &msg, json.RejectUnknownMembers(true)); err != nil {
		return wireMessage{}, fmt.Errorf("rdpvc: decoding a frame: %w", err)
	}
	if err := msg.validate(); err != nil {
		return wireMessage{}, err
	}
	return msg, nil
}

// wireBodyVersion classifies one framed body without accepting it: a bare
// legacy rpcMessage carries a string "version" (the product version), while an
// IF-1 v1 frame carries a numeric one. Anything else fails closed.
func wireBodyVersion(body []byte) (bool, error) {
	var members map[string]jsontext.Value
	if err := json.Unmarshal(body, &members); err != nil {
		return false, fmt.Errorf("rdpvc: classifying a frame: %w", err)
	}
	raw, ok := members["version"]
	if !ok {
		return false, nil
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return false, errors.New("rdpvc: an empty version member is not a legacy or v1 frame")
	}
	if trimmed[0] == '"' {
		return false, nil
	}
	var version uint16
	if err := json.Unmarshal(raw, &version); err != nil {
		return true, fmt.Errorf("rdpvc: classifying a numeric version: %w", err)
	}
	if version != wireVersionNumber {
		return true, fmt.Errorf("rdpvc: unsupported wire version %d", version)
	}
	return true, nil
}

func maxInt() int64 {
	return int64(^uint(0) >> 1)
}

// wireWriter serializes frames under one lock and records the last write error
// so a failed stream never looks healthy after a partial send.
type wireWriter struct {
	// mu is shared with the legacy writer when both protocols ride one
	// channel; a private fallback keeps standalone users safe.
	mu  *sync.Mutex
	own sync.Mutex
	w   interface{ Write([]byte) (int, error) }
	err error
}

func (w *wireWriter) lock() *sync.Mutex {
	if w.mu != nil {
		return w.mu
	}
	return &w.own
}

func (w *wireWriter) send(msg wireMessage) error {
	frame, err := encodeWire(msg)
	if err != nil {
		return err
	}
	mu := w.lock()
	mu.Lock()
	defer mu.Unlock()
	if w.err != nil {
		return w.err
	}
	if _, err := w.w.Write(frame); err != nil {
		w.err = fmt.Errorf("sending a %s frame: %w", msg.Kind, err)
		return w.err
	}
	return nil
}
