package rdp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unicode/utf8"

	"encoding/json/jsontext"
	json "encoding/json/v2"

	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/toolargs"
)

// This file is the target-side (agent) implementation of the IF-1 RDPVC wire.
// It owns exactly one channel: the private endpoint created for the served
// stream, bounded operation/upload registries and the workers it starts. Every
// path joins its workers before returning.

const (
	defaultMaxAgentOperations = 32
	defaultMaxAgentUploads    = 8
	defaultInlineResultBytes  = 256 << 10
	agentReadBuffer           = 64 << 10
	agentStreamChunk          = 48 << 10 // multiple of three: chunks concatenate as base64
	// defaultTerminalOperationHistory is the floor of the finished-operation
	// history kept for lost-reply status polls. Finished work never occupies
	// the live operation budget.
	defaultTerminalOperationHistory = 64
)

var errWireClosed = errors.New("the rdpvc channel closed")

// wireInlinePayload is the bounded inline_result body. It mirrors the public
// inline alternatives of contract.RDPReply, never an unbounded Content field.
type wireInlinePayload struct {
	Inline  []contract.InlineBlock `json:"inline,omitempty"`
	IsError bool                   `json:"is_error,omitempty"`
}

// wireConfigurePayload is the bound effective policy an agent accepts. It is a
// projection of the same configuration schema; no caller-controlled identity.
type wireConfigurePayload struct {
	Tools []contract.ToolName `json:"tools"`
}

// wireUploadBeginPayload is the staged upload reservation request. Path and
// digest policy are explicit; no association or credential material rides it.
type wireUploadBeginPayload struct {
	Path      string                 `json:"path"`
	SizeBytes int64                  `json:"size_bytes"`
	SHA256    string                 `json:"sha256"`
	Purpose   contract.UploadPurpose `json:"purpose,omitempty"`
}

type agentOperation struct {
	mu         sync.Mutex
	transferID contract.TransferID
	operation  contract.OperationID
	task       contract.TaskID
	tool       contract.ToolName
	source     string
	args       arguments
	started    bool
	done       bool
	terminal   bool
	completion *wireCompletion
	fault      *contract.Fault
	cancel     context.CancelFunc
	canceled   bool
}

// terminalOperation records one finished operation in the bounded history
// that lost-reply status polls can still observe.
type terminalOperation struct {
	key string
	op  *agentOperation
}

// live reports whether the operation still owns target-side work. Finished
// work never consumes the live operation budget.
func (op *agentOperation) live() bool {
	op.mu.Lock()
	defer op.mu.Unlock()
	return !op.terminal && !op.done && op.fault == nil
}

// state reports the public lifecycle state. Cancellation outranks completion:
// a canceled operation must never surface as completed merely because its
// worker also stopped.
func (op *agentOperation) state() string {
	op.mu.Lock()
	defer op.mu.Unlock()
	switch {
	case op.fault != nil:
		return "failed"
	case op.canceled:
		return "cancelled"
	case op.done:
		return "completed"
	case op.started:
		return "running"
	default:
		return "prepared"
	}
}

type agentUpload struct {
	mu        sync.Mutex
	id        contract.TransferID
	path      string
	size      int64
	purpose   contract.UploadPurpose
	binding   contract.PublicBinding
	sha256    [32]byte
	stage     *os.File
	stagePath string
	next      int64
	digest    hash.Hash
	lastSeq   uint64
	lastData  []byte
	lastAck   wireAck
	done      bool
	outcome   contract.CommitOutcome
	state     contract.State
	cleanup   error
	// release gives back the staging reservation exactly once, when the
	// stage stops occupying disk.
	release func()
}

type agentSession struct {
	ctx    context.Context
	cancel context.CancelFunc
	ep     *endpoint
	out    *wireWriter
	build  string

	mu           sync.Mutex
	enabled      map[string]bool
	ops          map[string]*agentOperation
	terminals    []terminalOperation
	uploads      map[contract.TransferID]*agentUpload
	ackWait      map[contract.TransferID]chan wireAck
	completeWait map[contract.TransferID]chan struct{}
	closed       bool
	helloSent    bool
	staging      int64
	wg           sync.WaitGroup
}

func newAgentSession(ctx context.Context, out *wireWriter, build string, ep *endpoint) *agentSession {
	ctx, cancel := context.WithCancel(ctx)
	return &agentSession{
		ctx:          ctx,
		cancel:       cancel,
		ep:           ep,
		out:          out,
		build:        build,
		enabled:      map[string]bool{},
		ops:          map[string]*agentOperation{},
		uploads:      map[contract.TransferID]*agentUpload{},
		ackWait:      map[contract.TransferID]chan wireAck{},
		completeWait: map[contract.TransferID]chan struct{}{},
	}
}

// serveWire runs one served agent channel. It returns only after every worker
// it started has joined and every owned stage has been cleaned or reported.
func serveWire(parent context.Context, conn io.ReadWriter, build string, ep *endpoint) error {
	s := newAgentSession(parent, &wireWriter{w: conn}, build, ep)
	defer s.join()
	if err := s.start(); err != nil {
		return err
	}

	var dec wireDecoder
	buf := make([]byte, agentReadBuffer)
	for {
		if s.ctx.Err() != nil {
			return s.ctx.Err()
		}
		n, err := conn.Read(buf)
		if err != nil {
			if s.ctx.Err() != nil {
				return s.ctx.Err()
			}
			return fmt.Errorf("reading from the controller: %w", err)
		}
		if derr := dec.push(buf[:n]); derr != nil {
			return derr
		}
		for {
			msg, ok := dec.next()
			if !ok {
				break
			}
			if err := s.handle(msg); err != nil {
				if errors.Is(err, errAgentRetired) || errors.Is(err, errWireClosed) {
					return err
				}
				return err
			}
		}
	}
}

// join stops every worker and joins it. Uploaded stages are cleaned only when
// the upload did not commit; the owning receiver reports cleanup failures.
func (s *agentSession) join() {
	s.mu.Lock()
	s.closed = true
	ops := make([]*agentOperation, 0, len(s.ops))
	for _, op := range s.ops {
		ops = append(ops, op)
	}
	uploads := make([]*agentUpload, 0, len(s.uploads))
	for _, up := range s.uploads {
		uploads = append(uploads, up)
	}
	s.mu.Unlock()
	s.cancel()
	for _, op := range ops {
		op.mu.Lock()
		cancel := op.cancel
		op.mu.Unlock()
		if cancel != nil {
			cancel()
		}
	}
	for _, up := range uploads {
		if err := up.cleanupStage(); err != nil {
			logf("cleaning an uncommitted agent upload stage: %v", err)
		}
	}
	s.wg.Wait()
}

// start sends the agent hello for a standalone or already-identified stream.
func (s *agentSession) start() error {
	return s.ensureHello()
}

// ensureHello announces this agent exactly once. A muxed channel sends it on
// the first v1 frame the controller probes with, so a legacy-only controller
// never receives a frame it cannot classify.
func (s *agentSession) ensureHello() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.helloSent {
		return nil
	}
	if err := s.out.send(wireMessage{
		Version:         wireVersionNumber,
		Kind:            wireHello,
		Build:           s.build,
		AgentGeneration: s.ep.binding.AgentGeneration,
	}); err != nil {
		return err
	}
	s.helloSent = true
	return nil
}

func (s *agentSession) handle(msg wireMessage) error {
	if err := s.ensureHello(); err != nil {
		return err
	}
	switch msg.Kind {
	case wireBye:
		return errAgentRetired
	case wireConfigure:
		return s.onConfigure(msg)
	case wirePrepare:
		return s.onPrepare(msg)
	case wireStart:
		return s.onStart(msg)
	case wireAckKind:
		return s.onAck(msg)
	case wireCompleteAck:
		return s.onCompleteAck(msg)
	case wireCancel:
		return s.onCancel(msg)
	case wireUploadBegin:
		return s.onUploadBegin(msg)
	case wireChunkKind:
		return s.onChunk(msg)
	case wireUploadCommit:
		return s.onUploadCommit(msg)
	case wireAbort:
		return s.onAbort(msg)
	case wireStatus:
		return s.onStatus(msg)
	default:
		return fmt.Errorf("rdpvc: a controller may not send %q to an agent", msg.Kind)
	}
}

func (s *agentSession) onConfigure(msg wireMessage) error {
	var policy wireConfigurePayload
	if err := decodeStrict(msg.Arguments, &policy); err != nil {
		return fmt.Errorf("rdpvc: decoding the effective policy: %w", err)
	}
	enabled := map[string]bool{}
	for _, name := range policy.Tools {
		source, ok := contractToSource[name]
		if !ok {
			continue
		}
		if _, ok := handlers[source]; !ok {
			if _, ok := envHandlers[source]; !ok {
				continue
			}
		}
		enabled[source] = true
	}
	s.mu.Lock()
	s.enabled = enabled
	s.mu.Unlock()
	return nil
}

// agentArguments binds the inbound tool arguments to this channel's endpoint.
// The association is owned by the channel, so a payload selector is replaced,
// never trusted: an inbound frame cannot choose another endpoint.
func agentArguments(raw jsontext.Value, ep *endpoint) ([]byte, error) {
	if len(raw) == 0 || string(raw) == "null" {
		raw = jsontext.Value("{}")
	}
	var values map[string]any
	if err := json.Unmarshal(raw, &values, json.RejectUnknownMembers(true)); err != nil {
		return nil, err
	}
	delete(values, "local_target_ref")
	values["connection_id"] = string(ep.binding.ConnectionID)
	return json.Marshal(values)
}

func (s *agentSession) toolEnabled(source string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.enabled[source]
}

func (s *agentSession) onPrepare(msg wireMessage) error {
	if msg.Direction != wireResultDirection {
		return s.fault(msg, "invalid_argument", "a prepare frame must declare the result direction")
	}
	source, ok := contractToSource[msg.Tool]
	if !ok {
		return s.fault(msg, "not_found", "unknown tool: "+string(msg.Tool))
	}
	if !s.toolEnabled(source) {
		return s.fault(msg, "not_found", string(msg.Tool)+" is not enabled on this agent")
	}
	payload, err := agentArguments(msg.Arguments, s.ep)
	if err != nil {
		return s.fault(msg, "invalid_argument", "Invalid arguments: "+err.Error())
	}
	typed, err := toolargs.DecodeRDP(msg.Tool, payload, s.ep.svc.opts.Limits)
	if err != nil {
		return s.fault(msg, "invalid_argument", "Invalid arguments: "+err.Error())
	}
	args, err := typedArguments(typed)
	if err != nil {
		return s.fault(msg, "invalid_argument", err.Error())
	}
	key := string(msg.OperationID)
	s.mu.Lock()
	if existing, ok := s.ops[key]; ok {
		s.mu.Unlock()
		existing.mu.Lock()
		same := existing.tool == msg.Tool && existing.transferID == msg.TransferID && existing.task == msg.TaskID
		existing.mu.Unlock()
		if !same {
			return s.fault(msg, "invalid_argument", "an operation with this id is already prepared differently")
		}
		return s.replyPrepared(msg)
	}
	if s.liveOperationsLocked() >= s.maxOperations() {
		s.mu.Unlock()
		return s.fault(msg, "queue_full", "the agent operation budget is full")
	}
	s.ops[key] = &agentOperation{
		transferID: msg.TransferID,
		operation:  msg.OperationID,
		task:       msg.TaskID,
		tool:       msg.Tool,
		source:     source,
		args:       args,
	}
	s.mu.Unlock()
	return s.replyPrepared(msg)
}

func (s *agentSession) replyPrepared(msg wireMessage) error {
	return s.out.send(wireMessage{
		Version:     wireVersionNumber,
		Kind:        wirePrepared,
		OperationID: msg.OperationID,
		TaskID:      msg.TaskID,
		TransferID:  msg.TransferID,
		Direction:   wireResultDirection,
	})
}

func (s *agentSession) onStart(msg wireMessage) error {
	s.mu.Lock()
	op := s.ops[string(msg.OperationID)]
	s.mu.Unlock()
	if op == nil {
		return s.fault(msg, "not_found", "the operation was not prepared on this agent")
	}
	op.mu.Lock()
	if op.started {
		op.mu.Unlock()
		return s.out.send(wireMessage{
			Version:     wireVersionNumber,
			Kind:        wireStarted,
			OperationID: msg.OperationID,
			TaskID:      msg.TaskID,
			TransferID:  msg.TransferID,
		})
	}
	op.started = true
	ctx, cancel := context.WithCancel(s.ctx)
	timeout := toolTimeout(s.ep.svc.opts.Limits, op.source)
	if timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, timeout)
	}
	op.cancel = cancel
	op.mu.Unlock()

	if err := s.out.send(wireMessage{
		Version:     wireVersionNumber,
		Kind:        wireStarted,
		OperationID: msg.OperationID,
		TaskID:      msg.TaskID,
		TransferID:  msg.TransferID,
	}); err != nil {
		cancel()
		return err
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer cancel()
		s.runOperation(ctx, op)
	}()
	return nil
}

func (s *agentSession) runOperation(ctx context.Context, op *agentOperation) {
	if op.source == "FileRead" || op.source == "FileDownload" {
		s.streamFileOperation(ctx, op)
		return
	}
	// This agent serves a legacy RPC channel; the controller already gated the
	// operation before dispatching it, so the served registry has no Call.
	result, _, err := s.ep.invoke(ctx, nil, op.tool, op.source, op.args, 0)
	if err != nil {
		switch {
		case errors.Is(err, context.DeadlineExceeded):
			s.failOperation(op, "deadline_exceeded", boundedText(err.Error()))
			return
		case errors.Is(err, context.Canceled):
			s.cancelOperation(ctx, op)
			return
		}
		// A tool-level failure is a result, not a protocol fault. The legacy
		// agent answers with an IsError result, so the v1 path keeps the same
		// shape instead of inventing a fault code the closed set lacks.
		result = toolResult{IsError: true, Content: []contentBlock{{Type: "text", Text: boundedText(err.Error())}}}
	}
	payload := wireInlinePayload{IsError: result.IsError}
	for _, block := range result.Content {
		inline := contract.InlineBlock{Text: block.Text, Data: block.Data, MIME: block.MIME}
		if block.Type == "image" {
			inline.Kind = "image"
		} else {
			inline.Kind = "text"
			if inline.MIME == "" {
				inline.MIME = "text/plain"
			}
		}
		payload.Inline = append(payload.Inline, inline)
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		s.failOperation(op, "integrity_failed", err.Error())
		return
	}
	if int64(len(encoded)) <= s.inlineBound() {
		s.mu.Lock()
		closed := s.closed
		s.mu.Unlock()
		if closed {
			return
		}
		if err := s.out.send(wireMessage{
			Version:     wireVersionNumber,
			Kind:        wireInlineResult,
			OperationID: op.operation,
			TaskID:      op.task,
			TransferID:  op.transferID,
			Arguments:   jsontext.Value(encoded),
		}); err != nil {
			return
		}
		op.mu.Lock()
		op.done = true
		op.mu.Unlock()
		s.recordTerminal(op)
		return
	}
	// The inline alternative is bounded. The same bytes still stream as
	// ordered result blocks instead of failing production the legacy frame
	// could carry: representation, MIME and block order are preserved.
	s.streamResultBlocks(ctx, op, result.Content)
}

func (s *agentSession) failOperation(op *agentOperation, code contract.ErrorCode, message string) {
	fault := &contract.Fault{Code: code, Message: message}
	op.mu.Lock()
	op.done = true
	op.fault = fault
	op.mu.Unlock()
	s.recordTerminal(op)
	if err := s.out.send(wireMessage{
		Version:     wireVersionNumber,
		Kind:        wireInlineResult,
		OperationID: op.operation,
		TaskID:      op.task,
		TransferID:  op.transferID,
		Fault:       fault,
	}); err != nil {
		logf("reporting an agent failure: %v", err)
	}
}

// streamResultBlocks carries an oversized produced result as ordered blocks.
// Each block is declared, streamed and acknowledged before the next begins.
func (s *agentSession) streamResultBlocks(ctx context.Context, op *agentOperation, blocks []contentBlock) {
	var sequence uint64
	entries := make([]manifestEntry, 0, len(blocks))
	for i, block := range blocks {
		spec := contract.BlockSpec{Index: uint32(i), Stream: "result", SizeKnown: true}
		var data []byte
		if block.Type == "image" {
			spec.Kind = "image"
			spec.MIME = block.MIME
			if spec.MIME == "" {
				spec.MIME = "application/octet-stream"
			}
			data = block.Data
		} else {
			spec.Kind = "text"
			spec.MIME = block.MIME
			if spec.MIME == "" {
				spec.MIME = "text/plain"
			}
			data = []byte(block.Text)
		}
		spec.SizeBytes = int64(len(data))
		seal, ok := s.sendBlockStream(ctx, op, spec, bytes.NewReader(data), nil, nil, &sequence)
		if !ok {
			return
		}
		entries = append(entries, manifestEntry{Spec: spec, Seal: seal})
	}
	s.finishResult(ctx, op, entries)
}

// streamFileOperation streams FileRead or FileDownload as one ordered text
// block. It never reads the whole file into memory: file content is read in
// bounded chunks, encoded incrementally and acknowledged stop-and-wait.
func (s *agentSession) streamFileOperation(ctx context.Context, op *agentOperation) {
	path := op.args.stringOr("path", "")
	f, err := os.Open(path)
	if err != nil {
		s.failOperation(op, "not_found", err.Error())
		return
	}
	defer func() {
		if err := f.Close(); err != nil {
			logf("closing a streamed file: %v", err)
		}
	}()
	info, err := f.Stat()
	if err != nil {
		s.failOperation(op, "not_found", err.Error())
		return
	}
	if info.IsDir() {
		s.failOperation(op, "invalid_argument", path+" is a directory")
		return
	}

	spec := contract.BlockSpec{Index: 0, Kind: "text", Stream: "result", MIME: "text/plain"}
	var (
		reader         io.Reader = f
		prefix, suffix []byte
	)
	switch op.source {
	case "FileRead":
		if op.args.stringOr("encoding", "utf-8") == "binary" {
			spec.SizeKnown = true
			spec.SizeBytes = int64(base64.StdEncoding.EncodedLen(int(info.Size())))
			reader = base64StreamReader(f)
		} else {
			reader = newTextCappedReader(f, maxTextRead)
			if info.Size() > maxTextRead {
				suffix = []byte("\n\n[... truncated at 100KB]")
			}
		}
	case "FileDownload":
		prefix = []byte(fmt.Sprintf("base64:%dbytes:", info.Size()))
		spec.SizeKnown = true
		spec.SizeBytes = int64(len(prefix)) + int64(base64.StdEncoding.EncodedLen(int(info.Size())))
		reader = base64StreamReader(f)
	}

	var sequence uint64
	seal, ok := s.sendBlockStream(ctx, op, spec, reader, prefix, suffix, &sequence)
	if !ok {
		return
	}
	s.finishResult(ctx, op, []manifestEntry{{Spec: spec, Seal: seal}})
}

// sendBlockStream declares one block, streams prefix+reader+suffix in
// acknowledged chunks and returns its seal. The sequence continues across the
// blocks of one transfer, so a retransmitted ACK can never match a new chunk.
func (s *agentSession) sendBlockStream(ctx context.Context, op *agentOperation, spec contract.BlockSpec,
	reader io.Reader, prefix, suffix []byte, sequence *uint64) (contract.BlockSeal, bool) {
	if err := s.out.send(wireMessage{
		Version:    wireVersionNumber,
		Kind:       wireBlockBegin,
		TransferID: op.transferID,
		Direction:  wireResultDirection,
		Block:      &spec,
	}); err != nil {
		return contract.BlockSeal{}, false
	}
	digest := sha256.New()
	var offset int64
	sendChunk := func(data []byte) bool {
		if len(data) == 0 {
			return true
		}
		sum := sha256.Sum256(data)
		chunk := &wireChunk{
			Sequence: *sequence,
			Block:    spec.Index,
			Offset:   offset,
			Data:     data,
			SHA256:   sha256Hex(sum),
		}
		ack, err := s.waitAck(ctx, op.transferID, *sequence, func() error {
			return s.out.send(wireMessage{
				Version:    wireVersionNumber,
				Kind:       wireChunkKind,
				TransferID: op.transferID,
				Direction:  wireResultDirection,
				Chunk:      chunk,
			})
		})
		if err != nil {
			return false
		}
		if ack.NextOffset != offset+int64(len(data)) {
			logf("rdpvc: controller acknowledged offset %d, expected %d", ack.NextOffset, offset+int64(len(data)))
			return false
		}
		_, _ = digest.Write(data)
		offset += int64(len(data))
		*sequence++
		return true
	}

	if !sendChunk(prefix) {
		s.abortStream(ctx, op)
		return contract.BlockSeal{}, false
	}
	buf := make([]byte, agentStreamChunk)
	for {
		if ctx.Err() != nil {
			s.cancelOperation(ctx, op)
			return contract.BlockSeal{}, false
		}
		n, readErr := io.ReadFull(reader, buf)
		if n > 0 {
			if !sendChunk(buf[:n]) {
				s.abortStream(ctx, op)
				return contract.BlockSeal{}, false
			}
		}
		if readErr == io.EOF || readErr == io.ErrUnexpectedEOF {
			break
		}
		if readErr != nil {
			s.failOperation(op, "integrity_failed", readErr.Error())
			return contract.BlockSeal{}, false
		}
	}
	if !sendChunk(suffix) {
		s.abortStream(ctx, op)
		return contract.BlockSeal{}, false
	}
	return contract.BlockSeal{Index: spec.Index, SizeBytes: offset, SHA256: sum32(digest)}, true
}

// abortStream distinguishes a caller cancel from a transport stop: only a
// live context reports a transfer failure the controller can read.
func (s *agentSession) abortStream(ctx context.Context, op *agentOperation) {
	if ctx.Err() != nil {
		s.cancelOperation(ctx, op)
		return
	}
	s.failOperation(op, "connection_lost", "the controller stopped acknowledging result chunks")
}

// finishResult sends the terminal completion for the accepted blocks and
// waits for the controller's acknowledgement before reporting the work done.
func (s *agentSession) finishResult(ctx context.Context, op *agentOperation, entries []manifestEntry) {
	completion := wireCompletion{
		State:          "completed",
		Integrity:      "verified",
		ManifestSHA256: sha256Hex(manifestRoot(entries)),
	}
	for _, entry := range entries {
		completion.Blocks = append(completion.Blocks, wireBlockSeal{
			Index: entry.Seal.Index, SizeBytes: entry.Seal.SizeBytes, SHA256: sha256Hex(entry.Seal.SHA256),
		})
	}
	waitCtx, cancel := context.WithTimeout(s.ctx, 30*time.Second)
	defer cancel()
	if err := s.waitCompleteAck(waitCtx, op.transferID, func() error {
		return s.out.send(wireMessage{
			Version:    wireVersionNumber,
			Kind:       wireComplete,
			TransferID: op.transferID,
			Direction:  wireResultDirection,
			Completion: &completion,
		})
	}); err != nil {
		logf("rdpvc: waiting for the controller's completion acknowledgement: %v", err)
		// The worker is over even when the final acknowledgement was lost;
		// the record is historical, not live work.
		s.recordTerminal(op)
		return
	}
	op.mu.Lock()
	op.done = true
	op.completion = &completion
	op.mu.Unlock()
	s.recordTerminal(op)
}

func (s *agentSession) cancelOperation(ctx context.Context, op *agentOperation) {
	if ctx.Err() == nil {
		return
	}
	op.mu.Lock()
	op.done = true
	op.canceled = true
	op.mu.Unlock()
	s.recordTerminal(op)
}

func sum32(h hash.Hash) (out [32]byte) {
	copy(out[:], h.Sum(nil))
	return out
}

// textCappedReader streams valid UTF-8 text, replacing invalid sequences with
// U+FFFD, and stops after maxTextRead bytes. The 100 KB cap is the preserved
// upstream text presentation cap.
type textCappedReader struct {
	br        *bufio.Reader
	remaining int
	stopped   bool
}

func newTextCappedReader(r io.Reader, maxTextRead int) *textCappedReader {
	return &textCappedReader{br: bufio.NewReaderSize(r, 32<<10), remaining: maxTextRead}
}

func (t *textCappedReader) Read(p []byte) (int, error) {
	if t.stopped {
		return 0, io.EOF
	}
	var out []byte
	for len(out) < len(p) {
		runeValue, size, err := t.br.ReadRune()
		if err != nil {
			t.stopped = true
			if len(out) > 0 {
				break
			}
			return 0, err
		}
		if runeValue == utf8.RuneError && size == 1 {
			runeValue = utf8.RuneError
		}
		encoded := []byte(string(runeValue))
		if len(encoded) > t.remaining {
			t.stopped = true
			break
		}
		out = append(out, encoded...)
		t.remaining -= len(encoded)
		if t.remaining == 0 {
			t.stopped = true
			break
		}
	}
	return copy(p, out), nil
}

// base64StreamReader encodes an underlying stream in chunks whose sizes are
// multiples of three bytes, so decoded windows never span a base64 boundary.
func base64StreamReader(r io.Reader) io.Reader {
	pr, pw := io.Pipe()
	go func() {
		defer func() { _ = pw.Close() }()
		buf := make([]byte, agentStreamChunk)
		encoder := base64.NewEncoder(base64.StdEncoding, pw)
		for {
			n, err := r.Read(buf)
			if n > 0 {
				if _, werr := encoder.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err == io.EOF {
				_ = encoder.Close()
				return
			}
			if err != nil {
				_ = encoder.Close()
				return
			}
		}
	}()
	return bufio.NewReaderSize(pr, agentStreamChunk)
}

func (s *agentSession) waitAck(ctx context.Context, id contract.TransferID, sequence uint64, send func() error) (wireAck, error) {
	ch := make(chan wireAck, 1)
	s.mu.Lock()
	s.ackWait[id] = ch
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.ackWait, id)
		s.mu.Unlock()
	}()
	if err := send(); err != nil {
		return wireAck{}, err
	}
	for {
		select {
		case <-ctx.Done():
			return wireAck{}, ctx.Err()
		case ack := <-ch:
			if ack.Sequence != sequence {
				continue
			}
			return ack, nil
		}
	}
}

func (s *agentSession) waitCompleteAck(ctx context.Context, id contract.TransferID, send func() error) error {
	ch := make(chan struct{}, 1)
	s.mu.Lock()
	s.completeWait[id] = ch
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.completeWait, id)
		s.mu.Unlock()
	}()
	if err := send(); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-ch:
		return nil
	}
}

func (s *agentSession) onCompleteAck(msg wireMessage) error {
	s.mu.Lock()
	ch := s.completeWait[msg.TransferID]
	s.mu.Unlock()
	if ch != nil {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	return nil
}

func (s *agentSession) onAck(msg wireMessage) error {
	if msg.Direction != wireResultDirection && msg.Direction != wireUploadDirection {
		return s.fault(msg, "invalid_argument", "an ack must declare a direction")
	}
	if msg.Direction == wireUploadDirection {
		return nil // uploads are acknowledged by the agent, not the controller
	}
	s.mu.Lock()
	ch := s.ackWait[msg.TransferID]
	s.mu.Unlock()
	if ch == nil {
		return nil
	}
	select {
	case ch <- *msg.Ack:
	default:
	}
	return nil
}

func (s *agentSession) onCancel(msg wireMessage) error {
	s.mu.Lock()
	op := s.ops[string(msg.OperationID)]
	s.mu.Unlock()
	if op != nil {
		op.mu.Lock()
		cancel := op.cancel
		op.canceled = true
		neverStarted := !op.started
		op.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		if neverStarted {
			// No worker will ever record this operation: a cancelled prepare
			// is history, not live budget.
			s.recordTerminal(op)
		}
	}
	return s.out.send(wireMessage{
		Version:     wireVersionNumber,
		Kind:        wireCancelled,
		OperationID: msg.OperationID,
		TaskID:      msg.TaskID,
		TransferID:  msg.TransferID,
		Direction:   wireResultDirection,
	})
}

func (s *agentSession) onStatus(msg wireMessage) error {
	if msg.Direction == wireUploadDirection {
		s.mu.Lock()
		up := s.uploads[msg.TransferID]
		s.mu.Unlock()
		if up == nil {
			return s.fault(msg, "not_found", "the upload is not prepared on this agent")
		}
		return s.out.send(wireMessage{
			Version:    wireVersionNumber,
			Kind:       wireStatusResult,
			TransferID: msg.TransferID,
			Direction:  wireUploadDirection,
			Upload:     up.info(),
		})
	}
	var op *agentOperation
	s.mu.Lock()
	for _, candidate := range s.ops {
		if candidate.transferID == msg.TransferID {
			op = candidate
			break
		}
	}
	s.mu.Unlock()
	if op == nil {
		return s.fault(msg, "not_found", "the operation is not prepared on this agent")
	}
	state := op.state()
	payload, _ := json.Marshal(struct {
		State string `json:"state"`
	}{State: state})
	return s.out.send(wireMessage{
		Version:    wireVersionNumber,
		Kind:       wireStatusResult,
		TransferID: msg.TransferID,
		Direction:  wireResultDirection,
		Arguments:  payload,
	})
}

// reserveStaging accounts one upload's declared bytes against the bounded
// staging budget before anything is created on disk. The reservation is held
// until the stage commits, aborts or is cleaned, so concurrent uploads cannot
// overrun the configured total.
func (s *agentSession) reserveStaging(size int64) error {
	limit := s.ep.svc.opts.Limits.Input.MaxStagingBytes
	if limit <= 0 {
		limit = 1 << 30
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if size < 0 || s.staging+size > limit {
		return fmt.Errorf("the staging budget is %d bytes and %d of them are already reserved", limit, s.staging)
	}
	s.staging += size
	return nil
}

func (s *agentSession) releaseStaging(size int64) {
	s.mu.Lock()
	s.staging -= size
	s.mu.Unlock()
}

func (s *agentSession) onUploadBegin(msg wireMessage) error {
	if msg.Direction != wireUploadDirection {
		return s.fault(msg, "invalid_argument", "upload_begin must declare the upload direction")
	}
	var begin wireUploadBeginPayload
	if err := decodeStrict(msg.Arguments, &begin); err != nil {
		return s.fault(msg, "invalid_argument", err.Error())
	}
	if begin.Purpose != purposeRDPFile {
		return s.fault(msg, "invalid_argument", fmt.Sprintf("the upload purpose %q is not the rdp_file contract value", begin.Purpose))
	}
	limits := s.ep.svc.opts.Limits
	maxBytes := limits.Input.MaxUploadBytes
	if maxBytes <= 0 {
		maxBytes = 64 << 20
	}
	if begin.SizeBytes < 0 || begin.SizeBytes > maxBytes {
		return s.fault(msg, "request_too_large", fmt.Sprintf("declared size %d exceeds the %d byte upload bound", begin.SizeBytes, maxBytes))
	}
	if begin.Path == "" {
		return s.fault(msg, "invalid_argument", "a destination path is required")
	}
	if !validSHA256(begin.SHA256) {
		return s.fault(msg, "invalid_argument", "a declared sha256 must be 64 lowercase hex digits")
	}
	declared := hexToSHA256(begin.SHA256)
	s.mu.Lock()
	if existing, exists := s.uploads[msg.TransferID]; exists {
		s.mu.Unlock()
		if existing.path == begin.Path && existing.size == begin.SizeBytes && existing.sha256 == declared {
			return s.out.send(wireMessage{
				Version:    wireVersionNumber,
				Kind:       wireUploadReady,
				TransferID: msg.TransferID,
				Direction:  wireUploadDirection,
				Upload:     existing.info(),
			})
		}
		return s.fault(msg, "invalid_argument", "an upload with this id is already reserved differently")
	}
	if len(s.uploads) >= s.maxUploads() {
		s.mu.Unlock()
		return s.fault(msg, "staging_full", "the agent upload budget is full")
	}
	s.mu.Unlock()

	if err := s.reserveStaging(begin.SizeBytes); err != nil {
		return s.fault(msg, "staging_full", err.Error())
	}
	stage, stagePath, err := stageUpload(begin.Path, msg.TransferID)
	if err != nil {
		s.releaseStaging(begin.SizeBytes)
		return s.fault(msg, "invalid_argument", err.Error())
	}
	size := begin.SizeBytes
	up := &agentUpload{
		id:        msg.TransferID,
		path:      begin.Path,
		size:      size,
		purpose:   begin.Purpose,
		binding:   publicBinding(s.ep.binding),
		sha256:    declared,
		stage:     stage,
		stagePath: stagePath,
		digest:    sha256.New(),
		state:     "receiving",
		release:   func() { s.releaseStaging(size) },
	}
	s.mu.Lock()
	s.uploads[msg.TransferID] = up
	s.mu.Unlock()
	return s.out.send(wireMessage{
		Version:    wireVersionNumber,
		Kind:       wireUploadReady,
		TransferID: msg.TransferID,
		Direction:  wireUploadDirection,
		Upload:     up.info(),
	})
}

func stageUpload(dest string, id contract.TransferID) (*os.File, string, error) {
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, "", fmt.Errorf("preparing %s: %w", dir, err)
	}
	stagePath := filepath.Join(dir, ".sallyport-upload-"+string(id))
	stage, err := os.OpenFile(stagePath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, "", fmt.Errorf("reserving the upload stage: %w", err)
	}
	return stage, stagePath, nil
}

func (s *agentSession) onChunk(msg wireMessage) error {
	if msg.Direction == wireResultDirection {
		return s.fault(msg, "invalid_argument", "an agent does not receive result chunks")
	}
	if msg.Direction != wireUploadDirection {
		return s.fault(msg, "invalid_argument", "a chunk must declare its direction")
	}
	s.mu.Lock()
	up := s.uploads[msg.TransferID]
	s.mu.Unlock()
	if up == nil {
		return s.fault(msg, "not_found", "the upload is not prepared on this agent")
	}
	ack, err := up.accept(*msg.Chunk)
	if err != nil {
		return s.fault(msg, "invalid_argument", err.Error())
	}
	return s.out.send(wireMessage{
		Version:    wireVersionNumber,
		Kind:       wireAckKind,
		TransferID: msg.TransferID,
		Direction:  wireUploadDirection,
		Ack:        &ack,
	})
}

func (s *agentSession) onUploadCommit(msg wireMessage) error {
	if msg.Direction != wireUploadDirection {
		return s.fault(msg, "invalid_argument", "upload_commit must declare the upload direction")
	}
	s.mu.Lock()
	up := s.uploads[msg.TransferID]
	s.mu.Unlock()
	if up == nil {
		return s.fault(msg, "not_found", "the upload is not prepared on this agent")
	}
	info, code, err := up.commit()
	if err != nil {
		return s.out.send(wireMessage{
			Version:    wireVersionNumber,
			Kind:       wireUploadCommitd,
			TransferID: msg.TransferID,
			Direction:  wireUploadDirection,
			Upload:     info,
			Fault:      &contract.Fault{Code: code, Message: boundedText(err.Error())},
		})
	}
	return s.out.send(wireMessage{
		Version:    wireVersionNumber,
		Kind:       wireUploadCommitd,
		TransferID: msg.TransferID,
		Direction:  wireUploadDirection,
		Upload:     info,
	})
}

func (s *agentSession) onAbort(msg wireMessage) error {
	s.mu.Lock()
	up := s.uploads[msg.TransferID]
	s.mu.Unlock()
	var fault *contract.Fault
	if up != nil {
		if err := up.abort(); err != nil {
			fault = &contract.Fault{Code: "cleanup_failed", Message: boundedText(err.Error())}
		}
		s.mu.Lock()
		delete(s.uploads, msg.TransferID)
		s.mu.Unlock()
	}
	return s.out.send(wireMessage{
		Version:    wireVersionNumber,
		Kind:       wireAborted,
		TransferID: msg.TransferID,
		Direction:  msg.Direction,
		Fault:      fault,
	})
}

func (s *agentSession) fault(msg wireMessage, code contract.ErrorCode, message string) error {
	reply := wireMessage{
		Version:    wireVersionNumber,
		TransferID: msg.TransferID,
		Fault:      &contract.Fault{Code: code, Message: boundedText(message)},
	}
	switch msg.Kind {
	case wirePrepare:
		reply.Kind = wirePrepared
		reply.OperationID, reply.TaskID, reply.Direction = msg.OperationID, msg.TaskID, wireResultDirection
	case wireStart:
		reply.Kind = wireStarted
		reply.OperationID, reply.TaskID = msg.OperationID, msg.TaskID
	case wireUploadBegin:
		reply.Kind = wireUploadReady
		reply.Direction = wireUploadDirection
	case wireUploadCommit:
		reply.Kind = wireUploadCommitd
		reply.Direction = wireUploadDirection
	case wireStatus:
		reply.Kind = wireStatusResult
		reply.OperationID, reply.TaskID, reply.Direction = msg.OperationID, msg.TaskID, msg.Direction
	default:
		reply.Kind = wirePrepared
		reply.OperationID, reply.TaskID, reply.Direction = msg.OperationID, msg.TaskID, wireResultDirection
	}
	return s.out.send(reply)
}

func (s *agentSession) maxOperations() int {
	limit := int(s.ep.svc.opts.Limits.RDP.MaxOperations)
	if limit <= 0 {
		limit = defaultMaxAgentOperations
	}
	return limit
}

// maxTerminalOperations bounds the finished-operation history kept for
// lost-reply status polls. The bound scales with the live budget and never
// drops below the default. It is derived from configuration, not a new knob.
func (s *agentSession) maxTerminalOperations() int {
	return max(4*s.maxOperations(), defaultTerminalOperationHistory)
}

// liveOperationsLocked counts operations that can still make progress. The
// caller holds s.mu; each operation's own lock guards its lifecycle flags.
func (s *agentSession) liveOperationsLocked() int {
	live := 0
	for _, op := range s.ops {
		if op.live() {
			live++
		}
	}
	return live
}

// recordTerminal moves one finished operation into the bounded history kept
// so a lost control reply can still be recovered by status. Live work is
// never recorded or evicted; only the oldest finished record beyond the
// history bound is dropped.
func (s *agentSession) recordTerminal(op *agentOperation) {
	s.mu.Lock()
	defer s.mu.Unlock()
	op.mu.Lock()
	if op.terminal {
		op.mu.Unlock()
		return
	}
	op.terminal = true
	op.mu.Unlock()
	s.terminals = append(s.terminals, terminalOperation{key: string(op.operation), op: op})
	for len(s.terminals) > s.maxTerminalOperations() {
		oldest := s.terminals[0]
		s.terminals = s.terminals[1:]
		if current, ok := s.ops[oldest.key]; ok && current == oldest.op {
			delete(s.ops, oldest.key)
		}
	}
}

func (s *agentSession) maxUploads() int {
	limit := int(s.ep.svc.opts.Limits.Input.MaxUploads)
	if limit <= 0 {
		limit = defaultMaxAgentUploads
	}
	return limit
}

func (s *agentSession) inlineBound() int64 {
	limit := s.ep.svc.opts.Limits.RDP.InlineResultBytes
	if limit <= 0 {
		limit = defaultInlineResultBytes
	}
	return limit
}

func boundedText(s string) string {
	const maxText = 4 << 10
	if len(s) <= maxText {
		return s
	}
	return s[:maxText] + "…"
}

func decodeStrict(raw jsontext.Value, out any) error {
	if len(raw) == 0 {
		return errors.New("the payload is empty")
	}
	return json.Unmarshal(raw, out, json.RejectUnknownMembers(true))
}

func (u *agentUpload) info() *contract.UploadInfo {
	u.mu.Lock()
	defer u.mu.Unlock()
	return &contract.UploadInfo{
		ID:            contract.UploadID(u.id),
		Purpose:       u.purpose,
		SizeBytes:     u.size,
		AcceptedBytes: u.next,
		NextOffset:    u.next,
		ChunkBytes:    agentStreamChunk,
		State:         u.state,
		Outcome:       u.outcome,
	}
}

func (u *agentUpload) accept(chunk wireChunk) (wireAck, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.done {
		return wireAck{}, errors.New("the upload is already committed")
	}
	if int64(len(chunk.Data)) > maxWireChunk {
		return wireAck{}, errors.New("the chunk exceeds the decoded bound")
	}
	if chunk.Offset < u.next {
		// A retransmission after a lost ACK: acknowledge exactly what was
		// already accepted, never append twice.
		if chunk.Offset == u.next-int64(len(chunk.Data)) && chunk.Sequence == u.lastSeq {
			return u.lastAck, nil
		}
		return wireAck{}, fmt.Errorf("chunk offset %d is behind accepted offset %d", chunk.Offset, u.next)
	}
	if chunk.Offset != u.next {
		return wireAck{}, fmt.Errorf("chunk offset %d does not continue at %d", chunk.Offset, u.next)
	}
	if u.next+int64(len(chunk.Data)) > u.size {
		return wireAck{}, errors.New("the chunk exceeds the declared upload size")
	}
	if _, err := u.stage.Write(chunk.Data); err != nil {
		return wireAck{}, fmt.Errorf("writing the upload stage: %w", err)
	}
	if _, err := u.digest.Write(chunk.Data); err != nil {
		return wireAck{}, err
	}
	u.next += int64(len(chunk.Data))
	u.lastSeq = chunk.Sequence
	u.lastData = append(u.lastData[:0], chunk.Data...)
	ack := wireAck{Sequence: chunk.Sequence, NextOffset: u.next, CreditChunks: 1}
	u.lastAck = ack
	return ack, nil
}

func (u *agentUpload) commit() (*contract.UploadInfo, contract.ErrorCode, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.done {
		info := u.infoLocked()
		if u.outcome == "committed" {
			return info, "", nil
		}
		return info, "invalid_argument", errors.New("the upload already failed")
	}
	// Every rejection carries the closest code of the closed public fault set;
	// fault messages are canonicalized at the boundary, so the code is the
	// only durable detail a controller can act on.
	fail := func(code contract.ErrorCode, err error) (*contract.UploadInfo, contract.ErrorCode, error) {
		u.state, u.outcome = "failed", "failed"
		// A rejected stage never becomes the destination; it is removed and
		// its reservation returned before the failure is reported.
		_ = u.cleanupStageLocked()
		return u.infoLocked(), code, err
	}
	if u.next != u.size {
		return fail("integrity_failed", fmt.Errorf("accepted %d of %d declared bytes", u.next, u.size))
	}
	sum := sum32(u.digest)
	if sum != u.sha256 {
		return fail("integrity_failed", errors.New("the staged digest does not match the declared digest"))
	}
	if err := u.stage.Sync(); err != nil {
		return fail("cleanup_failed", fmt.Errorf("syncing the upload stage: %w", err))
	}
	if err := u.stage.Close(); err != nil {
		return fail("cleanup_failed", fmt.Errorf("closing the upload stage: %w", err))
	}
	u.stage = nil
	if err := os.Rename(u.stagePath, u.path); err != nil {
		return fail("cleanup_failed", fmt.Errorf("committing the upload: %w", err))
	}
	u.stagePath = ""
	u.done = true
	u.state, u.outcome = "completed", "committed"
	u.releaseStagingLocked()
	return u.infoLocked(), "", nil
}

func (u *agentUpload) infoLocked() *contract.UploadInfo {
	return &contract.UploadInfo{
		ID:            contract.UploadID(u.id),
		Binding:       u.binding,
		Purpose:       u.purpose,
		SizeBytes:     u.size,
		AcceptedBytes: u.next,
		NextOffset:    u.next,
		ChunkBytes:    agentStreamChunk,
		State:         u.state,
		Outcome:       u.outcome,
	}
}

func (u *agentUpload) abort() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.done {
		return nil
	}
	u.state, u.outcome = "cancelled", "not_attempted"
	return u.cleanupStageLocked()
}

func (u *agentUpload) cleanupStage() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.done {
		return nil
	}
	return u.cleanupStageLocked()
}

func (u *agentUpload) cleanupStageLocked() error {
	var errs []error
	if u.stage != nil {
		errs = append(errs, u.stage.Close())
		u.stage = nil
	}
	if u.stagePath != "" {
		if err := os.Remove(u.stagePath); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
			u.cleanup = err
		}
		u.stagePath = ""
	}
	u.releaseStagingLocked()
	return errors.Join(errs...)
}

// releaseStagingLocked gives back the reservation once the stage is gone.
func (u *agentUpload) releaseStagingLocked() {
	if u.release != nil {
		u.release()
		u.release = nil
	}
}
