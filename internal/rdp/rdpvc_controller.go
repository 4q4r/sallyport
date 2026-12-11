package rdp

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"sync"
	"time"

	"encoding/json/jsontext"
	json "encoding/json/v2"

	"github.com/4q4r/sallyport/internal/contract"
)

// This file is the controller side of the IF-1 RDPVC wire. It owns no socket:
// the transport feeds decoded frames to dispatch and sends encoded frames
// through the writer. Every inbound frame is routed to exactly one pending
// call; a managed call is prepared and started once and is never replayed.

const (
	wireRequestTimeout = 30 * time.Second
	// A control reply is expected long before a tool can finish, so recovery
	// uses a shorter budget and never mistakes slow production for a lost
	// frame. The long wireRequestTimeout still bounds a whole status exchange.
	wireReplyTimeout  = 2 * time.Second
	wireStatusTimeout = 5 * time.Second
	wireAckTimeout    = 2 * time.Second
	// wireCancelBudget bounds the best-effort cancellation frame a caller
	// sends after its own context ended: the frame must not inherit the dead
	// request context, and a stalled transport must not delay the joiner.
	wireCancelBudget = 2 * time.Second
	wireCallQueue    = 128
	// maxUploadReceipts bounds the controller's fixed-offset receipt ledger for
	// any configured upload size. Stop-and-wait retries only recent offsets.
	maxUploadReceipts = 4096
)

var errWireReplyTimeout = errors.New("rdpvc: the control reply did not arrive in time")

type wireCall struct {
	transferID contract.TransferID
	operation  contract.OperationID
	task       contract.TaskID
	tool       contract.ToolName
	arguments  jsontext.Value
	events     chan wireMessage
	// held keeps frames that arrived while a status exchange was recovering a
	// lost control reply. Only the call's consumer goroutine touches it.
	held []wireMessage
}

type wireClient struct {
	out        *wireWriter
	maxUploads int

	mu      sync.Mutex
	in      wireDecoder
	calls   map[contract.TransferID]*wireCall
	uploads map[contract.UploadID]*wireUploadState
	hello   chan wireMessage
	closed  chan struct{}
	once    sync.Once
	done    bool
}

func newWireClient(w interface{ Write([]byte) (int, error) }, maxUploads int) *wireClient {
	if maxUploads <= 0 {
		maxUploads = 8
	}
	return &wireClient{
		out:        &wireWriter{w: w},
		maxUploads: maxUploads,
		calls:      map[contract.TransferID]*wireCall{},
		uploads:    map[contract.UploadID]*wireUploadState{},
		hello:      make(chan wireMessage, 1),
		closed:     make(chan struct{}),
	}
}

// feed decodes one bounded input batch and routes every complete frame. It
// returns a decode error; the caller closes the transport on any error.
func (c *wireClient) feed(data []byte) error {
	c.mu.Lock()
	err := c.in.push(data)
	var ready []wireMessage
	for {
		msg, ok := c.in.next()
		if !ok {
			break
		}
		ready = append(ready, msg)
	}
	c.mu.Unlock()
	if err != nil {
		return err
	}
	for _, msg := range ready {
		c.dispatch(msg)
	}
	return nil
}

func (c *wireClient) dispatch(msg wireMessage) {
	if msg.Kind == wireHello {
		select {
		case c.hello <- msg:
		default:
		}
		return
	}
	c.mu.Lock()
	call := c.calls[msg.TransferID]
	upload := c.uploads[contract.UploadID(msg.TransferID)]
	c.mu.Unlock()
	switch msg.Kind {
	case wireAckKind:
		if upload != nil && msg.Ack != nil {
			select {
			case upload.acks <- *msg.Ack:
			default:
			}
		}
	case wireUploadReady, wireUploadCommitd, wireAborted:
		if upload != nil {
			select {
			case upload.finals <- msg:
			default:
			}
		}
		if call != nil {
			c.deliver(call, msg)
		}
	default:
		if call != nil {
			c.deliver(call, msg)
		}
	}
}

func (c *wireClient) deliver(call *wireCall, msg wireMessage) {
	select {
	case call.events <- msg:
	case <-c.closed:
	}
}

func (c *wireClient) close(err error) {
	c.once.Do(func() {
		c.mu.Lock()
		c.done = true
		close(c.closed)
		c.mu.Unlock()
		_ = err
	})
}

func (c *wireClient) isClosed() bool {
	select {
	case <-c.closed:
		return true
	default:
		return false
	}
}

func (c *wireClient) send(msg wireMessage) error {
	if c.isClosed() {
		return errAgentChannelClosed
	}
	return c.out.send(msg)
}

// sendCancel tells the target to stop one operation. The caller's context may
// already be cancelled, and the agent may have launched the tool while its
// started acknowledgement was still in flight, so the frame is sent on a
// fresh bounded budget: it must not inherit the dead request context, and a
// stalled transport must not delay the caller indefinitely. The write itself
// is bounded by the channel's own teardown.
func (c *wireClient) sendCancel(opID contract.OperationID, taskID contract.TaskID, transferID contract.TransferID) {
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		_ = c.send(wireMessage{
			Version:     wireVersionNumber,
			Kind:        wireCancel,
			OperationID: opID,
			TaskID:      taskID,
			TransferID:  transferID,
		})
	}()
	select {
	case <-sent:
	case <-time.After(wireCancelBudget):
	}
}

func (c *wireClient) awaitHello(ctx context.Context) (wireMessage, error) {
	select {
	case <-ctx.Done():
		return wireMessage{}, ctx.Err()
	case msg := <-c.hello:
		return msg, nil
	case <-c.closed:
		return wireMessage{}, errAgentChannelClosed
	}
}

// prepare reserves one result transfer on the target. The transfer id is
// generated once; a duplicate prepare reply is idempotent on the target and is
// never used to replay the tool.
func (c *wireClient) prepare(ctx context.Context, opID contract.OperationID, taskID contract.TaskID,
	tool contract.ToolName, args map[string]any) (*wireCall, error) {
	transferID, err := newCallID()
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(args)
	if err != nil {
		return nil, fmt.Errorf("encoding the tool arguments: %w", err)
	}
	if len(payload) > maxWireArgumentBytes {
		return nil, fmt.Errorf("rdpvc: the tool arguments are %d bytes, over the %d byte bound", len(payload), maxWireArgumentBytes)
	}
	call := &wireCall{
		transferID: contract.TransferID(transferID),
		operation:  opID,
		task:       taskID,
		tool:       tool,
		arguments:  jsontext.Value(payload),
		events:     make(chan wireMessage, wireCallQueue),
	}
	c.mu.Lock()
	if c.calls[call.transferID] != nil {
		c.mu.Unlock()
		return nil, fmt.Errorf("rdpvc: transfer id collision")
	}
	c.calls[call.transferID] = call
	c.mu.Unlock()

	if err := c.send(wireMessage{
		Version:     wireVersionNumber,
		Kind:        wirePrepare,
		OperationID: opID,
		TaskID:      taskID,
		TransferID:  call.transferID,
		Direction:   wireResultDirection,
		Tool:        tool,
		Arguments:   jsontext.Value(payload),
	}); err != nil {
		c.finishCall(call)
		return nil, err
	}
	reply, err := c.awaitFor(ctx, call, wirePrepared, wireReplyTimeout)
	if errors.Is(err, errWireReplyTimeout) {
		// The reservation may exist on the target even when its reply was lost.
		// Status distinguishes "already prepared" from "never seen"; only the
		// latter is followed by the identical prepare again.
		state, serr := c.pollState(ctx, call)
		if serr != nil {
			c.finishCall(call)
			return nil, serr
		}
		switch state {
		case "prepared", "running", "completed", "failed":
			return call, nil
		}
		reply, err = c.resendPrepare(ctx, call)
	}
	if err != nil {
		c.finishCall(call)
		return nil, err
	}
	if reply.Fault != nil {
		c.finishCall(call)
		return nil, faultError(reply.Fault)
	}
	return call, nil
}

// resendPrepare repeats the identical reservation after status proved the
// target never admitted it. It can never launch a tool.
func (c *wireClient) resendPrepare(ctx context.Context, call *wireCall) (wireMessage, error) {
	if call.tool == "" || len(call.arguments) == 0 {
		return wireMessage{}, errors.New("rdpvc: the prepared request is no longer live")
	}
	if err := c.send(wireMessage{
		Version:     wireVersionNumber,
		Kind:        wirePrepare,
		OperationID: call.operation,
		TaskID:      call.task,
		TransferID:  call.transferID,
		Direction:   wireResultDirection,
		Tool:        call.tool,
		Arguments:   call.arguments,
	}); err != nil {
		return wireMessage{}, err
	}
	return c.await(ctx, call, wirePrepared)
}

// start asks the target to run exactly one invocation. A lost start reply is
// recovered by status; it never causes a second start or a second tool run.
func (c *wireClient) start(ctx context.Context, call *wireCall) error {
	if err := c.sendStart(call); err != nil {
		return err
	}
	reply, err := c.awaitFor(ctx, call, wireStarted, wireReplyTimeout)
	if errors.Is(err, errWireReplyTimeout) {
		state, serr := c.pollState(ctx, call)
		if serr != nil {
			return serr
		}
		switch state {
		case "running", "completed", "failed", "cancelled":
			// The admission succeeded; only its acknowledgement was lost. A
			// cancelled state is the target's terminal answer for an
			// operation the caller already stopped.
			return nil
		case "prepared":
			// The start frame never reached the target. Sending the identical
			// start is the only progress and still runs the tool at most once.
			if err := c.sendStart(call); err != nil {
				return err
			}
			reply, err = c.await(ctx, call, wireStarted)
			if err != nil {
				return err
			}
		default:
			return fmt.Errorf("rdpvc: the target reports an unknown operation state %q", state)
		}
	}
	if err != nil {
		return err
	}
	if reply.Fault != nil {
		return faultError(reply.Fault)
	}
	return nil
}

func (c *wireClient) sendStart(call *wireCall) error {
	return c.send(wireMessage{
		Version:     wireVersionNumber,
		Kind:        wireStart,
		OperationID: call.operation,
		TaskID:      call.task,
		TransferID:  call.transferID,
	})
}

// pollState asks for already-admitted state. It never starts, retries or
// renews anything, and it stashes unrelated frames for the normal consumer.
func (c *wireClient) pollState(ctx context.Context, call *wireCall) (string, error) {
	if err := c.send(wireMessage{
		Version:     wireVersionNumber,
		Kind:        wireStatus,
		OperationID: call.operation,
		TaskID:      call.task,
		TransferID:  call.transferID,
		Direction:   wireResultDirection,
	}); err != nil {
		return "", err
	}
	timer := time.NewTimer(wireStatusTimeout)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-c.closed:
			return "", errAgentChannelClosed
		case <-timer.C:
			return "", errWireReplyTimeout
		case msg := <-call.events:
			if msg.Kind != wireStatusResult {
				call.held = append(call.held, msg)
				continue
			}
			if msg.Fault != nil {
				return "unknown", nil
			}
			var payload struct {
				State contract.State `json:"state"`
			}
			if len(msg.Arguments) == 0 {
				return "unknown", nil
			}
			if err := json.Unmarshal(msg.Arguments, &payload); err != nil {
				return "", fmt.Errorf("rdpvc: decoding the target state: %w", err)
			}
			return string(payload.State), nil
		}
	}
}

func (c *wireClient) await(ctx context.Context, call *wireCall, kind wireKind) (wireMessage, error) {
	return c.awaitFor(ctx, call, kind, wireRequestTimeout)
}

func (c *wireClient) awaitFor(ctx context.Context, call *wireCall, kind wireKind, timeout time.Duration) (wireMessage, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		// Frames retained by a recovery pass are inspected once per exchange.
		// A result frame that overtook a lost control reply is the proof that
		// the invocation already started, so it is kept for the stream
		// consumer instead of failing the control exchange; the exchange then
		// keeps waiting for the control reply (or its timeout).
		keep := false
		for len(call.held) > 0 && !keep {
			msg := call.held[0]
			call.held = call.held[1:]
			switch {
			case msg.Kind == kind, msg.Fault != nil:
				return msg, nil
			case msg.Kind == wireStatusResult:
			default:
				call.held = append(call.held, msg)
				keep = true
			}
		}
		select {
		case <-ctx.Done():
			return wireMessage{}, ctx.Err()
		case <-c.closed:
			return wireMessage{}, errAgentChannelClosed
		case <-timer.C:
			if timeout == wireReplyTimeout {
				return wireMessage{}, errWireReplyTimeout
			}
			return wireMessage{}, fmt.Errorf("rdpvc: waiting for %s timed out", kind)
		case msg := <-call.events:
			switch {
			case msg.Kind == kind, msg.Fault != nil:
				return msg, nil
			case msg.Kind == wireStatusResult:
			default:
				call.held = append(call.held, msg)
				keep = true
			}
		}
	}
}

// nextEvent returns the next frame of one call, preferring frames retained
// while a lost control reply was recovered. Only the call's single consumer
// goroutine reads it.
func (c *wireClient) nextEvent(ctx context.Context, call *wireCall) (wireMessage, error) {
	if len(call.held) > 0 {
		msg := call.held[0]
		call.held = call.held[1:]
		return msg, nil
	}
	select {
	case <-ctx.Done():
		return wireMessage{}, ctx.Err()
	case <-c.closed:
		return wireMessage{}, errAgentChannelClosed
	case msg := <-call.events:
		return msg, nil
	}
}

func (c *wireClient) finishCall(call *wireCall) {
	c.mu.Lock()
	if c.calls[call.transferID] == call {
		delete(c.calls, call.transferID)
	}
	c.mu.Unlock()
}

// managedResult prepares, starts and streams one target-side reader into the
// consumer-owned output writer. The writer receives only bounded chunks; the
// client acks a chunk only after the write succeeded and verifies every seal
// against the bytes it accepted before finishing the result.
func (c *wireClient) managedResult(ctx context.Context, opID contract.OperationID, taskID contract.TaskID,
	tool contract.ToolName, args map[string]any, writer OutputWriter) error {
	call, err := c.prepare(ctx, opID, taskID, tool, args)
	if err != nil {
		return err
	}
	defer c.finishCall(call)
	receiver := &wireManagedReceiver{writer: writer}
	if err := c.start(ctx, call); err != nil {
		if ctx.Err() != nil {
			// The agent may already run the tool: its started acknowledgement
			// can be in flight when the caller gives up, and the start
			// recovery may have failed on the same cancellation. The target
			// only learns to stop from this frame.
			c.sendCancel(opID, taskID, call.transferID)
		}
		return err
	}
	for {
		msg, err := c.nextEvent(ctx, call)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				// Tell the target to stop and join its reader; the reply path
				// is gone, but an abandoned producer would keep burning the
				// transfer.
				c.sendCancel(opID, taskID, call.transferID)
			}
			return err
		}
		if msg.Fault != nil {
			return faultError(msg.Fault)
		}
		switch msg.Kind {
		case wireBlockBegin:
			if err := receiver.begin(ctx, *msg.Block); err != nil {
				return err
			}
		case wireChunkKind:
			ack, err := receiver.accept(ctx, *msg.Chunk)
			if err != nil {
				return err
			}
			if err := c.send(wireMessage{
				Version:    wireVersionNumber,
				Kind:       wireAckKind,
				TransferID: call.transferID,
				Direction:  wireResultDirection,
				Ack:        &ack,
			}); err != nil {
				return err
			}
		case wireInlineResult:
			if msg.Fault != nil {
				return faultError(msg.Fault)
			}
			payload, err := decodeInline(msg.Arguments)
			if err != nil {
				return err
			}
			if err := publishInlineResult(ctx, payload, writer); err != nil {
				return err
			}
			if err := c.send(wireMessage{
				Version:    wireVersionNumber,
				Kind:       wireCompleteAck,
				TransferID: call.transferID,
				Direction:  wireResultDirection,
			}); err != nil {
				return err
			}
			return nil
		case wireComplete:
			if err := receiver.verify(msg.Completion); err != nil {
				return err
			}
			if err := writer.Finish(ctx, msg.Completion.contract()); err != nil {
				return err
			}
			if err := c.send(wireMessage{
				Version:    wireVersionNumber,
				Kind:       wireCompleteAck,
				TransferID: call.transferID,
				Direction:  wireResultDirection,
			}); err != nil {
				return err
			}
			return nil
		case wireCancelled, wireAborted:
			return context.Canceled
		}
	}
}

// inlineResult runs one request-owned inline call through prepare/start and
// verifies the bounded inline payload.
func (c *wireClient) inlineResult(ctx context.Context, tool contract.ToolName, args map[string]any) (toolResult, error) {
	opID, err := newCallID()
	if err != nil {
		return toolResult{}, err
	}
	taskID, err := newCallID()
	if err != nil {
		return toolResult{}, err
	}
	call, err := c.prepare(ctx, contract.OperationID(opID), contract.TaskID(taskID), tool, args)
	if err != nil {
		return toolResult{}, err
	}
	defer c.finishCall(call)
	if err := c.start(ctx, call); err != nil {
		return toolResult{}, err
	}
	reply, err := c.await(ctx, call, wireInlineResult)
	if err != nil {
		return toolResult{}, err
	}
	if reply.Fault != nil {
		return toolResult{}, faultError(reply.Fault)
	}
	payload, err := decodeInline(reply.Arguments)
	if err != nil {
		return toolResult{}, err
	}
	return payload.result(), nil
}

// publishInlineResult turns one already-bounded inline payload into ordered
// output blocks. It is the managed counterpart of the request-owned inline
// reply: the same bytes, MIME and order, but owned by the result pipeline.
func publishInlineResult(ctx context.Context, payload wireInlinePayload, writer OutputWriter) error {
	entries := make([]manifestEntry, 0, len(payload.Inline))
	for i, block := range payload.Inline {
		spec := contract.BlockSpec{Index: uint32(i), Stream: "result", SizeKnown: true}
		var data []byte
		switch block.Kind {
		case "text", "":
			spec.Kind = "text"
			spec.MIME = block.MIME
			if spec.MIME == "" {
				spec.MIME = "text/plain"
			}
			data = []byte(block.Text)
		case "image":
			spec.Kind = "image"
			spec.MIME = block.MIME
			data = block.Data
		default:
			return fmt.Errorf("rdpvc: unknown inline block kind %q", block.Kind)
		}
		spec.SizeBytes = int64(len(data))
		if err := writer.BeginBlock(ctx, spec); err != nil {
			return err
		}
		if len(data) > 0 {
			if err := writer.Write(ctx, spec.Index, data); err != nil {
				return err
			}
		}
		sum := sha256.Sum256(data)
		entries = append(entries, manifestEntry{
			Spec: spec,
			Seal: contract.BlockSeal{Index: spec.Index, SizeBytes: spec.SizeBytes, SHA256: sum},
		})
	}
	completion := wireCompletion{
		State:          "completed",
		Integrity:      "verified",
		ManifestSHA256: sha256Hex(manifestRoot(entries)),
	}
	if payload.IsError {
		// A tool-level failure is a result state, not a protocol fault: the
		// error text already rides the inline blocks and the closed fault set
		// has no tool-error code.
		completion.State = "failed"
		completion.Integrity = ""
	}
	for _, entry := range entries {
		completion.Blocks = append(completion.Blocks, wireBlockSeal{
			Index:     entry.Seal.Index,
			SizeBytes: entry.Seal.SizeBytes,
			SHA256:    sha256Hex(entry.Seal.SHA256),
		})
	}
	return writer.Finish(ctx, completion.contract())
}

func decodeInline(raw jsontext.Value) (wireInlinePayload, error) {
	var payload wireInlinePayload
	if len(raw) == 0 {
		return payload, errors.New("rdpvc: the inline result carries no payload")
	}
	// Bound the buffered input before parsing it, not after: a rejected
	// payload must never be decoded first.
	if len(raw) > maxInlineResultBytes {
		return payload, fmt.Errorf("rdpvc: the inline result is %d bytes, over the %d byte bound", len(raw), maxInlineResultBytes)
	}
	if err := json.Unmarshal(raw, &payload, json.RejectUnknownMembers(true)); err != nil {
		return payload, fmt.Errorf("rdpvc: decoding the inline result: %w", err)
	}
	return payload, nil
}

func (p wireInlinePayload) result() toolResult {
	result := toolResult{IsError: p.IsError}
	for _, block := range p.Inline {
		content := contentBlock{Text: block.Text, Data: block.Data, MIME: block.MIME}
		if block.Kind == "image" {
			content.Type = "image"
		} else {
			content.Type = "text"
			if content.MIME == "" {
				content.MIME = "text/plain"
			}
		}
		result.Content = append(result.Content, content)
	}
	return result
}

// wireManagedReceiver accepts one ordered result into the output writer and
// keeps the accepted digests of every block. A block's seal is final when the
// next block begins or the completion arrives; all seals and the manifest root
// are verified before the result is finished.
type wireManagedReceiver struct {
	writer OutputWriter

	mu      sync.Mutex
	current *contract.BlockSpec
	next    uint32
	offset  int64
	digest  hash.Hash
	entries []manifestEntry
}

func (r *wireManagedReceiver) begin(ctx context.Context, spec contract.BlockSpec) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.current != nil {
		if err := r.sealCurrentLocked(); err != nil {
			return err
		}
	}
	if spec.Index != r.next {
		return fmt.Errorf("rdpvc: block index %d does not follow %d", spec.Index, r.next)
	}
	if err := validateWireBlock(&spec); err != nil {
		return err
	}
	if err := r.writer.BeginBlock(ctx, spec); err != nil {
		return err
	}
	r.current = &spec
	r.next = spec.Index + 1
	r.offset = 0
	r.digest = sha256.New()
	return nil
}

// sealCurrentLocked finalizes the digest of the block that just ended. A
// declared size must match exactly; an unknown size seals what was accepted.
func (r *wireManagedReceiver) sealCurrentLocked() error {
	if r.current.SizeKnown && r.offset != r.current.SizeBytes {
		return fmt.Errorf("rdpvc: block %d sealed %d bytes, declared %d", r.current.Index, r.offset, r.current.SizeBytes)
	}
	r.entries = append(r.entries, manifestEntry{
		Spec: *r.current,
		Seal: contract.BlockSeal{Index: r.current.Index, SizeBytes: r.offset, SHA256: sum32(r.digest)},
	})
	r.current = nil
	r.digest = nil
	return nil
}

func (r *wireManagedReceiver) accept(ctx context.Context, chunk wireChunk) (wireAck, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.current == nil {
		return wireAck{}, errors.New("rdpvc: a chunk arrived before its block declaration")
	}
	if chunk.Block != r.current.Index {
		return wireAck{}, fmt.Errorf("rdpvc: chunk names block %d, expected %d", chunk.Block, r.current.Index)
	}
	if chunk.Offset != r.offset {
		return wireAck{}, fmt.Errorf("rdpvc: chunk offset %d does not continue at %d", chunk.Offset, r.offset)
	}
	if r.current.SizeKnown && r.offset+int64(len(chunk.Data)) > r.current.SizeBytes {
		return wireAck{}, errors.New("rdpvc: chunk exceeds the declared block size")
	}
	if err := r.writer.Write(ctx, chunk.Block, chunk.Data); err != nil {
		return wireAck{}, err
	}
	_, _ = r.digest.Write(chunk.Data)
	r.offset += int64(len(chunk.Data))
	return wireAck{Sequence: chunk.Sequence, NextOffset: r.offset, CreditChunks: 1}, nil
}

func (r *wireManagedReceiver) verify(completion *wireCompletion) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if completion.Fault != nil {
		return faultError(completion.Fault)
	}
	if r.current == nil {
		return errors.New("rdpvc: a completion arrived without a live block")
	}
	if completion.Integrity != "verified" {
		return fmt.Errorf("rdpvc: the completion integrity is %q, want verified", completion.Integrity)
	}
	if r.current.SizeKnown && r.offset != r.current.SizeBytes {
		return fmt.Errorf("rdpvc: block %d sealed %d bytes, declared %d", r.current.Index, r.offset, r.current.SizeBytes)
	}
	// Validation never consumes the live block: a rejected completion leaves
	// the receiver exactly as it was, so only a correct manifest can finish.
	entries := append(append([]manifestEntry(nil), r.entries...), manifestEntry{
		Spec: *r.current,
		Seal: contract.BlockSeal{Index: r.current.Index, SizeBytes: r.offset, SHA256: sum32(r.digest)},
	})
	if len(completion.Blocks) != len(entries) {
		return fmt.Errorf("rdpvc: the completion seals %d blocks, accepted %d", len(completion.Blocks), len(entries))
	}
	for i, entry := range entries {
		got := completion.Blocks[i]
		if got.Index != entry.Seal.Index || got.SizeBytes != entry.Seal.SizeBytes || got.SHA256 != sha256Hex(entry.Seal.SHA256) {
			return fmt.Errorf("rdpvc: block %d seal does not match the accepted bytes", entry.Seal.Index)
		}
	}
	if want := manifestRoot(entries); sha256Hex(want) != completion.ManifestSHA256 {
		return errors.New("rdpvc: the completion manifest does not match the accepted blocks")
	}
	r.entries = entries
	r.current = nil
	r.digest = nil
	return nil
}

func faultError(f *contract.Fault) error {
	if f == nil {
		return errors.New("rdpvc: the agent reported an unspecified failure")
	}
	// The fault is its own error so the caller can inspect the canonical code
	// without parsing text; Fault.Error renders the sanitized public form.
	return f
}

// wireUploadState is one controller-issued staged upload. It retains the last
// sent chunk so a lost ACK retransmits exactly that chunk, never a newer or
// older one, and it records an explicit unknown outcome when the channel dies
// after a commit request was sent.
type wireUploadState struct {
	id   contract.UploadID
	info contract.UploadInfo

	mu         sync.Mutex
	next       int64
	sequence   uint64
	last       *wireChunk
	receipts   map[int64]contract.ChunkReceipt
	order      []int64
	committing bool
	aborted    bool

	acks   chan wireAck
	finals chan wireMessage
}

func newWireUploadState(id contract.UploadID, info contract.UploadInfo) *wireUploadState {
	return &wireUploadState{
		id:       id,
		info:     info,
		receipts: map[int64]contract.ChunkReceipt{},
		acks:     make(chan wireAck, 1),
		finals:   make(chan wireMessage, 1),
	}
}

func (c *wireClient) beginUpload(ctx context.Context, begin contract.UploadBegin) (contract.UploadInfo, error) {
	id, err := newCallID()
	if err != nil {
		return contract.UploadInfo{}, err
	}
	payload, err := json.Marshal(wireUploadBeginPayload{
		Path:      begin.Path,
		SizeBytes: begin.SizeBytes,
		SHA256:    sha256Hex(begin.SHA256),
		Purpose:   begin.Purpose,
	})
	if err != nil {
		return contract.UploadInfo{}, err
	}
	state := newWireUploadState(contract.UploadID(id), contract.UploadInfo{
		ID:         contract.UploadID(id),
		Purpose:    begin.Purpose,
		SizeBytes:  begin.SizeBytes,
		ChunkBytes: wireChunkBytes,
		State:      "preparing",
	})
	c.mu.Lock()
	if len(c.uploads) >= c.maxUploads {
		c.mu.Unlock()
		return contract.UploadInfo{}, fmt.Errorf("rdpvc: the upload budget is full (%d)", c.maxUploads)
	}
	c.uploads[state.id] = state
	c.mu.Unlock()
	if err := c.send(wireMessage{
		Version:    wireVersionNumber,
		Kind:       wireUploadBegin,
		TransferID: contract.TransferID(id),
		Direction:  wireUploadDirection,
		Arguments:  jsontext.Value(payload),
	}); err != nil {
		c.dropUpload(state.id)
		return contract.UploadInfo{}, err
	}
	select {
	case <-ctx.Done():
		c.dropUpload(state.id)
		return contract.UploadInfo{}, ctx.Err()
	case <-c.closed:
		c.dropUpload(state.id)
		return contract.UploadInfo{}, errAgentChannelClosed
	case msg := <-state.finals:
		if msg.Fault != nil {
			c.dropUpload(state.id)
			return contract.UploadInfo{}, faultError(msg.Fault)
		}
		if msg.Upload == nil {
			c.dropUpload(state.id)
			return contract.UploadInfo{}, errors.New("rdpvc: the agent reserved an upload without a receipt")
		}
		state.mu.Lock()
		state.info = *msg.Upload
		state.mu.Unlock()
		return *msg.Upload, nil
	}
}

// uploadChunk sends one chunk and waits for its acceptance. A duplicate offset
// is answered from the receipt ledger without writing again.
func (c *wireClient) uploadChunk(ctx context.Context, chunk contract.UploadChunk) (contract.ChunkReceipt, error) {
	c.mu.Lock()
	state := c.uploads[chunk.ID]
	c.mu.Unlock()
	if state == nil {
		return contract.ChunkReceipt{}, fmt.Errorf("rdpvc: upload %q is not open", chunk.ID)
	}
	state.mu.Lock()
	if receipt, ok := state.receipts[chunk.Offset]; ok && receipt.Length == int64(len(chunk.Data)) {
		state.mu.Unlock()
		receipt.Duplicate = true
		return receipt, nil
	}
	if len(chunk.Data) == 0 || int64(len(chunk.Data)) > wireChunkBytes {
		state.mu.Unlock()
		return contract.ChunkReceipt{}, fmt.Errorf("rdpvc: a chunk must be 1..%d bytes", wireChunkBytes)
	}
	if chunk.Offset != state.next {
		next := state.next
		state.mu.Unlock()
		return contract.ChunkReceipt{}, fmt.Errorf("rdpvc: chunk offset %d does not continue at %d", chunk.Offset, next)
	}
	sum := sha256.Sum256(chunk.Data)
	wire := &wireChunk{
		Sequence: state.sequence,
		Offset:   chunk.Offset,
		Data:     append([]byte(nil), chunk.Data...),
		SHA256:   sha256Hex(sum),
	}
	state.last = wire
	state.mu.Unlock()

	if err := c.send(wireMessage{
		Version:    wireVersionNumber,
		Kind:       wireChunkKind,
		TransferID: contract.TransferID(state.id),
		Direction:  wireUploadDirection,
		Chunk:      wire,
	}); err != nil {
		return contract.ChunkReceipt{}, err
	}
	ack, err := state.waitAck(ctx, c, wire)
	if err != nil {
		return contract.ChunkReceipt{}, err
	}
	wantOffset := chunk.Offset + int64(len(chunk.Data))
	if ack.NextOffset != wantOffset {
		return contract.ChunkReceipt{}, fmt.Errorf("rdpvc: ack next_offset %d does not match written %d", ack.NextOffset, wantOffset)
	}
	state.mu.Lock()
	state.next = ack.NextOffset
	state.sequence++
	state.info.AcceptedBytes = state.next
	state.info.NextOffset = state.next
	state.info.State = "receiving"
	receipt := contract.ChunkReceipt{Upload: state.info, Offset: chunk.Offset, Length: int64(len(chunk.Data))}
	state.receipts[chunk.Offset] = receipt
	state.order = append(state.order, chunk.Offset)
	if len(state.order) > maxUploadReceipts {
		// The receipt ledger is bounded for any configured upload size: an
		// ancient retry is reported as a conflict instead of growing the map
		// without limit. Stop-and-wait only ever retries recent offsets.
		delete(state.receipts, state.order[0])
		state.order = state.order[1:]
	}
	state.mu.Unlock()
	return receipt, nil
}

func (s *wireUploadState) waitAck(ctx context.Context, c *wireClient, wire *wireChunk) (wireAck, error) {
	timer := time.NewTimer(wireAckTimeout)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return wireAck{}, ctx.Err()
		case <-c.closed:
			return wireAck{}, errAgentChannelClosed
		case ack := <-s.acks:
			if ack.Sequence == wire.Sequence {
				return ack, nil
			}
		case <-timer.C:
			if err := c.send(wireMessage{
				Version:    wireVersionNumber,
				Kind:       wireChunkKind,
				TransferID: contract.TransferID(s.id),
				Direction:  wireUploadDirection,
				Chunk:      wire,
			}); err != nil {
				return wireAck{}, err
			}
			timer.Reset(wireAckTimeout)
		}
	}
}

// commitUpload requests the one atomic commit. A lost acknowledgement is an
// explicit unknown outcome: the controller never guesses and never retries.
func (c *wireClient) commitUpload(ctx context.Context, id contract.UploadID) (contract.UploadInfo, error) {
	c.mu.Lock()
	state := c.uploads[id]
	c.mu.Unlock()
	if state == nil {
		return contract.UploadInfo{}, fmt.Errorf("rdpvc: upload %q is not open", id)
	}
	state.mu.Lock()
	if state.committing {
		state.mu.Unlock()
		return contract.UploadInfo{}, errors.New("rdpvc: the upload is already committing")
	}
	state.committing = true
	state.mu.Unlock()
	if err := c.send(wireMessage{
		Version:    wireVersionNumber,
		Kind:       wireUploadCommit,
		TransferID: contract.TransferID(id),
		Direction:  wireUploadDirection,
	}); err != nil {
		info := state.snapshot()
		info.State, info.Outcome = "unknown", "unknown"
		info.Fault = &contract.Fault{Code: "outcome_unknown", Message: "the commit request could not be delivered; the target state is unknown"}
		c.dropUpload(id)
		return info, nil
	}
	select {
	case <-ctx.Done():
		info := state.snapshot()
		info.State, info.Outcome = "unknown", "unknown"
		info.Fault = &contract.Fault{Code: "outcome_unknown", Message: "the commit acknowledgement was not received; the target state is unknown"}
		c.dropUpload(id)
		return info, nil
	case <-c.closed:
		info := state.snapshot()
		info.State, info.Outcome = "unknown", "unknown"
		info.Fault = &contract.Fault{Code: "outcome_unknown", Message: "the channel closed after the commit request; the target state is unknown"}
		c.dropUpload(id)
		return info, nil
	case msg := <-state.finals:
		c.dropUpload(id)
		if msg.Upload != nil {
			info := *msg.Upload
			if msg.Fault != nil {
				info.Fault = msg.Fault
				if info.State == "" {
					info.State, info.Outcome = "failed", "failed"
				}
			}
			return info, nil
		}
		if msg.Fault != nil {
			return contract.UploadInfo{}, faultError(msg.Fault)
		}
		return contract.UploadInfo{}, errors.New("rdpvc: the agent committed without a receipt")
	}
}

func (c *wireClient) abortUpload(ctx context.Context, id contract.UploadID) (contract.UploadInfo, error) {
	c.mu.Lock()
	state := c.uploads[id]
	c.mu.Unlock()
	if state == nil {
		return contract.UploadInfo{}, fmt.Errorf("rdpvc: upload %q is not open", id)
	}
	state.mu.Lock()
	state.aborted = true
	state.mu.Unlock()
	if err := c.send(wireMessage{
		Version:    wireVersionNumber,
		Kind:       wireAbort,
		TransferID: contract.TransferID(id),
		Direction:  wireUploadDirection,
	}); err != nil {
		c.dropUpload(id)
		return contract.UploadInfo{}, err
	}
	select {
	case <-ctx.Done():
		c.dropUpload(id)
		return contract.UploadInfo{}, ctx.Err()
	case <-c.closed:
		c.dropUpload(id)
		return contract.UploadInfo{}, errAgentChannelClosed
	case msg := <-state.finals:
		c.dropUpload(id)
		info := state.snapshot()
		info.State, info.Outcome = "cancelled", "not_attempted"
		if msg.Fault != nil {
			info.Fault = msg.Fault
			info.State = "failed"
		}
		return info, nil
	}
}

func (c *wireClient) dropUpload(id contract.UploadID) {
	c.mu.Lock()
	delete(c.uploads, id)
	c.mu.Unlock()
}

func (s *wireUploadState) snapshot() contract.UploadInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.info
}
