package output

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"

	"github.com/4q4r/sallyport/internal/contract"
)

// Info returns local metadata even before publication. It never refreshes a
// terminal TTL or performs cleanup.
func (w *Writer) Info() contract.ResultInfo {
	s := w.store
	s.mu.Lock()
	info, blocks := s.snapshotBaseLocked(w.result)
	s.mu.Unlock()
	s.fillStreams(&info, blocks)
	return info
}

// Publish makes the prepared result discoverable and writeable. It is
// idempotent and performs the admission transition only after the owner's
// gate has already accepted publication.
func (w *Writer) Publish() error {
	s := w.store
	if !s.enter() {
		return fault("cancelled")
	}
	defer s.leave()

	w.mu.Lock()
	if w.aborted {
		w.mu.Unlock()
		return fault("cancelled")
	}
	if w.finished {
		w.mu.Unlock()
		return fault("invalid_argument")
	}
	w.mu.Unlock()

	s.mu.Lock()
	r := w.result
	if r.aborting.Load() {
		s.mu.Unlock()
		return fault("cancelled")
	}
	r.published.Store(true)
	if r.state == "prepared" {
		r.state = "receiving"
	}
	s.mu.Unlock()
	return nil
}

// BeginBlock appends the next ordered block before any bytes are written to
// it. RDP calls this sequentially; SSH declares both streams in Prepare.
func (w *Writer) BeginBlock(ctx context.Context, spec contract.BlockSpec) error {
	if err := ctx.Err(); err != nil {
		return contextFault(ctx)
	}
	s := w.store
	if !s.enter() {
		return fault("cancelled")
	}
	defer s.leave()

	w.appendMu.Lock()
	defer w.appendMu.Unlock()

	w.mu.Lock()
	if w.aborted {
		w.mu.Unlock()
		return fault("cancelled")
	}
	if w.finished || w.finishing {
		w.mu.Unlock()
		return fault("invalid_argument")
	}
	w.mu.Unlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	r := w.result
	if !r.published.Load() || r.terminal.Load() || r.aborting.Load() {
		return fault("invalid_argument")
	}
	index := uint32(len(r.blocks))
	if spec.Index != index || index >= s.opts.Limits.MaxBlocks {
		return fault("invalid_argument")
	}
	if err := validateSpec(spec, index); err != nil {
		return err
	}
	reserved := initialCapacity(spec, s.opts.Limits.InitialBytesPerStream)
	if reserved > math.MaxInt64-r.charge ||
		r.charge+reserved > s.opts.Limits.MaxUnreadBytesPerResult ||
		s.totalCharge > s.opts.Limits.MaxUnreadBytes-reserved {
		return fault("queue_full")
	}
	b := newBlock(spec, s.opts.Limits.InitialBytesPerStream)
	r.blocks = append(r.blocks, b)
	r.byIndex[spec.Index] = b
	r.charge += reserved
	s.totalCharge += reserved
	return nil
}

// Write appends exact bytes to one declared block. It blocks while either
// unread quota layer is exhausted, observes the producer context, and never
// holds the registry lock while waiting or performing file I/O.
func (w *Writer) Write(ctx context.Context, block uint32, data []byte) error {
	if err := ctx.Err(); err != nil {
		return contextFault(ctx)
	}
	if len(data) == 0 {
		return nil
	}
	s := w.store
	if !s.enter() {
		return fault("cancelled")
	}
	defer s.leave()

	w.mu.Lock()
	if w.aborted {
		w.mu.Unlock()
		return fault("cancelled")
	}
	if w.finished || w.finishing {
		w.mu.Unlock()
		return fault("invalid_argument")
	}
	w.mu.Unlock()

	w.appendMu.Lock()
	defer w.appendMu.Unlock()

	w.mu.Lock()
	if w.aborted {
		w.mu.Unlock()
		return fault("cancelled")
	}
	if w.finished || w.finishing {
		w.mu.Unlock()
		return fault("invalid_argument")
	}
	w.mu.Unlock()

	s.mu.Lock()
	r := w.result
	published := r.published.Load()
	aborting := r.aborting.Load()
	terminal := r.terminal.Load()
	b := r.byIndex[block]
	s.mu.Unlock()
	if !published || terminal {
		return fault("invalid_argument")
	}
	if aborting {
		return fault("cancelled")
	}
	if b == nil {
		return fault("invalid_argument")
	}
	amount := int64(len(data))
	if amount > s.opts.Limits.MaxUnreadBytesPerResult {
		return fault("request_too_large")
	}

	for {
		b.mu.Lock()
		if b.writeErr {
			b.mu.Unlock()
			return fault("integrity_failed")
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			b.mu.Unlock()
			return fault("cancelled")
		}
		if r.aborting.Load() {
			s.mu.Unlock()
			b.mu.Unlock()
			return fault("cancelled")
		}
		if amount > math.MaxInt64-b.accepted {
			s.mu.Unlock()
			b.mu.Unlock()
			return fault("request_too_large")
		}
		oldCharge := b.charge
		newCharge := chargeFor(b.reserved, b.accepted+amount, b.acked, b.unremoved)
		delta := newCharge - oldCharge
		// Both quota layers are hard caps: an append is admitted only when the
		// post-append aggregate charge still fits. Anything else waits for a
		// forward ACK to release credit; no append may overshoot MaxUnreadBytes.
		aggregateFits := delta <= 0 || delta <= s.opts.Limits.MaxUnreadBytes-s.totalCharge
		if newCharge <= s.opts.Limits.MaxUnreadBytesPerResult && aggregateFits {
			b.accepted += amount
			b.charge = newCharge
			r.charge += delta
			s.totalCharge += delta
			s.mu.Unlock()

			// The block lock is held across this bounded write so a page
			// reader can never observe accepted bytes that are not on disk.
			if err := s.appendData(r, b, data); err != nil {
				s.mu.Lock()
				b.accepted -= amount
				b.charge = oldCharge
				r.charge -= delta
				s.totalCharge -= delta
				if s.totalCharge < 0 {
					s.totalCharge = 0
				}
				s.mu.Unlock()
				b.writeErr = true
				b.mu.Unlock()
				return err
			}
			_, _ = b.hash.Write(data)
			b.mu.Unlock()
			return nil
		}
		wait := s.credit
		s.mu.Unlock()
		b.mu.Unlock()

		select {
		case <-ctx.Done():
			return contextFault(ctx)
		case <-w.stop:
			return fault("cancelled")
		case <-wait:
		}
	}
}

// appendData writes one bounded slice into segment files. The caller holds
// b.mu and has already reserved the charge for these bytes.
func (s *Store) appendData(r *result, b *block, data []byte) error {
	offset := b.accepted - int64(len(data))
	for len(data) > 0 {
		start := offset - offset%b.segSize
		seg := b.segment(start)
		if seg == nil {
			name := fmt.Sprintf("o-%s-%08x-%08x", r.ref, b.spec.Index, uint64(start/b.segSize))
			file, err := s.deps.OpenFile(name)
			if err != nil {
				return fault("integrity_failed")
			}
			seg = &segment{name: name, start: start, end: start, file: file}
			b.segs = append(b.segs, seg)
		} else if seg.file == nil {
			file, err := s.deps.OpenFile(seg.name)
			if err != nil {
				return fault("integrity_failed")
			}
			seg.file = file
		}
		room := b.segSize - (offset - start)
		n := int64(len(data))
		if n > room {
			n = room
		}
		if _, err := seg.file.WriteAt(data[:n], offset-start); err != nil {
			return fault("integrity_failed")
		}
		if end := offset + n; end > seg.end {
			seg.end = end
		}
		offset += n
		data = data[n:]
	}
	return nil
}

// segment returns the segment covering the given boundary, if any.
func (b *block) segment(start int64) *segment {
	for _, seg := range b.segs {
		if seg.start == start {
			return seg
		}
	}
	return nil
}

// Finish seals the result after every writer has joined. A rejected
// non-terminal completion leaves the writer usable; an integrity failure is
// terminal and fails the result without fabricating success.
func (w *Writer) Finish(ctx context.Context, completion contract.Completion) error {
	if err := ctx.Err(); err != nil {
		return contextFault(ctx)
	}
	s := w.store
	if !s.enter() {
		return fault("cancelled")
	}
	defer s.leave()

	w.mu.Lock()
	if w.aborted {
		w.mu.Unlock()
		return fault("cancelled")
	}
	if w.finished || w.finishing {
		w.mu.Unlock()
		return fault("invalid_argument")
	}
	w.finishing = true
	w.mu.Unlock()

	w.appendMu.Lock()
	defer w.appendMu.Unlock()

	if !terminalState(completion.State) {
		w.mu.Lock()
		w.finishing = false
		w.mu.Unlock()
		return fault("invalid_argument")
	}

	s.mu.Lock()
	r := w.result
	live := r.published.Load() && !r.aborting.Load() && !r.terminal.Load()
	blocks := append([]*block(nil), r.blocks...)
	s.mu.Unlock()
	if !live {
		w.mu.Lock()
		w.finishing = false
		w.mu.Unlock()
		return fault("invalid_argument")
	}

	bad := false
	manifest := sha256.New()
	if len(completion.Blocks) != len(blocks) {
		bad = true
	}
	for i, b := range blocks {
		b.mu.Lock()
		if b.writeErr {
			bad = true
		}
		size := b.accepted
		digest := b.hash.Sum(nil)
		spec := b.spec
		b.mu.Unlock()

		seal := contract.BlockSeal{}
		if i < len(completion.Blocks) {
			seal = completion.Blocks[i]
		}
		if seal.Index != spec.Index || seal.SizeBytes != size || !bytes.Equal(seal.SHA256[:], digest) {
			bad = true
		}
		if spec.SizeKnown && spec.SizeBytes != size {
			bad = true
		}
		var index [4]byte
		binary.BigEndian.PutUint32(index[:], spec.Index)
		_, _ = manifest.Write(index[:])
		_, _ = manifest.Write([]byte{kindByte(spec.Kind)})
		var mimeLen [2]byte
		binary.BigEndian.PutUint16(mimeLen[:], uint16(len(spec.MIME)))
		_, _ = manifest.Write(mimeLen[:])
		_, _ = manifest.Write([]byte(spec.MIME))
		_, _ = manifest.Write([]byte{streamByte(spec.Stream)})
		var length [8]byte
		binary.BigEndian.PutUint64(length[:], uint64(size))
		_, _ = manifest.Write(length[:])
		_, _ = manifest.Write(digest)
	}
	if !bytes.Equal(manifest.Sum(nil), completion.ManifestSHA256[:]) {
		bad = true
	}
	if completion.State == "completed" && completion.Integrity != "verified" {
		bad = true
	}

	if bad {
		w.markTerminal(r, "failed", "failed")
		return fault("integrity_failed")
	}
	w.markTerminal(r, completion.State, completion.Integrity)
	return nil
}

func terminalState(state contract.State) bool {
	switch state {
	case "completed", "failed", "cancelled", "interrupted":
		return true
	}
	return false
}

// markTerminal releases unused initial reservations, records terminal
// integrity/TTL after all writers have joined, and wakes blocked producers.
func (w *Writer) markTerminal(r *result, state contract.State, integrity contract.Integrity) {
	for _, b := range r.blocks {
		b.mu.Lock()
		if b.reserved > b.accepted {
			b.reserved = b.accepted
		}
		w.store.commitBlockCharge(r, b)
		b.mu.Unlock()
	}
	now := w.store.deps.Clock.Now()
	expires := now.Add(w.store.opts.Limits.ResultIdleTTL)

	s := w.store
	s.mu.Lock()
	r.state = state
	r.integrity = integrity
	r.expiresAt = &expires
	r.terminal.Store(true)
	s.signalCreditLocked()
	s.mu.Unlock()

	w.mu.Lock()
	w.finished = true
	w.finishing = false
	w.mu.Unlock()
}

// Abort cancels prepared or active owned state. Cleanup failure stays
// observable and charged, and keeps the count slot until a later retry.
//
// Abort participates in the pin protocol: it pins the result before touching
// any block and deletes the result only while it is the sole holder. If a
// concurrent Sweep still holds a pin, cleanup is marked settled and the
// sweeper finishes the deletion, so no stale sweeper can commit a charge for a
// result that is already out of the ledger.
func (w *Writer) Abort(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return contextFault(ctx)
	}
	s := w.store
	if !s.enter() {
		return fault("cancelled")
	}
	defer s.leave()

	w.mu.Lock()
	if w.finished {
		w.mu.Unlock()
		return fault("invalid_argument")
	}
	if w.aborted {
		w.mu.Unlock()
		return w.finishDeferredAbort()
	}
	if w.finishing {
		w.mu.Unlock()
		return fault("invalid_argument")
	}
	w.aborted = true
	if !w.stopped {
		close(w.stop)
		w.stopped = true
	}
	w.mu.Unlock()

	s.mu.Lock()
	r := w.result
	if s.results[r.ref] != r {
		s.mu.Unlock()
		return fault("not_found")
	}
	r.aborting.Store(true)
	r.terminal.Store(true)
	r.state = "cancelled"
	r.pins++
	blocks := append([]*block(nil), r.blocks...)
	s.mu.Unlock()

	out := s.removeAllFiles(blocks)
	if out.failures != 0 {
		s.rechargeFromFiles(r, blocks)
		s.mu.Lock()
		r.cleanupErr = fault("cleanup_failed")
		r.pins--
		s.mu.Unlock()
		return fault("cleanup_failed")
	}
	s.settleRemovedCharge(r, blocks)
	s.mu.Lock()
	r.cleanupSettled = true
	if s.results[r.ref] == r && r.pins == 1 {
		s.deleteResultLocked(r, false)
	}
	r.pins--
	s.mu.Unlock()
	return nil
}

// finishDeferredAbort completes a deletion that a previous Abort deferred
// while another pin was held. It performs no file I/O.
func (w *Writer) finishDeferredAbort() error {
	s := w.store
	s.mu.Lock()
	defer s.mu.Unlock()
	r := w.result
	if s.results[r.ref] == r && r.cleanupSettled && r.pins == 0 {
		s.deleteResultLocked(r, false)
	}
	return nil
}

func kindByte(kind contract.BlockKind) byte {
	switch kind {
	case "text":
		return 1
	case "image":
		return 2
	case "binary":
		return 3
	}
	return 0
}

func streamByte(stream contract.Stream) byte {
	switch stream {
	case "stdout":
		return 1
	case "stderr":
		return 2
	case "result":
		return 3
	}
	return 0
}
