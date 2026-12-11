package output

import (
	"context"
	"errors"
	"io"

	"github.com/4q4r/sallyport/internal/contract"
)

// Read materializes one immutable page, replays a retained page, or reports
// an explicit pending/conflict/reclaimed/expired error. Every mutating read
// is gated before any acknowledgement or retained-page commit.
func (s *Store) Read(ctx context.Context, call contract.Call, req contract.PageRequest) (contract.Page, error) {
	if err := ctx.Err(); err != nil {
		return contract.Page{}, contextFault(ctx)
	}
	if req.Cursor == "" {
		return contract.Page{}, faultField("invalid_argument", "cursor")
	}
	info, err := s.parseCursor(req.Cursor)
	if err != nil || info.ref != req.Ref {
		return contract.Page{}, faultRef("not_found", req.Ref)
	}
	if !s.enter() {
		return contract.Page{}, fault("cancelled")
	}
	defer s.leave()

	s.mu.Lock()
	r := s.results[req.Ref]
	if r == nil {
		expired, generationChanged := s.tombstoneStateLocked(req.Ref, call.Owner)
		s.mu.Unlock()
		switch {
		case generationChanged:
			return contract.Page{}, fault("generation_changed")
		case expired:
			return contract.Page{}, faultRef("result_expired", req.Ref)
		case call.Owner.ServerGeneration != "" && call.Owner.ServerGeneration != s.opts.Generation:
			return contract.Page{}, fault("generation_changed")
		default:
			return contract.Page{}, faultRef("not_found", req.Ref)
		}
	}
	if err := s.checkOwnerLocked(r, call.Owner); err != nil {
		s.mu.Unlock()
		return contract.Page{}, err
	}
	if !r.published.Load() || r.aborting.Load() {
		s.mu.Unlock()
		return contract.Page{}, faultRef("not_found", req.Ref)
	}
	if s.expiredLocked(r) {
		s.mu.Unlock()
		return contract.Page{}, faultRef("result_expired", req.Ref)
	}
	b := r.byIndex[info.block]
	if b == nil {
		s.mu.Unlock()
		return contract.Page{}, faultRef("not_found", req.Ref)
	}
	r.pins++
	binding := r.binding
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		r.pins--
		s.mu.Unlock()
	}()

	if err := s.deps.Authorizer.Check(ctx, call.Owner, binding, readTool(binding)); err != nil {
		return contract.Page{}, authorizerFault(ctx, err)
	}
	return s.readBlock(call, r, b, info.seq, req.Cursor, req.PageBytes)
}

func (s *Store) readBlock(call contract.Call, r *result, b *block, seq uint64, cursor contract.Cursor, requested *int64) (contract.Page, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	s.mu.Lock()
	if !r.published.Load() || r.aborting.Load() {
		s.mu.Unlock()
		return contract.Page{}, faultRef("not_found", r.ref)
	}
	if s.expiredLocked(r) {
		s.mu.Unlock()
		return contract.Page{}, faultRef("result_expired", r.ref)
	}
	terminal := r.terminal.Load()
	integrity := r.integrity
	s.mu.Unlock()

	budget, set, err := s.requestedBudget(requested)
	if err != nil {
		return contract.Page{}, err
	}

	sseq := int64(seq)
	if sseq < b.currentSeq {
		return contract.Page{}, faultPage("cursor_reclaimed", r.ref)
	}
	if sseq == b.currentSeq {
		if !b.pageSet {
			return contract.Page{}, faultPage("not_found", r.ref)
		}
		if set && budget != b.pageBudget {
			return contract.Page{}, faultPage("page_size_conflict", r.ref)
		}
		return clonePage(b.currentPage), nil
	}
	if sseq != b.currentSeq+1 {
		return contract.Page{}, faultPage("not_found", r.ref)
	}

	pendingHere := b.pendingSet && b.pendingSeq == sseq
	if pendingHere {
		if set && budget != b.pendingBudget {
			return contract.Page{}, faultPage("page_size_conflict", r.ref)
		}
		budget = b.pendingBudget
	} else if !set {
		budget = s.opts.Limits.PageBytesDefault
	}

	hasPredecessor := b.currentSeq >= 0
	start := b.acked
	var predecessorAck contract.PageAck
	if hasPredecessor {
		predecessorEnd := b.currentPage.Offset + int64(len(b.currentPage.Data))
		if pendingHere {
			start = b.acked
		} else {
			start = predecessorEnd
			predecessorAck = contract.PageAck{
				Cursor:         b.currentCursor,
				ReclaimedBytes: int64(len(b.currentPage.Data)),
				Advanced:       true,
			}
		}
	}
	if start < b.acked {
		start = b.acked
	}
	if start > b.accepted {
		start = b.accepted
	}
	available := b.accepted - start

	if available <= 0 && !terminal {
		if pendingHere {
			return contract.Page{}, faultPage("page_not_ready", r.ref)
		}
		if err := s.effect(call, "page_pending_ack", predecessorAck); err != nil {
			return contract.Page{}, err
		}
		if hasPredecessor {
			s.applyAck(r, b, start)
		}
		b.pendingSeq = sseq
		b.pendingBudget = budget
		b.pendingSet = true
		f := faultPage("page_not_ready", r.ref)
		if hasPredecessor {
			ack := predecessorAck
			f.Ack = &ack
		}
		return contract.Page{}, f
	}

	length := budget
	if available < length {
		length = available
	}
	if length < 0 {
		length = 0
	}
	data := make([]byte, length)
	if length > 0 {
		if err := b.readData(start, data); err != nil {
			return contract.Page{}, fault("integrity_failed")
		}
	}
	eof := terminal && start+length >= b.accepted
	var next contract.Cursor
	if !eof {
		next = s.cursorToken(r.ref, b.spec.Index, seq+1)
	}
	page := contract.Page{
		Ref:        r.ref,
		Cursor:     cursor,
		PageBytes:  budget,
		Data:       data,
		Offset:     start,
		Block:      b.spec,
		NextCursor: next,
		EOF:        eof,
		Integrity:  integrity,
	}
	if hasPredecessor && !pendingHere {
		page.Ack = predecessorAck
	}
	if err := s.effect(call, "output_page", page); err != nil {
		return contract.Page{}, err
	}
	if hasPredecessor && !pendingHere {
		s.applyAck(r, b, start)
	}

	retained := page
	retained.Ack = contract.PageAck{}
	b.currentSeq = sseq
	b.pageBudget = budget
	b.pageSet = true
	b.currentPage = retained
	b.currentCursor = page.Cursor
	if pendingHere {
		b.pendingSet = false
		b.pendingSeq = -1
	}
	// The page bytes are now retained in memory, so fully covered segment
	// files can be released before the next cursor acknowledges this page.
	s.reclaim(r, b, start+length)
	return clonePage(page), nil
}

func clonePage(p contract.Page) contract.Page {
	out := p
	out.Data = append([]byte(nil), p.Data...)
	return out
}

func (s *Store) requestedBudget(v *int64) (budget int64, set bool, err error) {
	if v == nil {
		return 0, false, nil
	}
	budget = *v
	if budget <= 0 || budget > s.opts.Limits.PageBytesMax {
		return 0, false, faultField("invalid_argument", "page_bytes")
	}
	return budget, true, nil
}

func (s *Store) effect(call contract.Call, kind contract.ReceiptKind, candidate any) error {
	if call.BeforeEffect == nil {
		return fault("response_budget")
	}
	if err := call.BeforeEffect(kind, candidate); err != nil {
		var f *contract.Fault
		if errors.As(err, &f) {
			return f
		}
		return fault("response_budget")
	}
	return nil
}

// applyAck advances the reclaimed prefix, retries segment removal, and
// extends the terminal window only for this real forward acknowledgement.
func (s *Store) applyAck(r *result, b *block, upto int64) {
	if upto > b.acked {
		b.acked = upto
	}
	s.reclaim(r, b, upto)
	if r.terminal.Load() && r.expiresAt != nil {
		expires := s.deps.Clock.Now().Add(s.opts.Limits.ResultIdleTTL)
		s.mu.Lock()
		r.expiresAt = &expires
		s.mu.Unlock()
	}
}

func (b *block) readData(offset int64, dst []byte) error {
	for len(dst) > 0 {
		seg := b.segmentAt(offset)
		if seg == nil || seg.file == nil {
			return errSegmentMissing
		}
		n := seg.end - offset
		if n > int64(len(dst)) {
			n = int64(len(dst))
		}
		if n <= 0 {
			return errSegmentMissing
		}
		if _, err := seg.file.ReadAt(dst[:n], offset-seg.start); err != nil {
			return err
		}
		offset += n
		dst = dst[n:]
	}
	return nil
}

func (b *block) segmentAt(offset int64) *segment {
	for _, seg := range b.segs {
		if offset >= seg.start && offset < seg.end {
			return seg
		}
	}
	return nil
}

var errSegmentMissing = io.ErrUnexpectedEOF
