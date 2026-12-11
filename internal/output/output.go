// Package output owns the one bounded FIFO disk spool shared by SSH output
// and streamed RDP results. It stores exact bytes in private segment files,
// enforces both unread-byte quota layers and a result-count slot, and serves
// immutable consuming pages through forward-only opaque cursors.
//
// The package has no transport, SSH, RDP or MCP dependency. Concrete file
// operations are injected by the composition root, normally the privatefs
// root's Open and Remove methods; the root adapts its concrete *os.File
// returns to the consumer ports declared here.
package output

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"hash"
	"math"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
)

const (
	// maxSegmentBytes caps the per-block file segment. Segment slack is
	// therefore bounded by this value per active block rather than by the
	// configured initial reservation or by the whole result.
	maxSegmentBytes = int64(64 << 10)
	// envelopeReserveBytes mirrors the configuration layer's worst-case page
	// envelope reserve. A configuration whose maximum page cannot fit is
	// rejected at construction instead of being truncated at read time.
	envelopeReserveBytes = int64(4096)
	maxMIMEBytes         = 4096
	minTombstones        = 64
	maxTombstones        = 4096
	// The close report is bounded: these caps keep a fault storm from growing
	// the retained report without limit. Omitted entries stay counted.
	closeReportMaxResults  = 4
	closeReportMaxSegments = 2
)

// Authorizer is the consumer port used to recheck the current principal,
// target and grant on every Read and Status. The implementation is supplied
// by the authorization layer; output never imports that layer.
type Authorizer interface {
	Check(context.Context, contract.Owner, contract.Binding, contract.ToolName) error
}

// Options is the immutable output limit set and process generation that owns
// every result in this store.
type Options struct {
	Limits     contract.OutputLimits
	Generation contract.Generation
}

// Dependencies are the file, authorization, clock and ID ports. OpenFile and
// RemoveFile normally adapt privatefs.Root.Open and privatefs.Root.Remove.
type Dependencies struct {
	OpenFile   func(string) (*os.File, error)
	RemoveFile func(string) error
	Authorizer Authorizer
	Clock      contract.Clock
	NewID      contract.NewID
}

// Store is one shared, process-generation-owned output backend.
type Store struct {
	opts Options
	deps Dependencies

	cursorKey [32]byte

	mu          sync.Mutex
	results     map[contract.ResultRef]*result
	totalCharge int64
	credit      chan struct{}
	tombstones  map[contract.ResultRef]tombstone
	tombOrder   []contract.ResultRef
	tombCap     int
	closed      bool
	ops         sync.WaitGroup
	report      closeReportState

	closeMu sync.Mutex
}

// Writer is one prepared or active result. The owning work manager publishes
// it only after admission; producers write exactly one binding.
type Writer struct {
	store  *Store
	result *result

	mu        sync.Mutex
	stop      chan struct{}
	stopped   bool
	appendMu  sync.Mutex
	finishing bool
	finished  bool
	aborted   bool
}

// result is one live, terminal or cleanup-pending result.
type result struct {
	ref       contract.ResultRef
	binding   contract.Binding
	public    contract.PublicBinding
	state     contract.State
	integrity contract.Integrity
	created   time.Time

	expiresAt  *time.Time
	cleanupErr *contract.Fault

	blocks  []*block
	byIndex map[uint32]*block

	charge    int64
	published atomic.Bool
	terminal  atomic.Bool
	aborting  atomic.Bool
	expiring  atomic.Bool

	// pins and cleanupSettled are guarded by Store.mu. A pin keeps Sweep from
	// deleting a result it is working on; cleanupSettled records that a
	// successful cleanup still awaits deletion because another pin was held.
	pins           int
	cleanupSettled bool
}

// block is one ordered stream or RDP block.
type block struct {
	mu sync.Mutex

	spec     contract.BlockSpec
	segSize  int64
	reserved int64

	accepted  int64
	acked     int64
	unremoved int64
	charge    int64

	hash     hash.Hash
	writeErr bool

	segs []*segment

	currentSeq    int64
	pageBudget    int64
	pageSet       bool
	currentPage   contract.Page
	currentCursor contract.Cursor

	pendingSeq    int64
	pendingBudget int64
	pendingSet    bool
}

// segment is one bounded private file. start and end are block byte offsets.
type segment struct {
	name          string
	start         int64
	end           int64
	file          *os.File
	removalFailed bool
}

type tombstone struct {
	principal  contract.PrincipalID
	generation contract.Generation
	at         time.Time
}

// NewStore validates the immutable limits and ports. It never falls back to
// memory storage or another root.
func NewStore(opts Options, deps Dependencies) (*Store, error) {
	if err := validateOptions(opts); err != nil {
		return nil, err
	}
	if deps.OpenFile == nil || deps.RemoveFile == nil || deps.Authorizer == nil || deps.Clock == nil || deps.NewID == nil {
		return nil, errors.New("output: every file, authorization, clock and ID dependency is required")
	}
	s := &Store{
		opts:       opts,
		deps:       deps,
		results:    make(map[contract.ResultRef]*result),
		credit:     make(chan struct{}),
		tombstones: make(map[contract.ResultRef]tombstone),
	}
	if _, err := rand.Read(s.cursorKey[:]); err != nil {
		return nil, fmt.Errorf("output: generate cursor key: %w", err)
	}
	s.tombCap = int(opts.Limits.MaxResults) * 2
	if s.tombCap < minTombstones {
		s.tombCap = minTombstones
	}
	if s.tombCap > maxTombstones {
		s.tombCap = maxTombstones
	}
	return s, nil
}

func validateOptions(opts Options) error {
	if opts.Generation == "" {
		return errors.New("output: process generation is required")
	}
	l := opts.Limits
	positive := []struct {
		name  string
		value int64
	}{
		{"max_response_bytes", l.MaxResponseBytes},
		{"page_bytes_default", l.PageBytesDefault},
		{"page_bytes_max", l.PageBytesMax},
		{"max_unread_bytes", l.MaxUnreadBytes},
		{"max_unread_bytes_per_result", l.MaxUnreadBytesPerResult},
		{"initial_bytes_per_stream", l.InitialBytesPerStream},
	}
	for _, item := range positive {
		if item.value <= 0 {
			return fmt.Errorf("output: %s must be positive", item.name)
		}
	}
	if l.MaxResults == 0 {
		return errors.New("output: max_results must be positive")
	}
	if l.MaxBlocks == 0 {
		return errors.New("output: max_blocks must be positive")
	}
	if l.ResultIdleTTL <= 0 {
		return errors.New("output: result_idle_ttl must be positive")
	}
	if l.PageBytesDefault > l.PageBytesMax {
		return errors.New("output: page_bytes_default must not exceed page_bytes_max")
	}
	if l.MaxUnreadBytesPerResult > l.MaxUnreadBytes {
		return errors.New("output: max_unread_bytes_per_result must not exceed max_unread_bytes")
	}
	if l.InitialBytesPerStream > l.MaxUnreadBytesPerResult {
		return errors.New("output: initial_bytes_per_stream must not exceed max_unread_bytes_per_result")
	}
	encoded := encodedLen(l.PageBytesMax)
	if encoded <= 0 || encoded > math.MaxInt64-envelopeReserveBytes ||
		encoded+envelopeReserveBytes > l.MaxResponseBytes {
		return errors.New("output: page_bytes_max plus the response envelope exceeds max_response_bytes")
	}
	return nil
}

func encodedLen(n int64) int64 {
	if n <= 0 {
		return 0
	}
	if n > math.MaxInt64/4 {
		return math.MaxInt64
	}
	return 4 * ((n + 2) / 3)
}

// Prepare reserves one result-count slot and the actual initial per-stream
// capacity without making the reference discoverable.
func (s *Store) Prepare(ctx context.Context, binding contract.Binding, initial []contract.BlockSpec) (*Writer, error) {
	if err := ctx.Err(); err != nil {
		return nil, contextFault(ctx)
	}
	if !s.enter() {
		return nil, fault("cancelled")
	}
	defer s.leave()

	if err := validateBinding(binding, s.opts.Generation); err != nil {
		return nil, err
	}
	specs, err := validateSpecs(initial, s.opts.Limits.MaxBlocks)
	if err != nil {
		return nil, err
	}
	id, err := s.deps.NewID()
	if err != nil {
		return nil, fmt.Errorf("output: generate result id: %w", err)
	}
	if len(id) != 32 || !isLowerHex(id) {
		return nil, errors.New("output: generated result id is not 32 lowercase hex characters")
	}
	ref := contract.ResultRef(id)

	var reserved int64
	for _, spec := range specs {
		capacity := initialCapacity(spec, s.opts.Limits.InitialBytesPerStream)
		if capacity > math.MaxInt64-reserved {
			return nil, fault("queue_full")
		}
		reserved += capacity
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, fault("cancelled")
	}
	if uint32(len(s.results)) >= s.opts.Limits.MaxResults {
		return nil, fault("queue_full")
	}
	if _, exists := s.results[ref]; exists {
		return nil, errors.New("output: duplicate result id")
	}
	if reserved > s.opts.Limits.MaxUnreadBytesPerResult ||
		s.totalCharge > s.opts.Limits.MaxUnreadBytes-reserved {
		return nil, fault("queue_full")
	}

	r := &result{
		ref:       ref,
		binding:   binding,
		public:    publicBinding(binding),
		state:     "prepared",
		integrity: "pending",
		created:   s.deps.Clock.Now(),
		byIndex:   make(map[uint32]*block, len(specs)),
	}
	for _, spec := range specs {
		b := newBlock(spec, s.opts.Limits.InitialBytesPerStream)
		r.blocks = append(r.blocks, b)
		r.byIndex[spec.Index] = b
	}
	r.charge = reserved
	s.totalCharge += reserved
	s.results[ref] = r
	w := &Writer{store: s, result: r, stop: make(chan struct{})}
	return w, nil
}

func validateBinding(binding contract.Binding, generation contract.Generation) error {
	if binding.Owner.Principal == "" {
		return fault("invalid_argument")
	}
	if binding.Owner.ServerGeneration != generation {
		return fault("generation_changed")
	}
	switch binding.Target.Protocol {
	case "ssh", "rdp":
	default:
		return fault("invalid_argument")
	}
	if binding.TargetID != "" && binding.Target.ID != binding.TargetID {
		return fault("not_found")
	}
	return nil
}

func validateSpecs(initial []contract.BlockSpec, maxBlocks uint32) ([]contract.BlockSpec, error) {
	if uint32(len(initial)) > maxBlocks {
		return nil, fault("invalid_argument")
	}
	out := make([]contract.BlockSpec, len(initial))
	for i, spec := range initial {
		if err := validateSpec(spec, uint32(i)); err != nil {
			return nil, err
		}
		out[i] = spec
	}
	return out, nil
}

func validateSpec(spec contract.BlockSpec, expectedIndex uint32) error {
	if spec.Index != expectedIndex {
		return fault("invalid_argument")
	}
	switch spec.Kind {
	case "text", "image", "binary":
	default:
		return fault("invalid_argument")
	}
	switch spec.Stream {
	case "stdout", "stderr", "result":
	default:
		return fault("invalid_argument")
	}
	if len(spec.MIME) > maxMIMEBytes || !printableASCII(spec.MIME) {
		return faultField("invalid_argument", "name")
	}
	if spec.SizeBytes < 0 || (!spec.SizeKnown && spec.SizeBytes != 0) {
		return faultField("invalid_argument", "size_bytes")
	}
	return nil
}

func printableASCII(s string) bool {
	for _, r := range s {
		if r < 0x20 || r > 0x7e {
			return false
		}
	}
	return true
}

func isLowerHex(s string) bool {
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

func publicBinding(b contract.Binding) contract.PublicBinding {
	return contract.PublicBinding{
		TargetID:         b.TargetID,
		TargetRef:        b.TargetRef,
		ConnectionID:     b.ConnectionID,
		LocalTargetRef:   b.LocalTargetRef,
		ServerGeneration: b.Owner.ServerGeneration,
		AgentGeneration:  b.AgentGeneration,
	}
}

func initialCapacity(spec contract.BlockSpec, initial int64) int64 {
	if spec.SizeKnown && spec.SizeBytes < initial {
		return spec.SizeBytes
	}
	return initial
}

func newBlock(spec contract.BlockSpec, initial int64) *block {
	reserved := initialCapacity(spec, initial)
	size := initial
	if size > maxSegmentBytes {
		size = maxSegmentBytes
	}
	if size <= 0 {
		size = 1
	}
	return &block{
		spec:       spec,
		segSize:    size,
		reserved:   reserved,
		charge:     reserved,
		hash:       newSHA256(),
		currentSeq: -1,
		pendingSeq: -1,
	}
}

// Status returns current metadata without refreshing TTL or triggering cleanup.
func (s *Store) Status(ctx context.Context, owner contract.Owner, ref contract.ResultRef) (contract.ResultInfo, error) {
	if err := ctx.Err(); err != nil {
		return contract.ResultInfo{}, contextFault(ctx)
	}
	if !s.enter() {
		return contract.ResultInfo{}, fault("cancelled")
	}
	defer s.leave()

	s.mu.Lock()
	r := s.results[ref]
	if r == nil {
		expired, generationChanged := s.tombstoneStateLocked(ref, owner)
		s.mu.Unlock()
		switch {
		case generationChanged:
			return contract.ResultInfo{}, fault("generation_changed")
		case expired:
			return contract.ResultInfo{}, faultRef("result_expired", ref)
		case owner.ServerGeneration != "" && owner.ServerGeneration != s.opts.Generation:
			return contract.ResultInfo{}, fault("generation_changed")
		default:
			return contract.ResultInfo{}, faultRef("not_found", ref)
		}
	}
	if err := s.checkOwnerLocked(r, owner); err != nil {
		s.mu.Unlock()
		return contract.ResultInfo{}, err
	}
	if !r.published.Load() || (r.aborting.Load() && r.cleanupErr == nil) {
		s.mu.Unlock()
		return contract.ResultInfo{}, faultRef("not_found", ref)
	}
	info, blocks := s.snapshotBaseLocked(r)
	binding := r.binding
	s.mu.Unlock()

	if err := s.deps.Authorizer.Check(ctx, owner, binding, readTool(binding)); err != nil {
		return contract.ResultInfo{}, authorizerFault(ctx, err)
	}
	s.fillStreams(&info, blocks)
	return info, nil
}

// snapshotBaseLocked captures the scalar result state and the block slice.
// The caller must hold s.mu and must fill stream counters after unlocking.
func (s *Store) snapshotBaseLocked(r *result) (contract.ResultInfo, []*block) {
	state := r.state
	if s.expiredLocked(r) {
		state = "expired"
	}
	integrity := r.integrity
	info := contract.ResultInfo{
		Ref:          r.ref,
		Binding:      r.public,
		State:        state,
		Integrity:    integrity,
		CleanupError: r.cleanupErr,
	}
	if r.expiresAt != nil {
		expiry := *r.expiresAt
		info.ExpiresAt = &expiry
	}
	blocks := append([]*block(nil), r.blocks...)
	return info, blocks
}

func (s *Store) fillStreams(info *contract.ResultInfo, blocks []*block) {
	info.Streams = make([]contract.StreamInfo, 0, len(blocks))
	for _, b := range blocks {
		b.mu.Lock()
		info.Streams = append(info.Streams, contract.StreamInfo{
			Block:          b.spec,
			AcceptedBytes:  b.accepted,
			AvailableBytes: b.accepted - b.acked,
			InitialCursor:  s.cursorToken(info.Ref, b.spec.Index, 0),
		})
		b.mu.Unlock()
	}
}

func (s *Store) expiredLocked(r *result) bool {
	if r.expiring.Load() {
		return true
	}
	return r.terminal.Load() && r.expiresAt != nil && !s.deps.Clock.Now().Before(*r.expiresAt)
}

func (s *Store) checkOwnerLocked(r *result, owner contract.Owner) error {
	if owner.Principal != r.binding.Owner.Principal {
		return faultRef("not_found", r.ref)
	}
	if owner.ServerGeneration != s.opts.Generation || r.binding.Owner.ServerGeneration != s.opts.Generation {
		return fault("generation_changed")
	}
	return nil
}

func readTool(binding contract.Binding) contract.ToolName {
	if binding.Target.Protocol == "ssh" {
		return "ssh_output_read"
	}
	return "rdp_output_read"
}

func authorizerFault(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return contextFault(ctx)
	}
	var f *contract.Fault
	if errors.As(err, &f) {
		return f
	}
	// The authorization layer's foreign/revoked surface is intentionally
	// collapseable to the bounded not_found code here.
	return fault("not_found")
}

// Sweep retries eligible segment removal for every unpinned result, expires
// terminal results and retries pending cleanup without refreshing any TTL.
//
// The block slice of every pinned result is snapshotted under the registry
// lock before any block lock or file I/O is taken, so a concurrent BeginBlock
// append can never race with the sweeper's iteration.
func (s *Store) Sweep(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return contextFault(ctx)
	}
	if !s.enter() {
		return fault("cancelled")
	}
	defer s.leave()

	type sweepWork struct {
		r      *result
		blocks []*block
	}
	now := s.deps.Clock.Now()
	s.mu.Lock()
	var work []sweepWork
	for _, r := range s.results {
		if r.pins != 0 {
			continue
		}
		r.pins++
		work = append(work, sweepWork{r: r, blocks: append([]*block(nil), r.blocks...)})
	}
	s.mu.Unlock()

	failed := false
	for _, item := range work {
		r, blocks := item.r, item.blocks
		action := 0
		s.mu.Lock()
		switch {
		case r.aborting.Load() && r.cleanupErr != nil:
			action = 2 // abort retry
		case r.aborting.Load() && r.cleanupSettled:
			action = 3 // deferred abort deletion
		case !r.aborting.Load() && r.terminal.Load() && r.expiresAt != nil && !now.Before(*r.expiresAt):
			r.expiring.Store(true)
			r.state = "expired"
			action = 1 // expire
		case r.cleanupErr != nil:
			action = 2
		}
		s.mu.Unlock()

		if action == 0 {
			s.retrySegments(r, blocks)
			s.releasePin(r)
			continue
		}
		if action == 3 {
			s.mu.Lock()
			if r.cleanupSettled && s.results[r.ref] == r {
				s.deleteResultLocked(r, false)
			}
			r.pins--
			s.mu.Unlock()
			continue
		}
		out := s.removeAllFiles(blocks)
		if out.failures == 0 {
			s.settleRemovedCharge(r, blocks)
		}
		s.mu.Lock()
		switch {
		case out.failures == 0 && action == 1:
			r.cleanupSettled = true
			s.deleteResultLocked(r, true)
		case out.failures == 0:
			r.cleanupSettled = true
			s.deleteResultLocked(r, false)
		default:
			r.cleanupErr = fault("cleanup_failed")
			failed = true
		}
		r.pins--
		s.mu.Unlock()
		if out.failures != 0 {
			s.rechargeFromFiles(r, blocks)
		}
	}
	if failed {
		return fault("cleanup_failed")
	}
	return nil
}

// releasePin drops one sweep pin.
func (s *Store) releasePin(r *result) {
	s.mu.Lock()
	r.pins--
	s.mu.Unlock()
}

// retrySegments removes only segments that are already consumed or failed.
// It never advances acked and never extends terminal TTL. blocks is the
// caller's snapshot taken under Store.mu.
func (s *Store) retrySegments(r *result, blocks []*block) {
	for _, b := range blocks {
		b.mu.Lock()
		upto := b.acked
		if b.pageSet {
			if end := b.currentPage.Offset + int64(len(b.currentPage.Data)); end > upto {
				upto = end
			}
		}
		s.reclaim(r, b, upto)
		b.mu.Unlock()
	}
}

// Close joins active operations and removes every owned file. A failed
// cleanup leaves the affected result charged, records a bounded immutable
// per-result report that stays readable after closure, and is retried by a
// second Close.
func (s *Store) Close(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return contextFault(ctx)
	}
	s.closeMu.Lock()
	defer s.closeMu.Unlock()

	s.mu.Lock()
	s.closed = true
	s.signalCreditLocked()
	report := closeReportState{attempts: s.report.attempts + 1}
	s.mu.Unlock()
	s.ops.Wait()

	type closeWork struct {
		r      *result
		blocks []*block
	}
	s.mu.Lock()
	var all []closeWork
	for _, r := range s.results {
		all = append(all, closeWork{r: r, blocks: append([]*block(nil), r.blocks...)})
	}
	s.mu.Unlock()

	for _, item := range all {
		r, blocks := item.r, item.blocks
		out := s.removeAllFiles(blocks)
		if out.failures == 0 {
			s.settleRemovedCharge(r, blocks)
		}
		s.mu.Lock()
		if out.failures == 0 {
			r.cleanupSettled = true
			s.deleteResultLocked(r, false)
		} else {
			r.cleanupErr = fault("cleanup_failed")
			report.addFailure(r.ref, out)
		}
		s.mu.Unlock()
		if out.failures != 0 {
			s.rechargeFromFiles(r, blocks)
		}
	}

	s.mu.Lock()
	s.report = report
	s.mu.Unlock()
	if report.totalFailures != 0 {
		return fault("cleanup_failed")
	}
	return nil
}

func (s *Store) enter() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.ops.Add(1)
	return true
}

func (s *Store) leave() { s.ops.Done() }

func (s *Store) signalCreditLocked() {
	close(s.credit)
	s.credit = make(chan struct{})
}

// commitBlockCharge publishes a block charge. The caller holds b.mu. A stale
// pin may commit after the result was removed from the ledger; that commit is
// inert so a dead result can never underflow the shared total.
func (s *Store) commitBlockCharge(r *result, b *block) {
	charge := chargeFor(b.reserved, b.accepted, b.acked, b.unremoved)
	s.mu.Lock()
	if s.results[r.ref] != r || r.cleanupSettled {
		// A stale pin may commit after cleanup detached every segment or after
		// the result left the ledger. The result owns no physical bytes any
		// more, so the commit is inert and can never underflow the total.
		b.charge = 0
		s.mu.Unlock()
		return
	}
	delta := charge - b.charge
	if delta < 0 && r.charge+delta < 0 {
		delta = -r.charge
	}
	b.charge = charge
	r.charge += delta
	s.totalCharge += delta
	if s.totalCharge < 0 {
		s.totalCharge = 0
	}
	if delta < 0 {
		s.signalCreditLocked()
	}
	s.mu.Unlock()
}

// reclaim attempts to remove every segment fully covered by the physical
// retention boundary. The caller holds b.mu. Removing bytes that are still
// logically unacknowledged is safe when they are retained in currentPage's
// memory; unremoved accounting only counts acknowledged bytes that remain.
func (s *Store) reclaim(r *result, b *block, upto int64) {
	var keep, eligible []*segment
	for _, seg := range b.segs {
		if seg.end <= upto {
			eligible = append(eligible, seg)
		} else {
			keep = append(keep, seg)
		}
	}
	b.segs = keep
	for _, seg := range eligible {
		if seg.file != nil {
			if err := seg.file.Close(); err != nil {
				seg.removalFailed = true
				b.segs = append(b.segs, seg)
				continue
			}
			seg.file = nil
		}
		if err := s.deps.RemoveFile(seg.name); err != nil {
			seg.removalFailed = true
			b.segs = append(b.segs, seg)
			continue
		}
	}
	var unremoved int64
	for _, seg := range b.segs {
		if seg.removalFailed && seg.end <= b.acked {
			unremoved += seg.end - seg.start
		}
	}
	b.unremoved = unremoved
	s.commitBlockCharge(r, b)
}

// settleRemovedCharge zeroes the charge owned by blocks whose segments were
// all removed. The caller must not hold s.mu or b.mu.
func (s *Store) settleRemovedCharge(r *result, blocks []*block) {
	for _, b := range blocks {
		b.mu.Lock()
		b.unremoved = 0
		b.charge = 0
		b.mu.Unlock()
	}
	s.mu.Lock()
	if s.results[r.ref] == r && r.charge != 0 {
		delta := -r.charge
		r.charge = 0
		s.totalCharge += delta
		if s.totalCharge < 0 {
			s.totalCharge = 0
		}
		s.signalCreditLocked()
	}
	s.mu.Unlock()
}

func (s *Store) deleteResultLocked(r *result, tombstone bool) bool {
	if s.results[r.ref] != r {
		return false
	}
	delete(s.results, r.ref)
	if r.charge > 0 {
		s.totalCharge -= r.charge
	}
	r.charge = 0
	if s.totalCharge < 0 {
		s.totalCharge = 0
	}
	if tombstone {
		s.addTombstoneLocked(r)
	}
	s.signalCreditLocked()
	return true
}

func (s *Store) addTombstoneLocked(r *result) {
	if _, exists := s.tombstones[r.ref]; exists {
		return
	}
	for len(s.tombOrder) >= s.tombCap {
		oldest := s.tombOrder[0]
		s.tombOrder = s.tombOrder[1:]
		delete(s.tombstones, oldest)
	}
	s.tombstones[r.ref] = tombstone{
		principal:  r.binding.Owner.Principal,
		generation: r.binding.Owner.ServerGeneration,
		at:         s.deps.Clock.Now(),
	}
	s.tombOrder = append(s.tombOrder, r.ref)
}

func (s *Store) tombstoneStateLocked(ref contract.ResultRef, owner contract.Owner) (expired, generationChanged bool) {
	t, ok := s.tombstones[ref]
	if !ok || t.principal != owner.Principal {
		return false, false
	}
	if t.generation != owner.ServerGeneration {
		return false, true
	}
	return true, false
}

// cleanupOutcome records one removeAllFiles pass. failures is exact; segments
// holds at most closeReportMaxSegments names so the close report stays
// bounded.
type cleanupOutcome struct {
	failures int
	segments []CleanupSegment
}

// removeAllFiles removes every segment in the caller's block snapshot. It
// performs no I/O while holding the global accounting lock: each block is
// detached under its own lock, then the injected removal runs unlocked.
func (s *Store) removeAllFiles(blocks []*block) cleanupOutcome {
	var out cleanupOutcome
	for _, b := range blocks {
		b.mu.Lock()
		segs := b.segs
		b.segs = nil
		b.mu.Unlock()

		for _, seg := range segs {
			failed := false
			if seg.file != nil {
				if err := seg.file.Close(); err != nil {
					failed = true
				} else {
					seg.file = nil
				}
			}
			if !failed {
				if err := s.deps.RemoveFile(seg.name); err != nil {
					failed = true
				}
			}
			if failed {
				seg.removalFailed = true
				out.failures++
				b.mu.Lock()
				b.segs = append(b.segs, seg)
				b.mu.Unlock()
				if len(out.segments) < closeReportMaxSegments {
					out.segments = append(out.segments, CleanupSegment{Name: seg.name, Bytes: seg.end - seg.start})
				}
			}
		}
	}
	return out
}

// rechargeFromFiles makes the retained file bytes the charged amount after a
// cleanup failure. It is called without s.mu and resets each block's retained
// bytes and failed-acknowledged bytes coherently with the new charge.
func (s *Store) rechargeFromFiles(r *result, blocks []*block) {
	var charged int64
	for _, b := range blocks {
		b.mu.Lock()
		var unremoved int64
		for _, seg := range b.segs {
			if seg.removalFailed && seg.end <= b.acked {
				unremoved += seg.end - seg.start
			}
		}
		b.unremoved = unremoved
		b.charge = chargeFor(b.reserved, b.accepted, b.acked, unremoved)
		charged += b.charge
		b.mu.Unlock()
	}
	s.mu.Lock()
	if s.results[r.ref] == r {
		delta := charged - r.charge
		r.charge = charged
		s.totalCharge += delta
		if s.totalCharge < 0 {
			s.totalCharge = 0
		}
		if delta < 0 {
			s.signalCreditLocked()
		}
	}
	s.mu.Unlock()
}

// CleanupSegment names one private segment file that survived cleanup. Name is
// the opaque name passed to Dependencies.RemoveFile, never a host path.
type CleanupSegment struct {
	Name  string
	Bytes int64
}

// CleanupFailure reports one result whose private files remained after Close.
type CleanupFailure struct {
	Ref           contract.ResultRef
	Segments      []CleanupSegment
	TotalSegments int
}

// CloseReport is an immutable bounded snapshot of the most recent Close
// cleanup attempt. Failures beyond the fixed caps stay counted in
// TotalFailures/TotalSegments but are omitted from the slices.
type CloseReport struct {
	Attempts      uint64
	Failures      []CleanupFailure
	TotalFailures int
	Truncated     bool
}

// closeReportState is the store-owned mutable form; it is guarded by Store.mu.
type closeReportState struct {
	attempts      uint64
	failures      []CleanupFailure
	totalFailures int
	truncated     bool
}

func (st *closeReportState) addFailure(ref contract.ResultRef, out cleanupOutcome) {
	st.totalFailures++
	if len(st.failures) >= closeReportMaxResults {
		st.truncated = true
		return
	}
	segments := append([]CleanupSegment(nil), out.segments...)
	if len(segments) < out.failures {
		st.truncated = true
	}
	st.failures = append(st.failures, CleanupFailure{
		Ref:           ref,
		Segments:      segments,
		TotalSegments: out.failures,
	})
}

// CloseReport returns a deep copy of the last Close cleanup report. It stays
// readable after the store is closed and never exposes store-owned slices.
func (s *Store) CloseReport() CloseReport {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := CloseReport{
		Attempts:      s.report.attempts,
		TotalFailures: s.report.totalFailures,
		Truncated:     s.report.truncated,
	}
	if len(s.report.failures) == 0 {
		return out
	}
	out.Failures = make([]CleanupFailure, len(s.report.failures))
	for i, f := range s.report.failures {
		out.Failures[i] = f
		out.Failures[i].Segments = append([]CleanupSegment(nil), f.Segments...)
	}
	return out
}
