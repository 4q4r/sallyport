// Package input implements bounded private input stages for SSH commands and
// RDP file receivers. Admission reserves the declared bytes before any stage
// or destination effect; the destination role alone performs the one latched
// atomic replacement after full length and digest verification.
package input

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"hash"
	"io"
	"math"
	"os"
	"sync"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
)

const (
	purposeSSHCommand = contract.UploadPurpose("ssh_command")
	purposeRDPFile    = contract.UploadPurpose("rdp_file")

	roleCommand     = contract.StageRole("command")
	roleRelay       = contract.StageRole("relay")
	roleDestination = contract.StageRole("destination")

	stateReceiving  = contract.State("receiving")
	stateReady      = contract.State("ready")
	stateCommitting = contract.State("committing")
	stateCompleted  = contract.State("completed")
	stateFailed     = contract.State("failed")
	stateCancelled  = contract.State("cancelled")
	stateUnknown    = contract.State("unknown")
	stateExpired    = contract.State("expired")

	outcomeNotAttempted = contract.CommitOutcome("not_attempted")
	outcomeCommitted    = contract.CommitOutcome("committed")
	outcomeFailed       = contract.CommitOutcome("failed")
	outcomeUnknown      = contract.CommitOutcome("unknown")

	maxReceiptEntries = int64(4096)
)

// Store owns bounded private stages, ready command claims and terminal receipts
// for one server generation.
type Store struct {
	limits     contract.InputLimits
	generation contract.Generation
	deps       Dependencies

	mu      sync.Mutex
	records map[contract.UploadID]*record
	directs map[*record]struct{}
	charged int64
	closed  bool
}

// Claim is one exclusive command lease. All fields are guarded by the owning
// store's mutex.
type Claim struct {
	store    *Store
	record   *record
	direct   bool
	opened   bool
	released bool
}

// Options describes one receiver store generation and its global limits.
type Options struct {
	Limits     contract.InputLimits
	Generation contract.Generation
}

// AtomicFile is one prepared destination staging file. It is satisfied by the
// W3 privatefs atomic target through a composition-root adapter.
type AtomicFile interface {
	File() *os.File
	Commit(context.Context) (contract.CommitOutcome, error)
	Abort(context.Context) error
}

// Authorizer is the current access policy plus revocation state.
type Authorizer interface {
	Check(context.Context, contract.Owner, contract.Binding, contract.ToolName) error
}

// Dependencies are the lifecycle ports of the shared composition root.
type Dependencies struct {
	OpenFile      func(string) (*os.File, error)
	RemoveFile    func(string) error
	PrepareAtomic func(context.Context, string, []string, int64) (AtomicFile, error)
	Authorizer    Authorizer
	Clock         contract.Clock
	NewID         contract.NewID
}

type record struct {
	id         contract.UploadID
	hidden     bool
	binding    contract.Binding
	purpose    contract.UploadPurpose
	role       contract.StageRole
	size       int64
	digest     [32]byte
	chunkBytes int64
	ttl        time.Duration
	accepted   int64

	state   contract.State
	outcome contract.CommitOutcome
	fault   *contract.Fault
	expires time.Time

	file       *os.File
	atomic     AtomicFile
	atomicDone bool
	stageName  string
	removed    bool
	hash       hash.Hash
	charged    bool
	unresolved bool
	claim      *Claim
}

// NewStore validates one global input policy and its lifecycle ports.
func NewStore(opts Options, deps Dependencies) (*Store, error) {
	if err := validateLimits(opts.Limits); err != nil {
		return nil, err
	}
	if opts.Generation == "" {
		return nil, errors.New("input: empty store generation")
	}
	if deps.OpenFile == nil || deps.RemoveFile == nil || deps.PrepareAtomic == nil ||
		deps.Authorizer == nil || deps.Clock == nil || deps.NewID == nil {
		return nil, errors.New("input: incomplete dependencies")
	}
	return &Store{
		limits:     opts.Limits,
		generation: opts.Generation,
		deps:       deps,
		records:    make(map[contract.UploadID]*record),
		directs:    make(map[*record]struct{}),
	}, nil
}

func validateLimits(l contract.InputLimits) error {
	if l.ChunkBytes <= 0 || l.MaxUploadBytes <= 0 || l.MaxStagingBytes <= 0 ||
		l.MaxUploads == 0 || l.UploadIdleTTL <= 0 {
		return errors.New("input: limits must be positive")
	}
	if l.ChunkBytes > l.MaxUploadBytes || l.MaxUploadBytes > l.MaxStagingBytes {
		return errors.New("input: limits are not ordered chunk<=upload<=staging")
	}
	if chunkCount(l.MaxUploadBytes, l.ChunkBytes) > maxReceiptEntries {
		return errors.New("input: declared upload would exceed the bounded receipt entries")
	}
	return nil
}

// effectiveLimits intersects the global policy with the authorized target
// profile. A zero profile field means "not narrowed" for that field.
func (s *Store) effectiveLimits(b contract.Binding) (contract.InputLimits, error) {
	eff := s.limits
	t := b.Target.Limits.Input
	if t.ChunkBytes > 0 && t.ChunkBytes < eff.ChunkBytes {
		eff.ChunkBytes = t.ChunkBytes
	}
	if t.MaxUploadBytes > 0 && t.MaxUploadBytes < eff.MaxUploadBytes {
		eff.MaxUploadBytes = t.MaxUploadBytes
	}
	if t.MaxStagingBytes > 0 && t.MaxStagingBytes < eff.MaxStagingBytes {
		eff.MaxStagingBytes = t.MaxStagingBytes
	}
	if t.MaxUploads > 0 && t.MaxUploads < eff.MaxUploads {
		eff.MaxUploads = t.MaxUploads
	}
	if t.UploadIdleTTL > 0 && t.UploadIdleTTL < eff.UploadIdleTTL {
		eff.UploadIdleTTL = t.UploadIdleTTL
	}
	if err := validateLimits(eff); err != nil {
		return contract.InputLimits{}, fault("invalid_argument")
	}
	if chunkCount(eff.MaxUploadBytes, eff.ChunkBytes) > maxReceiptEntries {
		return contract.InputLimits{}, fault("request_too_large")
	}
	return eff, nil
}

// Begin reserves the complete declared size and one stage slot before it
// creates the private receiver. No destination path is opened or modified.
func (s *Store) Begin(ctx context.Context, call contract.Call, req contract.UploadBegin) (contract.UploadInfo, error) {
	if err := contextFault(ctx); err != nil {
		return contract.UploadInfo{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return contract.UploadInfo{}, fault("cancelled")
	}
	if err := s.authorize(ctx, call.Owner, req.Binding, uploadTool(req.Purpose, "begin")); err != nil {
		return contract.UploadInfo{}, err
	}
	if err := validateBegin(req, s.generation); err != nil {
		return contract.UploadInfo{}, err
	}
	eff, err := s.effectiveLimits(req.Binding)
	if err != nil {
		return contract.UploadInfo{}, err
	}
	if req.SizeBytes < 0 {
		return contract.UploadInfo{}, fault("invalid_argument")
	}
	if req.SizeBytes > eff.MaxUploadBytes {
		return contract.UploadInfo{}, fault("request_too_large")
	}
	if chunkCount(req.SizeBytes, eff.ChunkBytes) > maxReceiptEntries {
		return contract.UploadInfo{}, fault("request_too_large")
	}
	if int64(len(s.records)+len(s.directs)) >= int64(eff.MaxUploads) {
		return contract.UploadInfo{}, fault("staging_full")
	}
	if req.SizeBytes > eff.MaxStagingBytes || s.charged > eff.MaxStagingBytes-req.SizeBytes {
		return contract.UploadInfo{}, fault("staging_full")
	}

	id, err := s.newID()
	if err != nil {
		return contract.UploadInfo{}, fault("invalid_argument")
	}
	now := s.deps.Clock.Now()
	expires := now.Add(eff.UploadIdleTTL)
	info := contract.UploadInfo{
		ID:            id,
		Binding:       publicBinding(req.Binding),
		Purpose:       req.Purpose,
		SizeBytes:     req.SizeBytes,
		AcceptedBytes: 0,
		NextOffset:    0,
		ChunkBytes:    eff.ChunkBytes,
		State:         stateReceiving,
		Outcome:       outcomeNotAttempted,
		ExpiresAt:     expires,
	}
	if err := applyGate(call, "upload_begin", info); err != nil {
		return contract.UploadInfo{}, err
	}

	stageName := "input-" + string(id) + ".part"
	var file *os.File
	var atomic AtomicFile
	if req.Purpose == purposeRDPFile && req.Role == roleDestination {
		atomic, err = s.deps.PrepareAtomic(ctx, req.Path, req.Binding.Target.AllowedPaths, req.SizeBytes)
		if err != nil {
			return contract.UploadInfo{}, fault("invalid_argument")
		}
		if atomic == nil {
			return contract.UploadInfo{}, fault("invalid_argument")
		}
		file = atomic.File()
		if file == nil {
			if abortErr := atomic.Abort(context.WithoutCancel(ctx)); abortErr != nil {
				return contract.UploadInfo{}, fault("cleanup_failed")
			}
			return contract.UploadInfo{}, fault("invalid_argument")
		}
	} else {
		file, err = s.deps.OpenFile(stageName)
		if err != nil {
			return contract.UploadInfo{}, fault("staging_full")
		}
	}

	r := &record{
		id:         id,
		binding:    req.Binding,
		purpose:    req.Purpose,
		role:       req.Role,
		size:       req.SizeBytes,
		digest:     req.SHA256,
		chunkBytes: eff.ChunkBytes,
		ttl:        eff.UploadIdleTTL,
		state:      stateReceiving,
		outcome:    outcomeNotAttempted,
		expires:    expires,
		file:       file,
		atomic:     atomic,
		stageName:  stageName,
		hash:       sha256.New(),
		charged:    true,
	}
	s.records[id] = r
	s.charged += req.SizeBytes
	return r.info(), nil
}

func validateCommandBinding(binding contract.Binding) error {
	if binding.AgentGeneration != "" {
		return fault("invalid_argument")
	}
	if binding.Target.Protocol != contract.Protocol("ssh") {
		return fault("invalid_argument")
	}
	return nil
}

func validateBegin(req contract.UploadBegin, generation contract.Generation) error {
	switch req.Purpose {
	case purposeSSHCommand:
		if req.Role != roleCommand || req.Path != "" {
			return fault("invalid_argument")
		}
		if err := validateCommandBinding(req.Binding); err != nil {
			return err
		}
	case purposeRDPFile:
		if req.Binding.Target.Protocol != contract.Protocol("rdp") {
			return fault("invalid_argument")
		}
		switch req.Role {
		case roleRelay:
			if req.Path != "" || req.Binding.AgentGeneration == "" {
				return fault("invalid_argument")
			}
		case roleDestination:
			if req.Path == "" || req.Binding.AgentGeneration != generation {
				return fault("invalid_argument")
			}
		default:
			return fault("invalid_argument")
		}
	default:
		return fault("invalid_argument")
	}
	return nil
}

// Chunk accepts one fixed-offset chunk. Only a newly accepted chunk advances
// the idle deadline; an identical accepted retry retransmits its ACK.
func (s *Store) Chunk(ctx context.Context, call contract.Call, req contract.UploadChunk) (contract.ChunkReceipt, error) {
	if err := contextFault(ctx); err != nil {
		return contract.ChunkReceipt{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.records[req.ID]
	if r == nil || s.closed {
		return contract.ChunkReceipt{}, fault("not_found")
	}
	if err := s.authorize(ctx, call.Owner, r.binding, uploadTool(r.purpose, "chunk")); err != nil {
		return contract.ChunkReceipt{}, err
	}
	if r.claim != nil {
		return contract.ChunkReceipt{}, fault("invalid_argument")
	}
	if r.state != stateReceiving {
		return contract.ChunkReceipt{}, fault("invalid_argument")
	}
	now := s.deps.Clock.Now()
	if !r.expires.IsZero() && !now.Before(r.expires) {
		return contract.ChunkReceipt{}, fault("result_expired")
	}

	data := req.Data
	if len(data) == 0 || req.Offset < 0 {
		return contract.ChunkReceipt{}, fault("invalid_argument")
	}
	if int64(len(data)) > r.chunkBytes {
		return contract.ChunkReceipt{}, fault("request_too_large")
	}

	var (
		duplicate bool
		next      int64
	)
	switch {
	case req.Offset == r.accepted:
		expected, err := acceptChunk(req.Offset, int64(len(data)), r.accepted, r.size, r.chunkBytes)
		if err != nil {
			return contract.ChunkReceipt{}, fault("invalid_argument")
		}
		next = expected
	case req.Offset < r.accepted:
		if err := retryChunk(req.Offset, int64(len(data)), r.accepted, r.size, r.chunkBytes); err != nil {
			return contract.ChunkReceipt{}, fault("invalid_argument")
		}
		retained := make([]byte, len(data))
		if _, err := r.file.ReadAt(retained, req.Offset); err != nil {
			return contract.ChunkReceipt{}, fault("invalid_argument")
		}
		if !bytes.Equal(retained, data) {
			return contract.ChunkReceipt{}, fault("invalid_argument")
		}
		duplicate = true
	default:
		return contract.ChunkReceipt{}, fault("invalid_argument")
	}

	receipt := contract.ChunkReceipt{
		Upload:    r.info(),
		Offset:    req.Offset,
		Length:    int64(len(data)),
		Duplicate: duplicate,
	}
	if err := applyGate(call, "upload_chunk", receipt); err != nil {
		return contract.ChunkReceipt{}, err
	}
	if duplicate {
		return receipt, nil
	}
	if _, err := r.file.WriteAt(data, req.Offset); err != nil {
		return contract.ChunkReceipt{}, fault("staging_full")
	}
	_, _ = r.hash.Write(data)
	r.accepted = next
	r.expires = now.Add(r.ttl)
	return contract.ChunkReceipt{
		Upload: r.info(),
		Offset: req.Offset,
		Length: int64(len(data)),
	}, nil
}

// Commit seals a fully verified command/relay stage as ready. A destination
// role performs exactly one latched replacement; its terminal outcome is
// cached and never retried.
func (s *Store) Commit(ctx context.Context, call contract.Call, id contract.UploadID) (contract.UploadInfo, error) {
	if err := contextFault(ctx); err != nil {
		return contract.UploadInfo{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.records[id]
	if r == nil || s.closed {
		return contract.UploadInfo{}, fault("not_found")
	}
	if err := s.authorize(ctx, call.Owner, r.binding, uploadTool(r.purpose, "commit")); err != nil {
		return contract.UploadInfo{}, err
	}
	if r.claim != nil {
		return r.info(), fault("invalid_argument")
	}

	switch r.state {
	case stateCompleted, stateFailed, stateCancelled, stateUnknown:
		info := r.info()
		if err := applyGate(call, "upload_commit", info); err != nil {
			return info, err
		}
		return info, nil
	case stateReady:
		info := r.info()
		if !r.expires.IsZero() && !s.deps.Clock.Now().Before(r.expires) {
			info.State = stateExpired
			info.Fault = fault("result_expired")
			return info, fault("result_expired")
		}
		if err := applyGate(call, "upload_commit", info); err != nil {
			return info, err
		}
		return info, nil
	case stateReceiving:
	default:
		return r.info(), fault("invalid_argument")
	}

	now := s.deps.Clock.Now()
	if !r.expires.IsZero() && !now.Before(r.expires) {
		return r.expiredInfo(), fault("result_expired")
	}
	if r.accepted != r.size {
		return r.info(), fault("invalid_argument")
	}
	sum := r.hash.Sum(nil)
	var digest [32]byte
	copy(digest[:], sum)
	if digest != r.digest {
		candidate := r.infoState(stateFailed, outcomeNotAttempted, fault("integrity_failed"))
		if err := applyGate(call, "upload_commit", candidate); err != nil {
			return r.info(), err
		}
		cleanupErr := s.cleanupRecord(ctx, r)
		r.state = stateFailed
		r.outcome = outcomeNotAttempted
		if cleanupErr != nil {
			r.fault = fault("cleanup_failed")
		} else {
			r.fault = fault("integrity_failed")
			s.releaseCharge(r)
		}
		return r.info(), nil
	}

	if r.purpose == purposeRDPFile && r.role == roleDestination {
		candidate := r.infoState(stateCommitting, outcomeNotAttempted, nil)
		if err := applyGate(call, "upload_commit", candidate); err != nil {
			return r.info(), err
		}
		r.state = stateCommitting
		outcome, commitErr := r.atomic.Commit(ctx)
		r.file = nil
		switch outcome {
		case outcomeCommitted:
			r.state = stateCompleted
			r.outcome = outcomeCommitted
			r.fault = nil
			r.atomicDone = true
			r.removed = true
			s.releaseCharge(r)
		case outcomeFailed:
			r.state = stateFailed
			r.outcome = outcomeFailed
			if commitErr != nil {
				// W3 joins any discarded-stage cleanup failure into this error;
				// W5 cannot distinguish it from the replacement failure, so it
				// conservatively surfaces a bounded cleanup fault.
				r.fault = fault("cleanup_failed")
			} else {
				r.fault = nil
			}
			r.atomicDone = true
			r.removed = true
			// A known failed replacement stays charged until its terminal
			// receipt expires; only a successful cleanup returns capacity.
		case outcomeNotAttempted:
			// The target did not attempt the replacement; abort the retained
			// stage so its temporary allowance is returned.
			if cleanupErr := s.cleanupRecord(ctx, r); cleanupErr != nil {
				r.state = stateFailed
				r.outcome = outcomeNotAttempted
				r.fault = fault("cleanup_failed")
			} else {
				r.state = stateFailed
				r.outcome = outcomeNotAttempted
				r.fault = nil
				s.releaseCharge(r)
			}
		default:
			r.state = stateUnknown
			r.outcome = outcomeUnknown
			r.fault = fault("outcome_unknown")
			r.atomicDone = true
			r.removed = true
			r.unresolved = true
		}
		return r.info(), nil
	}

	candidate := r.infoState(stateReady, outcomeNotAttempted, nil)
	if err := applyGate(call, "upload_commit", candidate); err != nil {
		return r.info(), err
	}
	r.state = stateReady
	r.outcome = outcomeNotAttempted
	r.fault = nil
	return r.info(), nil
}

// Abort cancels an unclaimed receiving or ready stage. Terminal outcomes are
// cached and cannot be undone.
func (s *Store) Abort(ctx context.Context, call contract.Call, id contract.UploadID) (contract.UploadInfo, error) {
	if err := contextFault(ctx); err != nil {
		return contract.UploadInfo{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.records[id]
	if r == nil || s.closed {
		return contract.UploadInfo{}, fault("not_found")
	}
	if err := s.authorize(ctx, call.Owner, r.binding, uploadTool(r.purpose, "abort")); err != nil {
		return contract.UploadInfo{}, err
	}

	switch r.state {
	case stateCompleted, stateFailed, stateCancelled, stateUnknown:
		info := r.info()
		if err := applyGate(call, "upload_abort", info); err != nil {
			return info, err
		}
		return info, nil
	}
	if r.claim != nil {
		return r.info(), fault("invalid_argument")
	}
	if r.state != stateReceiving && r.state != stateReady {
		return r.info(), fault("invalid_argument")
	}
	candidate := r.infoState(stateCancelled, outcomeNotAttempted, nil)
	if err := applyGate(call, "upload_abort", candidate); err != nil {
		return r.info(), err
	}
	if cleanupErr := s.cleanupRecord(ctx, r); cleanupErr != nil {
		r.fault = fault("cleanup_failed")
		return r.info(), fault("cleanup_failed")
	}
	r.state = stateCancelled
	r.outcome = outcomeNotAttempted
	r.fault = nil
	s.releaseCharge(r)
	return r.info(), nil
}

// Status reports bounded metadata. It is a read: it never renews the idle
// deadline, never cleans a stage and never publishes another owner's handle.
func (s *Store) Status(ctx context.Context, owner contract.Owner, id contract.UploadID) (contract.UploadInfo, error) {
	if err := contextFault(ctx); err != nil {
		return contract.UploadInfo{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.records[id]
	if r == nil || s.closed {
		return contract.UploadInfo{}, fault("not_found")
	}
	if err := s.authorize(ctx, owner, r.binding, uploadTool(r.purpose, "status")); err != nil {
		return contract.UploadInfo{}, err
	}
	info := r.info()
	if r.claim == nil && !r.expires.IsZero() && !s.deps.Clock.Now().Before(r.expires) &&
		(r.state == stateReceiving || r.state == stateReady) {
		info.State = stateExpired
		info.Fault = fault("result_expired")
	}
	return info, nil
}

// ClaimCommand exclusively pins a ready SSH command stage. The stage TTL stops
// for the queued/blocked/running job lifetime.
func (s *Store) ClaimCommand(ctx context.Context, call contract.Call, id contract.UploadID, binding contract.Binding) (*Claim, error) {
	if err := contextFault(ctx); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.records[id]
	if r == nil || s.closed {
		return nil, fault("not_found")
	}
	if !sameBinding(r.binding, binding) {
		return nil, fault("not_found")
	}
	if err := s.authorize(ctx, call.Owner, r.binding, "ssh_execute"); err != nil {
		return nil, err
	}
	if r.purpose != purposeSSHCommand || r.role != roleCommand {
		return nil, fault("invalid_argument")
	}
	if r.state != stateReady || r.claim != nil {
		return nil, fault("invalid_argument")
	}
	if !r.expires.IsZero() && !s.deps.Clock.Now().Before(r.expires) {
		return nil, fault("result_expired")
	}
	c := &Claim{store: s, record: r}
	r.claim = c
	return c, nil
}

// PrepareDirectCommand creates one charged private claim without publishing an
// upload ID. The owning job either publishes its job receipt or releases it.
func (s *Store) PrepareDirectCommand(ctx context.Context, binding contract.Binding, data []byte) (*Claim, error) {
	if err := contextFault(ctx); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, fault("cancelled")
	}
	if binding.Owner.ServerGeneration != s.generation {
		return nil, fault("not_found")
	}
	if err := validateCommandBinding(binding); err != nil {
		return nil, err
	}
	eff, err := s.effectiveLimits(binding)
	if err != nil {
		return nil, err
	}
	if err := s.deps.Authorizer.Check(ctx, binding.Owner, binding, "ssh_execute"); err != nil {
		return nil, fault("not_found")
	}
	size := int64(len(data))
	if size == 0 {
		return nil, fault("invalid_argument")
	}
	if size > eff.MaxUploadBytes {
		return nil, fault("request_too_large")
	}
	if int64(len(s.records)+len(s.directs)) >= int64(eff.MaxUploads) {
		return nil, fault("staging_full")
	}
	if size > eff.MaxStagingBytes || s.charged > eff.MaxStagingBytes-size {
		return nil, fault("staging_full")
	}
	id, err := s.newID()
	if err != nil {
		return nil, fault("invalid_argument")
	}
	now := s.deps.Clock.Now()
	stageName := "input-" + string(id) + ".part"
	file, err := s.deps.OpenFile(stageName)
	if err != nil {
		return nil, fault("staging_full")
	}
	if _, err := file.WriteAt(data, 0); err != nil {
		closeErr := closeStage(file)
		removeErr := removeStage(s.deps.RemoveFile, stageName)
		if closeErr != nil || removeErr != nil {
			return nil, fault("cleanup_failed")
		}
		return nil, fault("staging_full")
	}
	r := &record{
		id:         id,
		hidden:     true,
		binding:    binding,
		purpose:    purposeSSHCommand,
		role:       roleCommand,
		size:       size,
		chunkBytes: eff.ChunkBytes,
		ttl:        eff.UploadIdleTTL,
		accepted:   size,
		state:      stateReady,
		outcome:    outcomeNotAttempted,
		expires:    now.Add(eff.UploadIdleTTL),
		file:       file,
		stageName:  stageName,
		charged:    true,
	}
	c := &Claim{store: s, record: r, direct: true}
	r.claim = c
	s.directs[r] = struct{}{}
	s.charged += size
	return c, nil
}

// Open exposes one readable view of the claimed bytes. It re-authorizes and
// may be called only once.
func (c *Claim) Open(ctx context.Context) (io.ReadCloser, error) {
	if c == nil || c.store == nil || c.record == nil {
		return nil, fault("invalid_argument")
	}
	if err := contextFault(ctx); err != nil {
		return nil, err
	}
	s := c.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.released {
		return nil, fault("invalid_argument")
	}
	if c.opened {
		return nil, fault("invalid_argument")
	}
	if s.closed {
		return nil, fault("cancelled")
	}
	r := c.record
	if r.file == nil {
		return nil, fault("invalid_argument")
	}
	if err := s.authorize(ctx, r.binding.Owner, r.binding, "ssh_execute"); err != nil {
		return nil, err
	}
	c.opened = true
	return io.NopCloser(io.NewSectionReader(r.file, 0, r.size)), nil
}

// Release accounts for the claimed stage. A cleanup failure keeps the bytes
// charged and observable; a repeated release is a bounded no-op.
func (c *Claim) Release(ctx context.Context) error {
	if c == nil || c.store == nil || c.record == nil {
		return fault("invalid_argument")
	}
	s := c.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.released {
		return nil
	}
	if s.closed {
		c.released = true
		return nil
	}
	r := c.record
	if err := s.cleanupRecord(ctx, r); err != nil {
		r.fault = fault("cleanup_failed")
		return fault("cleanup_failed")
	}
	r.state = stateCompleted
	r.outcome = outcomeNotAttempted
	r.fault = nil
	r.expires = s.deps.Clock.Now().Add(r.ttl)
	r.claim = nil
	c.released = true
	s.releaseCharge(r)
	if c.direct {
		delete(s.directs, r)
	}
	return nil
}

// Sweep removes expired, unclaimed stages and terminal receipts. A failed
// cleanup retains the record and its capacity until a later sweep accounts it.
func (s *Store) Sweep(ctx context.Context) error {
	if err := contextFault(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	now := s.deps.Clock.Now()
	var first *contract.Fault
	collect := func(r *record) {
		if r.claim != nil || r.expires.IsZero() || now.Before(r.expires) {
			return
		}
		if err := s.cleanupRecord(ctx, r); err != nil {
			r.fault = fault("cleanup_failed")
			if first == nil {
				first = r.fault
			}
			return
		}
		if !r.unresolved {
			s.releaseCharge(r)
		}
		if r.hidden {
			delete(s.directs, r)
			return
		}
		delete(s.records, r.id)
	}
	for _, r := range s.records {
		collect(r)
	}
	for r := range s.directs {
		collect(r)
	}
	if first != nil {
		return first
	}
	return nil
}

// Close cleans every tracked stage and claim. It stays retryable until all
// owned cleanup succeeds; after that it is an idempotent closed store.
func (s *Store) Close(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	var first *contract.Fault
	cleanup := func(r *record) bool {
		if err := s.cleanupRecord(ctx, r); err != nil {
			r.fault = fault("cleanup_failed")
			if first == nil {
				first = r.fault
			}
			return false
		}
		if r.claim != nil {
			r.claim.released = true
			r.claim = nil
		}
		s.releaseCharge(r)
		return true
	}
	for id, r := range s.records {
		if cleanup(r) {
			delete(s.records, id)
		}
	}
	for r := range s.directs {
		if cleanup(r) {
			delete(s.directs, r)
		}
	}
	if first != nil {
		return first
	}
	s.closed = true
	s.charged = 0
	return nil
}

func (s *Store) authorize(ctx context.Context, owner contract.Owner, binding contract.Binding, tool contract.ToolName) error {
	if owner != binding.Owner || owner.ServerGeneration != s.generation {
		return fault("not_found")
	}
	if err := s.deps.Authorizer.Check(ctx, owner, binding, tool); err != nil {
		return fault("not_found")
	}
	return nil
}

func (s *Store) newID() (contract.UploadID, error) {
	raw, err := s.deps.NewID()
	if err != nil {
		return "", err
	}
	if len(raw) != 32 {
		return "", errors.New("input: id must be 32 lowercase hexadecimal digits")
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return "", errors.New("input: id must be 32 lowercase hexadecimal digits")
		}
	}
	id := contract.UploadID(raw)
	if _, exists := s.records[id]; exists {
		return "", errors.New("input: duplicate id")
	}
	for r := range s.directs {
		if r.id == id {
			return "", errors.New("input: duplicate id")
		}
	}
	return id, nil
}

func (s *Store) cleanupRecord(ctx context.Context, r *record) error {
	if r.removed {
		return nil
	}
	if r.atomic != nil {
		if r.atomicDone {
			r.removed = true
			return nil
		}
		if err := r.atomic.Abort(context.WithoutCancel(ctx)); err != nil {
			return err
		}
		r.atomicDone = true
		r.removed = true
		r.file = nil
		return nil
	}
	var errs []error
	if r.file != nil {
		if err := closeStage(r.file); err != nil {
			errs = append(errs, err)
		} else {
			r.file = nil
		}
	}
	if r.stageName != "" {
		if err := removeStage(s.deps.RemoveFile, r.stageName); err != nil {
			errs = append(errs, err)
		} else {
			r.stageName = ""
		}
	}
	if len(errs) == 0 {
		r.removed = true
		return nil
	}
	return errors.Join(errs...)
}

// closeStage treats an already closed handle as a finished close so a retry
// never wedges on a handle the process no longer owns.
func closeStage(file *os.File) error {
	if file == nil {
		return nil
	}
	err := file.Close()
	if errors.Is(err, os.ErrClosed) {
		return nil
	}
	return err
}

// removeStage treats an already missing stage as removed so a strict removal
// dependency cannot wedge the charge after an earlier partial cleanup.
func removeStage(remove func(string) error, name string) error {
	err := remove(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (s *Store) releaseCharge(r *record) {
	if !r.charged {
		return
	}
	s.charged -= r.size
	if s.charged < 0 {
		s.charged = 0
	}
	r.charged = false
}

func (r *record) info() contract.UploadInfo {
	info := contract.UploadInfo{
		ID:            r.id,
		Binding:       publicBinding(r.binding),
		Purpose:       r.purpose,
		SizeBytes:     r.size,
		AcceptedBytes: r.accepted,
		NextOffset:    r.accepted,
		ChunkBytes:    r.chunkBytes,
		State:         r.state,
		Outcome:       r.outcome,
		ExpiresAt:     r.expires,
	}
	if r.hidden {
		info.ID = ""
	}
	if r.claim != nil {
		info.ExpiresAt = time.Time{}
	}
	if r.fault != nil {
		f := *r.fault
		info.Fault = &f
	}
	return info
}

func (r *record) infoState(state contract.State, outcome contract.CommitOutcome, f *contract.Fault) contract.UploadInfo {
	info := r.info()
	info.State = state
	info.Outcome = outcome
	info.Fault = nil
	if f != nil {
		clone := *f
		info.Fault = &clone
	}
	return info
}

func (r *record) expiredInfo() contract.UploadInfo {
	info := r.info()
	info.State = stateExpired
	info.Fault = fault("result_expired")
	return info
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

func sameBinding(a, b contract.Binding) bool {
	return a.Owner == b.Owner &&
		a.TargetID == b.TargetID &&
		a.TargetRef == b.TargetRef &&
		a.ConnectionID == b.ConnectionID &&
		a.LocalTargetRef == b.LocalTargetRef &&
		a.AgentGeneration == b.AgentGeneration
}

func uploadTool(purpose contract.UploadPurpose, action string) contract.ToolName {
	if purpose == purposeSSHCommand {
		return contract.ToolName("ssh_upload_" + action)
	}
	return contract.ToolName("rdp_upload_" + action)
}

func applyGate(call contract.Call, kind contract.ReceiptKind, candidate any) error {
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

func contextFault(ctx context.Context) error {
	err := ctx.Err()
	if err == nil {
		return nil
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fault("deadline_exceeded")
	}
	return fault("cancelled")
}

func fault(code contract.ErrorCode) *contract.Fault {
	return &contract.Fault{Code: code}
}

// chunkCount returns the number of fixed-size chunks in a declared size. A
// zero-byte file has no chunks.
func chunkCount(size, chunk int64) int64 {
	if size <= 0 || chunk <= 0 {
		return 0
	}
	return 1 + (size-1)/chunk
}

// retryChunk validates an idempotent retry against the original fixed chunk
// boundary and shape. Only a retry of the exact accepted chunk is a duplicate.
func retryChunk(offset, length, accepted, size, chunkBytes int64) error {
	if offset < 0 || length <= 0 || accepted < 0 || size < 0 || chunkBytes <= 0 {
		return errors.New("input: invalid retry dimensions")
	}
	if offset >= accepted {
		return errors.New("input: retry is not inside the accepted prefix")
	}
	if offset%chunkBytes != 0 {
		return errors.New("input: retry is not a fixed chunk offset")
	}
	if _, err := acceptChunk(offset, length, offset, size, chunkBytes); err != nil {
		return err
	}
	if offset > math.MaxInt64-length || offset+length > accepted {
		return errors.New("input: retry exceeds the accepted prefix")
	}
	return nil
}

// acceptChunk validates one fixed-offset chunk against the accepted prefix and
// returns the new accepted length.
func acceptChunk(offset, length, accepted, size, chunkBytes int64) (int64, error) {
	if offset < 0 || length <= 0 || accepted < 0 || size < 0 || chunkBytes <= 0 {
		return 0, errors.New("input: invalid chunk dimensions")
	}
	if offset != accepted {
		return 0, errors.New("input: chunk does not start at the accepted offset")
	}
	if offset > math.MaxInt64-length {
		return 0, errors.New("input: chunk length overflows")
	}
	want := size - offset
	if want < 0 {
		return 0, errors.New("input: chunk starts past the declared size")
	}
	if want > chunkBytes {
		want = chunkBytes
	}
	if length != want {
		return 0, errors.New("input: chunk is not the fixed shape")
	}
	next := offset + length
	if next > size {
		return 0, errors.New("input: chunk overruns the declared size")
	}
	return next, nil
}
