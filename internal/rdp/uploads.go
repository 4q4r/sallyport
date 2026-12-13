package rdp

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
)

// purposeRDPFile is the one contract purpose this package's staged file
// receiver accepts. The closed set is ssh_command | rdp_file (IF-1 §7); the
// RDP channel only carries rdp_file, and internal/input keeps its own
// unexported copy for the shared store.
const purposeRDPFile = contract.UploadPurpose("rdp_file")

// managedUpload is one controller-owned stage driven over the IF-1 wire. The
// receiver ID is the private transfer id, not a second public task: status and
// commit answer from this record and the target's retained state, never from a
// task registry.
type managedUpload struct {
	id      contract.UploadID
	owner   contract.PrincipalID
	ep      *endpoint
	client  *wireClient
	created time.Time

	mu   sync.Mutex
	info contract.UploadInfo
}

func (u *managedUpload) snapshot() contract.UploadInfo {
	u.mu.Lock()
	defer u.mu.Unlock()
	info := u.info
	if u.client.isClosed() && !terminalUploadState(info.State) {
		info.State = "unknown"
		info.Outcome = "unknown"
		info.Fault = &contract.Fault{Code: "outcome_unknown", Message: "the agent channel closed; the accepted stage state is unknown"}
	}
	return info
}

func (u *managedUpload) update(info contract.UploadInfo) {
	u.mu.Lock()
	u.info = info
	u.mu.Unlock()
}

func terminalUploadState(state contract.State) bool {
	switch state {
	case "completed", "failed", "cancelled", "interrupted", "unknown":
		return true
	}
	return false
}

// registerUpload adds one admitted stage to the controller registry. The begin
// effect was gated before the target stage started, so publication here is the
// bookkeeping tail of an already-authorized effect. The controller keeps
// terminal receipts for status reads, but its retained set is bounded: an
// active stage is never evicted and a full window rejects the new stage
// instead of growing without limit.
func (s *Service) registerUpload(owner contract.PrincipalID, ep *endpoint, client *wireClient, info contract.UploadInfo) error {
	record := &managedUpload{id: info.ID, owner: owner, ep: ep, client: client, created: s.deps.Clock.Now(), info: info}
	s.uploadsMu.Lock()
	defer s.uploadsMu.Unlock()
	if _, exists := s.managedUploads[info.ID]; exists {
		return fmt.Errorf("rdp: upload %q is already registered", info.ID)
	}
	limit := int(s.uploadBudget())
	if limit > 0 && len(s.managedUploads) >= limit {
		// Evict the oldest terminal receipt; refuse admission while every slot
		// is still producing, exactly like the agent-side reservation.
		var oldest *managedUpload
		for _, candidate := range s.managedUploads {
			if !terminalUploadState(candidate.snapshot().State) {
				continue
			}
			if oldest == nil || candidate.created.Before(oldest.created) {
				oldest = candidate
			}
		}
		if oldest == nil {
			return fmt.Errorf("rdp: too many staged uploads (limit %d)", limit)
		}
		delete(s.managedUploads, oldest.id)
	}
	s.managedUploads[info.ID] = record
	return nil
}

func (s *Service) findUpload(owner contract.PrincipalID, id contract.UploadID) *managedUpload {
	s.uploadsMu.Lock()
	defer s.uploadsMu.Unlock()
	record := s.managedUploads[id]
	if record == nil || record.owner != owner {
		return nil
	}
	return record
}

// BeginUpload starts one staged transfer. A remote agent endpoint stages on the
// target through the v1 wire; a standalone/local endpoint uses the one
// configured receiver. No phantom credentials, DNS or RDP connection is
// created for either path.
func (s *Service) BeginUpload(ctx context.Context, call contract.Call, endpoint contract.Endpoint, path string, size int64, digest [32]byte) (contract.UploadInfo, error) {
	if err := ctx.Err(); err != nil {
		return contract.UploadInfo{}, err
	}
	if err := s.ready(); err != nil {
		return contract.UploadInfo{}, err
	}
	ep, err := s.endpointFor(call.Owner, endpoint)
	if err != nil {
		return contract.UploadInfo{}, err
	}
	if ep.mode == modeRemote && ep.proxy != nil {
		wire, err := ep.proxy.wireSession(ctx, s.opts.Limits.RDP.ConnectTimeout, s.opts.Generation, int(s.uploadBudget()))
		if err != nil {
			return contract.UploadInfo{}, fmt.Errorf("rdp: a staged upload needs the in-session v1 agent: %w", err)
		}
		candidate := contract.UploadInfo{Binding: publicBinding(ep.binding), SizeBytes: size, State: "pending"}
		if err := contract.CheckEffect(call, "upload_begin", candidate); err != nil {
			return contract.UploadInfo{}, err
		}
		info, err := wire.beginUpload(ctx, contract.UploadBegin{
			Binding: ep.binding, Purpose: purposeRDPFile, Path: path, SizeBytes: size, SHA256: digest,
		})
		if err != nil {
			return contract.UploadInfo{}, err
		}
		if err := s.registerUpload(call.Owner.Principal, ep, wire, info); err != nil {
			_, _ = wire.abortUpload(context.Background(), info.ID)
			return contract.UploadInfo{}, err
		}
		return info, nil
	}
	if s.deps.Uploads == nil {
		return contract.UploadInfo{}, errors.New("rdp: staged uploads are not configured for this process")
	}
	candidate := contract.UploadInfo{Binding: publicBinding(ep.binding), SizeBytes: size, State: "pending"}
	if err := contract.CheckEffect(call, "upload_begin", candidate); err != nil {
		return contract.UploadInfo{}, err
	}
	// IF-1 §7: the local store is this process's one actual receiver, so the
	// stage is the destination role that owns the atomic replacement, and the
	// standalone binding carries that same one generation as its agent
	// generation. A relay role there would be a controller transit stage.
	begin := contract.UploadBegin{
		Binding:   ep.binding,
		Purpose:   contract.UploadPurpose("rdp_file"),
		Role:      contract.StageRole("destination"),
		Path:      path,
		SizeBytes: size,
		SHA256:    digest,
	}
	begin.Binding.AgentGeneration = s.opts.Generation
	return s.deps.Uploads.Begin(ctx, call, begin)
}

// UploadChunk appends one ordered piece to the owning receiver. A duplicate
// offset is answered from the retained receipt; a conflicting duplicate is an
// error, never a silent overwrite.
func (s *Service) UploadChunk(ctx context.Context, call contract.Call, chunk contract.UploadChunk) (contract.ChunkReceipt, error) {
	if err := ctx.Err(); err != nil {
		return contract.ChunkReceipt{}, err
	}
	if record := s.findUpload(call.Owner.Principal, chunk.ID); record != nil {
		if record.client.isClosed() {
			return contract.ChunkReceipt{}, errors.New("rdp: the agent channel closed; the staged upload is unknown")
		}
		record.mu.Lock()
		candidate := contract.ChunkReceipt{Upload: record.info, Offset: chunk.Offset, Length: int64(len(chunk.Data))}
		record.mu.Unlock()
		if err := contract.CheckEffect(call, "upload_chunk", candidate); err != nil {
			return contract.ChunkReceipt{}, err
		}
		receipt, err := record.client.uploadChunk(ctx, chunk)
		if err != nil {
			return contract.ChunkReceipt{}, err
		}
		record.update(receipt.Upload)
		return receipt, nil
	}
	if s.deps.Uploads == nil {
		return contract.ChunkReceipt{}, fmt.Errorf("rdp: upload %q is not open", chunk.ID)
	}
	candidate := contract.ChunkReceipt{Upload: contract.UploadInfo{ID: chunk.ID}, Offset: chunk.Offset, Length: int64(len(chunk.Data))}
	if err := contract.CheckEffect(call, "upload_chunk", candidate); err != nil {
		return contract.ChunkReceipt{}, err
	}
	return s.deps.Uploads.Chunk(ctx, call, chunk)
}

// CommitUpload performs the single latched atomic replacement. A lost
// acknowledgement is an explicit unknown outcome; the transfer is never
// retried and a fresh commit attempt on the same id is refused.
func (s *Service) CommitUpload(ctx context.Context, call contract.Call, id contract.UploadID) (contract.UploadInfo, error) {
	if err := ctx.Err(); err != nil {
		return contract.UploadInfo{}, err
	}
	if record := s.findUpload(call.Owner.Principal, id); record != nil {
		if err := contract.CheckEffect(call, "upload_commit", record.snapshot()); err != nil {
			return contract.UploadInfo{}, err
		}
		info, err := record.client.commitUpload(ctx, id)
		record.update(info)
		if err != nil {
			return contract.UploadInfo{}, err
		}
		return info, nil
	}
	if s.deps.Uploads == nil {
		return contract.UploadInfo{}, fmt.Errorf("rdp: upload %q is not open", id)
	}
	if err := contract.CheckEffect(call, "upload_commit", contract.UploadInfo{ID: id}); err != nil {
		return contract.UploadInfo{}, err
	}
	return s.deps.Uploads.Commit(ctx, call, id)
}

// AbortUpload releases one stage. Cleanup failure is reported, and only stages
// this service owns are touched.
func (s *Service) AbortUpload(ctx context.Context, call contract.Call, id contract.UploadID) (contract.UploadInfo, error) {
	if err := ctx.Err(); err != nil {
		return contract.UploadInfo{}, err
	}
	if record := s.findUpload(call.Owner.Principal, id); record != nil {
		if err := contract.CheckEffect(call, "upload_abort", record.snapshot()); err != nil {
			return contract.UploadInfo{}, err
		}
		info, err := record.client.abortUpload(ctx, id)
		record.update(info)
		if err != nil {
			return contract.UploadInfo{}, err
		}
		return info, nil
	}
	if s.deps.Uploads == nil {
		return contract.UploadInfo{}, fmt.Errorf("rdp: upload %q is not open", id)
	}
	if err := contract.CheckEffect(call, "upload_abort", contract.UploadInfo{ID: id}); err != nil {
		return contract.UploadInfo{}, err
	}
	return s.deps.Uploads.Abort(ctx, call, id)
}

// UploadStatus returns retained metadata only. It never asks the target again,
// never renews a stage TTL and never retransmits a chunk.
func (s *Service) UploadStatus(ctx context.Context, owner contract.Owner, id contract.UploadID) (contract.UploadInfo, error) {
	if err := ctx.Err(); err != nil {
		return contract.UploadInfo{}, err
	}
	if err := s.ready(); err != nil {
		return contract.UploadInfo{}, err
	}
	if record := s.findUpload(owner.Principal, id); record != nil {
		return record.snapshot(), nil
	}
	if s.deps.Uploads == nil {
		return contract.UploadInfo{}, fmt.Errorf("rdp: upload %q not found", id)
	}
	return s.deps.Uploads.Status(ctx, owner, id)
}
