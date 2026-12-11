package ssh

import (
	"context"

	"github.com/4q4r/sallyport/internal/contract"
)

// The five command-upload methods forward one bounded staging operation to the
// consumer-owned input store. The store owns its own records, bounds, idle
// expiry, effect gate and owner authorization; the manager only proves that the
// connection handle is live for this owner and supplies the private binding.

// BeginCommandUpload reserves the declared size for one staged command body.
func (m *Manager) BeginCommandUpload(ctx context.Context, call contract.Call, connection contract.ConnectionID, size int64, digest [32]byte) (contract.UploadInfo, error) {
	if err := contextFault(ctx); err != nil {
		return contract.UploadInfo{}, err
	}
	if !opaque(string(connection)) {
		return contract.UploadInfo{}, faultField("invalid_argument", "connection_id")
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return contract.UploadInfo{}, fault("cancelled")
	}
	if err := m.checkOwner(call.Owner); err != nil {
		m.mu.Unlock()
		return contract.UploadInfo{}, err
	}
	conn := m.conns[connection]
	if conn == nil || conn.owner != call.Owner || conn.closed || conn.revoked {
		m.mu.Unlock()
		return contract.UploadInfo{}, fault("not_found")
	}
	binding := conn.binding
	m.mu.Unlock()
	begin := contract.UploadBegin{
		Binding:   binding,
		Purpose:   "ssh_command",
		Role:      "command",
		SizeBytes: size,
		SHA256:    digest,
	}
	info, err := m.deps.Inputs.Begin(ctx, call, begin)
	if err != nil {
		return contract.UploadInfo{}, asFault(err, "invalid_argument")
	}
	return info, nil
}

// CommandUploadChunk forwards one fixed-offset chunk of a staged command body.
func (m *Manager) CommandUploadChunk(ctx context.Context, call contract.Call, chunk contract.UploadChunk) (contract.ChunkReceipt, error) {
	if err := contextFault(ctx); err != nil {
		return contract.ChunkReceipt{}, err
	}
	if !opaque(string(chunk.ID)) {
		return contract.ChunkReceipt{}, faultField("invalid_argument", "upload_id")
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return contract.ChunkReceipt{}, fault("cancelled")
	}
	if err := m.checkOwner(call.Owner); err != nil {
		m.mu.Unlock()
		return contract.ChunkReceipt{}, err
	}
	m.mu.Unlock()
	receipt, err := m.deps.Inputs.Chunk(ctx, call, chunk)
	if err != nil {
		return contract.ChunkReceipt{}, asFault(err, "invalid_argument")
	}
	return receipt, nil
}

// CommitCommandUpload seals one fully staged command body for Execute claims.
func (m *Manager) CommitCommandUpload(ctx context.Context, call contract.Call, id contract.UploadID) (contract.UploadInfo, error) {
	if err := contextFault(ctx); err != nil {
		return contract.UploadInfo{}, err
	}
	if !opaque(string(id)) {
		return contract.UploadInfo{}, faultField("invalid_argument", "upload_id")
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return contract.UploadInfo{}, fault("cancelled")
	}
	if err := m.checkOwner(call.Owner); err != nil {
		m.mu.Unlock()
		return contract.UploadInfo{}, err
	}
	m.mu.Unlock()
	info, err := m.deps.Inputs.Commit(ctx, call, id)
	if err != nil {
		return contract.UploadInfo{}, asFault(err, "invalid_argument")
	}
	return info, nil
}

// AbortCommandUpload discards one staged command body and its reservation.
func (m *Manager) AbortCommandUpload(ctx context.Context, call contract.Call, id contract.UploadID) (contract.UploadInfo, error) {
	if err := contextFault(ctx); err != nil {
		return contract.UploadInfo{}, err
	}
	if !opaque(string(id)) {
		return contract.UploadInfo{}, faultField("invalid_argument", "upload_id")
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return contract.UploadInfo{}, fault("cancelled")
	}
	if err := m.checkOwner(call.Owner); err != nil {
		m.mu.Unlock()
		return contract.UploadInfo{}, err
	}
	m.mu.Unlock()
	info, err := m.deps.Inputs.Abort(ctx, call, id)
	if err != nil {
		return contract.UploadInfo{}, asFault(err, "invalid_argument")
	}
	return info, nil
}

// CommandUploadStatus returns one owner-bound staged upload projection.
func (m *Manager) CommandUploadStatus(ctx context.Context, owner contract.Owner, id contract.UploadID) (contract.UploadInfo, error) {
	if err := contextFault(ctx); err != nil {
		return contract.UploadInfo{}, err
	}
	if !opaque(string(id)) {
		return contract.UploadInfo{}, faultField("invalid_argument", "upload_id")
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return contract.UploadInfo{}, fault("cancelled")
	}
	if err := m.checkOwner(owner); err != nil {
		m.mu.Unlock()
		return contract.UploadInfo{}, err
	}
	m.mu.Unlock()
	info, err := m.deps.Inputs.Status(ctx, owner, id)
	if err != nil {
		return contract.UploadInfo{}, asFault(err, "not_found")
	}
	return info, nil
}
