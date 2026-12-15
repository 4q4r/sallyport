package ssh

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	xssh "golang.org/x/crypto/ssh"

	"github.com/4q4r/sallyport/internal/contract"
)

// jitterSource feeds the default full-jitter pacing when no deterministic
// jitter seam is injected.
var jitterSource io.Reader = rand.Reader

// NewManager validates the immutable settings and consumer ports. A manager
// without one of the ports cannot perform authorization, persistence or I/O,
// so construction fails instead of creating an unusable facade.
func NewManager(life context.Context, opts Options, deps Dependencies) (*Manager, error) {
	if life == nil {
		return nil, errors.New("ssh: lifecycle context is required")
	}
	if opts.Generation == "" {
		return nil, errors.New("ssh: server generation is required")
	}
	if deps.Authorizer == nil || deps.Credentials == nil || deps.Outputs == nil || deps.Inputs == nil ||
		deps.Resolver == nil || deps.Dialer == nil || deps.Clock == nil || deps.NewID == nil {
		return nil, errors.New("ssh: all consumer ports and the clock/id seams are required")
	}
	limits := defaultSSHLimits(opts.Limits)
	if err := limits.validate(); err != nil {
		return nil, err
	}
	if deps.Jitter == nil {
		deps.Jitter = fullJitter
	}
	life, cancel := context.WithCancel(life)
	return &Manager{
		life:       life,
		cancelLife: cancel,
		opts:       opts,
		deps:       deps,
		limits:     limits,
		conns:      make(map[contract.ConnectionID]*connRecord),
		jobs:       make(map[contract.JobID]*jobRecord),
		revoked:    make(map[contract.PrincipalID]struct{}),
		trust:      seedTrustStores(deps.TrustTargets),
	}, nil
}

// newID returns one checked opaque identifier from the injected generator.
func (m *Manager) newID() (string, error) {
	raw, err := m.deps.NewID()
	if err != nil || !opaque(raw) {
		return "", fault("invalid_argument")
	}
	return raw, nil
}

// trustKey identifies one shared operator trust pair.
func trustKey(store *trustStore) string {
	return store.knownHosts + "\x00" + store.pending
}

// trustStoreFor returns the shared operator trust pair for a destination.
func (m *Manager) trustStoreFor(target contract.Target) (*trustStore, error) {
	store, err := newTrustStore(target)
	if err != nil {
		return nil, err
	}
	key := trustKey(store)
	m.mu.Lock()
	defer m.mu.Unlock()
	if existing := m.trust[key]; existing != nil {
		return existing, nil
	}
	m.trust[key] = store
	return store, nil
}

// seedTrustStores installs the configured operator trust pairs. A destination
// without a known-hosts destination or a pending file cannot hold pending keys,
// so it is skipped instead of failing construction; the first declaration of a
// shared pair wins so one mutex guards one operator trust pair.
func seedTrustStores(targets []contract.Target) map[string]*trustStore {
	stores := make(map[string]*trustStore)
	for _, target := range targets {
		store, err := newTrustStore(target)
		if err != nil || store.pending == "" {
			continue
		}
		key := trustKey(store)
		if _, exists := stores[key]; exists {
			continue
		}
		stores[key] = store
	}
	return stores
}

// Connect authorizes the destination and credential, establishes one bounded
// SSH session and starts its worker. No secret is read and no name is resolved
// before the authorizer allows the selection.
func (m *Manager) Connect(ctx context.Context, call contract.Call, selector contract.TargetSelection) (contract.ConnectionInfo, error) {
	if err := contextFault(ctx); err != nil {
		return contract.ConnectionInfo{}, err
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return contract.ConnectionInfo{}, fault("cancelled")
	}
	if err := m.checkOwner(call.Owner); err != nil {
		m.mu.Unlock()
		return contract.ConnectionInfo{}, err
	}
	m.mu.Unlock()
	if err := validateSelector(selector); err != nil {
		return contract.ConnectionInfo{}, err
	}
	target, err := m.deps.Authorizer.Resolve(ctx, call.Owner, selector, "ssh_connect")
	if err != nil {
		return contract.ConnectionInfo{}, asFault(err, "unknown_target")
	}
	// IF-1: target_ref is a server-issued opaque handle, distinct from a
	// registered profile TargetID. The access policy returns the profile
	// identity without one, so the owning manager installs it in the accepted
	// binding snapshot. Raw endpoints receive one too.
	if target.Ref == "" {
		ref, err := m.newID()
		if err != nil {
			return contract.ConnectionInfo{}, err
		}
		target.Ref = contract.TargetRef(ref)
	}
	if err := validateTarget(&target, selector.TargetID != ""); err != nil {
		return contract.ConnectionInfo{}, err
	}
	id, err := m.newID()
	if err != nil {
		return contract.ConnectionInfo{}, err
	}
	binding := contract.Binding{
		Owner:        call.Owner,
		TargetID:     target.ID,
		TargetRef:    target.Ref,
		ConnectionID: contract.ConnectionID(id),
		Target:       target,
	}
	if err := m.deps.Authorizer.Check(ctx, call.Owner, binding, "ssh_connect"); err != nil {
		return contract.ConnectionInfo{}, asFault(err, "not_found")
	}
	source, err := m.deps.Authorizer.Credential(ctx, call.Owner, target)
	if err != nil {
		return contract.ConnectionInfo{}, asFault(err, "credential_not_authorized")
	}
	if err := validateCredentialSource(source); err != nil {
		return contract.ConnectionInfo{}, err
	}
	store, err := m.trustStoreFor(target)
	if err != nil {
		return contract.ConnectionInfo{}, err
	}
	limits := m.limits.narrowed(target)
	if err := limits.validate(); err != nil {
		return contract.ConnectionInfo{}, fault("invalid_argument")
	}
	now := m.now()
	candidate := contract.ConnectionInfo{ID: binding.ConnectionID, Binding: publicOf(binding), State: "running", CreatedAt: now}
	if err := applyGate(call, "connection", candidate); err != nil {
		return contract.ConnectionInfo{}, err
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return contract.ConnectionInfo{}, fault("cancelled")
	}
	active := m.activeConnectionsLocked()
	if active >= int(limits.maxConnections) {
		m.mu.Unlock()
		return contract.ConnectionInfo{}, fault("queue_full")
	}
	m.connecting++
	m.mu.Unlock()
	client, lease, closer, establishErr := m.establish(ctx, target, store, source, limits)
	m.mu.Lock()
	m.connecting--
	if establishErr != nil {
		m.mu.Unlock()
		return contract.ConnectionInfo{}, asFault(establishErr, "connection_lost")
	}
	if m.closed {
		m.mu.Unlock()
		closeClient(client)
		_ = lease.Close()
		if closer != nil {
			_ = closer.Close()
		}
		return contract.ConnectionInfo{}, fault("cancelled")
	}
	connCtx, connCancel := context.WithCancel(m.life)
	conn := &connRecord{
		id:          binding.ConnectionID,
		owner:       call.Owner,
		binding:     binding,
		public:      publicOf(binding),
		target:      target,
		source:      source,
		limits:      limits,
		createdAt:   now,
		ctx:         connCtx,
		cancel:      connCancel,
		wake:        make(chan struct{}, 1),
		state:       "running",
		client:      client,
		agentCloser: closer,
		lease:       lease,
		eligible:    true,
		workerDone:  make(chan struct{}),
	}
	m.conns[conn.id] = conn
	m.wg.Add(1)
	m.mu.Unlock()
	go m.runWorker(conn)
	return connectionInfoFromLocked(m, conn), nil
}

// connectionInfoFromLocked projects the connection under Manager.mu.
func connectionInfoFromLocked(m *Manager, conn *connRecord) contract.ConnectionInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	return connectionInfoFrom(conn)
}

// activeConnectionsLocked counts connections that can still execute work.
func (m *Manager) activeConnectionsLocked() int {
	count := 0
	for _, conn := range m.conns {
		if !conn.closed && !conn.revoked {
			count++
		}
	}
	return count + int(m.connecting)
}

// Reconnect re-establishes only the transport and session. It never dispatches
// retained queued jobs; those stay blocked until an explicit Resume.
func (m *Manager) Reconnect(ctx context.Context, call contract.Call, id contract.ConnectionID) (contract.ConnectionInfo, error) {
	if err := contextFault(ctx); err != nil {
		return contract.ConnectionInfo{}, err
	}
	if !opaque(string(id)) {
		return contract.ConnectionInfo{}, faultField("invalid_argument", "connection_id")
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return contract.ConnectionInfo{}, fault("cancelled")
	}
	if err := m.checkOwner(call.Owner); err != nil {
		m.mu.Unlock()
		return contract.ConnectionInfo{}, err
	}
	conn := m.conns[id]
	if conn == nil || conn.owner != call.Owner || conn.closed || conn.revoked {
		m.mu.Unlock()
		return contract.ConnectionInfo{}, fault("not_found")
	}
	if conn.eligible && conn.client != nil {
		info := connectionInfoFrom(conn)
		m.mu.Unlock()
		return info, nil
	}
	if conn.recovering {
		m.mu.Unlock()
		return contract.ConnectionInfo{}, fault("connection_lost")
	}
	candidate := connectionInfoFrom(conn)
	binding := conn.binding
	target := conn.target
	source := conn.source
	lim := conn.limits
	m.mu.Unlock()
	if err := m.deps.Authorizer.Check(ctx, call.Owner, binding, "ssh_reconnect"); err != nil {
		return contract.ConnectionInfo{}, asFault(err, "not_found")
	}
	candidate.State = "blocked"
	if err := applyGate(call, "connection", candidate); err != nil {
		return contract.ConnectionInfo{}, err
	}
	store, err := m.trustStoreFor(target)
	if err != nil {
		return contract.ConnectionInfo{}, err
	}
	shell, client, lease, closer := m.takeTransport(conn)
	closeTransport(shell, client, lease, closer)
	client, lease, closer, establishErr := m.establish(ctx, target, store, source, lim)
	m.mu.Lock()
	if m.closed || conn.closed || conn.revoked {
		info := connectionInfoFrom(conn)
		m.mu.Unlock()
		closeClient(client)
		if lease != nil {
			_ = lease.Close()
		}
		if closer != nil {
			_ = closer.Close()
		}
		return info, fault("not_found")
	}
	if establishErr != nil {
		conn.retryExhausted = isTransportFailure(establishErr)
		conn.state = "blocked"
		if conn.blockedReason == "" {
			conn.blockedReason = "connection_lost"
		}
		info := connectionInfoFrom(conn)
		m.mu.Unlock()
		return info, asFault(establishErr, "connection_lost")
	}
	conn.client = client
	conn.agentCloser = closer
	conn.lease = lease
	conn.retryExhausted = false
	if len(conn.blocked) > 0 {
		conn.state = "blocked"
		conn.blockedReason = "awaiting_resume"
		conn.eligible = false
	} else {
		conn.state = "running"
		conn.blockedReason = ""
		conn.eligible = true
	}
	info := connectionInfoFrom(conn)
	m.mu.Unlock()
	return info, nil
}

// CloseConnection is the true close: retained queued jobs stay visible and
// non-executing, while uncertain active work becomes interrupted/unknown.
func (m *Manager) CloseConnection(ctx context.Context, call contract.Call, id contract.ConnectionID) (contract.ConnectionInfo, error) {
	if err := contextFault(ctx); err != nil {
		return contract.ConnectionInfo{}, err
	}
	if !opaque(string(id)) {
		return contract.ConnectionInfo{}, faultField("invalid_argument", "connection_id")
	}
	m.mu.Lock()
	if err := m.checkOwner(call.Owner); err != nil {
		m.mu.Unlock()
		return contract.ConnectionInfo{}, err
	}
	conn := m.conns[id]
	if conn == nil || conn.owner != call.Owner {
		m.mu.Unlock()
		return contract.ConnectionInfo{}, fault("not_found")
	}
	if conn.closed || conn.revoked {
		info := connectionInfoFrom(conn)
		m.mu.Unlock()
		return info, nil
	}
	candidate := connectionInfoFrom(conn)
	candidate.State = "completed"
	m.mu.Unlock()
	if err := applyGate(call, "connection", candidate); err != nil {
		return contract.ConnectionInfo{}, err
	}
	m.mu.Lock()
	if conn.closed || conn.revoked {
		info := connectionInfoFrom(conn)
		m.mu.Unlock()
		return info, nil
	}
	conn.closed = true
	conn.eligible = false
	running := conn.running
	if running != nil {
		m.setCancelKindLocked(running, "interrupted")
		running.cancel()
	}
	// blockQueuedLocked parks the eligible FIFO and marks the connection
	// blocked; the true-close state must be written last so the public handle
	// never regresses from closed to blocked.
	m.blockQueuedLocked(conn, "connection_closed", false)
	conn.state = "closed"
	conn.blockedReason = "connection_closed"
	info := connectionInfoFrom(conn)
	m.mu.Unlock()
	shell, client, lease, closer := m.takeTransport(conn)
	closeTransport(shell, client, lease, closer)
	signal(conn.wake)
	if running != nil {
		select {
		case <-running.done:
		case <-ctx.Done():
			return info, contextFault(ctx)
		}
	}
	return info, nil
}

// Connections pages owner-visible connection metadata in creation order.
func (m *Manager) Connections(ctx context.Context, owner contract.Owner, q contract.ListQuery) (contract.ConnectionPage, error) {
	if err := contextFault(ctx); err != nil {
		return contract.ConnectionPage{}, err
	}
	offset, limit, err := m.pageBounds(q)
	if err != nil {
		return contract.ConnectionPage{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.checkOwner(owner); err != nil {
		return contract.ConnectionPage{}, err
	}
	items := make([]*connRecord, 0, len(m.conns))
	for _, conn := range m.conns {
		if conn.owner == owner {
			items = append(items, conn)
		}
	}
	sort.Slice(items, func(i, j int) bool {
		if !items[i].createdAt.Equal(items[j].createdAt) {
			return items[i].createdAt.Before(items[j].createdAt)
		}
		return items[i].id < items[j].id
	})
	page := contract.ConnectionPage{Limit: limit}
	start := int(offset)
	if start > len(items) {
		start = len(items)
	}
	end := start + int(limit)
	if end > len(items) {
		end = len(items)
	}
	for _, conn := range items[start:end] {
		page.Items = append(page.Items, connectionInfoFrom(conn))
	}
	if end < len(items) {
		page.NextCursor = contract.Cursor(strconv.Itoa(end))
	}
	return page, nil
}

// JobStatus returns one owner-bound async job projection.
func (m *Manager) JobStatus(ctx context.Context, owner contract.Owner, id contract.JobID) (contract.JobInfo, error) {
	if err := contextFault(ctx); err != nil {
		return contract.JobInfo{}, err
	}
	if !opaque(string(id)) {
		return contract.JobInfo{}, faultField("invalid_argument", "job_id")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.checkOwner(owner); err != nil {
		return contract.JobInfo{}, err
	}
	job := m.jobs[id]
	if job == nil || job.owner != owner {
		return contract.JobInfo{}, fault("not_found")
	}
	return jobInfoFrom(job), nil
}

// Jobs pages owner-bound jobs for one connection in creation order.
func (m *Manager) Jobs(ctx context.Context, owner contract.Owner, connection contract.ConnectionID, q contract.ListQuery) (contract.JobPage, error) {
	if err := contextFault(ctx); err != nil {
		return contract.JobPage{}, err
	}
	if !opaque(string(connection)) {
		return contract.JobPage{}, faultField("invalid_argument", "connection_id")
	}
	offset, limit, err := m.pageBounds(q)
	if err != nil {
		return contract.JobPage{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.checkOwner(owner); err != nil {
		return contract.JobPage{}, err
	}
	conn := m.conns[connection]
	if conn == nil || conn.owner != owner {
		return contract.JobPage{}, fault("not_found")
	}
	items := make([]*jobRecord, 0, len(m.jobs))
	for _, job := range m.jobs {
		if job.conn == conn && job.owner == owner {
			items = append(items, job)
		}
	}
	sort.Slice(items, func(i, j int) bool {
		if !items[i].createdAt.Equal(items[j].createdAt) {
			return items[i].createdAt.Before(items[j].createdAt)
		}
		return items[i].id < items[j].id
	})
	page := contract.JobPage{Limit: limit}
	start := int(offset)
	if start > len(items) {
		start = len(items)
	}
	end := start + int(limit)
	if end > len(items) {
		end = len(items)
	}
	for _, job := range items[start:end] {
		page.Items = append(page.Items, jobInfoFrom(job))
	}
	if end < len(items) {
		page.NextCursor = contract.Cursor(strconv.Itoa(end))
	}
	return page, nil
}

// Resume validates the whole unique ordered ID list before moving anything and
// then re-queues exactly those retained IDs in exactly that order.
func (m *Manager) Resume(ctx context.Context, call contract.Call, id contract.ConnectionID, jobs []contract.JobID) (contract.ResumeReceipt, error) {
	if err := contextFault(ctx); err != nil {
		return contract.ResumeReceipt{}, err
	}
	if !opaque(string(id)) {
		return contract.ResumeReceipt{}, faultField("invalid_argument", "connection_id")
	}
	if len(jobs) == 0 {
		return contract.ResumeReceipt{}, faultField("invalid_argument", "job_ids")
	}
	seen := make(map[contract.JobID]struct{}, len(jobs))
	for _, jobID := range jobs {
		if !opaque(string(jobID)) {
			return contract.ResumeReceipt{}, faultField("invalid_argument", "job_ids")
		}
		if _, duplicate := seen[jobID]; duplicate {
			return contract.ResumeReceipt{}, faultField("invalid_argument", "job_ids")
		}
		seen[jobID] = struct{}{}
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return contract.ResumeReceipt{}, fault("cancelled")
	}
	if err := m.checkOwner(call.Owner); err != nil {
		m.mu.Unlock()
		return contract.ResumeReceipt{}, err
	}
	conn := m.conns[id]
	if conn == nil || conn.owner != call.Owner || conn.closed || conn.revoked {
		m.mu.Unlock()
		return contract.ResumeReceipt{}, fault("not_found")
	}
	if conn.recovering {
		m.mu.Unlock()
		return contract.ResumeReceipt{}, fault("connection_lost")
	}
	if conn.client == nil {
		m.mu.Unlock()
		return contract.ResumeReceipt{}, fault("connection_lost")
	}
	if len(jobs) > int(conn.limits.maxQueued) {
		m.mu.Unlock()
		return contract.ResumeReceipt{}, fault("queue_full")
	}
	if err := m.validateResumeLocked(conn, call.Owner, jobs); err != nil {
		m.mu.Unlock()
		return contract.ResumeReceipt{}, err
	}
	receipt := contract.ResumeReceipt{ConnectionID: conn.id, JobIDs: append([]contract.JobID(nil), jobs...), State: "queued"}
	m.mu.Unlock()
	if err := applyGate(call, "resume", receipt); err != nil {
		return contract.ResumeReceipt{}, err
	}
	m.mu.Lock()
	if conn.closed || conn.revoked || conn.client == nil {
		m.mu.Unlock()
		return contract.ResumeReceipt{}, fault("connection_lost")
	}
	if err := m.validateResumeLocked(conn, call.Owner, jobs); err != nil {
		m.mu.Unlock()
		return contract.ResumeReceipt{}, err
	}
	selected := make(map[contract.JobID]struct{}, len(jobs))
	for _, jobID := range jobs {
		selected[jobID] = struct{}{}
	}
	remaining := conn.blocked[:0]
	for _, job := range conn.blocked {
		if _, ok := selected[job.id]; ok {
			continue
		}
		remaining = append(remaining, job)
	}
	conn.blocked = remaining
	deadline := m.now().Add(conn.limits.queueWait)
	conn.queue = make([]*jobRecord, 0, len(jobs))
	for _, jobID := range jobs {
		job := m.jobs[jobID]
		job.blockedReason = ""
		job.queueDeadline = deadline
		conn.queue = append(conn.queue, job)
	}
	conn.eligible = true
	conn.state = "running"
	conn.blockedReason = ""
	m.mu.Unlock()
	signal(conn.wake)
	return receipt, nil
}

// validateResumeLocked proves the whole list is resumable on this connection.
// Manager.mu must be held by the caller.
func (m *Manager) validateResumeLocked(conn *connRecord, owner contract.Owner, jobs []contract.JobID) error {
	if len(conn.queue) != 0 {
		return fault("invalid_argument")
	}
	inBlocked := make(map[contract.JobID]struct{}, len(conn.blocked))
	for _, job := range conn.blocked {
		inBlocked[job.id] = struct{}{}
	}
	selected := make(map[contract.JobID]struct{}, len(jobs))
	for _, jobID := range jobs {
		if _, duplicate := selected[jobID]; duplicate {
			return faultField("invalid_argument", "job_ids")
		}
		selected[jobID] = struct{}{}
		job := m.jobs[jobID]
		if job == nil || job.conn != conn || job.owner != owner || job.state != "queued" {
			return faultField("invalid_argument", "job_ids")
		}
		if _, blocked := inBlocked[jobID]; !blocked {
			return faultField("invalid_argument", "job_ids")
		}
	}
	return nil
}

// Revoke closes every connection of one principal and refuses later work.
func (m *Manager) Revoke(ctx context.Context, principal contract.PrincipalID) error {
	if err := contextFault(ctx); err != nil {
		return err
	}
	if principal == "" {
		return faultField("invalid_argument", "arguments")
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return fault("cancelled")
	}
	m.revoked[principal] = struct{}{}
	conns := make([]*connRecord, 0)
	for _, conn := range m.conns {
		if conn.owner.Principal == principal && !conn.closed {
			conns = append(conns, conn)
		}
	}
	m.mu.Unlock()
	for _, conn := range conns {
		m.mu.Lock()
		if conn.closed || conn.revoked {
			m.mu.Unlock()
			continue
		}
		conn.revoked = true
		conn.closed = true
		conn.eligible = false
		conn.state = "closed"
		conn.blockedReason = "revoked"
		running := conn.running
		if running != nil {
			m.setCancelKindLocked(running, "interrupted")
			running.cancel()
		}
		queued := append([]*jobRecord(nil), conn.queue...)
		queued = append(queued, conn.blocked...)
		conn.queue = nil
		conn.blocked = nil
		m.mu.Unlock()
		shell, client, lease, closer := m.takeTransport(conn)
		closeTransport(shell, client, lease, closer)
		for _, job := range queued {
			m.mu.Lock()
			m.setCancelKindLocked(job, "cancelled")
			job.cancel()
			m.mu.Unlock()
			m.finishJob(job, "cancelled", nil, "verified")
		}
		signal(conn.wake)
		if running != nil {
			select {
			case <-running.done:
			case <-ctx.Done():
				return contextFault(ctx)
			}
		}
	}
	return nil
}

// Close stops admission, wakes every owned wait, joins workers and cleans
// private command leases. Uncertain active remote effects are interrupted.
func (m *Manager) Close(ctx context.Context) error {
	if err := contextFault(ctx); err != nil {
		return err
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	conns := make([]*connRecord, 0, len(m.conns))
	for _, conn := range m.conns {
		conns = append(conns, conn)
	}
	jobs := make([]*jobRecord, 0, len(m.jobs))
	for _, job := range m.jobs {
		jobs = append(jobs, job)
	}
	m.mu.Unlock()
	m.cancelLife()
	// Closing each transport first wakes every blocked shell read and write so
	// the join below cannot sit on a full spool or a stalled remote.
	for _, conn := range conns {
		shell, client, lease, closer := m.takeTransport(conn)
		closeTransport(shell, client, lease, closer)
	}
	done := make(chan struct{})
	go func() {
		m.wg.Wait()
		close(done)
	}()
	failed := false
	select {
	case <-done:
	case <-ctx.Done():
		return fault("deadline_exceeded")
	}
	for _, job := range jobs {
		m.mu.Lock()
		state := job.state
		running := job.conn.running == job
		m.mu.Unlock()
		if !terminalState(state) {
			if running {
				m.finishJob(job, "interrupted", fault("outcome_unknown"), "verified")
			} else {
				m.finishJob(job, "cancelled", fault("cancelled"), "verified")
			}
		}
		m.mu.Lock()
		if job.releaseErr != nil {
			failed = true
		}
		m.mu.Unlock()
	}
	if failed {
		return fault("cleanup_failed")
	}
	return nil
}

// PendingTrust lists the first-seen host keys awaiting local approval.
func (m *Manager) PendingTrust(ctx context.Context) ([]PendingTrust, error) {
	if err := contextFault(ctx); err != nil {
		return nil, err
	}
	m.mu.Lock()
	stores := make([]*trustStore, 0, len(m.trust))
	for _, store := range m.trust {
		stores = append(stores, store)
	}
	m.mu.Unlock()
	seen := make(map[string]struct{})
	var out []PendingTrust
	for _, store := range stores {
		entries, err := readPending(store.pending)
		if err != nil {
			return nil, fault("invalid_argument")
		}
		for _, entry := range entries {
			if _, duplicate := seen[entry.ID]; duplicate {
				continue
			}
			seen[entry.ID] = struct{}{}
			out = append(out, entry.public())
			if len(out) >= maxPendingEntries {
				break
			}
		}
		if len(out) >= maxPendingEntries {
			break
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// ApproveTrust persists one local operator approval for a pending fingerprint.
// Approval never overwrites a known different key for the same host.
func (m *Manager) ApproveTrust(ctx context.Context, pendingID string, fingerprint string) error {
	if err := contextFault(ctx); err != nil {
		return err
	}
	if !opaque(pendingID) || fingerprint == "" || strings.ContainsAny(fingerprint, "\x00\r\n") {
		return faultField("invalid_argument", "arguments")
	}
	m.mu.Lock()
	stores := make([]*trustStore, 0, len(m.trust))
	for _, store := range m.trust {
		stores = append(stores, store)
	}
	m.mu.Unlock()
	for _, store := range stores {
		entries, err := readPending(store.pending)
		if err != nil {
			return fault("invalid_argument")
		}
		for _, entry := range entries {
			if entry.ID == pendingID {
				return store.approve(pendingID, fingerprint)
			}
		}
	}
	return fault("not_found")
}

// pageBounds validates cursor/limit and applies the bounded default page size.
func (m *Manager) pageBounds(q contract.ListQuery) (int64, int32, error) {
	max := m.opts.Limits.ListItemsMax
	if max <= 0 {
		max = 100
	}
	limit := q.Limit
	if limit == 0 {
		limit = 50
		if limit > max {
			limit = max
		}
	}
	if limit < 0 || limit > max {
		return 0, 0, faultField("invalid_argument", "limit")
	}
	offset := int64(0)
	if q.Cursor != "" {
		parsed, err := strconv.ParseInt(string(q.Cursor), 10, 32)
		if err != nil || parsed < 0 {
			return 0, 0, faultField("invalid_argument", "cursor")
		}
		offset = parsed
	}
	return offset, limit, nil
}

// takeTransport detaches the live transport under the manager lock.
func (m *Manager) takeTransport(conn *connRecord) (*shellSession, *xssh.Client, SecretLease, io.Closer) {
	m.mu.Lock()
	defer m.mu.Unlock()
	shell := conn.shell
	client := conn.client
	lease := conn.lease
	closer := conn.agentCloser
	conn.shell = nil
	conn.client = nil
	conn.lease = nil
	conn.agentCloser = nil
	return shell, client, lease, closer
}

// closeTransport joins the shell pumps before closing the client and leases.
func closeTransport(shell *shellSession, client *xssh.Client, lease SecretLease, closer io.Closer) {
	if shell != nil {
		shell.close()
	}
	closeClient(client)
	if lease != nil {
		_ = lease.Close()
	}
	if closer != nil {
		_ = closer.Close()
	}
}

func closeClient(client *xssh.Client) {
	if client != nil {
		_ = client.Close()
	}
}

// blockQueuedLocked moves the eligible FIFO into the retained blocked list.
// Manager.mu must be held by the caller.
func (m *Manager) blockQueuedLocked(conn *connRecord, reason string, lost bool) {
	conn.eligible = false
	conn.state = "blocked"
	if conn.blockedReason == "" {
		conn.blockedReason = reason
	}
	if lost {
		conn.stateLost = true
	}
	for _, job := range conn.queue {
		job.blockedReason = reason
		job.queueDeadline = time.Time{}
		if lost {
			job.stateLost = true
		}
		conn.blocked = append(conn.blocked, job)
	}
	conn.queue = nil
}

// setCancelKindLocked records why a job context is being cancelled.
func (m *Manager) setCancelKindLocked(job *jobRecord, kind string) {
	if job.cancelKind == "" {
		job.cancelKind = kind
	}
}

// startRecovery retries only transport establishment. It never dispatches a
// retained job, and exhaustion stays visible on the connection.
func (m *Manager) startRecovery(conn *connRecord) {
	m.mu.Lock()
	if m.closed || conn.closed || conn.revoked || conn.recovering {
		m.mu.Unlock()
		return
	}
	conn.recovering = true
	m.wg.Add(1)
	m.mu.Unlock()
	go func() {
		defer m.wg.Done()
		store, err := m.trustStoreFor(conn.target)
		var (
			client *xssh.Client
			lease  SecretLease
			closer io.Closer
		)
		if err == nil {
			client, lease, closer, err = m.establish(conn.ctx, conn.target, store, conn.source, conn.limits)
		}
		m.mu.Lock()
		conn.recovering = false
		if m.closed || conn.closed || conn.revoked {
			m.mu.Unlock()
			closeClient(client)
			if lease != nil {
				_ = lease.Close()
			}
			if closer != nil {
				_ = closer.Close()
			}
			return
		}
		if err != nil {
			conn.retryExhausted = isTransportFailure(err)
			conn.state = "blocked"
			if conn.blockedReason == "" {
				conn.blockedReason = "connection_lost"
			}
			m.mu.Unlock()
			return
		}
		conn.client = client
		conn.agentCloser = closer
		conn.lease = lease
		conn.retryExhausted = false
		if len(conn.blocked) > 0 {
			conn.state = "blocked"
			conn.blockedReason = "awaiting_resume"
			conn.eligible = false
		} else {
			conn.state = "running"
			conn.blockedReason = ""
			conn.eligible = true
			signal(conn.wake)
		}
		m.mu.Unlock()
	}()
}

// isTransportFailure reports whether establishment exhausted transport
// attempts rather than a semantic or trust failure.
func isTransportFailure(err error) bool {
	var failure *transportFailure
	return errors.As(err, &failure)
}

// validateSelector requires exactly one complete destination selection.
func validateSelector(selector contract.TargetSelection) error {
	hasRaw := selector.Raw != nil
	if (selector.TargetID == "") == !hasRaw {
		return faultField("invalid_argument", "target_id")
	}
	if selector.TargetID != "" {
		if len(selector.TargetID) > 128 || !printable(string(selector.TargetID)) {
			return faultField("invalid_argument", "target_id")
		}
		return nil
	}
	raw := selector.Raw
	if !validHost(raw.Host) {
		return faultField("invalid_argument", "host")
	}
	if raw.Username == "" || !printable(raw.Username) {
		return faultField("invalid_argument", "arguments")
	}
	if raw.CredentialRef == "" || !printable(string(raw.CredentialRef)) {
		return faultField("invalid_argument", "credential_ref")
	}
	return nil
}

// validateTarget checks the authorized destination shape and applies the
// documented default port. A configured selection names a registered profile
// ID; a raw endpoint never does (IF-1), so only the configured kind requires
// one. The caller owns the copy.
func validateTarget(target *contract.Target, configured bool) error {
	if target.Protocol != "ssh" {
		return faultField("invalid_argument", "target_id")
	}
	if target.Ref == "" || (configured && target.ID == "") || !validHost(target.Host) {
		return faultField("invalid_argument", "target_id")
	}
	if target.Port == 0 {
		target.Port = 22
	}
	if target.Username == "" || !printable(target.Username) {
		return faultField("invalid_argument", "arguments")
	}
	if strings.TrimSpace(target.Trust.KnownHostsFile) == "" {
		return fault("trust_required")
	}
	return nil
}

// validateCredentialSource requires one explicit method with its own shape.
func validateCredentialSource(source contract.CredentialSource) error {
	if source.Ref == "" {
		return fault("credential_not_authorized")
	}
	switch source.Kind {
	case "ssh_password":
		if source.PasswordFile == "" || source.KeyFile != "" || source.PassphraseFile != "" || source.AgentEndpoint != "" {
			return fault("credential_not_authorized")
		}
	case "ssh_key":
		if source.KeyFile == "" || source.PasswordFile != "" || source.AgentEndpoint != "" {
			return fault("credential_not_authorized")
		}
	case "ssh_agent":
		if source.AgentEndpoint == "" || source.PasswordFile != "" || source.KeyFile != "" || source.PassphraseFile != "" {
			return fault("credential_not_authorized")
		}
	default:
		return fault("credential_not_authorized")
	}
	return nil
}

func validHost(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if c <= 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

func printable(value string) bool {
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}

// fullJitter returns a uniform random duration in [0, d]. It is only used when
// the composition root does not inject deterministic pacing.
func fullJitter(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	var buffer [8]byte
	if _, err := jitterSource.Read(buffer[:]); err != nil {
		return d
	}
	value := uint64(0)
	for _, b := range buffer {
		value = value<<8 | uint64(b)
	}
	return time.Duration(value % uint64(d+1))
}
