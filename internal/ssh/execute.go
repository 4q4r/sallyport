package ssh

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"strings"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/toolargs"
)

// terminalState reports whether a job reached an immutable terminal state.
func terminalState(state contract.State) bool {
	switch state {
	case "completed", "failed", "cancelled", "interrupted":
		return true
	}
	return false
}

// Execute validates both entry paths, prepares the charged command lease and
// result writer, then serializes cancellation against one local admission
// transition. The returned job is application-owned and independent of ctx.
func (m *Manager) Execute(ctx context.Context, call contract.Call, req toolargs.SSHExecute) (contract.JobInfo, error) {
	if err := contextFault(ctx); err != nil {
		return contract.JobInfo{}, err
	}
	if err := toolargs.ValidateSSHExecute(req, m.opts.Limits); err != nil {
		return contract.JobInfo{}, argFault(err)
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return contract.JobInfo{}, fault("cancelled")
	}
	if err := m.checkOwner(call.Owner); err != nil {
		m.mu.Unlock()
		return contract.JobInfo{}, err
	}
	conn := m.conns[req.ConnectionID]
	if conn == nil || conn.owner != call.Owner || conn.closed || conn.revoked {
		m.mu.Unlock()
		return contract.JobInfo{}, fault("not_found")
	}
	if !conn.eligible || conn.client == nil {
		m.mu.Unlock()
		return contract.JobInfo{}, fault("connection_lost")
	}
	if len(conn.queue) >= int(conn.limits.maxQueued) {
		m.mu.Unlock()
		return contract.JobInfo{}, fault("queue_full")
	}
	if m.activeJobsLocked(conn) >= int(conn.limits.maxPerConnection) {
		m.mu.Unlock()
		return contract.JobInfo{}, fault("queue_full")
	}
	runTimeout := conn.limits.commandTimeout
	if req.Options.TimeoutSeconds != nil {
		seconds := time.Duration(*req.Options.TimeoutSeconds) * time.Second
		if seconds > conn.limits.commandTimeoutMax {
			m.mu.Unlock()
			return contract.JobInfo{}, faultField("invalid_argument", "timeout_seconds")
		}
		runTimeout = seconds
	}
	loginShell := req.Options.UseLoginShell
	enablePTY, ptyCols, ptyRows := ptyOptions(req.Options)
	binding := conn.binding
	limits := conn.limits
	m.mu.Unlock()

	var lease CommandLease
	var err error
	if req.Command != nil {
		lease, err = m.deps.Inputs.StageDirect(ctx, call, binding, []byte(*req.Command))
	} else {
		lease, err = m.deps.Inputs.ClaimCommand(ctx, call, *req.UploadID, binding)
	}
	if err != nil {
		return contract.JobInfo{}, asFault(err, "invalid_argument")
	}
	writer, err := m.deps.Outputs.Prepare(ctx, binding, outputBlockSpecs())
	if err != nil {
		releaseLease(lease)
		return contract.JobInfo{}, asFault(err, "staging_full")
	}
	if err := writer.Publish(); err != nil {
		releaseLease(lease)
		abortWriter(writer)
		return contract.JobInfo{}, asFault(err, "staging_full")
	}
	id, err := m.newID()
	if err != nil {
		releaseLease(lease)
		abortWriter(writer)
		return contract.JobInfo{}, err
	}
	jobCtx, cancel := context.WithCancel(m.life)
	now := m.now()
	job := &jobRecord{
		id:            contract.JobID(id),
		conn:          conn,
		owner:         call.Owner,
		binding:       binding,
		public:        publicOf(binding),
		lease:         lease,
		writer:        writer,
		runTimeout:    runTimeout,
		createdAt:     now,
		ctx:           jobCtx,
		cancel:        cancel,
		state:         "queued",
		queueDeadline: now.Add(limits.queueWait),
		done:          make(chan struct{}),
		marker:        markerToken(id),
		stdoutOK:      make(chan int, 2),
		stderrOK:      make(chan int, 2),
		loginShell:    loginShell,
		enablePTY:     enablePTY,
		ptyCols:       ptyCols,
		ptyRows:       ptyRows,
	}
	newJobDigests(job)
	m.mu.Lock()
	info := jobInfoFrom(job)
	m.mu.Unlock()
	if err := applyGate(call, "job", info); err != nil {
		job.cancel()
		releaseLease(lease)
		abortWriter(writer)
		return contract.JobInfo{}, err
	}
	m.mu.Lock()
	if m.closed || conn.closed || conn.revoked || !conn.eligible || conn.client == nil {
		m.mu.Unlock()
		job.cancel()
		releaseLease(lease)
		abortWriter(writer)
		return contract.JobInfo{}, fault("connection_lost")
	}
	if len(conn.queue) >= int(limits.maxQueued) || m.activeJobsLocked(conn) >= int(limits.maxPerConnection) {
		m.mu.Unlock()
		job.cancel()
		releaseLease(lease)
		abortWriter(writer)
		return contract.JobInfo{}, fault("queue_full")
	}
	if ctx.Err() != nil {
		m.mu.Unlock()
		job.cancel()
		releaseLease(lease)
		abortWriter(writer)
		return contract.JobInfo{}, contextFault(ctx)
	}
	if !m.reserveJobRoomLocked(limits.maxJobs) {
		m.mu.Unlock()
		job.cancel()
		releaseLease(lease)
		abortWriter(writer)
		return contract.JobInfo{}, fault("queue_full")
	}
	info = jobInfoFrom(job)
	m.jobs[job.id] = job
	conn.queue = append(conn.queue, job)
	m.mu.Unlock()
	signal(conn.wake)
	return info, nil
}

// activeJobsLocked counts non-terminal jobs on one connection.
func (m *Manager) activeJobsLocked(conn *connRecord) int {
	count := 0
	for _, job := range m.jobs {
		if job.conn == conn && !terminalState(job.state) {
			count++
		}
	}
	return count
}

// reserveJobRoomLocked drops the oldest terminal metadata until one slot is
// free. Active and retained queued jobs are never evicted.
func (m *Manager) reserveJobRoomLocked(max uint32) bool {
	if uint32(len(m.jobs)) < max {
		return true
	}
	var oldest *jobRecord
	for _, job := range m.jobs {
		if !terminalState(job.state) {
			continue
		}
		if oldest == nil {
			oldest = job
			continue
		}
		if job.completedAt != nil && (oldest.completedAt == nil || job.completedAt.Before(*oldest.completedAt)) {
			oldest = job
		}
	}
	if oldest == nil {
		return false
	}
	delete(m.jobs, oldest.id)
	return true
}

// CancelJob commits one idempotent cancellation. A queued job leaves the queue
// without touching the shell; a running job is stopped by a shell reset and the
// caller joins its terminal state.
func (m *Manager) CancelJob(ctx context.Context, call contract.Call, id contract.JobID) (contract.CancelReceipt, error) {
	if err := contextFault(ctx); err != nil {
		return contract.CancelReceipt{}, err
	}
	if !opaque(string(id)) {
		return contract.CancelReceipt{}, faultField("invalid_argument", "job_id")
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return contract.CancelReceipt{}, fault("cancelled")
	}
	if err := m.checkOwner(call.Owner); err != nil {
		m.mu.Unlock()
		return contract.CancelReceipt{}, err
	}
	job := m.jobs[id]
	if job == nil || job.owner != call.Owner {
		m.mu.Unlock()
		return contract.CancelReceipt{}, fault("not_found")
	}
	if terminalState(job.state) {
		receipt := contract.CancelReceipt{Reference: string(id), State: job.state, StateLost: job.stateLost, Fault: cloneFault(job.fault)}
		m.mu.Unlock()
		return receipt, nil
	}
	receipt := contract.CancelReceipt{Reference: string(id), State: "cancelled", StateLost: job.stateLost || job.state == "running"}
	m.mu.Unlock()
	if err := applyGate(call, "cancel", receipt); err != nil {
		return contract.CancelReceipt{}, err
	}
	m.mu.Lock()
	if terminalState(job.state) {
		receipt = contract.CancelReceipt{Reference: string(id), State: job.state, StateLost: job.stateLost, Fault: cloneFault(job.fault)}
		m.mu.Unlock()
		return receipt, nil
	}
	if job.state == "queued" {
		m.removeQueuedLocked(job.conn, job)
		m.mu.Unlock()
		m.finishJob(job, "cancelled", nil, "verified")
		return receipt, nil
	}
	m.setCancelKindLocked(job, "cancelled")
	job.cancel()
	m.mu.Unlock()
	select {
	case <-job.done:
	case <-ctx.Done():
		return receipt, contextFault(ctx)
	}
	m.mu.Lock()
	receipt.State = job.state
	receipt.StateLost = job.stateLost
	receipt.Fault = cloneFault(job.fault)
	m.mu.Unlock()
	return receipt, nil
}

// removeQueuedLocked removes a never-dispatched job from the eligible queue or
// the retained blocked list.
func (m *Manager) removeQueuedLocked(conn *connRecord, job *jobRecord) {
	for i, candidate := range conn.queue {
		if candidate == job {
			conn.queue = append(conn.queue[:i], conn.queue[i+1:]...)
			return
		}
	}
	for i, candidate := range conn.blocked {
		if candidate == job {
			conn.blocked = append(conn.blocked[:i], conn.blocked[i+1:]...)
			return
		}
	}
}

// jobOutcome is the worker's decision after one dispatch attempt.
type jobOutcome struct {
	state          contract.State
	fault          *contract.Fault
	stateLost      bool
	resetShell     bool
	blocked        bool
	blockReason    string
	connectionLost bool
}

// runWorker owns the connection's FIFO and shell lifetime. It never runs more
// than one command at a time and exits only when the connection or manager is
// closed.
//
// The shell is shared across jobs on both transports, so output produced by a
// command's background descendants after its completion marker can be
// attributed to a later job's stream. A backgrounded child inherits the shell's
// output descriptor, so process grouping cannot separate the two streams; a
// fresh shell per job would isolate them, and the persistent-working-directory
// requirement forbids that.
func (m *Manager) runWorker(conn *connRecord) {
	defer m.wg.Done()
	defer close(conn.workerDone)
	for {
		m.mu.Lock()
		if m.closed || conn.closed || conn.revoked {
			m.mu.Unlock()
			return
		}
		expired := m.takeExpiredLocked(conn)
		if len(expired) > 0 {
			m.mu.Unlock()
			for _, job := range expired {
				m.finishJob(job, "failed", fault("deadline_exceeded"), "verified")
			}
			continue
		}
		if !conn.eligible || conn.client == nil || len(conn.queue) == 0 {
			m.mu.Unlock()
			select {
			case <-conn.wake:
			case <-conn.ctx.Done():
				return
			}
			continue
		}
		job := conn.queue[0]
		conn.queue = conn.queue[1:]
		now := m.now()
		job.queueDeadline = time.Time{}
		job.state = "running"
		job.startedAt = &now
		conn.running = job
		queued := len(conn.queue) > 0
		m.mu.Unlock()
		outcome := m.runJob(conn, job, queued)
		m.mu.Lock()
		if conn.running == job {
			conn.running = nil
		}
		m.mu.Unlock()
		m.applyOutcome(conn, job, outcome)
	}
}

// takeExpiredLocked removes eligible jobs whose bounded queue wait elapsed.
func (m *Manager) takeExpiredLocked(conn *connRecord) []*jobRecord {
	var expired []*jobRecord
	now := m.now()
	kept := conn.queue[:0]
	for _, job := range conn.queue {
		if !job.queueDeadline.IsZero() && !now.Before(job.queueDeadline) {
			expired = append(expired, job)
			continue
		}
		kept = append(kept, job)
	}
	conn.queue = kept
	return expired
}

// expireQueued fails overdue retained queue entries while another job runs.
func (m *Manager) expireQueued(conn *connRecord) {
	m.mu.Lock()
	if m.closed || conn.closed || !conn.eligible {
		m.mu.Unlock()
		return
	}
	expired := m.takeExpiredLocked(conn)
	m.mu.Unlock()
	for _, job := range expired {
		m.finishJob(job, "failed", fault("deadline_exceeded"), "verified")
	}
}

// applyOutcome installs the terminal or blocked consequence of one dispatch.
func (m *Manager) applyOutcome(conn *connRecord, job *jobRecord, out jobOutcome) {
	if out.blocked {
		m.mu.Lock()
		if !conn.closed && !conn.revoked && !m.closed {
			job.state = "queued"
			job.blockedReason = out.blockReason
			if out.stateLost {
				job.stateLost = true
			}
			conn.blocked = append([]*jobRecord{job}, conn.blocked...)
			conn.eligible = false
			conn.state = "blocked"
			conn.blockedReason = out.blockReason
			if out.stateLost {
				conn.stateLost = true
			}
			m.blockQueuedLocked(conn, out.blockReason, out.stateLost)
		}
		m.mu.Unlock()
		if out.connectionLost {
			shell, client, lease, closer := m.takeTransport(conn)
			closeTransport(shell, client, lease, closer)
			m.startRecovery(conn)
		}
		return
	}
	if out.stateLost {
		m.mu.Lock()
		job.stateLost = true
		if !conn.closed && !conn.revoked && !m.closed {
			conn.stateLost = true
		}
		m.mu.Unlock()
	}
	// The shell loss, connection block and follower parking are applied before
	// the terminal state is published. A CancelJob/Close caller that observes
	// job.done must never see followers still eligible for dispatch or a
	// connection that still looks live.
	if out.resetShell {
		m.mu.Lock()
		shell := conn.shell
		conn.shell = nil
		hasQueued := len(conn.queue) > 0
		if !conn.closed && !conn.revoked && !m.closed {
			conn.stateLost = true
			if hasQueued {
				// Followers must never race the replacement shell: retain them
				// until an explicit Resume proves the new shell is ready.
				m.blockQueuedLocked(conn, "shell_reset", true)
				conn.blockedReason = "shell_reset"
			}
		}
		m.mu.Unlock()
		if shell != nil {
			shell.close()
		}
		if hasQueued {
			signal(conn.wake)
		}
	}
	if out.connectionLost {
		shell, client, lease, closer := m.takeTransport(conn)
		closeTransport(shell, client, lease, closer)
		m.mu.Lock()
		if !conn.closed && !conn.revoked && !m.closed {
			m.blockQueuedLocked(conn, "connection_lost", true)
			conn.blockedReason = "connection_lost"
			conn.stateLost = true
		}
		m.mu.Unlock()
	}
	m.finishJob(job, out.state, out.fault, "verified")
	if out.connectionLost {
		m.startRecovery(conn)
	}
}

// runJob performs one dispatch on the connection's persistent shell.
func (m *Manager) runJob(conn *connRecord, job *jobRecord, queued bool) jobOutcome {
	m.mu.Lock()
	shell := conn.shell
	client := conn.client
	usable := !conn.closed && !conn.revoked && conn.eligible
	m.mu.Unlock()
	if !usable || client == nil {
		return jobOutcome{blocked: true, blockReason: "connection_lost", connectionLost: true}
	}
	if shell != nil {
		if shell.isDead() {
			// The shell ended between commands. Recreate it in place and report
			// the lost working directory/environment to every waiting job.
			m.discardShellLocked(conn, shell, false)
			shell = nil
		}
	}
	if shell != nil && job.enablePTY && !shell.pty {
		// A PTY can only be attached before the shell starts. Request it on the
		// live session exactly like the upstream executor; if the server refuses,
		// recreate the never-PTY shell and report the state loss.
		if err := shell.requestPTY(job.ptyCols, job.ptyRows); err != nil {
			m.discardShellLocked(conn, shell, false)
			shell = nil
		}
	}
	if shell == nil {
		ready, err := m.newID()
		if err != nil {
			return jobOutcome{blocked: true, blockReason: "connection_lost", connectionLost: true}
		}
		created, err := startShell(conn.ctx, client, job.enablePTY, job.ptyCols, job.ptyRows, markerToken(ready))
		if err != nil {
			var f *contract.Fault
			if asFaultError(err, &f) && f.Code == "invalid_argument" {
				return jobOutcome{state: "failed", fault: f}
			}
			return jobOutcome{blocked: true, blockReason: "connection_lost", connectionLost: true, stateLost: true}
		}
		m.mu.Lock()
		if m.closed || conn.closed || conn.revoked || !conn.eligible || conn.client != client {
			m.mu.Unlock()
			created.close()
			return jobOutcome{blocked: true, blockReason: "connection_lost", connectionLost: true}
		}
		conn.shell = created
		shell = created
		m.mu.Unlock()
	}
	timer := time.AfterFunc(job.runTimeout, func() {
		m.mu.Lock()
		if terminalState(job.state) {
			m.mu.Unlock()
			return
		}
		m.setCancelKindLocked(job, "timeout")
		m.mu.Unlock()
		job.cancel()
		m.mu.Lock()
		current := conn.shell
		m.mu.Unlock()
		if current != nil {
			_ = current.session.Close()
		}
	})
	defer timer.Stop()
	reader, err := job.lease.Open(job.ctx)
	if err != nil {
		return m.abortOutcome(job, err, false)
	}
	defer func() { _ = reader.Close() }()
	if err := m.writeCommand(shell, job, reader); err != nil {
		return m.abortOutcome(job, err, true)
	}
	out := m.waitCompletion(conn, shell, job, queued)
	shell.deactivate(job)
	return out
}

// discardShellLocked detaches and closes one shell, reporting lost shell state.
// It never blocks followers: the caller is either between commands or replacing
// a shell that never carried a command. Cancellation uses blockQueuedLocked.
func (m *Manager) discardShellLocked(conn *connRecord, shell *shellSession, lost bool) {
	m.mu.Lock()
	current := conn.shell
	if current == shell {
		conn.shell = nil
	}
	if !conn.closed && !conn.revoked && !m.closed {
		conn.stateLost = true
		for _, queued := range conn.queue {
			queued.stateLost = true
		}
	}
	m.mu.Unlock()
	if shell != nil {
		shell.close()
	}
}

// abortOutcome classifies a failure before completion markers are observed.
func (m *Manager) abortOutcome(job *jobRecord, err error, shellTouched bool) jobOutcome {
	m.mu.Lock()
	kind := job.cancelKind
	m.mu.Unlock()
	switch kind {
	case "cancelled":
		return jobOutcome{state: "cancelled", stateLost: true, resetShell: shellTouched}
	case "timeout":
		return jobOutcome{state: "failed", fault: fault("deadline_exceeded"), stateLost: true, resetShell: shellTouched}
	case "interrupted", "shutdown":
		return jobOutcome{state: "interrupted", fault: fault("outcome_unknown"), stateLost: true, resetShell: shellTouched}
	}
	var f *contract.Fault
	if asFaultError(err, &f) {
		if shellTouched {
			return jobOutcome{state: "failed", fault: f, stateLost: true, resetShell: true}
		}
		return jobOutcome{state: "failed", fault: f}
	}
	if shellTouched {
		return jobOutcome{state: "interrupted", fault: fault("outcome_unknown"), stateLost: true, connectionLost: true}
	}
	return jobOutcome{state: "failed", fault: fault("invalid_argument")}
}

// writeCommand activates the job, streams the wrapped body into the shell and
// then the completion epilogue. It never buffers the whole command.
func (m *Manager) writeCommand(shell *shellSession, job *jobRecord, body io.Reader) error {
	shell.activate(job)
	if _, err := io.WriteString(shell.stdin, commandPrologue(job.loginShell)); err != nil {
		shell.deactivate(job)
		return fault("connection_lost")
	}
	rejecter := &prefixRejecter{prefix: []byte(markerPrefix)}
	writer := io.Writer(shell.stdin)
	if job.loginShell {
		writer = singleQuoteWriter{target: shell.stdin}
	}
	buf := make([]byte, 32*1024)
	for {
		n, readErr := body.Read(buf)
		if n > 0 {
			if rejecter.contains(buf[:n]) {
				shell.deactivate(job)
				return faultField("invalid_argument", "command")
			}
			if _, err := writer.Write(buf[:n]); err != nil {
				shell.deactivate(job)
				return fault("connection_lost")
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			shell.deactivate(job)
			return fault("invalid_argument")
		}
	}
	if _, err := io.WriteString(shell.stdin, commandEpilogue(job.marker, job.loginShell, shell.pty)); err != nil {
		shell.deactivate(job)
		return fault("connection_lost")
	}
	return nil
}

// waitCompletion waits for both stream markers with bounded stderr grace and an
// eligible queue expiry ticker. It never accumulates payload bytes itself.
func (m *Manager) waitCompletion(conn *connRecord, shell *shellSession, job *jobRecord, queued bool) jobOutcome {
	var (
		exitCode  int
		haveExit  bool
		stderrOK  bool
		grace     <-chan time.Time
		stopGrace func() bool
		ticker    *time.Ticker
		tick      <-chan time.Time
	)
	stop := func() {
		if stopGrace != nil {
			stopGrace()
		}
		if ticker != nil {
			ticker.Stop()
		}
	}
	defer stop()
	if queued {
		ticker = time.NewTicker(50 * time.Millisecond)
		tick = ticker.C
	}
	// A PTY multiplexes the command's standard error into the single channel
	// stream, so its stderr half is not separately observable. The stream
	// that carried the exit marker is authoritative for the whole PTY job;
	// pipe sessions still require their separate stderr marker.
	for !haveExit || (!stderrOK && !shell.pty) {
		select {
		case code := <-job.stdoutOK:
			if !haveExit {
				haveExit = true
				exitCode = code
				timer := time.NewTimer(stderrGracePeriod)
				stopGrace = timer.Stop
				grace = timer.C
			}
		case <-job.stderrOK:
			stderrOK = true
		case <-grace:
			stopGrace = nil
			// The stderr half is not observable; the shell cannot be safely
			// reused for the next command.
			return jobOutcome{state: "interrupted", fault: fault("outcome_unknown"), stateLost: true, resetShell: true}
		case <-job.ctx.Done():
			m.mu.Lock()
			kind := job.cancelKind
			m.mu.Unlock()
			return m.cancelOutcome(kind)
		case <-shell.dead:
			m.mu.Lock()
			kind := job.cancelKind
			m.mu.Unlock()
			if kind != "" {
				return m.cancelOutcome(kind)
			}
			job.outMu.Lock()
			writeErr := job.writeErr
			job.outMu.Unlock()
			if writeErr != nil {
				return jobOutcome{state: "failed", fault: fault("integrity_failed"), stateLost: true, resetShell: true}
			}
			return jobOutcome{state: "interrupted", fault: fault("outcome_unknown"), stateLost: true, connectionLost: true}
		case <-tick:
			m.expireQueued(conn)
		}
	}
	m.mu.Lock()
	kind := job.cancelKind
	if kind != "" {
		m.mu.Unlock()
		return m.cancelOutcome(kind)
	}
	code := int32(exitCode)
	job.exitCode = &code
	if code > 128 && code <= 192 {
		signal := code - 128
		job.signal = &signal
	}
	m.mu.Unlock()
	if exitCode == 0 {
		return jobOutcome{state: "completed"}
	}
	return jobOutcome{state: "failed"}
}

// cancelOutcome converts the committed cancellation reason into a terminal
// outcome. Every running command that had to stop resets the shell.
func (m *Manager) cancelOutcome(kind string) jobOutcome {
	switch kind {
	case "cancelled":
		return jobOutcome{state: "cancelled", stateLost: true, resetShell: true}
	case "timeout":
		return jobOutcome{state: "failed", fault: fault("deadline_exceeded"), stateLost: true, resetShell: true}
	default:
		return jobOutcome{state: "interrupted", fault: fault("outcome_unknown"), stateLost: true, resetShell: true}
	}
}

// finishJob seals the writer, releases the charged command lease and publishes
// the terminal state exactly once.
func (m *Manager) finishJob(job *jobRecord, state contract.State, f *contract.Fault, integrity contract.Integrity) {
	job.finishOnce.Do(func() {
		finishCtx, cancelFinish := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancelFinish()
		completion := job.completion(state, integrity, f)
		var finishErr *contract.Fault
		if job.writer != nil {
			if err := job.writer.Finish(finishCtx, completion); err != nil {
				finishErr = asFault(err, "integrity_failed")
			}
		}
		var releaseErr error
		job.releaseOnce.Do(func() {
			if job.lease != nil {
				releaseCtx, cancelRelease := context.WithTimeout(context.Background(), 5*time.Second)
				releaseErr = job.lease.Release(releaseCtx)
				cancelRelease()
			}
		})
		m.mu.Lock()
		now := m.now()
		job.state = state
		job.completedAt = &now
		job.blockedReason = ""
		job.queueDeadline = time.Time{}
		if f != nil {
			job.fault = cloneFault(f)
		}
		if finishErr != nil {
			job.state = "failed"
			job.fault = finishErr
		}
		job.outMu.Lock()
		writeErr := job.writeErr
		job.outMu.Unlock()
		if writeErr != nil && job.fault == nil {
			job.fault = fault("integrity_failed")
			job.state = "failed"
		}
		if releaseErr != nil {
			job.releaseErr = releaseErr
			if job.fault == nil {
				job.fault = fault("cleanup_failed")
			}
		}
		m.mu.Unlock()
		close(job.done)
	})
}

// completion snapshots the stream seals and manifest for the result writer.
func (j *jobRecord) completion(state contract.State, integrity contract.Integrity, f *contract.Fault) contract.Completion {
	j.outMu.Lock()
	var stdoutDigest, stderrDigest [32]byte
	copy(stdoutDigest[:], j.stdoutHash.Sum(nil))
	copy(stderrDigest[:], j.stderrHash.Sum(nil))
	specs := outputBlockSpecs()
	seals := []contract.BlockSeal{
		{Index: specs[0].Index, SizeBytes: j.stdoutSize, SHA256: stdoutDigest},
		{Index: specs[1].Index, SizeBytes: j.stderrSize, SHA256: stderrDigest},
	}
	j.outMu.Unlock()
	return contract.Completion{
		State:          state,
		Integrity:      integrity,
		Blocks:         seals,
		ManifestSHA256: manifestDigest(specs, seals),
		Fault:          cloneFault(f),
	}
}

// manifestDigest reproduces the output store's sealed manifest exactly.
func manifestDigest(specs []contract.BlockSpec, seals []contract.BlockSeal) [32]byte {
	manifest := sha256.New()
	for i, spec := range specs {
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
		binary.BigEndian.PutUint64(length[:], uint64(seals[i].SizeBytes))
		_, _ = manifest.Write(length[:])
		_, _ = manifest.Write(seals[i].SHA256[:])
	}
	var out [32]byte
	copy(out[:], manifest.Sum(nil))
	return out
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

// writeOutput appends exact payload bytes to the consumer writer and updates
// the matching stream digest. The caller is the single lifetime pump.
func (j *jobRecord) writeOutput(ctx context.Context, block uint32, payload []byte) error {
	j.outMu.Lock()
	defer j.outMu.Unlock()
	if j.writer == nil {
		return fault("cancelled")
	}
	if err := j.writer.Write(ctx, block, payload); err != nil {
		return err
	}
	switch block {
	case 0:
		_, _ = j.stdoutHash.Write(payload)
		j.stdoutSize += int64(len(payload))
	case 1:
		_, _ = j.stderrHash.Write(payload)
		j.stderrSize += int64(len(payload))
	default:
		return fault("invalid_argument")
	}
	return nil
}

func (j *jobRecord) noteWriteError(err error) {
	j.outMu.Lock()
	if j.writeErr == nil {
		j.writeErr = err
	}
	j.outMu.Unlock()
}

// ptyOptions applies absent/zero dimension defaults and keeps dimensions
// meaningful only when the PTY itself was requested.
func ptyOptions(opts toolargs.ExecuteOptions) (bool, int, int) {
	cols := opts.PTYCols
	rows := opts.PTYRows
	if cols == 0 {
		cols = 80
	}
	if rows == 0 {
		rows = 24
	}
	return opts.EnablePTY, int(cols), int(rows)
}

// argFault converts one strict decoder error into a bounded field fault.
func argFault(err error) error {
	field, _, _ := strings.Cut(err.Error(), ":")
	if field == "" || len(field) > 64 || !printable(field) {
		field = "arguments"
	}
	return faultField("invalid_argument", field)
}

func releaseLease(lease CommandLease) {
	if lease == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = lease.Release(ctx)
}

func abortWriter(writer OutputWriter) {
	if writer == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = writer.Abort(ctx)
}

// prefixRejecter detects a forbidden byte prefix across streamed reads with a
// bounded carry of len(prefix)-1 bytes.
type prefixRejecter struct {
	prefix []byte
	carry  []byte
}

func (r *prefixRejecter) contains(data []byte) bool {
	if len(r.prefix) == 0 {
		return false
	}
	window := append(append([]byte(nil), r.carry...), data...)
	if strings.Contains(string(window), string(r.prefix)) {
		return true
	}
	keep := len(r.prefix) - 1
	if len(window) > keep {
		r.carry = append(r.carry[:0], window[len(window)-keep:]...)
	} else {
		r.carry = append(r.carry[:0], window...)
	}
	return false
}

// singleQuoteWriter escapes single quotes for the login-shell child argument
// without ever holding the whole command.
type singleQuoteWriter struct {
	target io.Writer
}

func (w singleQuoteWriter) Write(data []byte) (int, error) {
	start := 0
	written := 0
	for i, b := range data {
		if b != '\'' {
			continue
		}
		if start < i {
			n, err := w.target.Write(data[start:i])
			written += n
			if err != nil {
				return written, err
			}
		}
		if _, err := io.WriteString(w.target, `'\''`); err != nil {
			return written, err
		}
		start = i + 1
	}
	if start < len(data) {
		n, err := w.target.Write(data[start:])
		written += n
		if err != nil {
			return written, err
		}
	}
	return len(data), nil
}
