package ssh

import (
	"context"
	"crypto/sha256"
	"hash"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	xssh "golang.org/x/crypto/ssh"

	"github.com/4q4r/sallyport/internal/contract"
)

// Options are the immutable manager settings: the effective narrowed limits
// and the concrete server generation stamped into every public binding.
type Options struct {
	Limits     contract.Limits
	Generation contract.Generation
}

// Authorizer owns destination, handle and credential authorization. Every
// method is called before this package touches DNS, a socket or a secret.
type Authorizer interface {
	Resolve(context.Context, contract.Owner, contract.TargetSelection, contract.ToolName) (contract.Target, error)
	Check(context.Context, contract.Owner, contract.Binding, contract.ToolName) error
	Credential(context.Context, contract.Owner, contract.Target) (contract.CredentialSource, error)
}

// SecretLease is one acquired credential. Material is redacted by the
// contract type; Close releases any retained source handle.
type SecretLease interface {
	Material() contract.SecretMaterial
	Close() error
}

// Credentials acquires one explicitly selected credential source.
type Credentials interface {
	Acquire(context.Context, contract.CredentialSource) (SecretLease, error)
}

// OutputWriter is the consumer-owned spool writer for one job result.
type OutputWriter interface {
	Info() contract.ResultInfo
	Publish() error
	Write(context.Context, uint32, []byte) error
	Finish(context.Context, contract.Completion) error
	Abort(context.Context) error
}

// Outputs prepares one bounded result writer. The caller declares the two
// text stream blocks before any command is admitted.
type Outputs interface {
	Prepare(context.Context, contract.Binding, []contract.BlockSpec) (OutputWriter, error)
}

// CommandLease streams one complete command body. Open may be called once.
type CommandLease interface {
	Open(context.Context) (io.ReadCloser, error)
	Release(context.Context) error
}

// Inputs is the bounded upload/staging store owned by the input package. The
// manager only forwards typed calls; the store keeps its own bindings.
type Inputs interface {
	StageDirect(context.Context, contract.Call, contract.Binding, []byte) (CommandLease, error)
	ClaimCommand(context.Context, contract.Call, contract.UploadID, contract.Binding) (CommandLease, error)
	Begin(context.Context, contract.Call, contract.UploadBegin) (contract.UploadInfo, error)
	Chunk(context.Context, contract.Call, contract.UploadChunk) (contract.ChunkReceipt, error)
	Commit(context.Context, contract.Call, contract.UploadID) (contract.UploadInfo, error)
	Abort(context.Context, contract.Call, contract.UploadID) (contract.UploadInfo, error)
	Status(context.Context, contract.Owner, contract.UploadID) (contract.UploadInfo, error)
}

// Resolver is the DNS port. It is called once per establishment attempt.
type Resolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}

// Dialer opens a raw transport connection. The address is always a vetted IP.
type Dialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

// Dependencies are the consumer-owned ports and the injectable clock/ID/jitter
// seams used by deterministic fixtures.
type Dependencies struct {
	Authorizer  Authorizer
	Credentials Credentials
	Outputs     Outputs
	Inputs      Inputs
	Resolver    Resolver
	Dialer      Dialer
	Clock       contract.Clock
	NewID       contract.NewID
	Jitter      func(time.Duration) time.Duration
	// TrustTargets is the configured target set whose operator trust files are
	// seeded at construction, so local trust management does not need a prior
	// connection to learn which pending files exist.
	TrustTargets []contract.Target
}

// PendingTrust is one first-seen host key awaiting explicit local approval.
type PendingTrust struct {
	ID          string
	Host        string
	Port        uint16
	Algorithm   string
	Fingerprint string
}

// sshLimits is the normalized, narrowed effective SSH limit set. Every value
// is positive and every budget is ordered.
type sshLimits struct {
	maxConnections    uint32
	maxJobs           uint32
	maxPerConnection  uint32
	maxQueued         uint32
	connectTimeout    time.Duration
	commandTimeout    time.Duration
	commandTimeoutMax time.Duration
	retry             contract.RetryPolicy
	queueWait         time.Duration
	shutdownGrace     time.Duration
}

// defaultSSHLimits mirrors the implementation plan defaults for fields the
// composition root leaves at zero.
func defaultSSHLimits(base contract.Limits) sshLimits {
	l := sshLimits{
		maxConnections:    16,
		maxJobs:           256,
		maxPerConnection:  50,
		maxQueued:         32,
		connectTimeout:    10 * time.Second,
		commandTimeout:    60 * time.Second,
		commandTimeoutMax: 600 * time.Second,
		retry:             contract.RetryPolicy{Retries: 2, InitialDelay: 250 * time.Millisecond, MaxDelay: 4 * time.Second},
		queueWait:         30 * time.Second,
		shutdownGrace:     10 * time.Second,
	}
	s := base.SSH
	if s.MaxConnections > 0 {
		l.maxConnections = s.MaxConnections
	}
	if s.MaxJobs > 0 {
		l.maxJobs = s.MaxJobs
	}
	if s.MaxJobsPerConnection > 0 {
		l.maxPerConnection = s.MaxJobsPerConnection
	}
	if s.MaxQueuedPerConnection > 0 {
		l.maxQueued = s.MaxQueuedPerConnection
	}
	if s.ConnectTimeout > 0 {
		l.connectTimeout = s.ConnectTimeout
	}
	if s.CommandTimeout > 0 {
		l.commandTimeout = s.CommandTimeout
	}
	if s.CommandTimeoutMax > 0 {
		l.commandTimeoutMax = s.CommandTimeoutMax
	}
	if s.Retry != (contract.RetryPolicy{}) {
		l.retry = s.Retry
	}
	if base.Timeouts.QueueWait > 0 {
		l.queueWait = base.Timeouts.QueueWait
	}
	if base.Timeouts.ShutdownGrace > 0 {
		l.shutdownGrace = base.Timeouts.ShutdownGrace
	}
	return l
}

// narrowed intersects a target profile with the global budget. A zero target
// field means "not narrowed"; every profile value may only shrink a budget.
func (l sshLimits) narrowed(target contract.Target) sshLimits {
	s := target.Limits.SSH
	if s.MaxConnections > 0 && s.MaxConnections < l.maxConnections {
		l.maxConnections = s.MaxConnections
	}
	if s.MaxJobs > 0 && s.MaxJobs < l.maxJobs {
		l.maxJobs = s.MaxJobs
	}
	if s.MaxJobsPerConnection > 0 && s.MaxJobsPerConnection < l.maxPerConnection {
		l.maxPerConnection = s.MaxJobsPerConnection
	}
	if s.MaxQueuedPerConnection > 0 && s.MaxQueuedPerConnection < l.maxQueued {
		l.maxQueued = s.MaxQueuedPerConnection
	}
	if s.ConnectTimeout > 0 && s.ConnectTimeout < l.connectTimeout {
		l.connectTimeout = s.ConnectTimeout
	}
	if s.CommandTimeout > 0 && s.CommandTimeout < l.commandTimeout {
		l.commandTimeout = s.CommandTimeout
	}
	if s.CommandTimeoutMax > 0 && s.CommandTimeoutMax < l.commandTimeoutMax {
		l.commandTimeoutMax = s.CommandTimeoutMax
	}
	if s.Retry != (contract.RetryPolicy{}) {
		if s.Retry.Retries > 0 && s.Retry.Retries < l.retry.Retries {
			l.retry.Retries = s.Retry.Retries
		}
		if s.Retry.InitialDelay > 0 && s.Retry.InitialDelay < l.retry.InitialDelay {
			l.retry.InitialDelay = s.Retry.InitialDelay
		}
		if s.Retry.MaxDelay > 0 && s.Retry.MaxDelay < l.retry.MaxDelay {
			l.retry.MaxDelay = s.Retry.MaxDelay
		}
	}
	return l
}

func (l sshLimits) validate() error {
	if l.maxConnections == 0 || l.maxJobs == 0 || l.maxPerConnection == 0 || l.maxQueued == 0 ||
		l.connectTimeout <= 0 || l.commandTimeout <= 0 || l.commandTimeoutMax < l.commandTimeout ||
		l.retry.InitialDelay <= 0 || l.retry.MaxDelay < l.retry.InitialDelay ||
		l.queueWait <= 0 || l.shutdownGrace <= 0 {
		return errInvalidLimits
	}
	return nil
}

// Manager owns the bounded connection, shell, queue and job state. All work
// contexts derive from life, not from launch request contexts.
type Manager struct {
	life       context.Context
	cancelLife context.CancelFunc
	opts       Options
	deps       Dependencies
	limits     sshLimits
	connecting uint32

	mu      sync.Mutex
	closed  bool
	conns   map[contract.ConnectionID]*connRecord
	jobs    map[contract.JobID]*jobRecord
	revoked map[contract.PrincipalID]struct{}
	trust   map[string]*trustStore

	wg sync.WaitGroup
}

// connRecord is one authorized destination handle. Every mutable field is
// guarded by Manager.mu.
type connRecord struct {
	id        contract.ConnectionID
	owner     contract.Owner
	binding   contract.Binding
	public    contract.PublicBinding
	target    contract.Target
	source    contract.CredentialSource
	limits    sshLimits
	createdAt time.Time

	ctx    context.Context
	cancel context.CancelFunc
	wake   chan struct{}

	state          contract.State
	blockedReason  string
	stateLost      bool
	retryExhausted bool
	client         *xssh.Client
	agentCloser    io.Closer
	lease          SecretLease
	shell          *shellSession
	queue          []*jobRecord
	blocked        []*jobRecord
	running        *jobRecord
	eligible       bool
	closed         bool
	revoked        bool
	recovering     bool
	workerDone     chan struct{}
}

// jobRecord is one admitted asynchronous command. Manager.mu guards state and
// timestamps; outMu guards the streaming byte counters and digests.
type jobRecord struct {
	id         contract.JobID
	conn       *connRecord
	owner      contract.Owner
	binding    contract.Binding
	public     contract.PublicBinding
	lease      CommandLease
	writer     OutputWriter
	runTimeout time.Duration
	createdAt  time.Time

	ctx    context.Context
	cancel context.CancelFunc

	state         contract.State
	blockedReason string
	stateLost     bool
	queueDeadline time.Time
	startedAt     *time.Time
	completedAt   *time.Time
	exitCode      *int32
	signal        *int32
	fault         *contract.Fault
	cancelKind    string

	outMu      sync.Mutex
	stdoutHash hash.Hash
	stderrHash hash.Hash
	stdoutSize int64
	stderrSize int64
	writeErr   error

	finishOnce  sync.Once
	done        chan struct{}
	marker      string
	loginShell  bool
	enablePTY   bool
	ptyCols     int
	ptyRows     int
	stdoutOK    chan int
	stderrOK    chan int
	releaseOnce sync.Once
	releaseErr  error
}

// outputBlockSpecs is the fixed ordered block declaration for one SSH job.
func outputBlockSpecs() []contract.BlockSpec {
	return []contract.BlockSpec{
		{Index: 0, Kind: "text", Stream: "stdout", MIME: "text/plain; charset=utf-8"},
		{Index: 1, Kind: "text", Stream: "stderr", MIME: "text/plain; charset=utf-8"},
	}
}

// newJobDigests initializes the per-job streaming digests.
func newJobDigests(job *jobRecord) {
	job.stdoutHash = sha256.New()
	job.stderrHash = sha256.New()
}

// publicOf projects a private binding exactly like the contract projection.
func publicOf(b contract.Binding) contract.PublicBinding {
	return contract.PublicBinding{
		TargetID:         b.TargetID,
		TargetRef:        b.TargetRef,
		ConnectionID:     b.ConnectionID,
		LocalTargetRef:   b.LocalTargetRef,
		ServerGeneration: b.Owner.ServerGeneration,
		AgentGeneration:  b.AgentGeneration,
	}
}

// checkOwner rejects a stale generation and a revoked principal before any
// lookup or effect. Manager.mu must be held by the caller.
func (m *Manager) checkOwner(owner contract.Owner) error {
	if owner.ServerGeneration == "" || owner.ServerGeneration != m.opts.Generation {
		return fault("generation_changed")
	}
	if owner.Principal == "" {
		return fault("not_found")
	}
	if _, gone := m.revoked[owner.Principal]; gone {
		return fault("not_found")
	}
	return nil
}

func (m *Manager) now() time.Time {
	return m.deps.Clock.Now()
}

// signal wakes the single connection worker without blocking.
func signal(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// publicConnectionState projects the internal connection state onto the
// published vocabulary. A terminal connection is "completed" on the wire; the
// record keeps its own "closed" name for the internal comparisons.
func publicConnectionState(state contract.State) contract.State {
	if state == "closed" {
		return "completed"
	}
	return state
}

// connectionInfoFrom builds the public connection projection. Manager.mu must
// be held by the caller.
func connectionInfoFrom(conn *connRecord) contract.ConnectionInfo {
	return contract.ConnectionInfo{
		ID:             conn.id,
		Binding:        conn.public,
		State:          publicConnectionState(conn.state),
		BlockedReason:  conn.blockedReason,
		StateLost:      conn.stateLost,
		RetryExhausted: conn.retryExhausted,
		CreatedAt:      conn.createdAt,
	}
}

// jobInfoFrom builds the public job projection, including the writer state.
// Manager.mu must be held by the caller.
func jobInfoFrom(job *jobRecord) contract.JobInfo {
	info := contract.JobInfo{
		ID:            job.id,
		ConnectionID:  job.conn.id,
		Binding:       job.public,
		State:         job.state,
		BlockedReason: job.blockedReason,
		StateLost:     job.stateLost,
		RunTimeout:    job.runTimeout,
		CreatedAt:     job.createdAt,
		ExitCode:      job.exitCode,
		Signal:        job.signal,
		Fault:         cloneFault(job.fault),
	}
	if job.startedAt != nil {
		t := *job.startedAt
		info.StartedAt = &t
	}
	if job.completedAt != nil {
		t := *job.completedAt
		info.CompletedAt = &t
	}
	if job.writer != nil {
		info.Output = job.writer.Info()
	}
	return info
}

func cloneFault(f *contract.Fault) *contract.Fault {
	if f == nil {
		return nil
	}
	copied := *f
	return &copied
}
