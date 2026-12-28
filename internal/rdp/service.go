package rdp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/toolargs"
)

// Options is the immutable process policy handed to one Service.
type Options struct {
	Mode       contract.ProcessMode
	Generation contract.Generation
	Limits     contract.Limits
}

// Authorizer is the access policy port. It is never optional for a service
// that accepts remote callers.
type Authorizer interface {
	Resolve(context.Context, contract.Owner, contract.TargetSelection, contract.ToolName) (contract.Target, error)
	Check(context.Context, contract.Owner, contract.Binding, contract.ToolName) error
	Credential(context.Context, contract.Owner, contract.Target) (contract.CredentialSource, error)
}

// SecretLease is one acquired credential material lease.
type SecretLease interface {
	Material() contract.SecretMaterial
	Close() error
}

// Credentials acquires one explicitly selected credential source.
type Credentials interface {
	Acquire(context.Context, contract.CredentialSource) (SecretLease, error)
}

// OutputWriter publishes one prepared bounded result (W8 result pipeline).
type OutputWriter interface {
	Info() contract.ResultInfo
	Publish() error
	BeginBlock(context.Context, contract.BlockSpec) error
	Write(context.Context, uint32, []byte) error
	Finish(context.Context, contract.Completion) error
	Abort(context.Context) error
}

// Outputs prepares a result writer for one binding.
type Outputs interface {
	Prepare(context.Context, contract.Binding, []contract.BlockSpec) (OutputWriter, error)
}

// UploadReceiver receives one staged upload (W8 managed transfers).
type UploadReceiver interface {
	Begin(context.Context, contract.Call, contract.UploadBegin) (contract.UploadInfo, error)
	Chunk(context.Context, contract.Call, contract.UploadChunk) (contract.ChunkReceipt, error)
	Commit(context.Context, contract.Call, contract.UploadID) (contract.UploadInfo, error)
	Abort(context.Context, contract.Call, contract.UploadID) (contract.UploadInfo, error)
	Status(context.Context, contract.Owner, contract.UploadID) (contract.UploadInfo, error)
}

// Resolver is the DNS port used by the server-side fetch guard.
type Resolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}

// Dialer is the TCP port used by the server-side fetch guard.
type Dialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

// Dependencies are the process-owned collaborators of one Service.
type Dependencies struct {
	Authorizer  Authorizer
	Credentials Credentials
	Outputs     Outputs
	Uploads     UploadReceiver
	Resolver    Resolver
	Dialer      Dialer
	Clock       contract.Clock
	NewID       contract.NewID
	Jitter      func(time.Duration) time.Duration
}

type endpointMode int

const (
	modeLocal endpointMode = iota
	modeRemote
	modeAgent
)

// endpoint owns every mutable piece of state for one owner+target+connection.
// Nothing here is shared through a package global.
type endpoint struct {
	svc      *Service
	binding  contract.Binding
	public   contract.PublicBinding
	mode     endpointMode
	manager  *taskManager
	elements *elementStore
	session  *rdpSession
	proxy    *agentProxy
	tools    map[contract.ToolName]bool
	created  time.Time

	mu              sync.Mutex
	closed          bool
	agentGeneration contract.Generation
}

// Service is the IF-1 RDP application facade. One per process.
type Service struct {
	life context.Context
	opts Options
	deps Dependencies

	mu           sync.Mutex
	endpoints    map[contract.Endpoint]*endpoint
	byConnection map[contract.ConnectionID]*endpoint
	byLocal      map[contract.LocalTargetRef]*endpoint
	desktop      chan struct{}
	closed       bool
	cancel       context.CancelFunc
	closeOnce    sync.Once
	agentWG      sync.WaitGroup
	openWG       sync.WaitGroup

	// Shutdown runs in one process-owned goroutine: the closed flag and the
	// cancellations are set synchronously so every caller observes a closed
	// service, while teardown and the worker joins may outlive a caller whose
	// context expires. Each channel reports one completed stage; closeDone is
	// the happens-before edge for the final result.
	sessionsStopped chan struct{}
	opsJoined       chan struct{}
	agentsJoined    chan struct{}
	opensJoined     chan struct{}
	closeDone       chan struct{}

	// Managed operations and staged uploads are process-owned registries. They
	// outlive the request reply that published their handles, and both are
	// bounded by the immutable limits.
	opsMu sync.Mutex
	ops   map[contract.OperationID]*managedOperation
	opsWG sync.WaitGroup

	uploadsMu      sync.Mutex
	managedUploads map[contract.UploadID]*managedUpload

	// openAgent is the private per-instance native opener. Production wires the
	// existing Windows WTS adapter; tests may replace it in-package only.
	openAgent func(string) (io.ReadWriteCloser, error)
}

// NewService constructs one process-owned service. It does not dial, install a
// scheduled task or open a WTS channel.
func NewService(life context.Context, opts Options, deps Dependencies) (*Service, error) {
	if life == nil {
		life = context.Background()
	}
	life, cancel := context.WithCancel(life)
	if deps.Clock == nil {
		deps.Clock = wallClock{}
	}
	if deps.NewID == nil {
		deps.NewID = newTaskID
	}
	if deps.Jitter == nil {
		deps.Jitter = func(time.Duration) time.Duration { return 0 }
	}
	s := &Service{
		life:            life,
		opts:            opts,
		deps:            deps,
		endpoints:       map[contract.Endpoint]*endpoint{},
		byConnection:    map[contract.ConnectionID]*endpoint{},
		byLocal:         map[contract.LocalTargetRef]*endpoint{},
		desktop:         make(chan struct{}, 1),
		cancel:          cancel,
		openAgent:       openNativeAgentChannel,
		ops:             map[contract.OperationID]*managedOperation{},
		managedUploads:  map[contract.UploadID]*managedUpload{},
		sessionsStopped: make(chan struct{}),
		opsJoined:       make(chan struct{}),
		agentsJoined:    make(chan struct{}),
		opensJoined:     make(chan struct{}),
		closeDone:       make(chan struct{}),
	}
	return s, nil
}

// bindLife links one call to the process lifecycle, so Service.Close reaches
// the same cancellation path as a caller cancel.
func (s *Service) bindLife(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(s.life, cancel)
	return ctx, func() {
		stop()
		cancel()
	}
}

// wallClock is the production clock.
type wallClock struct{}

func (wallClock) Now() time.Time                          { return time.Now() }
func (wallClock) NewTimer(d time.Duration) contract.Timer { return wallTimer{t: time.NewTimer(d)} }

type wallTimer struct{ t *time.Timer }

func (w wallTimer) C() <-chan time.Time { return w.t.C }
func (w wallTimer) Stop() bool          { return w.t.Stop() }

func (s *Service) ready() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("rdp: service is closed")
	}
	return nil
}

// trackAgentServe registers a served channel with Close. The closed check and
// the Add share the service lock with Close's flag, so no Add can start a Wait
// that has already observed a zero counter.
func (s *Service) trackAgentServe() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.agentWG.Add(1)
	return true
}

// trackAgentOpen registers one native-open attempt, including the late close of
// a channel that arrives after the attempt deadline.
func (s *Service) trackAgentOpen() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.openWG.Add(1)
	return true
}

func (s *Service) newPublicID() (string, error) {
	id, err := s.deps.NewID()
	if err != nil {
		return "", fmt.Errorf("generating an id: %w", err)
	}
	if id == "" {
		return "", errors.New("generating an id: empty id")
	}
	return id, nil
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

func (s *Service) requireAuthorizer() error {
	if s.deps.Authorizer == nil {
		return errors.New("rdp: authorization is not configured")
	}
	return nil
}

// resolveTarget resolves one configured target through the authorizer. The
// authorizer's Resolve signature needs a tool; target opening is not a tool
// invocation, so a canonical read-only capability is tried first and the real
// capability is checked on every Invoke.
func (s *Service) resolveTarget(ctx context.Context, owner contract.Owner, targetID contract.TargetID) (contract.Target, error) {
	if err := s.requireAuthorizer(); err != nil {
		return contract.Target{}, err
	}
	// Opening a connection grants nothing, so resolve through every capability
	// the target supports; the per-call Check still authorizes the actual tool.
	candidates := make([]contract.ToolName, 0, len(contractToSource))
	for name := range contractToSource {
		candidates = append(candidates, name)
	}
	slices.Sort(candidates)
	var last error
	for _, tool := range candidates {
		target, err := s.deps.Authorizer.Resolve(ctx, owner, contract.TargetSelection{TargetID: targetID}, tool)
		if err == nil {
			return target, nil
		}
		last = err
	}
	if last == nil {
		last = errors.New("rdp: target not found")
	}
	return contract.Target{}, last
}

// Connect creates one owned remote endpoint. The endpoint is configured but the
// RDP channel is established lazily on the first call, exactly as the retained
// engine always did; the existing per-call timeout and reconnect policy bound
// establishment. No packet is sent here.
func (s *Service) Connect(ctx context.Context, call contract.Call, target contract.TargetID) (contract.ConnectionInfo, error) {
	if err := s.ready(); err != nil {
		return contract.ConnectionInfo{}, err
	}
	if target == "" {
		return contract.ConnectionInfo{}, errors.New("rdp: target is required")
	}
	cfg, err := s.resolveTarget(ctx, call.Owner, target)
	if err != nil {
		return contract.ConnectionInfo{}, err
	}
	if cfg.Protocol != contract.Protocol("rdp") || cfg.Mode != contract.TargetMode("remote") {
		return contract.ConnectionInfo{}, fmt.Errorf("rdp: target %q is not a remote RDP profile", target)
	}

	s.mu.Lock()
	for _, ep := range s.endpoints {
		if ep.mode == modeRemote && ep.binding.TargetID == target && ep.binding.Owner.Principal == call.Owner.Principal {
			info := connectionInfo(ep)
			s.mu.Unlock()
			return info, nil
		}
	}
	s.mu.Unlock()

	secret, err := s.acquirePassword(ctx, call.Owner, cfg)
	if err != nil {
		return contract.ConnectionInfo{}, err
	}
	size, err := sessionSizeFor(cfg.Session)
	if err != nil {
		_ = secret.Close()
		return contract.ConnectionInfo{}, err
	}
	trust, err := resolveServerTrust(cfg.Trust.CertificateSHA256, false)
	if err != nil {
		_ = secret.Close()
		return contract.ConnectionInfo{}, err
	}

	port := cfg.Port
	if port == 0 {
		port = 3389
	}
	sess := &rdpSession{
		host:     net.JoinHostPort(cfg.Host, fmt.Sprint(port)),
		user:     cfg.Username,
		domain:   cfg.Domain,
		pass:     string(secret.Material().Password),
		targetID: string(cfg.ID),
		trust:    trust,
		size:     size,
		life:     s.life,
	}
	if err := secret.Close(); err != nil {
		return contract.ConnectionInfo{}, fmt.Errorf("closing the credential lease: %w", err)
	}

	enabled := enabledSourceTools(cfg.Tools)
	var proxy *agentProxy
	if !cfg.Agent.Disabled && cfg.Agent.Binary != "" && len(enabled) > 0 {
		proxy, err = newAgentProxy(sess, cfg.Agent.Binary, enabled)
		if err != nil {
			return contract.ConnectionInfo{}, err
		}
		sess.agentChannel = proxy.link
	}
	connID, err := s.newPublicID()
	if err != nil {
		return contract.ConnectionInfo{}, err
	}
	// IF-1: target_ref is a server-issued opaque handle, never configuration.
	// The policy returns the configured profile without one, so the owning
	// manager installs it in the accepted binding snapshot.
	targetRef, err := s.newPublicID()
	if err != nil {
		return contract.ConnectionInfo{}, err
	}
	cfg.Ref = contract.TargetRef(targetRef)
	binding := contract.Binding{
		Owner:        call.Owner,
		TargetID:     cfg.ID,
		TargetRef:    cfg.Ref,
		ConnectionID: contract.ConnectionID(connID),
		Target:       cfg,
	}
	ep := &endpoint{
		svc:      s,
		binding:  binding,
		public:   publicBinding(binding),
		mode:     modeRemote,
		elements: &elementStore{},
		session:  sess,
		proxy:    proxy,
		tools:    toolSetFromContract(cfg.Tools),
		created:  s.deps.Clock.Now(),
	}
	ep.manager = s.newManager(binding, nil)
	if proxy != nil {
		prevDisconnect := func() {}
		sess.onDisconnect = func() {
			prevDisconnect()
			ep.elements.reset()
			proxy.link.dropAll()
		}
		sess.onFirstConnect = func(ctx context.Context) {
			if _, err := proxy.connection(ctx); err != nil {
				logf("agent start failed (desktop tools still work): %v", err)
				return
			}
			ep.markAgentConnected(proxy.link.build)
		}
	} else {
		sess.onDisconnect = ep.elements.reset
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		sess.stop()
		return contract.ConnectionInfo{}, errors.New("rdp: service is closed")
	}
	if limit := int(s.opts.Limits.RDP.MaxConnections); limit > 0 && s.remoteCountLocked() >= limit {
		s.mu.Unlock()
		sess.stop()
		return contract.ConnectionInfo{}, fmt.Errorf("rdp: connection limit reached (%d)", limit)
	}
	if old := s.byConnection[binding.ConnectionID]; old != nil {
		s.mu.Unlock()
		sess.stop()
		return connectionInfo(old), nil
	}
	info := connectionInfo(ep)
	if err := contract.CheckEffect(call, "connection", info); err != nil {
		s.mu.Unlock()
		sess.stop()
		return contract.ConnectionInfo{}, err
	}
	s.endpoints[contract.Endpoint{ConnectionID: binding.ConnectionID}] = ep
	s.byConnection[binding.ConnectionID] = ep
	s.mu.Unlock()
	return info, nil
}

func (s *Service) acquirePassword(ctx context.Context, owner contract.Owner, target contract.Target) (SecretLease, error) {
	if s.deps.Credentials == nil {
		return nil, errors.New("rdp: credentials are not configured")
	}
	source, err := s.deps.Authorizer.Credential(ctx, owner, target)
	if err != nil {
		return nil, err
	}
	lease, err := s.deps.Credentials.Acquire(ctx, source)
	if err != nil {
		return nil, err
	}
	if lease == nil {
		return nil, errors.New("rdp: credential lease is nil")
	}
	if len(lease.Material().Password) == 0 && source.Kind == "rdp_password" {
		_ = lease.Close()
		return nil, errors.New("rdp: credential lease carries no password")
	}
	return lease, nil
}

func sessionSizeFor(opts contract.SessionOptions) (sessionSize, error) {
	width, height := int(opts.Width), int(opts.Height)
	if width == 0 {
		width = 1280
	}
	if height == 0 {
		height = 800
	}
	return newSessionSize(width, height)
}

func enabledSourceTools(tools []contract.ToolName) map[string]bool {
	out := map[string]bool{}
	for _, tool := range tools {
		if source, ok := contractToSource[tool]; ok {
			out[source] = true
		}
	}
	return out
}

func toolSetFromContract(tools []contract.ToolName) map[contract.ToolName]bool {
	out := make(map[contract.ToolName]bool, len(tools))
	for _, tool := range tools {
		out[tool] = true
	}
	return out
}

// remoteCountLocked counts live remote connections. Local target handles are
// not connections: they hold no remote credential and never dial.
func (s *Service) remoteCountLocked() int {
	n := 0
	for _, ep := range s.endpoints {
		if ep.mode == modeRemote {
			n++
		}
	}
	return n
}

// validateEndpointSelector rejects malformed public handles uniformly.
func validateEndpointSelector(sel contract.Endpoint) error {
	if sel.ConnectionID != "" && sel.LocalTargetRef != "" {
		return errors.New("rdp: connection_id and local_target_ref are mutually exclusive")
	}
	if sel.ConnectionID != "" && !validOpaqueID(string(sel.ConnectionID)) {
		return fmt.Errorf("rdp: connection id %q is not a public connection handle", sel.ConnectionID)
	}
	if sel.LocalTargetRef != "" && !validOpaqueID(string(sel.LocalTargetRef)) {
		return fmt.Errorf("rdp: local target ref %q is not a public target handle", sel.LocalTargetRef)
	}
	return nil
}

// requireEndpointSelector enforces the IF-1 history/running rule: exactly one
// explicit endpoint selector, never an owner-wide aggregation. The specific
// task-ID path deliberately requires the opposite (no selector).
func requireEndpointSelector(sel contract.Endpoint) error {
	if err := validateEndpointSelector(sel); err != nil {
		return err
	}
	if sel.ConnectionID == "" && sel.LocalTargetRef == "" {
		return errors.New("rdp: exactly one of connection_id or local_target_ref is required")
	}
	return nil
}

// publicSnapshot returns the public binding with the attached agent build
// overlaid. binding and public are immutable after construction; only the
// agent generation changes, and it is guarded here.
func (ep *endpoint) publicSnapshot() contract.PublicBinding {
	ep.mu.Lock()
	defer ep.mu.Unlock()
	out := ep.public
	if ep.agentGeneration != "" {
		out.AgentGeneration = ep.agentGeneration
	}
	return out
}

func connectionInfo(ep *endpoint) contract.ConnectionInfo {
	state := contract.State("ready")
	ep.mu.Lock()
	if ep.closed {
		state = contract.State("completed")
	}
	ep.mu.Unlock()
	return contract.ConnectionInfo{
		ID:        ep.binding.ConnectionID,
		Binding:   ep.publicSnapshot(),
		State:     state,
		CreatedAt: ep.created,
	}
}

// Reconnect forces a fresh RDP session for one owned connection.
func (s *Service) Reconnect(ctx context.Context, call contract.Call, id contract.ConnectionID) (contract.ConnectionInfo, error) {
	ep, err := s.endpointByConnection(call.Owner, id)
	if err != nil {
		return contract.ConnectionInfo{}, err
	}
	if ep.session == nil {
		return contract.ConnectionInfo{}, errors.New("rdp: local targets have no remote session to reconnect")
	}
	if _, err := ep.session.reconnect(ctx, gateFor(call), connectionInfo(ep), true); err != nil {
		return contract.ConnectionInfo{}, err
	}
	ep.elements.reset()
	return connectionInfo(ep), nil
}

// CloseConnection stops one owned endpoint and all of its workers.
func (s *Service) CloseConnection(ctx context.Context, call contract.Call, id contract.ConnectionID) (contract.ConnectionInfo, error) {
	if err := s.ready(); err != nil {
		return contract.ConnectionInfo{}, err
	}
	s.mu.Lock()
	ep := s.byConnection[id]
	if ep == nil || ep.binding.Owner.Principal != call.Owner.Principal {
		s.mu.Unlock()
		return contract.ConnectionInfo{}, fmt.Errorf("rdp: connection %q not found", id)
	}
	info := connectionInfo(ep)
	info.State = contract.State("completed")
	// The gate runs under the registry lock immediately before the association
	// is removed, so a denied close leaves the endpoint untouched.
	if err := contract.CheckEffect(call, "connection", info); err != nil {
		s.mu.Unlock()
		return contract.ConnectionInfo{}, err
	}
	delete(s.byConnection, id)
	delete(s.endpoints, contract.Endpoint{ConnectionID: id})
	s.mu.Unlock()
	// The association is dead from this point: live managed operations are
	// marked cancelled, their task contexts are cancelled and only then is the
	// endpoint joined, so no transfer keeps writing into a closed connection.
	s.cancelEndpointOperations(ep)
	ep.manager.cancelAll()
	if ep.session != nil {
		ep.session.stop()
	}
	ep.mu.Lock()
	ep.closed = true
	ep.mu.Unlock()
	info.State = contract.State("completed")
	if err := s.joinEndpointOperations(ctx, ep); err != nil {
		return info, err
	}
	return info, nil
}

// Connections lists the owner's remote endpoints, newest page semantics applied
// after owner filtering.
func (s *Service) Connections(ctx context.Context, owner contract.Owner, q contract.ListQuery) (contract.ConnectionPage, error) {
	if err := ctx.Err(); err != nil {
		return contract.ConnectionPage{}, err
	}
	if q.Limit < 0 {
		return contract.ConnectionPage{}, errors.New("rdp: limit must not be negative")
	}
	s.mu.Lock()
	var items []contract.ConnectionInfo
	for _, ep := range s.endpoints {
		if ep.mode != modeRemote || ep.binding.Owner.Principal != owner.Principal {
			continue
		}
		items = append(items, connectionInfo(ep))
	}
	s.mu.Unlock()
	slices.SortFunc(items, func(a, b contract.ConnectionInfo) int {
		if a.CreatedAt.Equal(b.CreatedAt) {
			return strings.Compare(string(b.ID), string(a.ID))
		}
		return b.CreatedAt.Compare(a.CreatedAt)
	})
	limit := q.Limit
	if limit == 0 {
		limit = 100
	}
	start := 0
	if q.Cursor != "" {
		for i, item := range items {
			if contract.Cursor(item.ID) == q.Cursor {
				start = i + 1
				break
			}
		}
	}
	if start > len(items) {
		start = len(items)
	}
	end := min(start+int(limit), len(items))
	page := contract.ConnectionPage{Items: append([]contract.ConnectionInfo(nil), items[start:end]...), Limit: limit}
	if end < len(items) && end > start {
		page.NextCursor = contract.Cursor(items[end-1].ID)
	}
	return page, nil
}

// OpenLocalTarget acquires an explicit handle to this machine's desktop. It
// carries no remote identity, credential or dial.
func (s *Service) OpenLocalTarget(ctx context.Context, call contract.Call, target contract.TargetID) (contract.LocalTargetInfo, error) {
	if err := s.ready(); err != nil {
		return contract.LocalTargetInfo{}, err
	}
	cfg, err := s.resolveTarget(ctx, call.Owner, target)
	if err != nil {
		return contract.LocalTargetInfo{}, err
	}
	if cfg.Mode != contract.TargetMode("local") || cfg.Protocol != contract.Protocol("rdp") {
		return contract.LocalTargetInfo{}, fmt.Errorf("rdp: target %q is not a local target", target)
	}
	ref, err := s.newPublicID()
	if err != nil {
		return contract.LocalTargetInfo{}, err
	}
	// IF-1: the accepted snapshot's target_ref is issued by the owning manager,
	// distinct from the acquired endpoint's local_target_ref.
	targetRef, err := s.newPublicID()
	if err != nil {
		return contract.LocalTargetInfo{}, err
	}
	cfg.Ref = contract.TargetRef(targetRef)
	binding := contract.Binding{
		Owner:          call.Owner,
		TargetID:       cfg.ID,
		TargetRef:      cfg.Ref,
		LocalTargetRef: contract.LocalTargetRef(ref),
		// A local target is the standalone case: this process is both the
		// controller and the agent, so its one actual generation is published
		// as both (IF-1). SSH command stages leave this empty; a remote
		// endpoint stays empty until an agent attaches.
		AgentGeneration: s.opts.Generation,
		Target:          cfg,
	}
	ep := &endpoint{
		svc:      s,
		binding:  binding,
		public:   publicBinding(binding),
		mode:     modeLocal,
		elements: &elementStore{},
		tools:    toolSetFromContract(cfg.Tools),
		created:  s.deps.Clock.Now(),
	}
	ep.manager = s.newManager(binding, s.desktop)

	info := contract.LocalTargetInfo{
		Ref:          binding.LocalTargetRef,
		Binding:      ep.publicSnapshot(),
		Capabilities: cfg.Tools,
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return contract.LocalTargetInfo{}, errors.New("rdp: service is closed")
	}
	if err := contract.CheckEffect(call, "local_target", info); err != nil {
		s.mu.Unlock()
		return contract.LocalTargetInfo{}, err
	}
	s.endpoints[contract.Endpoint{LocalTargetRef: binding.LocalTargetRef}] = ep
	s.byLocal[binding.LocalTargetRef] = ep
	s.mu.Unlock()

	return info, nil
}

func (s *Service) newManager(binding contract.Binding, sharedDesktop chan struct{}) *taskManager {
	return newTaskManager(s.opts.Limits, binding, sharedDesktop, s.deps.NewID, s.deps.Clock.Now)
}

func (s *Service) endpointFor(owner contract.Owner, sel contract.Endpoint) (*endpoint, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	if err := validateEndpointSelector(sel); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var ep *endpoint
	switch {
	case sel.ConnectionID != "":
		ep = s.byConnection[sel.ConnectionID]
	case sel.LocalTargetRef != "":
		ep = s.byLocal[sel.LocalTargetRef]
	default:
		var matches []*endpoint
		for _, candidate := range s.endpoints {
			if candidate.binding.Owner.Principal == owner.Principal {
				matches = append(matches, candidate)
			}
		}
		if len(matches) != 1 {
			return nil, errors.New("rdp: an endpoint is required when more than one target is open")
		}
		ep = matches[0]
	}
	if ep == nil || ep.binding.Owner.Principal != owner.Principal {
		return nil, errors.New("rdp: endpoint not found")
	}
	return ep, nil
}

func (s *Service) endpointByConnection(owner contract.Owner, id contract.ConnectionID) (*endpoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ep := s.byConnection[id]
	if ep == nil || ep.binding.Owner.Principal != owner.Principal {
		return nil, fmt.Errorf("rdp: connection %q not found", id)
	}
	return ep, nil
}

// Invoke validates one strict typed request and runs it on exactly one owned
// endpoint. Validation precedes any endpoint access, credential use or dial.
func (s *Service) Invoke(ctx context.Context, call contract.Call, req toolargs.RDPRequest) (contract.RDPReply, error) {
	if err := s.ready(); err != nil {
		return contract.RDPReply{}, err
	}
	ctx, release := s.bindLife(ctx)
	defer release()
	if err := toolargs.ValidateRDP(req, s.opts.Limits); err != nil {
		return contract.RDPReply{}, fmt.Errorf("invalid arguments: %w", err)
	}
	source, ok := contractToSource[req.Name]
	if !ok {
		return contract.RDPReply{}, fmt.Errorf("unknown rdp capability %q", req.Name)
	}
	switch req.Name {
	case "rdp_get_task_status", "rdp_get_running_tasks", "rdp_cancel_task":
		return s.invokeTaskCapability(ctx, call, req)
	}

	ep, err := s.endpointFor(call.Owner, req.Endpoint)
	if err != nil {
		return contract.RDPReply{}, err
	}
	if err := s.requireAuthorizer(); err != nil {
		return contract.RDPReply{}, err
	}
	if err := s.deps.Authorizer.Check(ctx, call.Owner, ep.binding, req.Name); err != nil {
		return contract.RDPReply{}, err
	}
	args, err := typedArguments(req)
	if err != nil {
		return contract.RDPReply{}, err
	}
	timeout := toolTimeout(s.opts.Limits, source)
	if req.TimeoutSeconds != nil {
		timeout = time.Duration(*req.TimeoutSeconds) * time.Second
	}
	if source == "Shell" {
		// The shell handler cannot see the immutable limits, so hand it the
		// exact budget that also bounds the task: no hidden second timeout can
		// shorten the caller-selected command budget.
		seconds := int64(timeout / time.Second)
		if timeout%time.Second != 0 {
			seconds++
		}
		if seconds < 1 {
			seconds = 1
		}
		args["timeout_seconds"] = seconds
	}
	// Select the managed path before any invocation when the production is not
	// proven small. local_path copies stay direct; a legacy agent or a channel
	// without the v1 handshake falls back to the reviewed request-owned path.
	if ep.managedCandidate(source, args) {
		if reply, handled, err := s.invokeManaged(ctx, call, ep, req, args, timeout); handled {
			return reply, err
		}
	}
	result, task, err := ep.invoke(ctx, gateFor(call), req.Name, source, args, timeout)
	if err != nil {
		return contract.RDPReply{}, err
	}
	return s.replyFor(result, task)
}

// inlineTextLimit is the frozen IF-1 InlineBlock.text bound: an MCP client
// rejects a text block longer than this, so the RDP facade bounds every text
// block it emits instead of letting a schema violation reach transport.
const inlineTextLimit = 32768

// inlineTextMarker is appended when a text block is cut. It is ASCII, so it
// cannot itself break the UTF-8 boundary, and it names the exact limit so the
// truncation is visible rather than silent.
const inlineTextMarker = "\n[truncated: inline text exceeds the 32768 character limit]"

// boundInlineText caps a text block at inlineTextLimit Unicode code points,
// marker included, and never splits a multi-byte rune.
func boundInlineText(text string) string {
	if utf8.RuneCountInString(text) <= inlineTextLimit {
		return text
	}
	budget := inlineTextLimit - utf8.RuneCountInString(inlineTextMarker)
	cut := 0
	runes := 0
	for index := range text {
		if runes == budget {
			cut = index
			break
		}
		runes++
	}
	return text[:cut] + inlineTextMarker
}

// replyFor is the single construction point of every inline RDP reply. Text
// blocks are bounded at the frozen inline text limit and every image block is
// fitted into the public response budget, so no producer can hand an oversized
// inline image to an MCP client. The adapter still measures the final result
// and remains the authoritative bound.
func (s *Service) replyFor(result toolResult, task contract.TaskInfo) (contract.RDPReply, error) {
	images := 0
	for _, block := range result.Content {
		if block.Type == "image" {
			images++
		}
	}
	budget := imageByteBudget(s.opts.Limits.Output.MaxResponseBytes, images)
	reply := contract.RDPReply{Task: &task}
	for _, block := range result.Content {
		kind := contract.BlockKind("text")
		mime := block.MIME
		text := block.Text
		if block.Type == "image" {
			kind = contract.BlockKind("image")
			fitted, err := fitInlineImage(block.Data, mime, budget)
			if err != nil {
				return contract.RDPReply{}, err
			}
			reply.Inline = append(reply.Inline, contract.InlineBlock{
				Kind: kind,
				Data: fitted.Data,
				MIME: fitted.MIME,
			})
			switch {
			case fitted.Scaled:
				reply.Inline = append(reply.Inline, contract.InlineBlock{
					Kind: contract.BlockKind("text"),
					Text: fmt.Sprintf("image scaled to %dx%d to fit the response budget", fitted.Width, fitted.Height),
					MIME: "text/plain",
				})
			case fitted.Reencoded:
				reply.Inline = append(reply.Inline, contract.InlineBlock{
					Kind: contract.BlockKind("text"),
					Text: fmt.Sprintf("image re-encoded at quality %d to fit the response budget", fitted.Quality),
					MIME: "text/plain",
				})
			}
			continue
		}
		text = boundInlineText(text)
		if mime == "" {
			// IF-1 requires an ordinary text block to carry text/plain. The
			// producers all set it; this default keeps an agent-supplied block
			// from reaching an MCP client with an empty MIME.
			mime = "text/plain"
		}
		reply.Inline = append(reply.Inline, contract.InlineBlock{
			Kind: kind,
			Text: text,
			Data: block.Data,
			MIME: mime,
		})
	}
	return reply, nil
}

func (ep *endpoint) invoke(ctx context.Context, gate effectCheck, tool contract.ToolName, source string, args arguments, timeout time.Duration) (toolResult, contract.TaskInfo, error) {
	var sharedLock chan struct{}
	if ep.mode == modeRemote && desktopTools[source] {
		sharedLock = ep.svc.desktop
	}
	return ep.manager.run(ctx, tool, source, timeout, sharedLock, func(ctx context.Context) (toolResult, error) {
		switch ep.mode {
		case modeLocal, modeAgent:
			return ep.invokeLocal(ctx, source, args)
		case modeRemote:
			return ep.invokeRemote(ctx, gate, source, args)
		default:
			return toolResult{}, errors.New("rdp: unknown endpoint mode")
		}
	})
}

func (ep *endpoint) invokeLocal(ctx context.Context, source string, args arguments) (toolResult, error) {
	if _, ok := envHandlers[source]; ok {
		return invokeEnvHandler(ctx, ep.elements, source, args)
	}
	result, err := invokeHandler(ctx, source, args)
	if err != nil {
		return toolResult{}, err
	}
	if source == "ReconnectSession" {
		ep.elements.reset()
	}
	return result, nil
}

func (ep *endpoint) invokeRemote(ctx context.Context, gate effectCheck, source string, args arguments) (toolResult, error) {
	if desktopTools[source] {
		return ep.localDesktop(ctx, gate, source, args)
	}
	if ep.proxy == nil {
		return toolResult{}, declareUndelivered(
			fmt.Errorf("%s needs the in-session agent, which is disabled or has no binary", source))
	}
	if (source == "FileUpload" || source == "FileDownload") && args.has("local_path") {
		return ep.proxy.transfer(ctx, source, args)
	}
	return ep.proxy.call(ctx, source, map[string]any(args))
}

// markAgentConnected records the attached agent build on the endpoint and its
// task registry, so tasks created from now on are exposed with both
// generations bound.
func (ep *endpoint) markAgentConnected(build string) {
	if build == "" {
		return
	}
	generation := contract.Generation(build)
	ep.mu.Lock()
	ep.agentGeneration = generation
	ep.mu.Unlock()
	ep.manager.setAgentGeneration(generation)
}

// CancelTask cancels one task in the caller's own endpoint set.
func (s *Service) CancelTask(ctx context.Context, call contract.Call, id contract.TaskID) (contract.CancelReceipt, error) {
	if err := s.ready(); err != nil {
		return contract.CancelReceipt{}, err
	}
	if id == "" {
		return contract.CancelReceipt{}, errors.New("rdp: task id is required")
	}
	if !validOpaqueID(string(id)) {
		return contract.CancelReceipt{}, fmt.Errorf("rdp: task id %q is not a public task handle", id)
	}
	for _, ep := range s.snapshotEndpoints() {
		if ep.binding.Owner.Principal != call.Owner.Principal {
			continue
		}
		info, err := ep.manager.cancelTask(gateFor(call), call.Owner.Principal, id)
		if err == nil {
			return contract.CancelReceipt{Reference: string(id), State: contract.State(info.State)}, nil
		}
		if !errors.Is(err, errTaskNotFound) {
			// A denied gate is a real answer for the owning endpoint; only a
			// foreign id keeps the search going.
			return contract.CancelReceipt{}, err
		}
	}
	return contract.CancelReceipt{}, fmt.Errorf("rdp: task %q not found", id)
}

// TaskStatus returns one task for a specific ID and a scoped, bounded history
// page otherwise. Foreign IDs are an error, never an empty success page.
func (s *Service) TaskStatus(ctx context.Context, owner contract.Owner, q contract.TaskQuery) (contract.TaskPage, error) {
	if err := ctx.Err(); err != nil {
		return contract.TaskPage{}, err
	}
	if err := s.ready(); err != nil {
		return contract.TaskPage{}, err
	}
	if err := validateEndpointSelector(q.Endpoint); err != nil {
		return contract.TaskPage{}, err
	}
	if q.TaskID != "" {
		if !validOpaqueID(string(q.TaskID)) {
			return contract.TaskPage{}, fmt.Errorf("rdp: task id %q is not a public task handle", q.TaskID)
		}
		if q.Endpoint != (contract.Endpoint{}) || q.List.Cursor != "" || q.List.Limit != 0 {
			return contract.TaskPage{}, errors.New("rdp: a specific task id does not accept an endpoint selector or list options")
		}
		for _, ep := range s.scopedEndpoints(owner, q.Endpoint) {
			if info, ok := ep.manager.get(owner.Principal, q.TaskID); ok {
				return contract.TaskPage{Items: []contract.TaskInfo{info}, Limit: 1}, nil
			}
		}
		return contract.TaskPage{}, fmt.Errorf("rdp: task %q not found", q.TaskID)
	}
	if err := requireEndpointSelector(q.Endpoint); err != nil {
		return contract.TaskPage{}, err
	}
	return paginateTasks(s.collectTasks(owner, q.Endpoint), q.List)
}

// RunningTasks lists only pending/running tasks for the owner and endpoint,
// filtered before count/sort/page.
func (s *Service) RunningTasks(ctx context.Context, owner contract.Owner, endpoint contract.Endpoint, q contract.ListQuery) (contract.TaskPage, error) {
	if err := ctx.Err(); err != nil {
		return contract.TaskPage{}, err
	}
	if err := s.ready(); err != nil {
		return contract.TaskPage{}, err
	}
	if err := requireEndpointSelector(endpoint); err != nil {
		return contract.TaskPage{}, err
	}
	var items []contract.TaskInfo
	for _, ep := range s.scopedEndpoints(owner, endpoint) {
		items = append(items, ep.manager.list(owner.Principal, statusPending, statusRunning)...)
	}
	sortTasksNewestFirst(items)
	return paginateTasks(items, q)
}

func (s *Service) collectTasks(owner contract.Owner, endpoint contract.Endpoint) []contract.TaskInfo {
	var items []contract.TaskInfo
	for _, ep := range s.scopedEndpoints(owner, endpoint) {
		items = append(items, ep.manager.list(owner.Principal)...)
	}
	sortTasksNewestFirst(items)
	return items
}

func (s *Service) scopedEndpoints(owner contract.Owner, sel contract.Endpoint) []*endpoint {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*endpoint
	for key, ep := range s.endpoints {
		if ep.binding.Owner.Principal != owner.Principal {
			continue
		}
		if sel.ConnectionID != "" && key.ConnectionID != sel.ConnectionID {
			continue
		}
		if sel.LocalTargetRef != "" && key.LocalTargetRef != sel.LocalTargetRef {
			continue
		}
		out = append(out, ep)
	}
	return out
}

func (s *Service) snapshotEndpoints() []*endpoint {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*endpoint, 0, len(s.endpoints))
	for _, ep := range s.endpoints {
		out = append(out, ep)
	}
	return out
}

// staleCursorError reports a cursor this page window does not recognize. The
// IF-1 fault code is cursor_reclaimed; an unknown cursor never silently
// restarts at the first page, because callers cannot tell that apart from a
// legitimately empty window.
type staleCursorError struct {
	cursor contract.Cursor
}

func (e *staleCursorError) Error() string {
	return fmt.Sprintf("rdp: cursor %q is stale or unknown; request the first page again", e.cursor)
}

// ErrorCode exposes the machine-readable contract code without binding the
// facade to a transport-specific error type, so the bounded cursor_reclaimed
// fault reaches the caller instead of a generic unknown outcome.
func (e *staleCursorError) ErrorCode() contract.ErrorCode { return "cursor_reclaimed" }

func paginateTasks(items []contract.TaskInfo, q contract.ListQuery) (contract.TaskPage, error) {
	if q.Limit < 0 {
		return contract.TaskPage{}, errors.New("rdp: limit must not be negative")
	}
	limit := q.Limit
	if limit == 0 {
		limit = 50
	}
	start := 0
	if q.Cursor != "" {
		found := false
		for i, item := range items {
			if contract.Cursor(item.ID) == q.Cursor {
				start = i + 1
				found = true
				break
			}
		}
		if !found {
			return contract.TaskPage{}, &staleCursorError{cursor: q.Cursor}
		}
	}
	if start > len(items) {
		start = len(items)
	}
	end := min(start+int(limit), len(items))
	page := contract.TaskPage{Items: append([]contract.TaskInfo(nil), items[start:end]...), Limit: limit}
	if end < len(items) && end > start {
		page.NextCursor = contract.Cursor(items[end-1].ID)
	}
	return page, nil
}

func sortTasksNewestFirst(items []contract.TaskInfo) {
	slices.SortFunc(items, func(a, b contract.TaskInfo) int {
		if a.CreatedAt.Equal(b.CreatedAt) {
			return strings.Compare(string(b.ID), string(a.ID))
		}
		return b.CreatedAt.Compare(a.CreatedAt)
	})
}

// Revoke cancels the principal's endpoints and asks the authorizer to revoke.
func (s *Service) Revoke(ctx context.Context, principal contract.PrincipalID) error {
	if principal == "" {
		return errors.New("rdp: principal is required")
	}
	if revoker, ok := s.deps.Authorizer.(interface {
		Revoke(context.Context, contract.PrincipalID) error
	}); ok {
		if err := revoker.Revoke(ctx, principal); err != nil {
			return err
		}
	}
	s.mu.Lock()
	var victims []*endpoint
	for key, ep := range s.endpoints {
		if ep.binding.Owner.Principal == principal {
			victims = append(victims, ep)
			delete(s.endpoints, key)
			if key.ConnectionID != "" {
				delete(s.byConnection, key.ConnectionID)
			}
			if key.LocalTargetRef != "" {
				delete(s.byLocal, key.LocalTargetRef)
			}
		}
	}
	s.mu.Unlock()
	for _, ep := range victims {
		s.cancelEndpointOperations(ep)
		ep.manager.cancelAll()
		if ep.session != nil {
			ep.session.stop()
		}
	}
	for _, ep := range victims {
		if err := s.joinEndpointOperations(ctx, ep); err != nil {
			return err
		}
	}
	return nil
}

// Close stops every owned endpoint, session and worker.
//
// The closed flag, the process cancellation and every task cancellation are set
// before Close can return, so a caller that observes a Close result never sees
// an open service. Teardown and the worker joins run in one process-owned
// goroutine, and each caller bounds its wait by its own context: a native
// opener or a served channel that never returns cannot hold shutdown past the
// caller's deadline. A late return is still joined and cleaned up, but it can
// never rewrite the result a caller already observed. A caller that passes a
// context without a deadline keeps the W7/W8 contract and returns only after
// every worker joined.
func (s *Service) Close(ctx context.Context) error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		if s.cancel != nil {
			s.cancel()
		}
		victims := make([]*endpoint, 0, len(s.endpoints))
		for _, ep := range s.endpoints {
			victims = append(victims, ep)
		}
		s.endpoints = map[contract.Endpoint]*endpoint{}
		s.byConnection = map[contract.ConnectionID]*endpoint{}
		s.byLocal = map[contract.LocalTargetRef]*endpoint{}
		s.mu.Unlock()
		s.cancelAllOperations()
		for _, ep := range victims {
			ep.manager.cancelAll()
		}
		go s.finishClose(victims)
	})
	return s.awaitClose(ctx)
}

// finishClose tears down the endpoint sessions and joins every worker class.
// Closing the RDP client and its redirected drive first is the unblock
// mechanism for workers still inside a native call; the joins then prove the
// workers' own bookkeeping returned. The goroutine keeps running after a caller
// gave up, so a late opener is still closed exactly once.
func (s *Service) finishClose(victims []*endpoint) {
	for _, ep := range victims {
		if ep.session != nil {
			ep.session.stop()
		}
	}
	close(s.sessionsStopped)

	// Producer contexts observe the process cancel; joining opsWG proves no
	// transfer worker survives the close.
	s.opsWG.Wait()
	close(s.opsJoined)

	s.agentWG.Wait()
	close(s.agentsJoined)

	s.openWG.Wait()
	close(s.opensJoined)

	close(s.closeDone)
}

// awaitClose waits for the shutdown goroutine up to the caller's budget. A join
// that completed at the same instant the budget ended counts as completed: the
// caller gets the real result, not a deadline error.
func (s *Service) awaitClose(ctx context.Context) error {
	select {
	case <-s.closeDone:
		return nil
	case <-ctx.Done():
		select {
		case <-s.closeDone:
			return nil
		default:
			return s.closeTimeoutError(ctx.Err())
		}
	}
}

// closeTimeoutError reports the stages that did not finish before the caller's
// budget ended. It never claims the remaining work was cleaned up: the named
// workers still own whatever channels, files and native handles they hold.
func (s *Service) closeTimeoutError(cause error) error {
	var unresolved []string
	if joinPending(s.sessionsStopped) {
		unresolved = append(unresolved, "RDP session teardown")
	}
	if joinPending(s.opsJoined) {
		unresolved = append(unresolved, "managed operations")
	}
	if joinPending(s.agentsJoined) {
		unresolved = append(unresolved, "served agent channels")
	}
	if joinPending(s.opensJoined) {
		unresolved = append(unresolved, "the native agent opener")
	}
	if len(unresolved) == 0 {
		// Every join completed; only the final handoff has not run yet, so no
		// worker can still own a handle.
		return fmt.Errorf("rdp: the close joins completed but the caller's budget ended before the final handoff: %w", cause)
	}
	return fmt.Errorf(
		"rdp: close did not finish within the caller's budget: unresolved: %s; the channels, files and native handles of the unresolved work remain unaccounted for: %w",
		strings.Join(unresolved, ", "), cause,
	)
}

// joinPending reports whether one shutdown stage has not completed yet.
func joinPending(done <-chan struct{}) bool {
	select {
	case <-done:
		return false
	default:
		return true
	}
}

// HealthInfo describes observed local state only.
type HealthInfo struct {
	Version    string
	Platform   string
	Generation contract.Generation
	State      contract.State
}

func (s *Service) Health(ctx context.Context) (HealthInfo, error) {
	if err := ctx.Err(); err != nil {
		return HealthInfo{}, err
	}
	state := contract.State("ready")
	s.mu.Lock()
	if s.closed {
		state = contract.State("closed")
	}
	s.mu.Unlock()
	return HealthInfo{
		Version:    Version,
		Platform:   runtime.GOOS + "/" + runtime.GOARCH,
		Generation: s.opts.Generation,
		State:      state,
	}, nil
}
