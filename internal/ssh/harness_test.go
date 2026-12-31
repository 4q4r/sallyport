package ssh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	xssh "golang.org/x/crypto/ssh"

	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/toolargs"
)

const (
	fixtureUser       = "fixture"
	fixturePassword   = "fixture-password"
	fixturePassphrase = "fixture-passphrase"
)

// TestMain generates the SSH fixtures outside the repository once per test
// binary and removes the generated directory when the run finishes.
func TestMain(m *testing.M) {
	if err := ensureFixtureKeys(); err != nil {
		fmt.Fprintf(os.Stderr, "ssh test fixtures: %v\n", err)
		os.Exit(1)
	}
	code := m.Run()
	if err := os.RemoveAll(fixtureKeyDir); err != nil {
		fmt.Fprintf(os.Stderr, "ssh test fixtures: cleanup %s: %v\n", fixtureKeyDir, err)
		if code == 0 {
			code = 1
		}
	}
	os.Exit(code)
}

// realClock is the production-shaped wall clock for fixtures that only need
// monotonic scheduling, not a controllable calendar.
type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

func (realClock) NewTimer(duration time.Duration) contract.Timer {
	return realTimer{timer: time.NewTimer(duration)}
}

type realTimer struct{ timer *time.Timer }

func (t realTimer) C() <-chan time.Time { return t.timer.C }
func (t realTimer) Stop() bool          { return t.timer.Stop() }

// eventLog is the ordered observation channel shared by the fake ports. It is
// how tests prove authorization-before-secret-before-DNS-before-dial.
type eventLog struct {
	mu     sync.Mutex
	events []string
}

func (l *eventLog) add(event string) {
	l.mu.Lock()
	l.events = append(l.events, event)
	l.mu.Unlock()
}

func (l *eventLog) snapshot() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.events...)
}

func (l *eventLog) index(event string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, candidate := range l.events {
		if candidate == event {
			return i
		}
	}
	return -1
}

// seqID produces deterministic 32-character lowercase hex identifiers.
type seqID struct{ next atomic.Uint64 }

func (s *seqID) New() (string, error) {
	return fmt.Sprintf("%032x", s.next.Add(1)), nil
}

// fakeAuthorizer stands in for the access policy. The target and source are
// shared pointers so a test can choose the profile before construction.
type fakeAuthorizer struct {
	mu            sync.Mutex
	target        *contract.Target
	source        *contract.CredentialSource
	events        *eventLog
	resolveErr    error
	checkErr      error
	credentialErr error
	checks        []contract.Binding
}

func (a *fakeAuthorizer) Resolve(ctx context.Context, _ contract.Owner, selector contract.TargetSelection, tool contract.ToolName) (contract.Target, error) {
	if err := ctx.Err(); err != nil {
		return contract.Target{}, err
	}
	a.events.add("resolve")
	a.mu.Lock()
	defer a.mu.Unlock()
	_ = selector
	_ = tool
	if a.resolveErr != nil {
		return contract.Target{}, a.resolveErr
	}
	return *a.target, nil
}

func (a *fakeAuthorizer) Check(ctx context.Context, _ contract.Owner, binding contract.Binding, tool contract.ToolName) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	a.events.add("check")
	a.mu.Lock()
	defer a.mu.Unlock()
	a.checks = append(a.checks, binding)
	_ = tool
	if a.checkErr != nil {
		return a.checkErr
	}
	return nil
}

func (a *fakeAuthorizer) Credential(ctx context.Context, _ contract.Owner, _ contract.Target) (contract.CredentialSource, error) {
	if err := ctx.Err(); err != nil {
		return contract.CredentialSource{}, err
	}
	a.events.add("credential")
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.credentialErr != nil {
		return contract.CredentialSource{}, a.credentialErr
	}
	return *a.source, nil
}

func (a *fakeAuthorizer) setErrors(resolve, check, credential error) {
	a.mu.Lock()
	a.resolveErr = resolve
	a.checkErr = check
	a.credentialErr = credential
	a.mu.Unlock()
}

// fakeCredentials acquires a preloaded material fixture and counts closes.
type fakeCredentials struct {
	mu       sync.Mutex
	material contract.SecretMaterial
	err      error
	events   *eventLog
	acquired int
	closed   int
}

func (c *fakeCredentials) Acquire(ctx context.Context, _ contract.CredentialSource) (SecretLease, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.events.add("acquire")
	c.mu.Lock()
	defer c.mu.Unlock()
	c.acquired++
	if c.err != nil {
		return nil, c.err
	}
	return &fakeSecretLease{material: c.material, owner: c}, nil
}

func (c *fakeCredentials) counts() (int, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.acquired, c.closed
}

type fakeSecretLease struct {
	material contract.SecretMaterial
	owner    *fakeCredentials
}

func (l *fakeSecretLease) Material() contract.SecretMaterial { return l.material }

func (l *fakeSecretLease) Close() error {
	l.owner.mu.Lock()
	l.owner.closed++
	l.owner.mu.Unlock()
	return nil
}

// fakeOutputs prepares in-memory writers that keep every byte per block.
type fakeOutputs struct {
	mu         sync.Mutex
	prepareErr error
	prepared   int
	writers    []*fakeOutputWriter
}

func (o *fakeOutputs) Prepare(ctx context.Context, binding contract.Binding, specs []contract.BlockSpec) (OutputWriter, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.prepared++
	if o.prepareErr != nil {
		return nil, o.prepareErr
	}
	writer := &fakeOutputWriter{binding: binding, specs: append([]contract.BlockSpec(nil), specs...)}
	writer.info = contract.ResultInfo{
		Ref:     contract.ResultRef(fmt.Sprintf("result-%d", o.prepared)),
		Binding: publicOf(binding),
		State:   "prepared",
	}
	o.writers = append(o.writers, writer)
	return writer, nil
}

func (o *fakeOutputs) lastWriter() *fakeOutputWriter {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.writers) == 0 {
		return nil
	}
	return o.writers[len(o.writers)-1]
}

type fakeOutputWriter struct {
	mu         sync.Mutex
	binding    contract.Binding
	specs      []contract.BlockSpec
	info       contract.ResultInfo
	data       [2][]byte
	published  bool
	finished   bool
	aborted    bool
	writeHook  func(block uint32, payload []byte) error
	completion contract.Completion
}

func (w *fakeOutputWriter) Info() contract.ResultInfo {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.info
}

func (w *fakeOutputWriter) Publish() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.aborted || w.finished {
		return fault("invalid_argument")
	}
	w.published = true
	w.info.State = "receiving"
	return nil
}

func (w *fakeOutputWriter) Write(ctx context.Context, block uint32, payload []byte) error {
	if err := contextFault(ctx); err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.aborted || w.finished {
		return fault("cancelled")
	}
	if block > 1 {
		return fault("invalid_argument")
	}
	if w.writeHook != nil {
		if err := w.writeHook(block, payload); err != nil {
			return err
		}
	}
	w.data[block] = append(w.data[block], payload...)
	return nil
}

func (w *fakeOutputWriter) Finish(ctx context.Context, completion contract.Completion) error {
	if err := contextFault(ctx); err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if completion.State == "completed" && completion.Integrity != "verified" {
		return fault("integrity_failed")
	}
	w.finished = true
	w.completion = completion
	w.info.State = completion.State
	w.info.Integrity = completion.Integrity
	return nil
}

func (w *fakeOutputWriter) Abort(ctx context.Context) error {
	if err := contextFault(ctx); err != nil {
		return err
	}
	w.mu.Lock()
	w.aborted = true
	w.info.State = "cancelled"
	w.mu.Unlock()
	return nil
}

func (w *fakeOutputWriter) block(block uint32) []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]byte(nil), w.data[block]...)
}

// fakeInputs implements the bounded staging port with a small in-memory store.
type fakeInputs struct {
	mu          sync.Mutex
	events      *eventLog
	stageErr    error
	claimErr    error
	nextUpload  uint64
	staged      int
	claimed     int
	uploads     map[contract.UploadID]*fakeUpload
	lastCommand []byte
}

type fakeUpload struct {
	id      contract.UploadID
	owner   contract.Owner
	binding contract.Binding
	size    int64
	data    []byte
	state   contract.State
	claimed bool
}

func newFakeInputs(events *eventLog) *fakeInputs {
	return &fakeInputs{events: events, uploads: make(map[contract.UploadID]*fakeUpload)}
}

func (i *fakeInputs) StageDirect(ctx context.Context, _ contract.Call, binding contract.Binding, data []byte) (CommandLease, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	i.events.add("stage")
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.stageErr != nil {
		return nil, i.stageErr
	}
	i.staged++
	i.lastCommand = append([]byte(nil), data...)
	return &byteLease{data: append([]byte(nil), data...)}, nil
}

func (i *fakeInputs) ClaimCommand(ctx context.Context, _ contract.Call, id contract.UploadID, _ contract.Binding) (CommandLease, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	i.events.add("claim")
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.claimErr != nil {
		return nil, i.claimErr
	}
	upload := i.uploads[id]
	if upload == nil || upload.state != "committed" || upload.claimed {
		return nil, fault("not_found")
	}
	upload.claimed = true
	i.claimed++
	return &byteLease{data: append([]byte(nil), upload.data...)}, nil
}

func (i *fakeInputs) Begin(ctx context.Context, call contract.Call, begin contract.UploadBegin) (contract.UploadInfo, error) {
	if err := ctx.Err(); err != nil {
		return contract.UploadInfo{}, err
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	i.nextUpload++
	id := contract.UploadID(fmt.Sprintf("%032x", i.nextUpload))
	upload := &fakeUpload{id: id, owner: call.Owner, binding: begin.Binding, size: begin.SizeBytes, state: "receiving"}
	i.uploads[id] = upload
	return i.infoLocked(upload), nil
}

func (i *fakeInputs) Chunk(ctx context.Context, _ contract.Call, chunk contract.UploadChunk) (contract.ChunkReceipt, error) {
	if err := ctx.Err(); err != nil {
		return contract.ChunkReceipt{}, err
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	upload := i.uploads[chunk.ID]
	if upload == nil || upload.state != "receiving" {
		return contract.ChunkReceipt{}, fault("not_found")
	}
	if chunk.Offset != int64(len(upload.data)) || int64(len(upload.data))+int64(len(chunk.Data)) > upload.size {
		return contract.ChunkReceipt{}, fault("invalid_argument")
	}
	upload.data = append(upload.data, chunk.Data...)
	return contract.ChunkReceipt{Upload: i.infoLocked(upload), Offset: chunk.Offset, Length: int64(len(chunk.Data))}, nil
}

func (i *fakeInputs) Commit(ctx context.Context, _ contract.Call, id contract.UploadID) (contract.UploadInfo, error) {
	if err := ctx.Err(); err != nil {
		return contract.UploadInfo{}, err
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	upload := i.uploads[id]
	if upload == nil || upload.state != "receiving" {
		return contract.UploadInfo{}, fault("not_found")
	}
	if int64(len(upload.data)) != upload.size {
		return contract.UploadInfo{}, fault("invalid_argument")
	}
	upload.state = "committed"
	return i.infoLocked(upload), nil
}

func (i *fakeInputs) Abort(ctx context.Context, _ contract.Call, id contract.UploadID) (contract.UploadInfo, error) {
	if err := ctx.Err(); err != nil {
		return contract.UploadInfo{}, err
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	upload := i.uploads[id]
	if upload == nil {
		return contract.UploadInfo{}, fault("not_found")
	}
	upload.state = "aborted"
	return i.infoLocked(upload), nil
}

func (i *fakeInputs) Status(ctx context.Context, owner contract.Owner, id contract.UploadID) (contract.UploadInfo, error) {
	if err := ctx.Err(); err != nil {
		return contract.UploadInfo{}, err
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	upload := i.uploads[id]
	if upload == nil || upload.owner != owner {
		return contract.UploadInfo{}, fault("not_found")
	}
	return i.infoLocked(upload), nil
}

func (i *fakeInputs) infoLocked(upload *fakeUpload) contract.UploadInfo {
	return contract.UploadInfo{
		ID:            upload.id,
		Binding:       publicOf(upload.binding),
		Purpose:       "ssh_command",
		SizeBytes:     upload.size,
		AcceptedBytes: int64(len(upload.data)),
		NextOffset:    int64(len(upload.data)),
		ChunkBytes:    64 << 10,
		State:         upload.state,
	}
}

func (i *fakeInputs) stagedCommand() []byte {
	i.mu.Lock()
	defer i.mu.Unlock()
	return append([]byte(nil), i.lastCommand...)
}

type byteLease struct {
	mu       sync.Mutex
	data     []byte
	opens    int
	releases int
}

func (l *byteLease) Open(ctx context.Context) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.opens > 0 {
		return nil, fault("invalid_argument")
	}
	l.opens++
	return io.NopCloser(bytes.NewReader(l.data)), nil
}

func (l *byteLease) Release(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	l.mu.Lock()
	l.releases++
	l.mu.Unlock()
	return nil
}

// fakeResolver answers with a fixed address set and records the call.
type fakeResolver struct {
	mu      sync.Mutex
	addrs   []netip.Addr
	err     error
	events  *eventLog
	lookups int
}

func (r *fakeResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.events.add("dns")
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lookups++
	if r.err != nil {
		return nil, r.err
	}
	return append([]netip.Addr(nil), r.addrs...), nil
}

func (r *fakeResolver) calls() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lookups
}

func (r *fakeResolver) set(addrs []netip.Addr, err error) {
	r.mu.Lock()
	r.addrs = append([]netip.Addr(nil), addrs...)
	r.err = err
	r.mu.Unlock()
}

// fakeDialer connects the manager to the in-process SSH server over net.Pipe.
// The scripted error queue makes establishment retry/exhaustion deterministic.
type fakeDialer struct {
	mu     sync.Mutex
	server *testSSHServer
	events *eventLog
	errs   []error
	calls  []string
}

func (d *fakeDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d.events.add("dial")
	d.mu.Lock()
	d.calls = append(d.calls, address)
	var err error
	if len(d.errs) > 0 {
		err = d.errs[0]
		d.errs = d.errs[1:]
	}
	d.mu.Unlock()
	if err != nil {
		return nil, err
	}
	client, server := net.Pipe()
	go d.server.serve(server)
	return newAsyncConn(client), nil
}

// asyncConn decouples net.Pipe writes from the writer goroutine. Both SSH ends
// write their identification before reading; an unbuffered pipe would deadlock
// on that first exchange. The pump preserves byte order and backpressure.
type asyncConn struct {
	net.Conn
	writeCh   chan []byte
	done      chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

func newAsyncConn(conn net.Conn) *asyncConn {
	decoupled := &asyncConn{Conn: conn, writeCh: make(chan []byte, 256), done: make(chan struct{})}
	decoupled.wg.Add(1)
	go func() {
		defer decoupled.wg.Done()
		for {
			select {
			case data := <-decoupled.writeCh:
				if _, err := decoupled.Conn.Write(data); err != nil {
					return
				}
			case <-decoupled.done:
				return
			}
		}
	}()
	return decoupled
}

func (c *asyncConn) Write(payload []byte) (int, error) {
	data := append([]byte(nil), payload...)
	select {
	case c.writeCh <- data:
		return len(payload), nil
	case <-c.done:
		return 0, net.ErrClosed
	}
}

func (c *asyncConn) Close() error {
	err := c.Conn.Close()
	c.closeOnce.Do(func() { close(c.done) })
	c.wg.Wait()
	return err
}

func (d *fakeDialer) setErrors(errs ...error) {
	d.mu.Lock()
	d.errs = append([]error(nil), errs...)
	d.mu.Unlock()
}

func (d *fakeDialer) callCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.calls)
}

func (d *fakeDialer) addresses() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.calls...)
}

// fixture assembles the manager, the fake ports and the in-process server.
type fixture struct {
	t        *testing.T
	owner    contract.Owner
	target   contract.Target
	source   contract.CredentialSource
	material contract.SecretMaterial
	limits   contract.Limits

	log   *eventLog
	auth  *fakeAuthorizer
	creds *fakeCredentials
	outs  *fakeOutputs
	ins   *fakeInputs
	// inputPort overrides the staging port wired into the manager, so a test can
	// drive the production input store through the same facade instead of the
	// in-memory double. The double stays the default for every other test.
	inputPort Inputs
	// outputPort overrides the output spool wired into the manager, and
	// authorizer overrides the fake access policy with a real policy; both are
	// used by composition tests that assemble production components.
	outputPort Outputs
	authorizer Authorizer
	resolver   *fakeResolver
	dialer     *fakeDialer
	server     *testSSHServer
	ids        *seqID
	mgr        *Manager

	knownHosts string
	pending    string
	seedTrust  bool
	life       context.Context
	lifeCancel context.CancelFunc
	conn       contract.ConnectionInfo

	// trustTargets is the configured target set handed to the manager so a
	// fixture can prove local trust management without a connection.
	trustTargets []contract.Target
}

// fixtureKeyNames are the five SSH test keys. They are generated at test
// runtime from public labels, so the repository never stores private-key
// material; the labels are deliberately non-secret and the resulting keys are
// valid only for this package's in-process fixtures.
var fixtureKeyNames = []string{
	"client_ed25519",
	"client_ed25519_alt",
	"client_ed25519_passphrase",
	"host_ed25519",
	"host_ed25519_alt",
}

var (
	fixtureKeyOnce sync.Once
	fixtureKeyDir  string
	fixtureKeyErr  error
)

// ensureFixtureKeys creates the process-wide fixture directory exactly once.
func ensureFixtureKeys() error {
	fixtureKeyOnce.Do(func() {
		dir, err := os.MkdirTemp("", "sallyport-ssh-fixtures-")
		if err != nil {
			fixtureKeyErr = fmt.Errorf("create fixture directory: %w", err)
			return
		}
		if err := writeFixtureKeys(dir); err != nil {
			_ = os.RemoveAll(dir)
			fixtureKeyErr = err
			return
		}
		fixtureKeyDir = dir
	})
	return fixtureKeyErr
}

// writeFixtureKeys derives each key from a SHA-256 of its stable name and
// marshals it in OpenSSH format. The passphrase fixture is the only encrypted
// key; every other key is unencrypted like the fixtures it replaces.
func writeFixtureKeys(dir string) error {
	for _, name := range fixtureKeyNames {
		seed := sha256.Sum256([]byte(name))
		key := ed25519.NewKeyFromSeed(seed[:])
		var (
			block *pem.Block
			err   error
		)
		if name == "client_ed25519_passphrase" {
			block, err = xssh.MarshalPrivateKeyWithPassphrase(key, "sallyport test fixture "+name, []byte(fixturePassphrase))
		} else {
			block, err = xssh.MarshalPrivateKey(key, "sallyport test fixture "+name)
		}
		if err != nil {
			return fmt.Errorf("marshal fixture key %s: %w", name, err)
		}
		path := filepath.Join(dir, name)
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return fmt.Errorf("create fixture key %s: %w", name, err)
		}
		if err := pem.Encode(file, block); err != nil {
			_ = file.Close()
			return fmt.Errorf("write fixture key %s: %w", name, err)
		}
		if err := file.Close(); err != nil {
			return fmt.Errorf("close fixture key %s: %w", name, err)
		}
	}
	return nil
}

// fixtureKeyPath returns the process-wide generated fixture with the given
// name, or the generated directory itself when name is empty.
func fixtureKeyPath(name string) string {
	if err := ensureFixtureKeys(); err != nil {
		panic("ssh test fixtures: " + err.Error())
	}
	return filepath.Join(fixtureKeyDir, name)
}

func loadFixtureSigner(t *testing.T, name string, passphrase []byte) xssh.Signer {
	t.Helper()
	raw, err := os.ReadFile(fixtureKeyPath(name))
	if err != nil {
		t.Fatalf("read fixture key %s: %v", name, err)
	}
	var signer xssh.Signer
	if len(passphrase) > 0 {
		signer, err = xssh.ParsePrivateKeyWithPassphrase(raw, passphrase)
	} else {
		signer, err = xssh.ParsePrivateKey(raw)
	}
	if err != nil {
		t.Fatalf("parse fixture key %s: %v", name, err)
	}
	return signer
}

func defaultFixtureLimits() contract.Limits {
	return contract.Limits{
		Timeouts: contract.Timeouts{QueueWait: 5 * time.Second, ShutdownGrace: 3 * time.Second},
		SSH: contract.SSHLimits{
			MaxConnections:         4,
			MaxJobs:                64,
			MaxJobsPerConnection:   16,
			MaxQueuedPerConnection: 8,
			ConnectTimeout:         2 * time.Second,
			CommandTimeout:         30 * time.Second,
			CommandTimeoutMax:      600 * time.Second,
			Retry:                  contract.RetryPolicy{Retries: 0, InitialDelay: time.Millisecond, MaxDelay: 2 * time.Millisecond},
		},
		ListItemsMax:     100,
		MaxArgumentBytes: 4 << 20,
	}
}

func defaultTarget(dir string) contract.Target {
	return contract.Target{
		ID:                 "target-1",
		Ref:                "fixture-target",
		Protocol:           "ssh",
		Host:               "fixture.example.test",
		Port:               22,
		Username:           fixtureUser,
		CredentialRef:      "cred-1",
		AllowedResolvedIPs: []netip.Addr{netip.MustParseAddr("192.0.2.10")},
		Trust: contract.TrustPolicy{
			KnownHostsFile:   filepath.Join(dir, "known_hosts"),
			PendingTrustFile: filepath.Join(dir, "pending_trust"),
		},
	}
}

func defaultSource() contract.CredentialSource {
	return contract.CredentialSource{Ref: "cred-1", Kind: "ssh_password", PasswordFile: "/fixture/password"}
}

func defaultMaterial() contract.SecretMaterial {
	return contract.SecretMaterial{Kind: "ssh_password", Password: []byte(fixturePassword)}
}

// newFixture builds a complete manager graph. The optional configure hook runs
// before the manager is constructed so limits, trust paths and scripted port
// errors can be adjusted.
func newFixture(t *testing.T, configure func(*fixture)) *fixture {
	t.Helper()
	dir := t.TempDir()
	log := &eventLog{}
	f := &fixture{
		t:          t,
		owner:      contract.Owner{Principal: "principal-1", ServerGeneration: "generation-1"},
		target:     defaultTarget(dir),
		source:     defaultSource(),
		material:   defaultMaterial(),
		limits:     defaultFixtureLimits(),
		log:        log,
		knownHosts: filepath.Join(dir, "known_hosts"),
		pending:    filepath.Join(dir, "pending_trust"),
		seedTrust:  true,
	}
	hostKey := loadFixtureSigner(t, "host_ed25519", nil)
	clientKey := loadFixtureSigner(t, "client_ed25519", nil)
	f.server = newTestSSHServer(fixtureUser, fixturePassword, hostKey, clientKey.PublicKey())
	f.auth = &fakeAuthorizer{target: &f.target, source: &f.source, events: log}
	f.creds = &fakeCredentials{material: f.material, events: log}
	f.outs = &fakeOutputs{}
	f.ins = newFakeInputs(log)
	f.resolver = &fakeResolver{addrs: []netip.Addr{netip.MustParseAddr("192.0.2.10")}, events: log}
	f.dialer = &fakeDialer{server: f.server, events: log}
	f.ids = &seqID{}
	if configure != nil {
		configure(f)
	}
	if f.seedTrust {
		f.writeKnownHosts(f.knownHostLine(hostKey.PublicKey()))
	}
	f.creds.material = f.material
	f.life, f.lifeCancel = context.WithCancel(context.Background())
	var inputs Inputs = f.ins
	if f.inputPort != nil {
		inputs = f.inputPort
	}
	var outputs Outputs = f.outs
	if f.outputPort != nil {
		outputs = f.outputPort
	}
	var authorizer Authorizer = f.auth
	if f.authorizer != nil {
		authorizer = f.authorizer
	}
	mgr, err := NewManager(f.life, Options{Limits: f.limits, Generation: f.owner.ServerGeneration}, Dependencies{
		Authorizer:   authorizer,
		Credentials:  f.creds,
		Outputs:      outputs,
		Inputs:       inputs,
		Resolver:     f.resolver,
		Dialer:       f.dialer,
		Clock:        realClock{},
		NewID:        f.ids.New,
		Jitter:       func(time.Duration) time.Duration { return 0 },
		TrustTargets: f.trustTargets,
	})
	if err != nil {
		f.lifeCancel()
		t.Fatalf("NewManager: %v", err)
	}
	f.mgr = mgr
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = mgr.Close(ctx)
		cancel()
		f.lifeCancel()
		f.server.dropConnections()
	})
	return f
}

func allowGate(contract.ReceiptKind, any) error { return nil }

func (f *fixture) call() contract.Call {
	return contract.Call{Owner: f.owner, BeforeEffect: allowGate}
}

func (f *fixture) connect() contract.ConnectionInfo {
	f.t.Helper()
	info, err := f.mgr.Connect(context.Background(), f.call(), contract.TargetSelection{TargetID: f.target.ID})
	if err != nil {
		f.t.Fatalf("Connect: %v", err)
	}
	f.conn = info
	return info
}

func (f *fixture) connectErr() (contract.ConnectionInfo, error) {
	return f.mgr.Connect(context.Background(), f.call(), contract.TargetSelection{TargetID: f.target.ID})
}

func (f *fixture) execute(command string, options toolargs.ExecuteOptions) contract.JobInfo {
	f.t.Helper()
	value := command
	info, err := f.mgr.Execute(context.Background(), f.call(), toolargs.SSHExecute{
		ConnectionID: f.conn.ID,
		Command:      &value,
		Options:      options,
	})
	if err != nil {
		f.t.Fatalf("Execute(%q): %v", command, err)
	}
	return info
}

func (f *fixture) executeErr(command string, options toolargs.ExecuteOptions) (contract.JobInfo, error) {
	value := command
	return f.mgr.Execute(context.Background(), f.call(), toolargs.SSHExecute{
		ConnectionID: f.conn.ID,
		Command:      &value,
		Options:      options,
	})
}

func (f *fixture) job(id contract.JobID) contract.JobInfo {
	f.t.Helper()
	info, err := f.mgr.JobStatus(context.Background(), f.owner, id)
	if err != nil {
		f.t.Fatalf("JobStatus(%s): %v", id, err)
	}
	return info
}

func (f *fixture) connection(id contract.ConnectionID) contract.ConnectionInfo {
	f.t.Helper()
	page, err := f.mgr.Connections(context.Background(), f.owner, contract.ListQuery{})
	if err != nil {
		f.t.Fatalf("Connections: %v", err)
	}
	for _, info := range page.Items {
		if info.ID == id {
			return info
		}
	}
	f.t.Fatalf("connection %s not found in %d items", id, len(page.Items))
	return contract.ConnectionInfo{}
}

func (f *fixture) waitConnection(id contract.ConnectionID, predicate func(contract.ConnectionInfo) bool) contract.ConnectionInfo {
	f.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		info := f.connection(id)
		if predicate(info) {
			return info
		}
		if time.Now().After(deadline) {
			f.t.Fatalf("connection %s never matched; last=%+v", id, info)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func (f *fixture) waitJob(id contract.JobID, predicate func(contract.JobInfo) bool) contract.JobInfo {
	f.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		info := f.job(id)
		if predicate(info) {
			return info
		}
		if time.Now().After(deadline) {
			f.t.Fatalf("job %s never matched; last=%+v", id, info)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func (f *fixture) waitTerminal(id contract.JobID) contract.JobInfo {
	f.t.Helper()
	return f.waitJob(id, func(info contract.JobInfo) bool { return terminalState(info.State) })
}

// waitDispatched blocks until the fixture shell received the command body, so a
// following cancellation deterministically happens after the command started
// rather than during lease admission.
func (f *fixture) waitDispatched(command string) {
	f.t.Helper()
	waitFor(f.t, 5*time.Second, "command "+command+" to reach the shell", func() bool {
		return f.server.stats().LastBody == command
	})
}

func (f *fixture) writeKnownHosts(lines ...string) {
	f.t.Helper()
	content := ""
	for _, line := range lines {
		content += line + "\n"
	}
	if err := os.WriteFile(f.knownHosts, []byte(content), 0o600); err != nil {
		f.t.Fatalf("write known_hosts: %v", err)
	}
}

func (f *fixture) knownHostLine(key xssh.PublicKey) string {
	return hostKeyPattern(f.target.Host, f.target.Port) + " " + key.Type() + " " + base64.StdEncoding.EncodeToString(key.Marshal())
}

func (f *fixture) approveFirstPending() PendingTrust {
	f.t.Helper()
	entries, err := f.mgr.PendingTrust(context.Background())
	if err != nil {
		f.t.Fatalf("PendingTrust: %v", err)
	}
	if len(entries) == 0 {
		f.t.Fatal("expected at least one pending trust entry")
	}
	entry := entries[0]
	if err := f.mgr.ApproveTrust(context.Background(), entry.ID, entry.Fingerprint); err != nil {
		f.t.Fatalf("ApproveTrust: %v", err)
	}
	return entry
}

// expectFault asserts the typed fault code and discards the detail.
func expectFault(t *testing.T, err error, code contract.ErrorCode) {
	t.Helper()
	_ = mustFault(t, err, code)
}

func mustFault(t *testing.T, err error, code contract.ErrorCode) *contract.Fault {
	t.Helper()
	if err == nil {
		t.Fatalf("expected fault %q, got nil", code)
	}
	var f *contract.Fault
	if !asFaultError(err, &f) {
		t.Fatalf("expected fault %q, got %T %v", code, err, err)
	}
	if f.Code != code {
		t.Fatalf("expected fault %q, got %q (%v)", code, f.Code, err)
	}
	return f
}

func waitFor(t *testing.T, timeout time.Duration, description string, predicate func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if predicate() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", description)
		}
		time.Sleep(2 * time.Millisecond)
	}
}
