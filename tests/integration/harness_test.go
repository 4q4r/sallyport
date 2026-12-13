//go:build acceptance

package integration

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// harnessEnv is the acceptance environment inherited by every child process.
type harnessEnv struct {
	Artifact string
	Scratch  string
	Tmp      string
}

var env harnessEnv

func TestMain(m *testing.M) {
	artifact := os.Getenv("SALLYPORT_ACCEPTANCE_ARTIFACT")
	if artifact == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			fmt.Fprintf(os.Stderr, "acceptance: resolving the home directory: %v\n", err)
			os.Exit(2)
		}
		artifact = filepath.Join(home, ".cache", "sallyport-w12-go", "artifacts", "sallyport-linux-amd64")
	}
	scratch := os.Getenv("SALLYPORT_ACCEPTANCE_SCRATCH")
	if scratch == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			fmt.Fprintf(os.Stderr, "acceptance: resolving the home directory: %v\n", err)
			os.Exit(2)
		}
		scratch = filepath.Join(home, ".cache", "sallyport-w12-go", "acceptance")
	}
	tmp := filepath.Join(scratch, "tmp")
	if err := os.MkdirAll(tmp, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "acceptance: creating the scratch root: %v\n", err)
		os.Exit(2)
	}
	if abs, err := filepath.Abs(artifact); err == nil {
		artifact = abs
	}
	env = harnessEnv{Artifact: artifact, Scratch: scratch, Tmp: tmp}
	for _, key := range []string{"TMPDIR", "TMP", "TEMP"} {
		_ = os.Setenv(key, tmp)
	}
	os.Exit(m.Run())
}

func requireArtifact(t *testing.T) string {
	t.Helper()
	info, err := os.Stat(env.Artifact)
	if err != nil {
		t.Fatalf("acceptance artifact %q is not available: %v", env.Artifact, err)
	}
	if !info.Mode().IsRegular() {
		t.Fatalf("acceptance artifact %q is not a regular file", env.Artifact)
	}
	return env.Artifact
}

func artifactSHA(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(requireArtifact(t))
	if err != nil {
		t.Fatalf("reading the artifact: %v", err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// testDir creates one disposable directory per test under the acceptance
// scratch root. Nothing is written to /tmp or to a project checkout.
func testDir(t *testing.T, name string) string {
	t.Helper()
	safe := strings.NewReplacer("/", "-", " ", "-").Replace(name)
	dir := filepath.Join(env.Scratch, fmt.Sprintf("%s-%d", safe, time.Now().UnixNano()))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("creating the test directory: %v", err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			return
		}
		_ = os.RemoveAll(dir)
	})
	return dir
}

func writeFile(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("creating %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("writing %s: %v", path, err)
	}
	return path
}

func writeConfig(t *testing.T, dir, name, body string) string {
	t.Helper()
	return writeFile(t, filepath.Join(dir, name), body)
}

func freePort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserving a loopback port: %v", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatalf("releasing the reserved port: %v", err)
	}
	return port
}

// syncBuffer is a concurrency-safe stderr sink for a child process.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// proc is one real executable process. Only its exact PID is ever signalled.
// done is closed exactly once after cmd.Wait returns; err retains the result so
// cleanup, stop and waitExit can all observe a completed process any number of
// times.
type proc struct {
	cmd    *exec.Cmd
	stderr *syncBuffer
	done   chan struct{}
	err    error
}

func startProcRecord(cmd *exec.Cmd, stderr *syncBuffer) *proc {
	p := &proc{cmd: cmd, stderr: stderr, done: make(chan struct{})}
	go func() {
		p.err = cmd.Wait()
		close(p.done)
	}()
	return p
}

func (p *proc) exited() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

func startProc(t *testing.T, dir string, stderr io.Writer, args ...string) *proc {
	t.Helper()
	cmd := exec.Command(requireArtifact(t), args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"TMPDIR="+env.Tmp,
		"TMP="+env.Tmp,
		"TEMP="+env.Tmp,
	)
	var sink *syncBuffer
	if stderr == nil {
		sink = &syncBuffer{}
		cmd.Stderr = sink
	} else {
		cmd.Stderr = stderr
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting %v: %v", args, err)
	}
	p := startProcRecord(cmd, sink)
	t.Cleanup(func() {
		if p.exited() {
			return
		}
		_ = cmd.Process.Signal(os.Kill)
		select {
		case <-p.done:
		case <-time.After(5 * time.Second):
			t.Logf("process %d did not reap after SIGKILL", cmd.Process.Pid)
		}
	})
	return p
}

func (p *proc) pid() int { return p.cmd.Process.Pid }

// stop sends SIGTERM to exactly this PID and waits for the process to exit.
// A hung process is killed by the same exact PID; no name-based signal is used.
func (p *proc) stop(t *testing.T, timeout time.Duration) error {
	t.Helper()
	if p == nil || p.cmd == nil || p.cmd.Process == nil {
		return nil
	}
	if p.exited() {
		return p.err
	}
	if err := p.cmd.Process.Signal(os.Interrupt); err != nil && !errors.Is(err, os.ErrProcessDone) {
		t.Logf("SIGINT to pid %d: %v", p.pid(), err)
	}
	select {
	case <-p.done:
		return p.err
	case <-time.After(timeout):
	}
	_ = p.cmd.Process.Kill()
	select {
	case <-p.done:
		return fmt.Errorf("process %d needed SIGKILL: %w", p.pid(), p.err)
	case <-time.After(5 * time.Second):
		return fmt.Errorf("process %d did not exit after SIGKILL", p.pid())
	}
}

func (p *proc) waitExit(t *testing.T, timeout time.Duration) error {
	t.Helper()
	select {
	case <-p.done:
		return p.err
	case <-time.After(timeout):
		t.Fatalf("process %d did not exit within %s", p.pid(), timeout)
		return nil
	}
}

func (p *proc) stderrText() string {
	if p == nil || p.stderr == nil {
		return ""
	}
	return p.stderr.String()
}

// ---------- TLS identity for the loopback HTTP boundary ----------

type tlsIdentity struct {
	CertFile string
	KeyFile  string
	Pool     *x509.CertPool
}

func newTLSIdentity(t *testing.T, dir string) *tlsIdentity {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating the TLS key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		t.Fatalf("generating the certificate serial: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "sallyport acceptance"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("creating the TLS certificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshalling the TLS key: %v", err)
	}
	certPath := filepath.Join(dir, "certs", "server.pem")
	keyPath := filepath.Join(dir, "certs", "server.key")
	writeFile(t, certPath, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	writeFile(t, keyPath, string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})))
	pool := x509.NewCertPool()
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parsing the TLS certificate: %v", err)
	}
	pool.AddCert(cert)
	return &tlsIdentity{CertFile: certPath, KeyFile: keyPath, Pool: pool}
}

func (id *tlsIdentity) client() *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: id.Pool, MinVersion: tls.VersionTLS12},
		},
	}
}

// ---------- OAuth issuer (JWKS + ES256 tokens) ----------

type tokenIssuer struct {
	key    *ecdsa.PrivateKey
	kid    string
	issuer string
	jwks   string
	server *httptest.Server
}

func newTokenIssuer(t *testing.T, issuer string) *tokenIssuer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating the token key: %v", err)
	}
	iss := &tokenIssuer{key: key, kid: "acceptance-1", issuer: issuer}
	iss.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/jwks" {
			http.NotFound(w, r)
			return
		}
		x := base64.RawURLEncoding.EncodeToString(pad32(key.PublicKey.X))
		y := base64.RawURLEncoding.EncodeToString(pad32(key.PublicKey.Y))
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"keys":[{"kty":"EC","crv":"P-256","use":"sig","alg":"ES256","kid":"`+iss.kid+`","x":"`+x+`","y":"`+y+`"}]}`)
	}))
	t.Cleanup(iss.server.Close)
	iss.jwks = iss.server.URL + "/jwks"
	return iss
}

func pad32(value *big.Int) []byte {
	out := make([]byte, 32)
	value.FillBytes(out)
	return out
}

func (i *tokenIssuer) token(t *testing.T, subject string, scopes ...string) string {
	t.Helper()
	header := map[string]any{"alg": "ES256", "kid": i.kid, "typ": "JWT"}
	claims := map[string]any{
		"iss":   i.issuer,
		"sub":   subject,
		"aud":   "sallyport-acceptance",
		"exp":   time.Now().Add(time.Hour).Unix(),
		"scope": strings.Join(scopes, " "),
	}
	headerJSON, _ := json.Marshal(header)
	claimsJSON, _ := json.Marshal(claims)
	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." + base64.RawURLEncoding.EncodeToString(claimsJSON)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, i.key, digest[:])
	if err != nil {
		t.Fatalf("signing the token: %v", err)
	}
	sig := append(pad32(r), pad32(s)...)
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// ---------- stdio transport over the real process ----------

type stdioSession struct {
	session *mcp.ClientSession
	cmd     *exec.Cmd
	stderr  *syncBuffer
}

func connectStdio(t *testing.T, ctx context.Context, mode, configPath string) *stdioSession {
	t.Helper()
	cmd := exec.Command(requireArtifact(t), mode, "-transport", "stdio", "-config", configPath)
	cmd.Env = append(os.Environ(), "TMPDIR="+env.Tmp, "TMP="+env.Tmp, "TEMP="+env.Tmp)
	stderr := &syncBuffer{}
	cmd.Stderr = stderr
	transport := &mcp.CommandTransport{Command: cmd, TerminateDuration: 2 * time.Second, MaxLineLength: 8 << 20}
	client := mcp.NewClient(&mcp.Implementation{Name: "sallyport-acceptance", Version: "w12"}, nil)
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("connecting over stdio: %v\nstderr:\n%s", err, stderr.String())
	}
	s := &stdioSession{session: session, cmd: cmd, stderr: stderr}
	t.Cleanup(func() {
		_ = session.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Signal(os.Interrupt)
		}
	})
	return s
}

func (s *stdioSession) pid() int {
	if s.cmd == nil || s.cmd.Process == nil {
		return 0
	}
	return s.cmd.Process.Pid
}

// newArtifactCommand builds one synchronous child command for startup-failure
// and CLI evidence. The caller owns Start/CombinedOutput and cleanup.
func newArtifactCommand(dir, mode string, args ...string) *exec.Cmd {
	full := append([]string{mode}, args...)
	cmd := exec.Command(requireArtifactForCommand(), full...)
	cmd.Dir = dir
	return cmd
}

// requireArtifactForCommand resolves the artifact outside a testing.T context.
func requireArtifactForCommand() string {
	return env.Artifact
}

// ---------- Streamable HTTP over the real process ----------

type httpSession struct {
	proc   *proc
	base   string
	client *http.Client
}

func startHTTP(t *testing.T, dir, mode, configPath string, address string, identity *tlsIdentity) *httpSession {
	t.Helper()
	p := startProc(t, dir, nil, mode, "-transport", "streamable-http", "-config", configPath)
	client := identity.client()
	h := &httpSession{proc: p, base: "https://" + address, client: client}
	h.waitHealthy(t)
	return h
}

func (h *httpSession) waitHealthy(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	var last string
	for time.Now().Before(deadline) {
		resp, err := h.client.Get(h.base + "/health")
		if err == nil {
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
			last = fmt.Sprintf("status %d: %s", resp.StatusCode, body)
		} else {
			last = err.Error()
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("the HTTP process did not become healthy at %s: %s\nstderr:\n%s", h.base, last, h.proc.stderrText())
}

type headerRoundTripper struct {
	base  http.RoundTripper
	token string
}

func (h headerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	if h.token != "" {
		clone.Header.Set("Authorization", "Bearer "+h.token)
	}
	return h.base.RoundTrip(clone)
}

func (h *httpSession) sdkSession(t *testing.T, ctx context.Context, token string) *mcp.ClientSession {
	t.Helper()
	hc := &http.Client{
		Timeout: 30 * time.Second,
		Transport: headerRoundTripper{
			base:  h.client.Transport,
			token: token,
		},
	}
	transport := &mcp.StreamableClientTransport{
		Endpoint:             h.base + "/mcp",
		HTTPClient:           hc,
		DisableStandaloneSSE: true,
		MaxRetries:           -1,
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "sallyport-acceptance", Version: "w12"}, nil)
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("connecting over HTTP: %v\nstderr:\n%s", err, h.proc.stderrText())
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

// rpc sends one raw JSON-RPC body and returns status, headers and the raw body.
func (h *httpSession) rpc(t *testing.T, token, body string, headers map[string]string) (int, http.Header, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, h.base+"/mcp", strings.NewReader(body))
	if err != nil {
		t.Fatalf("building the request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Mcp-Protocol-Version", "2026-07-28")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	resp, err := h.client.Do(req)
	if err != nil {
		t.Fatalf("sending the request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	payload, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		t.Fatalf("reading the response: %v", err)
	}
	return resp.StatusCode, resp.Header, payload
}

// ---------- MCP client helpers ----------

func newClientSession(t *testing.T, ctx context.Context, session *mcp.ClientSession) *mcp.ClientSession {
	t.Helper()
	return session
}

func callTool(t *testing.T, ctx context.Context, session *mcp.ClientSession, name string, args map[string]any) *mcp.CallToolResult {
	t.Helper()
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("calling %s: %v", name, err)
	}
	return result
}

func callToolProgress(t *testing.T, ctx context.Context, session *mcp.ClientSession, name string, args map[string]any, token any) *mcp.CallToolResult {
	t.Helper()
	params := &mcp.CallToolParams{Name: name, Arguments: args}
	params.SetProgressToken(token)
	result, err := session.CallTool(ctx, params)
	if err != nil {
		t.Fatalf("calling %s with progress: %v", name, err)
	}
	return result
}

func successMap(t *testing.T, result *mcp.CallToolResult) map[string]any {
	t.Helper()
	if result.IsError {
		t.Fatalf("tool returned an error: %s", resultText(result))
	}
	switch value := result.StructuredContent.(type) {
	case map[string]any:
		return value
	case nil:
		var decoded map[string]any
		if err := json.Unmarshal([]byte(resultText(result)), &decoded); err != nil {
			t.Fatalf("decoding the tool text result: %v", err)
		}
		return decoded
	default:
		encoded, _ := json.Marshal(value)
		var decoded map[string]any
		if err := json.Unmarshal(encoded, &decoded); err != nil {
			t.Fatalf("decoding the structured result: %v", err)
		}
		return decoded
	}
}

func resultText(result *mcp.CallToolResult) string {
	var texts []string
	for _, content := range result.Content {
		if text, ok := content.(*mcp.TextContent); ok {
			texts = append(texts, text.Text)
		}
	}
	return strings.Join(texts, "\n")
}

func faultOf(t *testing.T, result *mcp.CallToolResult) (code, reference string) {
	t.Helper()
	if !result.IsError {
		t.Fatalf("expected a tool error, got success: %s", resultText(result))
	}
	var fault struct {
		Code      string `json:"code"`
		Reference string `json:"reference"`
	}
	if err := json.Unmarshal([]byte(resultText(result)), &fault); err != nil {
		t.Fatalf("decoding the fault %q: %v", resultText(result), err)
	}
	return fault.Code, fault.Reference
}

func mapString(m map[string]any, keys ...string) string {
	var current any = m
	for _, key := range keys {
		next, ok := current.(map[string]any)
		if !ok {
			return ""
		}
		current = next[key]
	}
	value, _ := current.(string)
	return value
}

func mapSlice(m map[string]any, key string) []any {
	value, _ := m[key].([]any)
	return value
}

func jsonInt(t *testing.T, value any, want string) int64 {
	t.Helper()
	switch typed := value.(type) {
	case json.Number:
		n, err := typed.Int64()
		if err != nil {
			t.Fatalf("%s is not an integer: %v", want, err)
		}
		return n
	case float64:
		return int64(typed)
	case int64:
		return typed
	case int:
		return int64(typed)
	default:
		t.Fatalf("%s has unexpected type %T", want, value)
		return 0
	}
}

// ---------- SSH acceptance helpers ----------

// jobTerminal is the exact terminal job state one poll declares. The defined
// type forces every call site to write an explicit jobTerminal value, so a bare
// projection value cannot be passed by accident, but the type system does not
// limit the vocabulary: a conversion such as jobTerminal("failed") compiles.
// waitJob therefore rejects a declaration outside jobTerminalStates before it
// polls and rejects every other terminal end it observes.
type jobTerminal string

// jobCompleted is the only terminal state any current call site declares: every
// live row is a happy-path row whose projection is also passed to
// requireLiveCompleted. A row that deliberately tolerates another terminal
// state must name that state here and say in a comment why it is acceptable;
// no row tolerates one today.
const jobCompleted jobTerminal = "completed"

// jobTerminalStates is the closed set of terminal states the job protocol
// reports. terminalJobState decides ends from this set, and waitJob accepts
// only a declaration from it.
var jobTerminalStates = []string{"completed", "failed", "cancelled", "interrupted", "unknown"}

// terminalJobState reports whether state ends one job.
func terminalJobState(state string) bool {
	for _, accepted := range jobTerminalStates {
		if state == accepted {
			return true
		}
	}
	return false
}

// validateJobTerminal rejects a declared state the job protocol cannot report,
// naming the declaration and the accepted set, so a typo fails at once instead
// of surfacing as a timeout that names a state no job can reach.
func validateJobTerminal(want jobTerminal) error {
	if terminalJobState(string(want)) {
		return nil
	}
	return fmt.Errorf("declared terminal state %q is outside the accepted vocabulary {%s}",
		string(want), strings.Join(jobTerminalStates, ", "))
}

// jobTimeoutDiagnostic renders the last observed state and projection detail of
// a poll that never reached the declared state. It applies to every observed
// state, including one outside the accepted vocabulary: an unknown state is a
// fact the diagnostic must carry, not a reason to lose the fault, exit code,
// signal or stream detail.
func jobTimeoutDiagnostic(session *stdioSession, jobID string, want jobTerminal, timeout time.Duration, lastState string, last map[string]any) error {
	if lastState == "" {
		lastState = "<none observed>"
	}
	return fmt.Errorf("job %s did not reach %s within %s: last_state=%s fault=%s exit_code=%s signal=%s%s",
		jobID, want, timeout, lastState, liveFault(last), liveField(last["exit_code"]), liveField(last["signal"]),
		liveFailureDiagnostic(session, last))
}

// awaitJob polls one job until it ends and returns the terminal projection. The
// declared state is validated before the first poll, so an out-of-vocabulary
// declaration fails at once. Every failure is an error carrying the diagnostic
// the caller prints: a different terminal state names the state, fault, exit
// code, signal and stream windows, and a timeout names the last observed state
// with the same detail.
func awaitJob(ctx context.Context, session *stdioSession, jobID string, want jobTerminal, timeout time.Duration) (map[string]any, error) {
	if err := validateJobTerminal(want); err != nil {
		return nil, fmt.Errorf("job %s cannot be awaited: %w", jobID, err)
	}
	deadline := time.Now().Add(timeout)
	lastState := ""
	var last map[string]any
	for time.Now().Before(deadline) {
		result, err := session.session.CallTool(ctx, &mcp.CallToolParams{
			Name:      "ssh_job_status",
			Arguments: map[string]any{"job_id": jobID},
		})
		if err != nil {
			if ctx.Err() != nil {
				return nil, jobTimeoutDiagnostic(session, jobID, want, timeout, lastState, last)
			}
			return nil, fmt.Errorf("job %s status poll failed: %w", jobID, err)
		}
		info, err := liveDecodeResult(result)
		if err != nil {
			return nil, fmt.Errorf("job %s status was rejected: %w", jobID, err)
		}
		last = info
		lastState = mapString(info, "state")
		if lastState == "" {
			lastState = "<missing>"
		}
		if !terminalJobState(lastState) {
			time.Sleep(25 * time.Millisecond)
			continue
		}
		if jobTerminal(lastState) != want {
			return nil, fmt.Errorf("job %s ended as %s, but this call declared %s: fault=%s exit_code=%s signal=%s%s",
				jobID, lastState, want, liveFault(info), liveField(info["exit_code"]), liveField(info["signal"]),
				liveFailureDiagnostic(session, info))
		}
		return info, nil
	}
	return nil, jobTimeoutDiagnostic(session, jobID, want, timeout, lastState, last)
}

// waitJob polls one job until it ends and requires the terminal state the
// caller declared. A different terminal state fails immediately with the same
// state, fault, exit code, signal and stream windows requireLiveCompleted
// prints, so a call site can neither omit the declaration nor treat an
// undeclared end as an ordinary result. A declaration outside the accepted
// vocabulary fails before the first poll. A happy-path row declares
// jobCompleted and still passes the projection to requireLiveCompleted, which
// owns the completed/exit-code contract.
func waitJob(t *testing.T, ctx context.Context, session *stdioSession, jobID string, want jobTerminal, timeout time.Duration) map[string]any {
	t.Helper()
	info, err := awaitJob(ctx, session, jobID, want, timeout)
	if err != nil {
		t.Fatal(err)
	}
	return info
}

type drainedStream struct {
	Data     []byte
	Pages    int
	Cursor   string
	FinalEOF bool
}

// drainStream reads every page of one SSH stream using the issued-forward
// cursor protocol and returns the concatenated bytes.
func drainStream(t *testing.T, ctx context.Context, session *mcp.ClientSession, jobID, stream string) drainedStream {
	t.Helper()
	var out drainedStream
	cursor := "0"
	for pages := 0; pages < 4096; pages++ {
		page := successMap(t, callTool(t, ctx, session, "ssh_output_read", map[string]any{
			"job_id": jobID, "stream": stream, "cursor": cursor, "page_bytes": 4096,
		}))
		encoded, _ := page["data"].(string)
		chunk, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			t.Fatalf("decoding page data: %v", err)
		}
		out.Data = append(out.Data, chunk...)
		out.Pages++
		out.Cursor = mapString(page, "next_cursor")
		out.FinalEOF, _ = page["eof"].(bool)
		if out.FinalEOF {
			return out
		}
		if out.Cursor == "" || out.Cursor == cursor {
			t.Fatalf("page %d did not advance the cursor (cursor %q, eof %v)", pages, cursor, out.FinalEOF)
		}
		cursor = out.Cursor
	}
	t.Fatalf("stream %s did not reach EOF in %d pages", stream, out.Pages)
	return out
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// ---------- raw stdio process helpers ----------

type rawStdio struct {
	proc   *proc
	stdin  io.WriteCloser
	stdout *bufio.Reader
}

func startRawStdio(t *testing.T, dir, configPath string, stderr io.Writer, maxLine int64) *rawStdio {
	t.Helper()
	cmd := exec.Command(requireArtifact(t), "serve", "-transport", "stdio", "-config", configPath)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "TMPDIR="+env.Tmp, "TMP="+env.Tmp, "TEMP="+env.Tmp)
	cmd.Stderr = stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("opening stdin: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("opening stdout: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting raw stdio: %v", err)
	}
	p := startProcRecord(cmd, nil)
	t.Cleanup(func() {
		_ = stdin.Close()
		if p.exited() {
			return
		}
		_ = cmd.Process.Kill()
		<-p.done
	})
	return &rawStdio{proc: p, stdin: stdin, stdout: bufio.NewReaderSize(stdout, int(maxLine)+1)}
}

func (r *rawStdio) send(t *testing.T, frame string) {
	t.Helper()
	if _, err := io.WriteString(r.stdin, frame+"\n"); err != nil {
		t.Fatalf("writing the stdio frame: %v", err)
	}
}

// readLine reads one stdout line with a bounded deadline.
func (r *rawStdio) readLine(t *testing.T, timeout time.Duration) (string, error) {
	t.Helper()
	type lineResult struct {
		line string
		err  error
	}
	ch := make(chan lineResult, 1)
	go func() {
		line, err := r.stdout.ReadString('\n')
		ch <- lineResult{line: strings.TrimRight(line, "\r\n"), err: err}
	}()
	select {
	case result := <-ch:
		return result.line, result.err
	case <-time.After(timeout):
		return "", fmt.Errorf("no stdio line within %s", timeout)
	}
}

// freePortInt is the non-test variant used while building config strings.
func freePortInt(t *testing.T) int { return freePort(t) }

func atoi(t *testing.T, s string) int {
	t.Helper()
	n, err := strconv.Atoi(s)
	if err != nil {
		t.Fatalf("parsing %q: %v", s, err)
	}
	return n
}
