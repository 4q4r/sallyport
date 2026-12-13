//go:build performance

package performance

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	xssh "golang.org/x/crypto/ssh"
)

// limits mirrors the output limits the fixture configuration pins. The values
// stay internally consistent: page_default <= page_max, the encoded maximum
// page plus the envelope reserve fits max_response, and the per-result unread
// cap never exceeds the aggregate cap.
type limits struct {
	maxResponse      int64
	pageDefault      int64
	pageMax          int64
	unread           int64
	unreadPerResult  int64
	initialPerStream int64
}

// standardLimits is the measurement configuration: 64 KiB pages by default,
// a 1 MiB maximum page, a 64 MiB unread budget so a 16 MiB result can be
// produced without a reader, and an initial 64 KiB reservation per stream so
// the spool's charging path is exercised on every write.
func standardLimits() limits {
	return limits{
		maxResponse:      8 << 20,
		pageDefault:      64 << 10,
		pageMax:          1 << 20,
		unread:           64 << 20,
		unreadPerResult:  64 << 20,
		initialPerStream: 64 << 10,
	}
}

// quotaLimits pins the per-result unread cap at 1 MiB while the aggregate cap
// stays larger, which is the documented quota-boundary shape.
func quotaLimits() limits {
	lim := standardLimits()
	lim.unreadPerResult = 1 << 20
	return lim
}

// requireArtifact resolves and hashes the real sallyport binary under test. The
// same bytes must serve the whole wave; SALLYPORT_PERF_ARTIFACT overrides the
// default W13 build path.
var (
	artifactOnce sync.Once
	artifactFile string
	artifactHash string
	artifactErr  error
)

func requireArtifact(tb testing.TB) string {
	tb.Helper()
	artifactOnce.Do(func() {
		path := os.Getenv("SALLYPORT_PERF_ARTIFACT")
		if path == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				artifactErr = fmt.Errorf("resolving the home directory: %w", err)
				return
			}
			path = filepath.Join(home, ".cache", "sallyport-w13-go", "artifacts", "sallyport-linux-amd64")
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			artifactErr = fmt.Errorf("reading the artifact %s: %w", path, err)
			return
		}
		digest := sha256.Sum256(raw)
		artifactFile = path
		artifactHash = hex.EncodeToString(digest[:])
	})
	if artifactErr != nil {
		tb.Fatalf("performance harness: %v", artifactErr)
	}
	return artifactFile
}

// loadAverage is the host load string recorded around every sample batch.
func loadAverage() string {
	raw, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return "unavailable: " + err.Error()
	}
	return strings.TrimSpace(string(raw))
}

// environmentManifest records the facts a profiling claim is anchored to.
func environmentManifest(tb testing.TB) map[string]any {
	tb.Helper()
	return map[string]any{
		"time_utc":        time.Now().UTC().Format(time.RFC3339),
		"go_version":      runtime.Version(),
		"goos":            runtime.GOOS,
		"goarch":          runtime.GOARCH,
		"num_cpu":         runtime.NumCPU(),
		"artifact":        requireArtifact(tb),
		"artifact_sha256": artifactHash,
		"loadavg":         loadAverage(),
	}
}

// writeJSON writes one evidence document and fails the run on error.
func writeJSON(tb testing.TB, path string, value any) {
	tb.Helper()
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		tb.Fatalf("performance harness: encoding %s: %v", path, err)
	}
	if err := os.WriteFile(path, append(raw, '\n'), 0o644); err != nil {
		tb.Fatalf("performance harness: writing %s: %v", path, err)
	}
}

// sshTools is the complete SSH lifecycle grant the fixture target needs.
var sshTools = []string{
	"ssh_connect",
	"ssh_reconnect",
	"ssh_close",
	"ssh_connections",
	"ssh_execute",
	"ssh_job_status",
	"ssh_job_cancel",
	"ssh_jobs",
	"ssh_jobs_resume",
	"ssh_output_read",
	"ssh_upload_begin",
	"ssh_upload_chunk",
	"ssh_upload_commit",
	"ssh_upload_abort",
	"ssh_upload_status",
}

// writeConfig renders the single strict TOML file the real binary loads.
func writeConfig(tb testing.TB, dir string, port int, keyFile, knownHosts, pending string, lim limits) string {
	tb.Helper()
	spool := ensureDir(tb, filepath.Join(dir, "spool"))
	staging := ensureDir(tb, filepath.Join(dir, "staging"))
	quoted := make([]string, len(sshTools))
	for i, tool := range sshTools {
		quoted[i] = fmt.Sprintf("%q", tool)
	}
	body := fmt.Sprintf(`
[ssh]
allow_raw_targets = false
allowed_hosts = ["127.0.0.1"]
allowed_resolved_ips = ["127.0.0.1"]

[credentials.perf-key]
kind = "ssh_key"
key_file = %q

[targets.perf]
protocol = "ssh"
mode = "remote"
host = "127.0.0.1"
port = %d
username = %q
credential_ref = "perf-key"
label = "W13 performance fixture"
tools = [%s]

[targets.perf.trust]
known_hosts_file = %q
pending_trust_file = %q

[output]
spool_directory = %q
max_response_bytes = %d
page_bytes_default = %d
page_bytes_max = %d
max_unread_bytes = %d
max_unread_bytes_per_result = %d
initial_bytes_per_stream = %d

[input]
staging_directory = %q
chunk_bytes = %d
max_upload_bytes = %d
max_staging_bytes = %d
max_uploads = %d

[logging]
level = "error"
destination = "stderr"
`,
		keyFile,
		port,
		fixtureUser,
		strings.Join(quoted, ", "),
		knownHosts,
		pending,
		spool,
		lim.maxResponse,
		lim.pageDefault,
		lim.pageMax,
		lim.unread,
		lim.unreadPerResult,
		lim.initialPerStream,
		staging,
		1<<20,
		4<<20,
		16<<20,
		4,
	)
	path := filepath.Join(dir, "sallyport.toml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		tb.Fatalf("performance harness: writing the configuration: %v", err)
	}
	return path
}

// syncBuffer captures the child's stderr without racing its pumps.
type syncBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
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

// session is one connected MCP client speaking stdio to the real binary.
type session struct {
	tb     testing.TB
	dir    string
	cmd    *exec.Cmd
	stderr *syncBuffer
	client *mcp.ClientSession
	cancel context.CancelFunc
}

func startSession(tb testing.TB, dir, configPath string) *session {
	tb.Helper()
	cmd := exec.Command(requireArtifact(tb), "serve", "-transport", "stdio", "-config", configPath)
	cmd.Env = append(os.Environ(), "TMPDIR="+dir, "TMP="+dir, "TEMP="+dir)
	stderr := &syncBuffer{}
	cmd.Stderr = stderr
	transport := &mcp.CommandTransport{
		Command:           cmd,
		TerminateDuration: 2 * time.Second,
		MaxLineLength:     64 << 20,
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "sallyport-w13-performance", Version: "w13"}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	connected, err := client.Connect(ctx, transport, nil)
	if err != nil {
		cancel()
		tb.Fatalf("performance harness: connecting over stdio: %v\nstderr:\n%s", err, stderr.String())
	}
	s := &session{tb: tb, dir: dir, cmd: cmd, stderr: stderr, client: connected, cancel: cancel}
	tb.Cleanup(s.Close)
	return s
}

func (s *session) Close() {
	if s.client != nil {
		_ = s.client.Close()
	}
	if s.cancel != nil {
		s.cancel()
	}
}

// call performs one tool call and decodes the structured result.
func (s *session) call(name string, args map[string]any) (map[string]any, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	result, err := s.client.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		return nil, fmt.Errorf("%s: %w\nstderr:\n%s", name, err, s.stderr.String())
	}
	if result.IsError {
		return nil, fmt.Errorf("%s: %s", name, resultText(result))
	}
	if value, ok := result.StructuredContent.(map[string]any); ok {
		return value, nil
	}
	var text strings.Builder
	for _, content := range result.Content {
		if typed, ok := content.(*mcp.TextContent); ok {
			text.WriteString(typed.Text)
		}
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(text.String()), &decoded); err != nil {
		return nil, fmt.Errorf("%s: decoding the result: %w", name, err)
	}
	return decoded, nil
}

func resultText(result *mcp.CallToolResult) string {
	var text strings.Builder
	for _, content := range result.Content {
		if typed, ok := content.(*mcp.TextContent); ok {
			text.WriteString(typed.Text)
			continue
		}
		fmt.Fprintf(&text, "%v", content)
	}
	return text.String()
}

// must is call with a fatal failure path, usable from tests and benchmarks.
func (s *session) must(name string, args map[string]any) map[string]any {
	s.tb.Helper()
	value, err := s.call(name, args)
	if err != nil {
		s.tb.Fatalf("performance harness: %v", err)
	}
	return value
}

func requireString(tb testing.TB, value map[string]any, key string) string {
	tb.Helper()
	text, _ := value[key].(string)
	if text == "" {
		tb.Fatalf("performance harness: field %q is missing from %v", key, value)
	}
	return text
}

// connect opens the registered fixture target.
func (s *session) connect() string {
	return requireString(s.tb, s.must("ssh_connect", map[string]any{"target_id": "perf"}), "id")
}

// waitJob polls the job projection until a terminal state is reported.
func (s *session) waitJob(jobID string) map[string]any {
	s.tb.Helper()
	deadline := time.Now().Add(240 * time.Second)
	for {
		job := s.must("ssh_job_status", map[string]any{"job_id": jobID})
		switch state, _ := job["state"].(string); state {
		case "completed", "failed", "cancelled", "interrupted", "unknown":
			return job
		}
		if time.Now().After(deadline) {
			s.tb.Fatalf("performance harness: job %s did not terminate; last projection %v", jobID, job)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// drainStream consumes every page of one stream and returns the exact bytes
// and page count.
func (s *session) drainStream(jobID, streamName string, pageBytes int64) (int64, int) {
	s.tb.Helper()
	cursor := "0"
	var total int64
	for pages := 0; pages < 1<<20; pages++ {
		page := s.must("ssh_output_read", map[string]any{
			"job_id":     jobID,
			"stream":     streamName,
			"cursor":     cursor,
			"page_bytes": pageBytes,
		})
		if encoded, _ := page["data"].(string); encoded != "" {
			raw, err := base64.StdEncoding.DecodeString(encoded)
			if err != nil {
				s.tb.Fatalf("performance harness: decoding page data: %v", err)
			}
			total += int64(len(raw))
		}
		next, _ := page["next_cursor"].(string)
		if eof, _ := page["eof"].(bool); eof {
			return total, pages + 1
		}
		if next == "" || next == cursor {
			s.tb.Fatalf("performance harness: cursor did not advance at page %d", pages)
		}
		cursor = next
	}
	s.tb.Fatalf("performance harness: drain exceeded the page cap")
	return total, 0
}

// flowResult is the observable outcome of one complete command flow.
type flowResult struct {
	jobID string
	state string
	bytes int64
	pages int
}

// runCommand executes one direct command and drains its stdout.
func (s *session) runCommand(connectionID, command string, pageBytes int64, extra map[string]any) flowResult {
	s.tb.Helper()
	args := map[string]any{"connection_id": connectionID, "command": command}
	for key, value := range extra {
		args[key] = value
	}
	info := s.must("ssh_execute", args)
	jobID := requireString(s.tb, info, "id")
	job := s.waitJob(jobID)
	state, _ := job["state"].(string)
	out := flowResult{jobID: jobID, state: state}
	out.bytes, out.pages = s.drainStream(jobID, "stdout", pageBytes)
	return out
}

// uploadExecute stages one command body in bounded chunks, commits it and
// executes it as a direct command.
func (s *session) uploadExecute(connectionID string, body []byte, chunk int, pageBytes int64) flowResult {
	s.tb.Helper()
	begin := s.must("ssh_upload_begin", map[string]any{
		"connection_id": connectionID,
		"size_bytes":    len(body),
		"sha256":        sha256Hex(body),
	})
	uploadID := requireString(s.tb, begin, "id")
	for offset := 0; offset < len(body); offset += chunk {
		end := min(offset+chunk, len(body))
		s.must("ssh_upload_chunk", map[string]any{
			"upload_id":   uploadID,
			"offset":      offset,
			"data_base64": base64.StdEncoding.EncodeToString(body[offset:end]),
		})
	}
	s.must("ssh_upload_commit", map[string]any{"upload_id": uploadID})
	info := s.must("ssh_execute", map[string]any{"connection_id": connectionID, "upload_id": uploadID})
	jobID := requireString(s.tb, info, "id")
	job := s.waitJob(jobID)
	state, _ := job["state"].(string)
	out := flowResult{jobID: jobID, state: state}
	out.bytes, out.pages = s.drainStream(jobID, "stdout", pageBytes)
	return out
}

// printCommand emits exactly n bytes on stdout with no stderr output.
func printCommand(n int) string {
	return fmt.Sprintf("head -c %d /dev/zero | tr '\\0' x", n)
}

// uploadCommandBody is a command body with 60 KiB of trailing comment so the
// staged upload path is charged with real chunked traffic.
func uploadCommandBody(n int) []byte {
	return []byte(printCommand(n) + "\n# " + strings.Repeat("u", 60<<10))
}

// newKeyPair derives one signer plus its raw key so it can be marshalled.
func newKeyPair(tb testing.TB) (xssh.Signer, ed25519.PrivateKey) {
	tb.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		tb.Fatalf("performance fixture: generating a key: %v", err)
	}
	signer, err := xssh.NewSignerFromKey(private)
	if err != nil {
		tb.Fatalf("performance fixture: building a signer: %v", err)
	}
	return signer, private
}

// fixture is one isolated target plus one connected server process.
type fixture struct {
	tb      testing.TB
	dir     string
	server  *fixtureSSH
	session *session
}

// newFixture starts the loopback SSH target, writes the strict configuration,
// and connects a stdio MCP client to the real binary.
func newFixture(tb testing.TB, lim limits) *fixture {
	tb.Helper()
	dir := tb.TempDir()
	host := newSigner(tb)
	clientSigner, clientPrivate := newKeyPair(tb)
	keyFile := filepath.Join(dir, "client_ed25519")
	writePrivateKeyFile(tb, keyFile, clientPrivate)
	server := startFixtureSSHWithSigner(tb, dir, host, clientSigner.PublicKey())
	knownHosts := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(knownHosts, []byte(knownHostsLine(server.port(), host.PublicKey())), 0o600); err != nil {
		tb.Fatalf("performance fixture: writing known_hosts: %v", err)
	}
	pending := filepath.Join(dir, "pending-trust.json")
	configPath := writeConfig(tb, dir, server.port(), keyFile, knownHosts, pending, lim)
	return &fixture{tb: tb, dir: dir, server: server, session: startSession(tb, dir, configPath)}
}

// fixture is one isolated target plus one connected server process.
