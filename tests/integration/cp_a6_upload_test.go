//go:build acceptance

package integration

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestStandaloneLocalStagedUploadTransports drives one explicit local profile
// over real stdio and real loopback HTTP JSON/SSE and stages a disposable file
// larger than one serialized message through begin/chunk/status/commit.
func TestStandaloneLocalStagedUploadTransports(t *testing.T) {
	t.Run("stdio", func(t *testing.T) {
		dir := testDir(t, "local-upload-stdio")
		destination := filepath.Join(dir, "destination")
		if err := os.MkdirAll(destination, 0o700); err != nil {
			t.Fatalf("creating the destination: %v", err)
		}
		cfg := newConfig(t, dir)
		cfg.localTarget(destination, localUploadTools...)
		cfg.outputLimits(1<<20, 4096, 16384, 1<<20)
		cfg.inputLimits(65536, 8<<20, 16<<20, 4)
		path := cfg.write()

		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()
		session := connectStdio(t, ctx, "agent", path)
		runLocalStagedUpload(t, ctx, session.session, destination, "stdio")
	})

	t.Run("http", func(t *testing.T) {
		dir := testDir(t, "local-upload-http")
		destination := filepath.Join(dir, "destination")
		if err := os.MkdirAll(destination, 0o700); err != nil {
			t.Fatalf("creating the destination: %v", err)
		}
		address := "127.0.0.1:" + strconv.Itoa(freePortInt(t))
		cfg := newConfig(t, dir)
		cfg.add(`
[server.http]
address = %q
allowed_hosts = [%q]
allowed_origins = ["http://%s"]
`, address, address, address)
		cfg.localTarget(destination, localUploadTools...)
		cfg.outputLimits(1<<20, 4096, 16384, 1<<20)
		cfg.inputLimits(65536, 8<<20, 16<<20, 4)
		path := cfg.write()

		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()
		session := startPlainHTTP(t, dir, "agent", path, address).sdkSession(t, ctx, "")
		runLocalStagedUpload(t, ctx, session, destination, "http")
	})
}

// localUploadTools is the exact local-profile capability list the staged
// upload path needs; rdp_snapshot keeps endpoint resolution over the real
// capability set rather than a synthetic single-tool profile.
var localUploadTools = []string{
	"rdp_local_target_open",
	"rdp_snapshot",
	"rdp_upload_begin",
	"rdp_upload_chunk",
	"rdp_upload_status",
	"rdp_upload_commit",
	"rdp_upload_abort",
}

// plainHTTPSession is a trusted-loopback HTTP launch without TLS or OAuth.
type plainHTTPSession struct {
	proc *proc
	base string
}

func startPlainHTTP(t *testing.T, dir, mode, configPath, address string) *plainHTTPSession {
	t.Helper()
	p := startProc(t, dir, nil, mode, "-transport", "streamable-http", "-config", configPath)
	h := &plainHTTPSession{proc: p, base: "http://" + address}
	deadline := time.Now().Add(20 * time.Second)
	var last string
	for time.Now().Before(deadline) {
		resp, err := http.Get(h.base + "/health")
		if err == nil {
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return h
			}
			last = string(body)
		} else {
			last = err.Error()
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("the plain HTTP process did not become healthy: %s\nstderr:\n%s", last, p.stderrText())
	return nil
}

func intFieldOf(t *testing.T, m map[string]any, key string) int64 {
	t.Helper()
	value, ok := m[key]
	if !ok {
		t.Fatalf("the result has no %q field: %v", key, m)
	}
	return jsonInt(t, value, key)
}

func (h *plainHTTPSession) sdkSession(t *testing.T, ctx context.Context, token string) *mcp.ClientSession {
	t.Helper()
	transport := &mcp.StreamableClientTransport{
		Endpoint:             h.base + "/mcp",
		HTTPClient:           &http.Client{Timeout: 60 * time.Second},
		DisableStandaloneSSE: true,
		MaxRetries:           -1,
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "sallyport-acceptance", Version: "w12"}, nil)
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("connecting over plain HTTP: %v\nstderr:\n%s", err, h.proc.stderrText())
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

// runLocalStagedUpload performs the full required local staged upload over one
// already-connected transport.
func runLocalStagedUpload(t *testing.T, ctx context.Context, session *mcp.ClientSession, destination, transport string) {
	t.Helper()

	// Neither and both selectors reject before any effect.
	base := map[string]any{
		"path":       filepath.Join(destination, "payload.bin"),
		"size_bytes": 4,
		"sha256":     sha256Hex([]byte("nope")),
	}
	if result := callTool(t, ctx, session, "rdp_upload_begin", base); !result.IsError {
		t.Fatalf("%s: a local upload begin without a selector succeeded", transport)
	}
	both := map[string]any{"connection_id": "0123456789abcdef0123456789abcdef", "local_target_ref": "fedcba9876543210fedcba9876543210"}
	for key, value := range base {
		both[key] = value
	}
	if result := callTool(t, ctx, session, "rdp_upload_begin", both); !result.IsError {
		t.Fatalf("%s: a local upload begin with both selectors succeeded", transport)
	}

	openResult := callTool(t, ctx, session, "rdp_local_target_open", map[string]any{"target_id": "localdesk"})
	if openResult.IsError {
		code, _ := faultOf(t, openResult)
		t.Fatalf("%s: rdp_local_target_open failed: %s", transport, code)
	}
	ref := mapString(successMap(t, openResult), "ref")
	if ref == "" {
		t.Fatalf("%s: the local target has no ref", transport)
	}

	// A file larger than either serialized-message bound, chunked inside it.
	const size = 4<<20 + 65536
	content := make([]byte, size)
	state := uint32(0x9e3779b9)
	for i := range content {
		state = state*1664525 + 1013904223
		content[i] = byte(state >> 24)
	}
	digest := sha256.Sum256(content)
	begin := callTool(t, ctx, session, "rdp_upload_begin", map[string]any{
		"local_target_ref": ref,
		"path":             filepath.Join(destination, "payload.bin"),
		"size_bytes":       size,
		"sha256":           hex.EncodeToString(digest[:]),
	})
	if begin.IsError {
		code, _ := faultOf(t, begin)
		t.Fatalf("%s: the standalone local staged upload cannot begin over %s: %s (product gap: internal/rdp/uploads.go passes an UploadBegin with empty Purpose/Role and a local binding without AgentGeneration, so internal/input validateBegin rejects roleDestination; routed to W7/W5)", transport, transport, code)
	}
	info := successMap(t, begin)
	uploadID := mapString(info, "id")
	if uploadID == "" {
		t.Fatalf("%s: begin returned no upload id: %v", transport, info)
	}
	if state := mapString(info, "state"); state != "receiving" && state != "ready" {
		t.Fatalf("%s: begin state = %q", transport, state)
	}

	// One complete endpoint reservation is visible before any byte arrives.
	status := successMap(t, callTool(t, ctx, session, "rdp_upload_status", map[string]any{"upload_id": uploadID}))
	if got := intFieldOf(t, status, "size_bytes"); got != size {
		t.Fatalf("%s: reserved size = %d, want %d", transport, got, size)
	}

	const chunk = 65536
	for offset := 0; offset < size; offset += chunk {
		end := min(offset+chunk, size)
		receipt := successMap(t, callTool(t, ctx, session, "rdp_upload_chunk", map[string]any{
			"upload_id":   uploadID,
			"offset":      offset,
			"data_base64": base64.StdEncoding.EncodeToString(content[offset:end]),
		}))
		// contract.ChunkReceipt carries the accepted chunk's own offset and
		// length; the end of the accepted bytes is upload.next_offset.
		if got := intFieldOf(t, receipt, "offset"); got != int64(offset) {
			t.Fatalf("%s: chunk receipt offset = %d, want %d", transport, got, offset)
		}
		if got := intFieldOf(t, receipt, "length"); got != int64(end-offset) {
			t.Fatalf("%s: chunk receipt length = %d, want %d", transport, got, end-offset)
		}
		accepted, ok := receipt["upload"].(map[string]any)
		if !ok {
			t.Fatalf("%s: chunk receipt has no upload object: %v", transport, receipt)
		}
		if got := intFieldOf(t, accepted, "next_offset"); got != int64(end) {
			t.Fatalf("%s: chunk receipt next_offset = %d, want %d", transport, got, end)
		}
	}
	status = successMap(t, callTool(t, ctx, session, "rdp_upload_status", map[string]any{"upload_id": uploadID}))
	if got := intFieldOf(t, status, "accepted_bytes"); got != size {
		t.Fatalf("%s: accepted bytes = %d, want %d", transport, got, size)
	}
	if state := mapString(status, "state"); state != "ready" && state != "receiving" {
		t.Fatalf("%s: pre-commit state = %q", transport, state)
	}

	committed := successMap(t, callTool(t, ctx, session, "rdp_upload_commit", map[string]any{"upload_id": uploadID}))
	if state := mapString(committed, "state"); state != "completed" {
		t.Fatalf("%s: commit state = %q: %v", transport, state, committed)
	}

	stored, err := os.ReadFile(filepath.Join(destination, "payload.bin"))
	if err != nil {
		t.Fatalf("%s: reading the committed file: %v", transport, err)
	}
	if sha256.Sum256(stored) != digest {
		t.Fatalf("%s: the committed file digest differs (%d bytes)", transport, len(stored))
	}
	entries, err := os.ReadDir(destination)
	if err != nil {
		t.Fatalf("%s: listing the destination: %v", transport, err)
	}
	for _, entry := range entries {
		if entry.Name() != "payload.bin" {
			t.Fatalf("%s: the committed stage left %q behind", transport, entry.Name())
		}
	}

	// A duplicate commit answers from proven state and never rewrites bytes.
	second := callTool(t, ctx, session, "rdp_upload_commit", map[string]any{"upload_id": uploadID})
	if !second.IsError {
		if state := mapString(successMap(t, second), "state"); state != "completed" {
			t.Fatalf("%s: duplicate commit state = %q", transport, state)
		}
	}
	after, err := os.ReadFile(filepath.Join(destination, "payload.bin"))
	if err != nil || sha256.Sum256(after) != digest {
		t.Fatalf("%s: a duplicate commit changed the destination (err=%v)", transport, err)
	}
}
