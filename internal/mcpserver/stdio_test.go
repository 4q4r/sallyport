package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/toolargs"
)

const stdioInitializeFrame = `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"stdio-test","version":"1"}}}`

// captureWriter records everything written to one stream without blocking the
// writer and lets tests wait for an expected response.
type captureWriter struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (w *captureWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func (w *captureWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

func waitFor(t *testing.T, what string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// waitForResponseID waits until stdout carries a decoded JSON-RPC frame whose
// encoded id equals want.
func (w *captureWriter) waitForResponseID(t *testing.T, want string) string {
	t.Helper()
	var found string
	waitFor(t, "response "+want, func() bool {
		for _, line := range strings.Split(w.String(), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			var frame struct {
				ID json.RawMessage `json:"id"`
			}
			if json.Unmarshal([]byte(line), &frame) == nil && string(frame.ID) == want {
				found = line
				return true
			}
		}
		return false
	})
	return found
}

type stdioHarness struct {
	server  *Server
	backend *fakeBackend
	stdin   *io.PipeWriter
	stdout  *captureWriter
	stderr  *captureWriter
	done    chan error
	cancel  context.CancelFunc
}

func startStdioHarness(t *testing.T, server *Server, backend *fakeBackend, max int64) *stdioHarness {
	t.Helper()
	reader, writer := io.Pipe()
	harness := &stdioHarness{
		server:  server,
		backend: backend,
		stdin:   writer,
		stdout:  &captureWriter{},
		stderr:  &captureWriter{},
		done:    make(chan error, 1),
	}
	ctx, cancel := context.WithCancel(context.Background())
	harness.cancel = cancel
	go func() {
		harness.done <- server.ServeStdio(ctx, reader, harness.stdout, harness.stderr, max)
	}()
	t.Cleanup(func() {
		cancel()
		_ = writer.Close()
	})
	return harness
}

func (h *stdioHarness) send(t *testing.T, frame string) {
	t.Helper()
	if _, err := io.WriteString(h.stdin, frame+"\n"); err != nil {
		t.Fatalf("write stdio frame: %v", err)
	}
}

func (h *stdioHarness) initialize(t *testing.T) {
	t.Helper()
	h.send(t, stdioInitializeFrame)
	h.stdout.waitForResponseID(t, "0")
	h.send(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
}

func stdioServer(t *testing.T, backend *fakeBackend, mutate func(*Options)) *Server {
	t.Helper()
	options := testOptions()
	if mutate != nil {
		mutate(&options)
	}
	server, err := NewServer(options, Dependencies{
		SSH:            backend,
		RDP:            rdpPort{backend},
		Results:        backend,
		CommandUploads: backend,
		Targets:        backend,
	})
	if err != nil {
		t.Fatalf("new stdio server: %v", err)
	}
	return server
}

func TestStdioByteAtLimitIsAccepted(t *testing.T) {
	backend := &fakeBackend{t: t}
	server := stdioServer(t, backend, nil)
	call := string(callFrame(`"`+strings.Repeat("a", 128)+`"`, "rdp_get_system_info"))
	harness := startStdioHarness(t, server, backend, int64(len(call)))
	harness.initialize(t)
	harness.send(t, call)
	response := harness.stdout.waitForResponseID(t, `"`+strings.Repeat("a", 128)+`"`)
	if !strings.Contains(response, `"result"`) {
		t.Fatalf("byte-at-limit call did not succeed: %s", response)
	}
	if backend.effectCount() != 1 {
		t.Fatalf("effects = %d, want 1; response: %s", backend.effectCount(), response)
	}
}

func TestStdioByteOverLimitIsRejectedWithoutEffects(t *testing.T) {
	backend := &fakeBackend{t: t}
	server := stdioServer(t, backend, nil)
	call := string(callFrame(`"`+strings.Repeat("a", 128)+`"`, "rdp_get_system_info"))
	harness := startStdioHarness(t, server, backend, int64(len(call)-1))
	harness.initialize(t)
	if _, err := io.WriteString(harness.stdin, call+"\n"); err != nil {
		t.Fatalf("write over-limit frame: %v", err)
	}
	var runErr error
	select {
	case runErr = <-harness.done:
	case <-time.After(5 * time.Second):
		t.Fatal("ServeStdio did not terminate on an over-limit frame")
	}
	if runErr == nil {
		t.Fatal("ServeStdio accepted an over-limit frame")
	}
	if !strings.Contains(harness.stderr.String(), "exceeds the configured bound") {
		t.Fatalf("missing bounded diagnostic: %q", harness.stderr.String())
	}
	if backend.effectCount() != 0 {
		t.Fatalf("effects = %d, want 0", backend.effectCount())
	}
	if strings.Contains(harness.stdout.String(), strings.Repeat("a", 128)) {
		t.Fatal("over-limit frame produced a response")
	}
}

func TestStdioMissingDelimiterIsRejectedWithoutEffects(t *testing.T) {
	backend := &fakeBackend{t: t}
	server := stdioServer(t, backend, nil)
	harness := startStdioHarness(t, server, backend, 1<<20)
	call := string(callFrame(`1`, "rdp_get_system_info"))
	if _, err := io.WriteString(harness.stdin, call); err != nil {
		t.Fatalf("write unterminated frame: %v", err)
	}
	if err := harness.stdin.Close(); err != nil {
		t.Fatalf("close stdin: %v", err)
	}
	var runErr error
	select {
	case runErr = <-harness.done:
	case <-time.After(5 * time.Second):
		t.Fatal("ServeStdio did not terminate on a missing delimiter")
	}
	if runErr == nil || !strings.Contains(runErr.Error(), "newline delimiter") {
		t.Fatalf("ServeStdio error = %v, want the missing-delimiter diagnostic", runErr)
	}
	if backend.effectCount() != 0 {
		t.Fatalf("effects = %d, want 0", backend.effectCount())
	}
}

func TestStdioMatchingBudgetRejectionUsesExactID(t *testing.T) {
	backend := &fakeBackend{t: t}
	server := stdioServer(t, backend, func(options *Options) {
		options.Limits.Output.MaxResponseBytes = 5000
		options.Limits.Output.PageBytesDefault = 64
		options.Limits.Output.PageBytesMax = 128
	})
	id := strings.Repeat("i", 4500)
	harness := startStdioHarness(t, server, backend, 1<<20)
	harness.initialize(t)
	harness.send(t, string(callFrame(`"`+id+`"`, "rdp_get_system_info")))
	response := harness.stdout.waitForResponseID(t, `"`+id+`"`)
	var frame struct {
		Error struct {
			Code    int64  `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(response), &frame); err != nil {
		t.Fatalf("decode rejection: %v", err)
	}
	if frame.Error.Code != appCodeResponseBudget || frame.Error.Message != "response_budget" {
		t.Fatalf("budget rejection = %+v, want exact-ID code 1001", frame.Error)
	}
	if backend.effectCount() != 0 {
		t.Fatalf("effects = %d, want 0", backend.effectCount())
	}
}

// TestStdioMethodCapRejectsWithoutEcho proves the method cap closes the stdio
// path with a fixed diagnostic that never embeds the offending method.
func TestStdioMethodCapRejectsWithoutEcho(t *testing.T) {
	backend := &fakeBackend{t: t}
	server := stdioServer(t, backend, nil)
	harness := startStdioHarness(t, server, backend, 1<<20)
	harness.initialize(t)
	method := strings.Repeat("m", maxJSONRPCMethodBytes+1)
	frame := `{"jsonrpc":"2.0","method":"` + method + `"}`
	if _, err := io.WriteString(harness.stdin, frame+"\n"); err != nil {
		t.Fatalf("write over-cap method frame: %v", err)
	}
	var runErr error
	select {
	case runErr = <-harness.done:
	case <-time.After(5 * time.Second):
		t.Fatal("ServeStdio did not terminate on an over-cap method")
	}
	if runErr == nil {
		t.Fatal("ServeStdio accepted an over-cap method")
	}
	if !strings.Contains(harness.stderr.String(), "jsonrpc method exceeds the admit cap") {
		t.Fatalf("missing bounded diagnostic: %.300q", harness.stderr.String())
	}
	if strings.Contains(harness.stdout.String(), method) || strings.Contains(harness.stderr.String(), method) {
		t.Fatal("over-cap rejection echoed the method")
	}
	if backend.effectCount() != 0 {
		t.Fatalf("effects = %d, want 0", backend.effectCount())
	}
}

type blockingRDP struct {
	RDP
	started  chan struct{}
	canceled chan error
	once     sync.Once
}

func (b *blockingRDP) Invoke(ctx context.Context, _ contract.Call, _ toolargs.RDPRequest) (contract.RDPReply, error) {
	b.once.Do(func() { close(b.started) })
	<-ctx.Done()
	b.canceled <- ctx.Err()
	return contract.RDPReply{}, ctx.Err()
}

func TestStdioShutdownCancelsAdmittedWork(t *testing.T) {
	backend := &fakeBackend{t: t}
	blocking := &blockingRDP{RDP: rdpPort{backend}, started: make(chan struct{}), canceled: make(chan error, 1)}
	options := testOptions()
	server, err := NewServer(options, Dependencies{
		SSH:            backend,
		RDP:            blocking,
		Results:        backend,
		CommandUploads: backend,
		Targets:        backend,
	})
	if err != nil {
		t.Fatalf("new blocking server: %v", err)
	}
	reader, writer := io.Pipe()
	stdout := &captureWriter{}
	stderr := &captureWriter{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- server.ServeStdio(ctx, reader, stdout, stderr, 1<<20) }()
	t.Cleanup(func() { cancel(); _ = writer.Close() })
	if _, err := io.WriteString(writer, stdioInitializeFrame+"\n"); err != nil {
		t.Fatalf("write initialize: %v", err)
	}
	stdout.waitForResponseID(t, "0")
	if _, err := io.WriteString(writer, `{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n"); err != nil {
		t.Fatalf("write initialized: %v", err)
	}
	if _, err := io.WriteString(writer, string(callFrame(`1`, "rdp_get_system_info"))+"\n"); err != nil {
		t.Fatalf("write call: %v", err)
	}
	select {
	case <-blocking.started:
	case <-time.After(5 * time.Second):
		t.Fatal("admitted call never reached the backend")
	}
	cancel()
	select {
	case err := <-blocking.canceled:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("backend context error = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("transport shutdown did not cancel the admitted call")
	}
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("ServeStdio error = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ServeStdio did not join after shutdown")
	}
}

// failWriter fails every outbound write and counts the attempts.
type failWriter struct {
	mu     sync.Mutex
	writes int
	err    error
}

func (w *failWriter) Write([]byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.writes++
	return 0, w.err
}

func (w *failWriter) count() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.writes
}

// TestStdioWriterFailureTerminatesTheSession proves a failing outbound stream
// ends ServeStdio with that failure instead of leaving the session waiting for
// more input.
func TestStdioWriterFailureTerminatesTheSession(t *testing.T) {
	backend := &fakeBackend{t: t}
	server := stdioServer(t, backend, nil)
	reader, stdin := io.Pipe()
	t.Cleanup(func() { _ = stdin.Close() })
	out := &failWriter{err: errors.New("broken stdout")}
	done := make(chan error, 1)
	go func() {
		done <- server.ServeStdio(context.Background(), reader, out, io.Discard, 1<<20)
	}()
	if _, err := io.WriteString(stdin, `{"jsonrpc":"2.0","id":1,"method":"ping"}`+"\n"); err != nil {
		t.Fatalf("write ping frame: %v", err)
	}
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "broken stdout") {
			t.Fatalf("ServeStdio error = %v, want the outbound write failure", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ServeStdio did not terminate when the outbound stream failed")
	}
	if got := out.count(); got != 1 {
		t.Fatalf("outbound write attempts = %d, want 1 after the failure", got)
	}
}
