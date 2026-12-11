package rdp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
)

// fakeStream is a controllable agent stream: scripted reads, optional blocked
// I/O that Close must unblock, and observable close accounting.
type fakeStream struct {
	mu       sync.Mutex
	reads    [][]byte
	writes   bytes.Buffer
	closed   chan struct{}
	closeOne sync.Once
	closes   int
	closeErr error

	readEntered  chan struct{}
	readOnce     sync.Once
	writeEntered chan struct{}
	writeOnce    sync.Once
	blockRead    bool
	blockWrite   bool
}

func newFakeStream() *fakeStream {
	return &fakeStream{closed: make(chan struct{})}
}

func (f *fakeStream) script(frame []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads = append(f.reads, frame)
}

func (f *fakeStream) Read(p []byte) (int, error) {
	if f.readEntered != nil {
		f.readOnce.Do(func() { close(f.readEntered) })
	}
	f.mu.Lock()
	if len(f.reads) > 0 {
		n := copy(p, f.reads[0])
		f.reads = f.reads[1:]
		f.mu.Unlock()
		return n, nil
	}
	block := f.blockRead
	f.mu.Unlock()
	if !block {
		return 0, io.EOF
	}
	<-f.closed
	return 0, io.EOF
}

func (f *fakeStream) Write(p []byte) (int, error) {
	if f.writeEntered != nil {
		f.writeOnce.Do(func() { close(f.writeEntered) })
	}
	f.mu.Lock()
	block := f.blockWrite
	f.mu.Unlock()
	if block {
		<-f.closed
		return 0, io.ErrClosedPipe
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.writes.Write(p)
}

func (f *fakeStream) Close() error {
	f.mu.Lock()
	f.closes++
	f.mu.Unlock()
	f.closeOne.Do(func() { close(f.closed) })
	return f.closeErr
}

func (f *fakeStream) closeCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closes
}

func (f *fakeStream) written() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]byte(nil), f.writes.Bytes()...)
}

func agentService(t *testing.T, mode contract.ProcessMode, retries uint32) *Service {
	t.Helper()
	svc, err := NewService(context.Background(), Options{
		Mode:       mode,
		Generation: "gen-1",
		Limits: contract.Limits{RDP: contract.RDPLimits{
			ConnectTimeout: 200 * time.Millisecond,
			Retry:          contract.RetryPolicy{Retries: retries, InitialDelay: time.Millisecond, MaxDelay: 2 * time.Millisecond},
		}},
	}, Dependencies{
		Jitter: func(time.Duration) time.Duration { return 0 },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := svc.Close(context.Background()); err != nil {
			t.Errorf("closing the service: %v", err)
		}
	})
	return svc
}

const testBuild = "0123456789abcdef"

func byeFrame(t *testing.T) []byte {
	t.Helper()
	frame, err := encodeFrame(rpcMessage{Kind: rpcBye})
	if err != nil {
		t.Fatal(err)
	}
	return frame
}

func TestRunAgentChannelValidatesBeforeOpening(t *testing.T) {
	serve := agentService(t, contract.ProcessMode("serve"), 0)
	agent := agentService(t, contract.ProcessMode("agent"), 0)
	calls := 0
	opener := func(string) (io.ReadWriteCloser, error) {
		calls++
		return newFakeStream(), nil
	}
	serve.openAgent = opener
	agent.openAgent = opener

	if err := serve.RunAgentChannel(context.Background(), testBuild); err == nil || !strings.Contains(err.Error(), "not agent mode") {
		t.Fatalf("wrong-mode run = %v, want an agent-mode error", err)
	}
	for _, build := range []string{"", "0123456789abcde", "zzzzzzzzzzzzzzzz", "0123456789abcdef0"} {
		if err := agent.RunAgentChannel(context.Background(), build); err == nil || !strings.Contains(err.Error(), "16 hex") {
			t.Fatalf("build %q = %v, want a 16-hex build error", build, err)
		}
	}
	if calls != 0 {
		t.Fatalf("the opener ran %d time(s) before validation passed", calls)
	}
}

func TestRunAgentChannelWithoutAnOpener(t *testing.T) {
	svc := agentService(t, contract.ProcessMode("agent"), 0)
	svc.openAgent = nil
	if err := svc.RunAgentChannel(context.Background(), testBuild); err == nil || !strings.Contains(err.Error(), "no native opener") {
		t.Fatalf("run without an opener = %v", err)
	}
}

func TestRunAgentChannelUnsupportedPlatformDoesNotRetry(t *testing.T) {
	svc := agentService(t, contract.ProcessMode("agent"), 3)
	calls := 0
	svc.openAgent = func(string) (io.ReadWriteCloser, error) {
		calls++
		return nil, errAgentUnsupportedPlatform
	}
	err := svc.RunAgentChannel(context.Background(), testBuild)
	if !errors.Is(err, errAgentUnsupportedPlatform) {
		t.Fatalf("run = %v, want the unsupported-platform error", err)
	}
	if calls != 1 {
		t.Fatalf("the permanent opener failure was retried %d time(s)", calls)
	}
}

func TestRunAgentChannelExhaustsTheConfiguredRetries(t *testing.T) {
	svc := agentService(t, contract.ProcessMode("agent"), 2)
	calls := 0
	svc.openAgent = func(string) (io.ReadWriteCloser, error) {
		calls++
		return nil, errors.New("no WTS channel")
	}
	err := svc.RunAgentChannel(context.Background(), testBuild)
	if err == nil || !strings.Contains(err.Error(), "3 attempt(s) failed") {
		t.Fatalf("run = %v, want bounded retry exhaustion", err)
	}
	if calls != 3 {
		t.Fatalf("opener calls = %d, want 1 initial attempt plus 2 retries", calls)
	}
}

func TestRunAgentChannelServesScriptedStream(t *testing.T) {
	svc := agentService(t, contract.ProcessMode("agent"), 0)
	stream := newFakeStream()
	stream.script(byeFrame(t))
	svc.openAgent = func(string) (io.ReadWriteCloser, error) { return stream, nil }

	if err := svc.RunAgentChannel(context.Background(), testBuild); err != nil {
		t.Fatalf("run = %v", err)
	}
	var reader frameReader
	messages, err := reader.push(stream.written())
	if err != nil || len(messages) != 1 || messages[0].Kind != rpcHello || messages[0].Build != testBuild {
		t.Fatalf("the agent never sent its hello frame: %+v, %v", messages, err)
	}
	if stream.closeCount() != 1 {
		t.Fatalf("stream closed %d time(s), want exactly 1", stream.closeCount())
	}
}

func TestRunAgentChannelCleansAPartialOpen(t *testing.T) {
	svc := agentService(t, contract.ProcessMode("agent"), 1)
	partial := newFakeStream()
	good := newFakeStream()
	good.script(byeFrame(t))
	calls := 0
	svc.openAgent = func(string) (io.ReadWriteCloser, error) {
		calls++
		if calls == 1 {
			// A broken adapter that reports failure but leaks its half-open
			// handle; the Service must close it before retrying.
			return partial, errors.New("handshake failed")
		}
		return good, nil
	}
	if err := svc.RunAgentChannel(context.Background(), testBuild); err != nil {
		t.Fatalf("run = %v", err)
	}
	if partial.closeCount() != 1 {
		t.Fatalf("the partial open was not cleaned up: closes = %d", partial.closeCount())
	}
	if calls != 2 {
		t.Fatalf("opener calls = %d, want 2", calls)
	}
}

func TestRunAgentChannelBoundsTheOpenDeadline(t *testing.T) {
	svc := agentService(t, contract.ProcessMode("agent"), 0)
	svc.opts.Limits.RDP.ConnectTimeout = 20 * time.Millisecond
	release := make(chan struct{})
	late := newFakeStream()
	svc.openAgent = func(string) (io.ReadWriteCloser, error) {
		<-release
		return late, nil
	}
	err := svc.RunAgentChannel(context.Background(), testBuild)
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("run = %v, want the per-attempt deadline", err)
	}
	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for late.closeCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if late.closeCount() != 1 {
		t.Fatalf("the late channel was not closed: closes = %d", late.closeCount())
	}
}

// Close must not return while an abandoned native open still owns a channel:
// the late close is part of the service's worker join.
func TestServiceCloseWaitsForALateAgentOpen(t *testing.T) {
	svc := agentService(t, contract.ProcessMode("agent"), 0)
	svc.opts.Limits.RDP.ConnectTimeout = 20 * time.Millisecond
	release := make(chan struct{})
	late := newFakeStream()
	svc.openAgent = func(string) (io.ReadWriteCloser, error) {
		<-release
		return late, nil
	}
	runErr := make(chan error, 1)
	go func() { runErr <- svc.RunAgentChannel(context.Background(), testBuild) }()
	select {
	case err := <-runErr:
		if err == nil || !strings.Contains(err.Error(), "timed out") {
			t.Fatalf("run = %v, want the per-attempt deadline", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the open attempt was not bounded")
	}

	closeDone := make(chan error, 1)
	go func() { closeDone <- svc.Close(context.Background()) }()
	select {
	case err := <-closeDone:
		t.Fatalf("Close returned before the late open was joined: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not return after the late open completed")
	}
	if late.closeCount() != 1 {
		t.Fatalf("the late channel was not closed exactly once: closes = %d", late.closeCount())
	}
}

func TestServeAgentChannelRejectsNil(t *testing.T) {
	svc := agentService(t, contract.ProcessMode("agent"), 0)
	if err := svc.ServeAgentChannel(context.Background(), nil, testBuild); err == nil || !strings.Contains(err.Error(), "non-nil") {
		t.Fatalf("nil channel = %v", err)
	}
}

func TestServeAgentChannelOwnsTheStreamAfterValidationFailure(t *testing.T) {
	svc := agentService(t, contract.ProcessMode("serve"), 0)
	stream := newFakeStream()
	err := svc.ServeAgentChannel(context.Background(), stream, testBuild)
	if err == nil || !strings.Contains(err.Error(), "not agent mode") {
		t.Fatalf("wrong-mode serve = %v", err)
	}
	if stream.closeCount() != 1 {
		t.Fatalf("a rejected supplied stream was not closed: closes = %d", stream.closeCount())
	}
}

func TestServeAgentChannelCancellationUnblocksReadAndJoins(t *testing.T) {
	svc := agentService(t, contract.ProcessMode("agent"), 0)
	stream := newFakeStream()
	stream.blockRead = true
	stream.readEntered = make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- svc.ServeAgentChannel(ctx, stream, testBuild) }()
	select {
	case <-stream.readEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("the agent never reached its blocking read")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("canceled serve = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancellation did not unblock and join the agent")
	}
	if stream.closeCount() != 1 {
		t.Fatalf("closes = %d, want exactly 1", stream.closeCount())
	}
}

func TestServeAgentChannelCancellationUnblocksWriteAndJoins(t *testing.T) {
	svc := agentService(t, contract.ProcessMode("agent"), 0)
	stream := newFakeStream()
	stream.blockWrite = true
	stream.writeEntered = make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- svc.ServeAgentChannel(ctx, stream, testBuild) }()
	select {
	case <-stream.writeEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("the agent never reached its blocking write")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("canceled serve = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancellation did not unblock and join the blocked writer")
	}
	if stream.closeCount() != 1 {
		t.Fatalf("closes = %d, want exactly 1", stream.closeCount())
	}
}

func TestServeAgentChannelReportsCloseErrors(t *testing.T) {
	svc := agentService(t, contract.ProcessMode("agent"), 0)
	closeErr := errors.New("closing the WTS channel failed")
	stream := newFakeStream()
	stream.closeErr = closeErr
	stream.script(byeFrame(t))
	err := svc.ServeAgentChannel(context.Background(), stream, testBuild)
	if !errors.Is(err, closeErr) {
		t.Fatalf("serve = %v, want the close error reported", err)
	}
}

func TestRunAgentChannelHonoursCancellationBeforeOpening(t *testing.T) {
	svc := agentService(t, contract.ProcessMode("agent"), 0)
	calls := 0
	svc.openAgent = func(string) (io.ReadWriteCloser, error) {
		calls++
		return newFakeStream(), nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := svc.RunAgentChannel(ctx, testBuild); err != nil {
		t.Fatalf("pre-canceled run = %v", err)
	}
	if calls != 0 {
		t.Fatalf("the opener ran %d time(s) after cancellation", calls)
	}
}
