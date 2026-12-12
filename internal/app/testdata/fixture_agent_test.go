// Fixture-only tests, compiled only by the gate overlay that replaces
// internal/rdp/agent_channel_other.go with testdata/fixture/agent_channel_other.go.
// Production `go test ./...` and every shipped binary never see this file.
package app

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/4q4r/sallyport/internal/rdp"
)

// fixtureChannel is a controlled agent stream: it records writes, blocks reads
// until the service closes it, and exposes exact close accounting.
type fixtureChannel struct {
	mu        sync.Mutex
	queue     [][]byte
	writes    bytes.Buffer
	closeErr  error
	closes    int
	eof       bool
	closed    chan struct{}
	closeOnce sync.Once
	hello     chan struct{}
	helloOnce sync.Once
}

func newFixtureChannel() *fixtureChannel {
	return &fixtureChannel{closed: make(chan struct{}), hello: make(chan struct{})}
}

func (c *fixtureChannel) script(frame []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.queue = append(c.queue, frame)
}

func (c *fixtureChannel) Read(p []byte) (int, error) {
	c.mu.Lock()
	if len(c.queue) > 0 {
		n := copy(p, c.queue[0])
		c.queue = c.queue[1:]
		c.mu.Unlock()
		return n, nil
	}
	eof := c.eof
	c.mu.Unlock()
	if eof {
		return 0, io.EOF
	}
	<-c.closed
	return 0, io.EOF
}

func (c *fixtureChannel) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.helloOnce.Do(func() { close(c.hello) })
	return c.writes.Write(p)
}

func (c *fixtureChannel) Close() error {
	c.mu.Lock()
	c.closes++
	c.mu.Unlock()
	c.closeOnce.Do(func() { close(c.closed) })
	return c.closeErr
}

func (c *fixtureChannel) closeCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closes
}

func (c *fixtureChannel) written() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.writes.Bytes()...)
}

// fixtureByeFrame is one legacy bye frame: uint32 little-endian length plus the
// JSON body, exactly the shared private framing.
func fixtureByeFrame() []byte {
	body := []byte(`{"kind":"bye"}`)
	frame := make([]byte, 4+len(body))
	binary.LittleEndian.PutUint32(frame, uint32(len(body)))
	copy(frame[4:], body)
	return frame
}

func fixtureAgentConfig(t *testing.T, retries int) string {
	t.Helper()
	cfg := newStdioConfig(t)
	path := writeConfig(t, cfg.body()+strings.Join([]string{
		"[rdp]",
		"connect_timeout_seconds = 2",
		"",
		"[rdp.reconnect]",
		"retries = " + itoa(retries),
		"initial_delay_ms = 1",
		"max_delay_ms = 2",
		"",
	}, "\n"))
	return path
}

func fixtureAgentRuntime(t *testing.T, configPath string) *Runtime {
	t.Helper()
	streams, _, _ := harnessStreams("")
	runtime, err := NewRuntime(context.Background(), Launch{
		Mode: "agent", Transport: "rdpvc", ConfigPath: configPath, BuildID: testBuildID,
	}, streams)
	if err != nil {
		t.Fatalf("composing the agent runtime: %v", err)
	}
	t.Cleanup(func() {
		if err := runtime.Close(context.Background()); err != nil {
			t.Errorf("close: %v", err)
		}
	})
	return runtime
}

// waitHello blocks until the served session wrote its first frame.
func waitHello(t *testing.T, channel *fixtureChannel) {
	t.Helper()
	select {
	case <-channel.hello:
	case <-time.After(5 * time.Second):
		t.Fatal("the served session never wrote its hello frame")
	}
}

func TestFixtureAgentRejectsModeAndBuildBeforeOpening(t *testing.T) {
	rdp.FixtureAgentSetOpener(nil)
	t.Cleanup(func() { rdp.FixtureAgentSetOpener(nil) })
	good := fixtureAgentConfig(t, 2)
	for _, tc := range []struct {
		name   string
		launch Launch
	}{
		{"serve rdpvc", Launch{Mode: "serve", Transport: "rdpvc", ConfigPath: good, BuildID: testBuildID}},
		{"agent rdpvc without build", Launch{Mode: "agent", Transport: "rdpvc", ConfigPath: good}},
		{"agent rdpvc malformed build", Launch{Mode: "agent", Transport: "rdpvc", ConfigPath: good, BuildID: "zz"}},
		{"agent stdio with build", Launch{Mode: "agent", Transport: "stdio", ConfigPath: good, BuildID: testBuildID}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			streams, _, _ := harnessStreams("")
			if runtime, err := NewRuntime(context.Background(), tc.launch, streams); err == nil {
				_ = runtime.Close(context.Background())
				t.Fatal("the weak launch was accepted")
			}
			if opens := rdp.FixtureAgentOpenCount(); opens != 0 {
				t.Fatalf("a rejected launch opened %d channel(s)", opens)
			}
		})
	}

	code, _, stderr := runMain(t, context.Background(), []string{
		"serve", "-transport", "rdpvc", "-config", good, "-build", testBuildID,
	}, "")
	if code != 2 {
		t.Fatalf("Main exit = %d, want 2 (stderr %q)", code, stderr)
	}
	if opens := rdp.FixtureAgentOpenCount(); opens != 0 {
		t.Fatalf("the rejected CLI launch opened %d channel(s)", opens)
	}
}

func TestFixtureAgentCancellationUnblocksClosesAndJoins(t *testing.T) {
	channel := newFixtureChannel()
	var names []string
	rdp.FixtureAgentSetOpener(func(name string) (io.ReadWriteCloser, error) {
		names = append(names, name)
		return channel, nil
	})
	t.Cleanup(func() { rdp.FixtureAgentSetOpener(nil) })

	runtime := fixtureAgentRuntime(t, fixtureAgentConfig(t, 2))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runtime.Run(ctx) }()
	waitHello(t, channel)

	cancel()
	select {
	case runErr := <-done:
		if runErr != nil {
			t.Fatalf("cancelled agent run returned %v", runErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancellation did not unblock and join the served session")
	}
	if closes := channel.closeCount(); closes != 1 {
		t.Fatalf("channel closed %d time(s), want exactly 1", closes)
	}
	if len(names) != 1 || names[0] == "" {
		t.Fatalf("opener saw %v, want one named channel", names)
	}
	if opens := rdp.FixtureAgentOpenCount(); opens != 1 {
		t.Fatalf("opens = %d, want 1", opens)
	}
}

func TestFixtureAgentCloseErrorPropagates(t *testing.T) {
	sentinel := errors.New("fixture channel close failed")
	channel := newFixtureChannel()
	channel.closeErr = sentinel
	rdp.FixtureAgentSetOpener(func(string) (io.ReadWriteCloser, error) { return channel, nil })
	t.Cleanup(func() { rdp.FixtureAgentSetOpener(nil) })

	runtime := fixtureAgentRuntime(t, fixtureAgentConfig(t, 2))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runtime.Run(ctx) }()
	waitHello(t, channel)
	cancel()
	select {
	case runErr := <-done:
		if !errors.Is(runErr, sentinel) {
			t.Fatalf("run error = %v, want the channel close failure", runErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the served session did not join after cancellation")
	}
}

func TestFixtureAgentExhaustsTheConfiguredPolicy(t *testing.T) {
	openErr := errors.New("fixture open failed")
	var names []string
	rdp.FixtureAgentSetOpener(func(name string) (io.ReadWriteCloser, error) {
		names = append(names, name)
		return nil, openErr
	})
	t.Cleanup(func() { rdp.FixtureAgentSetOpener(nil) })

	runtime := fixtureAgentRuntime(t, fixtureAgentConfig(t, 2))
	runErr := runtime.Run(context.Background())
	if runErr == nil {
		t.Fatal("the exhausted opener policy reported success")
	}
	if !errors.Is(runErr, openErr) {
		t.Fatalf("run error = %v, want the opener failure", runErr)
	}
	if !strings.Contains(runErr.Error(), "3 attempt(s) failed") {
		t.Fatalf("run error = %v, want one initial attempt plus two retries", runErr)
	}
	if opens := rdp.FixtureAgentOpenCount(); opens != 3 {
		t.Fatalf("opens = %d, want 3", opens)
	}
	if len(names) != 3 || names[0] != names[1] || names[1] != names[2] {
		t.Fatalf("opener names = %v, want one stable channel name", names)
	}
}

func TestFixtureAgentReconnectOpensAFreshSession(t *testing.T) {
	openErr := errors.New("fixture open failed once")
	channel := newFixtureChannel()
	attempts := 0
	rdp.FixtureAgentSetOpener(func(string) (io.ReadWriteCloser, error) {
		attempts++
		if attempts == 1 {
			return nil, openErr
		}
		return channel, nil
	})
	t.Cleanup(func() { rdp.FixtureAgentSetOpener(nil) })

	runtime := fixtureAgentRuntime(t, fixtureAgentConfig(t, 2))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runtime.Run(ctx) }()
	waitHello(t, channel)
	cancel()
	select {
	case runErr := <-done:
		if runErr != nil {
			t.Fatalf("reconnected run returned %v", runErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the reconnected session did not join")
	}
	if opens := rdp.FixtureAgentOpenCount(); opens != 2 {
		t.Fatalf("opens = %d, want one failed attempt plus one reconnect", opens)
	}
	writes := channel.written()
	if got := bytes.Count(writes, []byte(`"kind":"hello"`)); got != 1 {
		t.Fatalf("the reconnected channel carried %d hello frames, want exactly 1: %q", got, writes)
	}
	if _, err := resendProbe(writes); err != nil {
		t.Fatalf("unsolicited bytes after the hello: %v", err)
	}
}

// resendProbe reports whether the recorded stream is exactly one framed hello
// message, so a reconnect cannot silently replay an earlier session's frames.
func resendProbe(writes []byte) (int, error) {
	if len(writes) < 4 {
		return 0, errors.New("no framed message")
	}
	size := int(binary.LittleEndian.Uint32(writes[:4]))
	if size != len(writes)-4 {
		return 0, errors.New("trailing bytes after the single framed message")
	}
	return size, nil
}

func TestFixtureAgentCoveredSessionIsNotReplayed(t *testing.T) {
	channel := newFixtureChannel()
	channel.eof = true
	channel.script(fixtureByeFrame())
	opens := 0
	rdp.FixtureAgentSetOpener(func(string) (io.ReadWriteCloser, error) {
		opens++
		return channel, nil
	})
	t.Cleanup(func() { rdp.FixtureAgentSetOpener(nil) })

	runtime := fixtureAgentRuntime(t, fixtureAgentConfig(t, 2))
	if err := runtime.Run(context.Background()); err != nil {
		t.Fatalf("a retired session returned %v", err)
	}
	if opens != 1 {
		t.Fatalf("opens = %d, want exactly one served session with no replay", opens)
	}
	if closes := channel.closeCount(); closes != 1 {
		t.Fatalf("channel closed %d time(s), want exactly 1", closes)
	}
	if got := bytes.Count(channel.written(), []byte(`"kind":"hello"`)); got != 1 {
		t.Fatalf("the served channel carried %d hello frames, want exactly 1", got)
	}
}

func TestFixtureAgentFailingSessionIsNotRetried(t *testing.T) {
	channel := newFixtureChannel()
	channel.eof = true
	opens := 0
	rdp.FixtureAgentSetOpener(func(string) (io.ReadWriteCloser, error) {
		opens++
		return channel, nil
	})
	t.Cleanup(func() { rdp.FixtureAgentSetOpener(nil) })

	runtime := fixtureAgentRuntime(t, fixtureAgentConfig(t, 2))
	runErr := runtime.Run(context.Background())
	if runErr == nil {
		t.Fatal("a failed served session reported success")
	}
	if !strings.Contains(runErr.Error(), "reading from the controller") {
		t.Fatalf("run error = %v, want the transport read failure", runErr)
	}
	if opens != 1 {
		t.Fatalf("opens = %d, want exactly one attempt (no replay after a covered session)", opens)
	}
}
