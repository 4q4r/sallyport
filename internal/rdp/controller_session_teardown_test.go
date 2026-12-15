package rdp

import (
	"bytes"
	"context"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
)

// recordedReads keeps every byte the agent side read, so a test observes the
// exact frames the controller sent before it closed the transport.
type recordedReads struct {
	net.Conn

	mu   sync.Mutex
	read []byte
}

func (c *recordedReads) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	c.read = append(c.read, p[:n]...)
	c.mu.Unlock()
	return n, err
}

// sent decodes the frames the agent read into their legacy and v1 kinds.
func (c *recordedReads) sent(t *testing.T) (legacy []rpcKind, v1 []wireKind) {
	t.Helper()
	c.mu.Lock()
	raw := bytes.Clone(c.read)
	c.mu.Unlock()
	return decodedFrameKinds(t, raw)
}

// decodedFrameKinds splits framed bytes into their legacy and v1 kinds.
func decodedFrameKinds(t *testing.T, raw []byte) (legacy []rpcKind, v1 []wireKind) {
	t.Helper()
	var frames frameBodies
	bodies, err := frames.push(raw)
	if err != nil {
		t.Fatalf("decoding framed bytes: %v", err)
	}
	for _, body := range bodies {
		versioned, classErr := wireBodyVersion(body)
		if classErr != nil {
			t.Fatalf("classifying a frame: %v", classErr)
		}
		if versioned {
			msg, decodeErr := decodeWireBody(body)
			if decodeErr != nil {
				t.Fatalf("decoding a v1 frame: %v", decodeErr)
			}
			v1 = append(v1, msg.Kind)
			continue
		}
		msg, decodeErr := decodeLegacyBody(body)
		if decodeErr != nil {
			t.Fatalf("decoding a legacy frame: %v", decodeErr)
		}
		legacy = append(legacy, msg.Kind)
	}
	return legacy, v1
}

type teardownHarness struct {
	link       *agentLink
	conn       *agentConn
	controller net.Conn
	agent      *recordedReads
	agentDone  chan struct{}
	agentErr   error
	readerDone chan struct{}
}

// startTeardownAgent serves a real agent over an in-memory channel: the
// production ServeAgentChannel on one end, and the controller's DVC handler on
// the other, driven exactly as the RDP client drives it.
func startTeardownAgent(t *testing.T) *teardownHarness {
	t.Helper()
	svc := agentService(t, contract.ProcessMode("agent"), 0)
	controller, agent := net.Pipe()
	h := &teardownHarness{
		link:       newAgentLink(testBuild, nil),
		controller: controller,
		agent:      &recordedReads{Conn: agent},
		agentDone:  make(chan struct{}),
		readerDone: make(chan struct{}),
	}
	h.conn = h.link.NewChannelHandler().(*agentConn)
	h.conn.SetSendFunc(func(frame []byte) {
		_, _ = controller.Write(frame)
	})
	go func() {
		defer close(h.agentDone)
		h.agentErr = svc.ServeAgentChannel(context.Background(), h.agent, testBuild)
	}()
	go func() {
		defer close(h.readerDone)
		buf := make([]byte, 64<<10)
		for {
			n, err := controller.Read(buf)
			if err != nil {
				h.conn.OnChannelClosed()
				return
			}
			h.conn.Process(bytes.Clone(buf[:n]))
		}
	}()
	t.Cleanup(func() {
		_ = controller.Close()
		select {
		case <-h.readerDone:
		case <-time.After(2 * time.Second):
			t.Error("the controller reader did not stop")
		}
		select {
		case <-h.agentDone:
		case <-time.After(2 * time.Second):
			t.Error("the served agent did not stop")
		}
	})
	return h
}

// waitAgent waits for the served agent loop to end and returns its outcome.
func (h *teardownHarness) waitAgent(t *testing.T, timeout time.Duration) error {
	t.Helper()
	select {
	case <-h.agentDone:
		return h.agentErr
	case <-time.After(timeout):
		t.Fatal("stop did not retire the in-session agent")
		return nil
	}
}

// A graceful controller close must retire a v1 agent with the protocol bye
// while its channel is still open, so the agent ends cleanly instead of seeing
// a transport error.
func TestStopRetiresAV1AgentWithABye(t *testing.T) {
	h := startTeardownAgent(t)
	conn, err := h.link.wait(context.Background(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ensureWire(2*time.Second, "gen-1", 8); err != nil {
		t.Fatalf("probing the v1 session: %v", err)
	}

	sess := &rdpSession{agentChannel: h.link}
	sess.stop()

	if err := h.waitAgent(t, 2*time.Second); err != nil {
		t.Fatalf("the retired agent ended with %v, want nil", err)
	}
	if h.link.connection() != nil {
		t.Fatal("stop returned with the retired agent still attached")
	}
	legacy, v1 := h.agent.sent(t)
	if !slices.Contains(v1, wireBye) {
		t.Fatalf("frames the agent read = v1 %v, legacy %v; want a version-1 bye", v1, legacy)
	}
	if slices.Contains(legacy, rpcBye) {
		t.Fatalf("frames the agent read = v1 %v, legacy %v; a v1 session must not get a legacy bye", v1, legacy)
	}
}

// A legacy agent has no v1 session, so a graceful close must use the legacy
// bye frame instead and still end the agent loop cleanly.
func TestStopRetiresALegacyAgentWithABye(t *testing.T) {
	h := startTeardownAgent(t)
	if _, err := h.link.wait(context.Background(), 2*time.Second); err != nil {
		t.Fatal(err)
	}

	sess := &rdpSession{agentChannel: h.link}
	sess.stop()

	if err := h.waitAgent(t, 2*time.Second); err != nil {
		t.Fatalf("the retired agent ended with %v, want nil", err)
	}
	legacy, v1 := h.agent.sent(t)
	if !slices.Contains(legacy, rpcBye) {
		t.Fatalf("frames the agent read = legacy %v, v1 %v; want a legacy bye", legacy, v1)
	}
	if len(v1) != 0 {
		t.Fatalf("frames the agent read = v1 %v; a legacy session must stay legacy", v1)
	}
}

// With no agent attached there is nobody to retire: stop must close cleanly,
// send nothing and not sit in the detach wait.
func TestStopWithoutAnAttachedAgentSendsNothing(t *testing.T) {
	link := newAgentLink(testBuild, nil)
	conn := link.NewChannelHandler().(*agentConn)
	var mu sync.Mutex
	var frames [][]byte
	conn.SetSendFunc(func(frame []byte) {
		mu.Lock()
		frames = append(frames, bytes.Clone(frame))
		mu.Unlock()
	})

	sess := &rdpSession{agentChannel: link}
	start := time.Now()
	sess.stop()
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("stop waited %s with no agent attached", elapsed)
	}
	if link.connection() != nil {
		t.Fatal("the link gained a connection during teardown")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(frames) != 0 {
		t.Fatalf("stop sent %d frame(s) with no agent attached", len(frames))
	}
}

// stallSend reports the first frame it receives, then blocks like a transport
// write with no deadline. unblock releases it.
type stallSend struct {
	entered     chan struct{}
	release     chan struct{}
	enterOnce   sync.Once
	releaseOnce sync.Once
	frame       []byte
}

func newStallSend() *stallSend {
	return &stallSend{entered: make(chan struct{}), release: make(chan struct{})}
}

func (s *stallSend) send(frame []byte) {
	s.enterOnce.Do(func() {
		s.frame = bytes.Clone(frame)
		close(s.entered)
	})
	<-s.release
}

func (s *stallSend) unblock() {
	s.releaseOnce.Do(func() { close(s.release) })
}

// A stalled transport write must not hold stop(): the bye send shares the one
// retire budget with the detach wait, so the wait is skipped and teardown still
// reaches the close that unblocks the abandoned send.
func TestStopBoundsTheRetireSendWhenTheTransportStalls(t *testing.T) {
	for _, protocol := range []string{"legacy", "v1"} {
		t.Run(protocol, func(t *testing.T) {
			link := newAgentLink(testBuild, nil)
			conn := link.NewChannelHandler().(*agentConn)
			sink := newStallSend()
			conn.SetSendFunc(sink.send)
			if protocol == "v1" {
				conn.wire = newWireClient(agentFrameWriter{c: conn}, 1)
			}
			link.attach(conn, protocol)
			t.Cleanup(sink.unblock)

			sess := &rdpSession{agentChannel: link, retireWait: 100 * time.Millisecond}
			start := time.Now()
			done := make(chan struct{})
			go func() {
				defer close(done)
				sess.stop()
			}()
			select {
			case <-done:
			case <-time.After(time.Second):
				sink.unblock()
				<-done
				t.Fatal("stop did not return within 1s while the retire send was stalled")
			}
			if elapsed := time.Since(start); elapsed >= time.Second {
				t.Fatalf("stop took %s while the retire send was stalled", elapsed)
			}
			select {
			case <-sink.entered:
			case <-time.After(time.Second):
				t.Fatal("stop returned without attempting the bye")
			}
			legacy, v1 := decodedFrameKinds(t, sink.frame)
			if protocol == "v1" {
				if !slices.Contains(v1, wireBye) || slices.Contains(legacy, rpcBye) {
					t.Fatalf("frames the stalled send saw = v1 %v, legacy %v; want a version-1 bye", v1, legacy)
				}
				return
			}
			if !slices.Contains(legacy, rpcBye) || len(v1) != 0 {
				t.Fatalf("frames the stalled send saw = legacy %v, v1 %v; want a legacy bye", legacy, v1)
			}
		})
	}
}
