package rdp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
)

// errAgentUnsupportedPlatform is permanent: the production opener returns it
// on every OS without a native WTS virtual channel. RunAgentChannel must not
// retry it.
var errAgentUnsupportedPlatform = errors.New("the rdpvc transport needs a Windows RDP session")

const (
	defaultAgentRetryInterval = 500 * time.Millisecond
	agentChannelCloseWait     = 5 * time.Second
)

// validateAgent checks the service mode and the expected 16-hex build before
// any channel is opened or read.
func (s *Service) validateAgent(expectedBuild string) error {
	if s.opts.Mode != contract.ProcessMode("agent") {
		return fmt.Errorf("rdp agent channel: this service is in %q mode, not agent mode", s.opts.Mode)
	}
	if !validBuildID(expectedBuild) {
		return fmt.Errorf("rdp agent channel: expected build must be %d hex characters", buildIDBytes*2)
	}
	return s.ready()
}

// RunAgentChannel is the production agent/rdpvc entrypoint used by W11. It
// validates mode and build before opening, then opens the native WTS channel
// through the private per-instance opener. Establishment is bounded by the
// existing RDP connect/retry policy: one initial attempt plus configured
// additional retries, a per-attempt open deadline and capped backoff. There is
// no independent orphan timer and no new knob.
func (s *Service) RunAgentChannel(ctx context.Context, expectedBuild string) error {
	ctx, release := s.bindLife(ctx)
	defer release()
	if err := s.validateAgent(expectedBuild); err != nil {
		return err
	}
	if s.openAgent == nil {
		return errors.New("rdp agent channel: no native opener is configured")
	}
	retry := s.opts.Limits.RDP.Retry
	attempts := 1 + int(retry.Retries)
	if attempts < 1 {
		attempts = 1
	}
	delay := retry.InitialDelay
	if delay <= 0 {
		delay = defaultAgentRetryInterval
	}
	maxDelay := retry.MaxDelay
	if maxDelay <= 0 {
		maxDelay = 5 * time.Second
	}
	openTimeout := s.opts.Limits.RDP.ConnectTimeout
	var last error
	for attempt := 0; attempt < attempts; attempt++ {
		if ctx.Err() != nil {
			return nil
		}
		ch, err := s.openAgentBounded(ctx, openTimeout)
		if err == nil {
			return s.ServeAgentChannel(ctx, ch, expectedBuild)
		}
		if errors.Is(err, errAgentUnsupportedPlatform) {
			return fmt.Errorf("rdp agent channel: %w", err)
		}
		last = err
		if ctx.Err() != nil {
			return nil
		}
		if attempt+1 == attempts {
			break
		}
		wait := delay + s.deps.Jitter(delay)
		if wait < 0 {
			wait = 0
		}
		timer := s.deps.Clock.NewTimer(wait)
		select {
		case <-timer.C():
		case <-ctx.Done():
			timer.Stop()
			return nil
		}
		delay *= 2
		if delay > maxDelay {
			delay = maxDelay
		}
	}
	return fmt.Errorf("rdp agent channel: %d attempt(s) failed: %w", attempts, last)
}

// agentOpenAttempt is one native-open handoff. Exactly one side owns the
// channel: either the caller claims it, or the opener goroutine closes it
// because the attempt was abandoned. The opener goroutine is registered with
// Close, so a channel that arrives after the deadline is always closed before
// Close can return.
type agentOpenAttempt struct {
	mu        sync.Mutex
	claimed   bool
	completed bool
	channel   io.ReadWriteCloser
	err       error
	done      chan struct{}
}

func newAgentOpenAttempt() *agentOpenAttempt {
	return &agentOpenAttempt{done: make(chan struct{})}
}

// complete publishes the opener result and closes the channel when the caller
// already abandoned the attempt.
func (a *agentOpenAttempt) complete(channel io.ReadWriteCloser, err error) {
	a.mu.Lock()
	a.completed = true
	a.channel, a.err = channel, err
	claimed := a.claimed
	a.mu.Unlock()
	close(a.done)
	if claimed && channel != nil {
		if cerr := channel.Close(); cerr != nil {
			logf("closing a late agent channel: %v", cerr)
		}
	}
}

// claim transfers ownership to the caller. completed reports whether the opener
// had already finished; when false, the opener keeps ownership and closes any
// channel it later produces.
func (a *agentOpenAttempt) claim() (channel io.ReadWriteCloser, err error, completed bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.claimed = true
	if !a.completed {
		return nil, nil, false
	}
	return a.channel, a.err, true
}

// openAgentBounded runs one native open under the configured connect deadline.
// If the opener finishes after the deadline, the attempt is abandoned and the
// opener goroutine owns and closes the late channel; Service.Close joins that
// goroutine through openWG.
func (s *Service) openAgentBounded(ctx context.Context, timeout time.Duration) (io.ReadWriteCloser, error) {
	if !s.trackAgentOpen() {
		return nil, errors.New("rdp agent channel: the service is closed")
	}
	attempt := newAgentOpenAttempt()
	go func() {
		defer s.openWG.Done()
		channel, err := s.openAgent(agentChannelName)
		attempt.complete(channel, err)
	}()
	var timeoutC <-chan time.Time
	if timeout > 0 {
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		timeoutC = timer.C
	}
	select {
	case <-attempt.done:
		channel, err, _ := attempt.claim()
		if err != nil {
			if channel != nil {
				// An opener that reports failure must clean up partial handles;
				// close defensively so a broken adapter cannot leak one.
				return nil, errors.Join(err, channel.Close())
			}
			return nil, err
		}
		if channel == nil {
			return nil, errors.New("rdp agent channel: the native opener returned no channel")
		}
		return channel, nil
	case <-timeoutC:
		closeLateAgentOpen(attempt)
		return nil, fmt.Errorf("rdp agent channel: opening the native channel timed out after %s", timeout)
	case <-ctx.Done():
		closeLateAgentOpen(attempt)
		return nil, ctx.Err()
	}
}

// closeLateAgentOpen abandons the attempt. A channel that completed in the same
// instant is closed here; one that completes later is closed by its opener
// goroutine before openWG releases.
func closeLateAgentOpen(attempt *agentOpenAttempt) {
	if channel, _, completed := attempt.claim(); completed && channel != nil {
		if err := channel.Close(); err != nil {
			logf("closing a late agent channel: %v", err)
		}
	}
}

// ServeAgentChannel serves one supplied stream. The Service takes ownership of
// every non-nil channel, including after validation or cancellation failure,
// and closes it to unblock pending I/O before joining the protocol workers.
func (s *Service) ServeAgentChannel(ctx context.Context, channel io.ReadWriteCloser, expectedBuild string) error {
	if channel == nil {
		return errors.New("rdp agent channel: a non-nil channel is required")
	}
	ctx, release := s.bindLife(ctx)
	defer release()
	if !s.trackAgentServe() {
		return errors.Join(errors.New("rdp: service is closed"), channel.Close())
	}
	defer s.agentWG.Done()
	if err := s.validateAgent(expectedBuild); err != nil {
		return errors.Join(err, channel.Close())
	}
	ep, err := s.newAgentEndpoint()
	if err != nil {
		return errors.Join(err, channel.Close())
	}

	sessionCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		closeOnce sync.Once
		closeErr  error
	)
	closeChannel := func() {
		closeOnce.Do(func() { closeErr = channel.Close() })
	}

	// Closing the stream is the unblock mechanism for a pending Read. The
	// watcher exists for the whole session, so cancellation never depends on
	// the protocol loop noticing it first.
	watcherDone := make(chan struct{})
	go func() {
		defer close(watcherDone)
		<-sessionCtx.Done()
		closeChannel()
	}()

	serveErr := serveRPC(sessionCtx, channel, expectedBuild, ep)
	cancel()
	select {
	case <-watcherDone:
	case <-time.After(agentChannelCloseWait):
	}
	closeChannel()

	if errors.Is(serveErr, errAgentRetired) {
		serveErr = nil
	}
	// A caller/process cancel is the primary outcome; the derivative read or
	// write failure caused by our own unblocking close is not an error to
	// report, but a close/cleanup failure still is.
	if ctx.Err() != nil {
		serveErr = nil
	}
	return errors.Join(serveErr, closeErr)
}

// newAgentEndpoint creates the private local endpoint that executes agent-side
// calls. Its task registry and element store are per served channel.
func (s *Service) newAgentEndpoint() (*endpoint, error) {
	id, err := s.newPublicID()
	if err != nil {
		return nil, err
	}
	generation := s.opts.Generation
	if generation == "" {
		generation = contract.Generation("agent")
	}
	binding := contract.Binding{
		Owner:           contract.Owner{Principal: contract.PrincipalID("agent"), ServerGeneration: generation},
		ConnectionID:    contract.ConnectionID(id),
		AgentGeneration: generation,
	}
	ep := &endpoint{
		svc:      s,
		binding:  binding,
		public:   publicBinding(binding),
		mode:     modeAgent,
		elements: &elementStore{},
	}
	ep.manager = s.newManager(binding, nil)
	return ep, nil
}

// openNativeAgentChannel is the production opener seam. Each platform file
// supplies the real adapter or a permanent unsupported error.
func openNativeAgentChannel(name string) (io.ReadWriteCloser, error) {
	return openAgentChannel(name)
}
