package rdp

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
)

// blockedOpener is a native-opener fixture whose call blocks until the test
// releases it. The entry signal proves that one open attempt is really in
// flight, so a Close that returns is returning with a live opener and not with
// an attempt that already finished.
type blockedOpener struct {
	entered   chan struct{}
	release   chan struct{}
	enteredIn sync.Once
	released  sync.Once
	calls     atomic.Int32
	stream    io.ReadWriteCloser
}

func newBlockedOpener(stream io.ReadWriteCloser) *blockedOpener {
	return &blockedOpener{
		entered: make(chan struct{}),
		release: make(chan struct{}),
		stream:  stream,
	}
}

func (b *blockedOpener) open(string) (io.ReadWriteCloser, error) {
	b.calls.Add(1)
	b.enteredIn.Do(func() { close(b.entered) })
	<-b.release
	return b.stream, nil
}

// unblock releases the opener exactly once: a second close on the same channel
// would panic and hide the real failure.
func (b *blockedOpener) unblock() {
	b.released.Do(func() { close(b.release) })
}

// startBlockedOpen wires the fixture opener into one production open attempt
// and waits until the attempt is inside the opener.
func startBlockedOpen(t *testing.T, svc *Service, opener *blockedOpener) <-chan error {
	t.Helper()
	svc.openAgent = opener.open
	// The per-attempt deadline must outlive the test, so the only thing that
	// can end the attempt is the service close under test.
	svc.opts.Limits.RDP.ConnectTimeout = time.Minute
	done := make(chan error, 1)
	go func() { done <- svc.RunAgentChannel(context.Background(), testBuild) }()
	select {
	case <-opener.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("the native opener was never reached")
	}
	return done
}

// closeWithBudget calls Close under one caller budget and fails the test if the
// call outlives a test watchdog instead of its own context.
func closeWithBudget(t *testing.T, svc *Service, budget time.Duration) (time.Duration, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	start := time.Now()
	done := make(chan error, 1)
	go func() { done <- svc.Close(ctx) }()
	select {
	case err := <-done:
		return time.Since(start), err
	case <-time.After(5 * time.Second):
		t.Fatalf("Service.Close did not return within %s while its budget was %s", 5*time.Second, budget)
		return 0, nil
	}
}

// drainClose releases nothing itself; it proves the process-owned close runner
// finished after the test unblocked its opener, so no test leaves a join
// goroutine behind for the package cleanup.
func drainClose(t *testing.T, svc *Service) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := svc.Close(ctx); err != nil {
		t.Errorf("draining the close after releasing the opener: %v", err)
	}
}

// TestServiceCloseBoundsTheJoinOnAHungNativeOpener is the W11 P2 regression:
// one native open attempt whose adapter never returns must not keep
// Service.Close past the caller's deadline, and the reported error must name
// the unresolved opener instead of claiming a clean shutdown.
func TestServiceCloseBoundsTheJoinOnAHungNativeOpener(t *testing.T) {
	svc := agentService(t, contract.ProcessMode("agent"), 0)
	late := newFakeStream()
	opener := newBlockedOpener(late)
	run := startBlockedOpen(t, svc, opener)
	t.Cleanup(func() {
		opener.unblock()
		drainClose(t, svc)
	})

	elapsed, err := closeWithBudget(t, svc, 100*time.Millisecond)
	if err == nil {
		t.Fatalf("Close reported success after %s while the native opener was still blocked", elapsed)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Close error = %v, want the caller deadline", err)
	}
	if !strings.Contains(err.Error(), "native agent opener") {
		t.Fatalf("Close error = %v, want the unresolved native opener named", err)
	}
	if !strings.Contains(err.Error(), "unaccounted") {
		t.Fatalf("Close error = %v, want the unknown channel and handle effects", err)
	}
	if elapsed > time.Second {
		t.Fatalf("Close blocked for %s on a 100ms budget", elapsed)
	}

	// The synchronous part of the close must still have happened: a caller that
	// sees the deadline error must not be able to start new work.
	if err := svc.ready(); err == nil {
		t.Fatal("the service accepted work after a timed-out Close")
	}

	select {
	case err := <-run:
		if err != nil {
			t.Fatalf("the in-flight open attempt returned %v after Close", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the in-flight open attempt was not cancelled by Close")
	}

	// The opener has not returned yet, so nothing may have closed its future
	// channel: a fabricated cleanup would hide a leaked native handle.
	if got := late.closeCount(); got != 0 {
		t.Fatalf("the still-blocked opener's future channel was closed %d time(s) before it returned", got)
	}
}

// TestServiceCloseReturnsTheNormalResultWhenTheOpenerFinishesInBudget proves the
// bound only reports a timeout when the join is genuinely unresolved: an opener
// that returns while the close budget is live yields the normal result.
func TestServiceCloseReturnsTheNormalResultWhenTheOpenerFinishesInBudget(t *testing.T) {
	svc := agentService(t, contract.ProcessMode("agent"), 0)
	late := newFakeStream()
	opener := newBlockedOpener(late)
	run := startBlockedOpen(t, svc, opener)
	t.Cleanup(func() {
		opener.unblock()
		drainClose(t, svc)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	closed := make(chan error, 1)
	go func() { closed <- svc.Close(ctx) }()

	// Wait for the synchronous close transition before releasing the opener, so
	// the release happens with a live close budget and a service that can no
	// longer admit the returned channel as new work. Without this the opener
	// may win the race and the attempt legitimately serves instead of being
	// abandoned, which is not the case under test.
	deadline := time.Now().Add(2 * time.Second)
	for svc.ready() == nil {
		if time.Now().After(deadline) {
			t.Fatal("Close never marked the service closed")
		}
		time.Sleep(time.Millisecond)
	}
	// The clean result may only appear once the opener returned, never while it
	// is still blocked.
	select {
	case err := <-closed:
		t.Fatalf("Close returned before the opener finished: %v", err)
	default:
	}

	opener.unblock()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("Close = %v, want the normal result", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return after the opener finished inside its budget")
	}

	select {
	case err := <-run:
		// The abandoned attempt returns nil; when the opener won the claim race
		// the closed service rejects the channel instead of serving it. Both are
		// truthful, a served channel would mean the close lost ownership.
		if err != nil && !strings.Contains(err.Error(), "service is closed") {
			t.Fatalf("the open attempt returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the open attempt survived Close")
	}

	// The attempt was abandoned by the close cancellation, so the opener
	// goroutine owned the late channel and closed it exactly once before the
	// join released.
	if got := late.closeCount(); got != 1 {
		t.Fatalf("the late channel was closed %d time(s), want exactly 1", got)
	}
}

// TestServiceCloseLateOpenerReturnAfterATimedOutClose proves the contract for a
// return that happens after Close already reported a timeout: the reported
// result and the closed state stay untouched, nothing panics, and the late
// channel is closed exactly once.
func TestServiceCloseLateOpenerReturnAfterATimedOutClose(t *testing.T) {
	svc := agentService(t, contract.ProcessMode("agent"), 0)
	late := newFakeStream()
	opener := newBlockedOpener(late)
	run := startBlockedOpen(t, svc, opener)
	t.Cleanup(func() {
		opener.unblock()
		drainClose(t, svc)
	})

	_, first := closeWithBudget(t, svc, 100*time.Millisecond)
	if first == nil || !errors.Is(first, context.DeadlineExceeded) {
		t.Fatalf("first Close = %v, want the caller deadline", first)
	}
	select {
	case err := <-run:
		if err != nil {
			t.Fatalf("the open attempt returned %v after the timed-out Close", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the open attempt survived the timed-out Close")
	}

	// Only now does the native adapter return, after Close already reported the
	// unresolved join.
	opener.unblock()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := svc.Close(ctx); err != nil {
		t.Fatalf("closing again after the late opener return: %v", err)
	}

	if got := late.closeCount(); got != 1 {
		t.Fatalf("the late channel was closed %d time(s), want exactly 1", got)
	}
	// The returned value is immutable: the late return cannot rewrite what the
	// first caller already observed.
	if !errors.Is(first, context.DeadlineExceeded) {
		t.Fatalf("the late return rewrote the reported result: %v", first)
	}
	if err := svc.ready(); err == nil {
		t.Fatal("the late opener return reopened the closed service")
	}
	info, err := svc.Health(context.Background())
	if err != nil {
		t.Fatalf("health after the late return: %v", err)
	}
	if info.State != contract.State("closed") {
		t.Fatalf("state after the late return = %q, want closed", info.State)
	}
}
