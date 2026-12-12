package mcpserver

import (
	"context"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// progressInterval is the minimum spacing between two progress notifications
// for one request. Faster updates are coalesced into the next allowed notice.
const progressInterval = 250 * time.Millisecond

// progressSend delivers one progress notification for one request token.
type progressSend func(token any, progress, total float64, message string) error

// progressTracker owns request-scoped progress. It never starts a goroutine,
// never outlives the response and never sends without a request token. Early
// launch progress therefore stops at the response while admitted backend work
// continues independently.
type progressTracker struct {
	mu       sync.Mutex
	now      func() time.Time
	send     progressSend
	interval time.Duration

	token     any
	active    bool
	finished  bool
	sent      bool
	lastValue float64
	lastSent  time.Time
	pending   *progressNotice
}

type progressNotice struct {
	value   float64
	message string
}

// requestProgress builds the tracker for one call. A call without a
// request-_meta progress token produces an inert tracker that never notifies.
func requestProgress(ctx context.Context, req *mcp.CallToolRequest) *progressTracker {
	tracker := &progressTracker{now: time.Now, interval: progressInterval}
	if req == nil || req.Params == nil || req.Session == nil {
		return tracker
	}
	token := req.Params.GetProgressToken()
	if token == nil {
		return tracker
	}
	session := req.Session
	tracker.token = token
	tracker.active = true
	tracker.send = func(token any, progress, total float64, message string) error {
		return session.NotifyProgress(ctx, &mcp.ProgressNotificationParams{
			ProgressToken: token,
			Progress:      progress,
			Total:         total,
			Message:       message,
		})
	}
	return tracker
}

// newProgressTracker builds a tracker with an injectable clock and sender for
// tests. It applies the same rules as requestProgress.
func newProgressTracker(now func() time.Time, send progressSend) *progressTracker {
	if now == nil {
		now = time.Now
	}
	return &progressTracker{now: now, interval: progressInterval, send: send, active: send != nil}
}

// setToken activates a tracker for a request token.
func (p *progressTracker) setToken(token any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.token = token
	p.sent = false
	p.finished = false
	p.lastValue = 0
	p.lastSent = time.Time{}
	p.pending = nil
	if token != nil && p.send != nil {
		p.active = true
	}
}

// Advance reports monotonically increasing progress. A notification that would
// arrive sooner than the coalescing interval is deferred, not dropped; the
// newest deferred value is flushed by Finish. Values that do not exceed the
// last value are ignored so the sequence can never move backwards.
func (p *progressTracker) Advance(value float64, message string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.active || p.finished || p.token == nil {
		return
	}
	if value <= p.lastValue {
		if p.pending != nil && value == p.pending.value {
			p.pending.message = message
		}
		return
	}
	now := p.now()
	if p.sent && now.Sub(p.lastSent) < p.interval {
		if p.pending == nil || value >= p.pending.value {
			p.pending = &progressNotice{value: value, message: message}
		}
		return
	}
	p.emitLocked(now, value, message)
}

// Finish ends request progress with the response. It flushes the newest
// deferred value as the single final notification (progress 1 of total 1) and
// then stays silent forever. It never blocks on and never cancels admitted
// backend work.
func (p *progressTracker) Finish() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.active || p.finished || p.token == nil {
		p.finished = true
		return
	}
	p.finished = true
	if p.lastValue < 1 {
		p.emitLocked(p.now(), 1, "")
	}
	p.pending = nil
}

func (p *progressTracker) emitLocked(now time.Time, value float64, message string) {
	if p.send == nil {
		return
	}
	if err := p.send(p.token, value, 1, message); err != nil {
		return
	}
	p.sent = true
	p.lastValue = value
	p.lastSent = now
}
