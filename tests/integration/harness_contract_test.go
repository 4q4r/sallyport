//go:build acceptance

package integration

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// fakeJobSession serves one fixed ssh_job_status projection over an in-memory
// MCP transport, so the poll contract is exercised without a live target. polls
// counts the status calls a caller made.
func fakeJobSession(t *testing.T, projection map[string]any, polls *int64) *stdioSession {
	t.Helper()
	ctx := context.Background()
	server := mcp.NewServer(&mcp.Implementation{Name: "acceptance-fake", Version: "w12"}, nil)
	server.AddTool(&mcp.Tool{
		Name:        "ssh_job_status",
		InputSchema: map[string]any{"type": "object"},
	}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		if polls != nil {
			atomic.AddInt64(polls, 1)
		}
		return &mcp.CallToolResult{StructuredContent: projection}, nil
	})
	serverTransport, clientTransport := mcp.NewInMemoryTransports()
	serverSession, err := server.Connect(ctx, serverTransport, nil)
	if err != nil {
		t.Fatalf("connecting the fake job server: %v", err)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "acceptance", Version: "w12"}, nil)
	clientSession, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatalf("connecting the fake job client: %v", err)
	}
	t.Cleanup(func() {
		_ = clientSession.Close()
		_ = serverSession.Close()
	})
	return &stdioSession{session: clientSession}
}

// TestJobTerminalDeclarationIsClosed pins the accepted declaration vocabulary:
// every terminal state the job protocol reports is accepted, and any other
// declaration is rejected with a message that names both the declaration and
// the accepted set.
func TestJobTerminalDeclarationIsClosed(t *testing.T) {
	accepted := []jobTerminal{"completed", "failed", "cancelled", "interrupted", "unknown"}
	for _, want := range accepted {
		if err := validateJobTerminal(want); err != nil {
			t.Fatalf("accepted terminal state %q was rejected: %v", want, err)
		}
	}
	rejected := []jobTerminal{"", "running", "Completed", "completed ", "complete", "finishing", "timeout"}
	for _, want := range rejected {
		err := validateJobTerminal(want)
		if err == nil {
			t.Fatalf("declared state %q was accepted, want an out-of-vocabulary rejection", want)
		}
		message := err.Error()
		if !strings.Contains(message, fmt.Sprintf("%q", string(want))) {
			t.Fatalf("the rejection of %q does not name the declaration: %v", want, err)
		}
		for _, state := range accepted {
			if !strings.Contains(message, string(state)) {
				t.Fatalf("the rejection of %q does not name the accepted state %q: %v", want, state, err)
			}
		}
	}
}

// TestAwaitJobRejectsDeclarationBeforePolling proves an out-of-vocabulary
// declaration fails before the first status call instead of surfacing as a
// timeout that names a state no job can reach.
func TestAwaitJobRejectsDeclarationBeforePolling(t *testing.T) {
	var polls int64
	session := fakeJobSession(t, map[string]any{"state": "completed"}, &polls)
	_, err := awaitJob(context.Background(), session, "job-declared", jobTerminal("completed-soon"), time.Second)
	if err == nil {
		t.Fatal("awaitJob accepted an out-of-vocabulary declaration")
	}
	if message := err.Error(); !strings.Contains(message, `"completed-soon"`) || !strings.Contains(message, "accepted vocabulary") {
		t.Fatalf("the declaration rejection does not name the value and the vocabulary: %v", err)
	}
	if got := atomic.LoadInt64(&polls); got != 0 {
		t.Fatalf("awaitJob polled the job %d times before rejecting the declaration, want zero", got)
	}
}

// TestAwaitJobTimeoutCarriesTheLastObservedState pins the timeout diagnostic:
// the last observed state, fault, exit code, signal and stream detail are
// printed for every observed state, including one outside the accepted
// vocabulary.
func TestAwaitJobTimeoutCarriesTheLastObservedState(t *testing.T) {
	for _, state := range []string{"running", "finishing"} {
		t.Run(state, func(t *testing.T) {
			projection := map[string]any{
				"state":     state,
				"fault":     map[string]any{"code": "connection_lost"},
				"exit_code": nil,
				"signal":    "SIGKILL",
			}
			session := fakeJobSession(t, projection, nil)
			_, err := awaitJob(context.Background(), session, "job-timeout", jobCompleted, 60*time.Millisecond)
			if err == nil {
				t.Fatalf("awaitJob returned success for a job that never reached completed")
			}
			message := err.Error()
			for _, want := range []string{
				"last_state=" + state,
				"fault=connection_lost",
				"exit_code=nil",
				"signal=SIGKILL",
				"stream not declared in the output projection",
			} {
				if !strings.Contains(message, want) {
					t.Fatalf("the timeout diagnostic does not carry %q: %v", want, err)
				}
			}
		})
	}
}

// TestAwaitJobRejectsUndeclaredTerminalEnd proves a terminal end the caller did
// not declare still fails with the full projection detail.
func TestAwaitJobRejectsUndeclaredTerminalEnd(t *testing.T) {
	projection := map[string]any{
		"state":     "failed",
		"fault":     map[string]any{"code": "connection_lost"},
		"exit_code": 3,
		"signal":    "",
	}
	session := fakeJobSession(t, projection, nil)
	_, err := awaitJob(context.Background(), session, "job-failed", jobCompleted, time.Second)
	if err == nil {
		t.Fatal("awaitJob accepted a failed job for a completed declaration")
	}
	message := err.Error()
	for _, want := range []string{
		"ended as failed",
		"declared completed",
		"fault=connection_lost",
		"exit_code=3",
		"stream not declared in the output projection",
	} {
		if !strings.Contains(message, want) {
			t.Fatalf("the undeclared-end diagnostic does not carry %q: %v", want, err)
		}
	}
}

// TestLivePreviewWindowsAreDisjoint pins the diagnostic window layout: every
// window stays inside the stream, no two windows share a byte, the head starts
// at zero and the last window ends at the stream end.
func TestLivePreviewWindowsAreDisjoint(t *testing.T) {
	lengths := []int{1, 199, 200, 201, 250, 300, 399, 400, 599, 600, 601, 602, 1000, 1 << 20}
	for _, length := range lengths {
		windows := livePreviewWindows(length)
		if len(windows) == 0 {
			t.Fatalf("length %d: no window was selected", length)
		}
		if windows[0].Start != 0 {
			t.Fatalf("length %d: the first window starts at %d, want 0", length, windows[0].Start)
		}
		if last := windows[len(windows)-1]; last.End != length {
			t.Fatalf("length %d: the last window ends at %d, want %d", length, last.End, length)
		}
		previous := 0
		for index, window := range windows {
			if window.Start < previous {
				t.Fatalf("length %d: window %d (%s) starts at %d, before the previous window ends at %d",
					length, index, window.Label, window.Start, previous)
			}
			if window.Start >= window.End || window.End > length {
				t.Fatalf("length %d: window %d (%s) is %d..%d, outside the stream", length, index, window.Label, window.Start, window.End)
			}
			if index == 0 && window.End > livePreviewWindow {
				t.Fatalf("length %d: the head window is %d bytes, over the %d-byte window", length, window.End, livePreviewWindow)
			}
			previous = window.End
		}
	}
	layout := map[int][]int{
		100:  {100},
		200:  {200},
		201:  {200, 1},
		300:  {200, 100},
		399:  {200, 199},
		400:  {200, 200},
		599:  {200, 200},
		600:  {200, 200, 200},
		601:  {200, 200, 200},
		1000: {200, 200, 200},
	}
	for length, want := range layout {
		windows := livePreviewWindows(length)
		if len(windows) != len(want) {
			t.Fatalf("length %d: selected %d windows, want %d", length, len(windows), len(want))
		}
		for index, size := range want {
			if got := windows[index].End - windows[index].Start; got != size {
				t.Fatalf("length %d: window %d is %d bytes, want %d", length, index, got, size)
			}
		}
	}
}

// TestLivePreviewFormatMatchesWindows proves the formatter prints exactly the
// selected windows: every window label, size and excerpt is present, and a
// short stream keeps the whole-stream form.
func TestLivePreviewFormatMatchesWindows(t *testing.T) {
	for _, length := range []int{0, 1, 200, 201, 300, 599, 600, 601, 1000} {
		data := make([]byte, length)
		for index := range data {
			data[index] = byte('a' + index%26)
		}
		got := livePreviewFormat(data, true, "")
		if length == 0 {
			if got != "empty" {
				t.Fatalf("length 0: format = %q, want empty", got)
			}
			continue
		}
		if length <= livePreviewWindow {
			want := fmt.Sprintf("%d bytes %q", length, data)
			if got != want {
				t.Fatalf("length %d: format = %q, want %q", length, got, want)
			}
			continue
		}
		for _, window := range livePreviewWindows(length) {
			want := fmt.Sprintf("%s %d %q",
				window.Label, window.End-window.Start, data[window.Start:window.End])
			if !strings.Contains(got, want) {
				t.Fatalf("length %d: format %q does not carry window %q", length, got, want)
			}
		}
	}
}
