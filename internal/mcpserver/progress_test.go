package mcpserver

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type progressEvent struct {
	token   any
	value   float64
	total   float64
	message string
}

func TestProgressWithoutTokenStaysSilent(t *testing.T) {
	var events []progressEvent
	tracker := newProgressTracker(func() time.Time { return time.Unix(0, 0) }, func(token any, value, total float64, message string) error {
		events = append(events, progressEvent{token, value, total, message})
		return nil
	})
	tracker.setToken(nil)
	tracker.Advance(0.5, "half")
	tracker.Finish()
	if len(events) != 0 {
		t.Fatalf("tokenless request emitted %d progress notifications", len(events))
	}
}

func TestProgressCoalescesAndEndsAtResponse(t *testing.T) {
	now := time.Unix(0, 0)
	var events []progressEvent
	tracker := newProgressTracker(func() time.Time { return now }, func(token any, value, total float64, message string) error {
		events = append(events, progressEvent{token, value, total, message})
		return nil
	})
	tracker.setToken("tok-1")

	tracker.Advance(0.1, "start")
	now = now.Add(100 * time.Millisecond)
	tracker.Advance(0.2, "early")
	now = now.Add(100 * time.Millisecond)
	tracker.Advance(0.3, "later")
	now = now.Add(50 * time.Millisecond)
	tracker.Advance(0.4, "allowed")
	now = now.Add(20 * time.Millisecond)
	tracker.Advance(0.4, "duplicate")
	tracker.Advance(0.2, "backwards")
	tracker.Finish()

	if len(events) != 3 {
		t.Fatalf("emitted %d notifications, want 3: %#v", len(events), events)
	}
	wantValues := []float64{0.1, 0.4, 1}
	wantMessages := []string{"start", "allowed", ""}
	for i, event := range events {
		if event.token != "tok-1" {
			t.Fatalf("notification %d token is %#v, want tok-1", i, event.token)
		}
		if event.total != 1 {
			t.Fatalf("notification %d total is %v, want 1", i, event.total)
		}
		if event.value != wantValues[i] {
			t.Fatalf("notification %d progress is %v, want %v", i, event.value, wantValues[i])
		}
		if event.message != wantMessages[i] {
			t.Fatalf("notification %d message is %q, want %q", i, event.message, wantMessages[i])
		}
	}

	// After Finish the tracker is inert: no late notification can arrive.
	now = now.Add(time.Second)
	tracker.Advance(2, "late")
	tracker.Finish()
	if len(events) != 3 {
		t.Fatalf("post-response progress escaped: %#v", events)
	}
}

func TestProgressFlushesDeferredValueOnlyAtFinish(t *testing.T) {
	now := time.Unix(0, 0)
	var events []progressEvent
	tracker := newProgressTracker(func() time.Time { return now }, func(token any, value, total float64, message string) error {
		events = append(events, progressEvent{token, value, total, message})
		return nil
	})
	tracker.setToken(7)
	tracker.Advance(0.1, "first")
	now = now.Add(10 * time.Millisecond)
	tracker.Advance(0.7, "deferred")
	if len(events) != 1 {
		t.Fatalf("coalescing failed: %#v", events)
	}
	tracker.Finish()
	if len(events) != 2 {
		t.Fatalf("deferred value was dropped instead of flushed: %#v", events)
	}
	if events[1].value != 1 || events[1].total != 1 || events[1].token != 7 {
		t.Fatalf("finish notification is %#v, want progress 1 of 1 for token 7", events[1])
	}
}

func TestProgressSendFailureDoesNotFakeSuccess(t *testing.T) {
	now := time.Unix(0, 0)
	attempts := 0
	var events []progressEvent
	tracker := newProgressTracker(func() time.Time { return now }, func(token any, value, total float64, message string) error {
		attempts++
		if attempts == 1 {
			return errors.New("transport closed")
		}
		events = append(events, progressEvent{token, value, total, message})
		return nil
	})
	tracker.setToken("tok")
	tracker.Advance(0.2, "first")
	now = now.Add(time.Second)
	tracker.Advance(0.2, "retry")
	if len(events) != 1 || events[0].value != 0.2 {
		t.Fatalf("a failed notification was treated as sent: %#v", events)
	}
	tracker.Finish()
	if len(events) != 2 || events[1].value != 1 {
		t.Fatalf("finish after a failed send is wrong: %#v", events)
	}
}

func TestFinishDoesNotWaitForTheProducer(t *testing.T) {
	release := make(chan struct{})
	producerDone := make(chan struct{})
	go func() {
		defer close(producerDone)
		<-release
	}()
	var events []progressEvent
	tracker := newProgressTracker(func() time.Time { return time.Unix(0, 0) }, func(token any, value, total float64, message string) error {
		events = append(events, progressEvent{token, value, total, message})
		return nil
	})
	tracker.setToken("tok")
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		tracker.Finish()
	}()
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("Finish blocked on admitted producer work")
	}
	if len(events) != 1 || events[0].value != 1 {
		t.Fatalf("finish did not emit the terminal progress: %#v", events)
	}
	close(release)
	<-producerDone
}

func TestRequestProgressIgnoresMissingSession(t *testing.T) {
	tracker := requestProgress(context.Background(), nil)
	if tracker == nil {
		t.Fatal("request progress returned nil")
	}
	tracker.Advance(0.5, "no session")
	tracker.Finish()
}

func TestRequestProgressEchoesTokenOverTheWire(t *testing.T) {
	backend := &fakeBackend{t: t}
	server, err := NewServer(testOptions(), Dependencies{
		SSH: backend, RDP: rdpPort{backend}, Results: backend, CommandUploads: backend, Targets: backend,
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	serverTransport, clientTransport := mcp.NewInMemoryTransports()
	ctx := context.Background()
	if _, err := server.mcp.Connect(ctx, serverTransport, nil); err != nil {
		t.Fatalf("connect server: %v", err)
	}
	events := make(chan *mcp.ProgressNotificationParams, 4)
	client := mcp.NewClient(&mcp.Implementation{Name: "w9-progress", Version: "1"}, &mcp.ClientOptions{
		ProgressNotificationHandler: func(_ context.Context, req *mcp.ProgressNotificationClientRequest) {
			events <- req.Params
		},
	})
	session, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatalf("connect client: %v", err)
	}
	defer func() { _ = session.Close() }()

	result, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "rdp_snapshot",
		Meta:      mcp.Meta{"progressToken": "tok-wire-1"},
		Arguments: map[string]any{"connection_id": testHandle},
	})
	if err != nil {
		t.Fatalf("call tool: %v", err)
	}
	if result.IsError {
		t.Fatalf("tool reported an error: %#v", result.Content)
	}
	select {
	case params := <-events:
		if params.ProgressToken != "tok-wire-1" {
			t.Fatalf("progress token is %#v, want tok-wire-1", params.ProgressToken)
		}
		if params.Progress != 1 || params.Total != 1 {
			t.Fatalf("progress is %v of %v, want 1 of 1", params.Progress, params.Total)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no progress notification arrived")
	}

	// A second call without a token must not notify.
	if _, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "rdp_snapshot",
		Arguments: map[string]any{"connection_id": testHandle},
	}); err != nil {
		t.Fatalf("call tool without token: %v", err)
	}
	select {
	case params := <-events:
		t.Fatalf("tokenless call emitted progress: %#v", params)
	case <-time.After(250 * time.Millisecond):
	}
}
