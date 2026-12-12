package app

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestNewRuntimeValidatesItsInputs(t *testing.T) {
	good := newStdioConfig(t)
	streams := Streams{In: strings.NewReader(""), Out: io.Discard, Diagnostic: io.Discard}
	for _, tc := range []struct {
		name        string
		ctx         context.Context
		launch      Launch
		streams     Streams
		wantMessage string
	}{
		{
			name:        "nil lifecycle context",
			ctx:         nil,
			launch:      launchFor("serve", "stdio", good.path),
			streams:     streams,
			wantMessage: "lifecycle context",
		},
		{
			name:        "nil stdio streams",
			ctx:         context.Background(),
			launch:      launchFor("serve", "stdio", good.path),
			streams:     Streams{},
			wantMessage: "stdio streams",
		},
		{
			name:        "unknown process mode",
			ctx:         context.Background(),
			launch:      launchFor("daemon", "stdio", good.path),
			streams:     streams,
			wantMessage: "unknown process mode",
		},
		{
			name:        "unknown transport",
			ctx:         context.Background(),
			launch:      launchFor("serve", "carrier-pigeon", good.path),
			streams:     streams,
			wantMessage: "unknown transport",
		},
		{
			name:        "missing configuration path",
			ctx:         context.Background(),
			launch:      launchFor("serve", "stdio", ""),
			streams:     streams,
			wantMessage: "configuration path",
		},
		{
			name:        "serve with rdpvc",
			ctx:         context.Background(),
			launch:      launchFor("serve", "rdpvc", good.path),
			streams:     streams,
			wantMessage: "requires agent mode",
		},
		{
			name:        "rdpvc without a build",
			ctx:         context.Background(),
			launch:      launchFor("agent", "rdpvc", good.path),
			streams:     streams,
			wantMessage: "build identity",
		},
		{
			name:        "rdpvc with a malformed build",
			ctx:         context.Background(),
			launch:      Launch{Mode: "agent", Transport: "rdpvc", ConfigPath: good.path, BuildID: "zz"},
			streams:     streams,
			wantMessage: "build identity",
		},
		{
			name:        "build on a non-rdpvc transport",
			ctx:         context.Background(),
			launch:      Launch{Mode: "agent", Transport: "stdio", ConfigPath: good.path, BuildID: testBuildID},
			streams:     streams,
			wantMessage: "build identity",
		},
		{
			name:        "unreadable configuration",
			ctx:         context.Background(),
			launch:      launchFor("serve", "stdio", good.path+".absent"),
			streams:     streams,
			wantMessage: "loading the configuration",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runtime, err := NewRuntime(tc.ctx, tc.launch, tc.streams)
			if err == nil {
				_ = runtime.Close(context.Background())
				t.Fatal("the weak launch was accepted")
			}
			if runtime != nil {
				t.Fatal("a rejected launch returned a runtime")
			}
			if !strings.Contains(err.Error(), tc.wantMessage) {
				t.Fatalf("error = %v, want message containing %q", err, tc.wantMessage)
			}
		})
	}
}

func TestNewRuntimeComposesEveryLaunchPair(t *testing.T) {
	port := freePort(t)
	httpCfg := newHTTPConfig(t, port, []string{"127.0.0.1"}, []string{"http://127.0.0.1"}, nil)
	stdio := newStdioConfig(t)
	for _, tc := range []struct {
		name     string
		launch   Launch
		wantMCP  bool
		wantHTTP bool
	}{
		{"serve stdio", launchFor("serve", "stdio", stdio.path), true, false},
		{"agent stdio", launchFor("agent", "stdio", stdio.path), true, false},
		{"serve streamable http", launchFor("serve", "streamable-http", httpCfg.path), true, true},
		{"agent streamable http", launchFor("agent", "streamable-http", httpCfg.path), true, true},
		{"agent rdpvc", Launch{Mode: "agent", Transport: "rdpvc", ConfigPath: stdio.path, BuildID: testBuildID}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			streams, _, _ := harnessStreams("")
			runtime, err := NewRuntime(context.Background(), tc.launch, streams)
			if err != nil {
				t.Fatalf("composing %s: %v", tc.name, err)
			}
			if got := runtime.server != nil; got != tc.wantMCP {
				t.Fatalf("MCP adapter present = %v, want %v", got, tc.wantMCP)
			}
			if got := runtime.handler != nil; got != tc.wantHTTP {
				t.Fatalf("HTTP boundary present = %v, want %v", got, tc.wantHTTP)
			}
			if runtime.tls != nil {
				t.Fatal("a loopback HTTP launch built a TLS configuration without a certificate")
			}
			if err := runtime.Close(context.Background()); err != nil {
				t.Fatalf("closing %s: %v", tc.name, err)
			}
		})
	}
}

func TestRuntimeStdioLifecycle(t *testing.T) {
	cfg := newStdioConfig(t)
	streams, out, _ := harnessStreams("")
	runtime, err := NewRuntime(context.Background(), launchFor("serve", "stdio", cfg.path), streams)
	if err != nil {
		t.Fatal(err)
	}
	if err := runtime.Run(context.Background()); err != nil {
		t.Fatalf("run over an ended stdin: %v", err)
	}
	if out.Len() != 0 {
		t.Fatalf("stdout carried %q without a request", out.String())
	}
	if err := runtime.Run(context.Background()); err == nil {
		t.Fatal("a second Run was accepted")
	}
	if err := runtime.Close(context.Background()); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := runtime.Close(context.Background()); err != nil {
		t.Fatalf("second close: %v", err)
	}
	if err := runtime.Run(context.Background()); err == nil {
		t.Fatal("Run after Close was accepted")
	}
	if _, err := os.Stat(cfg.outDir); !os.IsNotExist(err) {
		t.Fatalf("output root survived Close: %v", err)
	}
	if _, err := os.Stat(cfg.inDir); !os.IsNotExist(err) {
		t.Fatalf("input root survived Close: %v", err)
	}
}

func TestRuntimeCancellationStopsAStdioSession(t *testing.T) {
	cfg := newStdioConfig(t)
	reader, writer := io.Pipe()
	t.Cleanup(func() {
		_ = writer.Close()
		_ = reader.Close()
	})
	runtime, err := NewRuntime(context.Background(), launchFor("serve", "stdio", cfg.path), Streams{
		In: reader, Out: io.Discard, Diagnostic: io.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runtime.Run(ctx) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case runErr := <-done:
		if runErr != nil {
			t.Fatalf("cancelled stdio run returned %v", runErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled stdio run did not return")
	}
	if err := runtime.Close(context.Background()); err != nil {
		t.Fatalf("close after cancellation: %v", err)
	}
}

func TestHTTPHandlerUsesTheSnapshotCopy(t *testing.T) {
	port := freePort(t)
	t.Run("client IP prefixes", func(t *testing.T) {
		cfg := newHTTPConfig(t, port, []string{"127.0.0.1"}, []string{"http://127.0.0.1"}, []string{"198.51.100.0/24"})
		streams, _, _ := harnessStreams("")
		runtime, err := NewRuntime(context.Background(), launchFor("serve", "streamable-http", cfg.path), streams)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if closeErr := runtime.Close(context.Background()); closeErr != nil {
				t.Errorf("close: %v", closeErr)
			}
		}()
		recorder := postStatelessCall(t, runtime.handler, "127.0.0.1")
		if recorder.Code != http.StatusForbidden {
			t.Fatalf("client-IP policy status = %d, want 403: %s", recorder.Code, recorder.Body)
		}
		// The httptest peer is 192.0.2.1; admitting it in the retained copy must
		// not widen the already-built handler policy.
		runtime.options.HTTP.ClientIPPrefixes[0] = netip.MustParsePrefix("192.0.2.0/24")
		recorder = postStatelessCall(t, runtime.handler, "127.0.0.1")
		if recorder.Code != http.StatusForbidden {
			t.Fatalf("mutating the root projection changed the handler policy: status %d", recorder.Code)
		}
	})
	t.Run("allowed hosts", func(t *testing.T) {
		cfg := newHTTPConfig(t, port, []string{"127.0.0.1"}, []string{"http://127.0.0.1"}, nil)
		streams, _, _ := harnessStreams("")
		runtime, err := NewRuntime(context.Background(), launchFor("serve", "streamable-http", cfg.path), streams)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if closeErr := runtime.Close(context.Background()); closeErr != nil {
				t.Errorf("close: %v", closeErr)
			}
		}()
		recorder := postStatelessCall(t, runtime.handler, "127.0.0.1")
		if recorder.Code != http.StatusOK {
			t.Fatalf("baseline status = %d: %s", recorder.Code, recorder.Body)
		}
		runtime.options.HTTP.AllowedHosts[0] = "evil.example.test"
		recorder = postStatelessCall(t, runtime.handler, "127.0.0.1")
		if recorder.Code != http.StatusOK {
			t.Fatalf("mutating the retained host copy changed the handler policy: status %d", recorder.Code)
		}
	})
}

func TestHTTPHandlerDoesNotReloadTheConfigurationFile(t *testing.T) {
	port := freePort(t)
	cfg := newHTTPConfig(t, port, []string{"127.0.0.1"}, []string{"http://127.0.0.1"}, nil)
	streams, _, _ := harnessStreams("")
	runtime, err := NewRuntime(context.Background(), launchFor("serve", "streamable-http", cfg.path), streams)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := runtime.Close(context.Background()); closeErr != nil {
			t.Errorf("close: %v", closeErr)
		}
	}()
	// Rewriting the one configuration file must not affect the loaded snapshot.
	if err := os.WriteFile(cfg.path, []byte("[server.http]\naddress = \"127.0.0.1:8099\"\n"), 0o600); err != nil {
		t.Fatalf("rewriting the configuration: %v", err)
	}
	recorder := postStatelessCall(t, runtime.handler, "127.0.0.1")
	if recorder.Code != http.StatusOK {
		t.Fatalf("a rewritten configuration file changed the live policy: status %d body %s", recorder.Code, recorder.Body)
	}
}

func TestHTTPListenerServesAndShutsDown(t *testing.T) {
	port := freePort(t)
	address := net.JoinHostPort("127.0.0.1", itoa(port))
	cfg := newHTTPConfig(t, port, []string{address}, []string{"http://" + address}, nil)
	streams, _, _ := harnessStreams("")
	runtime, err := NewRuntime(context.Background(), launchFor("serve", "streamable-http", cfg.path), streams)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runtime.Run(ctx) }()

	client := &http.Client{Timeout: 2 * time.Second}
	var response *http.Response
	waitFor(t, 5*time.Second, "the loopback HTTP listener", func() bool {
		request, requestErr := http.NewRequest(http.MethodPost, "http://"+address+"/mcp", strings.NewReader(requestBody))
		if requestErr != nil {
			return false
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Accept", "application/json, text/event-stream")
		request.Header.Set("Mcp-Protocol-Version", "2026-07-28")
		request.Header.Set("Mcp-Method", "tools/list")
		response, requestErr = client.Do(request)
		return requestErr == nil
	})
	body, readErr := io.ReadAll(response.Body)
	closeErr := response.Body.Close()
	if readErr != nil {
		t.Fatalf("reading the tools/list response: %v", readErr)
	}
	if closeErr != nil {
		t.Fatalf("closing the tools/list response: %v", closeErr)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("tools/list status = %d body %s", response.StatusCode, body)
	}
	if !strings.Contains(string(body), `"result"`) {
		t.Fatalf("tools/list response = %s", body)
	}
	cancel()
	select {
	case runErr := <-done:
		if runErr != nil {
			t.Fatalf("cancelled HTTP run returned %v", runErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled HTTP run did not return")
	}
	if err := runtime.Close(context.Background()); err != nil {
		t.Fatalf("close after HTTP shutdown: %v", err)
	}
	if _, dialErr := net.DialTimeout("tcp", address, 200*time.Millisecond); dialErr == nil {
		t.Fatal("the listener survived Close")
	}
}

const requestBody = `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`

// postStatelessCall sends one initialize request through a composed handler with
// an explicit Host, so loopback peer policy is exercised without a listener.
func postStatelessCall(t *testing.T, handler http.Handler, host string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, "http://"+host+"/mcp", strings.NewReader(requestBody))
	request.Host = host
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json, text/event-stream")
	request.Header.Set("Mcp-Protocol-Version", "2026-07-28")
	request.Header.Set("Mcp-Method", "tools/list")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder
}

func itoa(value int) string {
	return strconv.Itoa(value)
}
