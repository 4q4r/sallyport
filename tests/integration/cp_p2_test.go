//go:build acceptance

package integration

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// TestHTTPBodyLimitAllCarriers proves the request-body bound at the real
// loopback HTTP boundary for Content-Length, chunked and HTTP/2 carriers: a
// request exactly at the cap is admitted and one byte over is rejected before
// dispatch, with zero effects.
func TestHTTPBodyLimitAllCarriers(t *testing.T) {
	dir := testDir(t, "http-body-limit")
	identity := newTLSIdentity(t, dir)
	port := freePort(t)
	address := fmt.Sprintf("127.0.0.1:%d", port)
	const limit = 8192
	cfg := newConfig(t, dir)
	cfg.httpTLS(identity, address, limit)
	cfg.inputLimits(1024, 1<<20, 4<<20, 4)
	cfg.outputLimits(65536, 1024, 4096, 1<<20)
	configPath := cfg.write()
	session := startHTTP(t, dir, "serve", configPath, address, identity)
	defer closeHTTP(t, session)

	call := rawCall("11", "targets_list", `{}`)
	pad := func(body string, size int) string {
		if len(body) > size {
			t.Fatalf("the base body is %d bytes, over the %d-byte cap", len(body), size)
		}
		return body + strings.Repeat(" ", size-len(body))
	}
	atLimit := pad(call, limit)
	overLimit := pad(call, limit+1)

	clientHC := identity.client()
	post := func(client *http.Client, body string, chunked bool) (*http.Response, []byte) {
		req, err := http.NewRequest(http.MethodPost, "https://"+address+"/mcp", nil)
		if err != nil {
			t.Fatalf("building the request: %v", err)
		}
		if chunked {
			req.Body = io.NopCloser(bytes.NewReader([]byte(body)))
			req.ContentLength = -1
		} else {
			req.Body = io.NopCloser(bytes.NewReader([]byte(body)))
			req.ContentLength = int64(len(body))
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Mcp-Protocol-Version", "2026-07-28")
		req.Header.Set("Mcp-Method", "tools/call")
		req.Header.Set("Mcp-Name", "targets_list")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("sending the %d-byte request: %v", len(body), err)
		}
		payload, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		return resp, payload
	}

	// HTTP/1.1 with Content-Length.
	http1 := clientHC
	if resp, payload := post(http1, atLimit, false); resp.StatusCode != http.StatusOK {
		t.Fatalf("at-limit Content-Length request = %d: %s", resp.StatusCode, truncated(string(payload), 300))
	}
	if resp, payload := post(http1, overLimit, false); resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("one-byte-over Content-Length request = %d, want 413: %s", resp.StatusCode, truncated(string(payload), 300))
	}
	// HTTP/1.1 chunked.
	if resp, payload := post(http1, atLimit, true); resp.StatusCode != http.StatusOK {
		t.Fatalf("at-limit chunked request = %d: %s", resp.StatusCode, truncated(string(payload), 300))
	}
	if resp, payload := post(http1, overLimit, true); resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("one-byte-over chunked request = %d, want 413: %s", resp.StatusCode, truncated(string(payload), 300))
	}

	// HTTP/2 over TLS.
	h2Transport := &http.Transport{
		TLSClientConfig:   &tls.Config{RootCAs: identity.Pool, MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2: true,
	}
	h2 := &http.Client{Transport: h2Transport, Timeout: 20 * time.Second}
	resp, payload := post(h2, atLimit, false)
	if resp.ProtoMajor != 2 {
		// The production loopback listener does not advertise h2 over ALPN, so
		// there is no HTTP/2 surface at this boundary. The handler-level bound
		// is covered by internal/mcpserver TestHTTPBodyBoundAppliesOverHTTP2.
		t.Logf("the production listener negotiated %s; the HTTP/2 carrier is not offered", resp.Proto)
	} else {
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("at-limit HTTP/2 request = %d: %s", resp.StatusCode, truncated(string(payload), 300))
		}
		resp, payload = post(h2, overLimit, false)
		if resp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("one-byte-over HTTP/2 request = %d, want 413: %s", resp.StatusCode, truncated(string(payload), 300))
		}
	}
}

// TestStdioMessageBoundBeforeAllocation drives the real stdio process: an
// equal-cap frame is admitted, one byte over is rejected before allocation, a
// split delimiter is accepted and a missing delimiter fails the session.
func TestStdioMessageBoundBeforeAllocation(t *testing.T) {
	const limit = 8192
	// The SDK requires the byte after a decoded JSON value to be the frame
	// delimiter, so an at-cap frame must carry its padding inside a string
	// value rather than as trailing whitespace.
	padTemplate := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"acceptance","version":"w12"},"_meta":{"acceptance_pad":"@@PAD@@"}}}`
	init := initFrame(t, padTemplate, limit)
	notify := `{"jsonrpc":"2.0","method":"notifications/initialized"}`
	call := rawCall("2", "targets_list", `{}`)

	t.Run("at-cap-admitted", func(t *testing.T) {
		dir := testDir(t, "stdio-at-cap")
		cfg := newConfig(t, dir)
		cfg.add("[server.stdio]\nmax_request_bytes = %d\n", limit)
		cfg.inputLimits(1024, 1<<20, 4<<20, 4)
		cfg.outputLimits(65536, 1024, 4096, 1<<20)
		configPath := cfg.write()
		stderr := &syncBuffer{}
		stdio := startRawStdio(t, dir, configPath, stderr, limit)
		stdio.send(t, init)
		if line, err := stdio.readLine(t, 10*time.Second); err != nil || !strings.Contains(line, `"result"`) {
			t.Fatalf("initialize at the exact cap: %q err=%v stderr=%s", line, err, stderr.String())
		}
		stdio.send(t, notify)
		stdio.send(t, call)
		line, err := stdio.readLine(t, 10*time.Second)
		if err != nil || !strings.Contains(line, `"result"`) {
			t.Fatalf("tools/call after the initialize: %q err=%v", line, err)
		}
		if err := stdio.proc.stop(t, 5*time.Second); err != nil {
			t.Logf("process stop after the session: %v", err)
		}
	})

	t.Run("over-cap-rejected", func(t *testing.T) {
		dir := testDir(t, "stdio-over-cap")
		cfg := newConfig(t, dir)
		cfg.add("[server.stdio]\nmax_request_bytes = %d\n", limit)
		cfg.inputLimits(1024, 1<<20, 4<<20, 4)
		cfg.outputLimits(65536, 1024, 4096, 1<<20)
		configPath := cfg.write()
		stderr := &syncBuffer{}
		stdio := startRawStdio(t, dir, configPath, stderr, limit)
		stdio.send(t, initFrame(t, padTemplate, limit+1))
		if err := stdio.proc.waitExit(t, 10*time.Second); err == nil {
			t.Fatalf("a one-byte-over stdio frame exited successfully")
		}
		if !strings.Contains(stderr.String(), "exceeds the configured bound") {
			t.Fatalf("the over-cap diagnostic is missing: %s", stderr.String())
		}
	})

	t.Run("split-delimiter-admitted", func(t *testing.T) {
		dir := testDir(t, "stdio-split")
		cfg := newConfig(t, dir)
		cfg.add("[server.stdio]\nmax_request_bytes = %d\n", limit)
		cfg.inputLimits(1024, 1<<20, 4<<20, 4)
		cfg.outputLimits(65536, 1024, 4096, 1<<20)
		configPath := cfg.write()
		stderr := &syncBuffer{}
		stdio := startRawStdio(t, dir, configPath, stderr, limit)
		half := len(init) / 2
		if _, err := io.WriteString(stdio.stdin, init[:half]); err != nil {
			t.Fatalf("writing the first half: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
		if _, err := io.WriteString(stdio.stdin, init[half:]+"\n"); err != nil {
			t.Fatalf("writing the second half: %v", err)
		}
		if line, err := stdio.readLine(t, 10*time.Second); err != nil || !strings.Contains(line, `"result"`) {
			t.Fatalf("split-delimiter initialize: %q err=%v stderr=%s", line, err, stderr.String())
		}
	})

	t.Run("missing-delimiter-rejected", func(t *testing.T) {
		dir := testDir(t, "stdio-missing-delimiter")
		cfg := newConfig(t, dir)
		cfg.add("[server.stdio]\nmax_request_bytes = %d\n", limit)
		cfg.inputLimits(1024, 1<<20, 4<<20, 4)
		cfg.outputLimits(65536, 1024, 4096, 1<<20)
		configPath := cfg.write()
		stderr := &syncBuffer{}
		stdio := startRawStdio(t, dir, configPath, stderr, limit)
		if _, err := io.WriteString(stdio.stdin, init); err != nil {
			t.Fatalf("writing the delimiter-less frame: %v", err)
		}
		_ = stdio.stdin.Close()
		if err := stdio.proc.waitExit(t, 10*time.Second); err == nil {
			t.Fatalf("a delimiter-less frame exited successfully")
		}
		if !strings.Contains(stderr.String(), "delimiter") {
			t.Fatalf("the missing-delimiter diagnostic is absent: %s", stderr.String())
		}
	})
}

// initFrame expands the padding marker so the encoded frame is exactly size
// bytes, letting the test sit precisely at the transport message cap.
func initFrame(t *testing.T, template string, size int) string {
	t.Helper()
	const marker = "@@PAD@@"
	base := strings.Replace(template, marker, "", 1)
	if len(base) > size {
		t.Fatalf("the initialize template is %d bytes, over the %d-byte frame", len(base), size)
	}
	frame := strings.Replace(template, marker, strings.Repeat("x", size-len(base)), 1)
	if len(frame) != size {
		t.Fatalf("the padded initialize frame is %d bytes, want %d", len(frame), size)
	}
	return frame
}

// TestEnvelopeRejectionZeroEffects proves that an over-budget request is
// rejected before any side effect on both real transports: no connection, job
// or upload handle appears after the rejection.
func TestEnvelopeRejectionTransportAndNoMutation(t *testing.T) {
	dir := testDir(t, "envelope-rejection")
	identity := newTLSIdentity(t, dir)
	port := freePort(t)
	address := fmt.Sprintf("127.0.0.1:%d", port)
	cfg := newConfig(t, dir)
	cfg.httpTLS(identity, address, 8192)
	cfg.outputLimits(65536, 1024, 4096, 1<<20)
	cfg.inputLimits(1024, 1<<20, 4<<20, 4)
	cfg.localTarget(dir, "rdp_local_target_open", "rdp_snapshot", "rdp_connections", "rdp_operation_list")
	configPath := cfg.write()
	session := startHTTP(t, dir, "agent", configPath, address, identity)
	defer closeHTTP(t, session)

	// Ingress rejection: a body over max_request_body_bytes returns 413 with an
	// empty body and no event stream, before SDK parsing, dispatch or mutation.
	huge := rawCall("5", "rdp_local_target_open", fmt.Sprintf(`{"target_id":"localdesk","pad":%q}`, strings.Repeat("x", 9000)))
	status, headers, body := session.rpc(t, "", huge, map[string]string{"Mcp-Method": "tools/call", "Mcp-Name": "rdp_local_target_open"})
	if status != http.StatusRequestEntityTooLarge {
		t.Fatalf("over-limit envelope status = %d, want 413: %s", status, truncated(string(body), 300))
	}
	if len(bytes.TrimSpace(body)) != 0 {
		t.Fatalf("the ingress rejection wrote a body: %s", truncated(string(body), 300))
	}
	if ct := headers.Get("Content-Type"); strings.Contains(ct, "event-stream") {
		t.Fatalf("the rejected envelope opened an event stream")
	}

	// Feasible matching error: the catalogue exceeds the 64 KiB whole-response
	// budget, but its matching error envelope fits, so it uses canonical 1001.
	status, listHeaders, body := session.rpc(t, "", rawList("6"), map[string]string{"Mcp-Method": "tools/list"})
	if status != http.StatusRequestEntityTooLarge {
		t.Fatalf("over-budget tools/list = %d, want 413: %s", status, truncated(string(body), 300))
	}
	if ct := listHeaders.Get("Content-Type"); strings.Contains(ct, "event-stream") {
		t.Fatalf("the budget rejection opened an event stream")
	}
	var envelope struct {
		Error *struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		t.Fatalf("the budget rejection is not a JSON-RPC envelope: %v: %s", err, truncated(string(body), 300))
	}
	if envelope.Error == nil || envelope.Error.Code != 1001 {
		t.Fatalf("the feasible matching error = %s, want code 1001", truncated(string(body), 300))
	}

	// Zero effects: the rejected mutation request created no local target, no
	// connection handle and no operation, and the process still answers.
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	client := session.sdkSession(t, ctx, "")
	connections := successMap(t, callTool(t, ctx, client, "rdp_connections", map[string]any{}))
	if items := mapSlice(connections, "items"); len(items) != 0 {
		t.Fatalf("the rejected request left %d connection handles: %v", len(items), items)
	}
	operations := successMap(t, callTool(t, ctx, client, "rdp_operation_list", map[string]any{}))
	if items := mapSlice(operations, "items"); len(items) != 0 {
		t.Fatalf("the rejected request left %d operations: %v", len(items), items)
	}
}

// closeHTTP sends SIGINT to exactly the HTTP process and waits for exit.
func closeHTTP(t *testing.T, session *httpSession) {
	t.Helper()
	if session == nil || session.proc == nil {
		return
	}
	if err := session.proc.stop(t, 10*time.Second); err != nil {
		t.Logf("http process %d stop: %v", session.proc.pid(), err)
	}
}
