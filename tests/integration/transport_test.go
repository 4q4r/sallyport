//go:build acceptance

package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// liveHostKeys caches the host-key scan for the whole test binary. OpenSSH
// 9.8+ penalizes connections that never attempt authentication
// (PerSourcePenalties noauth), and ssh-keyscan opens one such connection per
// host-key algorithm. A scan per live session accumulated past the 15s default
// enforcement threshold on the Pi, after which the server dropped the
// product's own authenticated connect and the row reported a spurious
// connection_lost. One scan per binary keeps the probe read-only and below the
// threshold.
var liveHostKeys struct {
	once sync.Once
	data []byte
	err  error
}

// prepareKnownHosts copies the once-per-binary host-key scan into a disposable
// known_hosts file. The command is bounded and only reads the public host keys.
func prepareKnownHosts(t *testing.T) string {
	t.Helper()
	liveHostKeys.once.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "ssh-keyscan", "-T", "5", "-p", "22", liveHost)
		liveHostKeys.data, liveHostKeys.err = cmd.Output()
	})
	if liveHostKeys.err != nil || len(liveHostKeys.data) == 0 {
		t.Fatalf("scanning the live host key at %s: %v (output %q)", liveHost, liveHostKeys.err, liveHostKeys.data)
	}
	dir := testDir(t, "known-hosts")
	path := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(path, liveHostKeys.data, 0o600); err != nil {
		t.Fatalf("writing known_hosts: %v", err)
	}
	return path
}

// rpcEnvelope is one JSON-RPC message extracted from a JSON or SSE response.
type rpcEnvelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Code    int64           `json:"code"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data"`
	} `json:"error"`
}

// sseEnvelopes extracts every JSON-RPC message from a Streamable HTTP response
// body that may be plain JSON or a server-sent event stream.
func sseEnvelopes(t *testing.T, body []byte, contentType string) []rpcEnvelope {
	t.Helper()
	trimmed := strings.TrimSpace(string(body))
	var out []rpcEnvelope
	if !strings.HasPrefix(contentType, "text/event-stream") {
		var single rpcEnvelope
		if err := json.Unmarshal([]byte(trimmed), &single); err != nil {
			t.Fatalf("decoding the JSON response %q: %v", truncated(trimmed, 512), err)
		}
		return []rpcEnvelope{single}
	}
	for _, frame := range strings.Split(string(body), "\n\n") {
		var data strings.Builder
		for _, line := range strings.Split(frame, "\n") {
			if rest, ok := strings.CutPrefix(line, "data:"); ok {
				data.WriteString(strings.TrimSpace(rest))
			}
		}
		if data.Len() == 0 {
			continue
		}
		var envelope rpcEnvelope
		if err := json.Unmarshal([]byte(data.String()), &envelope); err != nil {
			t.Fatalf("decoding the SSE data %q: %v", truncated(data.String(), 512), err)
		}
		out = append(out, envelope)
	}
	if len(out) == 0 {
		t.Fatalf("the SSE response carried no data frame: %q", truncated(trimmed, 512))
	}
	return out
}

func truncated(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	return value[:limit] + "…"
}

// callEnvelope finds the tools/call result for one request id.
func callEnvelope(t *testing.T, envelopes []rpcEnvelope) rpcEnvelope {
	t.Helper()
	for _, envelope := range envelopes {
		if envelope.Result != nil || envelope.Error != nil {
			return envelope
		}
	}
	t.Fatalf("no JSON-RPC response envelope in %d messages", len(envelopes))
	return rpcEnvelope{}
}

// toolResult decodes a tools/call result envelope into its structured or text
// payload and error flag.
func toolResult(t *testing.T, envelope rpcEnvelope) (map[string]any, bool) {
	t.Helper()
	if envelope.Error != nil {
		t.Fatalf("JSON-RPC error %d: %s", envelope.Error.Code, envelope.Error.Message)
	}
	var result struct {
		StructuredContent map[string]any `json:"structuredContent"`
		IsError           bool           `json:"isError"`
		Content           []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := json.Unmarshal(envelope.Result, &result); err != nil {
		t.Fatalf("decoding the tool result %q: %v", truncated(string(envelope.Result), 512), err)
	}
	if result.StructuredContent != nil {
		return result.StructuredContent, result.IsError
	}
	for _, content := range result.Content {
		if content.Type != "text" {
			continue
		}
		var decoded map[string]any
		if err := json.Unmarshal([]byte(content.Text), &decoded); err != nil {
			t.Fatalf("decoding the text result %q: %v", truncated(content.Text, 512), err)
		}
		return decoded, result.IsError
	}
	t.Fatalf("the tool result carried no JSON payload: %s", truncated(string(envelope.Result), 512))
	return nil, false
}

// rawCall builds one stateless 2026-07-28 tools/call body with per-request
// protocol metadata matching the HTTP headers the caller sets.
func rawCall(id, tool, arguments string) string {
	return fmt.Sprintf(
		`{"jsonrpc":"2.0","id":%s,"method":"tools/call","params":{"name":%q,"arguments":%s,"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`,
		id, tool, arguments,
	)
}

func rawList(id string) string {
	return fmt.Sprintf(
		`{"jsonrpc":"2.0","id":%s,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`,
		id,
	)
}

func faultCode(payload map[string]any) string {
	code, _ := payload["code"].(string)
	return code
}

func toString(t *testing.T, value any, what string) string {
	t.Helper()
	text, ok := value.(string)
	if !ok {
		t.Fatalf("%s is %T, not a string", what, value)
	}
	return text
}

func toBool(value any) bool {
	flag, _ := value.(bool)
	return flag
}
