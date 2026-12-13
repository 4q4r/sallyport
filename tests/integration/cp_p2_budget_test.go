//go:build acceptance

package integration

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestWholeResponseBudget proves a configured whole-response bound is honored
// on the wire for structured results and pages.
func TestWholeResponseBudget(t *testing.T) {
	dir := testDir(t, "whole-response")
	const maxResponse = 65536
	cfg := newConfig(t, dir)
	cfg.localTarget(dir, "rdp_snapshot")
	cfg.outputLimits(maxResponse, 4096, 8192, 1<<20)
	path := cfg.write()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	session := connectStdio(t, ctx, "agent", path)

	for _, call := range []struct {
		name string
		args map[string]any
	}{
		{"targets_list", map[string]any{}},
		{"rdp_connections", map[string]any{}},
		{"rdp_local_target_open", map[string]any{"target_id": "localdesk"}},
	} {
		result := callTool(t, ctx, session.session, call.name, call.args)
		if result.IsError {
			t.Fatalf("%s failed: %s", call.name, resultText(result))
		}
		encoded, _ := json.Marshal(result.StructuredContent)
		if len(encoded) > maxResponse {
			t.Fatalf("%s structured result = %d bytes, over the %d-byte whole-response bound", call.name, len(encoded), maxResponse)
		}
		if text := resultText(result); len(text) > maxResponse {
			t.Fatalf("%s text result = %d bytes, over the %d-byte bound", call.name, len(text), maxResponse)
		}
	}
}

// TestEnvelopeFeasibilityBeforeEffects proves an infeasible envelope fails
// startup instead of truncating a response after effects.
func TestEnvelopeFeasibilityBeforeEffects(t *testing.T) {
	dir := testDir(t, "infeasible")
	address := "127.0.0.1:" + strconv.Itoa(freePortInt(t))
	cfg := newConfig(t, dir)
	cfg.add(`
[server.http]
address = %q
allowed_hosts = [%q]
allowed_origins = ["http://%s"]
`, address, address, address)
	cfg.localTarget(dir, "rdp_snapshot")
	cfg.outputKV("max_response_bytes = %d", 16384)
	cfg.outputKV("page_bytes_default = %d", 8192)
	cfg.outputKV("page_bytes_max = %d", 65536)
	cfg.outputKV("max_unread_bytes = %d", 1<<20)
	cfg.outputKV("max_unread_bytes_per_result = %d", 1<<20)
	cfg.outputKV("initial_bytes_per_stream = %d", 8192)
	path := cfg.write()

	cmd := exec.Command(requireArtifact(t), "agent", "-transport", "streamable-http", "-config", path)
	cmd.Env = append(os.Environ(), "TMPDIR="+env.Tmp, "TMP="+env.Tmp, "TEMP="+env.Tmp)
	output, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("an infeasible envelope started successfully:\n%s", output)
	}
	if code := exitCode(err); code != 1 {
		t.Fatalf("infeasible envelope exit = %d, want 1:\n%s", code, output)
	}
	text := string(output)
	if !strings.Contains(text, "page_bytes_max") && !strings.Contains(text, "max_response_bytes") && !strings.Contains(text, "configuration") {
		t.Fatalf("infeasible envelope diagnostic is not actionable:\n%s", text)
	}
	if conn, dialErr := net.DialTimeout("tcp", address, 300*time.Millisecond); dialErr == nil {
		_ = conn.Close()
		t.Fatalf("an infeasible configuration bound the HTTP address %s", address)
	}
	if _, statErr := os.Stat(filepath.Join(dir, "state", "output")); statErr != nil {
		t.Fatalf("the output root was not prepared before validation: %v", statErr)
	}
}

func exitCode(err error) int {
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode()
	}
	return -1
}
