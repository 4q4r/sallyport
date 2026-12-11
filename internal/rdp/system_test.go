package rdp

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/toolargs"
)

// setRunShell swaps the shell executor for one test and restores it.
func setRunShell(t *testing.T, fn func(context.Context, string, time.Duration) (string, error)) {
	t.Helper()
	old := runShell
	runShell = fn
	t.Cleanup(func() { runShell = old })
}

// The selected command budget must be the one the command path uses. Before the
// fix the handler ignored the typed budget and always killed the command at a
// hidden 30 seconds.
func TestShellUsesTheSelectedBudget(t *testing.T) {
	svc, _, _ := newFacade(t, []contract.Target{localTestTarget("local-1", "rdp_shell")},
		map[contract.PrincipalID]map[contract.ToolName]bool{"alice": {"rdp_shell": true}})
	call := contract.Call{Owner: ownerOf("alice")}
	info, err := svc.OpenLocalTarget(context.Background(), call, "local-1")
	if err != nil {
		t.Fatal(err)
	}
	var budgets []time.Duration
	setRunShell(t, func(_ context.Context, _ string, timeout time.Duration) (string, error) {
		budgets = append(budgets, timeout)
		return "ok", nil
	})

	// newFacade configures ShellTimeout=2s, ShellTimeoutMax=5s. The configured
	// default must reach the command, not 30 s.
	if _, err := svc.Invoke(context.Background(), call, toolargs.RDPRequest{
		Name:      "rdp_shell",
		Endpoint:  contract.Endpoint{LocalTargetRef: info.Ref},
		Arguments: toolargs.ShellArgs{Command: "echo hi"},
	}); err != nil {
		t.Fatal(err)
	}
	// An explicit typed budget wins over the configured default.
	seconds := int32(4)
	if _, err := svc.Invoke(context.Background(), call, toolargs.RDPRequest{
		Name:           "rdp_shell",
		Endpoint:       contract.Endpoint{LocalTargetRef: info.Ref},
		Arguments:      toolargs.ShellArgs{Command: "echo hi"},
		TimeoutSeconds: &seconds,
	}); err != nil {
		t.Fatal(err)
	}
	if len(budgets) != 2 {
		t.Fatalf("executor saw %d budgets, want 2", len(budgets))
	}
	if budgets[0] != 2*time.Second || budgets[1] != 4*time.Second {
		t.Fatalf("command budgets = %v, want [2s 4s]", budgets)
	}
}

// A short requested budget must actually kill the process, not just be recorded.
func TestShellShortBudgetKillsTheCommandPromptly(t *testing.T) {
	setRunShell(t, func(ctx context.Context, command string, timeout time.Duration) (string, error) {
		return runCommand(ctx, timeout, "sh", "-c", command)
	})
	start := time.Now()
	_, err := shellTool(context.Background(), arguments{
		"command":         "sleep 5",
		"timeout_seconds": int64(1),
	})
	if err == nil || !strings.Contains(err.Error(), "timed out after 1s") {
		t.Fatalf("shell error = %v, want the 1s timeout", err)
	}
	if elapsed := time.Since(start); elapsed > 4*time.Second {
		t.Fatalf("a 1s budget ran for %s", elapsed)
	}
}

// connect_timeout_seconds is the port probe's socket timeout; the legacy
// `timeout` key is rejected by the typed layer. Observe the exact duration the
// handler hands to the dialer.
func TestPortCheckUsesConnectTimeoutSeconds(t *testing.T) {
	old := dialProbe
	t.Cleanup(func() { dialProbe = old })
	var timeouts []time.Duration
	dialProbe = func(_ context.Context, _ string, timeout time.Duration) (net.Conn, error) {
		timeouts = append(timeouts, timeout)
		return nil, errors.New("test dial refused")
	}
	cases := []struct {
		args arguments
		want time.Duration
	}{
		{arguments{"host": "example.com", "port": 22}, 5 * time.Second},
		{arguments{"host": "example.com", "port": 22, "connect_timeout_seconds": 0.5}, 500 * time.Millisecond},
		{arguments{"host": "example.com", "port": 22, "connect_timeout_seconds": 30.0}, 30 * time.Second},
	}
	for _, tc := range cases {
		if _, err := portCheckTool(context.Background(), tc.args); err != nil {
			t.Fatalf("port check: %v", err)
		}
	}
	if len(timeouts) != len(cases) {
		t.Fatalf("dialer saw %d timeouts, want %d", len(timeouts), len(cases))
	}
	for i, tc := range cases {
		if timeouts[i] != tc.want {
			t.Errorf("dial timeout %d = %s, want %s", i, timeouts[i], tc.want)
		}
	}
}

// A non-utf-8 write encoding must fail loudly rather than writing UTF-8 anyway.
func TestFileWriteRejectsASilentlyIgnoredEncoding(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file.txt")
	if _, err := fileWriteTool(context.Background(), arguments{
		"path": path, "content": "x", "encoding": "utf-16",
	}); err == nil || !strings.Contains(err.Error(), "only utf-8") {
		t.Fatalf("unsupported encoding = %v, want the encoding error", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("an unsupported encoding still wrote the file")
	}
	if _, err := fileWriteTool(context.Background(), arguments{
		"path": path, "content": "hi", "encoding": "utf-8",
	}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "hi" {
		t.Fatalf("written content = %q, want %q", data, "hi")
	}
}
