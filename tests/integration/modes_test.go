//go:build acceptance

package integration

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestLaunchModeRolesAndBuildPreconditions pins the real-artifact process
// contract: serve refuses a configuration that carries a local RDP profile,
// the rdpvc transport is agent-only and requires a well-formed build identity,
// an unknown command is a usage error, and the same configuration that serve
// rejects starts in agent mode and serves its catalogue.
func TestLaunchModeRolesAndBuildPreconditions(t *testing.T) {
	dir := testDir(t, "modes")
	cfg := newConfig(t, dir)
	cfg.localTarget(dir, "rdp_local_target_open", "rdp_snapshot")
	path := cfg.write()

	run := func(mode string, args ...string) (int, string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		full := append([]string{mode}, args...)
		cmd := exec.CommandContext(ctx, requireArtifactForCommand(), full...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if err == nil {
			return 0, string(out)
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return exit.ExitCode(), string(out)
		}
		t.Fatalf("%s %v did not run: %v", mode, args, err)
		return 0, ""
	}

	// serve mode rejects a local RDP profile before any listener exists.
	code, output := run("serve", "-transport", "stdio", "-config", path)
	if code != 1 {
		t.Fatalf("serve with a local profile exit = %d, want 1 (output %q)", code, output)
	}
	if !strings.Contains(output, "controller mode rejects local target profile") {
		t.Fatalf("serve rejection does not name the local profile: %q", output)
	}

	// serve never carries the rdpvc transport.
	code, output = run("serve", "-transport", "rdpvc", "-config", path, "-build", "0123456789abcdef")
	if code != 2 {
		t.Fatalf("serve -transport rdpvc exit = %d, want 2 (output %q)", code, output)
	}
	if !strings.Contains(output, "serve does not support transport") {
		t.Fatalf("serve rdpvc rejection = %q", output)
	}

	// The agent rdpvc transport requires its internal build identity.
	code, output = run("agent", "-transport", "rdpvc", "-config", path)
	if code != 2 {
		t.Fatalf("agent rdpvc without -build exit = %d, want 2 (output %q)", code, output)
	}
	if !strings.Contains(output, "requires -build") {
		t.Fatalf("agent rdpvc missing-build rejection = %q", output)
	}
	code, output = run("agent", "-transport", "rdpvc", "-config", path, "-build", "not-hex")
	if code != 2 {
		t.Fatalf("agent rdpvc malformed -build exit = %d, want 2 (output %q)", code, output)
	}
	if !strings.Contains(output, "16 hex characters") {
		t.Fatalf("agent rdpvc malformed-build rejection = %q", output)
	}

	// An unknown command is a usage error, not a launch attempt.
	code, output = run("bogus-mode")
	if code != 2 {
		t.Fatalf("unknown command exit = %d, want 2 (output %q)", code, output)
	}
	if !strings.Contains(output, "unknown command") {
		t.Fatalf("unknown command rejection = %q", output)
	}

	// The same configuration is valid in agent mode over the real stdio
	// session: initialization and the catalogue succeed.
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	session := connectStdio(t, ctx, "agent", path)
	listed, err := session.session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("tools/list: %v", err)
	}
	names := map[string]bool{}
	for _, tool := range listed.Tools {
		names[tool.Name] = true
	}
	if !names["rdp_local_target_open"] {
		t.Fatalf("agent mode did not publish the local target opener: %v", names)
	}
	targets := successMap(t, callTool(t, ctx, session.session, "targets_list", map[string]any{}))
	list, _ := targets["items"].([]any)
	found := false
	for _, item := range list {
		entry, _ := item.(map[string]any)
		if entry["id"] == "localdesk" && entry["mode"] == "local" {
			found = true
		}
	}
	if !found {
		t.Fatalf("agent mode did not serve the configured local profile: %v", targets)
	}
}
