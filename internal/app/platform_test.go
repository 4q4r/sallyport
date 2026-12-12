package app

import (
	"context"
	"strings"
	"testing"
)

// TestRTDPVCUnsupportedPlatformIsImmediate pins the production non-Windows
// opener: the platform rejection is permanent and never retried. The fixture
// gate overlay deletes this file, because the fixture build intentionally
// replaces that adapter.
func TestRTDPVCUnsupportedPlatformIsImmediate(t *testing.T) {
	cfg := newStdioConfig(t)
	streams, _, _ := harnessStreams("")
	runtime, err := NewRuntime(context.Background(), Launch{
		Mode: "agent", Transport: "rdpvc", ConfigPath: cfg.path, BuildID: testBuildID,
	}, streams)
	if err != nil {
		t.Fatal(err)
	}
	runErr := runtime.Run(context.Background())
	if runErr == nil {
		t.Fatal("the rdpvc transport ran on a host without a Windows RDP session")
	}
	if !strings.Contains(runErr.Error(), "needs a Windows RDP session") {
		t.Fatalf("unexpected rdpvc error: %v", runErr)
	}
	if strings.Contains(runErr.Error(), "attempt(s) failed") {
		t.Fatalf("the permanent platform rejection was retried: %v", runErr)
	}
	if err := runtime.Close(context.Background()); err != nil {
		t.Fatalf("close: %v", err)
	}
}

// TestMainAgentRDPVCReachesTheProductionOpener pins the real Main route to the
// production adapter. The fixture gate overlay deletes this file together with
// the production adapter it asserts.
func TestMainAgentRDPVCReachesTheProductionOpener(t *testing.T) {
	cfg := newStdioConfig(t)
	code, _, stderr := runMain(t, context.Background(), []string{
		"agent", "-transport", "rdpvc", "-config", cfg.path, "-build", testBuildID,
	}, "")
	if code != 1 {
		t.Fatalf("exit = %d, want 1 (stderr %q)", code, stderr)
	}
	if !strings.Contains(stderr, "needs a Windows RDP session") {
		t.Fatalf("stderr = %q, want the permanent platform rejection", stderr)
	}
}
