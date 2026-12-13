//go:build acceptance

package integration

import (
	"context"
	"strconv"
	"testing"
	"time"
)

// TestProcessRestartInvalidatesLiveHandles proves one disposable port and one
// disposable state directory can serve two real processes in sequence: the
// first is stopped by its exact PID, the second starts on the same address,
// and a handle minted by the first is never reused or retargeted by the
// second.
func TestProcessRestartInvalidatesLiveHandles(t *testing.T) {
	dir := testDir(t, "restart")
	identity := newTLSIdentity(t, dir)
	port := freePort(t)
	address := "127.0.0.1:" + strconv.Itoa(port)
	cfg := newConfig(t, dir)
	cfg.httpTLS(identity, address, 262144)
	cfg.localTarget(dir, "rdp_local_target_open", "rdp_snapshot")
	configPath := cfg.write()

	first := startHTTP(t, dir, "agent", configPath, address, identity)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	opened := successMap(t, callTool(t, ctx, first.sdkSession(t, ctx, ""), "rdp_local_target_open", map[string]any{"target_id": "localdesk"}))
	staleRef := mapString(opened, "ref")
	if staleRef == "" {
		t.Fatalf("the first process minted no local reference: %v", opened)
	}
	firstPID := first.proc.pid()
	if err := first.proc.stop(t, 20*time.Second); err != nil {
		t.Fatalf("stopping the first process (pid %d): %v", firstPID, err)
	}

	// The same address and configuration now serve a fresh process.
	second := startHTTP(t, dir, "agent", configPath, address, identity)
	defer closeHTTP(t, second)
	secondPID := second.proc.pid()
	if secondPID == firstPID {
		t.Fatalf("the second process reused pid %d", secondPID)
	}

	// The stale handle is unknown to the new process: no success payload and
	// no cross-process reuse.
	stale := callTool(t, ctx, second.sdkSession(t, ctx, ""), "rdp_snapshot", map[string]any{"local_target_ref": staleRef})
	if !stale.IsError {
		t.Fatalf("a handle from the previous process was accepted: %s", resultText(stale))
	}
	code, _ := faultOf(t, stale)
	t.Logf("stale handle fault after restart = %q", code)

	// A fresh handle from the new process works, proving the address and
	// configuration survived the restart while the identity did not.
	fresh := successMap(t, callTool(t, ctx, second.sdkSession(t, ctx, ""), "rdp_local_target_open", map[string]any{"target_id": "localdesk"}))
	freshRef := mapString(fresh, "ref")
	if freshRef == "" {
		t.Fatalf("the second process minted no local reference: %v", fresh)
	}
	if freshRef == staleRef {
		t.Fatalf("the restarted process reissued the stale reference %q", staleRef)
	}
}
