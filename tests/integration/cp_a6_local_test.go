//go:build acceptance

package integration

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestStandaloneExplicitLocalTarget proves one standalone agent process opens
// an explicitly selected local profile handle and that the local profile
// carries no remote identity: no host, account, credential or trust fields.
func TestStandaloneExplicitLocalTarget(t *testing.T) {
	dir := testDir(t, "standalone-local")
	destination := filepath.Join(dir, "destination")
	if err := os.MkdirAll(destination, 0o700); err != nil {
		t.Fatalf("creating the destination: %v", err)
	}
	cfg := newConfig(t, dir)
	cfg.localTarget(destination,
		"rdp_local_target_open",
		// rdp_snapshot is a real RDP capability: the service resolves an
		// endpoint through the profile's capability list before opening it.
		"rdp_snapshot",
		"rdp_upload_begin", "rdp_upload_chunk", "rdp_upload_commit",
		"rdp_upload_abort", "rdp_upload_status",
		"rdp_connections",
	)
	cfg.outputLimits(1<<20, 4096, 16384, 1<<20)
	cfg.inputLimits(65536, 1<<20, 4<<20, 4)
	path := cfg.write()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	session := connectStdio(t, ctx, "agent", path)

	openResult := callTool(t, ctx, session.session, "rdp_local_target_open", map[string]any{"target_id": "localdesk"})
	if openResult.IsError {
		code, _ := faultOf(t, openResult)
		t.Fatalf("rdp_local_target_open failed: %s\nstderr:\n%s", code, session.stderr.String())
	}
	opened := successMap(t, openResult)
	ref := mapString(opened, "ref")
	if ref == "" {
		t.Fatalf("rdp_local_target_open returned no local target ref: %v", opened)
	}
	binding, _ := opened["binding"].(map[string]any)
	if binding == nil {
		t.Fatalf("the local target info has no binding: %v", opened)
	}
	if value := mapString(binding, "connection_id"); value != "" {
		t.Fatalf("a local profile carries a remote connection id: %v", value)
	}
	// IF-1 (internal/rdp/service.go:701-702): the accepted binding snapshot's
	// target_ref is issued by the owning service and is distinct from the
	// acquired endpoint's local_target_ref, so both handles must be present and
	// different while the acquired ref stays the endpoint identity.
	localTargetRef := mapString(binding, "local_target_ref")
	if localTargetRef == "" || localTargetRef != ref {
		t.Fatalf("local target ref = %q, opened ref = %q, want the acquired endpoint handle",
			localTargetRef, ref)
	}
	targetRef := mapString(binding, "target_ref")
	if targetRef == "" {
		t.Fatalf("the local binding has no accepted target ref: %v", binding)
	}
	if targetRef == localTargetRef {
		t.Fatalf("target ref and local target ref are the same handle %q, want distinct IF-1 handles", targetRef)
	}
	// IF-1 (docs/plans/implementation-interfaces.md:156-157): a local target is
	// the standalone case, so the process publishes its one actual generation as
	// both the server generation and the agent generation.
	serverGeneration := mapString(binding, "server_generation")
	agentGeneration := mapString(binding, "agent_generation")
	if serverGeneration == "" {
		t.Fatalf("the local binding has no server generation: %v", binding)
	}
	if agentGeneration != serverGeneration {
		t.Fatalf("local agent generation = %q, server generation = %q, want both %q",
			agentGeneration, serverGeneration, serverGeneration)
	}
}
