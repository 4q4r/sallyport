//go:build acceptance

package integration

import (
	"context"
	"encoding/json"
	"strconv"
	"testing"
	"time"
)

// TestHTTPTwoPrincipalHandleIsolation proves two verified OAuth principals on
// one process never share local-target handles or enumerations: each open
// returns a distinct private reference, and a foreign reference is rejected
// without exposing the owner's binding.
func TestHTTPTwoPrincipalHandleIsolation(t *testing.T) {
	dir := testDir(t, "principal-isolation")
	identity := newTLSIdentity(t, dir)
	issuer := newTokenIssuer(t, "https://issuer.example")
	port := freePort(t)
	address := "127.0.0.1:" + strconv.Itoa(port)
	cfg := newConfig(t, dir)
	cfg.httpTLSNetwork(identity, address, 262144)
	cfg.localTarget(dir, "rdp_local_target_open", "rdp_snapshot", "rdp_connections", "rdp_operation_list")
	cfg.add(`
[server.http.oauth]
enabled = true
issuer = %q
audience = "sallyport-acceptance"
required_scopes = ["sallyport.acceptance"]
metadata_path = "/.well-known/oauth-protected-resource"
jwks_url = %q

[[server.http.oauth.principal_mappings]]
issuer = %q
subject = "alice"
principal = "alice"

[[server.http.oauth.principal_mappings]]
issuer = %q
subject = "bob"
principal = "bob"

[[access.grants]]
principal = "alice"
targets = ["localdesk"]
tools = ["rdp_local_target_open", "rdp_snapshot", "rdp_connections", "rdp_operation_list"]
credentials = []
raw_ssh = false

[[access.grants]]
principal = "bob"
targets = ["localdesk"]
tools = ["rdp_local_target_open", "rdp_snapshot", "rdp_connections", "rdp_operation_list"]
credentials = []
raw_ssh = false
`, issuer.issuer, issuer.jwks, issuer.issuer, issuer.issuer)
	configPath := cfg.write()

	session := startHTTP(t, dir, "agent", configPath, address, identity)
	defer closeHTTP(t, session)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	alice := session.sdkSession(t, ctx, issuer.token(t, "alice", "sallyport.acceptance"))
	bob := session.sdkSession(t, ctx, issuer.token(t, "bob", "sallyport.acceptance"))

	aliceOpen := successMap(t, callTool(t, ctx, alice, "rdp_local_target_open", map[string]any{"target_id": "localdesk"}))
	aliceRef := mapString(aliceOpen, "ref")
	if aliceRef == "" {
		t.Fatalf("alice received no local reference: %v", aliceOpen)
	}
	bobOpen := successMap(t, callTool(t, ctx, bob, "rdp_local_target_open", map[string]any{"target_id": "localdesk"}))
	bobRef := mapString(bobOpen, "ref")
	if bobRef == "" {
		t.Fatalf("bob received no local reference: %v", bobOpen)
	}
	if aliceRef == bobRef {
		t.Fatalf("two principals received the same local reference %q", aliceRef)
	}

	// Bob may not act on alice's reference, and the failure must not expose her
	// binding. The access decision is zero-effect, so no operation exists after.
	foreign := callTool(t, ctx, bob, "rdp_snapshot", map[string]any{"local_target_ref": aliceRef})
	if !foreign.IsError {
		t.Fatalf("bob acted on alice's reference: %s", resultText(foreign))
	}
	code, _ := faultOf(t, foreign)
	t.Logf("foreign handle fault = %q (W9 taxonomy routed when not not_found)", code)
	// The success-only fields must never appear in a fault.
	text := resultText(foreign)
	var fault map[string]any
	if err := json.Unmarshal([]byte(text), &fault); err != nil {
		t.Fatalf("decoding the foreign-handle fault: %v", err)
	}
	for _, key := range []string{"binding", "capabilities"} {
		if _, present := fault[key]; present {
			t.Fatalf("a foreign-handle fault carries the success field %q: %s", key, text)
		}
	}

	// Enumeration is principal-scoped: bob never sees alice's endpoint.
	bobPage := successMap(t, callTool(t, ctx, bob, "rdp_connections", map[string]any{}))
	for _, raw := range mapSlice(bobPage, "items") {
		if item, ok := raw.(map[string]any); ok && mapString(item, "local_target_ref") == aliceRef {
			t.Fatalf("bob's connection list leaked alice's reference: %v", item)
		}
	}
	alicePage := successMap(t, callTool(t, ctx, alice, "rdp_connections", map[string]any{}))
	for _, raw := range mapSlice(alicePage, "items") {
		if item, ok := raw.(map[string]any); ok && mapString(item, "local_target_ref") == bobRef {
			t.Fatalf("alice's connection list leaked bob's reference: %v", item)
		}
	}

	// A foreign operation handle is uniformly rejected, never found by reuse.
	foreignOperation := callTool(t, ctx, alice, "rdp_operation_status", map[string]any{"operation_id": "0123456789abcdef0123456789abcdef"})
	if !foreignOperation.IsError {
		t.Fatalf("an unknown operation handle returned success: %s", resultText(foreignOperation))
	}
}
