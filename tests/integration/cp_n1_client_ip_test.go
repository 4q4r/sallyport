//go:build acceptance

package integration

import (
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/4q4r/sallyport/internal/config"
)

// TestHTTPClientIPPolicyMigrationAndHandlers proves the selected client-IP
// policy from the migrated key reaches both real HTTP roles, that the
// projection owns a defensive copy, and that denial happens before token,
// SDK, dispatch or backend effects. The legacy security.ip_allowlist leaf is
// rejected with guidance naming this replacement (see
// TestLegacyIPAllowlistIsRejectedWithMigrationGuidance); the nonempty rule is
// carried by the documented migration to server.http.client_ip_allowlist.
func TestHTTPClientIPPolicyMigrationAndHandlers(t *testing.T) {
	// --- projection and normalization through the migrated key ---
	projDir := testDir(t, "c1-projection")
	cfg := newConfig(t, projDir)
	cfg.add(`
[server.http]
address = "127.0.0.1:9"
allowed_hosts = ["127.0.0.1:9"]
allowed_origins = ["http://127.0.0.1:9"]
max_request_body_bytes = 262144
client_ip_allowlist = ["192.0.2.5", "2001:db8::/32", "::ffff:192.0.2.0/120", "198.51.100.128/25"]
`)
	snapshot, err := config.Load(cfg.write())
	if err != nil {
		t.Fatalf("loading the migrated key: %v", err)
	}
	options, err := snapshot.ModeOptions("agent", "streamable-http")
	if err != nil {
		t.Fatalf("deriving the agent mode options: %v", err)
	}
	want := []string{"192.0.2.5/32", "2001:db8::/32", "192.0.2.0/24", "198.51.100.128/25"}
	got := options.HTTP.ClientIPPrefixes
	if len(got) != len(want) {
		t.Fatalf("projected %d prefixes, want %d: %v", len(got), len(want), got)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Fatalf("prefix[%d] = %s, want %s (masking and mapped-IPv4 normalization)", i, got[i], want[i])
		}
	}
	// The snapshot owns the copy: mutating one projection must not alter the
	// next one or the running configuration.
	got[0] = netip.MustParsePrefix("0.0.0.0/0")
	again, err := snapshot.ModeOptions("agent", "streamable-http")
	if err != nil {
		t.Fatalf("second projection: %v", err)
	}
	if again.HTTP.ClientIPPrefixes[0].String() != "192.0.2.5/32" {
		t.Fatalf("the projection shares mutable state: %s", again.HTTP.ClientIPPrefixes[0])
	}

	// Invalid entries reject with the selected key name before any listener.
	for _, entry := range []string{
		`"fe80::1%eth0/128"`,
		`"192.0.2.0 /24"`,
		`"::ffff:192.0.2.0/95"`,
		`"example.test"`,
		`"192.0.2.5/33"`,
		`"192.0.2.5", "192.0.2.5/32"`,
	} {
		dir := testDir(t, "c1-invalid")
		invalid := newConfig(t, dir)
		invalid.add(`
[server.http]
address = "127.0.0.1:9"
allowed_hosts = ["127.0.0.1:9"]
allowed_origins = ["http://127.0.0.1:9"]
client_ip_allowlist = [%s]
`, entry)
		_, loadErr := config.Load(invalid.write())
		if loadErr == nil {
			t.Fatalf("client_ip_allowlist entry %s was accepted", entry)
		}
		if !strings.Contains(loadErr.Error(), "client_ip_allowlist") {
			t.Fatalf("entry %s diagnostic does not name the key: %v", entry, loadErr)
		}
	}

	// --- both real HTTP roles with a nonempty rule that denies loopback ---
	trustDir := testDir(t, "c1-trust")
	identity := newTLSIdentity(t, trustDir)
	issuer := newTokenIssuer(t, "https://issuer.example")
	token := issuer.token(t, "alice", "sallyport.acceptance")
	for _, role := range []string{"agent", "serve"} {
		t.Run(role+"-denied-peer", func(t *testing.T) {
			dir := testDir(t, "c1-"+role+"-denied")
			port := freePort(t)
			address := "127.0.0.1:" + strconv.Itoa(port)
			denied := newConfig(t, dir)
			if role == "agent" {
				denied.localTarget(dir, "rdp_local_target_open", "rdp_snapshot")
			}
			denied.httpTLSNetwork(identity, address, 262144)
			denied.add(`
client_ip_allowlist = ["192.0.2.0/24"]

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
`, issuer.issuer, issuer.jwks, issuer.issuer)
			if role == "agent" {
				denied.add(`
[[access.grants]]
principal = "alice"
targets = ["localdesk"]
tools = ["rdp_local_target_open", "rdp_snapshot"]
credentials = []
raw_ssh = false
`)
			}
			session := startHTTP(t, dir, role, denied.write(), address, identity)
			defer closeHTTP(t, session)

			resp, err := session.client.Get(session.base + "/health")
			if err != nil {
				t.Fatalf("health: %v", err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("health from a denied peer = %d, want 200", resp.StatusCode)
			}

			// The PRM document is Bearer-exempt but never IP-exempt.
			prmResp, err := session.client.Get(session.base + "/.well-known/oauth-protected-resource")
			if err != nil {
				t.Fatalf("PRM: %v", err)
			}
			prmBody, _ := io.ReadAll(prmResp.Body)
			prmResp.Body.Close()
			if prmResp.StatusCode != http.StatusForbidden {
				t.Fatalf("PRM from a denied peer = %d, want 403: %s", prmResp.StatusCode, truncated(string(prmBody), 200))
			}
			if strings.Contains(string(prmBody), `"resource"`) {
				t.Fatalf("the denied peer received the PRM document: %s", truncated(string(prmBody), 200))
			}

			// A valid token does not rescue a denied peer, and no MCP envelope
			// or event stream is produced.
			status, headers, body := session.rpc(t, token, rawList("7"), map[string]string{"Mcp-Method": "tools/list"})
			if status != http.StatusForbidden {
				t.Fatalf("MCP from a denied peer with a valid token = %d, want 403: %s", status, truncated(string(body), 200))
			}
			if strings.Contains(headers.Get("Content-Type"), "event-stream") {
				t.Fatal("the denied peer opened an event stream")
			}
			if strings.Contains(string(body), `"jsonrpc"`) {
				t.Fatalf("the denied peer received an MCP envelope: %s", truncated(string(body), 200))
			}

			// Spoofed forwarding headers are never consulted.
			req, err := http.NewRequest(http.MethodPost, session.base+"/mcp", strings.NewReader(rawList("8")))
			if err != nil {
				t.Fatalf("building the spoofed request: %v", err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			req.Header.Set("Mcp-Protocol-Version", "2026-07-28")
			req.Header.Set("Mcp-Method", "tools/list")
			req.Header.Set("Authorization", "Bearer "+token)
			for _, header := range []string{"Forwarded", "X-Forwarded-For", "X-Real-IP"} {
				req.Header.Set(header, "127.0.0.1")
			}
			spoofed, err := session.client.Do(req)
			if err != nil {
				t.Fatalf("spoofed request: %v", err)
			}
			spoofed.Body.Close()
			if spoofed.StatusCode != http.StatusForbidden {
				t.Fatalf("spoofed forwarding headers changed the decision: %d", spoofed.StatusCode)
			}
		})
	}

	// --- allowed peer: health and PRM open, MCP still needs a token ---
	t.Run("allowed-peer-keeps-auth-and-origin", func(t *testing.T) {
		dir := testDir(t, "c1-allowed")
		port := freePort(t)
		address := "127.0.0.1:" + strconv.Itoa(port)
		allowed := newConfig(t, dir)
		allowed.localTarget(dir, "rdp_local_target_open", "rdp_snapshot")
		allowed.httpTLSNetwork(identity, address, 262144)
		allowed.add(`
client_ip_allowlist = ["127.0.0.1/32"]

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

[[access.grants]]
principal = "alice"
targets = ["localdesk"]
tools = ["rdp_local_target_open", "rdp_snapshot"]
credentials = []
raw_ssh = false
`, issuer.issuer, issuer.jwks, issuer.issuer)
		session := startHTTP(t, dir, "agent", allowed.write(), address, identity)
		defer closeHTTP(t, session)

		prm, err := session.client.Get(session.base + "/.well-known/oauth-protected-resource")
		if err != nil {
			t.Fatalf("PRM: %v", err)
		}
		prmBody, _ := io.ReadAll(prm.Body)
		prm.Body.Close()
		if prm.StatusCode != http.StatusOK {
			t.Fatalf("PRM from an allowed peer = %d, want 200: %s", prm.StatusCode, truncated(string(prmBody), 200))
		}

		status, _, body := session.rpc(t, "", rawList("9"), map[string]string{"Mcp-Method": "tools/list"})
		if status != http.StatusUnauthorized {
			t.Fatalf("MCP without a token from an allowed peer = %d, want 401: %s", status, truncated(string(body), 200))
		}
		status, headers, body := session.rpc(t, token, rawList("10"), map[string]string{"Mcp-Method": "tools/list"})
		if status != http.StatusOK {
			t.Fatalf("MCP with a token from an allowed peer = %d: %s", status, truncated(string(body), 300))
		}
		if !strings.Contains(headers.Get("Content-Type"), "text/event-stream") && !strings.Contains(headers.Get("Content-Type"), "application/json") {
			t.Fatalf("unexpected response content type %q", headers.Get("Content-Type"))
		}

		// The IP policy never relaxes Host or Origin checks.
		wrongHost, err := http.NewRequest(http.MethodPost, session.base+"/mcp", strings.NewReader(rawList("11")))
		if err != nil {
			t.Fatalf("wrong-host request: %v", err)
		}
		wrongHost.Host = "evil.example"
		wrongHost.Header.Set("Content-Type", "application/json")
		wrongHost.Header.Set("Accept", "application/json, text/event-stream")
		wrongHost.Header.Set("Mcp-Protocol-Version", "2026-07-28")
		wrongHost.Header.Set("Mcp-Method", "tools/list")
		wrongHost.Header.Set("Authorization", "Bearer "+token)
		hostResp, err := session.client.Do(wrongHost)
		if err != nil {
			t.Fatalf("wrong host: %v", err)
		}
		hostResp.Body.Close()
		if hostResp.StatusCode != http.StatusForbidden {
			t.Fatalf("a foreign Host from an allowed peer = %d, want 403", hostResp.StatusCode)
		}

		originRequest, err := http.NewRequest(http.MethodPost, session.base+"/mcp", strings.NewReader(rawList("12")))
		if err != nil {
			t.Fatalf("wrong-origin request: %v", err)
		}
		originRequest.Header.Set("Content-Type", "application/json")
		originRequest.Header.Set("Accept", "application/json, text/event-stream")
		originRequest.Header.Set("Mcp-Protocol-Version", "2026-07-28")
		originRequest.Header.Set("Mcp-Method", "tools/list")
		originRequest.Header.Set("Authorization", "Bearer "+token)
		originRequest.Header.Set("Origin", "https://evil.example")
		originResp, err := session.client.Do(originRequest)
		if err != nil {
			t.Fatalf("wrong origin: %v", err)
		}
		originResp.Body.Close()
		if originResp.StatusCode != http.StatusForbidden {
			t.Fatalf("a foreign Origin from an allowed peer = %d, want 403", originResp.StatusCode)
		}
	})
}
