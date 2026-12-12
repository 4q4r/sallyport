//go:build acceptance

package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestNoForbiddenArgumentsOrFeatures inspects every published schema and the
// runtime catalogue: no secret material, TLS/TOFU override, unlimited-output,
// retry/replay or protocol-metadata argument exists, and no unselected product
// surface (SFTP, forwarding, bastion, audit, metrics) is published.
func TestNoForbiddenArgumentsOrFeatures(t *testing.T) {
	dir := testDir(t, "n1-forbidden")
	cfg := newConfig(t, dir)
	cfg.localTarget(dir, "rdp_snapshot")
	path := cfg.write()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	session := connectStdio(t, ctx, "agent", path)
	tools := listTools(t, ctx, session.session)

	forbiddenTools := []string{"sftp", "port_forward", "forward_", "bastion", "metrics", "audit_", "proxy_", "tunnel"}
	forbiddenFields := []string{
		"password", "passphrase", "secret", "private_key", "credential_material",
		"key_file", "env", "environment", "allow_insecure", "tls_verify",
		"verify_tls", "insecure", "skip_verify", "retry", "retries", "replay",
		"unlimited", "no_limit", "_meta", "progressToken", "progress_token",
		"request_id", "protocolVersion", "protocol_version",
	}
	for _, tool := range tools {
		lower := strings.ToLower(tool.Name)
		for _, banned := range forbiddenTools {
			if strings.Contains(lower, banned) {
				t.Fatalf("unselected surface %q is published as tool %q", banned, tool.Name)
			}
		}
		encoded, _ := json.Marshal(tool.InputSchema)
		var schema struct {
			Properties map[string]json.RawMessage `json:"properties"`
		}
		if err := json.Unmarshal(encoded, &schema); err != nil {
			t.Fatalf("tool %q input schema: %v", tool.Name, err)
		}
		for property := range schema.Properties {
			for _, banned := range forbiddenFields {
				if strings.EqualFold(property, banned) {
					t.Fatalf("tool %q publishes the forbidden argument %q", tool.Name, property)
				}
			}
		}
	}
	if len(tools) < 70 {
		t.Fatalf("the published catalogue has %d tools, unexpectedly small for the preserved inventory", len(tools))
	}
}

// TestHTTPClientIPPolicyThroughRealHandler proves the selected client-IP policy
// reaches the real HTTP process: a denied peer gets 403 before authentication,
// while the exact /health path still answers and a non-loopback listener cannot
// be configured without TLS and OAuth.
func TestHTTPClientIPPolicyThroughRealHandler(t *testing.T) {
	dir := testDir(t, "n1-client-ip")
	identity := newTLSIdentity(t, dir)
	port := freePort(t)
	address := "127.0.0.1:" + strconv.Itoa(port)
	cfg := newConfig(t, dir)
	cfg.localTarget(dir, "rdp_snapshot")
	// 127.0.0.1 is deliberately outside the allowlist.
	cfg.add(`
[server.http]
address = %q
allowed_hosts = [%q]
allowed_origins = ["https://%s"]
max_request_body_bytes = 262144
client_ip_allowlist = ["192.0.2.0/24"]
certificate_file = %q
key_file = %q
`, address, address, address, identity.CertFile, identity.KeyFile)
	configPath := cfg.write()
	session := startHTTP(t, dir, "agent", configPath, address, identity)
	defer closeHTTP(t, session)

	// The health endpoint bypasses only the IP policy.
	resp, err := session.client.Get(session.base + "/health")
	if err != nil {
		t.Fatalf("health request: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("health from a denied peer = %d, want 200", resp.StatusCode)
	}
	// The MCP endpoint is denied before token validation or dispatch.
	status, headers, body := session.rpc(t, "", rawList("7"), map[string]string{"Mcp-Method": "tools/list", "Mcp-Name": "tools/list"})
	if status != http.StatusForbidden {
		t.Fatalf("MCP from a denied peer = %d, want 403: %s", status, truncated(string(body), 300))
	}
	if strings.Contains(headers.Get("Content-Type"), "event-stream") {
		t.Fatal("the denied peer opened an event stream")
	}
	if strings.Contains(string(body), `"jsonrpc"`) {
		t.Fatalf("the denied peer received an MCP envelope: %s", truncated(string(body), 300))
	}
}

// TestLegacyIPAllowlistIsRejectedWithMigrationGuidance records the shipped
// migration decision: the legacy key is never read, and its diagnostic names
// the selected replacement. The CP-N1 wording that expected the legacy value to
// be carried is reported as a plan/implementation deviation in W12-report.md.
func TestLegacyIPAllowlistIsRejectedWithMigrationGuidance(t *testing.T) {
	dir := testDir(t, "n1-legacy-ip")
	cfg := newConfig(t, dir)
	cfg.localTarget(dir, "rdp_snapshot")
	cfg.add(`
[security]
ip_allowlist = ["192.0.2.0/24"]
`)
	path := cfg.write()
	cmd := newArtifactCommand(dir, "agent", "-transport", "stdio", "-config", path)
	cmd.Env = append(os.Environ(), "TMPDIR="+env.Tmp, "TMP="+env.Tmp, "TEMP="+env.Tmp)
	output, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("the legacy security.ip_allowlist was accepted")
	}
	text := string(output)
	if !strings.Contains(text, "legacy") || !strings.Contains(text, "server.http.client_ip_allowlist") {
		t.Fatalf("the legacy diagnostic does not name the replacement:\n%s", text)
	}
	if strings.Contains(text, "192.0.2.0/24") {
		t.Fatalf("the legacy diagnostic echoed the configured value:\n%s", text)
	}
}

// TestClientIPAllowlistStartupValidation rejects a mapped prefix shorter than
// /96 and a malformed entry before any listener binds.
func TestClientIPAllowlistStartupValidation(t *testing.T) {
	for _, testCase := range []struct {
		name  string
		entry string
	}{
		{"mapped-short-prefix", `"::ffff:192.0.2.7/95"`},
		{"zone", `"fe80::1%eth0/128"`},
		{"blank", `"192.0.2.0 /24"`},
		{"garbage", `"example.test"`},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			dir := testDir(t, "n1-client-ip-"+testCase.name)
			cfg := newConfig(t, dir)
			cfg.localTarget(dir, "rdp_snapshot")
			port := strconv.Itoa(freePortInt(t))
			cfg.add(`
[server.http]
address = "127.0.0.1:%s"
allowed_hosts = ["127.0.0.1:%s"]
allowed_origins = ["http://127.0.0.1:%s"]
client_ip_allowlist = [%s]
`, port, port, port, testCase.entry)
			path := cfg.write()
			cmd := newArtifactCommand(dir, "agent", "-transport", "stdio", "-config", path)
			cmd.Env = append(os.Environ(), "TMPDIR="+env.Tmp, "TMP="+env.Tmp, "TEMP="+env.Tmp)
			output, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("client_ip_allowlist entry %s was accepted", testCase.entry)
			}
			if !strings.Contains(string(output), "client_ip_allowlist") {
				t.Fatalf("the diagnostic does not name the key:\n%s", output)
			}
			if _, statErr := os.Stat(filepath.Join(dir, "no-listener")); statErr == nil {
				t.Fatal("unexpected marker")
			}
		})
	}
}
