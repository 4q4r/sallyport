package config

import (
	"strings"
	"testing"
)

// TestLegacy25SemanticMigration exercises every legacy TOML leaf with a
// dedicated fixture. The strict unified loader does not read legacy files; it
// rejects each leaf with the exact migration disposition and never echoes
// inline secret material.
func TestLegacy25SemanticMigration(t *testing.T) {
	type migrationCase struct {
		file   string
		key    string
		want   []string
		secret string
	}
	cases := []migrationCase{
		{"01-target-host.toml", "[target].host", []string{"targets.<id>.host"}, ""},
		{"02-target-user.toml", "[target].user", []string{"targets.<id>.username"}, ""},
		{"03-target-domain.toml", "[target].domain", []string{"targets.<id>.domain"}, ""},
		{"04-target-password.toml", "[target].password", []string{"credentials.<ref>.password_file", "protected"}, "SENTINEL-SECRET-4"},
		{"05-target-pass-file.toml", "[target].pass_file", []string{"credentials.<ref>.password_file", "protected"}, "SENTINEL-PASS-5"},
		{"06-target-width.toml", "[target].width", []string{"targets.<id>.session.width"}, ""},
		{"07-target-height.toml", "[target].height", []string{"targets.<id>.session.height"}, ""},
		{"08-target-agent-exe.toml", "[target].agent_exe", []string{"targets.<id>.agent.binary"}, ""},
		{"09-target-no-agent.toml", "[target].no_agent", []string{"targets.<id>.agent.disabled"}, ""},
		{"10-target-tls-cert-sha256.toml", "[target].tls_cert_sha256", []string{"targets.<id>.trust.certificate_sha256"}, ""},
		{"11a-target-tls-skip-verify-true.toml", "[target].tls_skip_verify", []string{"insecure", "incompatible"}, ""},
		{"11b-target-tls-skip-verify-false.toml", "[target].tls_skip_verify", []string{"secure", "remove"}, ""},
		{"12-server-host.toml", "[server].host", []string{"server.http.address"}, ""},
		{"13-server-port.toml", "[server].port", []string{"server.http.address"}, ""},
		{"14a-server-allow-insecure-remote-true.toml", "[server].allow_insecure_remote", []string{"incompatible", "TLS"}, ""},
		{"14b-server-allow-insecure-remote-false.toml", "[server].allow_insecure_remote", []string{"remove", "secure"}, ""},
		{"15-server-auth-key.toml", "[server].auth_key", []string{"OAuth", "legacy"}, "SENTINEL-SECRET-15"},
		{"16-server-ssl-certfile.toml", "[server].ssl_certfile", []string{"server.http.certificate_file"}, ""},
		{"17-server-ssl-keyfile.toml", "[server].ssl_keyfile", []string{"server.http.key_file"}, ""},
		{"18-security-ip-allowlist.toml", "[security].ip_allowlist", []string{"server.http.client_ip_allowlist", "RemoteAddr"}, ""},
		{"19-security-enable-tier3.toml", "[security].enable_tier3", []string{"rdp.tools.tier3_enabled"}, ""},
		{"20a-security-disable-tier2-false.toml", "[security].disable_tier2", []string{"rdp.tools.tier2_enabled = true", "invert"}, ""},
		{"20b-security-disable-tier2-true.toml", "[security].disable_tier2", []string{"rdp.tools.tier2_enabled = false", "invert"}, ""},
		{"21-security-oauth-client-id.toml", "[security].oauth_client_id", []string{"resource server", "server.http.oauth"}, ""},
		{"22-security-oauth-client-secret.toml", "[security].oauth_client_secret", []string{"resource server", "no client secret"}, "SENTINEL-SECRET-22"},
		{"23-security-oauth-redirect-uris.toml", "[security].oauth_redirect_uris", []string{"resource server", "redirect"}, ""},
		{"24-tools-enable.toml", "[tools].enable", []string{"rdp.tools.enabled"}, ""},
		{"25-tools-exclude.toml", "[tools].exclude", []string{"rdp.tools.disabled"}, ""},
	}

	covered := map[string]bool{}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			_, err := Load(fixturePath("legacy/" + tc.file))
			if err == nil {
				t.Fatalf("legacy fixture %s was accepted", tc.file)
			}
			message := err.Error()
			if !strings.Contains(message, "legacy") {
				t.Fatalf("error does not identify a legacy key: %v", err)
			}
			if !strings.Contains(message, tc.key) {
				t.Fatalf("error %q does not name %s", message, tc.key)
			}
			for _, want := range tc.want {
				if !strings.Contains(message, want) {
					t.Fatalf("error %q does not contain %q", message, want)
				}
			}
			if tc.secret != "" && strings.Contains(message, tc.secret) {
				t.Fatalf("error echoed inline secret material: %q", message)
			}
			if tc.secret != "" && strings.Contains(message, "/tmp/opencode/SENTINEL") {
				t.Fatalf("error echoed a legacy credential path: %q", message)
			}
			covered[tc.key] = true
		})
	}

	// The 25 canonical leaves from source-audit Appendix B must all be covered.
	leaves := []string{
		"[target].host", "[target].user", "[target].domain", "[target].password",
		"[target].pass_file", "[target].width", "[target].height", "[target].agent_exe",
		"[target].no_agent", "[target].tls_cert_sha256", "[target].tls_skip_verify",
		"[server].host", "[server].port", "[server].allow_insecure_remote",
		"[server].auth_key", "[server].ssl_certfile", "[server].ssl_keyfile",
		"[security].ip_allowlist", "[security].enable_tier3", "[security].disable_tier2",
		"[security].oauth_client_id", "[security].oauth_client_secret",
		"[security].oauth_redirect_uris", "[tools].enable", "[tools].exclude",
	}
	if len(leaves) != 25 {
		t.Fatalf("leaf inventory has %d entries", len(leaves))
	}
	for _, leaf := range leaves {
		if !covered[leaf] {
			t.Fatalf("legacy leaf %s has no semantic fixture", leaf)
		}
	}
}
