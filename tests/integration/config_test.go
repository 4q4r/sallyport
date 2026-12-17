//go:build acceptance

package integration

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// configBuilder composes one real TOML configuration file in the test's
// disposable directory. Every path is absolute so the child process resolves
// the same files the test created; no default root is shared between runs.
type configBuilder struct {
	t   *testing.T
	dir string
	// top-level blocks that appear once each (server, targets, credentials,
	// access) are collected as pre-rendered fragments.
	prelude []string
	output  []string
	input   []string
	logging []string
}

func newConfig(t *testing.T, dir string) *configBuilder {
	t.Helper()
	root := filepath.Join(dir, "state")
	for _, name := range []string{"output", "input", "logs"} {
		if err := os.MkdirAll(filepath.Join(root, name), 0o700); err != nil {
			t.Fatalf("creating the %s root: %v", name, err)
		}
	}
	return &configBuilder{
		t:       t,
		dir:     dir,
		output:  []string{fmt.Sprintf("spool_directory = %q", filepath.Join(root, "output"))},
		input:   []string{fmt.Sprintf("staging_directory = %q", filepath.Join(root, "input"))},
		logging: []string{`level = "error"`, `destination = "stderr"`},
	}
}

func (c *configBuilder) add(block string, args ...any) *configBuilder {
	c.prelude = append(c.prelude, strings.TrimSpace(fmt.Sprintf(block, args...)))
	return c
}

func (c *configBuilder) outputKV(format string, args ...any) *configBuilder {
	c.output = append(c.output, fmt.Sprintf(format, args...))
	return c
}

func (c *configBuilder) inputKV(format string, args ...any) *configBuilder {
	c.input = append(c.input, fmt.Sprintf(format, args...))
	return c
}

func (c *configBuilder) httpTLS(identity *tlsIdentity, address string, bodyLimit int64) *configBuilder {
	c.add(`
[server.http]
address = %q
allowed_hosts = [%q]
allowed_origins = ["https://%s"]
max_request_body_bytes = %d
certificate_file = %q
key_file = %q
`, address, address, address, bodyLimit, identity.CertFile, identity.KeyFile)
	return c
}

// httpTLSNetwork is the TLS listener variant that additionally claims the
// network-enabled policy, which verified OAuth requires.
func (c *configBuilder) httpTLSNetwork(identity *tlsIdentity, address string, bodyLimit int64) *configBuilder {
	c.add(`
[server.http]
address = %q
network_enabled = true
allowed_hosts = [%q]
allowed_origins = ["https://%s"]
max_request_body_bytes = %d
certificate_file = %q
key_file = %q
`, address, address, address, bodyLimit, identity.CertFile, identity.KeyFile)
	return c
}

// outputLimits writes one internally consistent output limit set. The per
// result unread cap and the initial stream grant are always pinned below the
// aggregate unread cap so the documented cross-field invariants hold.
func (c *configBuilder) outputLimits(maxResponse, pageDefault, pageMax, unread int64) *configBuilder {
	initial := int64(65536)
	if unread < initial {
		initial = unread
	}
	c.outputKV("max_response_bytes = %d", maxResponse)
	c.outputKV("page_bytes_default = %d", pageDefault)
	c.outputKV("page_bytes_max = %d", pageMax)
	c.outputKV("max_unread_bytes = %d", unread)
	c.outputKV("max_unread_bytes_per_result = %d", unread)
	c.outputKV("initial_bytes_per_stream = %d", initial)
	// Keep rdp.inline_result_bytes consistent with max_response_bytes. The
	// envelope feasibility check (19 inline copies + 4096-byte reserve) rejects
	// the 32768-byte default when max_response_bytes is small; budget/bound
	// tests that do not exercise RDP inline result payloads still need a
	// loadable config.
	const (
		inlineReserve = int64(4096)
		inlineCopies  = int64(19)
		inlineDefault = int64(32768)
	)
	if maxInline := (maxResponse - inlineReserve) / inlineCopies; maxInline > 0 && maxInline < inlineDefault {
		c.add("[rdp]\ninline_result_bytes = %d", maxInline)
	}
	return c
}

func (c *configBuilder) inputLimits(chunk, maxUpload, maxStaging, maxUploads int64) *configBuilder {
	c.inputKV("chunk_bytes = %d", chunk)
	c.inputKV("max_upload_bytes = %d", maxUpload)
	c.inputKV("max_staging_bytes = %d", maxStaging)
	c.inputKV("max_uploads = %d", maxUploads)
	return c
}

// sshLive adds the operator SSH policy that admits exactly the approved
// Raspberry Pi target, its key credential and one registered profile.
func (c *configBuilder) sshLive(targetHost, keyFile, knownHosts, pendingTrust string, tools ...string) *configBuilder {
	quoted := make([]string, len(tools))
	for i, tool := range tools {
		quoted[i] = fmt.Sprintf("%q", tool)
	}
	c.add(`
[ssh]
allow_raw_targets = false
allowed_hosts = [%q]
allowed_resolved_ips = [%q]
`, targetHost, targetHost)
	c.add(`
[credentials.pi-key]
kind = "ssh_key"
key_file = %q
`, keyFile)
	c.add(`
[targets.pi]
protocol = "ssh"
mode = "remote"
host = %q
port = 22
username = "whoami"
credential_ref = "pi-key"
label = "Acceptance Raspberry Pi"
tools = [%s]
[targets.pi.trust]
known_hosts_file = %q
pending_trust_file = %q
`, targetHost, strings.Join(quoted, ", "), knownHosts, pendingTrust)
	return c
}

func (c *configBuilder) localTarget(allowedPath string, tools ...string) *configBuilder {
	quoted := make([]string, len(tools))
	for i, tool := range tools {
		quoted[i] = fmt.Sprintf("%q", tool)
	}
	c.add(`
[targets.localdesk]
protocol = "rdp"
mode = "local"
label = "Acceptance local desktop"
allowed_paths = [%q]
tools = [%s]
`, allowedPath, strings.Join(quoted, ", "))
	return c
}

// oauth binds protected principals to one issuer and allows each of them the
// same SSH target and tool family.
func (c *configBuilder) oauth(issuerURL, audience, jwksURL, metadataPath string, principals []string, tools []string) *configBuilder {
	mappings := strings.Builder{}
	for _, principal := range principals {
		fmt.Fprintf(&mappings, "\n[[server.http.oauth.principal_mappings]]\nissuer = %q\nsubject = %q\nprincipal = %q\n", issuerURL, principal, principal)
	}
	quotedTools := make([]string, len(tools))
	for i, tool := range tools {
		quotedTools[i] = fmt.Sprintf("%q", tool)
	}
	c.add(`
[server.http.oauth]
enabled = true
issuer = %q
audience = %q
required_scopes = ["sallyport.acceptance"]
metadata_path = %q
jwks_url = %q
%s`, issuerURL, audience, metadataPath, jwksURL, mappings.String())
	for _, principal := range principals {
		c.add(`
[[access.grants]]
principal = %q
targets = ["pi"]
tools = [%s]
credentials = ["pi-key"]
raw_ssh = false
`, principal, strings.Join(quotedTools, ", "))
	}
	return c
}

func (c *configBuilder) path() string {
	return filepath.Join(c.dir, "sallyport.toml")
}

func (c *configBuilder) render() string {
	var b strings.Builder
	for _, block := range c.prelude {
		b.WriteString(block)
		b.WriteString("\n\n")
	}
	if len(c.output) > 0 {
		b.WriteString("[output]\n")
		for _, line := range c.output {
			b.WriteString(line + "\n")
		}
		b.WriteString("\n")
	}
	if len(c.input) > 0 {
		b.WriteString("[input]\n")
		for _, line := range c.input {
			b.WriteString(line + "\n")
		}
		b.WriteString("\n")
	}
	b.WriteString("[logging]\n")
	for _, line := range c.logging {
		b.WriteString(line + "\n")
	}
	return b.String()
}

func (c *configBuilder) write() string {
	c.t.Helper()
	body := c.render()
	if err := os.WriteFile(c.path(), []byte(body), 0o600); err != nil {
		c.t.Fatalf("writing the acceptance configuration: %v", err)
	}
	return c.path()
}

// liveHost is the one approved live SSH acceptance endpoint.
const liveHost = "192.168.1.10"

// liveKey is the owner's existing ed25519 key that authenticates the target.
func liveKey(t *testing.T) string {
	t.Helper()
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("resolving the home directory: %v", err)
	}
	key := filepath.Join(home, ".ssh", "id_ed25519")
	if _, err := os.Stat(key); err != nil {
		t.Fatalf("the approved SSH key is unavailable: %v", err)
	}
	return key
}

// sshToolFamily lists every SSH lifecycle tool an acceptance grant needs. A
// remote SSH profile may only list names starting with "ssh_".
var sshToolFamily = []string{
	"ssh_connect",
	"ssh_reconnect",
	"ssh_close",
	"ssh_connections",
	"ssh_execute",
	"ssh_job_status",
	"ssh_job_cancel",
	"ssh_jobs",
	"ssh_jobs_resume",
	"ssh_output_read",
	"ssh_upload_begin",
	"ssh_upload_chunk",
	"ssh_upload_commit",
	"ssh_upload_abort",
	"ssh_upload_status",
}

// localRDPLifecycle lists the standalone local-target lifecycle tools.
var localRDPLifecycle = []string{
	"targets_list",
	"rdp_local_target_open",
	"rdp_upload_begin",
	"rdp_upload_chunk",
	"rdp_upload_commit",
	"rdp_upload_abort",
	"rdp_upload_status",
	"rdp_connections",
}
