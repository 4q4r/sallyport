package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

const (
	trustPendingID          = "0123456789abcdef0123456789abcdef"
	trustPendingFingerprint = "SHA256:fixture-fingerprint"
)

// pendingRow is one persisted pending trust record as the SSH facade reads it.
type pendingRow struct {
	ID          string `json:"id"`
	Host        string `json:"host"`
	Port        uint16 `json:"port"`
	Algorithm   string `json:"algorithm"`
	Fingerprint string `json:"fingerprint"`
	Key         string `json:"key"`
	KnownHosts  string `json:"known_hosts"`
}

// trustActionConfig writes one configuration whose single SSH target declares
// an operator trust pair, plus one pending record, and returns the config path
// with the resolved known-hosts path.
func trustActionConfig(t *testing.T) (string, string) {
	t.Helper()
	base := t.TempDir()
	secrets := filepath.Join(base, "secrets")
	if err := os.MkdirAll(secrets, 0o700); err != nil {
		t.Fatalf("mkdir secrets: %v", err)
	}
	knownHosts := filepath.Join(secrets, "known_hosts")
	pending := filepath.Join(secrets, "pending.jsonl")
	content := fmt.Sprintf(`
[targets.linux]
protocol = "ssh"
mode = "remote"
host = "shell.example.test"
port = 22
username = "deploy"
credential_ref = "c"

[targets.linux.trust]
known_hosts_file = "secrets/known_hosts"
pending_trust_file = "secrets/pending.jsonl"

[ssh]
allowed_hosts = ["*.example.test"]
allowed_resolved_ips = ["192.0.2.30"]

[credentials.c]
kind = "ssh_password"
password_file = "secrets/pass"

[output]
spool_directory = %q

[input]
staging_directory = %q

[logging]
destination = "file"
file_path = %q
`, filepath.Join(base, "out"), filepath.Join(base, "in"), filepath.Join(base, "diagnostics.log"))
	row, err := json.Marshal(pendingRow{
		ID:          trustPendingID,
		Host:        "shell.example.test",
		Port:        22,
		Algorithm:   "ssh-ed25519",
		Fingerprint: trustPendingFingerprint,
		Key:         base64.StdEncoding.EncodeToString([]byte("fixture-host-key-bytes")),
		KnownHosts:  knownHosts,
	})
	if err != nil {
		t.Fatalf("encode the pending record: %v", err)
	}
	if err := os.WriteFile(pending, append(row, '\n'), 0o600); err != nil {
		t.Fatalf("seeding the pending record: %v", err)
	}
	path := filepath.Join(base, "sallyport.toml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("writing the test configuration: %v", err)
	}
	return path, knownHosts
}

// trustRawActionConfig writes one raw-only configuration with the [ssh] trust
// pair (no named targets), plus one pending record, and returns the config
// path with the resolved known-hosts path. With allowRaw false raw SSH is
// disabled; with withKnownHosts false it omits ssh.known_hosts_file while
// keeping pending_trust_file.
func trustRawActionConfig(t *testing.T, allowRaw, withKnownHosts bool) (string, string) {
	t.Helper()
	base := t.TempDir()
	knownHosts := filepath.Join(base, "known_hosts")
	pending := filepath.Join(base, "pending.jsonl")
	raw := "false"
	if allowRaw {
		raw = "true"
	}
	sshSection := "allow_raw_targets = " + raw + "\nallowed_hosts = [\"*\"]\nallowed_resolved_ips = [\"*\"]\npending_trust_file = \"pending.jsonl\"\n"
	if withKnownHosts {
		sshSection += "known_hosts_file = \"known_hosts\"\n"
	}
	content := fmt.Sprintf(`
[ssh]
%s
[credentials.c]
kind = "ssh_password"
password_file = "secrets/pass"

[output]
spool_directory = %q

[input]
staging_directory = %q

[logging]
destination = "file"
file_path = %q
`, sshSection, filepath.Join(base, "out"), filepath.Join(base, "in"), filepath.Join(base, "diagnostics.log"))
	row, err := json.Marshal(pendingRow{
		ID:          trustPendingID,
		Host:        "203.0.113.77",
		Port:        22,
		Algorithm:   "ssh-ed25519",
		Fingerprint: trustPendingFingerprint,
		Key:         base64.StdEncoding.EncodeToString([]byte("fixture-host-key-bytes")),
		KnownHosts:  knownHosts,
	})
	if err != nil {
		t.Fatalf("encode the pending record: %v", err)
	}
	if err := os.WriteFile(pending, append(row, '\n'), 0o600); err != nil {
		t.Fatalf("seeding the pending record: %v", err)
	}
	path := filepath.Join(base, "sallyport.toml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("writing the test configuration: %v", err)
	}
	return path, knownHosts
}

// TestMainTrustUsesConfiguredTargetsWithoutAConnection proves the process wires
// the configured targets into the SSH facade, so a short-lived trust command
// lists and approves the configured pending keys without connecting first.
func TestMainTrustUsesConfiguredTargetsWithoutAConnection(t *testing.T) {
	configPath, knownHostsPath := trustActionConfig(t)
	code, stdout, stderr := runMain(t, context.Background(), []string{"trust", "pending", "-config", configPath}, "")
	if code != 0 {
		t.Fatalf("trust pending exit = %d stderr %q", code, stderr)
	}
	want := trustPendingID + "\tshell.example.test\t22\tssh-ed25519\t" + trustPendingFingerprint + "\n"
	if stdout != want {
		t.Fatalf("trust pending printed %q, want %q", stdout, want)
	}
	code, stdout, stderr = runMain(t, context.Background(), []string{
		"trust", "approve", "-config", configPath,
		"-id", trustPendingID, "-fingerprint", trustPendingFingerprint,
	}, "")
	if code != 0 {
		t.Fatalf("trust approve exit = %d stderr %q", code, stderr)
	}
	if stdout != "approved\n" {
		t.Fatalf("trust approve printed %q", stdout)
	}
	known, err := os.ReadFile(knownHostsPath)
	if err != nil {
		t.Fatalf("read known_hosts: %v", err)
	}
	wantKnown := "shell.example.test ssh-ed25519 " + base64.StdEncoding.EncodeToString([]byte("fixture-host-key-bytes")) + "\n"
	if string(known) != wantKnown {
		t.Fatalf("known_hosts = %q, want %q", known, wantKnown)
	}
	code, stdout, stderr = runMain(t, context.Background(), []string{"trust", "pending", "-config", configPath}, "")
	if code != 0 {
		t.Fatalf("trust pending exit = %d stderr %q", code, stderr)
	}
	if stdout != "" {
		t.Fatalf("approved entry is still pending: %q", stdout)
	}
}

// TestMainTrustSeedsRawEndpointPairWithoutNamedTargets proves a raw-only
// configuration seeds the [ssh] trust pair into the SSH facade, so the
// standalone trust command can list and approve a raw endpoint's pending key
// without any configured target profile.
func TestMainTrustSeedsRawEndpointPairWithoutNamedTargets(t *testing.T) {
	configPath, knownHostsPath := trustRawActionConfig(t, true, true)
	code, stdout, stderr := runMain(t, context.Background(), []string{"trust", "pending", "-config", configPath}, "")
	if code != 0 {
		t.Fatalf("trust pending exit = %d stderr %q", code, stderr)
	}
	want := trustPendingID + "\t203.0.113.77\t22\tssh-ed25519\t" + trustPendingFingerprint + "\n"
	if stdout != want {
		t.Fatalf("trust pending printed %q, want %q", stdout, want)
	}
	code, stdout, stderr = runMain(t, context.Background(), []string{
		"trust", "approve", "-config", configPath,
		"-id", trustPendingID, "-fingerprint", trustPendingFingerprint,
	}, "")
	if code != 0 {
		t.Fatalf("trust approve exit = %d stderr %q", code, stderr)
	}
	if stdout != "approved\n" {
		t.Fatalf("trust approve printed %q", stdout)
	}
	known, err := os.ReadFile(knownHostsPath)
	if err != nil {
		t.Fatalf("read known_hosts: %v", err)
	}
	wantKnown := "203.0.113.77 ssh-ed25519 " + base64.StdEncoding.EncodeToString([]byte("fixture-host-key-bytes")) + "\n"
	if string(known) != wantKnown {
		t.Fatalf("known_hosts = %q, want %q", known, wantKnown)
	}
	code, stdout, stderr = runMain(t, context.Background(), []string{"trust", "pending", "-config", configPath}, "")
	if code != 0 {
		t.Fatalf("trust pending exit = %d stderr %q", code, stderr)
	}
	if stdout != "" {
		t.Fatalf("approved raw entry is still pending: %q", stdout)
	}
}

// TestMainTrustDoesNotSeedRawPairWithoutKnownHostsFile proves a configuration
// without ssh.known_hosts_file does not register the raw pair, so pending rows
// in ssh.pending_trust_file are not offered for approval.
func TestMainTrustDoesNotSeedRawPairWithoutKnownHostsFile(t *testing.T) {
	configPath, _ := trustRawActionConfig(t, true, false)
	code, stdout, stderr := runMain(t, context.Background(), []string{"trust", "pending", "-config", configPath}, "")
	if code != 0 {
		t.Fatalf("trust pending exit = %d stderr %q", code, stderr)
	}
	if stdout != "" {
		t.Fatalf("trust pending printed raw entries without ssh.known_hosts_file: %q", stdout)
	}
}

// TestMainTrustDoesNotSeedRawPairWhenRawDisabled proves a configuration that
// sets both [ssh] trust paths but disables raw SSH does not register the
// synthetic carrier, so pending rows for raw endpoints are not offered.
func TestMainTrustDoesNotSeedRawPairWhenRawDisabled(t *testing.T) {
	configPath, _ := trustRawActionConfig(t, false, true)
	code, stdout, stderr := runMain(t, context.Background(), []string{"trust", "pending", "-config", configPath}, "")
	if code != 0 {
		t.Fatalf("trust pending exit = %d stderr %q", code, stderr)
	}
	if stdout != "" {
		t.Fatalf("trust pending printed raw entries while raw SSH is disabled: %q", stdout)
	}
}
