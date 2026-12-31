package config

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/output"
)

func fixturePath(name string) string {
	return filepath.Join("..", "..", "testdata", "config", filepath.FromSlash(name))
}

func loadFixture(t *testing.T, name string) *Snapshot {
	t.Helper()
	snap, err := Load(fixturePath(name))
	if err != nil {
		t.Fatalf("Load(%s): %v", name, err)
	}
	return snap
}

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "sallyport.toml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func loadBody(t *testing.T, body string) (*Snapshot, error) {
	t.Helper()
	return Load(writeConfig(t, body))
}

func mustLoad(t *testing.T, body string) *Snapshot {
	t.Helper()
	snap, err := loadBody(t, body)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return snap
}

func mustFail(t *testing.T, body, wantKey string) {
	t.Helper()
	_, err := loadBody(t, body)
	if err == nil {
		t.Fatalf("Load succeeded, want error containing %q", wantKey)
	}
	if wantKey != "" && !strings.Contains(err.Error(), wantKey) {
		t.Fatalf("error %q does not contain %q", err, wantKey)
	}
}

func TestLoadDefaults(t *testing.T) {
	snap := loadFixture(t, "minimal.toml")
	if !filepath.IsAbs(snap.SourcePath()) {
		t.Fatalf("SourcePath = %q, want absolute", snap.SourcePath())
	}
	limits := snap.Limits()
	want := contract.Limits{
		Timeouts: contract.Timeouts{
			RequestRead:   30 * time.Second,
			Request:       660 * time.Second,
			QueueWait:     30 * time.Second,
			ShutdownGrace: 10 * time.Second,
		},
		Output: contract.OutputLimits{
			MaxResponseBytes:        3_145_728,
			PageBytesDefault:        1_048_576,
			PageBytesMax:            1_048_576,
			MaxUnreadBytes:          67_108_864,
			MaxUnreadBytesPerResult: 8_388_608,
			InitialBytesPerStream:   65_536,
			MaxResults:              384,
			MaxBlocks:               128,
			ResultIdleTTL:           600 * time.Second,
		},
		Input: contract.InputLimits{
			ChunkBytes:      65_536,
			MaxUploadBytes:  268_435_456,
			MaxStagingBytes: 1_073_741_824,
			MaxUploads:      16,
			UploadIdleTTL:   600 * time.Second,
		},
		SSH: contract.SSHLimits{
			MaxConnections:         16,
			MaxJobs:                256,
			MaxJobsPerConnection:   50,
			MaxQueuedPerConnection: 32,
			ConnectTimeout:         10 * time.Second,
			CommandTimeout:         30 * time.Second,
			CommandTimeoutMax:      600 * time.Second,
			Retry: contract.RetryPolicy{
				Retries:      2,
				InitialDelay: 250 * time.Millisecond,
				MaxDelay:     4 * time.Second,
			},
		},
		RDP: contract.RDPLimits{
			MaxConnections:    8,
			MaxOperations:     128,
			MaxPendingTasks:   32,
			MaxTaskRecords:    256,
			MaxTaskHistory:    100,
			MaxTransfers:      16,
			WindowChunks:      1,
			ChunkBytes:        65_536,
			InlineResultBytes: 32_768,
			ConnectTimeout:    20 * time.Second,
			ShellTimeout:      30 * time.Second,
			ShellTimeoutMax:   600 * time.Second,
			ToolTimeout:       180 * time.Second,
			ToolTimeoutMax:    600 * time.Second,
			MaxElements:       500,
			MaxImageWidth:     16_384,
			MaxImagePixels:    16_777_216,
			Retry: contract.RetryPolicy{
				Retries:      2,
				InitialDelay: 250 * time.Millisecond,
				MaxDelay:     4 * time.Second,
			},
		},
		ListItemsMax:     1_000,
		MaxArgumentBytes: 4_194_304,
	}
	if limits != want {
		t.Fatalf("default Limits mismatch:\n got %#v\nwant %#v", limits, want)
	}

	opts, err := snap.ModeOptions("serve", "stdio")
	if err != nil {
		t.Fatalf("ModeOptions(serve, stdio): %v", err)
	}
	if opts.StdioMaxRequestBytes != 4_194_304 {
		t.Fatalf("StdioMaxRequestBytes = %d", opts.StdioMaxRequestBytes)
	}
	if !reflect.DeepEqual(opts.HTTP, HTTPOptions{}) {
		t.Fatalf("stdio projection carries HTTP options: %#v", opts.HTTP)
	}
	if opts.Logging != (LoggingOptions{Level: "info", Destination: "stderr", MaxFileBytes: 10_485_760, MaxFiles: 3}) {
		t.Fatalf("Logging = %#v", opts.Logging)
	}
	if _, err := snap.ModeOptions("serve", "streamable-http"); err == nil {
		t.Fatal("HTTP projection without allowed hosts/origins succeeded")
	}

	policy := snap.Policy()
	if policy.LocalPrincipal != "local" {
		t.Fatalf("LocalPrincipal = %q", policy.LocalPrincipal)
	}
	if policy.AllowRawSSH {
		t.Fatal("AllowRawSSH = true by default")
	}
	if policy.SSHKnownHostsFile != "" || policy.SSHPendingTrustFile != "" {
		t.Fatalf("default SSH trust paths = %q, %q", policy.SSHKnownHostsFile, policy.SSHPendingTrustFile)
	}
	if len(policy.Targets) != 0 || len(policy.Credentials) != 0 || len(policy.Grants) != 0 {
		t.Fatalf("unexpected policy content: %#v", policy)
	}
	tools := snap.RDPTools()
	if !tools.Tier2Enabled || tools.Tier3Enabled || len(tools.Enabled) != 0 || len(tools.Disabled) != 0 {
		t.Fatalf("default RDP tool policy = %#v", tools)
	}
}

// TestShippedOutputLimitsBuildTheRealStore proves the documented output
// defaults reach the runtime spool constructor, not just the config package's
// own feasibility arithmetic. The fixture omits every output key, so the
// limits below are the shipped values, and the store's own budget check must
// accept them.
func TestShippedOutputLimitsBuildTheRealStore(t *testing.T) {
	snap := loadFixture(t, "minimal.toml")
	store, err := output.NewStore(
		output.Options{
			Limits:     snap.Limits().Output,
			Generation: contract.Generation("shipped-defaults"),
		},
		output.Dependencies{
			OpenFile: func(string) (*os.File, error) {
				return nil, errors.New("shipped defaults must not touch the filesystem")
			},
			RemoveFile: func(string) error { return nil },
			Authorizer: shippedLimitsAuthorizer{},
			Clock:      shippedLimitsClock{},
			NewID:      func() (string, error) { return "shipped-defaults", nil },
		},
	)
	if err != nil {
		t.Fatalf("output.NewStore with the shipped defaults: %v", err)
	}
	if err := store.Close(context.Background()); err != nil {
		t.Fatalf("closing the store: %v", err)
	}
}

type shippedLimitsAuthorizer struct{}

func (shippedLimitsAuthorizer) Check(context.Context, contract.Owner, contract.Binding, contract.ToolName) error {
	return nil
}

type shippedLimitsClock struct{}

func (shippedLimitsClock) Now() time.Time { return time.Unix(0, 0).UTC() }

func (shippedLimitsClock) NewTimer(time.Duration) contract.Timer { return shippedLimitsTimer{} }

type shippedLimitsTimer struct{}

func (shippedLimitsTimer) C() <-chan time.Time { return nil }

func (shippedLimitsTimer) Stop() bool { return true }

func TestLoadIntegrated(t *testing.T) {
	snap := loadFixture(t, "integrated.toml")
	limits := snap.Limits()
	if limits.RDP.ShellTimeout != 30*time.Second || limits.RDP.MaxOperations != 128 {
		t.Fatalf("global limits mutated by profile: %#v", limits.RDP)
	}

	policy := snap.Policy()
	if !policy.AllowRawSSH {
		t.Fatal("raw SSH not enabled")
	}
	if got, want := policy.AllowedSSHHosts, []string{"*.example.test", "192.0.2.30"}; !equalStrings(got, want) {
		t.Fatalf("AllowedSSHHosts = %#v, want %#v", got, want)
	}
	if got, want := policy.AllowedSSHResolvedIPs, mustAddrs(t, "192.0.2.30", "2001:db8:2::1"); !equalAddrs(got, want) {
		t.Fatalf("AllowedSSHResolvedIPs = %#v, want %#v", got, want)
	}

	targets := map[contract.TargetID]contract.Target{}
	for _, target := range policy.Targets {
		targets[target.ID] = target
	}
	win, ok := targets["win"]
	if !ok {
		t.Fatal("win target missing")
	}
	if win.Protocol != "rdp" || win.Mode != "remote" || win.Host != "192.0.2.20" || win.Port != 3389 {
		t.Fatalf("win identity = %#v", win)
	}
	if win.Username != "administrator" || win.Domain != "LAB" || win.CredentialRef != "win-password" {
		t.Fatalf("win account = %#v", win)
	}
	if win.Limits.RDP.MaxImageWidth != 1920 || win.Limits.Output.PageBytesDefault != 32_768 {
		t.Fatalf("win narrowed limits = %#v", win.Limits)
	}
	if win.Limits.RDP.ShellTimeout != 20*time.Second || win.Limits.RDP.ToolTimeout != 120*time.Second || win.Limits.RDP.MaxOperations != 64 {
		t.Fatalf("win timeout/operation narrowing = %#v", win.Limits.RDP)
	}
	if win.Session.Width != 1280 || win.Session.Height != 800 || win.Agent.Binary == "" {
		t.Fatalf("win session/agent = %#v", win)
	}
	if win.Trust.CertificateSHA256 == "" {
		t.Fatal("win pin missing")
	}

	linux := targets["linux"]
	if linux.Protocol != "ssh" || linux.Host != "shell.example.test" || linux.Port != 22 {
		t.Fatalf("linux identity = %#v", linux)
	}
	if got, want := linux.AllowedResolvedIPs, mustAddrs(t, "192.0.2.30"); !equalAddrs(got, want) {
		t.Fatalf("linux resolved IPs = %#v, want %#v", got, want)
	}
	if linux.Trust.KnownHostsFile != filepath.Join(filepath.Dir(snap.SourcePath()), "secrets", "known_hosts") {
		t.Fatalf("known_hosts path = %q", linux.Trust.KnownHostsFile)
	}

	creds := map[contract.CredentialRef]contract.CredentialSource{}
	for _, cred := range policy.Credentials {
		creds[cred.Ref] = cred
	}
	if got := creds["win-password"].PasswordFile; got != filepath.Join(filepath.Dir(snap.SourcePath()), "secrets", "win.pass") {
		t.Fatalf("win password path = %q", got)
	}
	if got := creds["ssh-key"].KeyFile; got != filepath.Join(filepath.Dir(snap.SourcePath()), "secrets", "id_ed25519") {
		t.Fatalf("ssh key path = %q", got)
	}
	if got := creds["ssh-key"].PassphraseFile; got != filepath.Join(filepath.Dir(snap.SourcePath()), "secrets", "id_ed25519.pass") {
		t.Fatalf("ssh passphrase path = %q", got)
	}

	wantPrefixes := []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("2001:db8:1::/48"),
		netip.MustParsePrefix("198.51.100.0/24"),
	}
	for _, tc := range []struct {
		mode      contract.ProcessMode
		transport contract.Transport
	}{{"serve", "streamable-http"}, {"agent", "streamable-http"}} {
		opts, err := snap.ModeOptions(tc.mode, tc.transport)
		if err != nil {
			t.Fatalf("ModeOptions(%s, %s): %v", tc.mode, tc.transport, err)
		}
		if !equalPrefixes(opts.HTTP.ClientIPPrefixes, wantPrefixes) {
			t.Fatalf("%s prefixes = %#v, want %#v", tc.mode, opts.HTTP.ClientIPPrefixes, wantPrefixes)
		}
		if opts.HTTP.Address != "127.0.0.1:8443" || !opts.HTTP.NetworkEnabled {
			t.Fatalf("%s HTTP = %#v", tc.mode, opts.HTTP)
		}
		if !opts.HTTP.OAuth.Enabled || opts.HTTP.OAuth.Audience != "sallyport" || len(opts.HTTP.OAuth.PrincipalMappings) != 1 {
			t.Fatalf("%s OAuth = %#v", tc.mode, opts.HTTP.OAuth)
		}
	}
	if _, err := snap.ModeOptions("serve", "rdpvc"); err == nil {
		t.Fatal("serve/rdpvc accepted")
	}
	if _, err := snap.ModeOptions("bogus", "stdio"); err == nil {
		t.Fatal("unknown mode accepted")
	}
	if _, err := snap.ModeOptions("agent", "bogus"); err == nil {
		t.Fatal("unknown transport accepted")
	}
}

func TestLoadStandaloneLocal(t *testing.T) {
	snap := loadFixture(t, "standalone-local.toml")
	policy := snap.Policy()
	if len(policy.Targets) != 1 {
		t.Fatalf("targets = %#v", policy.Targets)
	}
	local := policy.Targets[0]
	if local.ID != "localdesk" || local.Protocol != "rdp" || local.Mode != "local" {
		t.Fatalf("local target = %#v", local)
	}
	if local.Host != "" || local.Port != 0 || local.Username != "" || local.Domain != "" || local.CredentialRef != "" {
		t.Fatalf("local target carries remote identity: %#v", local)
	}
	if local.Session != (contract.SessionOptions{}) || local.Agent != (contract.AgentOptions{}) || local.Trust != (contract.TrustPolicy{}) {
		t.Fatalf("local target carries outbound settings: %#v", local)
	}
	if local.Limits.RDP.MaxImageWidth != 1920 || local.Limits.Output.PageBytesDefault != 32_768 {
		t.Fatalf("local narrowed limits = %#v", local.Limits)
	}
	if _, err := snap.ModeOptions("serve", "streamable-http"); err == nil {
		t.Fatal("controller mode accepted a local profile")
	}
	if _, err := snap.ModeOptions("agent", "streamable-http"); err != nil {
		t.Fatalf("agent HTTP rejected local profile: %v", err)
	}
	if _, err := snap.ModeOptions("agent", "stdio"); err != nil {
		t.Fatalf("agent stdio rejected local profile: %v", err)
	}
}

func TestSingleFileResolutionAndNoPrecedence(t *testing.T) {
	a := t.TempDir()
	b := t.TempDir()
	bodyA := "[rdp.tools]\ntier3_enabled = true\n"
	bodyB := "[rdp.tools]\ntier3_enabled = false\n"
	pathA := filepath.Join(a, "a.toml")
	pathB := filepath.Join(b, "b.toml")
	if err := os.WriteFile(pathA, []byte(bodyA), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pathB, []byte(bodyB), 0o600); err != nil {
		t.Fatal(err)
	}
	// A same-named config in the working directory must not take precedence.
	if err := os.WriteFile(filepath.Join(b, "sallyport.toml"), []byte(bodyA), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(b)
	t.Setenv("WIN_RDP_TARGET_PASS", "must-not-be-read")
	t.Setenv("WIN_RDP_MCP_AUTH_KEY", "must-not-be-read")
	t.Setenv("WIN_RDP_MCP_OAUTH_CLIENT_SECRET", "must-not-be-read")

	snap, err := Load(pathB)
	if err != nil {
		t.Fatalf("Load(b): %v", err)
	}
	if snap.RDPTools().Tier3Enabled {
		t.Fatal("loaded tier3_enabled from the wrong file or environment")
	}
	want, _ := filepath.Abs(pathB)
	if snap.SourcePath() != want {
		t.Fatalf("SourcePath = %q, want %q", snap.SourcePath(), want)
	}

	rel, err := Load("b.toml")
	if err != nil {
		t.Fatalf("Load(relative): %v", err)
	}
	if rel.SourcePath() != want {
		t.Fatalf("relative SourcePath = %q, want %q", rel.SourcePath(), want)
	}

	if _, err := Load(""); err == nil {
		t.Fatal("Load(\"\") succeeded; implicit discovery is forbidden")
	}
	if _, err := Load(filepath.Join(a, "missing.toml")); err == nil {
		t.Fatal("missing explicit config succeeded")
	}

	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	homeConfig := filepath.Join(home, "sallyport.toml")
	if err := os.WriteFile(homeConfig, []byte(bodyA), 0o600); err != nil {
		t.Fatal(err)
	}
	snapHome, err := Load("~/sallyport.toml")
	if err != nil {
		t.Fatalf("Load(~): %v", err)
	}
	if !strings.HasPrefix(snapHome.SourcePath(), home) {
		t.Fatalf("home SourcePath = %q, want under %q", snapHome.SourcePath(), home)
	}
	if _, err := Load("~/missing.toml"); err == nil {
		t.Fatal("missing home config succeeded")
	}
}

func TestRelativeOperatorPathsResolveOnce(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sallyport.toml")
	body := `
[server.http]
certificate_file = "certs/server.pem"
key_file = "certs/server.key"
allowed_hosts = ["mcp.example.test"]
allowed_origins = ["https://app.example.test"]

[logging]
destination = "file"
file_path = "logs/sallyport.log"

[output]
spool_directory = "spool"

[input]
staging_directory = "staging"

[targets.win]
protocol = "rdp"
mode = "remote"
host = "192.0.2.20"
username = "administrator"
credential_ref = "win-password"

[targets.win.trust]
certificate_sha256 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"

[credentials.win-password]
kind = "rdp_password"
password_file = "secrets/win.pass"
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	snap, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	opts, err := snap.ModeOptions("agent", "stdio")
	if err != nil {
		t.Fatalf("ModeOptions: %v", err)
	}
	if opts.OutputDirectory != filepath.Join(dir, "spool") {
		t.Fatalf("OutputDirectory = %q", opts.OutputDirectory)
	}
	if opts.InputDirectory != filepath.Join(dir, "staging") {
		t.Fatalf("InputDirectory = %q", opts.InputDirectory)
	}
	if opts.Logging.FilePath != filepath.Join(dir, "logs", "sallyport.log") {
		t.Fatalf("Logging.FilePath = %q", opts.Logging.FilePath)
	}
	opts, err = snap.ModeOptions("serve", "streamable-http")
	if err != nil {
		t.Fatalf("HTTP ModeOptions: %v", err)
	}
	if opts.HTTP.CertificateFile != filepath.Join(dir, "certs", "server.pem") {
		t.Fatalf("CertificateFile = %q", opts.HTTP.CertificateFile)
	}
	if opts.HTTP.KeyFile != filepath.Join(dir, "certs", "server.key") {
		t.Fatalf("KeyFile = %q", opts.HTTP.KeyFile)
	}
	policy := snap.Policy()
	if policy.Credentials[0].PasswordFile != filepath.Join(dir, "secrets", "win.pass") {
		t.Fatalf("PasswordFile = %q", policy.Credentials[0].PasswordFile)
	}
}

func TestSSHTrustFilePaths(t *testing.T) {
	dir := t.TempDir()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	body := `
[ssh]
allowed_hosts = ["*"]
allowed_resolved_ips = ["*"]
known_hosts_file = "secrets/known_hosts"
pending_trust_file = "secrets/pending_trust"

[targets.linux]
protocol = "ssh"
mode = "remote"
host = "shell.example.test"
username = "deploy"
credential_ref = "ssh-key"
tools = ["ssh_execute"]

[targets.linux.trust]
known_hosts_file = "secrets/profile_known_hosts"

[credentials.ssh-key]
kind = "ssh_key"
key_file = "secrets/id_ed25519"
`
	path := filepath.Join(dir, "sallyport.toml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	snap, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	policy := snap.Policy()
	if policy.SSHKnownHostsFile != filepath.Join(dir, "secrets", "known_hosts") {
		t.Fatalf("SSHKnownHostsFile = %q", policy.SSHKnownHostsFile)
	}
	if policy.SSHPendingTrustFile != filepath.Join(dir, "secrets", "pending_trust") {
		t.Fatalf("SSHPendingTrustFile = %q", policy.SSHPendingTrustFile)
	}
	if len(policy.Targets) != 1 {
		t.Fatalf("targets = %#v", policy.Targets)
	}
	wantProfileTrust := contract.TrustPolicy{KnownHostsFile: filepath.Join(dir, "secrets", "profile_known_hosts")}
	if policy.Targets[0].Trust != wantProfileTrust {
		t.Fatalf("named profile trust = %#v, want %#v", policy.Targets[0].Trust, wantProfileTrust)
	}

	cases := []struct {
		name    string
		set     bool
		known   string
		pending string
		wantKH  string
		wantPT  string
	}{
		{"absolute", true, filepath.Join(dir, "abs_known_hosts"), filepath.Join(dir, "abs_pending_trust"), filepath.Join(dir, "abs_known_hosts"), filepath.Join(dir, "abs_pending_trust")},
		{"home", true, "~/ssh/known_hosts", "~/ssh/pending_trust", filepath.Join(home, "ssh", "known_hosts"), filepath.Join(home, "ssh", "pending_trust")},
		{"omitted", false, "", "", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := "[ssh]\nallowed_hosts = [\"*\"]\nallowed_resolved_ips = [\"*\"]\n"
			if tc.set {
				body += fmt.Sprintf("known_hosts_file = %q\npending_trust_file = %q\n", tc.known, tc.pending)
			}
			policy := mustLoad(t, body).Policy()
			if policy.SSHKnownHostsFile != tc.wantKH || policy.SSHPendingTrustFile != tc.wantPT {
				t.Fatalf("SSH trust paths = %q, %q; want %q, %q", policy.SSHKnownHostsFile, policy.SSHPendingTrustFile, tc.wantKH, tc.wantPT)
			}
		})
	}

	mustFail(t, "[ssh]\nallowed_hosts = [\"*\"]\nallowed_resolved_ips = [\"*\"]\nknown_hosts_file = \"bad\\u0007path\"\n", "ssh.known_hosts_file")
	mustFail(t, "[ssh]\nallowed_hosts = [\"*\"]\nallowed_resolved_ips = [\"*\"]\npending_trust_file = \"bad\\u0007path\"\n", "ssh.pending_trust_file")
}

func TestUnknownDuplicateWrongType(t *testing.T) {
	mustFail(t, "[server]\nbogus = 1\n", "unknown configuration key")
	mustFail(t, "[server.timeouts]\nrequest_seconds = 30\nrequest_seconds = 31\n", "already")
	mustFail(t, "[ssh]\nmax_connections = \"16\"\n", "max_connections")
	mustFail(t, "[ssh]\nmax_connections = 16.5\n", "max_connections")
	mustFail(t, "[ssh]\nknown_hosts_file = 1\n", "known_hosts_file")
	mustFail(t, "[ssh]\npending_trust = \"x\"\n", "unknown configuration key")
	mustFail(t, "[rdp.tools]\ntier2_enabled = \"true\"\n", "tier2_enabled")
	mustFail(t, "[targets.win]\nprotocol = \"rdp\"\nmode = \"remote\"\nhost = \"192.0.2.20\"\nusername = \"administrator\"\ncredential_ref = \"c\"\nbogus = true\n", "bogus")
}

func TestExplicitZeroNegativeOverflow(t *testing.T) {
	cases := []struct {
		body string
		want string
	}{
		{"[ssh]\nmax_connections = 0\n", "positive"},
		{"[ssh]\nmax_connections = -1\n", "positive"},
		{"[server.timeouts]\nrequest_seconds = 0\n", "positive"},
		{"[server.timeouts]\nrequest_seconds = -5\n", "positive"},
		{"[output]\npage_bytes_default = 0\n", "positive"},
		{"[input]\nchunk_bytes = 0\n", "positive"},
		{"[rdp.transfers]\nchunk_bytes = 0\n", "positive"},
		{"[ssh]\nmax_connections = 4294967296\n", "out of range"},
		{"[rdp.limits]\nmax_elements = 2147483648\n", "out of range"},
		{"[output]\nmax_results = 4294967296\n", "out of range"},
		{"[server.timeouts]\nrequest_seconds = 9223372037\n", "out of range"},
		{"[ssh.reconnect]\ninitial_delay_ms = -1\n", "negative"},
		{"[rdp.reconnect]\nretries = 4294967296\n", "out of range"},
		{"[rdp.tools]\ntier2_enabled = \"false\"\n", "tier2_enabled"},
	}
	for _, tc := range cases {
		_, err := loadBody(t, tc.body)
		if err == nil {
			t.Fatalf("config accepted: %s", tc.body)
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("error %q does not contain %q for %s", err, tc.want, tc.body)
		}
	}
}

func TestGlobalFeasibility(t *testing.T) {
	cases := []struct {
		body string
		want string
	}{
		{"[output]\npage_bytes_default = 70000\npage_bytes_max = 60000\n", "output.page_bytes_default must not exceed output.page_bytes_max"},
		{"[output]\nmax_response_bytes = 262144\npage_bytes_default = 65536\npage_bytes_max = 262144\n", "output.page_bytes_max"},
		{"[output]\npage_bytes_default = 65536\npage_bytes_max = 900000\nmax_response_bytes = 1000000\n", "output.page_bytes_max"},
		{"[output]\nmax_unread_bytes_per_result = 70000000\nmax_unread_bytes = 67108864\n", "output.max_unread_bytes_per_result"},
		{"[output]\ninitial_bytes_per_stream = 9000000\n", "output.initial_bytes_per_stream"},
		{"[input]\nmax_upload_bytes = 2147483648\nmax_staging_bytes = 1073741824\n", "input.max_upload_bytes"},
		{"[input]\nchunk_bytes = 4194304\n[server.http]\nmax_request_body_bytes = 4194304\n", "input.chunk_bytes"},
		{"[rdp]\ninline_result_bytes = 2097152\n", "rdp.inline_result_bytes"},
		{"[rdp]\ninline_result_bytes = 4194304\n", "rdp.inline_result_bytes"},
		{"[rdp.transfers]\nchunk_bytes = 67108865\n", "rdp.transfers.chunk_bytes"},
		{"[server.timeouts]\nrequest_seconds = 100\n", "server.timeouts.request_seconds"},
		{"[ssh]\ncommand_timeout_seconds = 700\n", "ssh.command_timeout_seconds"},
		{"[ssh]\ncommand_timeout_max_seconds = 20\n", "ssh.command_timeout_seconds"},
		{"[rdp]\nshell_timeout_seconds = 700\n", "rdp.shell_timeout_seconds"},
		{"[rdp]\ntool_timeout_max_seconds = 60\n", "rdp.tool_timeout_seconds"},
		{"[ssh.reconnect]\ninitial_delay_ms = 5000\nmax_delay_ms = 100\n", "reconnect"},
	}
	for _, tc := range cases {
		_, err := loadBody(t, tc.body)
		if err == nil {
			t.Fatalf("infeasible config accepted:\n%s", tc.body)
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("error %q does not contain %q for:\n%s", err, tc.want, tc.body)
		}
	}
}

// TestOutputBudgetCoversBothEmittedCopies pins the real response shape: the
// adapter emits every outbound payload twice, as structured content and as
// duplicated JSON text. The old 1 MiB page with a 2 MiB response budget is
// therefore infeasible, while the shipped 1 MiB page with a 3 MiB budget is
// accepted.
func TestOutputBudgetCoversBothEmittedCopies(t *testing.T) {
	const legacy = "[output]\nmax_response_bytes = 2097152\npage_bytes_default = 1048576\npage_bytes_max = 1048576\n"
	_, err := loadBody(t, legacy)
	if err == nil {
		t.Fatal("the old 2 MiB response budget accepted a 1 MiB page")
	}
	if !strings.Contains(err.Error(), "output.page_bytes_max") {
		t.Fatalf("old combination error = %q, want the page-budget rule", err)
	}
	const shipped = "[output]\nmax_response_bytes = 3145728\npage_bytes_default = 1048576\npage_bytes_max = 1048576\n"
	snap, err := loadBody(t, shipped)
	if err != nil {
		t.Fatalf("shipped combination rejected: %v", err)
	}
	if got := snap.Limits().Output.MaxResponseBytes; got != 3_145_728 {
		t.Fatalf("max_response_bytes = %d, want 3145728", got)
	}
}

// TestInlineResultBudgetMatchesTheEncodedWireAllowance pins the runtime
// meaning of rdp.inline_result_bytes: internal/rdp compares it directly with
// the payload the agent encodes with encoding/json/v2, so the feasibility rule
// must not encode it a second time. The success response serializes the
// structured copy and the duplicated JSON text through Go's HTML-escaping v1
// encoder, so the worst legal class ('<', '>', '&', which the agent wire leaves
// as one raw byte each) expands to six bytes (\u003c) in the structured copy,
// seven bytes (\\u003c) in the re-escaped duplicated text, and six more in
// mcp.ImageContent.MIMEType when the block is an image: nineteen bytes per wire
// byte. Under the shipped 3 MiB response budget the exact boundary is
// (3_145_728 - 4096) / 19 = 165_349 encoded bytes per copy: 19 * 165_349 +
// 4_096 = 3_145_727 is accepted, while 19 * 165_350 + 4_096 = 3_145_746 is
// rejected.
func TestInlineResultBudgetMatchesTheEncodedWireAllowance(t *testing.T) {
	body := func(inline int64) string {
		return fmt.Sprintf("[output]\nmax_response_bytes = 3145728\n[rdp]\ninline_result_bytes = %d\n", inline)
	}
	// 165_349 is the exact boundary; 32_768 is the shipped default.
	for _, value := range []int64{32768, 165_349} {
		snap := mustLoad(t, body(value))
		if got := snap.Limits().RDP.InlineResultBytes; got != value {
			t.Fatalf("inline_result_bytes = %d, want %d", got, value)
		}
	}
	// 165_350 is one byte over the exact boundary; the larger values were
	// accepted by weaker models that ignored HTML escaping and the third MIME
	// copy of an image block.
	for _, value := range []int64{165_350, 241_664, 1_047_210, 1_570_816} {
		_, err := loadBody(t, body(value))
		if err == nil {
			t.Fatalf("inline_result_bytes = %d above the nineteen-copy boundary was accepted", value)
		}
		if !strings.Contains(err.Error(), "rdp.inline_result_bytes") {
			t.Fatalf("inline_result_bytes = %d error %q does not name rdp.inline_result_bytes", value, err)
		}
	}

	// 19 * 20_000 + 4_096 = 384_096 exactly.
	tight := func(maxResponse, inline int64) string {
		return fmt.Sprintf("[output]\nmax_response_bytes = %d\npage_bytes_default = 100\npage_bytes_max = 100\n[rdp]\ninline_result_bytes = %d\n", maxResponse, inline)
	}
	snap := mustLoad(t, tight(384_096, 20_000))
	if got := snap.Limits().RDP.InlineResultBytes; got != 20_000 {
		t.Fatalf("tight budget inline_result_bytes = %d, want 20000", got)
	}
	for _, tc := range []struct {
		name string
		body string
	}{
		{"one byte less response budget", tight(384_095, 20_000)},
		{"one byte more inline allowance", tight(384_096, 20_001)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadBody(t, tc.body)
			if err == nil {
				t.Fatal("config above the nineteen-copy boundary was accepted")
			}
			if !strings.Contains(err.Error(), "rdp.inline_result_bytes") {
				t.Fatalf("error %q does not name rdp.inline_result_bytes", err)
			}
		})
	}
}

func TestProfileNarrowing(t *testing.T) {
	valid := `
[targets.win]
protocol = "rdp"
mode = "remote"
host = "192.0.2.20"
username = "administrator"
credential_ref = "win-password"

[targets.win.limits]
max_operations = 64
shell_timeout_seconds = 20

[credentials.win-password]
kind = "rdp_password"
password_file = "secrets/win.pass"
`
	snap := mustLoad(t, valid)
	var win contract.Target
	for _, target := range snap.Policy().Targets {
		if target.ID == "win" {
			win = target
		}
	}
	if win.Limits.RDP.MaxOperations != 64 || win.Limits.RDP.ShellTimeout != 20*time.Second {
		t.Fatalf("narrowing not applied: %#v", win.Limits.RDP)
	}
	if win.Limits.RDP.MaxPendingTasks != 32 {
		t.Fatalf("unmentioned global limit changed: %d", win.Limits.RDP.MaxPendingTasks)
	}

	invalid := []string{
		"[targets.win]\nprotocol = \"rdp\"\nmode = \"remote\"\nhost = \"192.0.2.20\"\nusername = \"administrator\"\ncredential_ref = \"c\"\n[targets.win.limits]\nmax_operations = 129\n[credentials.c]\nkind = \"rdp_password\"\npassword_file = \"p\"\n",
		"[targets.win]\nprotocol = \"rdp\"\nmode = \"remote\"\nhost = \"192.0.2.20\"\nusername = \"administrator\"\ncredential_ref = \"c\"\n[targets.win.limits]\npage_bytes_default = 1048577\n[credentials.c]\nkind = \"rdp_password\"\npassword_file = \"p\"\n",
		"[targets.win]\nprotocol = \"rdp\"\nmode = \"remote\"\nhost = \"192.0.2.20\"\nusername = \"administrator\"\ncredential_ref = \"c\"\n[targets.win.limits]\nshell_timeout_seconds = 31\n[credentials.c]\nkind = \"rdp_password\"\npassword_file = \"p\"\n",
		"[targets.win]\nprotocol = \"rdp\"\nmode = \"remote\"\nhost = \"192.0.2.20\"\nusername = \"administrator\"\ncredential_ref = \"c\"\n[targets.win.limits]\nmax_operations = 0\n[credentials.c]\nkind = \"rdp_password\"\npassword_file = \"p\"\n",
		"[targets.host]\nprotocol = \"ssh\"\nmode = \"remote\"\nhost = \"host.example.test\"\nusername = \"u\"\ncredential_ref = \"c\"\n[targets.host.limits]\nmax_operations = 4\n[credentials.c]\nkind = \"ssh_password\"\npassword_file = \"p\"\n[ssh]\nallowed_hosts = [\"host.example.test\"]\nallowed_resolved_ips = [\"192.0.2.30\"]\n",
		"[targets.win]\nprotocol = \"rdp\"\nmode = \"remote\"\nhost = \"192.0.2.20\"\nusername = \"administrator\"\ncredential_ref = \"c\"\n[targets.win.limits]\ncommand_timeout_seconds = 10\n[credentials.c]\nkind = \"rdp_password\"\npassword_file = \"p\"\n",
		// A value that overflows time.Duration must be rejected by the range
		// comparison, never by a wrapped negative duration that then passes.
		"[targets.win]\nprotocol = \"rdp\"\nmode = \"remote\"\nhost = \"192.0.2.20\"\nusername = \"administrator\"\ncredential_ref = \"c\"\n[targets.win.limits]\nshell_timeout_seconds = 9223372037\n[credentials.c]\nkind = \"rdp_password\"\npassword_file = \"p\"\n",
	}
	for _, body := range invalid {
		if _, err := loadBody(t, body); err == nil {
			t.Fatalf("widening or inapplicable profile accepted:\n%s", body)
		}
	}
}

func TestProfileDerivedInvariants(t *testing.T) {
	sshBody := func(limits string) string {
		return "[targets.host]\nprotocol = \"ssh\"\nmode = \"remote\"\nhost = \"host.example.test\"\nusername = \"u\"\ncredential_ref = \"c\"\n[targets.host.limits]\n" + limits + "\n[credentials.c]\nkind = \"ssh_password\"\npassword_file = \"p\"\n[ssh]\nallowed_hosts = [\"host.example.test\"]\nallowed_resolved_ips = [\"192.0.2.30\"]\n"
	}
	rdpBody := func(limits string) string {
		return "[targets.win]\nprotocol = \"rdp\"\nmode = \"remote\"\nhost = \"192.0.2.20\"\nusername = \"a\"\ncredential_ref = \"c\"\n[targets.win.limits]\n" + limits + "\n[credentials.c]\nkind = \"rdp_password\"\npassword_file = \"p\"\n"
	}
	invalids := []struct {
		name string
		body string
	}{
		{"profile max_jobs below inherited max_jobs_per_connection", sshBody("max_jobs = 10\n")},
		{"profile max_jobs_per_connection below inherited max_queued_per_connection", sshBody("max_jobs_per_connection = 10\n")},
		{"profile max_task_records below inherited max_pending_tasks", rdpBody("max_task_records = 10\nmax_task_history = 10\n")},
		{"profile max_task_records below inherited max_task_history", rdpBody("max_task_records = 10\nmax_pending_tasks = 10\n")},
	}
	for _, tc := range invalids {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := loadBody(t, tc.body); err == nil {
				t.Fatalf("profile widened a derived cross-field cap:\n%s", tc.body)
			}
		})
	}

	// Narrowing that preserves every derived ordering remains valid.
	mustLoad(t, sshBody("max_jobs = 100\n"))
	mustLoad(t, rdpBody("max_task_records = 200\n"))
}

func TestOverflowSafeFeasibility(t *testing.T) {
	maxInt64 := int64(math.MaxInt64)
	maxSeconds := int64(math.MaxInt64 / int64(time.Second))
	invalids := []struct {
		name string
		body string
	}{
		{"inline_result_bytes MaxInt64", fmt.Sprintf("[rdp]\ninline_result_bytes = %d\n", maxInt64)},
		{"inline envelope overflow by one", fmt.Sprintf("[rdp]\ninline_result_bytes = %d\n", maxInt64-4095)},
		{"inline envelope exactly MaxInt64", fmt.Sprintf("[rdp]\ninline_result_bytes = %d\n", maxInt64-4096)},
		{"request budget wraps negative", "[server.timeouts]\nrequest_seconds = 1\nqueue_wait_seconds = 9223371726\nshutdown_grace_seconds = 9223371727\n"},
		{"request budget overflows at maximum seconds", fmt.Sprintf("[server.timeouts]\nrequest_seconds = %d\nqueue_wait_seconds = %d\nshutdown_grace_seconds = %d\n", maxSeconds, maxSeconds, maxSeconds)},
	}
	for _, tc := range invalids {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := loadBody(t, tc.body); err == nil {
				t.Fatalf("overflowing feasibility input accepted:\n%s", tc.body)
			}
		})
	}

	// A large but feasible request envelope must remain accepted.
	mustLoad(t, fmt.Sprintf("[server.timeouts]\nrequest_seconds = %d\nqueue_wait_seconds = 1\nshutdown_grace_seconds = 1\n", maxSeconds))
}

func TestListItemsMaxCeiling(t *testing.T) {
	mustLoad(t, "[server.limits]\nlist_items_max = 1\n")
	mustLoad(t, "[server.limits]\nlist_items_max = 1000\n")
	for _, value := range []int64{1001, 5000, math.MaxInt32} {
		body := fmt.Sprintf("[server.limits]\nlist_items_max = %d\n", value)
		if _, err := loadBody(t, body); err == nil {
			t.Fatalf("list_items_max = %d exceeds the fixed access page ceiling but was accepted", value)
		}
	}
}

func TestProfileResolvedIPsOmittedVersusExplicitEmpty(t *testing.T) {
	sshBody := func(targetExtra string) string {
		return "[targets.host]\nprotocol = \"ssh\"\nmode = \"remote\"\nhost = \"host.example.test\"\nusername = \"u\"\ncredential_ref = \"c\"\n" + targetExtra + "[credentials.c]\nkind = \"ssh_password\"\npassword_file = \"p\"\n[ssh]\nallowed_hosts = [\"*.example.test\"]\nallowed_resolved_ips = [\"192.0.2.30\", \"2001:db8:2::1\"]\n"
	}
	targetResolved := func(t *testing.T, snap *Snapshot) []netip.Addr {
		t.Helper()
		for _, target := range snap.Policy().Targets {
			if target.ID == "host" {
				return target.AllowedResolvedIPs
			}
		}
		t.Fatal("target host missing")
		return nil
	}

	omitted := mustLoad(t, sshBody(""))
	if got := targetResolved(t, omitted); len(got) != 2 {
		t.Fatalf("omitted allowed_resolved_ips = %#v, want the global set", got)
	}
	explicit := mustLoad(t, sshBody("allowed_resolved_ips = [\"192.0.2.30\"]\n"))
	if got := targetResolved(t, explicit); len(got) != 1 || got[0].String() != "192.0.2.30" {
		t.Fatalf("explicit subset allowed_resolved_ips = %#v", got)
	}

	if _, err := loadBody(t, sshBody("allowed_resolved_ips = []\n")); err == nil {
		t.Fatal("explicitly empty allowed_resolved_ips inherited the global set")
	}
	rdpEmpty := "[targets.win]\nprotocol = \"rdp\"\nmode = \"remote\"\nhost = \"192.0.2.20\"\nusername = \"a\"\ncredential_ref = \"c\"\nallowed_resolved_ips = []\n[credentials.c]\nkind = \"rdp_password\"\npassword_file = \"p\"\n"
	if _, err := loadBody(t, rdpEmpty); err == nil {
		t.Fatal("explicitly empty SSH-only allowed_resolved_ips accepted for an RDP profile")
	}
}

func TestSSHResolvedIPWildcard(t *testing.T) {
	sshCred := "[credentials.c]\nkind = \"ssh_key\"\nkey_file = \"secrets/id_ed25519\"\n"
	globalWildcard := "[ssh]\nallow_raw_targets = true\nallowed_hosts = [\"*\"]\nallowed_resolved_ips = [\"*\"]\n"
	exactGlobal := "[ssh]\nallowed_hosts = [\"*\"]\nallowed_resolved_ips = [\"192.0.2.30\"]\n"

	// The shipped shape: raw SSH to any host with one registered SSH key.
	snap := mustLoad(t, globalWildcard+sshCred)
	policy := snap.Policy()
	if !policy.AllowRawSSH || !policy.AllowAnySSHResolvedIP || len(policy.AllowedSSHResolvedIPs) != 0 {
		t.Fatalf("wildcard ssh policy = %#v", policy)
	}

	// Mixing the wildcard with exact addresses is rejected in either order.
	for _, list := range []string{"[\"*\", \"192.0.2.30\"]", "[\"192.0.2.30\", \"*\"]", "[\"*\", \"*\"]"} {
		body := "[ssh]\nallowed_hosts = [\"*\"]\nallowed_resolved_ips = " + list + "\n" + sshCred
		if _, err := loadBody(t, body); err == nil {
			t.Fatalf("mixed resolved-IP list %s accepted", list)
		}
	}

	targetBody := func(global, targetExtra string) string {
		return "[targets.host]\nprotocol = \"ssh\"\nmode = \"remote\"\nhost = \"host.example.test\"\nusername = \"u\"\ncredential_ref = \"c\"\n" + targetExtra + sshCred + global
	}
	targetFor := func(t *testing.T, snap *Snapshot) contract.Target {
		t.Helper()
		for _, target := range snap.Policy().Targets {
			if target.ID == "host" {
				return target
			}
		}
		t.Fatal("target host missing")
		return contract.Target{}
	}

	inherited := targetFor(t, mustLoad(t, targetBody(globalWildcard, "")))
	if !inherited.AllowAnyResolvedIP || len(inherited.AllowedResolvedIPs) != 0 {
		t.Fatalf("omitted target under wildcard global = flag %v list %v", inherited.AllowAnyResolvedIP, inherited.AllowedResolvedIPs)
	}
	explicitWildcard := targetFor(t, mustLoad(t, targetBody(globalWildcard, "allowed_resolved_ips = [\"*\"]\n")))
	if !explicitWildcard.AllowAnyResolvedIP || len(explicitWildcard.AllowedResolvedIPs) != 0 {
		t.Fatalf("explicit target wildcard = flag %v list %v", explicitWildcard.AllowAnyResolvedIP, explicitWildcard.AllowedResolvedIPs)
	}
	narrowed := targetFor(t, mustLoad(t, targetBody(globalWildcard, "allowed_resolved_ips = [\"203.0.113.10\"]\n")))
	if narrowed.AllowAnyResolvedIP || len(narrowed.AllowedResolvedIPs) != 1 || narrowed.AllowedResolvedIPs[0].String() != "203.0.113.10" {
		t.Fatalf("exact narrowing under wildcard global = flag %v list %v", narrowed.AllowAnyResolvedIP, narrowed.AllowedResolvedIPs)
	}

	if _, err := loadBody(t, targetBody(exactGlobal, "allowed_resolved_ips = [\"*\"]\n")); err == nil || !strings.Contains(err.Error(), "widens") {
		t.Fatalf("target wildcard under exact global: err = %v, want widening error", err)
	}
	if _, err := loadBody(t, targetBody(globalWildcard, "allowed_resolved_ips = [\"*\", \"203.0.113.10\"]\n")); err == nil {
		t.Fatal("target accepted a mixed wildcard and exact resolved-IP list")
	}

	// IP-literal named host is permitted by the global wildcard.
	ipHost := "[targets.host]\nprotocol = \"ssh\"\nmode = \"remote\"\nhost = \"203.0.113.10\"\nusername = \"u\"\ncredential_ref = \"c\"\n" + sshCred + globalWildcard
	if got := targetFor(t, mustLoad(t, ipHost)); !got.AllowAnyResolvedIP {
		t.Fatalf("IP-literal named target under wildcard global = %#v", got)
	}

	// Non-SSH profiles reject the wildcard list as before.
	rdpWildcard := "[targets.win]\nprotocol = \"rdp\"\nmode = \"remote\"\nhost = \"192.0.2.20\"\nusername = \"a\"\ncredential_ref = \"c\"\nallowed_resolved_ips = [\"*\"]\n[credentials.c]\nkind = \"rdp_password\"\npassword_file = \"p\"\n"
	if _, err := loadBody(t, rdpWildcard); err == nil {
		t.Fatal("RDP target accepted allowed_resolved_ips = [\"*\"]")
	}
}

func TestSSHWildcardNarrowedTargetIPLiteralHost(t *testing.T) {
	sshCred := "[credentials.c]\nkind = \"ssh_key\"\nkey_file = \"secrets/id_ed25519\"\n"
	body := func(host, narrowed string) string {
		return "[targets.host]\nprotocol = \"ssh\"\nmode = \"remote\"\nhost = \"" + host + "\"\nusername = \"u\"\ncredential_ref = \"c\"\nallowed_resolved_ips = [\"" + narrowed + "\"]\n" +
			sshCred + "[ssh]\nallowed_hosts = [\"*\"]\nallowed_resolved_ips = [\"*\"]\n"
	}

	// Under a wildcard global, a target narrowed to exact IPs accepts an
	// IP-literal host only when the effective narrowed set contains it.
	accepted := mustLoad(t, body("192.0.2.10", "192.0.2.10"))
	for _, target := range accepted.Policy().Targets {
		if target.ID == "host" && (target.AllowAnyResolvedIP || len(target.AllowedResolvedIPs) != 1 || target.AllowedResolvedIPs[0].String() != "192.0.2.10") {
			t.Fatalf("narrowed IP-literal target = %#v", target)
		}
	}
	_, err := loadBody(t, body("192.0.2.30", "192.0.2.10"))
	if err == nil || !strings.Contains(err.Error(), "effective allowed_resolved_ips") {
		t.Fatalf("IP-literal host outside narrowed target set: err = %v, want effective allowed_resolved_ips error", err)
	}
	t.Logf("rejected 192.0.2.30 under narrowed [192.0.2.10]: %v", err)

	// The same effective-policy rule holds when the global set is exact.
	exactBody := "[targets.host]\nprotocol = \"ssh\"\nmode = \"remote\"\nhost = \"198.51.100.7\"\nusername = \"u\"\ncredential_ref = \"c\"\nallowed_resolved_ips = [\"192.0.2.30\"]\n" +
		sshCred + "[ssh]\nallowed_hosts = [\"*\"]\nallowed_resolved_ips = [\"192.0.2.30\", \"198.51.100.7\"]\n"
	if _, err := loadBody(t, exactBody); err == nil || !strings.Contains(err.Error(), "effective allowed_resolved_ips") {
		t.Fatalf("IP-literal host outside narrowed exact target set: err = %v, want effective allowed_resolved_ips error", err)
	}
}

func TestProfileSelectionFailClosed(t *testing.T) {
	validCred := "[credentials.c]\nkind = \"rdp_password\"\npassword_file = \"p\"\n"
	validSSHCred := "[credentials.c]\nkind = \"ssh_password\"\npassword_file = \"p\"\n"
	cases := []struct {
		name string
		body string
	}{
		{"missing credential ref", "[targets.win]\nprotocol = \"rdp\"\nmode = \"remote\"\nhost = \"192.0.2.20\"\nusername = \"a\"\n"},
		{"unknown credential", "[targets.win]\nprotocol = \"rdp\"\nmode = \"remote\"\nhost = \"192.0.2.20\"\nusername = \"a\"\ncredential_ref = \"nope\"\n" + validCred},
		{"wrong credential kind", "[targets.win]\nprotocol = \"rdp\"\nmode = \"remote\"\nhost = \"192.0.2.20\"\nusername = \"a\"\ncredential_ref = \"c\"\n" + validSSHCred},
		{"local with host", "[targets.local]\nprotocol = \"rdp\"\nmode = \"local\"\nhost = \"192.0.2.20\"\n"},
		{"local with credential", "[targets.local]\nprotocol = \"rdp\"\nmode = \"local\"\ncredential_ref = \"c\"\n" + validCred},
		{"local with session", "[targets.local]\nprotocol = \"rdp\"\nmode = \"local\"\n[targets.local.session]\nwidth = 100\n"},
		{"local with agent", "[targets.local]\nprotocol = \"rdp\"\nmode = \"local\"\n[targets.local.agent]\nbinary = \"a.exe\"\n"},
		{"local ssh", "[targets.local]\nprotocol = \"ssh\"\nmode = \"local\"\n"},
		{"missing protocol", "[targets.t]\nmode = \"remote\"\nhost = \"h\"\nusername = \"u\"\ncredential_ref = \"c\"\n" + validCred},
		{"missing mode", "[targets.t]\nprotocol = \"rdp\"\nhost = \"h\"\nusername = \"u\"\ncredential_ref = \"c\"\n" + validCred},
		{"bad target id", "[targets.\"bad.id\"]\nprotocol = \"rdp\"\nmode = \"remote\"\nhost = \"h\"\nusername = \"u\"\ncredential_ref = \"c\"\n" + validCred},
		{"ssh domain", "[targets.t]\nprotocol = \"ssh\"\nmode = \"remote\"\nhost = \"h.example.test\"\nusername = \"u\"\ndomain = \"D\"\ncredential_ref = \"c\"\n[ssh]\nallowed_hosts = [\"*.example.test\"]\nallowed_resolved_ips = [\"192.0.2.30\"]\n" + validSSHCred},
		{"ssh agent", "[targets.t]\nprotocol = \"ssh\"\nmode = \"remote\"\nhost = \"h.example.test\"\nusername = \"u\"\ncredential_ref = \"c\"\n[targets.t.agent]\nbinary = \"a\"\n[ssh]\nallowed_hosts = [\"*.example.test\"]\nallowed_resolved_ips = [\"192.0.2.30\"]\n" + validSSHCred},
		{"ssh certificate pin", "[targets.t]\nprotocol = \"ssh\"\nmode = \"remote\"\nhost = \"h.example.test\"\nusername = \"u\"\ncredential_ref = \"c\"\n[targets.t.trust]\ncertificate_sha256 = \"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08\"\n[ssh]\nallowed_hosts = [\"*.example.test\"]\nallowed_resolved_ips = [\"192.0.2.30\"]\n" + validSSHCred},
		{"rdp known hosts", "[targets.win]\nprotocol = \"rdp\"\nmode = \"remote\"\nhost = \"192.0.2.20\"\nusername = \"a\"\ncredential_ref = \"c\"\n[targets.win.trust]\nknown_hosts_file = \"kh\"\n" + validCred},
		{"rdp resolved ips", "[targets.win]\nprotocol = \"rdp\"\nmode = \"remote\"\nhost = \"192.0.2.20\"\nusername = \"a\"\ncredential_ref = \"c\"\nallowed_resolved_ips = [\"192.0.2.20\"]\n" + validCred},
		{"unknown grant target", "[[access.grants]]\nprincipal = \"alice\"\ntargets = [\"nope\"]\ntools = [\"rdp_snapshot\"]\n"},
		{"unknown grant credential", "[[access.grants]]\nprincipal = \"alice\"\ntargets = []\ntools = [\"rdp_snapshot\"]\ncredentials = [\"nope\"]\n"},
		{"reserved local grant", "[[access.grants]]\nprincipal = \"local\"\ntargets = []\ntools = [\"rdp_snapshot\"]\n"},
		{"raw without enable", "[ssh]\nallow_raw_targets = false\nallowed_hosts = [\"*\"]\nallowed_resolved_ips = [\"192.0.2.30\"]\n[[access.grants]]\nprincipal = \"alice\"\ntools = [\"ssh_execute\"]\ncredentials = [\"c\"]\nraw_ssh = true\n" + validSSHCred},
		{"raw without ssh credential", "[ssh]\nallow_raw_targets = true\nallowed_hosts = [\"*\"]\nallowed_resolved_ips = [\"192.0.2.30\"]\n" + validCred},
		{"ssh missing host policy", "[targets.t]\nprotocol = \"ssh\"\nmode = \"remote\"\nhost = \"h.example.test\"\nusername = \"u\"\ncredential_ref = \"c\"\n" + validSSHCred},
		{"ssh missing resolved policy", "[targets.t]\nprotocol = \"ssh\"\nmode = \"remote\"\nhost = \"h.example.test\"\nusername = \"u\"\ncredential_ref = \"c\"\n[ssh]\nallowed_hosts = [\"*.example.test\"]\n" + validSSHCred},
		{"ssh host not allowed", "[targets.t]\nprotocol = \"ssh\"\nmode = \"remote\"\nhost = \"h.example.test\"\nusername = \"u\"\ncredential_ref = \"c\"\n[ssh]\nallowed_hosts = [\"*.other.test\"]\nallowed_resolved_ips = [\"192.0.2.30\"]\n" + validSSHCred},
		{"profile resolved ip widen", "[targets.t]\nprotocol = \"ssh\"\nmode = \"remote\"\nhost = \"h.example.test\"\nusername = \"u\"\ncredential_ref = \"c\"\nallowed_resolved_ips = [\"198.51.100.1\"]\n[ssh]\nallowed_hosts = [\"*.example.test\"]\nallowed_resolved_ips = [\"192.0.2.30\"]\n" + validSSHCred},
		{"ssh ip host not vetted", "[targets.t]\nprotocol = \"ssh\"\nmode = \"remote\"\nhost = \"192.0.2.31\"\nusername = \"u\"\ncredential_ref = \"c\"\n[ssh]\nallowed_hosts = [\"192.0.2.31\"]\nallowed_resolved_ips = [\"192.0.2.30\"]\n" + validSSHCred},
		{"network without tls/oauth", "[server.http]\naddress = \"127.0.0.1:8443\"\nnetwork_enabled = true\n"},
		{"non-loopback without network", "[server.http]\naddress = \"0.0.0.0:8443\"\n"},
		{"oauth incomplete", "[server.http]\naddress = \"127.0.0.1:8443\"\n[server.http.oauth]\nenabled = true\n"},
		{"oauth audience control", "[server.http]\naddress = \"127.0.0.1:8443\"\nnetwork_enabled = true\ncertificate_file = \"c.pem\"\nkey_file = \"k.pem\"\n[server.http.oauth]\nenabled = true\nissuer = \"https://issuer.example.test\"\naudience = \"sallyport\\n\"\njwks_url = \"https://issuer.example.test/jwks\"\n"},
		{"oauth duplicate mapping", "[server.http]\naddress = \"127.0.0.1:8443\"\nnetwork_enabled = true\ncertificate_file = \"c.pem\"\nkey_file = \"k.pem\"\n[server.http.oauth]\nenabled = true\nissuer = \"https://issuer.example.test\"\naudience = \"sallyport\"\njwks_url = \"https://issuer.example.test/jwks\"\n[[server.http.oauth.principal_mappings]]\nissuer = \"https://issuer.example.test\"\nsubject = \"alice\"\nprincipal = \"alice\"\n[[server.http.oauth.principal_mappings]]\nissuer = \"https://issuer.example.test/\"\nsubject = \"alice\"\nprincipal = \"alice2\"\n"},
		{"tls half", "[server.http]\ncertificate_file = \"c.pem\"\n"},
		{"logging file without path", "[logging]\ndestination = \"file\"\n"},
		{"logging stdout", "[logging]\ndestination = \"stdout\"\n"},
		{"logging bad level", "[logging]\nlevel = \"trace\"\n"},
		{"credential conflicting", "[credentials.c]\nkind = \"ssh_password\"\npassword_file = \"p\"\nkey_file = \"k\"\n"},
		{"credential missing source", "[credentials.c]\nkind = \"ssh_key\"\n"},
		{"credential unknown kind", "[credentials.c]\nkind = \"token\"\npassword_file = \"p\"\n"},
		{"disabled oauth extras", "[server.http.oauth]\nissuer = \"https://issuer.example.test\"\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := loadBody(t, tc.body); err == nil {
				t.Fatalf("invalid configuration accepted:\n%s", tc.body)
			}
		})
	}
}

func TestSSHPolicyEmptyMalformedAndGlob(t *testing.T) {
	base := func(sshTable, targetExtra string) string {
		return "[targets.host]\nprotocol = \"ssh\"\nmode = \"remote\"\nhost = \"a.example.test\"\nusername = \"u\"\ncredential_ref = \"c\"\n" + targetExtra + "[credentials.c]\nkind = \"ssh_password\"\npassword_file = \"p\"\n" + sshTable
	}
	if _, err := loadBody(t, base("[ssh]\nallowed_hosts = []\nallowed_resolved_ips = [\"192.0.2.30\"]\n", "")); err == nil {
		t.Fatal("empty allowed_hosts accepted for enabled SSH")
	}
	if _, err := loadBody(t, base("[ssh]\nallowed_hosts = [\"*.example.test\"]\nallowed_resolved_ips = []\n", "")); err == nil {
		t.Fatal("empty allowed_resolved_ips accepted for enabled SSH")
	}
	for _, bad := range []string{"[abc]", "a/b", "host:22", "user@host", "*.example.test:22", "192.0.2.0/24", "a..example.test", "-bad.example.test"} {
		body := base("[ssh]\nallowed_hosts = ["+quote(bad)+"]\nallowed_resolved_ips = [\"192.0.2.30\"]\n", "")
		if _, err := loadBody(t, body); err == nil {
			t.Fatalf("malformed pattern %q accepted", bad)
		}
	}
	mustLoad(t, base("[ssh]\nallowed_hosts = [\"*\"]\nallowed_resolved_ips = [\"192.0.2.30\"]\n", ""))

	cases := []struct {
		pattern string
		host    string
		want    bool
	}{
		{"*.example.test", "a.example.test", true},
		{"*.example.test", "a.b.example.test", true},
		{"*.example.test", "example.test", false},
		{"*.example.test", "a.example.test.evil", false},
		{"a?.example.test", "ab.example.test", true},
		{"a?.example.test", "a.example.test", false},
		{"*", "anything.test", true},
		{"192.0.2.30", "192.0.2.30", true},
		{"192.0.2.30", "192.0.2.31", false},
		{"*.example.test", "A.EXAMPLE.TEST", true},
	}
	for _, tc := range cases {
		got, err := matchHostPattern(tc.pattern, tc.host)
		if err != nil {
			t.Fatalf("matchHostPattern(%q, %q): %v", tc.pattern, tc.host, err)
		}
		if got != tc.want {
			t.Fatalf("matchHostPattern(%q, %q) = %v, want %v", tc.pattern, tc.host, got, tc.want)
		}
	}
}

func TestClientIPAllowlistNormalization(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"192.0.2.7", "192.0.2.7/32"},
		{"192.0.2.7/24", "192.0.2.0/24"},
		{"2001:db8::1", "2001:db8::1/128"},
		{"2001:db8::1/64", "2001:db8::/64"},
		{"::ffff:192.0.2.7", "192.0.2.7/32"},
		{"::ffff:192.0.2.7/120", "192.0.2.0/24"},
		{"::ffff:192.0.2.7/96", "0.0.0.0/0"},
	}
	for _, tc := range cases {
		got, err := normalizeClientIPPrefixes([]string{tc.in})
		if err != nil {
			t.Fatalf("normalize(%q): %v", tc.in, err)
		}
		if len(got) != 1 || got[0].String() != tc.want {
			t.Fatalf("normalize(%q) = %#v, want %s", tc.in, got, tc.want)
		}
	}
	for _, bad := range []string{"", " ", "not-an-ip", "192.0.2.0/33", "::ffff:192.0.2.7/95", "fe80::1%eth0", "fe80::/10%eth0", "192.0.2.7/24/8"} {
		if _, err := normalizeClientIPPrefixes([]string{bad}); err == nil {
			t.Fatalf("bad entry %q accepted", bad)
		}
	}
	if _, err := normalizeClientIPPrefixes([]string{"192.0.2.7/24", "192.0.2.0/24"}); err == nil {
		t.Fatal("duplicate normalized entries accepted")
	}
}

func TestHTTPClientIPPolicyMigrationProjections(t *testing.T) {
	snap := loadFixture(t, "integrated.toml")
	want := []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("2001:db8:1::/48"),
		netip.MustParsePrefix("198.51.100.0/24"),
	}
	serve, err := snap.ModeOptions("serve", "streamable-http")
	if err != nil {
		t.Fatal(err)
	}
	agent, err := snap.ModeOptions("agent", "streamable-http")
	if err != nil {
		t.Fatal(err)
	}
	if !equalPrefixes(serve.HTTP.ClientIPPrefixes, want) || !equalPrefixes(agent.HTTP.ClientIPPrefixes, want) {
		t.Fatalf("projections differ: serve=%#v agent=%#v", serve.HTTP.ClientIPPrefixes, agent.HTTP.ClientIPPrefixes)
	}
	serve.HTTP.ClientIPPrefixes[0] = netip.MustParsePrefix("10.0.0.0/8")
	again, err := snap.ModeOptions("serve", "streamable-http")
	if err != nil {
		t.Fatal(err)
	}
	if !equalPrefixes(again.HTTP.ClientIPPrefixes, want) {
		t.Fatal("caller mutation changed the running prefix policy")
	}
	if !equalPrefixes(agent.HTTP.ClientIPPrefixes, want) {
		t.Fatal("one projection mutation changed the other projection")
	}

	// Empty is a valid explicit policy and adds no incoming-address restriction.
	empty := mustLoad(t, "")
	opts, err := empty.ModeOptions("serve", "streamable-http")
	if err == nil {
		t.Fatal("HTTP without Host/Origin configuration unexpectedly succeeded")
	}
	_ = opts
	emptyHTTP := mustLoad(t, "[server.http]\nallowed_hosts = [\"mcp.example.test\"]\nallowed_origins = [\"https://app.example.test\"]\n")
	opts, err = emptyHTTP.ModeOptions("serve", "streamable-http")
	if err != nil {
		t.Fatal(err)
	}
	if len(opts.HTTP.ClientIPPrefixes) != 0 {
		t.Fatalf("empty allowlist produced prefixes: %#v", opts.HTTP.ClientIPPrefixes)
	}
}

func TestCredentialRegistryOneSource(t *testing.T) {
	valid := []string{
		"[credentials.c]\nkind = \"ssh_password\"\npassword_file = \"p\"\n",
		"[credentials.c]\nkind = \"ssh_key\"\nkey_file = \"k\"\n",
		"[credentials.c]\nkind = \"ssh_key\"\nkey_file = \"k\"\npassphrase_file = \"pp\"\n",
		"[credentials.c]\nkind = \"ssh_agent\"\nagent_endpoint = \"unix:///tmp/agent.sock\"\n",
		"[credentials.c]\nkind = \"rdp_password\"\npassword_file = \"p\"\n",
	}
	for _, body := range valid {
		mustLoad(t, body)
	}
	invalid := []string{
		"[credentials.c]\nkind = \"ssh_password\"\n",
		"[credentials.c]\nkind = \"ssh_password\"\npassword_file = \"p\"\npassphrase_file = \"x\"\n",
		"[credentials.c]\nkind = \"ssh_agent\"\nagent_endpoint = \"\"\n",
		"[credentials.c]\nkind = \"rdp_password\"\nkey_file = \"k\"\n",
		"[credentials.c]\nkind = \"ssh_key\"\nkey_file = \"k\"\nagent_endpoint = \"x\"\n",
	}
	for _, body := range invalid {
		if _, err := loadBody(t, body); err == nil {
			t.Fatalf("invalid credential accepted:\n%s", body)
		}
	}
	// Loading must not read the credential source: a missing path is carried.
	snap := mustLoad(t, "[credentials.c]\nkind = \"ssh_password\"\npassword_file = \"does/not/exist\"\n")
	if len(snap.Policy().Credentials) != 1 || snap.Policy().Credentials[0].PasswordFile == "" {
		t.Fatal("credential source not carried")
	}
	// No alternate source or environment binding is accepted as a key.
	mustFail(t, "[credentials.c]\nkind = \"ssh_agent\"\nagent_socket = \"x\"\n", "unknown")
	mustFail(t, "[credentials.c]\nkind = \"ssh_password\"\npassword_env = \"SECRET\"\n", "unknown")
}

func TestTimeoutPresenceAndMaximum(t *testing.T) {
	snap := mustLoad(t, "[ssh]\ncommand_timeout_seconds = 40\n")
	if got := snap.Limits().SSH.CommandTimeout; got != 40*time.Second {
		t.Fatalf("command timeout = %v", got)
	}
	cases := []string{
		"[ssh]\ncommand_timeout_seconds = 0\n",
		"[ssh]\ncommand_timeout_seconds = -1\n",
		"[ssh]\ncommand_timeout_seconds = 1.5\n",
		"[ssh]\ncommand_timeout_seconds = \"30\"\n",
		"[ssh]\ncommand_timeout_seconds = 601\n",
		"[rdp]\nshell_timeout_seconds = 601\n",
		"[rdp]\ntool_timeout_seconds = 601\n",
		"[ssh]\nconnect_timeout_seconds = 0\n",
	}
	for _, body := range cases {
		if _, err := loadBody(t, body); err == nil {
			t.Fatalf("invalid timeout accepted:\n%s", body)
		}
	}
	// A profile default may not widen the global default even under the global maximum.
	body := "[targets.host]\nprotocol = \"ssh\"\nmode = \"remote\"\nhost = \"host.example.test\"\nusername = \"u\"\ncredential_ref = \"c\"\n[targets.host.limits]\ncommand_timeout_seconds = 31\n[credentials.c]\nkind = \"ssh_password\"\npassword_file = \"p\"\n[ssh]\nallowed_hosts = [\"host.example.test\"]\nallowed_resolved_ips = [\"192.0.2.30\"]\n"
	if _, err := loadBody(t, body); err == nil {
		t.Fatal("profile widened the global timeout default")
	}
}

func TestLoggingBoundAndRedaction(t *testing.T) {
	valid := []string{
		"",
		"[logging]\nlevel = \"debug\"\ndestination = \"stderr\"\n",
		"[logging]\ndestination = \"file\"\nfile_path = \"app.log\"\nmax_file_bytes = 1024\nmax_files = 2\n",
	}
	for _, body := range valid {
		mustLoad(t, body)
	}
	invalid := []string{
		"[logging]\nlevel = \"trace\"\n",
		"[logging]\ndestination = \"stdout\"\n",
		"[logging]\ndestination = \"file\"\n",
		"[logging]\nfile_path = \"app.log\"\n",
		"[logging]\ndestination = \"file\"\nfile_path = \"app.log\"\nmax_file_bytes = 0\n",
		"[logging]\ndestination = \"file\"\nfile_path = \"app.log\"\nmax_files = 0\n",
	}
	for _, body := range invalid {
		if _, err := loadBody(t, body); err == nil {
			t.Fatalf("invalid logging accepted:\n%s", body)
		}
	}
}

func TestNoForbiddenConfigurationControls(t *testing.T) {
	cases := []string{
		"[targets.win]\nprotocol = \"rdp\"\nmode = \"remote\"\nhost = \"192.0.2.20\"\nusername = \"a\"\ncredential_ref = \"c\"\ntls_skip_verify = true\n",
		"[server.http]\ntls_skip_verify = true\n",
		"[metrics]\nenabled = true\n",
		"[sftp]\nenabled = true\n",
		"[audit]\nenabled = true\n",
		"[targets.win]\nprotocol = \"rdp\"\nmode = \"remote\"\nhost = \"192.0.2.20\"\nusername = \"a\"\npassword = \"secret\"\n",
		"[credentials.c]\nkind = \"rdp_password\"\npassword = \"secret\"\n",
	}
	for _, body := range cases {
		if _, err := loadBody(t, body); err == nil {
			t.Fatalf("forbidden control accepted:\n%s", body)
		}
	}
}

func TestRDPToolSelection(t *testing.T) {
	snap := mustLoad(t, "[rdp.tools]\ntier2_enabled = false\ntier3_enabled = true\nenabled = [\"rdp_snapshot\"]\ndisabled = [\"rdp_shell\"]\n")
	tools := snap.RDPTools()
	if tools.Tier2Enabled || !tools.Tier3Enabled {
		t.Fatalf("tier policy = %#v", tools)
	}
	if len(tools.Enabled) != 1 || tools.Enabled[0] != "rdp_snapshot" {
		t.Fatalf("enabled = %#v", tools.Enabled)
	}
	if len(tools.Disabled) != 1 || tools.Disabled[0] != "rdp_shell" {
		t.Fatalf("disabled = %#v", tools.Disabled)
	}
	// Returned slices are copies.
	tools.Enabled[0] = "mutated"
	if again := snap.RDPTools(); again.Enabled[0] != "rdp_snapshot" {
		t.Fatal("RDPTools returned shared state")
	}
}

func TestSnapshotAndModeOptionsDefensiveCopies(t *testing.T) {
	snap := loadFixture(t, "integrated.toml")
	first := snap.Policy()
	for i := range first.Targets {
		first.Targets[i].Tools = append(first.Targets[i].Tools, "injected")
	}
	first.Grants[0].Targets = append(first.Grants[0].Targets, "injected")
	first.AllowedSSHHosts[0] = "injected"
	second := snap.Policy()
	for _, target := range second.Targets {
		if len(target.Tools) > 0 && target.Tools[len(target.Tools)-1] == "injected" {
			t.Fatal("Policy returned shared target tools")
		}
	}
	if second.Grants[0].Targets[len(second.Grants[0].Targets)-1] == "injected" {
		t.Fatal("Policy returned shared grant targets")
	}
	if second.AllowedSSHHosts[0] == "injected" {
		t.Fatal("Policy returned shared SSH hosts")
	}

	opts, err := snap.ModeOptions("agent", "streamable-http")
	if err != nil {
		t.Fatal(err)
	}
	opts.HTTP.OAuth.PrincipalMappings[0].Subject = "injected"
	opts.HTTP.OAuth.RequiredScopes[0] = "injected"
	again, err := snap.ModeOptions("agent", "streamable-http")
	if err != nil {
		t.Fatal(err)
	}
	if again.HTTP.OAuth.PrincipalMappings[0].Subject == "injected" || again.HTTP.OAuth.RequiredScopes[0] == "injected" {
		t.Fatal("ModeOptions returned shared OAuth slices")
	}
}

func TestLegacyConflictingAndUninterpretableValues(t *testing.T) {
	// A contradictory password pair still rejects through the specific leaf
	// guidance and never echoes either inline material or a legacy path.
	_, err := loadBody(t, "[target]\npassword = \"SENTINEL-SECRET\"\npass_file = \"/tmp/opencode/SENTINEL-PASS\"\n")
	if err == nil {
		t.Fatal("conflicting legacy password sources accepted")
	}
	message := err.Error()
	if !strings.Contains(message, "legacy") || !strings.Contains(message, "protected") {
		t.Fatalf("conflict error lacks migration guidance: %v", err)
	}
	if strings.Contains(message, "SENTINEL") {
		t.Fatalf("conflict error echoed legacy material: %q", message)
	}

	// A wrong-typed legacy boolean must not crash or be interpreted as a
	// concrete inverted value.
	_, err = loadBody(t, "[security]\ndisable_tier2 = \"yes\"\n")
	if err == nil {
		t.Fatal("wrong-typed legacy boolean accepted")
	}
	message = err.Error()
	if !strings.Contains(message, "invert") || !strings.Contains(message, "not an interpretable boolean") {
		t.Fatalf("wrong-typed boolean guidance = %q", message)
	}
	if strings.Contains(message, "tier2_enabled = true") || strings.Contains(message, "tier2_enabled = false") {
		t.Fatalf("wrong-typed boolean invented a value: %q", message)
	}

	_, err = loadBody(t, "[target]\ntls_skip_verify = \"no\"\n")
	if err == nil {
		t.Fatal("wrong-typed legacy TLS boolean accepted")
	}
	if !strings.Contains(err.Error(), "verification is always on") {
		t.Fatalf("wrong-typed TLS guidance = %q", err)
	}
}

func quote(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func equalAddrs(a, b []netip.Addr) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func equalPrefixes(a, b []netip.Prefix) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func mustAddrs(t *testing.T, values ...string) []netip.Addr {
	t.Helper()
	out := make([]netip.Addr, 0, len(values))
	for _, value := range values {
		out = append(out, netip.MustParseAddr(value))
	}
	return out
}

var _ = errors.As
