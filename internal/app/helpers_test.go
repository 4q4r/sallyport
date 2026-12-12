package app

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
)

// testBuildID is one valid 16-hex internal agent build identity.
const testBuildID = "0123456789abcdef"

// testConfig records the files and private roots one test configuration owns.
type testConfig struct {
	path    string
	base    string
	outDir  string
	inDir   string
	logPath string
}

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sallyport.toml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("writing the test configuration: %v", err)
	}
	return path
}

// newStdioConfig writes one complete stdio-capable configuration with explicit
// private roots and a file diagnostics sink, so every test can prove cleanup.
func newStdioConfig(t *testing.T) testConfig {
	t.Helper()
	base := t.TempDir()
	cfg := testConfig{
		base:    base,
		outDir:  filepath.Join(base, "out"),
		inDir:   filepath.Join(base, "in"),
		logPath: filepath.Join(base, "diagnostics.log"),
	}
	cfg.path = writeConfig(t, fmt.Sprintf(`
[output]
spool_directory = %q

[input]
staging_directory = %q

[logging]
destination = "file"
file_path = %q
`, cfg.outDir, cfg.inDir, cfg.logPath))
	return cfg
}

// stdioConfigBody is appended after a test's HTTP section with the same
// explicit roots and file logging.
func (cfg testConfig) body() string {
	return fmt.Sprintf(`
[output]
spool_directory = %q

[input]
staging_directory = %q

[logging]
destination = "file"
file_path = %q
`, cfg.outDir, cfg.inDir, cfg.logPath)
}

// tomlList renders a TOML array of strings.
func tomlList(values ...string) string {
	quoted := make([]string, len(values))
	for i, value := range values {
		quoted[i] = fmt.Sprintf("%q", value)
	}
	return strings.Join(quoted, ", ")
}

func newHTTPConfig(t *testing.T, port int, hosts, origins, allowlist []string) testConfig {
	t.Helper()
	base := t.TempDir()
	cfg := testConfig{
		base:    base,
		outDir:  filepath.Join(base, "out"),
		inDir:   filepath.Join(base, "in"),
		logPath: filepath.Join(base, "diagnostics.log"),
	}
	httpSection := fmt.Sprintf(`
[server.http]
address = "127.0.0.1:%d"
allowed_hosts = [%s]
allowed_origins = [%s]
`, port, tomlList(hosts...), tomlList(origins...))
	if len(allowlist) > 0 {
		httpSection += fmt.Sprintf("client_ip_allowlist = [%s]\n", tomlList(allowlist...))
	}
	cfg.path = writeConfig(t, httpSection+cfg.body())
	return cfg
}

// freePort reserves one loopback port and releases it for the process under
// test. The window is closed by binding immediately in Run.
func freePort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserving a loopback port: %v", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatalf("releasing the reserved port: %v", err)
	}
	return port
}

func launchFor(mode, transport, configPath string) Launch {
	return Launch{
		Mode:       contract.ProcessMode(mode),
		Transport:  contract.Transport(transport),
		ConfigPath: configPath,
	}
}

func waitFor(t *testing.T, timeout time.Duration, what string, ready func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if ready() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// harnessStreams returns streams that never touch the real process endpoints.
func harnessStreams(in string) (Streams, *strings.Builder, *strings.Builder) {
	out := &strings.Builder{}
	diag := &strings.Builder{}
	return Streams{In: strings.NewReader(in), Out: out, Diagnostic: diag}, out, diag
}
