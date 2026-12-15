package app

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/4q4r/sallyport/internal/rdp"
)

// errInstallerGuard is the fail-closed default: no test may construct the
// real Windows scheduled-task installer. Tests that exercise install parsing
// have to substitute an explicit recording adapter.
var errInstallerGuard = errors.New("test guard: the real installer must not be constructed")

func TestMain(m *testing.M) {
	original := productionDependencies
	productionDependencies = func() dependencies {
		return dependencies{
			newInstaller: func(rdp.InstallerOptions) (installer, error) {
				return nil, errInstallerGuard
			},
		}
	}
	code := m.Run()
	productionDependencies = original
	os.Exit(code)
}

type recordingInstaller struct {
	options    rdp.InstallerOptions
	installs   int
	uninstalls int
	err        error
}

func (r *recordingInstaller) Install(context.Context) error {
	r.installs++
	return r.err
}

func (r *recordingInstaller) Uninstall(context.Context) error {
	r.uninstalls++
	return r.err
}

// useInstaller substitutes one recording adapter for the lifetime of a test.
func useInstaller(t *testing.T, recorder *recordingInstaller) {
	t.Helper()
	original := productionDependencies
	productionDependencies = func() dependencies {
		return dependencies{
			newInstaller: func(options rdp.InstallerOptions) (installer, error) {
				recorder.options = options
				return recorder, nil
			},
		}
	}
	t.Cleanup(func() { productionDependencies = original })
}

func runMain(t *testing.T, ctx context.Context, args []string, stdin string) (int, string, string) {
	t.Helper()
	var stdout, stderr strings.Builder
	code := Main(ctx, args, strings.NewReader(stdin), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestMainParsesEveryAction(t *testing.T) {
	cfg := newStdioConfig(t)
	for _, tc := range []struct {
		name       string
		args       []string
		wantCode   int
		wantStderr string
		wantStdout string
	}{
		{name: "no arguments", args: nil, wantCode: 2, wantStderr: "usage: sallyport"},
		{name: "help", args: []string{"help"}, wantCode: 0, wantStdout: "usage: sallyport"},
		{name: "short help", args: []string{"-h"}, wantCode: 0, wantStdout: "usage: sallyport"},
		{name: "long help", args: []string{"--help"}, wantCode: 0, wantStdout: "usage: sallyport"},
		{name: "unknown command", args: []string{"daemon"}, wantCode: 2, wantStderr: `unknown command "daemon"`},
		{name: "serve without transport", args: []string{"serve"}, wantCode: 2, wantStderr: "-transport"},
		{name: "serve without config", args: []string{"serve", "-transport", "stdio"}, wantCode: 2, wantStderr: "-config"},
		{name: "serve rdpvc", args: []string{"serve", "-transport", "rdpvc", "-config", cfg.path}, wantCode: 2, wantStderr: "does not support transport"},
		{name: "serve build", args: []string{"serve", "-transport", "stdio", "-config", cfg.path, "-build", testBuildID}, wantCode: 2, wantStderr: "build applies only"},
		{name: "agent rdpvc without build", args: []string{"agent", "-transport", "rdpvc", "-config", cfg.path}, wantCode: 2, wantStderr: "requires -build"},
		{name: "agent rdpvc malformed build", args: []string{"agent", "-transport", "rdpvc", "-config", cfg.path, "-build", "zz"}, wantCode: 2, wantStderr: "16 hex"},
		{name: "agent stdio build", args: []string{"agent", "-transport", "stdio", "-config", cfg.path, "-build", testBuildID}, wantCode: 2, wantStderr: "build applies only"},
		{name: "agent unknown transport", args: []string{"agent", "-transport", "carrier-pigeon", "-config", cfg.path}, wantCode: 2, wantStderr: "does not support transport"},
		{name: "positional arguments", args: []string{"serve", "-transport", "stdio", "-config", cfg.path, "extra"}, wantCode: 2, wantStderr: "unexpected arguments"},
		{name: "health extra", args: []string{"health", "now"}, wantCode: 2, wantStderr: "takes no arguments"},
		{name: "trust without action", args: []string{"trust"}, wantCode: 2, wantStderr: "trust pending|approve"},
		{name: "trust unknown action", args: []string{"trust", "revoke", "-config", cfg.path}, wantCode: 2, wantStderr: "unknown action"},
		{name: "trust approve without id", args: []string{"trust", "approve", "-config", cfg.path}, wantCode: 2, wantStderr: "-id and -fingerprint"},
		{name: "serve unreadable config", args: []string{"serve", "-transport", "stdio", "-config", cfg.path + ".absent"}, wantCode: 1, wantStderr: "loading the configuration"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runMain(t, context.Background(), tc.args, "")
			if code != tc.wantCode {
				t.Fatalf("exit = %d, want %d (stdout %q stderr %q)", code, tc.wantCode, stdout, stderr)
			}
			if tc.wantStderr != "" && !strings.Contains(stderr, tc.wantStderr) {
				t.Fatalf("stderr = %q, want %q", stderr, tc.wantStderr)
			}
			if tc.wantStdout != "" && !strings.Contains(stdout, tc.wantStdout) {
				t.Fatalf("stdout = %q, want %q", stdout, tc.wantStdout)
			}
		})
	}
}

func TestMainHealth(t *testing.T) {
	code, stdout, stderr := runMain(t, context.Background(), []string{"health"}, "")
	if code != 0 {
		t.Fatalf("health exit = %d stderr %q", code, stderr)
	}
	for _, want := range []string{"version: ", "platform: ", "generation: ", "state: ready"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("health output = %q, want %q", stdout, want)
		}
	}
}

func TestMainServeStdioStartsAndStops(t *testing.T) {
	cfg := newStdioConfig(t)
	code, stdout, stderr := runMain(t, context.Background(), []string{
		"serve", "-transport", "stdio", "-config", cfg.path,
	}, "")
	if code != 0 {
		t.Fatalf("serve exit = %d stderr %q", code, stderr)
	}
	if stdout != "" {
		t.Fatalf("stdout carried %q", stdout)
	}
	diagnostics, err := os.ReadFile(cfg.logPath)
	if err != nil {
		t.Fatalf("reading the diagnostics sink: %v", err)
	}
	for _, want := range []string{"info.server_started", "info.server_stopped"} {
		if !strings.Contains(string(diagnostics), want) {
			t.Fatalf("diagnostics = %s, want %q", diagnostics, want)
		}
	}
}

func TestMainCancellationStopsAStdioProcess(t *testing.T) {
	cfg := newStdioConfig(t)
	reader, writer := io.Pipe()
	t.Cleanup(func() {
		_ = writer.Close()
		_ = reader.Close()
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	var stderr strings.Builder
	go func() {
		done <- Main(ctx, []string{"serve", "-transport", "stdio", "-config", cfg.path}, reader, io.Discard, &stderr)
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("cancelled process exit = %d stderr %q", code, stderr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Main did not return after cancellation")
	}
}

func TestMainServeStreamableHTTPStartsAndStops(t *testing.T) {
	port := freePort(t)
	address := net.JoinHostPort("127.0.0.1", itoa(port))
	cfg := newHTTPConfig(t, port, []string{address}, []string{"http://" + address}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	var stdout, stderr strings.Builder
	done := make(chan int, 1)
	go func() {
		done <- Main(ctx, []string{"serve", "-transport", "streamable-http", "-config", cfg.path}, strings.NewReader(""), &stdout, &stderr)
	}()
	client := &http.Client{Timeout: 2 * time.Second}
	var response *http.Response
	waitFor(t, 5*time.Second, "the loopback HTTP listener", func() bool {
		request, err := http.NewRequest(http.MethodPost, "http://"+address+"/mcp", strings.NewReader(requestBody))
		if err != nil {
			return false
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Accept", "application/json, text/event-stream")
		request.Header.Set("Mcp-Protocol-Version", "2026-07-28")
		request.Header.Set("Mcp-Method", "tools/list")
		response, err = client.Do(request)
		return err == nil
	})
	body, err := io.ReadAll(response.Body)
	closeErr := response.Body.Close()
	if err != nil {
		t.Fatalf("reading the probe response: %v", err)
	}
	if closeErr != nil {
		t.Fatalf("closing the probe response: %v", closeErr)
	}
	if response.StatusCode != http.StatusOK || !strings.Contains(string(body), `"result"`) {
		t.Fatalf("probe status = %d body %s", response.StatusCode, body)
	}
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("HTTP process exit = %d stderr %q", code, stderr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Main did not return after HTTP cancellation")
	}
	if stdout.String() != "" {
		t.Fatalf("stdout carried %q", stdout.String())
	}
}

func TestMainInstallAndUninstallUseTheSubstitutedInstaller(t *testing.T) {
	recorder := &recordingInstaller{}
	useInstaller(t, recorder)
	binary := filepath.Join(t.TempDir(), "sallyport")
	if err := os.WriteFile(binary, []byte("binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(t.TempDir(), "sallyport.toml")
	code, stdout, stderr := runMain(t, context.Background(), []string{
		"install", "-binary", binary, "-config", configPath,
	}, "")
	if code != 0 {
		t.Fatalf("install exit = %d stderr %q", code, stderr)
	}
	if strings.TrimSpace(stdout) != "installed" {
		t.Fatalf("install stdout = %q", stdout)
	}
	if recorder.installs != 1 || recorder.options.BinaryPath != binary || recorder.options.ConfigPath != configPath {
		t.Fatalf("installer saw installs=%d options=%+v", recorder.installs, recorder.options)
	}

	code, stdout, stderr = runMain(t, context.Background(), []string{"uninstall", "-binary", binary}, "")
	if code != 0 {
		t.Fatalf("uninstall exit = %d stderr %q", code, stderr)
	}
	if strings.TrimSpace(stdout) != "uninstalled" {
		t.Fatalf("uninstall stdout = %q", stdout)
	}
	if recorder.uninstalls != 1 {
		t.Fatalf("uninstalls = %d", recorder.uninstalls)
	}
}

func TestMainUninstallDefaultsToTheRunningExecutable(t *testing.T) {
	recorder := &recordingInstaller{}
	useInstaller(t, recorder)
	code, _, stderr := runMain(t, context.Background(), []string{"uninstall"}, "")
	if code != 0 {
		t.Fatalf("uninstall exit = %d stderr %q", code, stderr)
	}
	if recorder.options.BinaryPath == "" || !filepath.IsAbs(recorder.options.BinaryPath) {
		t.Fatalf("binary path = %q, want the absolute running executable", recorder.options.BinaryPath)
	}
}

func TestMainInstallRejectsMissingBinaryBeforeConstructingAnInstaller(t *testing.T) {
	constructed := false
	original := productionDependencies
	productionDependencies = func() dependencies {
		return dependencies{
			newInstaller: func(rdp.InstallerOptions) (installer, error) {
				constructed = true
				return nil, errInstallerGuard
			},
		}
	}
	defer func() { productionDependencies = original }()
	code, _, stderr := runMain(t, context.Background(), []string{"install"}, "")
	if code != 2 {
		t.Fatalf("exit = %d, want 2 (stderr %q)", code, stderr)
	}
	if constructed {
		t.Fatal("an installer was constructed without a binary path")
	}
}

func TestMainInstallRejectsMissingConfigBeforeConstructingAnInstaller(t *testing.T) {
	constructed := false
	original := productionDependencies
	productionDependencies = func() dependencies {
		return dependencies{
			newInstaller: func(rdp.InstallerOptions) (installer, error) {
				constructed = true
				return nil, errInstallerGuard
			},
		}
	}
	defer func() { productionDependencies = original }()
	code, _, stderr := runMain(t, context.Background(), []string{
		"install", "-binary", filepath.Join(t.TempDir(), "sallyport"),
	}, "")
	if code != 2 {
		t.Fatalf("exit = %d, want 2 (stderr %q)", code, stderr)
	}
	if constructed {
		t.Fatal("an installer was constructed without a config path")
	}
	if !strings.Contains(stderr, "-config") {
		t.Fatalf("stderr = %q, want a -config requirement", stderr)
	}
}

func TestMainInstallSurfacesAnInstallerFailure(t *testing.T) {
	recorder := &recordingInstaller{err: errors.New("task scheduler unavailable")}
	useInstaller(t, recorder)
	binary := filepath.Join(t.TempDir(), "sallyport")
	configPath := filepath.Join(t.TempDir(), "sallyport.toml")
	if err := os.WriteFile(configPath, []byte("mode = \"serve\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runMain(t, context.Background(), []string{
		"install", "-binary", binary, "-config", configPath,
	}, "")
	if code != 1 {
		t.Fatalf("exit = %d, want 1 (stderr %q)", code, stderr)
	}
	if !strings.Contains(stderr, "task scheduler unavailable") {
		t.Fatalf("stderr = %q", stderr)
	}
	if stdout != "" {
		t.Fatalf("stdout = %q, want nothing on failure", stdout)
	}
}

func TestMainInstallUsesTheFailClosedGuardByDefault(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "sallyport.toml")
	if err := os.WriteFile(configPath, []byte("mode = \"serve\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runMain(t, context.Background(), []string{
		"install", "-binary", filepath.Join(t.TempDir(), "sallyport"), "-config", configPath,
	}, "")
	if code != 2 {
		t.Fatalf("exit = %d, want the guard rejection (stderr %q)", code, stderr)
	}
	if !strings.Contains(stderr, errInstallerGuard.Error()) {
		t.Fatalf("stderr = %q, want the guard message", stderr)
	}
}

func TestMainTrustForwardsToTheAccessPolicy(t *testing.T) {
	cfg := newStdioConfig(t)
	code, stdout, stderr := runMain(t, context.Background(), []string{"trust", "pending", "-config", cfg.path}, "")
	if code != 0 {
		t.Fatalf("trust pending exit = %d stderr %q", code, stderr)
	}
	if stdout != "" {
		t.Fatalf("trust pending printed %q without pending entries", stdout)
	}
	code, _, stderr = runMain(t, context.Background(), []string{
		"trust", "approve", "-config", cfg.path, "-id", "0123456789abcdef0123456789abcdef", "-fingerprint", "SHA256:unknown",
	}, "")
	if code != 1 {
		t.Fatalf("trust approve exit = %d stderr %q", code, stderr)
	}
	if !strings.Contains(stderr, "trust approve") {
		t.Fatalf("stderr = %q", stderr)
	}
}

func TestMainRejectsNilStreams(t *testing.T) {
	if code := Main(context.Background(), []string{"health"}, nil, io.Discard, io.Discard); code != 2 {
		t.Fatalf("nil stdin exit = %d, want 2", code)
	}
	if code := Main(context.Background(), []string{"health"}, strings.NewReader(""), nil, io.Discard); code != 2 {
		t.Fatalf("nil stdout exit = %d, want 2", code)
	}
	if code := Main(context.Background(), []string{"health"}, strings.NewReader(""), io.Discard, nil); code != 2 {
		t.Fatalf("nil stderr exit = %d, want 2", code)
	}
}

// brokenWriter fails every write, so the reporter's retained output failure is
// observable through the process exit code.
type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("broken output stream") }

func TestMainReportsOutputWriteFailures(t *testing.T) {
	code := Main(context.Background(), []string{"health"}, strings.NewReader(""), brokenWriter{}, io.Discard)
	if code != 1 {
		t.Fatalf("health with a broken stdout exited %d, want 1", code)
	}
	// A usage failure keeps its own exit code even when stderr is broken.
	code = Main(context.Background(), nil, strings.NewReader(""), io.Discard, brokenWriter{})
	if code != 2 {
		t.Fatalf("usage with a broken stderr exited %d, want 2", code)
	}
	if code = Main(context.Background(), []string{"help"}, strings.NewReader(""), brokenWriter{}, io.Discard); code != 1 {
		t.Fatalf("help with a broken stdout exited %d, want 1", code)
	}
}
