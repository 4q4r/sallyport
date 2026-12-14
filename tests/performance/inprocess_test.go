//go:build performance

package performance

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/4q4r/sallyport/internal/app"
	"github.com/4q4r/sallyport/internal/contract"
)

// inProcessFixture composes the real product in the test process: app.NewRuntime
// loads the same strict TOML file, composes the same stores, SSH manager, RDP
// service and MCP server, and serves stdio over in-memory pipes. The only thing
// absent is the child-process boundary.
//
// This exists because go test -cpuprofile profiles the test process. Profiling
// the child binary would need a public pprof listener, which this wave must not
// add; the in-process path makes the product code visible to the profiler while
// keeping the fixture, the MCP client and the product in one address space.
// Attribution must therefore separate product frames from harness frames, and
// the report states which is which.
type inProcessFixture struct {
	tb      testing.TB
	dir     string
	server  *fixtureSSH
	runtime *app.Runtime
	session *session
	stderr  *syncBuffer
	cancel  context.CancelFunc
	runErr  chan error
	closeDO sync.Once
}

// newInProcessFixture starts the loopback SSH target, writes the strict
// configuration and runs the product composition root in this process.
func newInProcessFixture(tb testing.TB, lim limits) *inProcessFixture {
	tb.Helper()
	dir := tb.TempDir()
	host := newSigner(tb)
	clientSigner, clientPrivate := newKeyPair(tb)
	keyFile := filepath.Join(dir, "client_ed25519")
	writePrivateKeyFile(tb, keyFile, clientPrivate)
	server := startFixtureSSHWithSigner(tb, dir, host, clientSigner.PublicKey())
	knownHosts := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(knownHosts, []byte(knownHostsLine(server.port(), host.PublicKey())), 0o600); err != nil {
		tb.Fatalf("performance fixture: writing known_hosts: %v", err)
	}
	pending := filepath.Join(dir, "pending-trust.json")
	configPath := writeConfig(tb, dir, server.port(), keyFile, knownHosts, pending, lim)

	inReader, inWriter := io.Pipe()
	outReader, outWriter := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	stderr := &syncBuffer{}
	runtimeUnderTest, err := app.NewRuntime(ctx, app.Launch{
		Mode:       contract.ProcessMode("serve"),
		Transport:  contract.Transport("stdio"),
		ConfigPath: configPath,
	}, app.Streams{In: inReader, Out: outWriter, Diagnostic: stderr})
	if err != nil {
		cancel()
		tb.Fatalf("performance fixture: composing the in-process runtime: %v", err)
	}
	runErr := make(chan error, 1)
	go func() { runErr <- runtimeUnderTest.Run(ctx) }()

	client := mcp.NewClient(&mcp.Implementation{Name: "sallyport-w13-inprocess", Version: "w13"}, nil)
	connectCtx, connectCancel := context.WithTimeout(context.Background(), 120*time.Second)
	connected, err := client.Connect(connectCtx, &mcp.IOTransport{
		Reader:        outReader,
		Writer:        inWriter,
		MaxLineLength: 64 << 20,
	}, nil)
	if err != nil {
		connectCancel()
		cancel()
		_ = runtimeUnderTest.Close(context.Background())
		tb.Fatalf("performance fixture: connecting in process: %v", err)
	}
	sessionUnderTest := &session{tb: tb, dir: dir, stderr: stderr, client: connected, cancel: connectCancel}
	f := &inProcessFixture{
		tb: tb, dir: dir, server: server, runtime: runtimeUnderTest,
		session: sessionUnderTest, stderr: stderr, cancel: cancel, runErr: runErr,
	}
	tb.Cleanup(func() { f.Close() })
	return f
}

// Close stops the client, ends the runtime and removes its private roots. It is
// idempotent so a test can measure the post-close baseline explicitly and the
// registered cleanup can still run.
func (f *inProcessFixture) Close() {
	f.closeDO.Do(func() {
		if f.session != nil {
			f.session.Close()
		}
		f.cancel()
		select {
		case err := <-f.runErr:
			if err != nil && !errors.Is(err, context.Canceled) {
				f.tb.Logf("in-process runtime returned %v", err)
			}
		case <-time.After(30 * time.Second):
			f.tb.Logf("in-process runtime did not stop within 30s; stderr:\n%s", f.stderr.String())
		}
		closeCtx, closeCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer closeCancel()
		if err := f.runtime.Close(closeCtx); err != nil {
			f.tb.Logf("in-process runtime close: %v", err)
		}
		if f.server != nil {
			f.server.Close()
		}
	})
}

// TestProfileInProcessSSHFlow is the bounded serial workload the Go profiler
// runs on: 120 direct 64 KiB command flows, each drained from the spool. It is
// deliberately serial so CPU and allocation profiles are attributable.
func TestProfileInProcessSSHFlow(t *testing.T) {
	baselineGoroutines := runtime.NumGoroutine()
	f := newInProcessFixture(t, standardLimits())
	connectionID := f.session.connect()
	const iterations = 120
	start := time.Now()
	for index := range iterations {
		result := f.session.runCommand(connectionID, printCommand(64<<10), 64<<10, nil)
		if result.state != "completed" || result.bytes != 64<<10 {
			t.Fatalf("profile flow %d: state=%q bytes=%d", index, result.state, result.bytes)
		}
	}
	elapsed := time.Since(start)
	vmHWM := readStatusKB(t, "VmHWM")
	vmRSS := readStatusKB(t, "VmRSS")
	spoolDir := filepath.Join(f.dir, "spool")
	spoolBytes := dirSize(t, spoolDir)
	peakGoroutines := runtime.NumGoroutine()
	f.Close()
	time.Sleep(100 * time.Millisecond)
	afterGoroutines := runtime.NumGoroutine()
	spoolSurvived := false
	if _, err := os.Stat(spoolDir); !os.IsNotExist(err) {
		spoolSurvived = true
	}
	t.Logf("in-process ssh flow: %d iterations in %v (%.3f ms/flow) load=%q", iterations, elapsed, float64(elapsed.Microseconds())/1000/iterations, loadAverage())
	t.Logf("resources: VmHWM=%d KiB VmRSS=%d KiB spool=%d bytes goroutines baseline=%d peak=%d after_close=%d spool_survived=%t",
		vmHWM, vmRSS, spoolBytes, baselineGoroutines, peakGoroutines, afterGoroutines, spoolSurvived)
	t.Logf("artifact=%s sha256=%s", requireArtifact(t), artifactHash)
	if path := os.Getenv("SALLYPORT_PERF_PROFILE_OUT"); path != "" {
		writeJSON(t, path, map[string]any{
			"environment":       environmentManifest(t),
			"iterations":        iterations,
			"elapsed_ms":        float64(elapsed.Microseconds()) / 1000,
			"ms_per_flow":       float64(elapsed.Microseconds()) / 1000 / iterations,
			"vm_hwm_kib":        vmHWM,
			"vm_rss_kib":        vmRSS,
			"spool_bytes":       spoolBytes,
			"goroutines_base":   baselineGoroutines,
			"goroutines_peak":   peakGoroutines,
			"goroutines_closed": afterGoroutines,
			"spool_survived":    spoolSurvived,
		})
	}
}

// readStatusKB reads one /proc/self/status field in KiB.
func readStatusKB(tb testing.TB, field string) int64 {
	tb.Helper()
	raw, err := os.ReadFile("/proc/self/status")
	if err != nil {
		tb.Logf("reading /proc/self/status: %v", err)
		return 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(line, field+":") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, field+":"))
		if len(fields) == 0 {
			continue
		}
		var value int64
		for _, char := range fields[0] {
			if char < '0' || char > '9' {
				break
			}
			value = value*10 + int64(char-'0')
		}
		return value
	}
	return 0
}

// dirSize sums the regular files below one directory.
func dirSize(tb testing.TB, root string) int64 {
	tb.Helper()
	var total int64
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		total += info.Size()
		return nil
	})
	if err != nil {
		tb.Logf("measuring %s: %v", root, err)
	}
	return total
}
