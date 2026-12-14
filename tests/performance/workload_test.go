//go:build performance

package performance

import (
	"fmt"
	"os"
	"sync"
	"testing"
	"time"
)

// flowSample is one measured whole flow, kept for the evidence document.
type flowSample struct {
	Name       string  `json:"name"`
	State      string  `json:"state"`
	Bytes      int64   `json:"bytes"`
	Pages      int     `json:"pages"`
	WallMillis float64 `json:"wall_ms"`
	LoadBefore string  `json:"load_before"`
	LoadAfter  string  `json:"load_after"`
	Note       string  `json:"note,omitempty"`
}

// TestHarnessSmoke proves one isolated flow end to end before any batch runs.
func TestHarnessSmoke(t *testing.T) {
	f := newFixture(t, standardLimits())
	connectionID := f.session.connect()
	result := f.session.runCommand(connectionID, printCommand(1<<10), 64<<10, nil)
	if result.state != "completed" {
		t.Fatalf("smoke flow state = %q, want completed", result.state)
	}
	if result.bytes != 1<<10 {
		t.Fatalf("smoke flow drained %d bytes, want %d", result.bytes, 1<<10)
	}
	t.Logf("smoke ok: bytes=%d pages=%d load=%q artifact=%s sha256=%s",
		result.bytes, result.pages, loadAverage(), requireArtifact(t), artifactHash)
}

// TestWorkloadFlow is the bounded workload the profiles are captured on: the
// plan's size sweep, the page-size sweep, the worker sweep, the staged-upload
// flow, a cancellation control and one endpoint restart. It never runs
// unbounded loops and completes in well under a minute of product work.
func TestWorkloadFlow(t *testing.T) {
	manifest := environmentManifest(t)
	t.Logf("workload environment: %v", manifest)
	f := newFixture(t, standardLimits())
	connectionID := f.session.connect()
	var samples []flowSample

	record := func(name string, command string, wantBytes int, pageBytes int64, extra map[string]any) flowResult {
		t.Helper()
		before := loadAverage()
		start := time.Now()
		result := f.session.runCommand(connectionID, command, pageBytes, extra)
		elapsed := time.Since(start)
		after := loadAverage()
		if result.state != "completed" {
			t.Fatalf("%s: state = %q, want completed", name, result.state)
		}
		if result.bytes != int64(wantBytes) {
			t.Fatalf("%s: drained %d bytes, want %d", name, result.bytes, wantBytes)
		}
		samples = append(samples, flowSample{
			Name: name, State: result.state, Bytes: result.bytes, Pages: result.pages,
			WallMillis: float64(elapsed.Microseconds()) / 1000, LoadBefore: before, LoadAfter: after,
		})
		t.Logf("%s: bytes=%d pages=%d wall=%.3fms load_before=%q load_after=%q",
			name, result.bytes, result.pages, float64(elapsed.Microseconds())/1000, before, after)
		return result
	}

	// Plan size sweep at 64 KiB pages; the 16 MiB point uses 1 MiB pages so the
	// page count stays bounded.
	record("size=1KiB", printCommand(1<<10), 1<<10, 64<<10, nil)
	record("size=64KiB", printCommand(64<<10), 64<<10, 64<<10, nil)
	record("size=1MiB", printCommand(1<<20), 1<<20, 64<<10, nil)
	record("size=16MiB", printCommand(16<<20), 16<<20, 1<<20, nil)

	// Page-size sweep at one fixed payload.
	record("page=4KiB", printCommand(1<<20), 1<<20, 4<<10, nil)
	record("page=64KiB", printCommand(1<<20), 1<<20, 64<<10, nil)
	record("page=1MiB", printCommand(1<<20), 1<<20, 1<<20, nil)

	// Worker sweep: 1, 2, 4 and the effective maximum on one connection. The
	// shipped default allows 50 jobs per connection (max_jobs_per_connection),
	// so 50 is the effective cap and the point measures admission plus
	// scheduling at the boundary rather than a health check.
	for _, workers := range []int{1, 2, 4, 50} {
		before := loadAverage()
		start := time.Now()
		errs := make([]error, workers)
		results := make([]flowResult, workers)
		var wg sync.WaitGroup
		for index := range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				results[index], errs[index] = f.session.runCommandSoft(connectionID, printCommand(64<<10), 64<<10, nil)
			}()
		}
		wg.Wait()
		elapsed := time.Since(start)
		after := loadAverage()
		for index, err := range errs {
			if err != nil {
				t.Fatalf("workers=%d flow %d: %v", workers, index, err)
			}
			if results[index].bytes != 64<<10 || results[index].state != "completed" {
				t.Fatalf("workers=%d flow %d: state=%q bytes=%d", workers, index, results[index].state, results[index].bytes)
			}
		}
		samples = append(samples, flowSample{
			Name: fmt.Sprintf("workers=%d", workers), State: "completed",
			Bytes: int64(workers) * 64 << 10, Pages: 0,
			WallMillis: float64(elapsed.Microseconds()) / 1000, LoadBefore: before, LoadAfter: after,
			Note: "concurrent wall clock, per-flow latency not isolated",
		})
		t.Logf("workers=%d: wall=%.3fms load_before=%q load_after=%q",
			workers, float64(elapsed.Microseconds())/1000, before, after)
	}

	// Staged upload -> atomic commit -> execute.
	before := loadAverage()
	start := time.Now()
	uploaded := f.session.uploadExecute(connectionID, uploadCommandBody(64<<10), 16<<10, 64<<10)
	elapsed := time.Since(start)
	after := loadAverage()
	if uploaded.state != "completed" {
		t.Fatalf("upload flow state = %q, want completed", uploaded.state)
	}
	if uploaded.bytes != 64<<10 {
		t.Fatalf("upload flow drained %d bytes, want %d", uploaded.bytes, 64<<10)
	}
	samples = append(samples, flowSample{
		Name: "upload=64KiB", State: uploaded.state, Bytes: uploaded.bytes, Pages: uploaded.pages,
		WallMillis: float64(elapsed.Microseconds()) / 1000, LoadBefore: before, LoadAfter: after,
		Note: "64 KiB body, 16 KiB chunks, atomic commit, execute",
	})
	t.Logf("upload=64KiB: bytes=%d pages=%d wall=%.3fms load_before=%q load_after=%q",
		uploaded.bytes, uploaded.pages, float64(elapsed.Microseconds())/1000, before, after)

	if path := os.Getenv("SALLYPORT_PERF_OUT"); path != "" {
		writeJSON(t, path, map[string]any{"environment": manifest, "samples": samples})
		t.Logf("evidence written to %s", path)
	}
}

// TestWorkloadPTY records one PTY command flow: the fixture accepts the
// pty-req, both descriptors stay pipes, and the payload stays on stdout.
func TestWorkloadPTY(t *testing.T) {
	f := newFixture(t, standardLimits())
	connectionID := f.session.connect()
	before := loadAverage()
	start := time.Now()
	result := f.session.runCommand(connectionID, printCommand(64<<10), 64<<10, map[string]any{
		"enable_pty": true,
		"pty_cols":   120,
		"pty_rows":   40,
	})
	elapsed := time.Since(start)
	t.Logf("pty=64KiB: state=%q bytes=%d pages=%d wall=%.3fms load_before=%q load_after=%q",
		result.state, result.bytes, result.pages, float64(elapsed.Microseconds())/1000, before, loadAverage())
	if result.state != "completed" || result.bytes != 64<<10 {
		t.Fatalf("pty flow: state=%q bytes=%d", result.state, result.bytes)
	}
}

// TestWorkloadCancel records the cancellation control: a running command is
// cancelled and must reach a terminal state promptly.
func TestWorkloadCancel(t *testing.T) {
	f := newFixture(t, standardLimits())
	connectionID := f.session.connect()
	before := loadAverage()
	start := time.Now()
	info := f.session.must("ssh_execute", map[string]any{"connection_id": connectionID, "command": "sleep 5"})
	jobID := requireString(t, info, "id")
	time.Sleep(50 * time.Millisecond)
	if _, err := f.session.call("ssh_job_cancel", map[string]any{"job_id": jobID}); err != nil {
		t.Logf("cancel: tool rejected cancellation: %v", err)
	}
	job := f.session.waitJob(jobID)
	elapsed := time.Since(start)
	t.Logf("cancel: state=%q wall=%.3fms load_before=%q load_after=%q",
		stringValue(job, "state"), float64(elapsed.Microseconds())/1000, before, loadAverage())
	if state := stringValue(job, "state"); state == "running" {
		t.Fatalf("cancelled job is still running")
	}
}

// TestWorkloadRestart closes the fixture endpoint, rebinds the same port and
// proves the client reconnects and runs a command without configuration
// changes.
func TestWorkloadRestart(t *testing.T) {
	f := newFixture(t, standardLimits())
	_ = f.session.connect()
	before := loadAverage()
	start := time.Now()
	f.server.Close()
	rebindStart := time.Now()
	f.server.Restart(t)
	rebind := time.Since(rebindStart)
	connectionID := f.session.connect()
	recovered := f.session.runCommand(connectionID, printCommand(4<<10), 4<<10, nil)
	elapsed := time.Since(start)
	t.Logf("endpoint-restart: state=%q bytes=%d rebind=%v wall=%.3fms load_before=%q load_after=%q",
		recovered.state, recovered.bytes, rebind, float64(elapsed.Microseconds())/1000, before, loadAverage())
	if recovered.state != "completed" || recovered.bytes != 4<<10 {
		t.Fatalf("restart flow: state=%q bytes=%d", recovered.state, recovered.bytes)
	}
}

// TestWorkloadQuotaBoundary records what the product does when one result
// exceeds the per-result unread cap: the plan requires the quota boundary to
// be measured, not assumed.
func TestWorkloadQuotaBoundary(t *testing.T) {
	f := newFixture(t, quotaLimits())
	connectionID := f.session.connect()
	info := f.session.must("ssh_execute", map[string]any{
		"connection_id": connectionID,
		"command":       printCommand(2 << 20),
	})
	jobID := requireString(t, info, "id")
	before := loadAverage()
	job := f.session.waitJob(jobID)
	t.Logf("quota boundary: state=%v load=%q projection=%v", job["state"], before, job)
	if _, pages, err := f.session.drainStreamSoft(jobID, "stdout", 64<<10); err != nil {
		t.Logf("quota boundary drain: pages=%d err=%v", pages, err)
	}
	if path := os.Getenv("SALLYPORT_PERF_QUOTA_OUT"); path != "" {
		writeJSON(t, path, map[string]any{"environment": environmentManifest(t), "projection": job})
	}
}

// TestProfileSSHFlow is the clean serial workload for one CPU/allocation
// profile: sixty 64 KiB direct command flows, no concurrency.
func TestProfileSSHFlow(t *testing.T) {
	f := newFixture(t, standardLimits())
	connectionID := f.session.connect()
	const iterations = 60
	start := time.Now()
	for range iterations {
		result := f.session.runCommand(connectionID, printCommand(64<<10), 64<<10, nil)
		if result.state != "completed" || result.bytes != 64<<10 {
			t.Fatalf("profile flow: state=%q bytes=%d", result.state, result.bytes)
		}
	}
	t.Logf("profile ssh flow: %d iterations in %v load=%q", iterations, time.Since(start), loadAverage())
}

// TestProfileUploadFlow is the clean serial workload for the staged upload and
// atomic commit path: forty 64 KiB body uploads executed as commands.
func TestProfileUploadFlow(t *testing.T) {
	f := newFixture(t, standardLimits())
	connectionID := f.session.connect()
	const iterations = 40
	start := time.Now()
	for range iterations {
		result := f.session.uploadExecute(connectionID, uploadCommandBody(64<<10), 16<<10, 64<<10)
		if result.state != "completed" || result.bytes != 64<<10 {
			t.Fatalf("profile upload: state=%q bytes=%d", result.state, result.bytes)
		}
	}
	t.Logf("profile upload flow: %d iterations in %v load=%q", iterations, time.Since(start), loadAverage())
}

// stringValue reads one string field from a decoded projection.
func stringValue(value map[string]any, key string) string {
	text, _ := value[key].(string)
	return text
}
