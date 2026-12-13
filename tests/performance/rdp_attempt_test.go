//go:build performance

package performance

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// rdpAttempt is one recorded step of the RDP composition attempt. This host has
// no RDP endpoint, so the attempt can reach the lazy-connect seam and the first
// channel establishment, but not a frame.
type rdpAttempt struct {
	Step       string  `json:"step"`
	Target     string  `json:"target,omitempty"`
	Endpoint   string  `json:"endpoint"`
	Reached    bool    `json:"reached"`
	Error      string  `json:"error,omitempty"`
	Note       string  `json:"note,omitempty"`
	WallMillis float64 `json:"wall_ms"`
	LoadBefore string  `json:"load_before"`
	LoadAfter  string  `json:"load_after"`
}

// TestRDPConnectUnreachable records the RDP whole-flow gap as a real attempt.
// The controller loads a remote RDP profile and grants rdp_connect plus the
// operation tools; Connect configures the endpoint lazily, and the first
// operation must establish the channel against 127.0.0.1:33999, which is closed
// on this host. A successful snapshot fails the test so the recorded gap cannot
// silently go stale.
func TestRDPConnectUnreachable(t *testing.T) {
	f := newFixture(t, standardLimits())
	var attempts []rdpAttempt
	record := func(step string, start time.Time, before string, err error) {
		t.Helper()
		attempts = append(attempts, rdpAttempt{
			Step: step, Target: "win", Endpoint: "127.0.0.1:33999",
			Reached: err == nil, WallMillis: float64(time.Since(start).Microseconds()) / 1000,
			LoadBefore: before, LoadAfter: loadAverage(),
		})
		if err != nil {
			attempts[len(attempts)-1].Error = err.Error()
		}
	}

	// Connect is a lazy configuration step: no packet is sent here, so this
	// succeeds even without an endpoint.
	before := loadAverage()
	start := time.Now()
	info, err := f.session.call("rdp_connect", map[string]any{"target_id": "win"})
	record("rdp_connect", start, before, err)
	if err != nil {
		t.Fatalf("rdp_connect (lazy configure) failed: %v", err)
	}
	connectionID, _ := info["id"].(string)
	if connectionID == "" {
		t.Fatalf("rdp_connect returned no connection id: %v", info)
	}

	// The first operation establishes the channel; with the port closed this is
	// the transport fault that blocks every RDP whole-flow measurement here.
	before = loadAverage()
	start = time.Now()
	_, err = f.session.call("rdp_snapshot", map[string]any{"connection_id": connectionID})
	record("rdp_snapshot", start, before, err)
	if err == nil {
		t.Fatal("rdp_snapshot reached an endpoint; re-evaluate the RDP whole-flow gap")
	}

	// The local_path control (a direct redirected-drive copy) cannot run without
	// the same channel. It is attempted so the control is recorded, not assumed.
	body := filepath.Join(f.dir, "w13-local-path.txt")
	if writeErr := os.WriteFile(body, []byte("w13 rdp local_path attempt\n"), 0o600); writeErr != nil {
		t.Fatalf("writing the local_path fixture: %v", writeErr)
	}
	before = loadAverage()
	start = time.Now()
	_, err = f.session.call("rdp_file_upload", map[string]any{
		"connection_id": connectionID,
		"local_path":    body,
		"path":          `C:\w13-local-path.txt`,
	})
	record("rdp_file_upload(local_path)", start, before, err)
	if err == nil {
		t.Fatal("rdp_file_upload with local_path reached an endpoint; re-evaluate the RDP gap")
	}
	attempts[2].Note = "the redirected-drive control needs the same RDP channel"

	for _, attempt := range attempts {
		t.Logf("%s: reached=%t wall=%.3fms load_before=%q load_after=%q err=%v",
			attempt.Step, attempt.Reached, attempt.WallMillis, attempt.LoadBefore, attempt.LoadAfter, attempt.Error)
	}
	if out := os.Getenv("SALLYPORT_PERF_OUT"); out != "" {
		writeJSON(t, filepath.Join(filepath.Dir(out), "rdp-attempt.json"), attempts)
	}
}
