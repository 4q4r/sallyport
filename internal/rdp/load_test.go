//go:build e2e

package rdp

import (
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestLoad measures live controller-to-agent latency and throughput on one MCP
// client session. It is read-only except for one temporary file round trip that
// the harness stages, verifies and removes. Set WIN_RDP_LOAD=1 together with
// the WIN_RDP_E2E_* target variables to run it.
func TestLoad(t *testing.T) {
	if os.Getenv("WIN_RDP_LOAD") != "1" {
		t.Skip("set WIN_RDP_LOAD=1 (and the WIN_RDP_E2E_* target variables) to run the live load measurement")
	}
	if os.Getenv("WIN_RDP_E2E_TARGET") == "" {
		t.Fatal("WIN_RDP_LOAD=1 requires WIN_RDP_E2E_TARGET, WIN_RDP_E2E_USER and WIN_RDP_E2E_PASS_FILE")
	}
	target := e2eTargetFromEnv(t)
	dir := t.TempDir()
	agent := buildAgent(t, dir)
	session := startLoadController(t, target, agent)
	defer func() {
		if err := session.Close(); err != nil {
			t.Errorf("closing the controller: %v", err)
		}
	}()

	levels := []int{1, 4, 8}
	// A constant total keeps the percentiles comparable across levels; 1, 4 and
	// 8 divide 40 evenly, so every worker issues the same number of calls.
	const totalCalls = 40
	tools := []string{"GetSystemInfo", "Shell", "Snapshot"}

	warmup := func(tool string) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
		defer cancel()
		res, err := session.CallTool(ctx, loadToolParams(tool))
		if err != nil {
			t.Fatalf("warming up %s: %v", tool, err)
		}
		if res.IsError {
			t.Fatalf("warming up %s: %s", tool, e2eText(res))
		}
	}
	for _, tool := range tools {
		start := time.Now()
		warmup(tool)
		t.Logf("warmup %s: %s", tool, time.Since(start).Round(time.Millisecond))
	}

	report := loadReport{
		GeneratedAt:    time.Now().Format(time.RFC3339),
		Target:         target.host,
		User:           target.user,
		Levels:         levels,
		TotalCalls:     totalCalls,
		Tools:          tools,
		GoVersion:      "go test process",
		CertPinned:     target.certSHA256 != "",
		CategoryLimits: map[string]int{"query": 10, "shell": 3, "desktop": 1, "file": 5},
		Note: "Latency is measured client-side around one MCP tools/call, so it includes JSON-RPC, " +
			"the controller, and the agent-side per-category queue. Percentiles use the nearest-rank " +
			"method over successful calls; with n=40 per level p99 is the penultimate/top observation " +
			"and is a tail indicator, not a stable quantile.",
	}

	for _, level := range levels {
		for _, tool := range tools {
			stats := runLoadBatch(session, tool, level, totalCalls/level)
			report.Batches = append(report.Batches, stats)
			t.Logf("level=%d tool=%s n=%d errors=%d p50=%.1fms p95=%.1fms p99=%.1fms max=%.1fms wall=%.2fs overlap=%.2f",
				level, tool, stats.Successes, stats.Errors, stats.P50MS, stats.P95MS, stats.P99MS,
				stats.MaxMS, stats.WallSeconds, stats.Overlap)
			report.Samples = append(report.Samples, stats.samples...)
		}
	}

	report.Transfer = runTransferMeasurement(t, session, target.user)
	t.Logf("transfer: %d bytes up=%.2f MiB/s down=%.2f MiB/s combined=%.2f MiB/s identical=%v",
		report.Transfer.Bytes, report.Transfer.UploadMiBPerSecond,
		report.Transfer.DownloadMiBPerSecond, report.Transfer.CombinedMiBPerSecond,
		report.Transfer.Identical)

	writeLoadReport(t, &report)
}

func startLoadController(t *testing.T, target e2eTarget, agent string) *mcp.ClientSession {
	t.Helper()
	args := []string{"control", "--target", target.host, "--user", target.user,
		"--pass-file", target.passFile, "--agent-exe", agent, "--debug", "--enable-all"}
	if target.certSHA256 != "" {
		args = append(args, "--tls-cert-sha256", target.certSHA256)
	}
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(), smokeServerEnv+"=1")
	cmd.Stderr = os.Stderr

	client := mcp.NewClient(&mcp.Implementation{Name: "load", Version: "0"}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	session, err := client.Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatalf("starting the controller: %v", err)
	}
	return session
}

func loadToolParams(tool string) *mcp.CallToolParams {
	switch tool {
	case "GetSystemInfo":
		return &mcp.CallToolParams{Name: tool, Arguments: map[string]any{}}
	case "Shell":
		return &mcp.CallToolParams{Name: tool, Arguments: map[string]any{"command": "'load ' + (6*7)"}}
	case "Snapshot":
		return &mcp.CallToolParams{Name: tool, Arguments: map[string]any{"use_vision": false}}
	}
	panic("loadToolParams: unknown tool " + tool)
}

// loadResultIsOK proves the call did the tool's actual work, not merely that it
// completed: a 200-shaped result with empty content is a failure here.
func loadResultIsOK(tool string, res *mcp.CallToolResult) bool {
	text := e2eText(res)
	switch tool {
	case "GetSystemInfo":
		return strings.Contains(text, "**Controller:**") && strings.Contains(text, "**win-rdp-mcp:**")
	case "Shell":
		return strings.Contains(text, "load 42")
	case "Snapshot":
		return strings.Contains(text, "Click takes element=N")
	}
	return false
}

type loadSample struct {
	Level      int     `json:"level"`
	Tool       string  `json:"tool"`
	Worker     int     `json:"worker"`
	Seq        int     `json:"seq"`
	StartUnix  int64   `json:"start_unix_ms"`
	DurationMS float64 `json:"duration_ms"`
	OK         bool    `json:"ok"`
	Error      string  `json:"error,omitempty"`
}

type loadStats struct {
	Level       int     `json:"level"`
	Tool        string  `json:"tool"`
	Workers     int     `json:"workers"`
	Attempts    int     `json:"attempts"`
	Successes   int     `json:"successes"`
	Errors      int     `json:"errors"`
	P50MS       float64 `json:"p50_ms"`
	P95MS       float64 `json:"p95_ms"`
	P99MS       float64 `json:"p99_ms"`
	MaxMS       float64 `json:"max_ms"`
	MinMS       float64 `json:"min_ms"`
	MeanMS      float64 `json:"mean_ms"`
	WallSeconds float64 `json:"wall_seconds"`
	AttemptsPS  float64 `json:"attempts_per_second"`
	SuccessesPS float64 `json:"successes_per_second"`
	// Overlap is sum(call durations)/wall. About 1 means the calls ran one at
	// a time; about the worker count means they ran in parallel.
	Overlap       float64 `json:"overlap"`
	Serialization string  `json:"serialization"`

	samples []loadSample
}

func runLoadBatch(session *mcp.ClientSession, tool string, level, perWorker int) loadStats {
	samples := make([]loadSample, level*perWorker)
	var wg sync.WaitGroup
	wallStart := time.Now()
	for worker := 0; worker < level; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for seq := 0; seq < perWorker; seq++ {
				ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
				start := time.Now()
				res, err := session.CallTool(ctx, loadToolParams(tool))
				elapsed := time.Since(start)
				cancel()

				sample := loadSample{
					Level: level, Tool: tool, Worker: worker, Seq: seq,
					StartUnix:  start.UnixMilli(),
					DurationMS: float64(elapsed.Microseconds()) / 1000,
				}
				switch {
				case err != nil:
					sample.Error = truncateError(err.Error())
				case res.IsError:
					sample.Error = truncateError(e2eText(res))
				case !loadResultIsOK(tool, res):
					sample.Error = truncateError("unexpected result: " + e2eText(res))
				default:
					sample.OK = true
				}
				samples[worker*perWorker+seq] = sample
			}
		}(worker)
	}
	wg.Wait()
	wall := time.Since(wallStart)

	return summarizeLoad(tool, level, samples, wall)
}

func summarizeLoad(tool string, level int, samples []loadSample, wall time.Duration) loadStats {
	stats := loadStats{
		Level: level, Tool: tool, Workers: level, Attempts: len(samples),
		WallSeconds: wall.Seconds(), samples: samples,
	}
	var durations []float64
	var totalMS float64
	for _, s := range samples {
		if s.OK {
			stats.Successes++
			durations = append(durations, s.DurationMS)
			totalMS += s.DurationMS
		} else {
			stats.Errors++
		}
	}
	stats.AttemptsPS = float64(stats.Attempts) / wall.Seconds()
	stats.SuccessesPS = float64(stats.Successes) / wall.Seconds()
	if wall > 0 {
		stats.Overlap = totalMS / (wall.Seconds() * 1000)
	}
	if len(durations) > 0 {
		sort.Float64s(durations)
		stats.MinMS = durations[0]
		stats.MaxMS = durations[len(durations)-1]
		stats.P50MS = percentile(durations, 50)
		stats.P95MS = percentile(durations, 95)
		stats.P99MS = percentile(durations, 99)
		var sum float64
		for _, d := range durations {
			sum += d
		}
		stats.MeanMS = sum / float64(len(durations))
	}
	stats.Serialization = serializationVerdict(level, stats.Overlap)
	return stats
}

// percentile uses the nearest-rank definition on an ascending slice.
func percentile(sorted []float64, p float64) float64 {
	rank := int(math.Ceil(p/100*float64(len(sorted)))) - 1
	rank = max(rank, 0)
	rank = min(rank, len(sorted)-1)
	return sorted[rank]
}

func serializationVerdict(workers int, overlap float64) string {
	if workers == 1 {
		return "single worker"
	}
	switch {
	case overlap < 1.25:
		return "serialized (overlap ~ 1)"
	case overlap < float64(workers)*0.75:
		return "partially parallel"
	default:
		return "parallel"
	}
}

func truncateError(msg string) string {
	msg = strings.ReplaceAll(msg, "\r", " ")
	msg = strings.ReplaceAll(msg, "\n", " ")
	if len(msg) > 400 {
		msg = msg[:400] + "…"
	}
	return msg
}

type transferStats struct {
	Bytes                int     `json:"bytes"`
	UploadSeconds        float64 `json:"upload_seconds"`
	DownloadSeconds      float64 `json:"download_seconds"`
	UploadMiBPerSecond   float64 `json:"upload_mib_per_second"`
	DownloadMiBPerSecond float64 `json:"download_mib_per_second"`
	CombinedMiBPerSecond float64 `json:"combined_mib_per_second"`
	SHA256Payload        string  `json:"sha256_payload"`
	SHA256Download       string  `json:"sha256_downloaded"`
	Identical            bool    `json:"identical"`
	RemotePath           string  `json:"remote_path"`
	RemoteCleanupOK      bool    `json:"remote_cleanup_ok"`
	RemoteCleanupError   string  `json:"remote_cleanup_error,omitempty"`
	Error                string  `json:"error,omitempty"`
}

// runTransferMeasurement pushes one deterministic 6 MiB payload through
// FileUpload and FileDownload and proves the retrieved bytes are identical.
func runTransferMeasurement(t *testing.T, session *mcp.ClientSession, user string) transferStats {
	t.Helper()
	const size = 6 << 20
	dir := t.TempDir()
	payload := make([]byte, size)
	var x uint64 = 0x9e3779b97f4a7c15
	for i := range payload {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		payload[i] = byte(x)
	}
	up := filepath.Join(dir, "load-up.bin")
	down := filepath.Join(dir, "load-down.bin")
	if err := os.WriteFile(up, payload, 0o644); err != nil {
		t.Fatalf("writing the upload payload: %v", err)
	}
	remote := `C:\Users\` + user + fmt.Sprintf(`\sallyport-load-%d.bin`, time.Now().UnixNano())

	stats := transferStats{
		Bytes:         size,
		SHA256Payload: hex.EncodeToString(sha256Sum(payload)),
		RemotePath:    remote,
	}
	call := func(name string, args map[string]any, timeout time.Duration) (time.Duration, *mcp.CallToolResult, error) {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		start := time.Now()
		res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		return time.Since(start), res, err
	}

	upElapsed, res, err := call("FileUpload", map[string]any{"path": remote, "local_path": up}, 4*time.Minute)
	if err != nil || res.IsError {
		stats.Error = truncateError(fmt.Sprintf("FileUpload: err=%v result=%s", err, e2eText(res)))
		return stats
	}
	stats.UploadSeconds = upElapsed.Seconds()

	downElapsed, res, err := call("FileDownload", map[string]any{"path": remote, "local_path": down}, 4*time.Minute)
	if err != nil || res.IsError {
		stats.Error = truncateError(fmt.Sprintf("FileDownload: err=%v result=%s", err, e2eText(res)))
		return stats
	}
	stats.DownloadSeconds = downElapsed.Seconds()

	got, err := os.ReadFile(down)
	if err != nil {
		stats.Error = truncateError("reading the downloaded file: " + err.Error())
		return stats
	}
	stats.SHA256Download = hex.EncodeToString(sha256Sum(got))
	stats.Identical = stats.SHA256Download == stats.SHA256Payload

	seconds := stats.UploadSeconds + stats.DownloadSeconds
	if seconds > 0 {
		mib := float64(size) / (1 << 20)
		stats.UploadMiBPerSecond = round3(mib / stats.UploadSeconds)
		stats.DownloadMiBPerSecond = round3(mib / stats.DownloadSeconds)
		stats.CombinedMiBPerSecond = round3(2 * mib / seconds)
	}

	cleanup := fmt.Sprintf("Remove-Item -LiteralPath '%s' -Force -ErrorAction SilentlyContinue; 'cleaned'",
		strings.ReplaceAll(remote, "'", "''"))
	cleanupElapsed, res, err := call("Shell", map[string]any{"command": cleanup}, 2*time.Minute)
	_ = cleanupElapsed
	if err != nil || res.IsError || !strings.Contains(e2eText(res), "cleaned") {
		stats.RemoteCleanupError = truncateError(fmt.Sprintf("err=%v result=%s", err, e2eText(res)))
	} else {
		stats.RemoteCleanupOK = true
	}
	return stats
}

func round3(v float64) float64 {
	return math.Round(v*1000) / 1000
}

func sha256Sum(b []byte) []byte {
	sum := sha256.Sum256(b)
	return sum[:]
}

type loadReport struct {
	GeneratedAt    string         `json:"generated_at"`
	Target         string         `json:"target"`
	User           string         `json:"user"`
	Levels         []int          `json:"levels"`
	TotalCalls     int            `json:"total_calls_per_level"`
	Tools          []string       `json:"tools"`
	GoVersion      string         `json:"go_version"`
	CertPinned     bool           `json:"cert_pinned"`
	CategoryLimits map[string]int `json:"category_limits"`
	Note           string         `json:"note"`
	Batches        []loadStats    `json:"batches"`
	Transfer       transferStats  `json:"transfer"`
	Samples        []loadSample   `json:"samples"`
}

func writeLoadReport(t *testing.T, report *loadReport) {
	t.Helper()
	outDir := os.Getenv("WIN_RDP_LOAD_OUT")
	if outDir == "" {
		outDir = filepath.Join(".cache", "load")
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatalf("creating the load output directory: %v", err)
	}
	prefix := os.Getenv("WIN_RDP_LOAD_PREFIX")
	if prefix == "" {
		prefix = "load"
	}
	stamp := time.Now().Format("20060102T150405-0700")
	jsonPath := filepath.Join(outDir, prefix+"-"+stamp+".json")
	csvPath := filepath.Join(outDir, prefix+"-"+stamp+".csv")

	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		t.Fatalf("encoding the load report: %v", err)
	}
	if err := os.WriteFile(jsonPath, append(data, '\n'), 0o644); err != nil {
		t.Fatalf("writing %s: %v", jsonPath, err)
	}

	csvFile, err := os.Create(csvPath)
	if err != nil {
		t.Fatalf("creating %s: %v", csvPath, err)
	}
	w := csv.NewWriter(csvFile)
	writeErr := w.Write([]string{"level", "tool", "worker", "seq", "start_unix_ms", "duration_ms", "ok", "error"})
	if writeErr == nil {
		for _, s := range report.Samples {
			row := []string{
				fmt.Sprint(s.Level), s.Tool, fmt.Sprint(s.Worker), fmt.Sprint(s.Seq),
				fmt.Sprint(s.StartUnix), fmt.Sprintf("%.3f", s.DurationMS), fmt.Sprint(s.OK), s.Error,
			}
			if writeErr = w.Write(row); writeErr != nil {
				break
			}
		}
	}
	w.Flush()
	closeErr := csvFile.Close()
	if writeErr != nil {
		t.Fatalf("writing %s: %v", csvPath, writeErr)
	}
	if err := w.Error(); err != nil {
		t.Fatalf("writing %s: %v", csvPath, err)
	}
	if closeErr != nil {
		t.Fatalf("closing %s: %v", csvPath, closeErr)
	}
	absJSON, _ := filepath.Abs(jsonPath)
	absCSV, _ := filepath.Abs(csvPath)
	t.Logf("load report: %s", absJSON)
	t.Logf("load samples: %s", absCSV)
}
