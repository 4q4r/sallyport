//go:build acceptance

package integration

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	xssh "golang.org/x/crypto/ssh"
)

// liveStdio starts one stdio server bound to the approved Raspberry Pi target
// and returns the connected client session.
func liveStdio(t *testing.T) (*stdioSession, string) {
	t.Helper()
	dir := testDir(t, "live-ssh")
	known := prepareKnownHosts(t)
	cfg := newConfig(t, dir)
	cfg.sshLive(liveHost, liveKey(t), known, filepath.Join(dir, "pending-trust.json"), sshToolFamily...)
	cfg.outputLimits(1<<20, 4096, 16384, 1<<20)
	cfg.inputLimits(65536, 1<<20, 4<<20, 4)
	path := cfg.write()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	session := connectStdio(t, ctx, "serve", path)
	return session, path
}

// connectLive opens the registered SSH target and returns its connection ID.
func connectLive(t *testing.T, session *stdioSession, target string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	result := callTool(t, ctx, session.session, "ssh_connect", map[string]any{"target_id": target})
	info := successMap(t, result)
	id := mapString(info, "id")
	if id == "" {
		t.Fatalf("ssh_connect returned no connection id: %v", info)
	}
	return id
}

// executeLive launches one happy-path command, waits for its terminal state
// and requires genuine completion with exit code 0. The command must be a
// bounded, read-only row action; an abandoned job fails the row through
// requireLiveCompleted instead of returning its partial output.
func executeLive(t *testing.T, session *stdioSession, connectionID, command string, extra map[string]any) map[string]any {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	args := map[string]any{"connection_id": connectionID, "command": command}
	for key, value := range extra {
		args[key] = value
	}
	result := callTool(t, ctx, session.session, "ssh_execute", args)
	info := successMap(t, result)
	jobID := mapString(info, "id")
	if jobID == "" {
		t.Fatalf("ssh_execute returned no job id: %v", info)
	}
	job := waitJob(t, ctx, session, jobID, jobCompleted, 40*time.Second)
	requireLiveCompleted(t, session, command, job, 0)
	return job
}

// executeUpload launches one staged command body and waits for completion.
func executeUpload(t *testing.T, session *stdioSession, connectionID, uploadID string) (map[string]any, *mcp.CallToolResult) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	result := callTool(t, ctx, session.session, "ssh_execute", map[string]any{
		"connection_id": connectionID,
		"upload_id":     uploadID,
	})
	if result.IsError {
		return nil, result
	}
	info := successMap(t, result)
	job := waitJob(t, ctx, session, mapString(info, "id"), jobCompleted, 40*time.Second)
	requireLiveCompleted(t, session, "staged upload "+uploadID, job, 0)
	return job, nil
}

// livePreviewWindow is the number of leading and trailing stream bytes a
// failure diagnostic prints.
const livePreviewWindow = 200

// livePreviewMiddle is the number of bytes a failure diagnostic prints from the
// middle of a stream large enough to have one between the head and the tail.
const livePreviewMiddle = 200

// livePreviewPages bounds the diagnostic drain so a broken row cannot stall
// the suite on a huge stream. Every live stream is limited to 1 MiB, so this
// cap drains any legal result completely.
const livePreviewPages = 512

// requireLiveCompleted enforces the acceptance contract of every live row. A
// happy-path command only passes when the job reached the completed state with
// a concrete exit code equal to want. The job protocol reports several
// terminal states, and waitJob rejects every one this row does not declare;
// this guard repeats the check on the projection itself, so an abandoned job
// can never satisfy the output assertion even when a row bypasses waitJob. The
// diagnostic names the state, fault, exit code, signal and both stream windows
// so the cause is visible without a re-probe.
func requireLiveCompleted(t *testing.T, session *stdioSession, command string, job map[string]any, want int32) {
	t.Helper()
	state := mapString(job, "state")
	if state == "" {
		state = "<missing>"
	}
	if state != "completed" {
		t.Fatalf("live command %q did not complete: state=%s fault=%s exit_code=%s signal=%s%s",
			command, state, liveFault(job), liveField(job["exit_code"]), liveField(job["signal"]),
			liveFailureDiagnostic(session, job))
	}
	raw, present := job["exit_code"]
	if !present || raw == nil {
		t.Fatalf("live command %q completed without an exit code: state=completed fault=%s exit_code=%s signal=%s%s",
			command, liveFault(job), liveField(job["exit_code"]), liveField(job["signal"]),
			liveFailureDiagnostic(session, job))
	}
	if got := jsonInt(t, raw, "exit code"); got != int64(want) {
		t.Fatalf("live command %q exit code = %d, want %d: state=completed fault=%s exit_code=%s signal=%s%s",
			command, got, want, liveFault(job), liveField(job["exit_code"]), liveField(job["signal"]),
			liveFailureDiagnostic(session, job))
	}
}

// liveField renders one projected job field, naming an absent or null value
// explicitly instead of printing an empty string.
func liveField(value any) string {
	if value == nil {
		return "nil"
	}
	return fmt.Sprintf("%v", value)
}

// liveFault renders the fault code of a job projection, or nil when the job
// carries no fault.
func liveFault(job map[string]any) string {
	if code := mapString(job, "fault", "code"); code != "" {
		return code
	}
	return "nil"
}

// liveFailureDiagnostic renders the head and tail 200 bytes of both streams,
// plus the middle 200 bytes of a stream long enough to hold all three windows
// without overlap (at least 600 bytes). It is best-effort by design: an
// unreadable stream is reported with its error and never silently dropped, and
// it never calls t.Fatalf, so it cannot mask the state failure it is
// describing.
func liveFailureDiagnostic(session *stdioSession, job map[string]any) string {
	return fmt.Sprintf("\nstdout: %s\nstderr: %s",
		liveStreamPreview(session, job, "stdout"),
		liveStreamPreview(session, job, "stderr"))
}

// liveStreamPreview drains one stream up to the diagnostic cap and formats its
// head and tail, adding the middle only when it fits. A PTY merges fd 2 into
// the terminal, so a PTY job's stderr block is declared and empty while every
// byte is observable on stdout; the preview reports that shape exactly as it
// is.
func liveStreamPreview(session *stdioSession, job map[string]any, stream string) string {
	jobID := mapString(job, "id")
	cursor, declared := liveStreamCursor(job, stream)
	if !declared {
		return "stream not declared in the output projection"
	}
	if jobID == "" {
		return "job projection has no id"
	}
	var (
		data    []byte
		drained bool
		failure string
	)
	for page := 0; page < livePreviewPages; page++ {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		result, err := session.session.CallTool(ctx, &mcp.CallToolParams{
			Name: "ssh_output_read",
			Arguments: map[string]any{
				"job_id":     jobID,
				"stream":     stream,
				"cursor":     cursor,
				"page_bytes": 4096,
			},
		})
		cancel()
		if err != nil {
			failure = fmt.Sprintf("page %d read failed: %v", page, err)
			break
		}
		pageInfo, decodeErr := liveDecodeResult(result)
		if decodeErr != nil {
			failure = fmt.Sprintf("page %d rejected: %v", page, decodeErr)
			break
		}
		chunk, decodeErr := base64.StdEncoding.DecodeString(mapString(pageInfo, "data"))
		if decodeErr != nil {
			failure = fmt.Sprintf("page %d data is not base64: %v", page, decodeErr)
			break
		}
		data = append(data, chunk...)
		if eof, _ := pageInfo["eof"].(bool); eof {
			drained = true
			break
		}
		next := mapString(pageInfo, "next_cursor")
		if next == "" || next == cursor {
			failure = fmt.Sprintf("page %d did not advance the cursor", page)
			break
		}
		cursor = next
	}
	if !drained && failure == "" {
		failure = fmt.Sprintf("stream not drained within %d pages", livePreviewPages)
	}
	note := ""
	if failure != "" {
		note = "; " + failure
	}
	return livePreviewFormat(data, drained, note)
}

// liveStreamCursor returns the initial cursor of a declared stream. It never
// fails the test: a missing stream is a diagnostic fact, not a new fatal.
func liveStreamCursor(job map[string]any, stream string) (string, bool) {
	output, ok := job["output"].(map[string]any)
	if !ok {
		return "", false
	}
	for _, raw := range mapSlice(output, "streams") {
		info, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		block, _ := info["block"].(map[string]any)
		if block == nil || block["stream"] != stream {
			continue
		}
		return mapString(info, "initial_cursor"), true
	}
	return "", false
}

// previewWindow is one labelled, half-open byte range a diagnostic prints.
type previewWindow struct {
	Label string
	Start int
	End   int
}

// livePreviewWindows selects the excerpts one diagnostic prints for a stream of
// length bytes. The head and the tail never overlap: a stream between 201 and
// 399 bytes prints its first 200 bytes and the remaining bytes as the tail, so
// those two windows together are the whole stream. The middle window exists
// only from 600 bytes, where the head, the middle and the tail are pairwise
// disjoint.
func livePreviewWindows(length int) []previewWindow {
	switch {
	case length <= 0:
		return nil
	case length <= livePreviewWindow:
		return []previewWindow{{Label: "all", Start: 0, End: length}}
	case length < 2*livePreviewWindow:
		return []previewWindow{
			{Label: "first", Start: 0, End: livePreviewWindow},
			{Label: "last", Start: livePreviewWindow, End: length},
		}
	case length < livePreviewWindow+livePreviewMiddle+livePreviewWindow:
		return []previewWindow{
			{Label: "first", Start: 0, End: livePreviewWindow},
			{Label: "last", Start: length - livePreviewWindow, End: length},
		}
	default:
		start := (length - livePreviewMiddle) / 2
		return []previewWindow{
			{Label: "first", Start: 0, End: livePreviewWindow},
			{Label: "middle", Start: start, End: start + livePreviewMiddle},
			{Label: "last", Start: length - livePreviewWindow, End: length},
		}
	}
}

// livePreviewFormat renders exactly the windows livePreviewWindows selects, so
// no printed byte belongs to two windows and every window is an exact excerpt
// of the stream.
func livePreviewFormat(data []byte, drained bool, note string) string {
	if len(data) == 0 {
		return "empty" + note
	}
	if len(data) <= livePreviewWindow {
		return fmt.Sprintf("%d bytes %q%s", len(data), data, note)
	}
	if !drained {
		note += "; the tail is the last read byte, not the stream end"
	}
	windows := livePreviewWindows(len(data))
	parts := make([]string, 0, len(windows))
	for _, window := range windows {
		parts = append(parts, fmt.Sprintf("%s %d %q",
			window.Label, window.End-window.Start, data[window.Start:window.End]))
	}
	return fmt.Sprintf("%d bytes; %s%s", len(data), strings.Join(parts, "; "), note)
}

// liveDecodeResult decodes one tool result without failing the test, so the
// diagnostic can report a broken page instead of replacing the row's real
// failure with a second fatal.
func liveDecodeResult(result *mcp.CallToolResult) (map[string]any, error) {
	if result.IsError {
		return nil, fmt.Errorf("%s", resultText(result))
	}
	switch value := result.StructuredContent.(type) {
	case map[string]any:
		return value, nil
	case nil:
		var decoded map[string]any
		if err := json.Unmarshal([]byte(resultText(result)), &decoded); err != nil {
			return nil, err
		}
		return decoded, nil
	default:
		encoded, err := json.Marshal(value)
		if err != nil {
			return nil, err
		}
		var decoded map[string]any
		if err := json.Unmarshal(encoded, &decoded); err != nil {
			return nil, err
		}
		return decoded, nil
	}
}

// streamCursor returns the initial cursor and block metadata of one stream of
// a completed job.
func streamCursor(t *testing.T, job map[string]any, stream string) (string, map[string]any) {
	t.Helper()
	output, ok := job["output"].(map[string]any)
	if !ok {
		t.Fatalf("job has no output projection: %v", job)
	}
	for _, raw := range mapSlice(output, "streams") {
		info, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		block, _ := info["block"].(map[string]any)
		if block == nil || block["stream"] != stream {
			continue
		}
		return mapString(info, "initial_cursor"), block
	}
	t.Fatalf("the completed job has no %s stream: %v", stream, output)
	return "", nil
}

// readAllPages drains one stream from its initial cursor to EOF with bounded
// page sizes and returns the raw bytes.
func readAllPages(t *testing.T, session *stdioSession, job map[string]any, stream string) ([]byte, map[string]any) {
	t.Helper()
	cursor, block := streamCursor(t, job, stream)
	jobID := mapString(job, "id")
	var out []byte
	for page := 0; page < 64; page++ {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		result := callTool(t, ctx, session.session, "ssh_output_read", map[string]any{
			"job_id":     jobID,
			"stream":     stream,
			"cursor":     cursor,
			"page_bytes": 4096,
		})
		cancel()
		pageInfo := successMap(t, result)
		encoded := mapString(pageInfo, "data")
		data, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			t.Fatalf("decoding the %s page %d: %v", stream, page, err)
		}
		out = append(out, data...)
		if toBool(pageInfo["eof"]) {
			return out, block
		}
		next := mapString(pageInfo, "next_cursor")
		if next == "" || next == cursor {
			t.Fatalf("the %s page %d did not advance the cursor", stream, page)
		}
		cursor = next
	}
	t.Fatalf("the %s stream did not reach EOF within 64 pages", stream)
	return nil, block
}

func exitCodeOf(t *testing.T, job map[string]any) int32 {
	t.Helper()
	number, ok := job["exit_code"]
	if !ok {
		t.Fatalf("the job has no exit code: %v", job)
	}
	return int32(jsonInt(t, number, "exit code"))
}

// uploadCommand stages one shell command body through the real upload tools
// and returns the committed upload id.
func uploadCommand(t *testing.T, session *stdioSession, connectionID, body string) string {
	t.Helper()
	digest := sha256Hex([]byte(body))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	result := callTool(t, ctx, session.session, "ssh_upload_begin", map[string]any{
		"connection_id": connectionID,
		"size_bytes":    len(body),
		"sha256":        digest,
	})
	begin := successMap(t, result)
	uploadID := mapString(begin, "id")
	if uploadID == "" {
		t.Fatalf("ssh_upload_begin returned no upload id: %v", begin)
	}
	result = callTool(t, ctx, session.session, "ssh_upload_chunk", map[string]any{
		"upload_id":   uploadID,
		"offset":      0,
		"data_base64": base64.StdEncoding.EncodeToString([]byte(body)),
	})
	receipt := successMap(t, result)
	// contract.ChunkReceipt carries the accepted chunk's own offset and length;
	// upload.next_offset carries the end of the accepted bytes.
	if got := jsonInt(t, receipt["offset"], "ssh_upload_chunk offset"); got != 0 {
		t.Fatalf("ssh_upload_chunk offset = %d, want 0: %v", got, receipt)
	}
	if got := jsonInt(t, receipt["length"], "ssh_upload_chunk length"); got != int64(len(body)) {
		t.Fatalf("ssh_upload_chunk length = %d, want %d: %v", got, len(body), receipt)
	}
	accepted, ok := receipt["upload"].(map[string]any)
	if !ok {
		t.Fatalf("ssh_upload_chunk receipt has no upload object: %v", receipt)
	}
	if got := jsonInt(t, accepted["next_offset"], "ssh_upload_chunk next_offset"); got != int64(len(body)) {
		t.Fatalf("ssh_upload_chunk next_offset = %d, want %d: %v", got, len(body), receipt)
	}
	result = callTool(t, ctx, session.session, "ssh_upload_commit", map[string]any{"upload_id": uploadID})
	committed := successMap(t, result)
	if state := mapString(committed, "state"); state != "committed" && state != "ready" {
		t.Fatalf("ssh_upload_commit state = %q: %v", state, committed)
	}
	return uploadID
}

// TestLiveSSHShellStateOptionsAndStreams proves the persistent shell semantics
// against the approved target: cwd and environment survive successive
// commands, login wrapping runs a child login shell, PTY dimensions are exact
// and dimensions alone do not create a PTY, and both streams drain byte-exact
// binary pages with the declared MIME.
func TestLiveSSHShellStateOptionsAndStreams(t *testing.T) {
	session, _ := liveStdio(t)
	connectionID := connectLive(t, session, "pi")

	// cwd persists across separate execute calls on one connection.
	_ = executeLive(t, session, connectionID, "cd /tmp", nil)
	job := executeLive(t, session, connectionID, "pwd", nil)
	stdout, _ := readAllPages(t, session, job, "stdout")
	if got := strings.TrimSpace(string(stdout)); got != "/tmp" {
		t.Fatalf("pwd after cd = %q, want /tmp", got)
	}
	if code := exitCodeOf(t, job); code != 0 {
		t.Fatalf("cd/pwd exit code = %d", code)
	}

	// Environment state persists the same way; no stdin API is added.
	_ = executeLive(t, session, connectionID, "export SALLYPORT_ACCEPT=ok", nil)
	job = executeLive(t, session, connectionID, `printf %s "$SALLYPORT_ACCEPT"`, nil)
	stdout, _ = readAllPages(t, session, job, "stdout")
	if string(stdout) != "ok" {
		t.Fatalf("persisted environment = %q, want ok", stdout)
	}

	// Login wrapping runs a child login shell for this command only. The host
	// login profile prints an rfkill Wi-Fi banner to stdout before the
	// command, so the assertion reads the last two non-empty lines: the two
	// sentinel lines must be exactly "bash" and "login=bash", and everything
	// above them is tolerated host noise. The product must never filter
	// streams to make this pass: the byte-exact stream assertions below
	// require every stdout byte, banner included, to arrive unchanged. The
	// sentinels use double quotes because the login wrapper embeds the
	// command in single quotes.
	job = executeLive(t, session, connectionID,
		`printf "%s\n" "$0"; printf "login=%s\n" "${BASH_VERSION:+bash}"`,
		map[string]any{"use_login_shell": true})
	stdout, _ = readAllPages(t, session, job, "stdout")
	var sentinels []string
	for _, line := range strings.Split(string(stdout), "\n") {
		if line != "" {
			sentinels = append(sentinels, line)
		}
	}
	if len(sentinels) < 2 {
		t.Fatalf("login shell printed %d non-empty lines, want at least 2: %q", len(sentinels), stdout)
	}
	if tail := sentinels[len(sentinels)-2:]; tail[0] != "bash" || tail[1] != "login=bash" {
		t.Fatalf("login shell sentinels = %q, want [bash login=bash]; full stdout %q", tail, stdout)
	}

	// Both streams are byte exact, including binary bytes, with declared MIME.
	job = executeLive(t, session, connectionID, `printf '\001\002\003'; printf 'ERR\377' 1>&2`, nil)
	stdout, stdoutBlock := readAllPages(t, session, job, "stdout")
	stderr, stderrBlock := readAllPages(t, session, job, "stderr")
	if got := string(stdout); got != "\x01\x02\x03" {
		t.Fatalf("binary stdout = %q", got)
	}
	if got := string(stderr); got != "ERR\xff" {
		t.Fatalf("binary stderr = %q", got)
	}
	if mime := mapString(stdoutBlock, "mime"); !strings.HasPrefix(mime, "text/plain") {
		t.Fatalf("stdout MIME = %q", mime)
	}
	if mime := mapString(stderrBlock, "mime"); !strings.HasPrefix(mime, "text/plain") {
		t.Fatalf("stderr MIME = %q", mime)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_ = callTool(t, ctx, session.session, "ssh_close", map[string]any{"connection_id": connectionID})

	// A fresh PTY connection reports the exact requested dimensions. The
	// command epilogue closes every command group with `} </dev/null`
	// (internal/ssh/shell.go commandEpilogue), so a bare `stty size` reads a
	// deliberately detached stdin and answers "Inappropriate ioctl for
	// device"; /dev/tty is the terminal the requested dimensions govern. A PTY
	// also rewrites line endings as CRLF and wraps output in bracketed-paste
	// escapes, so CR and ANSI escapes are stripped and three consecutive
	// non-empty lines are asserted: the requested rows/cols, the `tty` marker
	// proving the command really ran on a terminal, and a sentinel the command
	// writes to fd 2. A PTY makes the tty merge fd 2 into the terminal device,
	// so that sentinel is observable only on stdout and the separately declared
	// stderr block must stay empty; both facts are asserted below instead of
	// skipping a stream that cannot be observed. Prompt and host noise around
	// the sentinels is tolerated, exactly like the login banner above; every
	// other byte-exact assertion in this row is untouched.
	ptySession, _ := liveStdio(t)
	ptyConnection := connectLive(t, ptySession, "pi")
	job = executeLive(t, ptySession, ptyConnection,
		"stty size </dev/tty; test -t 1 && printf 'tty\\n'; printf 'stderr-merged\\n' 1>&2",
		map[string]any{
			"enable_pty": true,
			"pty_cols":   100,
			"pty_rows":   40,
		})
	stdout, _ = readAllPages(t, ptySession, job, "stdout")
	if lines := terminalOutputLines(string(stdout)); !containsLineSequence(lines, "40 100", "tty", "stderr-merged") {
		t.Fatalf("PTY size/readiness/merge = %q, want consecutive non-empty lines %q",
			stdout, "40 100\ntty\nstderr-merged")
	}
	stderr, _ = readAllPages(t, ptySession, job, "stderr")
	if len(stderr) != 0 {
		t.Fatalf("a PTY job exposed %d stderr bytes %q; a PTY merges fd 2 into the terminal, so every byte must be observable on stdout",
			len(stderr), stderr)
	}

	// A non-PTY connection is not a terminal even when dimensions are present.
	plainSession, _ := liveStdio(t)
	plainConnection := connectLive(t, plainSession, "pi")
	job = executeLive(t, plainSession, plainConnection, "test -t 1 && printf tty || printf nopty", map[string]any{
		"pty_cols": 120,
		"pty_rows": 30,
	})
	stdout, _ = readAllPages(t, plainSession, job, "stdout")
	if string(stdout) != "nopty" {
		t.Fatalf("dimensions without enable_pty produced %q", stdout)
	}
}

// TestLiveSSHStagedCommandUpload proves one staged command body crosses the
// real upload tools and executes exactly once, with a consumed claim.
func TestLiveSSHStagedCommandUpload(t *testing.T) {
	session, _ := liveStdio(t)
	connectionID := connectLive(t, session, "pi")
	body := "printf STAGED_OK\n"
	uploadID := uploadCommand(t, session, connectionID, body)

	job, failure := executeUpload(t, session, connectionID, uploadID)
	if failure != nil {
		code, _ := faultOf(t, failure)
		t.Fatalf("staged execute failed: %s", code)
	}
	stdout, _ := readAllPages(t, session, job, "stdout")
	if string(stdout) != "STAGED_OK" {
		t.Fatalf("staged command output = %q", stdout)
	}
	if code := exitCodeOf(t, job); code != 0 {
		t.Fatalf("staged command exit code = %d", code)
	}

	// The claim is consumed: the same upload can never run twice.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	second := callTool(t, ctx, session.session, "ssh_execute", map[string]any{
		"connection_id": connectionID,
		"upload_id":     uploadID,
	})
	if !second.IsError {
		t.Fatalf("a staged command body executed twice")
	}
}

// TestLiveSSHTrustPendingApproveAndChangedKey drives the operator TOFU surface:
// an unknown host key parks as a pending entry, explicit approval pins it, and
// a later different key for the same host is rejected without replacement.
func TestLiveSSHTrustPendingApproveAndChangedKey(t *testing.T) {
	dir := testDir(t, "live-trust")
	knownHosts := filepath.Join(dir, "known_hosts")
	pendingFile := filepath.Join(dir, "pending-trust.json")
	if err := os.WriteFile(knownHosts, nil, 0o600); err != nil {
		t.Fatalf("creating the empty known_hosts: %v", err)
	}
	cfg := newConfig(t, dir)
	cfg.sshLive(liveHost, liveKey(t), knownHosts, pendingFile, sshToolFamily...)
	cfg.outputLimits(1<<20, 4096, 16384, 1<<20)
	cfg.inputLimits(65536, 1<<20, 4<<20, 4)
	configPath := cfg.write()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	session := connectStdio(t, ctx, "serve", configPath)

	result := callTool(t, ctx, session.session, "ssh_connect", map[string]any{"target_id": "pi"})
	code, reference := faultOf(t, result)
	if code != "trust_required" || reference == "" {
		t.Fatalf("first contact fault = %q reference %q, want trust_required with a pending id", code, reference)
	}

	// The local operator lists and approves exactly that pending entry.
	pending := runTrust(t, configPath, "pending")
	if !strings.Contains(pending, reference) {
		t.Fatalf("trust pending does not list %q:\n%s", reference, pending)
	}
	fields := strings.Split(strings.TrimSpace(strings.Split(pending, "\n")[0]), "\t")
	if len(fields) < 5 {
		t.Fatalf("trust pending row is malformed: %q", pending)
	}
	fingerprint := fields[4]
	approved := runTrust(t, configPath, "approve", "-id", reference, "-fingerprint", fingerprint)
	if !strings.Contains(approved, "approved") {
		t.Fatalf("trust approve response = %q", approved)
	}

	// Approval pins the key: the same process now connects.
	info := successMap(t, callTool(t, ctx, session.session, "ssh_connect", map[string]any{"target_id": "pi"}))
	if mapString(info, "id") == "" {
		t.Fatalf("the approved connection returned no id: %v", info)
	}

	// A different key for the same host is a changed key, never a new pending.
	// The replacement must use the algorithm this connection actually verifies:
	// x/crypto/ssh orders ecdsa-sha2-nistp256 above ssh-ed25519 in
	// defaultHostKeyAlgos, and the host offers ecdsa-sha2-nistp256, ssh-ed25519
	// and ssh-rsa, so the client always verifies the ECDSA key. An ed25519
	// replacement describes an algorithm this connection never presents, and
	// the contract then correctly falls back to a new pending row.
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating the replacement key: %v", err)
	}
	replacement, err := xssh.NewPublicKey(&private.PublicKey)
	if err != nil {
		t.Fatalf("encoding the replacement key: %v", err)
	}
	line := liveHost + " " + replacement.Type() + " " + base64.StdEncoding.EncodeToString(replacement.Marshal()) + "\n"
	if err := os.WriteFile(knownHosts, []byte(line), 0o600); err != nil {
		t.Fatalf("replacing known_hosts: %v", err)
	}
	code, _ = faultOf(t, callTool(t, ctx, session.session, "ssh_connect", map[string]any{"target_id": "pi"}))
	if code != "host_key_changed" {
		t.Fatalf("changed host key fault = %q, want host_key_changed", code)
	}
	if data, err := os.ReadFile(knownHosts); err != nil || string(data) != line {
		t.Fatalf("the changed host key was rewritten: %q err=%v", data, err)
	}
}

// runTrust executes one local trust action with the acceptance environment.
func runTrust(t *testing.T, configPath string, args ...string) string {
	t.Helper()
	full := append([]string{"trust"}, args...)
	full = append(full, "-config", configPath)
	cmd := exec.Command(requireArtifact(t), full...)
	cmd.Env = append(os.Environ(), "TMPDIR="+env.Tmp, "TMP="+env.Tmp, "TEMP="+env.Tmp)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("trust %v: %v\n%s", args, err, out)
	}
	return string(out)
}

// containsLineSequence reports whether want appears as consecutive non-empty
// lines. It tolerates unrelated host noise before, between or after the
// matched block only when that noise is a whole line; the sentinel bytes
// themselves are still matched exactly.
func containsLineSequence(lines []string, want ...string) bool {
	if len(want) == 0 {
		return true
	}
	for start := 0; start+len(want) <= len(lines); start++ {
		matched := true
		for index, expected := range want {
			if lines[start+index] != expected {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

// terminalOutputLines splits PTY output into its non-empty lines after
// stripping the CRLF line endings and ANSI escapes a terminal adds around the
// command's own bytes. OSC strings may end with BEL or the string terminator,
// so both forms are consumed. It never touches bytes the command itself
// printed.
func terminalOutputLines(out string) []string {
	// CSI sequences (bracketed paste, cursor movement) and OSC title or shell
	// integration strings terminated by BEL or ESC \.
	ansi := regexp.MustCompile("\x1b(?:\\[[0-9;?]*[ -/]*[@-~]|\\][^\x07\x1b]*(?:\x07|\x1b\\\\))")
	out = ansi.ReplaceAllString(out, "")
	var lines []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r \t")
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}
