//go:build acceptance

package integration

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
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

// executeLive launches one command and waits for its terminal state.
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
	return waitJob(t, ctx, session.session, jobID, 40*time.Second)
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
	return waitJob(t, ctx, session.session, mapString(info, "id"), 40*time.Second), nil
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
	// escapes, so CR and ANSI escapes are stripped and only the last two
	// non-empty lines are asserted: exactly the requested rows/cols and the
	// `tty` marker proving the command really ran on a terminal. Host noise
	// above the sentinels is tolerated; every other byte-exact assertion in
	// this row is untouched.
	ptySession, _ := liveStdio(t)
	ptyConnection := connectLive(t, ptySession, "pi")
	job = executeLive(t, ptySession, ptyConnection, "stty size </dev/tty; test -t 1 && printf tty", map[string]any{
		"enable_pty": true,
		"pty_cols":   100,
		"pty_rows":   40,
	})
	stdout, _ = readAllPages(t, ptySession, job, "stdout")
	if lines := terminalOutputLines(string(stdout)); len(lines) < 2 ||
		lines[len(lines)-2] != "40 100" || lines[len(lines)-1] != "tty" {
		t.Fatalf("PTY size/readiness = %q, want last two non-empty lines %q", stdout, "40 100\ntty")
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

// terminalOutputLines splits PTY output into its non-empty lines after
// stripping the CRLF line endings and ANSI escapes a terminal adds around the
// command's own bytes. It never touches bytes the command itself printed.
func terminalOutputLines(out string) []string {
	// CSI sequences (bracketed paste, cursor movement) and OSC title strings.
	ansi := regexp.MustCompile("\x1b(?:\\[[0-9;?]*[ -/]*[@-~]|\\][^\x07]*\x07)")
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
