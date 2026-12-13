//go:build acceptance

// Package security holds W12 acceptance checks whose failure would be a
// security regression: credential material must never cross the protocol or
// diagnostic boundary.
package security

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const sentinel = "SALLYPORT-CREDENTIAL-SENTINEL-6b1f0d"

// TestCredentialMaterialNeverExposed drives the real stdio artifact with a
// sentinel password file and asserts the material never appears in tools/list,
// a tool fault, the protocol stream or the diagnostics file.
func TestCredentialMaterialNeverExposed(t *testing.T) {
	artifact := os.Getenv("SALLYPORT_ACCEPTANCE_ARTIFACT")
	if artifact == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			t.Fatalf("resolving the home directory: %v", err)
		}
		artifact = filepath.Join(home, ".cache", "sallyport-w12-go", "artifacts", "sallyport-linux-amd64")
	}
	dir := t.TempDir()
	root := filepath.Join(dir, "state")
	for _, name := range []string{"output", "input", "logs"} {
		if err := os.MkdirAll(filepath.Join(root, name), 0o700); err != nil {
			t.Fatalf("creating %s: %v", name, err)
		}
	}
	password := filepath.Join(dir, "password")
	if err := os.WriteFile(password, []byte(sentinel), 0o600); err != nil {
		t.Fatalf("writing the sentinel password: %v", err)
	}
	logPath := filepath.Join(root, "logs", "sallyport.log")
	config := fmt.Sprintf(`
[ssh]
allow_raw_targets = true
allowed_hosts = ["192.0.2.10"]
allowed_resolved_ips = ["192.0.2.10"]

[credentials.sentinel]
kind = "ssh_password"
password_file = %q

[targets.remote]
protocol = "ssh"
mode = "remote"
host = "192.0.2.10"
username = "acceptance"
credential_ref = "sentinel"
tools = ["ssh_connect"]

[output]
spool_directory = %q

[input]
staging_directory = %q

[logging]
level = "debug"
destination = "file"
file_path = %q
`, password, filepath.Join(root, "output"), filepath.Join(root, "input"), logPath)
	configPath := filepath.Join(dir, "sallyport.toml")
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatalf("writing the configuration: %v", err)
	}

	tmp := filepath.Join(dir, "tmp")
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		t.Fatalf("creating the child tmp: %v", err)
	}
	cmd := exec.Command(artifact, "agent", "-transport", "stdio", "-config", configPath)
	cmd.Env = append(os.Environ(), "TMPDIR="+tmp, "TMP="+tmp, "TEMP="+tmp)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("stdin pipe: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting the artifact: %v", err)
	}
	waitDone := make(chan struct{})
	var waitErr error
	go func() { waitErr = cmd.Wait(); close(waitDone) }()
	t.Cleanup(func() {
		_ = stdin.Close()
		select {
		case <-waitDone:
			return
		default:
		}
		_ = cmd.Process.Signal(os.Interrupt)
		select {
		case <-waitDone:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-waitDone
		}
	})

	reader := bufio.NewReaderSize(stdout, 1<<20)
	var writeMu sync.Mutex
	send := func(frame string) {
		writeMu.Lock()
		defer writeMu.Unlock()
		if _, err := io.WriteString(stdin, frame+"\n"); err != nil {
			t.Fatalf("writing the frame: %v", err)
		}
	}
	readUntilID := func(id string) string {
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			line, err := reader.ReadString('\n')
			if err != nil {
				t.Fatalf("reading a response: %v (stderr: %s)", err, stderr.String())
			}
			if !strings.Contains(line, `"jsonrpc"`) {
				continue
			}
			if !strings.Contains(line, `"id":`+id) && !strings.Contains(line, `"id":"`+id+`"`) {
				continue
			}
			return line
		}
		t.Fatalf("no response for id %s", id)
		return ""
	}

	send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"security","version":"w12"}}}`)
	if line := readUntilID("1"); !strings.Contains(line, `"result"`) {
		t.Fatalf("initialize failed: %s", line)
	}
	send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	send(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`)
	list := readUntilID("2")
	if strings.Contains(list, sentinel) {
		t.Fatalf("tools/list exposed the credential material: %s", list)
	}
	send(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ssh_connect","arguments":{"target_id":"remote"}}}`)
	call := readUntilID("3")
	// Tool-level faults are results with isError, not JSON-RPC errors.
	if !strings.Contains(call, `"isError":true`) {
		t.Fatalf("a remote connect returned a non-fault result: %s", call)
	}
	if strings.Contains(call, sentinel) {
		t.Fatalf("the tool fault exposed the credential material: %s", call)
	}

	// This profile declares no operator trust destination, so the connect stops
	// fail-closed at the trust gate: no dial, no credential read, no handle. The
	// refusal names only bounded, safe data.
	if !strings.Contains(call, `\"code\":\"trust_required\"`) {
		t.Fatalf("connect fault = %s, want the fail-closed trust refusal", call)
	}
	if strings.Contains(call, password) {
		t.Fatalf("the trust refusal exposed the credential file path: %s", call)
	}
	send(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"ssh_connections","arguments":{}}}`)
	if connections := readUntilID("4"); !strings.Contains(connections, `\"items\":[]`) {
		t.Fatalf("the refusal left a connection behind: %s", connections)
	}
	// A genuinely rejected selection still reaches the zero-effect argument
	// rejection, so the safe reference stays diagnosable: a profile selection
	// must not carry raw endpoint fields.
	send(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"ssh_connect","arguments":{"target_id":"remote","host":"192.0.2.10"}}}`)
	rejected := readUntilID("5")
	if !strings.Contains(rejected, `\"code\":\"invalid_argument\"`) || !strings.Contains(rejected, `\"field\":\"host\"`) {
		t.Fatalf("mixed selection fault = %s, want the zero-effect argument rejection naming the field", rejected)
	}
	if strings.Contains(rejected, sentinel) {
		t.Fatalf("the argument rejection exposed the credential material: %s", rejected)
	}

	_ = stdin.Close()
	select {
	case <-waitDone:
		if waitErr != nil {
			t.Fatalf("the process exited non-zero after stdin closed: %v (stderr: %s)", waitErr, stderr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("the process did not exit after stdin closed")
	}
	body, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("reading the diagnostics: %v", err)
	}
	if strings.Contains(string(body), sentinel) {
		t.Fatalf("the diagnostics file exposed the credential material:\n%s", body)
	}
	if strings.Contains(stderr.String(), sentinel) {
		t.Fatalf("stderr exposed the credential material: %s", stderr.String())
	}
}
