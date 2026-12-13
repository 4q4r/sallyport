//go:build acceptance

package integration

import (
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestPrivateStoragePerOS proves every configured state root is created
// private on this platform and that protocol stdout stays clean.
func TestPrivateStoragePerOS(t *testing.T) {
	dir := testDir(t, "private-storage")
	cfg := newConfig(t, dir)
	cfg.localTarget(dir, "rdp_snapshot")
	logPath := filepath.Join(dir, "state", "logs", "sallyport.log")
	cfg.logging = []string{`level = "debug"`, `destination = "file"`, `file_path = ` + quoteToml(logPath)}
	path := cfg.write()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	session := connectStdio(t, ctx, "agent", path)
	_ = successMap(t, callTool(t, ctx, session.session, "rdp_local_target_open", map[string]any{"target_id": "localdesk"}))

	roots := []string{
		filepath.Join(dir, "state", "output"),
		filepath.Join(dir, "state", "input"),
		filepath.Join(dir, "state", "logs"),
	}
	for _, root := range roots {
		info, err := os.Stat(root)
		if err != nil {
			t.Fatalf("state root %s: %v", root, err)
		}
		if perm := info.Mode().Perm(); perm&0o077 != 0 {
			t.Fatalf("state root %s mode = %04o, want no group/other access", root, perm)
		}
		if err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			info, err := entry.Info()
			if err != nil {
				return err
			}
			if perm := info.Mode().Perm(); perm&0o077 != 0 {
				t.Errorf("state entry %s mode = %04o, want no group/other access", path, perm)
			}
			return nil
		}); err != nil {
			t.Fatalf("walking %s: %v", root, err)
		}
	}
	if info, err := os.Stat(logPath); err != nil {
		t.Fatalf("file log: %v", err)
	} else if perm := info.Mode().Perm(); perm&0o077 != 0 {
		t.Fatalf("log file mode = %04o, want no group/other access", perm)
	}
	if strings.Contains(session.stderr.String(), "level=") {
		t.Fatalf("file logging also wrote human log lines to stderr: %q", session.stderr.String())
	}
}

// TestLoggingBoundAndRedaction proves a sentinel secret carried in a rejected
// Authorization header and in decoded-but-unexecuted tool arguments never
// reaches diagnostics.
func TestLoggingBoundAndRedaction(t *testing.T) {
	const sentinel = "SALLYPORT-SENTINEL-9f3c1a"

	httpDir := testDir(t, "redaction-http")
	httpLog := filepath.Join(httpDir, "state", "logs", "sallyport.log")
	identity := newTLSIdentity(t, httpDir)
	issuer := newTokenIssuer(t, "https://issuer.example")
	address := "127.0.0.1:" + strconv.Itoa(freePortInt(t))
	httpCfg := newConfig(t, httpDir)
	httpCfg.httpTLSNetwork(identity, address, 262144)
	httpCfg.localTarget(httpDir, "rdp_snapshot")
	httpCfg.logging = []string{`level = "debug"`, `destination = "file"`, `file_path = ` + quoteToml(httpLog)}
	httpCfg.add(`
[server.http.oauth]
enabled = true
issuer = %q
audience = "sallyport-acceptance"
required_scopes = ["sallyport.acceptance"]
metadata_path = "/.well-known/oauth-protected-resource"
jwks_url = %q

[[server.http.oauth.principal_mappings]]
issuer = %q
subject = "alice"
principal = "alice"

[[access.grants]]
principal = "alice"
targets = ["localdesk"]
tools = ["rdp_snapshot"]
credentials = []
raw_ssh = false
`, issuer.issuer, issuer.jwks, issuer.issuer)
	httpPath := httpCfg.write()

	httpSession := startHTTP(t, httpDir, "agent", httpPath, address, identity)
	req, err := http.NewRequest(http.MethodPost, "https://"+address+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"x","version":"1"}}}`))
	if err != nil {
		t.Fatalf("building the rejected request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+sentinel)
	resp, err := identity.client().Do(req)
	if err != nil {
		t.Fatalf("sending the rejected request: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden {
		t.Fatalf("an invalid bearer token returned status %d", resp.StatusCode)
	}
	_ = httpSession.proc.stop(t, 5*time.Second)

	stdioDir := testDir(t, "redaction-stdio")
	stdioLog := filepath.Join(stdioDir, "state", "logs", "sallyport.log")
	stdioCfg := newConfig(t, stdioDir)
	stdioCfg.localTarget(stdioDir, "rdp_snapshot")
	stdioCfg.logging = []string{`level = "debug"`, `destination = "file"`, `file_path = ` + quoteToml(stdioLog)}
	stdioPath := stdioCfg.write()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	session := connectStdio(t, ctx, "agent", stdioPath)
	result := callTool(t, ctx, session.session, "ssh_execute", map[string]any{
		"connection_id": "0123456789abcdef0123456789abcdef",
		"command":       "printf " + sentinel,
	})
	if !result.IsError {
		t.Fatal("an absent connection executed a command")
	}
	_ = session.session.Close()
	_ = session.cmd.Process.Signal(os.Interrupt)
	_ = session.cmd.Wait()

	for _, logPath := range []string{httpLog, stdioLog} {
		body, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatalf("reading the diagnostics file %s: %v", logPath, err)
		}
		if strings.Contains(string(body), sentinel) {
			t.Fatalf("diagnostics %s leaked the sentinel:\n%s", logPath, body)
		}
	}
	if strings.Contains(httpSession.proc.stderrText(), sentinel) || strings.Contains(session.stderr.String(), sentinel) {
		t.Fatal("stderr leaked the sentinel")
	}
}

func quoteToml(value string) string {
	encoded, _ := json.Marshal(value)
	return string(encoded)
}
