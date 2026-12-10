package rdp

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// buildCommand compiles the sallyport command for the test host into dir and
// returns the executable path.
func buildCommand(t *testing.T, dir string) string {
	t.Helper()
	exe := filepath.Join(dir, "sallyport")
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	cmd := exec.Command("go", "build", "-trimpath", "-o", exe, "github.com/4q4r/sallyport/cmd/sallyport")
	cmd.Env = commandEnv()
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building the sallyport command: %v\n%s", err, out)
	}
	return exe
}

// commandEnv removes inherited RDP operator variables from a child process.
func commandEnv() []string {
	env := make([]string, 0, len(os.Environ()))
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(name, "WIN_RDP_") {
			continue
		}
		env = append(env, entry)
	}
	return env
}

// commandTestEnv isolates a spawned command from the inherited RDP operator
// environment and from an operator configuration file in the real home
// directory. The test scratch directory becomes the home and working directory.
func commandTestEnv(t *testing.T, dir string) []string {
	t.Helper()
	return append(commandEnv(),
		"HOME="+dir,
		"USERPROFILE="+dir,
		"XDG_CONFIG_HOME="+filepath.Join(dir, "config"),
	)
}

func TestCommandHealth(t *testing.T) {
	dir := t.TempDir()
	exe := buildCommand(t, dir)

	cmd := exec.Command(exe, "health")
	cmd.Dir = dir
	cmd.Env = commandTestEnv(t, dir)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("sallyport health: %v", err)
	}

	var health map[string]string
	if err := json.Unmarshal(out, &health); err != nil {
		t.Fatalf("health output is not JSON: %v\n%s", err, out)
	}
	if health["status"] != "ok" {
		t.Errorf("health status = %q, want ok", health["status"])
	}
	if health["version"] != Version {
		t.Errorf("health version = %q, want %q", health["version"], Version)
	}
}

func TestCommandStdioSmoke(t *testing.T) {
	dir := t.TempDir()
	exe := buildCommand(t, dir)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cmd := exec.Command(exe, "--transport", "stdio", "--enable-all")
	cmd.Dir = dir
	cmd.Env = commandTestEnv(t, dir)
	client := mcp.NewClient(&mcp.Implementation{Name: "command-smoke", Version: "0"}, nil)
	session, err := client.Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatalf("connecting to the sallyport stdio server: %v", err)
	}
	defer func() {
		if err := session.Close(); err != nil {
			t.Errorf("closing command smoke session: %v", err)
		}
	}()

	list, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("tools/list: %v", err)
	}
	specs, err := loadToolSpecs()
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Tools) != len(specs) {
		t.Fatalf("tools/list returned %d tools, want all %d with --enable-all", len(list.Tools), len(specs))
	}
	for _, tool := range list.Tools {
		if tool.Name == "" || tool.InputSchema == nil {
			t.Errorf("malformed tool %+v", tool)
		}
	}
}
