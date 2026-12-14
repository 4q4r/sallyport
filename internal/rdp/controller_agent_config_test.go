package rdp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/4q4r/sallyport/internal/config"
	"github.com/4q4r/sallyport/internal/contract"
)

func TestLaunchStagesAgentConfigThatTheAgentAccepts(t *testing.T) {
	dir := t.TempDir()
	if err := stageAgentConfig(dir); err != nil {
		t.Fatalf("stageAgentConfig: %v", err)
	}
	path := filepath.Join(dir, agentConfigName)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat staged config: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("staged config mode = %o, want 600", perm)
	}
	snap, err := config.Load(path)
	if err != nil {
		t.Fatalf("config.Load(staged): %v", err)
	}
	if _, err := snap.ModeOptions(contract.ProcessMode("agent"), contract.Transport("rdpvc")); err != nil {
		t.Fatalf("ModeOptions(agent, rdpvc): %v", err)
	}
	policy := snap.Policy()
	if len(policy.Targets) != 0 || len(policy.Credentials) != 0 {
		t.Fatalf("staged config grants targets=%d credentials=%d, want none", len(policy.Targets), len(policy.Credentials))
	}

	p, err := newAgentProxy(nil, testAgentExe(t, "agent one"), nil)
	if err != nil {
		t.Fatal(err)
	}
	cmd := p.launchCommand()
	for _, want := range []string{
		" agent -transport rdpvc ",
		"-build " + p.link.build,
		`-config \\tsclient\mcp\agent.toml`,
	} {
		if !strings.Contains(cmd, want) {
			t.Fatalf("launch command %q does not contain %q", cmd, want)
		}
	}
	if len(cmd) > runDialogMaxChars {
		t.Fatalf("launch command is %d characters; the Run dialog truncates past %d", len(cmd), runDialogMaxChars)
	}
}
