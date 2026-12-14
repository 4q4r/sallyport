package rdp

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/4q4r/sallyport/internal/config"
	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/rdpdr"
)

func TestLaunchStagesAgentConfigThatTheAgentAccepts(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, agentConfigName)
	if err := os.WriteFile(path, []byte("# pre-existing operator copy\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := stageAgentConfig(dir); err != nil {
		t.Fatalf("stageAgentConfig: %v", err)
	}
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

func TestStageAgentConfigRejectsEmptyDirectory(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := stageAgentConfig(""); err == nil {
		t.Fatal(`stageAgentConfig("") succeeded, want an error`)
	}
	if _, err := os.Stat(agentConfigName); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf(`stageAgentConfig("") left %s behind: %v`, agentConfigName, err)
	}
}

func TestLaunchStagesAgentBinaryAndConfig(t *testing.T) {
	dir := t.TempDir()
	drive, err := rdpdr.NewDrive(driveName, dir)
	if err != nil {
		t.Fatalf("NewDrive: %v", err)
	}
	p, err := newAgentProxy(nil, testAgentExe(t, "agent bytes"), nil)
	if err != nil {
		t.Fatal(err)
	}
	p.session = &rdpSession{workdir: dir, drive: drive, host: "127.0.0.1:1"}
	p.acceptDrive = func(context.Context, *rdpdr.Drive) error { return nil }
	launchErr := p.launch(context.Background(), false)
	if launchErr == nil {
		t.Fatal("launch succeeded against an unreachable host, want a connection error after staging")
	}
	if strings.Contains(launchErr.Error(), "staging the agent") {
		t.Fatalf("launch failed while staging instead of at the connection: %v", launchErr)
	}
	staged, err := os.ReadFile(filepath.Join(dir, agentExeName))
	if err != nil {
		t.Fatalf("reading the staged agent: %v", err)
	}
	if string(staged) != "agent bytes" {
		t.Fatalf("staged agent = %q, want %q", staged, "agent bytes")
	}
	path := filepath.Join(dir, agentConfigName)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat the staged config: %v", err)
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
}
