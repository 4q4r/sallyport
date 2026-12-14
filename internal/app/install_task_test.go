package app

import (
	"io"
	"path/filepath"
	"testing"

	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/rdp"
)

// TestInstallTaskArgumentsLaunchTheAgent proves the scheduled-task action's
// real argument list is the same grammar the process parser accepts: the task
// cannot register a launch this binary rejects.
func TestInstallTaskArgumentsLaunchTheAgent(t *testing.T) {
	config := filepath.Join(t.TempDir(), "config with space.toml")
	args := rdp.AgentTaskArgs(config)
	launch, err := parseLaunch(args[0], args[1:], io.Discard)
	if err != nil {
		t.Fatalf("the scheduled-task arguments %q do not launch: %v", args, err)
	}
	want := Launch{
		Mode:       contract.ProcessMode("agent"),
		Transport:  contract.Transport("streamable-http"),
		ConfigPath: config,
	}
	if launch != want {
		t.Fatalf("launch = %+v, want %+v", launch, want)
	}
}

// TestInstallTaskArgumentsWithoutTransportAreRejected keeps the invariant
// above honest: the pre-fix action, carrying only -config, must not launch.
func TestInstallTaskArgumentsWithoutTransportAreRejected(t *testing.T) {
	config := filepath.Join(t.TempDir(), "sallyport.toml")
	if _, err := parseLaunch(contractAgent, []string{"-config", config}, io.Discard); err == nil {
		t.Fatal("the argument list without the mode and transport was accepted")
	}
}
