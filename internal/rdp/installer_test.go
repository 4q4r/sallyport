package rdp

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func tempBinary(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sallyport")
	if err := os.WriteFile(path, []byte("binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestAgentInstallerUsesInjectedTaskAdapters(t *testing.T) {
	binary := tempBinary(t)
	config := filepath.Join(t.TempDir(), "config with space.toml")
	if err := os.WriteFile(config, []byte("mode = \"serve\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	installer, err := NewAgentInstaller(InstallerOptions{BinaryPath: binary, ConfigPath: config})
	if err != nil {
		t.Fatal(err)
	}
	var createdName string
	var created commandLine
	var trigger taskTrigger
	installer.create = func(name string, cmd commandLine, tr taskTrigger) error {
		createdName, created, trigger = name, cmd, tr
		return nil
	}
	removed := ""
	installer.remove = func(name string) error {
		removed = name
		return nil
	}

	if err := installer.Install(context.Background()); err != nil {
		t.Fatal(err)
	}
	if createdName != scheduledTaskName || trigger != triggerOnStart {
		t.Fatalf("created %q with trigger %v", createdName, trigger)
	}
	if created.Path != binary {
		t.Fatalf("task binary = %q, want %q", created.Path, binary)
	}
	wantArgs := `agent -transport streamable-http -config "` + config + `"`
	if created.Args != wantArgs {
		t.Fatalf("task args = %q, want %q", created.Args, wantArgs)
	}
	parsed, err := splitCommandLine(`"` + created.Path + `" ` + created.Args)
	if err != nil {
		t.Fatalf("the task command line does not round-trip: %v", err)
	}
	if parsed.Path != created.Path || parsed.Args != created.Args {
		t.Fatalf("task command line round-trips to %+v, want %q %q", parsed, created.Path, created.Args)
	}
	if err := installer.Uninstall(context.Background()); err != nil {
		t.Fatal(err)
	}
	if removed != scheduledTaskName {
		t.Fatalf("removed %q, want %q", removed, scheduledTaskName)
	}
}

func TestAgentInstallerRejectsMissingBinaryWithoutCreatingATask(t *testing.T) {
	installer, err := NewAgentInstaller(InstallerOptions{BinaryPath: filepath.Join(t.TempDir(), "absent")})
	if err != nil {
		t.Fatal(err)
	}
	called := false
	installer.create = func(string, commandLine, taskTrigger) error { called = true; return nil }
	if err := installer.Install(context.Background()); err == nil {
		t.Fatal("a missing binary was installed")
	}
	if called {
		t.Fatal("the task adapter ran for a missing binary")
	}
	if _, err := NewAgentInstaller(InstallerOptions{}); err == nil {
		t.Fatal("an empty binary path was accepted")
	}
}

func TestAgentInstallerRejectsMissingConfigWithoutCreatingATask(t *testing.T) {
	installer, err := NewAgentInstaller(InstallerOptions{BinaryPath: tempBinary(t)})
	if err != nil {
		t.Fatal(err)
	}
	called := false
	installer.create = func(string, commandLine, taskTrigger) error { called = true; return nil }
	if err := installer.Install(context.Background()); err == nil {
		t.Fatal("a scheduled task was installed without a config path")
	}
	if called {
		t.Fatal("the task adapter ran for an empty config path")
	}
}

func TestAgentInstallerReportsAdapterFailure(t *testing.T) {
	config := filepath.Join(t.TempDir(), "agent.toml")
	if err := os.WriteFile(config, []byte("mode = \"agent\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	installer, err := NewAgentInstaller(InstallerOptions{BinaryPath: tempBinary(t), ConfigPath: config})
	if err != nil {
		t.Fatal(err)
	}
	boom := errors.New("schtasks failed")
	installer.create = func(string, commandLine, taskTrigger) error { return boom }
	if err := installer.Install(context.Background()); !errors.Is(err, boom) {
		t.Fatalf("install = %v, want the adapter failure", err)
	}
	installer.remove = func(string) error { return boom }
	if err := installer.Uninstall(context.Background()); !errors.Is(err, boom) {
		t.Fatalf("uninstall = %v, want the adapter failure", err)
	}
}
