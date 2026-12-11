//go:build linux

package privatefs

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestRenameNoReplaceRefusesExistingDestination(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	stage := filepath.Join(dir, "stage")
	destination := filepath.Join(dir, "destination")
	if err := os.WriteFile(stage, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(destination, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := renameNoReplace(stage, destination)
	if err == nil {
		t.Fatal("renameNoReplace replaced an existing destination")
	}
	if !errors.Is(err, unix.EEXIST) {
		t.Fatalf("renameNoReplace error = %v, want EEXIST", err)
	}
	data, readErr := os.ReadFile(destination)
	if readErr != nil || string(data) != "old" {
		t.Fatalf("destination changed: %q %v", data, readErr)
	}
	if _, statErr := os.Lstat(stage); statErr != nil {
		t.Fatalf("stage disappeared after refusal: %v", statErr)
	}
}

func TestPlatformProbeRenameNoReplaceSucceeds(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := platformProbeRenameNoReplace(dir); err != nil {
		t.Fatalf("platformProbeRenameNoReplace: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("probe left artifacts behind: %v", entries)
	}
}

// TestPlatformProbeRenameNoReplaceOutcomes executes every probe-result branch.
// A filesystem that ignores RENAME_NOREPLACE returns nil from the rename; the
// probe must reject it. No mount privileges are required because the syscall
// seam substitutes the result. This test mutates that seam, so it must not run
// in parallel with other tests in the package.
func TestPlatformProbeRenameNoReplaceOutcomes(t *testing.T) {
	tests := []struct {
		name    string
		result  error
		wantErr bool
	}{
		{name: "supported filesystem", result: unix.EEXIST},
		{name: "flag ignored", result: nil, wantErr: true},
		{name: "syscall missing", result: unix.ENOSYS, wantErr: true},
		{name: "invalid argument", result: unix.EINVAL, wantErr: true},
		{name: "operation unsupported", result: unix.EOPNOTSUPP, wantErr: true},
		{name: "unexpected failure", result: unix.EIO, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			old := renameat2ProbeNoReplace
			renameat2ProbeNoReplace = func(string, string) error { return tc.result }
			defer func() { renameat2ProbeNoReplace = old }()
			dir := t.TempDir()
			err := platformProbeRenameNoReplace(dir)
			if tc.wantErr && err == nil {
				t.Fatal("probe accepted a result that cannot support RENAME_NOREPLACE")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("probe rejected a supported result: %v", err)
			}
			entries, readErr := os.ReadDir(dir)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if len(entries) != 0 {
				t.Fatalf("probe left artifacts behind: %v", entries)
			}
		})
	}
}
