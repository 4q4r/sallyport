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
