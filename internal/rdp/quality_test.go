package rdp

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCopyFailureRemovesScratchAndPreservesDestination(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "destination")
	if err := os.WriteFile(dst, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := copyFileSized(dir, dst); err == nil {
		t.Fatal("copying a directory succeeded")
	}
	if _, err := os.Stat(dst + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("scratch remains: %v", err)
	}
	if got, err := os.ReadFile(dst); err != nil || string(got) != "keep" {
		t.Fatalf("destination %q, %v", got, err)
	}
}
