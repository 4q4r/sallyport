package rdp

import (
	"errors"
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

func TestCopyRenameFailureRemovesScratchAndPreservesDestination(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "source")
	dst := filepath.Join(dir, "destination")
	if err := os.WriteFile(src, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dst, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dst, "keep")
	if err := os.WriteFile(marker, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := copyFileSized(src, dst); err == nil {
		t.Fatal("renaming over a destination directory succeeded")
	} else {
		var linkErr *os.LinkError
		if !errors.As(err, &linkErr) || linkErr.Op != "rename" {
			t.Fatalf("got %v, want os.Rename failure", err)
		}
	}
	if _, err := os.Stat(dst + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("scratch remains: %v", err)
	}
	if got, err := os.ReadFile(marker); err != nil || string(got) != "keep" {
		t.Fatalf("destination marker %q, %v", got, err)
	}
}
