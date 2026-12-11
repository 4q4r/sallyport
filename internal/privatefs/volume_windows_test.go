//go:build windows

package privatefs

import (
	"os"
	"path/filepath"
	"testing"
)

// TestDefaultAtomicFilesystemOKAcceptsLocalVolume is the Windows-executable
// volume fixture. It runs natively in W14; on Linux it is compile-only.
func TestDefaultAtomicFilesystemOKAcceptsLocalVolume(t *testing.T) {
	dir := t.TempDir()
	if err := defaultAtomicFilesystemOK(dir); err != nil {
		t.Fatalf("defaultAtomicFilesystemOK(%q) = %v, want nil on a local NTFS/ReFS/CSVFS volume", dir, err)
	}
	nested := filepath.Join(dir, "nested")
	if err := os.Mkdir(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := defaultAtomicFilesystemOK(nested); err != nil {
		t.Fatalf("defaultAtomicFilesystemOK(%q) = %v, want nil for a nested local directory", nested, err)
	}
}
